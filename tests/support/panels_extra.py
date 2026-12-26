"""Pretend panels that are stricter than panels.py: closer to the documented answers, and able to fail anywhere.

What they add, each from cPanel's or Plesk's documentation:
- `list_files` as an object with `dirs` and `files`, numbers as numbers, `nicemode` 755, and symbolic links, which it
  leaves out unless `types` asks for them;
- `upload_files` names the file exactly after the part's filename attribute, and refuses the names it says it refuses;
- `delete_file` removes folders too; folders stay when their last file goes;
- the website can run another PHP than the panel's setting says (a handler line in .htaccess, CloudLinux's selector);
- a fault at any call: before it is carried out, after it (the answer is lost), or the death of Patchwarden's process;
- a call without an answer that takes effect a number of calls later ("late"), also after Patchwarden has died.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from patchwarden.fakes import SimulatedCrash

from .panels import TOKEN, CpanelServer, PleskServer

PROBE = re.compile(r"(?:^|/)patchwarden-[0-9a-f]{32}\.php$")

FAULTS = ("busy", "refused", "lost", "crash", "crash after")


@dataclass
class Faults:
    """Counts the panel calls while `armed`, and spoils calls number `at` to `at + times - 1`."""

    kind: str = ""
    at: int = 0
    times: int = 1
    armed: bool = False
    seen: int = 0
    log: list[str] = field(default_factory=list)
    dead: bool = False  # Patchwarden's process "died": nothing it still does arrives
    also: dict[int, str] = field(default_factory=dict)  # more trouble: call number -> kind
    delay: int = 0  # for "late" and "late crash": how many calls later it takes effect
    now: int = 0  # all calls since arm(), also after off()
    waiting: list[tuple[int, Callable]] = field(default_factory=list)
    landed: list[int] = field(default_factory=list)  # when the late ones took effect

    def arm(self, kind: str = "", at: int = 0, times: int = 1, *, delay: int = 0, also: dict[int, str] | None = None) -> None:
        self.kind, self.at, self.times, self.armed, self.seen, self.log, self.dead = kind, at, times, True, 0, [], False
        self.also, self.delay, self.now, self.waiting, self.landed = also or {}, delay, 0, [], []

    def off(self) -> None:
        self.armed = self.dead = False

    def answer(self, request: httpx.Request, what: str, carry_out: Callable, refusal: Callable) -> httpx.Response:
        self.now += 1
        for due, effect in [w for w in self.waiting if w[0] <= self.now]:
            self.waiting.remove((due, effect))
            self.landed.append(self.now)
            effect()
        if not self.armed:
            return carry_out(request)
        if self.dead:
            raise SimulatedCrash
        self.seen += 1
        self.log.append(what)
        kind = self.also.get(self.seen) or (self.kind if self.at <= self.seen < self.at + self.times else "")
        if not kind:
            return carry_out(request)
        if kind in ("late", "late crash"):
            self.waiting.append((self.now + self.delay, lambda: carry_out(request)))
            if kind == "late":
                raise httpx.ReadTimeout("no answer")
        if kind == "busy":
            return httpx.Response(503, text="busy")
        if kind == "refused":
            return refusal()
        if kind == "lost":
            carry_out(request)
            raise httpx.ReadError("connection reset")
        if kind == "crash after":
            carry_out(request)
        self.dead = True
        raise SimulatedCrash


@dataclass
class StrictCpanel(CpanelServer):
    as_object: bool = False  # list_files as {"dirs": [...], "files": [...]}, as documented
    links: dict[str, str] = field(default_factory=dict)  # symbolic link -> the path it leads to
    folders: set[str] = field(default_factory=set)
    web_php: dict[str, str] = field(default_factory=dict)  # site -> the release its pages really run on
    before_140: bool = False  # refuses names with ` or ; (documented for versions before 140)
    change_answer: dict[str, Callable] = field(default_factory=dict)  # function -> what to make of its data
    on_call: Callable | None = None  # (function, parameters), before the call is carried out
    faults: Faults = field(default_factory=Faults)

    def __post_init__(self):
        self.wrapped = False
        for path in list(self.files):
            self._folder(posixpath.dirname(path))

    def _folder(self, path: str) -> None:
        while path not in ("", "/"):
            self.folders.add(path)
            path = posixpath.dirname(path)

    def add(self, root: str, files: dict[str, bytes]) -> None:
        self._folder(root)
        for name, data in files.items():
            self.files[posixpath.join(root, name)] = data
            self._folder(posixpath.dirname(posixpath.join(root, name)))

    def real(self, path: str) -> str:
        """Follows symbolic links, as every open() on the server does."""
        for _ in range(10):
            hit = next((k for k in self.links if path == k or path.startswith(k + "/")), None)
            if hit is None:
                return path
            path = self.links[hit] + path[len(hit):]
        raise ValueError("Too many levels of symbolic links")

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.headers["host"].partition(":")[2] != "2083":
            if self.faults.armed and self.faults.dead:
                raise SimulatedCrash
            return super().handle(request)
        assert request.url.host == "93.184.216.34"
        self.requests.append(request)
        name = request.url.path.rpartition("/")[2]
        return self.faults.answer(request, name, self._panel, lambda: httpx.Response(200, json={
            "status": 0, "data": None, "errors": [f"{name}: the system is busy"], "messages": None, "warnings": None,
            "metadata": {}}))

    def _website(self, host: str, path: str) -> httpx.Response:
        site = self.vhosts.get(host)
        if site is None:
            return httpx.Response(404)
        if path == "/":
            return httpx.Response(500 if site["package"] in self.broken_on else 200, text="<h1>Shop</h1>")
        data = self.files.get(self.real(site["root"] + path))
        if data is None or not self.probe_opens:
            return httpx.Response(404 if data is None else 403)
        release = self.web_php.get(host) or self.installed.get(site["package"], "8.1.34")
        return httpx.Response(200, text=f"patchwarden:{release}" if b"PHP_VERSION" in data else "")

    def _panel(self, request: httpx.Request) -> httpx.Response:
        if self.on_call is not None:
            try:
                self.on_call(request.url.path.rpartition("/")[2], dict(request.url.params))
            except ValueError as exc:
                return httpx.Response(200, json={"status": 0, "data": None, "errors": [str(exc)]})
        return super()._panel(request)

    @staticmethod
    def _multipart(request: httpx.Request) -> dict:
        boundary = request.headers["content-type"].partition("boundary=")[2].encode()
        out: dict = {}
        for part in request.content.split(b"--" + boundary)[1:-1]:
            head, _, body = part.removeprefix(b"\r\n").partition(b"\r\n\r\n")
            text = head.decode("utf-8")
            field_name = re.search(r'; name="((?:\\.|[^"\\])*)"', text)[1]
            body = body[:-2]
            if field_name.startswith("file-"):
                name = re.sub(r"\\(.)", r"\1", re.search(r'filename="((?:\\.|[^"\\])*)"', text)[1])
                out |= {"name": name, "bytes": body}
            else:
                out[field_name] = body.decode()
        return out

    def _name(self, name: str) -> str:
        if self.before_140 and re.search("[`;]", name):
            raise ValueError("The file name contains invalid characters.")
        return name

    def _data(self, function: str, data):
        return self.change_answer.get(function, lambda d: d)(data)

    def _LangPHP_php_get_vhost_versions(self, q):
        return self._data("php_get_vhost_versions", super()._LangPHP_php_get_vhost_versions(q))

    def _LangPHP_php_get_installed_versions(self, q):
        return self._data("php_get_installed_versions", super()._LangPHP_php_get_installed_versions(q))

    def _Fileman_list_files(self, q):
        asked = self.real(q["dir"].rstrip("/"))
        if asked not in self.folders:
            raise ValueError(f"The directory “{q['dir']}” does not exist.")
        types = q.get("types", "file|dir|char|block|fifo|link|socket").split("|")
        out: list[dict] = []
        common = {"absdir": "/home/owner", "exists": 1, "gid": 503, "uid": 502, "path": q["dir"], "mtime": 1400573272}
        for path in sorted(self.folders):
            if posixpath.dirname(path) == asked and "dir" in types:
                out.append({**common, "file": posixpath.basename(path), "type": "dir", "size": 4096, "nicemode": 755})
        for path, data in sorted(self.files.items()):
            if posixpath.dirname(path) == asked and "file" in types:
                out.append({**common, "file": posixpath.basename(path), "type": "file", "size": len(data), "nicemode": 640})
        if asked == "/home/owner" and "file" in types:
            self._look_at_backups()
            out += [{**common, "file": b["name"], "type": "file", "size": b["sizeBytes"], "nicemode": 600} for b in self.backups]
        for path in sorted(self.links):
            if posixpath.dirname(path) == asked and "link" in types:
                out.append({**common, "file": posixpath.basename(path), "type": "link", "size": 30, "nicemode": 777})
        if self.as_object:
            return self._data("list_files", {"dirs": [e for e in out if e["type"] == "dir"],
                                             "files": [e for e in out if e["type"] != "dir"]})
        return self._data("list_files", out)

    def _Fileman_get_file_content(self, q):
        path = self.real(f"{q['dir']}/{self._name(q['file'])}")
        if path not in self.files:
            raise ValueError(f"The file “{q['file']}” does not exist.")
        text = self.files[path].decode("latin-1")
        return self._data("get_file_content", {
            "content": text.encode().decode("latin-1") if self.encode_twice else text, "filename": q["file"],
            "dir": q["dir"], "path": path, "from_char": "ISO-8859-1", "to_char": "UTF-8"})

    def _Fileman_upload_files(self, q):
        name = self._name(q["name"])
        if name in (".", "..") or "/" in name or not name.isprintable():
            raise ValueError("Failed to upload any of the requested files with various failures.")
        if self.refuse_upload_of and name == self.refuse_upload_of:
            raise ValueError("Failed to upload any of the requested files with various failures.")
        folder = self.real(q["dir"])
        if folder in self.files:
            raise ValueError("Not a directory")
        self._folder(folder)
        path = f"{folder}/{name}"
        self.links.pop(path, None)  # an upload replaces the link itself
        self.files[path] = q["bytes"][:-1] if name == self.garble_upload_of else q["bytes"]
        return {"succeeded": 1, "failed": 0, "warned": 0, "uploads": [
            {"file": name, "size": len(q["bytes"]), "status": 1, "reason": f"Upload of “{name}” succeeded.", "warnings": []}]}

    def _Fileman_delete_file(self, q):
        if not self.can_delete:
            raise ValueError("The system could not find the function “delete_file” in the module “Fileman”.")
        path = q["path"]
        if path in self.links:
            del self.links[path]
        elif path in self.files:
            del self.files[path]
        elif path in self.folders:
            self.files = {p: b for p, b in self.files.items() if not p.startswith(path + "/")}
            self.folders = {p for p in self.folders if p != path and not p.startswith(path + "/")}
        else:
            raise ValueError(f"“{path}” does not exist.")
        return {"path": path}


@dataclass
class StrictPlesk(PleskServer):
    faults: Faults = field(default_factory=Faults)

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.headers["host"].partition(":")[2] != "8443":
            return super().handle(request)
        what = request.url.path.removesuffix("/call").rpartition("/")[2]
        return self.faults.answer(request, what, super().handle, lambda: (
            httpx.Response(200, json={"code": 1, "stdout": "", "stderr": f"{what}: the system is busy"}) if "agent" not in what
            else httpx.Response(200, text="<packet><system><status>error</status><errcode>1023</errcode>"
                                          "<errtext>busy</errtext></system></packet>")))

    def release(self, handler_id: str, release: str) -> None:
        """Plesk's own updater put a newer release behind the same handler."""
        next(h for h in self.handlers if h["id"] == handler_id)["fullVersion"] = release


def everything_stored(client) -> str:
    """Every value in the database except the encrypted token itself, as text."""
    from sqlalchemy import inspect, text

    out = []
    with client.app.state.sessionmaker() as db:
        for table in inspect(db.get_bind()).get_table_names():
            for row in db.execute(text(f'SELECT * FROM "{table}"')).mappings():
                out.append(json.dumps({k: str(v) for k, v in row.items()}))
    return "\n".join(out)


__all__ = ["FAULTS", "PROBE", "TOKEN", "Faults", "StrictCpanel", "StrictPlesk", "everything_stored"]
