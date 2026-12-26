"""Pretend cPanel and Plesk servers, answering in the formats their official documentation shows.

They were written from the documentation, not recorded from a real server: they prove that the connectors follow the
documented formats and stay safe when things go wrong, not that every real server behaves like this.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from email.parser import BytesParser
from email.policy import HTTP

import httpx

TOKEN = "PANELTOKEN0123456789ABCDEF"
PUBLIC_IP = "93.184.216.34"


async def resolver(host: str, port: int) -> list[str]:
    return ["10.0.0.5"] if host.startswith("inside.") else [PUBLIC_IP]


@dataclass
class CpanelServer:
    """One account, "owner", with its websites. `transport` serves the panel and the websites."""

    files: dict[str, bytes] = field(default_factory=dict)  # absolute path -> contents
    vhosts: dict[str, dict] = field(default_factory=dict)  # name -> {"root", "package", "follows"}
    installed: dict[str, str] = field(default_factory=lambda: {"ea-php74": "7.4.33", "ea-php81": "8.1.34",
                                                               "ea-php84": "8.4.27"})
    backups: list[dict] = field(default_factory=list)
    wrapped: bool = True  # {"result": {...}} or the fields at the top level: the documentation shows both
    encode_twice: bool = False  # get_file_content's extra layer of UTF-8 that the documentation warns about
    broken_on: set[str] = field(default_factory=set)  # packages on which the home page fails
    ignore_switch: bool = False
    backup_finishes: bool = True
    backup_hooks: bool = True  # cPanel says itself that a backup is complete; otherwise only that none is running
    backup_script: list[tuple[str, int, str]] = field(default_factory=list)  # (progress, size, status) for each look
    domains: list[dict] | None = None  # domains_data; None: each website under its own name
    has_backupinfo: bool = True
    can_delete: bool = True
    can_unlink: bool = False  # cPanel API 2's Fileman::fileop, for servers without delete_file
    refuse_upload_of: str | None = None
    garble_upload_of: str | None = None
    probe_opens: bool = True
    calls: list[tuple[str, dict]] = field(default_factory=list)
    requests: list[httpx.Request] = field(default_factory=list)
    fail_next: list[int] = field(default_factory=list)  # statuses for the next panel calls

    CHANGES = {"php_set_vhost_versions", "upload_files", "delete_file", "fullbackup_to_homedir", "save_file_content",
               "fileop"}

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def changes(self) -> list[str]:
        return [name for name, _ in self.calls if name in self.CHANGES]

    def code(self, vhost: str) -> dict[str, bytes]:
        root = self.vhosts[vhost]["root"] + "/"
        return {p[len(root):]: b for p, b in self.files.items() if p.startswith(root)}

    def handle(self, request: httpx.Request) -> httpx.Response:
        assert request.url.host == PUBLIC_IP  # the checked address, not the name again
        host, _, port = request.headers["host"].partition(":")
        if port == "2083":
            self.requests.append(request)
            if self.fail_next:
                return httpx.Response(self.fail_next.pop(0))
            return self._panel(request)
        return self._website(host, request.url.path)

    def _website(self, host: str, path: str) -> httpx.Response:
        site = self.vhosts.get(host)
        if site is None:
            return httpx.Response(404)
        if path == "/":
            return httpx.Response(500 if site["package"] in self.broken_on else 200, text="<h1>Shop</h1>")
        data = self.files.get(site["root"] + path)
        if data is None or not self.probe_opens:
            return httpx.Response(404 if data is None else 403)
        return httpx.Response(200, text=f"patchwarden:{self.installed[site['package']]}" if b"PHP_VERSION" in data else "")

    def _panel(self, request: httpx.Request) -> httpx.Response:
        if request.headers.get("authorization") != f"cpanel owner:{TOKEN}":
            return httpx.Response(401, text="Access denied")
        q = dict(request.url.params)
        if request.url.path == "/json-api/cpanel":
            return httpx.Response(200, json={"cpanelresult": self._api2(q)})
        _, _, module, name = request.url.path.split("/")
        if name == "upload_files":
            q |= self._multipart(request)
        self.calls.append((name, q))
        try:
            data, errors = getattr(self, f"_{module}_{name}")(q), None
        except (AttributeError, KeyError, ValueError) as exc:
            data, errors = None, [str(exc)]
        answer = {"status": 0 if errors else 1, "data": data, "errors": errors, "messages": None, "warnings": None,
                  "metadata": {}}
        return httpx.Response(200, json={"apiversion": 3, "module": module, "func": name, "result": answer}
                              if self.wrapped else answer)

    def _api2(self, q: dict) -> dict:
        assert (q["cpanel_jsonapi_apiversion"], q["cpanel_jsonapi_user"]) == ("2", "owner")
        assert (q["cpanel_jsonapi_module"], q["cpanel_jsonapi_func"], q["op"]) == ("Fileman", "fileop", "unlink")
        self.calls.append(("fileop", q))
        out = []
        for name in q["sourcefiles"].split(","):  # relative to the account's home folder
            path = f"/home/owner/{name}"
            done = self.can_unlink and self.files.pop(path, None) is not None
            out.append({"src": path, "result": int(done), **({} if done else {"err": "Permission denied"})})
        return {"apiversion": 2, "module": "Fileman", "func": "fileop", "data": out, "event": {"result": 1}}

    @staticmethod
    def _multipart(request: httpx.Request) -> dict:
        head = f"Content-Type: {request.headers['content-type']}\r\n\r\n".encode()
        out: dict = {}
        for part in BytesParser(policy=HTTP).parsebytes(head + request.content).iter_parts():
            field_name = part.get_param("name", header="content-disposition")
            if field_name.startswith("file-"):
                out |= {"name": part.get_filename(), "bytes": part.get_payload(decode=True)}
            else:
                out[field_name] = part.get_payload(decode=True).decode()
        return out

    def _LangPHP_php_get_vhost_versions(self, q):
        return [{"account": "owner", "account_owner": "root", "vhost": n, "version": v["package"], "documentroot": v["root"],
                 "homedir": "/home/owner", "main_domain": int(i == 0), "php_fpm": 1,
                 "phpversion_source": {"system_default": 1} if v.get("default") else {"domain": v.get("follows") or n}}
                for i, (n, v) in enumerate(self.vhosts.items())]

    def _LangPHP_php_get_installed_versions(self, q):
        return {"versions": list(self.installed)}

    def _LangPHP_php_set_vhost_versions(self, q):
        if q["version"] not in self.installed:
            raise ValueError("not installed")
        if not self.ignore_switch:
            self.vhosts[q["vhost"]]["package"] = q["version"]
        return {"vhosts": [q["vhost"]]}

    def _DomainInfo_domains_data(self, q):
        assert q == {"format": "list"}
        if self.domains is not None:
            return self.domains
        return [{"domain": n, "servername": n, "serveralias": f"www.{n} mail.{n}", "documentroot": v["root"],
                 "homedir": "/home/owner", "type": "main_domain" if i == 0 else "sub_domain"}
                for i, (n, v) in enumerate(self.vhosts.items())]

    def _Fileman_list_files(self, q):
        assert set(q["types"].split("|")) >= {"file", "dir", "link"}  # without "link", cPanel does not mention links
        folder = q["dir"].rstrip("/") + "/"
        names: dict[str, dict] = {}
        if folder == "/home/owner/":
            self._look_at_backups()
            names = {b["name"]: {"file": b["name"], "type": "file", "size": b["sizeBytes"], "nicemode": 600}
                     for b in self.backups}
        for path, data in self.files.items():
            if path.startswith(folder):
                name, _, deeper = path[len(folder):].partition("/")
                names[name] = ({"file": name, "type": "dir", "size": 4096, "nicemode": 755} if deeper else
                               {"file": name, "type": "file", "size": len(data), "nicemode": 640})
        if not names:
            raise ValueError(f"The directory “{q['dir']}” does not exist.")
        return list(names.values())

    def _Fileman_get_file_content(self, q):
        assert (q["from_charset"], q["to_charset"]) == ("ISO-8859-1", "UTF-8")
        text = self.files[f"{q['dir']}/{q['file']}"].decode("latin-1")
        return {"content": text.encode().decode("latin-1") if self.encode_twice else text, "filename": q["file"]}

    def _Fileman_upload_files(self, q):
        assert q["overwrite"] == "1"
        if self.refuse_upload_of and q["name"] == self.refuse_upload_of:
            raise ValueError("Disk quota exceeded")
        data = q["bytes"]
        self.files[f"{q['dir']}/{q['name']}"] = data[:-1] if q["name"] == self.garble_upload_of else data
        return {"succeeded": 1, "failed": 0}

    def _Fileman_delete_file(self, q):
        if not self.can_delete:
            raise ValueError("Unknown function")
        del self.files[q["path"]]
        return {"path": q["path"]}

    def _Backup_fullbackup_to_homedir(self, q):
        assert q == {"homedir": "include"}
        n = len(self.backups) + 1
        self.backups.append({"name": f"backup-12.26.2026_10-00-0{n}_owner.tar.gz", "sizeBytes": 5_000_000 + n,
                             "mtime": 1, "status": "ready" if self.backup_finishes else "inprogress"})
        self.progress = "complete" if self.backup_finishes else "inprogress"
        if self.backup_script:
            self.progress = self.backup_script[0][0]
        return {"pid": "2857"}

    def _look_at_backups(self) -> None:
        if self.backup_script and self.backups:
            self.progress, self.backups[-1]["sizeBytes"], self.backups[-1]["status"] = self.backup_script[0]
            del self.backup_script[:len(self.backup_script) > 1]  # the last one stays

    def _BackupInfo_list(self, q):
        if not self.has_backupinfo:
            raise ValueError("Failed to load module “BackupInfo”")
        self._look_at_backups()
        return self.backups

    def _BackupInfo_progress(self, q):
        if not self.has_backupinfo:
            raise ValueError("Failed to load module “BackupInfo”")
        state = getattr(self, "progress", "none")
        if state == "complete" and not self.backup_hooks:
            state = "none"
        if state == "none":
            return {"state": "none", "stateSource": "none"}
        return {"state": state, "stateSource": "hook" if self.backup_hooks else "marker", "currentBytes": 1,
                "startedAtEpoch": 1782468000 + len(self.backups)}


@dataclass
class PleskServer:
    """One subscription (ID 7) with one site."""

    site: str = "example.com"
    handler: str = "plesk-php84-fpm"
    handlers: list[dict] = field(default_factory=lambda: [
        {"id": "plesk-php81-fpm", "fullVersion": "8.1.34", "version": "8.1", "type": "fpm", "status": "enabled"},
        {"id": "plesk-php84-fpm", "fullVersion": "8.4.13", "version": "8.4", "type": "fpm", "status": "enabled"},
        {"id": "vendor-php84-fpm", "fullVersion": "8.4.27", "version": "8.4", "type": "fpm", "status": "enabled"},
        {"id": "vendor-php84-cgi", "fullVersion": "8.4.28", "version": "8.4", "type": "cgi", "status": "enabled"},
        {"id": "old-php84-fpm", "fullVersion": "8.4.30", "version": "8.4", "type": "fpm", "status": "disabled"}])
    refusal: tuple[int, str] | None = None  # (errcode, errtext) of the XML API for every request
    commands: list[str] = field(default_factory=lambda: ["php_handler", "pleskbackup", "site", "subscription"])
    broken_on: set[str] = field(default_factory=set)
    backup_code: int = 0
    ignore_switch: bool = False
    calls: list[list[str]] = field(default_factory=list)
    requests: list[httpx.Request] = field(default_factory=list)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def changes(self) -> list[str]:
        return [c[0] for c in self.calls if c[0] in ("site", "pleskbackup")]

    def handle(self, request: httpx.Request) -> httpx.Response:
        host, _, port = request.headers["host"].partition(":")
        if port != "8443":
            return httpx.Response(500 if self.handler in self.broken_on else 200, text="<h1>Shop</h1>")
        self.requests.append(request)
        path = request.url.path
        if path == "/enterprise/control/agent.php":
            return httpx.Response(200, text=self._xml(request))
        if request.headers.get("x-api-key") != TOKEN:
            return httpx.Response(401, json={"code": 0, "message": "Authentication required"})
        if path == "/api/v2/cli/commands":
            return httpx.Response(200, json=self.commands)
        command = re.fullmatch(r"/api/v2/cli/(\w+)/call", path)[1]
        if command not in self.commands:
            return httpx.Response(404, json={"code": 404, "message": "Command not found"})
        params = json.loads(request.content)["params"]
        self.calls.append([command, *params])
        code, out, err = self._run(command, params)
        return httpx.Response(200, json={"code": code, "stdout": out, "stderr": err})

    def _xml(self, request: httpx.Request) -> str:
        if request.headers.get("key") != TOKEN:
            return ("<packet><system><status>error</status><errcode>11003</errcode>"
                    "<errtext>PleskAPIInvalidSecretKeyException</errtext></system></packet>")
        if self.refusal:
            return ("<packet><system><status>error</status><errcode>{}</errcode><errtext>{}</errtext></system></packet>"
                    .format(*self.refusal))
        name = re.search(r"<name>([^<]+)</name>", request.content.decode())[1]
        if name != self.site:
            return ("<packet><site><get><result><status>error</status><errcode>1013</errcode>"
                    "<errtext>site does not exist</errtext></result></get></site></packet>")
        properties = {"ftp_login": "owner", "ftp_password": "FTP-SECRET", "php": "true", "php_handler_id": self.handler}
        return ("<?xml version='1.0' encoding='UTF-8'?><packet version='1.6.9.1'><site><get><result><status>ok</status>"
                f"<filter-id>{name}</filter-id><id>9</id><data><gen_info><name>{name}</name><webspace-id>7</webspace-id>"
                "</gen_info><hosting><vrt_hst>" + "".join(f"<property><name>{k}</name><value>{v}</value></property>"
                                                          for k, v in properties.items())
                + "</vrt_hst></hosting></data></result></get></site></packet>")

    def _run(self, command: str, params: list[str]) -> tuple[int, str, str]:
        if command == "php_handler":
            assert params == ["--list", "-json", "true"]
            return 0, json.dumps(self.handlers), ""
        if command == "pleskbackup":
            assert params[:2] == ["--domains-id", "7"]
            return self.backup_code, "", "Not enough free disk space" if self.backup_code else ""
        assert command == "site" and params[:2] == ["--update", self.site] and params[2] == "-php_handler_id"
        if not self.ignore_switch:
            self.handler = params[3]
        return 0, "SUCCESS: Update of site was completed.", ""


def folder_files(root: str, files: dict[str, bytes]) -> dict[str, bytes]:
    return {posixpath.join(root, path): data for path, data in files.items()}
