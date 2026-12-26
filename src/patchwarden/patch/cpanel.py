"""cPanel, through UAPI with an owner-created account token (Authorization: cpanel <user>:<token>).

Used, all documented at api.docs.cpanel.net: LangPHP (the PHP line of each site, and the switch), Fileman (read,
upload and delete files), Backup and BackupInfo (a full account backup into the home directory).

How this differs from the plain interface:
- An account can choose a PHP line (ea-php84), not a release: the server's administrator installs those. So versions
  are lines here ("8.4"), `chooses_releases` is False, and exact_version() reads the release from the running site: it
  puts a small file with an unguessable name on the site, opens it once and deletes it.
- cPanel documents no way to download a backup with a token. The full backup stays in the account, where the owner can
  restore it. What Patchwarden keeps, encrypted, is what its own rollback needs: the PHP setting, and the earlier
  contents of exactly the files the run will write. A rollback therefore never touches orders, posts or other files.
  Those files themselves may have been changed again since (a plugin update, say): check_rollback() finds that out, and
  a rollback that the owner asks for then needs their explicit yes.
- An account token cannot copy a database safely, so Patchwarden does not make the staging copy. It uses one that the
  owner made with the host's staging tool as staging.<domain>.
- Nothing outside the site is written: the folders of other websites and symbolic links are left alone, see _folders()
  and _listed().
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import json
import posixpath
import re
import secrets
import time
import zlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace

import httpx

from ..migration.scanner import Codebase, is_code, name_some
from ..scanner.fetch import FetchError
from ..scanner.versions import parse_version
from .adapters import AdapterError, AdapterUnavailable, BackupData, Changing, HostingAdapter, RestoreCheck, Restored
from .panel import PanelAdapter, PanelClient, check_token, open_fetcher, pause, shown

FORMAT = "patchwarden-cpanel-1"
_NOT_THERE = ("panel_refused", "not_a_panel")  # how an older cPanel answers a call that it does not have
AT_ONCE = 8  # calls to one panel at the same time
MAX_FILE = 2 * 1024 * 1024  # the same limits as for an uploaded zip (migration/service.py)
MAX_TOTAL = 100 * 1024 * 1024
MAX_FILES = 20_000
MAX_FOLDERS = 20_000
READ_SECONDS = 30 * 60.0  # for all the code of a site
BACKUP_SECONDS = 2 * 60 * 60.0
BACKUP_POLL = 15.0
BACKUP_SAME = 8  # polls (2 minutes) without growth, where cPanel cannot say that a backup is complete
PHP_SECONDS = 90.0  # PHP-FPM takes a moment to start on the new version
PHP_POLL = 3.0
# Code that programs write for themselves. It differs between staging and production and changes at any time.
_GENERATED = re.compile(r"""(?:^|/)(?:\.git | \.svn | node_modules
    | wp-content/(?:cache | wflogs | upgrade | upgrade-temp-backup | uploads/sucuri)  # wflogs: Wordfence's firewall
    | storage/framework | bootstrap/cache | var/cache | templates_c                   # Laravel, Symfony, Smarty
    | sites/[^/]+/files/php | typo3temp | administrator/cache                         # Drupal, TYPO3, Joomla
    )$""", re.IGNORECASE | re.VERBOSE)
# The folder that a framework shows to the web, and what then lies next to it.
_WEB_FOLDER = {"public", "web", "www", "html", "htdocs", "httpdocs", "public_html", "webroot", "pub"}
_APPLICATION = {"composer.json", "composer.lock", "vendor", "app"}
_PACKAGE = re.compile(r"([a-z][a-z-]*?php)(\d)(\d{1,2})")  # ea-php84, alt-php84
_BACKUP_NAME = re.compile(r"backup-[A-Za-z0-9._-]{1,200}\.tar\.gz")
_PROBE_NAME = re.compile(r"patchwarden-[0-9a-f]{32}\.php")
_PROBE = b"<?php header('Content-Type: text/plain'); header('Cache-Control: no-store'); echo 'patchwarden:' . PHP_VERSION;\n"
_PROBE_ANSWER = re.compile(r"\s*patchwarden:(\d{1,3}\.\d{1,3}\.\d{1,3}[\w.+~-]{0,40})\s*")

# A file that is not UTF-8 still has to come back byte for byte. Each byte that UTF-8 cannot read becomes a character
# from the last block of Unicode's private area, which no real text uses, and turns into that byte again on writing.
_RAW = 0x10F700
_RAW_CHARS = re.compile(f"[{chr(_RAW + 0x80)}-{chr(_RAW + 0xFF)}]")
_NOT_UTF8 = re.compile("[\udc80-\udcff]")


def to_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return _NOT_UTF8.sub(lambda m: chr(_RAW + ord(m[0]) - 0xDC00), data.decode("utf-8", errors="surrogateescape"))


def to_bytes(text: str) -> bytes:
    return _RAW_CHARS.sub(lambda m: chr(0xDC00 + ord(m[0]) - _RAW), text).encode("utf-8", errors="surrogateescape")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class VHost:
    name: str
    package: str  # ea-php84
    root: str  # /home/owner/public_html
    home: str
    follows: str  # the domain it takes its PHP version from, or ""
    default: bool  # it follows the server's default PHP version


@dataclass(frozen=True)
class Entry:
    name: str
    kind: str  # file, dir or link
    size: int
    mode: str  # "0644", or "" when cPanel does not say


def line_of_package(package: str) -> str | None:
    m = _PACKAGE.fullmatch(package)
    return f"{m[2]}.{m[3]}" if m else None


def _line(version: str) -> str:
    v = parse_version(version)
    if v is None:
        raise AdapterError("version_unavailable", "That is not a PHP version.")
    return f"{v.major}.{v.minor}"


def _safe_path(path: str) -> str:
    """A path inside the site's folder that arrives in an upload as it is, or an error."""
    parts = path.split("/")
    if not path or any(p in ("", ".", "..") for p in parts) or not path.isprintable() or "\\" in path or '"' in path:
        raise AdapterError("invalid_path", f"This file has a name we cannot use safely, so we stopped: {shown(path)}.")
    return path


def _rows(data: object) -> list:
    """The rows of a list; one odd row when it is something else, so that the caller notices."""
    return data if isinstance(data, list) else [None] if data else []


def _number(value: object) -> int | None:
    text = str(value)
    return int(text) if text.isascii() and text.isdecimal() and len(text) < 19 else None


def _inside(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


def _megabytes(size: int) -> str:
    return f"{size / 1_000_000:.1f} MB"


def _below(path: str, folder: str) -> str:
    return path[len(folder.rstrip("/")) + 1:]


class CpanelAdapter(PanelAdapter):
    display_name = "cPanel"
    chooses_releases = False
    backup_plan = ("Have cPanel make a full backup of the account of {site}. It stays in the account's home folder, where "
                   "you can restore it. If the backup fails, stop: nothing is changed.")
    rollback_plan = ("If any check fails: put the files we changed back as they were and switch back to PHP {old} "
                     "automatically.")
    restart_done = "cPanel applied the new PHP setting."
    rollback_done = "The files we changed were put back, and so was the site's earlier PHP setting: PHP {old}."

    def __init__(self, domain: str, token: str, *, panel_url: str | None = None, panel_user: str | None = None):
        self.domain = domain
        self._token = token
        self._url, self._user = panel_url, panel_user
        self._panel: PanelClient | None = None
        self._pages_left: set[str] = set()  # our own test pages that could not be deleted
        self._emptied: list[str] = []  # added files that a rollback could not delete
        self._twin: str | None = None  # the folder of the site's staging copy, or of the site when this is the copy

    def __repr__(self) -> str:
        return f"<CpanelAdapter domain={self.domain}>"

    # --- calls ---

    def _client(self) -> PanelClient:
        if self._panel is None:
            if not self._url or not self._user:
                raise AdapterUnavailable("panel_address_needed",
                                         "We need the address of your cPanel and your cPanel user name to use this token. "
                                         "Save the token again together with both.")
            token = check_token(self.display_name, self._token)
            self._panel = PanelClient(self.display_name, self._url, {"Authorization": f"cpanel {self._user}:{token}"})
        return self._panel

    async def _uapi(self, function: str, *, content: bytes | None = None, content_type: str | None = None,
                    again: bool = False, **params: str):
        """The `data` of one UAPI call. `function` is "Module/name"; `again` marks a call that only reads."""
        panel = self._client()
        reply = await panel.call("GET" if content is None else "POST", f"/execute/{function}", params=params,
                                 content=content, content_type=content_type, again=again)
        answer = reply.json()
        if isinstance(answer, dict) and isinstance(answer.get("result"), dict):
            answer = answer["result"]
        if not isinstance(answer, dict) or "status" not in answer:
            raise panel.not_a_panel()
        if str(answer["status"]) != "1":
            errors = answer.get("errors")
            why = shown("; ".join(map(str, errors)) if isinstance(errors, list) and errors else errors or "no reason given",
                        self._token)
            raise AdapterError("panel_refused", f"cPanel did not do that ({function.rpartition('/')[2]}): {why}.")
        return answer.get("data")

    # --- PHP versions ---

    async def _vhosts(self) -> list[VHost]:
        data = await self._uapi("LangPHP/php_get_vhost_versions", again=True)
        out = []
        for v in data if isinstance(data, list) else [data] if data else []:
            if not isinstance(v, dict) or not v.get("vhost"):
                raise self._client().odd_answer("the list of websites")
            source = v.get("phpversion_source")
            source = next((s for s in source if isinstance(s, dict)), None) if isinstance(source, list) else source
            source = source if isinstance(source, dict) else {}
            out.append(VHost(str(v["vhost"]).lower(), str(v.get("version") or ""),
                             posixpath.normpath(str(v.get("documentroot") or "/")),
                             posixpath.normpath(str(v.get("homedir") or "/")), str(source.get("domain") or "").lower(),
                             str(source.get("system_default") or "0") != "0"))
        return out

    async def _find(self, vhosts: list[VHost], domain: str) -> VHost | None:
        """cPanel gives an addon domain a website with another name (shop.test is shop.main.test), and an alias none."""
        names = list(dict.fromkeys([domain, domain.removeprefix("www.")]))
        by_name = {v.name: v for v in vhosts}
        for name in names:
            if name in by_name:
                return by_name[name]
        try:
            data = await self._uapi("DomainInfo/domains_data", format="list", again=True)
        except AdapterError as exc:
            if exc.code in _NOT_THERE:
                return None
            raise
        for d in data if isinstance(data, list) else []:
            if isinstance(d, dict):
                server = str(d.get("servername") or "").lower()
                known = {server, str(d.get("domain") or "").lower(), *str(d.get("serveralias") or "").lower().split()}
                if server in by_name and not known.isdisjoint(names):
                    return by_name[server]
        return None

    async def _sites(self) -> tuple[list[VHost], VHost]:
        """All websites of the account, and this one."""
        vhosts = await self._vhosts()
        site = await self._find(vhosts, self.domain)
        if site is None:
            raise AdapterError("site_not_on_panel", f"This cPanel account has no site named {self.domain}. Check that "
                                                    "the token is from the account that holds it.")
        if site.home == "/" or site.root == site.home or not _inside(site.root, site.home):
            raise self._no_folder(site)
        return vhosts, site

    @staticmethod
    def _no_folder(site: VHost) -> AdapterError:
        return AdapterError("site_not_on_panel", f"cPanel does not say in which folder {site.name} is.")

    async def _site(self) -> VHost:
        return (await self._sites())[1]

    async def _packages(self) -> list[str]:
        data = await self._uapi("LangPHP/php_get_installed_versions", again=True)
        versions = data.get("versions") if isinstance(data, dict) else data
        if not isinstance(versions, list):
            raise self._client().odd_answer("its PHP versions")
        return [p for p in map(str, versions) if line_of_package(p)]

    async def php_version(self) -> str:
        line = line_of_package((await self._site()).package)
        if line is None:
            raise AdapterError("version_unreadable", "cPanel does not say which PHP version this site uses.")
        return line

    async def available_versions(self) -> list[str]:
        return sorted({line_of_package(p) for p in await self._packages()}, key=lambda v: parse_version(v).branch)

    @staticmethod
    def _followers(site: VHost, vhosts: list[VHost]) -> str:
        followers = sorted(v.name for v in vhosts if v.name != site.name and v.follows == site.name)
        return ", ".join(followers[:5]) + (" and others" if len(followers) > 5 else "")

    def _refuse_if_followed(self, site: VHost, vhosts: list[VHost]) -> None:
        if names := self._followers(site, vhosts):
            raise AdapterError("other_sites_follow", f"These sites take their PHP version from {site.name}, so they would "
                                                     f"change too: {names}. Give each its own version in cPanel (MultiPHP "
                                                     "Manager) first.")

    async def set_php_version(self, version: str) -> None:
        line = _line(version)
        vhosts, site = await self._sites()
        if line_of_package(site.package) == line:
            return
        self._refuse_if_followed(site, vhosts)
        offered = [p for p in await self._packages() if line_of_package(p) == line]
        if not offered:
            raise AdapterError("version_unavailable", f"PHP {line} is not installed on this server.")
        family = _PACKAGE.fullmatch(site.package)
        package = min(offered, key=lambda p: (not family or not p.startswith(family[1]), not p.startswith("ea-"), p))
        await self._use(site, package)

    async def _use(self, site: VHost, package: str) -> None:
        await self._uapi("LangPHP/php_set_vhost_versions", version=package, vhost=site.name)
        if (await self._site()).package != package:
            raise AdapterError("switch_failed", "cPanel accepted the PHP version, but the site's setting did not "
                                                "change.")

    async def restart_php(self) -> None:
        """cPanel restarts PHP for the site when its version changes, and an account has no call for it. So wait until
        the site answers with the new version; if it never does, the checks that follow say so."""
        try:
            await self.exact_version()
        except AdapterError:
            pass

    async def exact_version(self) -> str:
        site = await self._site()
        line = line_of_package(site.package)
        name = f"patchwarden-{secrets.token_hex(16)}.php"
        host = f"[{self.domain}]" if ":" in self.domain else self.domain
        found: str | None = None
        async with self._client().session():
            try:
                await self._upload(site.root, name, _PROBE)
                async with open_fetcher(frozenset({80, 443}), seconds=20.0) as web:
                    deadline = time.monotonic() + PHP_SECONDS
                    while True:
                        for scheme in ("https", "http"):
                            try:
                                page = await web.fetch(f"{scheme}://{host}/{name}?{secrets.token_hex(4)}")
                            except FetchError:
                                continue
                            if m := _PROBE_ANSWER.fullmatch(page.text):
                                found = m[1]
                                break
                        if (found and _line(found) == line) or time.monotonic() >= deadline:
                            break
                        await asyncio.sleep(PHP_POLL)
            finally:
                await self._remove_probe(site.root, name)
        if found is None:
            raise AdapterError("version_unreadable", f"We could not read the exact PHP version from {self.domain}: our "
                                                     "test page did not open. A password or a firewall on the site "
                                                     "can cause that.")
        return found

    async def _remove_probe(self, root: str, name: str) -> None:
        """Our test page has no place on the site, but a leftover does no harm, so it does not stop a run."""
        try:
            left = not await self._remove(root, name)
        except AdapterError:
            left = True
        (self._pages_left.add if left else self._pages_left.discard)(name)
        self.notes.pop("test page", None)
        if self._pages_left:
            self.notes["test page"] = ("We could not delete these test pages of ours from the site's folder: "
                                       f"{', '.join(sorted(self._pages_left))}. They hold nothing secret, and you can "
                                       "delete them.")

    async def clean_up(self) -> None:
        root = (await self._site()).root
        for e in await self._list(root):
            if e.kind == "file" and _PROBE_NAME.fullmatch(e.name):
                await self._remove_probe(root, e.name)

    # --- files ---

    async def _list(self, folder: str) -> list[Entry]:
        data = await self._uapi("Fileman/list_files", dir=folder, show_hidden="1", types="file|dir|link", again=True)
        if isinstance(data, dict) and ("dirs" in data or "files" in data):
            data = [*({"type": "dir", **d} if isinstance(d, dict) else d for d in _rows(data.get("dirs"))),
                    *({"type": "file", **f} if isinstance(f, dict) else f for f in _rows(data.get("files")))]
        out = []
        for e in _rows(data):
            # An entry we skip would look like a file that is not there, so an odd one stops the run.
            if not isinstance(e, dict) or not e.get("file") or not e.get("type") or "/" in str(e["file"]):
                raise self._client().odd_answer("a folder's list of files")
            name, kind, mode = str(e["file"]), str(e["type"]), str(e.get("nicemode") or "")
            if name in (".", "..") or kind not in ("file", "dir", "link"):
                continue
            if not name.isprintable() and (clean := name.encode("utf-8", "replace").decode()) != name:
                name, kind = clean, "link"  # we cannot send this name back: like a link, it is named and never touched
            size = _number(e.get("size"))
            out.append(Entry(name, kind, -1 if size is None else size,
                             mode.zfill(4) if re.fullmatch(r"[0-7]{3,4}", mode) else ""))
        return out

    async def _contents(self, folder: str, name: str) -> list[bytes]:
        """What the file may hold, byte for byte. JSON carries text only, so cPanel's documentation says to ask for the
        bytes as ISO-8859-1; depending on its version the answer is encoded once or twice. Usually both are the same."""
        data = await self._about(name, self._uapi("Fileman/get_file_content", dir=folder, file=name,
                                                  from_charset="ISO-8859-1", to_charset="UTF-8", again=True))
        content = data.get("content") if isinstance(data, dict) else None
        try:
            once = str("" if content is None else content).encode("latin-1")
        except UnicodeEncodeError:
            return []
        try:
            return [once, once.decode("utf-8").encode("latin-1")]
        except UnicodeError:
            return [once]

    @staticmethod
    async def _about(name: str, call):
        """Name the file when cPanel refuses something about it."""
        try:
            return await call
        except AdapterError as exc:
            if exc.code != "panel_refused":
                raise
            raise AdapterError(exc.code, f"{exc.message} The file is {shown(name)}.") from None

    async def _read(self, folder: str, entry: Entry | None) -> bytes:
        name = entry.name
        for left in (1, 0):
            if entry is not None and entry.kind == "file":
                for found in await self._contents(folder, name):
                    if len(found) == entry.size:
                        return found
            if left:  # somebody may just have saved it: look once more
                entry = next((e for e in await self._list(folder) if e.name == name), None)
        raise AdapterError("file_unreadable", f"We could not read {shown(name)} exactly as it is on the server. It may "
                                              "have changed while we read it. Please try again.")

    async def _upload(self, folder: str, name: str, data: bytes, mode: str = "") -> None:
        request = httpx.Request("POST", "https://panel.invalid/", files={"file-0": (name, data, "application/octet-stream")},
                                data={"dir": folder, "overwrite": "1", "permissions": mode or "0644"})
        await self._about(name, self._uapi("Fileman/upload_files", content=request.read(),
                                           content_type=request.headers["content-type"]))
        if data not in await self._contents(folder, name):
            raise AdapterError("write_failed", f"{shown(name)} did not arrive on the server as we sent it.")

    async def _remove(self, folder: str, name: str) -> bool:
        """Delete a file that Patchwarden added. False when that is not possible, and the file is only empty now.

        UAPI has a call for it only since cPanel 136. Before, API 2 has Fileman::fileop, which docs.cpanel.net says a
        token may call ("API tokens run UAPI functions and cPanel API 2 functions"). Its documentation speaks only of
        links ("Remove a symlink"), so the folder's list decides whether the file is gone."""

        async def entry() -> Entry | None:
            return next((e for e in await self._list(folder) if e.name == name), None)

        for left in (1, 0):
            try:
                await self._uapi("Fileman/delete_file", path=f"{folder}/{name}")
                return True
            except AdapterError as exc:
                there = await entry()
                if there is not None and there.kind == "file" and exc.code in _NOT_THERE:
                    await self._unlink(f"{folder}/{name}")
                    there = await entry()
                if there is None:
                    return True
                if there.kind != "file":
                    return False
                if left:
                    await pause(1)
        if there.size:
            await self._upload(folder, name, b"", there.mode)
        return False

    async def _unlink(self, path: str) -> None:
        """Try API 2's way to delete one file. The caller looks whether it worked."""
        home = (await self._site()).home
        relative = _below(path, home)
        # The parameter is a list with commas, and cPanel may decode it. So only names that mean the same either way.
        if not _inside(path, home) or not re.fullmatch(r"[\w ./-]+", relative):
            return
        try:
            await self._client().call("GET", "/json-api/cpanel", params={
                "cpanel_jsonapi_user": self._user, "cpanel_jsonapi_apiversion": "2", "cpanel_jsonapi_module": "Fileman",
                "cpanel_jsonapi_func": "fileop", "op": "unlink", "sourcefiles": relative, "doubledecode": "0"})
        except AdapterError:
            pass

    @staticmethod
    async def _all(work: Iterable) -> list:
        """Run the coroutines a few at a time. The first error stops the rest."""
        gate = asyncio.Semaphore(AT_ONCE)

        async def one(coro):
            async with gate:
                return await coro

        work = list(work)
        tasks = [asyncio.ensure_future(one(c)) for c in work]
        try:
            return await asyncio.gather(*tasks)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for c in work:
                c.close()  # one that never started

    def _folders(self, vhosts: list[VHost], site: VHost) -> set[str]:
        """The folders of other websites inside this one, relative to it. A staging copy of public_html has old copies
        of the websites in it, and production has the live ones. So a folder counts for both, whichever has a website
        there."""
        out = set()
        for v in vhosts:
            if v.root == "/":
                raise self._no_folder(v)
            out |= {_below(v.root, root) for root in (site.root, self._twin)
                    if root and v.root != root and _inside(v.root, root)}
        return out

    async def read_code(self) -> dict[str, str]:
        try:
            async with asyncio.timeout(READ_SECONDS), self._client().session():
                return await self._read_code()
        except TimeoutError:
            raise AdapterError("too_slow", "Reading this site's code through cPanel took too long, so we "
                                           "stopped.") from None

    async def _read_code(self) -> Codebase:
        vhosts, site = await self._sites()
        others = self._folders(vhosts, site)
        found: list[tuple[str, str, Entry]] = []
        left_out: list[str] = []
        seen, total = 0, 0

        async def look(folder: str) -> list[str]:
            """Notes the code in one folder, and returns the folders in it."""
            nonlocal seen, total
            below = []
            for e in await self._list(folder):
                path = f"{folder}/{e.name}"
                rel = _below(path, site.root)
                code = is_code(rel) or rel == "composer.lock"
                if rel in others or _PROBE_NAME.fullmatch(e.name) or (e.kind != "file" and _GENERATED.search(rel)):
                    continue
                if e.kind == "link":  # it may lead to another site, or in a circle
                    if code:
                        left_out.append(rel)
                    elif await self._is_folder(path):
                        left_out.append(rel + "/")
                elif e.kind == "dir":
                    below.append(path)
                elif code and e.size > MAX_FILE:
                    left_out.append(rel)
                elif code:
                    found.append((rel, folder, e))
                    total += max(e.size, 0)
            seen += len(below)
            if seen > MAX_FOLDERS or len(found) > MAX_FILES or total > MAX_TOTAL:
                raise AdapterError("too_many_files", "This site has more code or folders than we can read through "
                                                     "cPanel.")
            return below

        folders = [site.root]
        while folders:
            folders = [f for below in await self._all([look(f) for f in folders]) for f in below]
        data = await self._all([self._read(folder, e) for _, folder, e in found])
        code: dict[str, str] = {}

        def convert() -> None:
            for (rel, _, _), d in zip(found, data):
                text = to_text(d)
                if _RAW_CHARS.search(text) and to_bytes(text) != d:  # it already has characters that to_text() uses
                    left_out.append(rel)
                else:
                    code[rel] = text

        await asyncio.to_thread(convert)
        return Codebase(code, left_out, await self._part_of_an_application(site))

    async def _is_folder(self, link: str) -> bool:
        try:
            await self._list(link)
        except AdapterError as exc:
            if exc.code == "panel_refused":
                return False
            raise
        return True

    async def _part_of_an_application(self, site: VHost) -> bool:
        """Laravel, Symfony and others: only one folder is open to the web, and most code is next to it."""
        above, name = posixpath.split(site.root)
        if name.lower() not in _WEB_FOLDER:
            return False
        try:
            return any(e.name in _APPLICATION for e in await self._list(above))
        except AdapterError as exc:
            if exc.code == "panel_refused":
                return False
            raise

    async def read_file(self, path: str) -> str | None:
        async with self._client().session():
            root = (await self._site()).root
            entry = next((e for e in await self._list(root) if e.name == path), None)
            if entry is None or entry.kind != "file" or entry.size > MAX_FILE:
                return None
            return to_text(await self._read(root, entry))

    async def _listed(self, vhosts: list[VHost], site: VHost, paths: Iterable[str]) -> dict[str, Entry | None]:
        """The current entry of each path, None for a file that does not exist. An error when a path is not this site's
        own: in the folder of another website, or behind a symbolic link."""
        paths, others = [_safe_path(p) for p in paths], self._folders(vhosts, site)
        for path in paths:
            if any(_inside(path, folder) for folder in others):
                raise AdapterError("other_site", f"{shown(path)} is in the folder of another website, so we stopped.")
        known: dict[str, dict[str, Entry]] = {"": {e.name: e for e in await self._list(site.root)}}

        async def entry(path: str, kind: str) -> Entry | None:
            folder, name = posixpath.split(path)
            if folder not in known:
                there = await entry(folder, "dir")
                known[folder] = {e.name: e for e in await self._list(f"{site.root}/{folder}")} if there else {}
            e = known[folder].get(name)
            if e is not None and e.kind == "link":
                raise AdapterError("linked_file", f"{shown(path)} is a link to another place on the server. What it "
                                                  "leads to may belong to other sites too, so we stopped.")
            if e is not None and e.kind != kind:
                raise AdapterError("invalid_path", f"{shown(path)} is a {'folder' if e.kind == 'dir' else 'file'} on "
                                                   "the server, so we stopped.")
            return e

        return {path: await entry(path, "file") for path in paths}

    async def write_files(self, files: dict[str, str]) -> None:
        await self._write({path: to_bytes(text) for path, text in files.items()})

    async def _write(self, files: Mapping[str, bytes]) -> None:
        if not files:
            return
        async with self._client().session():
            vhosts, site = await self._sites()
            now = await self._listed(vhosts, site, files)
            await self._all([self._upload(posixpath.dirname(f"{site.root}/{path}"), posixpath.basename(path), data,
                                          now[path].mode if now[path] else "") for path, data in files.items()])

    # --- the account's full backup ---

    async def _backups(self, site: VHost) -> dict[str, tuple[int, str]]:
        """The account's backup files: name -> (size, status). The status is "" where this cPanel cannot tell it."""
        try:
            data = await self._uapi("BackupInfo/list", again=True)
        except AdapterError as exc:
            if exc.code not in _NOT_THERE:
                raise
            return {e.name: (max(e.size, 0), "") for e in await self._list(site.home)
                    if e.kind == "file" and _BACKUP_NAME.fullmatch(e.name) and e.name.endswith(f"_{self._user}.tar.gz")}
        return {str(b["name"]): (_number(b.get("sizeBytes")) or 0, str(b.get("status") or "unknown"))
                for b in _rows(data) if isinstance(b, dict) and _BACKUP_NAME.fullmatch(str(b.get("name")))}

    async def _progress(self) -> dict:
        try:
            data = await self._uapi("BackupInfo/progress", again=True)
        except AdapterError as exc:
            if exc.code not in _NOT_THERE:
                raise
            data = None
        return data if isinstance(data, dict) else {}

    async def _account_backup(self, site: VHost) -> tuple[str, int, bool]:
        """(name, size, whether cPanel confirmed that it is complete)"""
        before, earlier = await self._backups(site), await self._progress()
        if earlier.get("state") == "inprogress":
            raise AdapterError("backup_failed", "cPanel is already making a full backup of this account. Try again "
                                                "when that has finished.")
        self.backup_tried = True
        try:
            await self._uapi("Backup/fullbackup_to_homedir", homedir="include")
        except AdapterError:
            if self._client().unclear:
                self.notes["backup"] = ("cPanel did not answer, so a backup file (backup-….tar.gz) may have been left "
                                        "in the account's home folder, or cPanel may still be making it. Delete it "
                                        "there if you do not need it.")
            raise
        self.notes["backup"] = ("cPanel started a full backup in the account's home folder. Look there for what is "
                                "left of it.")
        last, same, hook = None, 0, False
        deadline = time.monotonic() + BACKUP_SECONDS
        while time.monotonic() < deadline:
            await asyncio.sleep(BACKUP_POLL)
            run = await self._progress()
            if earlier.get("state", "none") != "none" and run.get("startedAtEpoch") == earlier.get("startedAtEpoch"):
                run = {}  # still about an old run: "complete" or "timeout" stays until a new one starts
            hook = hook or run.get("stateSource") == "hook"
            new = {n: b for n, b in (await self._backups(site)).items() if n not in before}
            name, (size, status) = max(new.items(), default=("", (0, "")))
            if name:
                self.notes["backup"] = (f"The full backup from this attempt, {name} ({_megabytes(size)}), is still in "
                                        "the account's home folder. Delete it there if you do not need it.")
            if "timeout" in (run.get("state"), status) or (hook and run.get("state") == "none"):
                raise AdapterError("backup_failed", "cPanel's full backup got stuck or broke off. Check the free disk "
                                                    "space of the account.")
            if not size:
                continue
            if run.get("state") == "complete" and status == "ready":
                return name, size, True
            quiet = run.get("state") != "inprogress" and not hook and status in ("ready", "")
            same = same + 1 if quiet and last == (name, size) else 0
            last = (name, size)
            if same >= BACKUP_SAME:
                return name, size, False
        raise AdapterError("backup_failed", "cPanel did not finish the full backup in time. Check the free disk space of the "
                                            "account.")

    # --- what a rollback needs ---

    async def create_backup(self, changing: Changing = ()) -> BackupData:
        self.backup_tried = False
        vhosts, site = await self._sites()
        self._refuse_if_followed(site, vhosts)  # better now than halfway through the change
        paths = list(changing)
        await self._listed(vhosts, site, paths)  # before the long backup: all of them are this site's own files
        name, size, complete = await self._account_backup(site)
        async with self._client().session():
            now = await self._listed(vhosts, site, paths)

            async def saved(path: str) -> str | None:
                if now[path] is None:
                    return None
                return base64.b64encode(await self._read(posixpath.dirname(f"{site.root}/{path}"), now[path])).decode()

            files = dict(zip(paths, await self._all([saved(p) for p in paths])))
        texts = changing if isinstance(changing, Mapping) else {}
        state = {"format": FORMAT, "site": site.name, "root": site.root, "package": site.package, "files": files,
                 "follows": site.follows if site.follows != site.name else "", "default": site.default,
                 "deployed": {p: _sha(to_bytes(t)) for p, t in texts.items()},
                 "account_backup": {"name": name, "size": size, "complete": complete}}
        archive = gzip.compress(json.dumps(state, sort_keys=True).encode())
        return BackupData(archive, _sha(archive))

    def _state(self, archive: bytes) -> dict:
        try:
            state = json.loads(gzip.decompress(archive))
            if state["format"] == FORMAT and line_of_package(state["package"]) and state["account_backup"]["name"]:
                state["files"] = {_safe_path(p): None if b is None else base64.b64decode(b, validate=True)
                                  for p, b in state["files"].items()}
                return state
        except (ValueError, TypeError, KeyError, AttributeError, OSError, EOFError, RecursionError, zlib.error,
                AdapterError):
            pass
        raise AdapterError("backup_unreadable", "The saved state of this site could not be read back.")

    async def verify_restore(self, archive: bytes) -> RestoreCheck:
        try:
            state = self._state(archive)
        except AdapterError as exc:
            return RestoreCheck(False, exc.message)
        site, kept = await self._site(), state["account_backup"]
        size, status = (await self._backups(site)).get(kept["name"], (0, "gone"))
        if size != kept["size"] or status not in ("ready", ""):
            return RestoreCheck(False, "The full backup is no longer in the account as cPanel made it.")
        if site.name != state["site"] or state["package"] not in await self._packages():
            return RestoreCheck(False, "The PHP version this site had before is no longer offered, so we could not switch "
                                       "back to it.")
        what = f"{kept['name']} ({_megabytes(size)})"
        done = (f"cPanel finished the full backup {what}." if kept.get("complete", True) else
                f"The full backup {what} has stopped growing, but this cPanel version cannot confirm that it is "
                "complete.")
        return RestoreCheck(True, f"{done} It stays in the account until you delete it, and cPanel's API does not let "
                                  "us test it. To undo this change we keep the earlier contents of the "
                                  f"{len(state['files'])} file(s) it touches, read back without errors, and the PHP "
                                  "version.")

    # --- rollback ---

    async def _restorable(self, state: dict) -> tuple[list[VHost], VHost]:
        vhosts, site = await self._sites()
        if site.name != state["site"]:
            raise AdapterError("restore_failed", "The backup is from another site.")
        if site.root != state.get("root", site.root):
            raise AdapterError("restore_failed", f"The site is in the folder {shown(site.root)} now. The files to put "
                                                 f"back belong in {shown(state['root'])}.")
        return vhosts, site

    async def check_rollback(self, archive: bytes, *, find_edits: bool = False) -> dict[str, str]:
        state = self._state(archive)
        async with self._client().session():
            vhosts, site = await self._restorable(state)
            if site.package != state["package"] and state["package"] not in await self._packages():
                raise AdapterError("old_php_gone", f"PHP {line_of_package(state['package'])} ({state['package']}), "
                                                   "which this site had before, is no longer installed on this "
                                                   "server.")
            now = await self._listed(vhosts, site, state["files"])
            deployed = state.get("deployed") or {}

            async def edited(path: str) -> str | None:
                """What the file holds now, as a hash, when it is neither as before nor as deployed."""
                before, entry = state["files"][path], now[path]
                if entry is None:
                    return None if before is None else ""
                if before is None and entry.size == 0:  # an added file that we could only empty
                    return None
                data = await self._read(posixpath.dirname(f"{site.root}/{path}"), entry)
                return None if data == before or _sha(data) == deployed[path] else _sha(data)

            paths = [p for p in state["files"] if find_edits and p in deployed]
            seen = zip(paths, await self._all([edited(p) for p in paths]))
            return {p: contents for p, contents in seen if contents is not None}

    async def restore_backup(self, archive: bytes) -> None:
        """The saved files and the exact PHP package. Sent also when cPanel already says so: an earlier call that got no
        answer may still be under way."""
        state = self._state(archive)
        async with self._client().session():
            vhosts, site = await self._restorable(state)
            await self._write({p: d for p, d in state["files"].items() if d is not None})
            added = [p for p, d in state["files"].items() if d is None]
            there = await self._listed(vhosts, site, added)
            added = [p for p in added if there[p] is not None]
            gone = await self._all([self._remove(*posixpath.split(f"{site.root}/{p}")) for p in added])
            self._say_what_is_left([p for p, deleted in zip(added, gone) if not deleted])
            if site.package != state["package"] or state["package"] in await self._packages():
                await self._use(site, state["package"])
            line = line_of_package(state["package"])
            if state.get("default") or state.get("follows"):
                self.notes["follows"] = (
                    "Before, the site took its PHP version from "
                    f"{state.get('follows') or 'the default of the server'}. cPanel documents no way for us to set "
                    f"that again, so the site now has its own setting, PHP {line}.")
            if names := self._followers(site, vhosts):
                self.notes["followers"] = (f"These sites take their PHP version from {site.name}, so they changed too: "
                                           f"{names}.")

    def _say_what_is_left(self, emptied: list[str]) -> None:
        self._emptied = emptied
        self.notes.pop("emptied", None)
        if emptied:
            self.notes["emptied"] = ("This cPanel did not let us delete these files that the change had added, so "
                                     f"they are still there, but empty: {name_some(emptied)}.")

    async def _is_back(self, state: dict) -> bool:
        vhosts, site = await self._sites()
        if site.package != state["package"]:
            return False
        now = await self._listed(vhosts, site, state["files"])

        async def same(path: str) -> bool:
            before, entry = state["files"][path], now[path]
            if entry is None or not entry.size:
                return before == (None if entry is None else b"") or (before is None and entry.size == 0)
            folder = posixpath.dirname(f"{site.root}/{path}")
            return before is not None and before in await self._contents(folder, entry.name)

        return all(await self._all([same(p) for p in state["files"]]))

    async def roll_back(self, archive: bytes, version: str, *, unclear: bool = False) -> Restored:
        done = replace(await super().roll_back(archive, version, unclear=unclear), left=self._emptied)
        try:
            await self.clean_up()
        except AdapterError:
            self.notes["test page"] = ("We could not check whether a test page of ours (patchwarden-….php) is still "
                                       "on the site.")
        return done

    # --- staging ---

    async def create_staging(self) -> tuple[str, HostingAdapter]:
        name = f"staging.{self.domain.removeprefix('www.')}"
        raise AdapterUnavailable(
            "staging_needed",
            f"Please make a staging copy first: in cPanel, clone the site to {name} with your host's staging tool (WP Toolkit "
            "for WordPress, for example), with its own copy of the database. Then run the staging tests again. A cPanel "
            "token cannot copy a database safely, so Patchwarden does not do this step.")

    async def open_staging(self) -> tuple[str, HostingAdapter] | None:
        vhosts, site = await self._sites()
        name = f"staging.{self.domain.removeprefix('www.')}"
        copy = await self._find(vhosts, name)
        if copy is None:
            return None
        if _inside(site.root, copy.root):
            raise AdapterError("staging_not_separate", f"{name} uses the same folder as {self.domain}, so changes "
                                                       "there would change the real site. Give the staging copy its "
                                                       "own folder.")
        staging = CpanelAdapter(name, self._token, panel_url=self._url, panel_user=self._user)
        self._twin, staging._twin = copy.root, site.root
        return name, staging
