"""Plesk, through its REST and XML APIs with an owner-created API key.

Used, all documented by Plesk:
- XML API `site/get`: the site's subscription and PHP handler (KEY header);
- REST command gateway `/api/v2/cli/<command>/call`: `php_handler --list` (the exact release behind each handler),
  `site --update -php_handler_id` (the switch) and `pleskbackup --domains-id` (the subscription's full backup).

What Plesk does not offer, and so is refused here rather than pretended:
- reading or writing a site's files. Migration's staging and promotion steps need that, so they do not run on Plesk;
- testing a backup. Plesk can export one, but only to a folder on the server, to another server or cloud storage, or as
  text inside an API answer, which a large backup does not survive. So the backup stays in Plesk, where the owner can
  restore it. The only thing Patchwarden changes on Plesk is the PHP handler, so a rollback sets the old one again.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from xml.sax.saxutils import escape

from ..scanner.versions import parse_version
from .adapters import AdapterError, AdapterUnavailable, BackupData, Changing, HostingAdapter, RestoreCheck
from .panel import PanelAdapter, PanelClient, check_token, shown

BACKUP_SECONDS = 2 * 60 * 60.0  # pleskbackup answers when it has finished
FORMAT = "patchwarden-plesk-1"
MAX_XML = 1024 * 1024
_TOKEN_REFUSED = {"1001", "1006", "11003"}  # login failed, no permission, unknown key. Other errors may pass
_HANDLER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


@dataclass(frozen=True)
class Handler:
    id: str
    release: str  # 8.4.27
    type: str  # fpm, fastcgi, cgi
    enabled: bool


@dataclass(frozen=True)
class PleskSite:
    name: str
    subscription_id: str
    handler_id: str


def _number_free(handler_id: str) -> str:
    """plesk-php84-fpm-dedicated -> plesk-php*-fpm-dedicated: the same kind of handler for any PHP."""
    return re.sub(r"\d+", "*", handler_id)


class _Plain(ET.TreeBuilder):
    """Refuses a document type, where XML hides its tricks. The parser finds it in every encoding."""

    def doctype(self, name, pubid, system):
        raise ValueError("document type")


def parse_xml(body: bytes) -> ET.Element:
    parser = ET.XMLParser(target=_Plain())
    for start in range(0, len(body), 256):  # small pieces: an error stops the parser only after the current one
        parser.feed(body[start:start + 256])
    return parser.close()


class PleskAdapter(PanelAdapter):
    display_name = "Plesk"
    backup_plan = ("Have Plesk make a full backup of the subscription of {site}. It stays in Plesk, where you can restore "
                   "it. If the backup fails, stop: nothing is changed.")
    rollback_plan = ("If any check fails: switch back to PHP {old} automatically. The PHP setting is all that changes, so "
                     "nothing else has to be put back.")
    restart_done = "Plesk applied the new PHP setting."
    rollback_done = "The site's earlier PHP setting is back: PHP {old}."

    def __init__(self, domain: str, token: str, *, panel_url: str | None = None, panel_user: str | None = None):
        self.domain = domain
        self._token = token
        self._url = panel_url
        self._panel: PanelClient | None = None

    def __repr__(self) -> str:
        return f"<PleskAdapter domain={self.domain}>"

    # --- calls ---

    def _client(self) -> PanelClient:
        if self._panel is None:
            if not self._url:
                raise AdapterUnavailable("panel_address_needed", "We need the address of your Plesk to use this token. Save "
                                                                 "the token again together with the panel address.")
            token = check_token(self.display_name, self._token)
            self._panel = PanelClient(self.display_name, self._url, {"X-API-Key": token})
        return self._panel

    async def _cli(self, command: str, *params: str, seconds: float = 120.0, again: bool = False) -> str:
        panel = self._client()
        reply = await panel.call("POST", f"/api/v2/cli/{command}/call", content=json.dumps({"params": params}).encode(),
                                 content_type="application/json", seconds=seconds, again=again)
        data = reply.json()
        if reply.status == 404 or not isinstance(data, dict) or (reply.status < 400 and "code" not in data):
            raise panel.not_a_panel()
        if reply.status >= 400 or data["code"] != 0:
            why = shown(data.get("stderr") or data.get("message") or data.get("stdout") or "no reason given", self._token)
            raise AdapterError("panel_refused", f"Plesk did not do that ({command}): {why}.")
        return str(data.get("stdout") or "")

    async def _site(self) -> PleskSite:
        """The answer holds the FTP password too (Plesk always sends it), so only the needed fields leave here."""
        panel = self._client()
        names = list(dict.fromkeys([self.domain, self.domain.removeprefix("www.")]))
        for name in names:
            packet = ("<packet><site><get><filter><name>" + escape(name) + "</name></filter>"
                      "<dataset><gen_info/><hosting/></dataset></get></site></packet>")
            reply = await panel.call("POST", "/enterprise/control/agent.php", content=packet.encode(), again=True,
                                     content_type="text/xml", headers={"KEY": self._token, "Accept": "text/xml"},
                                     max_bytes=MAX_XML)
            try:
                root = parse_xml(reply.body)
            except (ET.ParseError, ValueError, LookupError):  # LookupError: an encoding nobody knows
                raise panel.not_a_panel() from None
            if root.tag != "packet":
                raise panel.not_a_panel()
            system = root.find("system")
            if system is not None and system.findtext("status") == "error":
                why = shown(system.findtext("errtext") or "no reason given", self._token)
                if system.findtext("errcode") in _TOKEN_REFUSED:
                    raise AdapterError("auth_failed", f"Plesk refused the API key: {why}.")
                raise AdapterError("panel_refused", f"Plesk did not tell us about {name}: {why}.")
            result = root.find("site/get/result")
            if result is None or result.findtext("status") != "ok":
                continue
            values = {p.findtext("name"): p.findtext("value") for p in result.iterfind("data/hosting/vrt_hst/property")}
            handler = values.get("php_handler_id") or ""
            subscription = result.findtext("data/gen_info/webspace-id") or ""
            if values.get("php") == "false" or not _HANDLER_ID.fullmatch(handler) or not subscription.isdecimal():
                raise AdapterError("version_unreadable", f"Plesk does not say which PHP {name} uses. Check that PHP is "
                                                         "turned on in the site's hosting settings.")
            return PleskSite(name, subscription, handler)
        raise AdapterError("site_not_on_panel", f"This Plesk key does not give access to {self.domain}. Check that the "
                                                "site is in this Plesk, and that the key belongs to its owner.")

    async def _handlers(self) -> list[Handler]:
        try:
            listed = json.loads(await self._cli("php_handler", "--list", "-json", "true", again=True))
            out = [Handler(str(h["id"]), str(h.get("fullVersion") or h.get("version") or ""), str(h.get("type") or ""),
                           str(h.get("status")).lower() == "enabled")
                   for h in listed]
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            raise AdapterError("version_unreadable", "Plesk's list of PHP versions was not in a form we know.") from None
        return [h for h in out if _HANDLER_ID.fullmatch(h.id) and parse_version(h.release)]

    async def _now(self) -> tuple[PleskSite, Handler, list[Handler]]:
        async with self._client().session():
            site = await self._site()
            handlers = await self._handlers()
        current = next((h for h in handlers if h.id == site.handler_id), None)
        if current is None:
            raise AdapterError("version_unreadable", f"Plesk does not list the PHP setting that {site.name} uses.")
        return site, current, handlers

    @staticmethod
    def _like(current: Handler, handlers: list[Handler]) -> list[Handler]:
        """The enabled handlers that run PHP the way the site does now (FPM stays FPM), the closest kind first."""
        same = [h for h in handlers if h.enabled and h.type == current.type]
        return sorted(same, key=lambda h: (h.id != current.id, _number_free(h.id) != _number_free(current.id), h.id))

    # --- the interface ---

    async def php_version(self) -> str:
        return (await self._now())[1].release

    async def available_versions(self) -> list[str]:
        _, current, handlers = await self._now()
        return sorted({h.release for h in self._like(current, handlers)}, key=lambda r: parse_version(r).order)

    async def create_backup(self, changing: Changing = ()) -> BackupData:
        self.backup_tried = False
        if changing:
            self._no_files()
        site, current, _ = await self._now()
        commands = (await self._client().call("GET", "/api/v2/cli/commands", again=True)).json()
        if not isinstance(commands, list) or not {"pleskbackup", "site"} <= {str(c) for c in commands}:
            raise AdapterError("backup_failed", "This Plesk does not let the API key make backups and change PHP. Ask your "
                                                "host for a key that may.")
        self.backup_tried = True
        try:
            await self._cli("pleskbackup", "--domains-id", site.subscription_id, "-prefix", "patchwarden",
                            "-description", f"Before Patchwarden changes PHP for {site.name}", seconds=BACKUP_SECONDS)
        except AdapterError:
            if self._client().unclear:
                self.notes["backup"] = ("Plesk did not answer, so a backup file may have been left in the account, or "
                                        "Plesk may still be making it. Its name starts with "
                                        "\"patchwarden\" in Plesk's Backup Manager. Delete it there if you do not "
                                        "need it.")
            raise
        self.notes["backup"] = ("The full backup from this attempt is still in Plesk's Backup Manager. Its name "
                                "starts with \"patchwarden\". Delete it there if you do not need it.")
        state = {"format": FORMAT, "site": site.name, "subscription_id": site.subscription_id, "handler_id": current.id,
                 "php_version": current.release}
        archive = json.dumps(state, sort_keys=True).encode()
        return BackupData(archive, hashlib.sha256(archive).hexdigest())

    def _state(self, archive: bytes) -> dict:
        try:
            state = json.loads(archive)
            known = state["format"] == FORMAT and isinstance(state["site"], str)
            if known and _HANDLER_ID.fullmatch(state["handler_id"]):
                return state
        except (ValueError, TypeError, KeyError, RecursionError):
            pass
        raise AdapterError("backup_unreadable", "The saved state of this site could not be read back.")

    async def verify_restore(self, archive: bytes) -> RestoreCheck:
        try:
            state = self._state(archive)
        except AdapterError as exc:
            return RestoreCheck(False, exc.message)
        site, _, handlers = await self._now()
        if site.name != state["site"] or not any(h.id == state["handler_id"] and h.enabled for h in handlers):
            return RestoreCheck(False, f"PHP {state['php_version']} is no longer offered for this site, so we could not "
                                       "switch back to it.")
        return RestoreCheck(True, "Plesk reports that the subscription's full backup is finished. It is in Plesk's Backup "
                                  "Manager, and Plesk's API does not let us test it. To undo this change only the PHP "
                                  f"setting is needed, and PHP {state['php_version']} is still there to switch back to.")

    async def _use(self, site: PleskSite, handler_id: str) -> None:
        await self._cli("site", "--update", site.name, "-php_handler_id", handler_id)
        if (await self._site()).handler_id != handler_id:
            raise AdapterError("switch_failed", "Plesk accepted the PHP version, but the site's setting did not "
                                                "change.")

    async def set_php_version(self, version: str) -> None:
        site, current, handlers = await self._now()
        if current.release == version:
            return
        wanted = [h for h in self._like(current, handlers) if h.release == version]
        if not wanted:
            raise AdapterError("version_unavailable", f"PHP {version} is not available for this site in Plesk.")
        await self._use(site, wanted[0].id)

    async def restart_php(self) -> None:
        """Nothing to call: Plesk rebuilds the site's PHP configuration when the handler changes."""

    # --- rollback: the saved handler, whatever release Plesk has put behind it meanwhile ---

    async def _restorable(self, state: dict) -> PleskSite:
        async with self._client().session():
            site = await self._site()
            handlers = await self._handlers()
        if (site.name, site.subscription_id) != (state["site"], state.get("subscription_id", site.subscription_id)):
            raise AdapterError("restore_failed", "The saved state is from another site or another Plesk.")
        if not any(h.id == state["handler_id"] and (h.enabled or h.id == site.handler_id) for h in handlers):
            raise AdapterError("old_php_gone", f"The PHP setting this site had before (PHP {state.get('php_version')}) "
                                               "is no longer in Plesk.")
        return site

    async def check_rollback(self, archive: bytes, *, find_edits: bool = False) -> dict[str, str]:
        await self._restorable(self._state(archive))
        return {}

    async def restore_backup(self, archive: bytes) -> None:
        state = self._state(archive)
        # Also when Plesk already says so: an earlier switch that got no answer may still be under way.
        await self._use(await self._restorable(state), state["handler_id"])

    async def _is_back(self, state: dict) -> bool:
        return (await self._site()).handler_id == state["handler_id"]

    def _no_files(self):
        raise AdapterUnavailable(
            "files_unavailable",
            "Plesk's API gives no access to a site's files, so Patchwarden cannot do this step on Plesk. You can upload a "
            "zip of the site's code to get the breakage report and the plan, and make the move by hand.")

    async def read_code(self) -> dict[str, str]:
        self._no_files()

    async def create_staging(self) -> tuple[str, HostingAdapter]:
        self._no_files()

    async def open_staging(self) -> tuple[str, HostingAdapter] | None:
        self._no_files()

    async def write_files(self, files: dict[str, str]) -> None:
        self._no_files()
