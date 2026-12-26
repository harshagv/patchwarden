"""How the Patch agent talks to a site: one interface, one adapter per access method.

Every adapter authenticates with an owner-created API token or key, never a
password. Adapter errors carry a `message` that is safe to show the owner and
never includes the token.

The real adapters are cpanel.py and plesk.py; panels.py lists them by access method.
The Patchwarden server agent is still a stub: it refuses to run rather than
pretend. A panel that cannot do a step safely refuses that step the same way.
The fake adapter in src/patchwarden/fakes.py implements the same interface for
tests and `make dev`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from ..models import AccessMethod, CredentialKind
from ..scanner.versions import parse_version


class AdapterError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(code)
        self.code = code
        self.message = message


class AdapterUnavailable(AdapterError):
    pass


# Trouble that may be over a minute later. A refused token or an unreadable backup, for example, stays as it is.
MAY_PASS = frozenset({"panel_timeout", "panel_unreachable", "panel_dns_failed", "panel_error", "panel_refused",
                      "not_a_panel", "odd_answer", "write_failed", "file_unreadable", "switch_failed",
                      "version_unreadable"})

# What a run is about to write: path -> text, or only the paths.
Changing = Mapping[str, str] | Iterable[str]


@dataclass(frozen=True)
class BackupData:
    """A full backup handed over by the host. Patchwarden encrypts and stores it (see backups.py)."""

    archive: bytes  # what restore_backup() needs: the host's own archive, or a panel's saved state (see cpanel.py)
    checksum: str  # SHA-256 hex computed for the archive before it is handed over


@dataclass(frozen=True)
class RestoreCheck:
    ok: bool
    detail: str


@dataclass(frozen=True)
class Restored:
    version: str  # what the host now says
    ok: bool  # the site has its earlier PHP again
    left: list[str] = field(default_factory=list)  # added files that could only be emptied


class HostingAdapter(ABC):
    """What every access method must provide. All calls are async and may raise AdapterError."""

    display_name: str
    # False: the owner can only choose a PHP line (8.4) and the host installs its releases (8.4.27). Versions are
    # then lines everywhere, and exact_version() finds out which release a line really is.
    chooses_releases = True
    # What the plan and the report say about these steps. "{old}" is the PHP version before the change.
    backup_plan = ("Make a full backup of {site} (files and database) through {panel}, and prove it can be restored. "
                   "If the backup fails, stop: nothing is changed.")
    rollback_plan = "If any check fails: restore the backup and switch back to PHP {old} automatically."
    restart_done = "PHP workers restarted."
    rollback_done = "Backup restored and PHP switched back to {old}."
    backup_tried = True  # False while create_backup() is still checking whether it may start
    runs = "runs"  # "the site runs PHP 8.4", or "is set to" when the host only tells its setting

    @property
    def notes(self) -> dict[str, str]:
        """Sentences for the owner about what this run leaves behind, by subject. The report ends with them.
        "backup" is only for a run that did not succeed: a good one names its backup anyway."""
        return self.__dict__.setdefault("_notes", {})

    async def clean_up(self) -> None:
        """Remove what an interrupted run may have left on the site."""

    @abstractmethod
    async def php_version(self) -> str:
        """The PHP version the site is running now (read-only)."""

    async def exact_version(self) -> str:
        """The exact release. May change something harmless on the host for a moment, so only for approved runs."""
        return await self.php_version()

    @abstractmethod
    async def available_versions(self) -> list[str]:
        """PHP versions the host can switch this site to (read-only)."""

    @abstractmethod
    async def create_backup(self, changing: Changing = ()) -> BackupData:
        """Full backup: files + database. `changing` is the code this run is about to write. With the texts, a later
        rollback can tell whether somebody else changed those files since."""

    @abstractmethod
    async def verify_restore(self, archive: bytes) -> RestoreCheck:
        """Restore dry-run: prove the (decrypted) archive can be restored, without restoring it."""

    @abstractmethod
    async def set_php_version(self, version: str) -> None:
        """Switch the site's PHP version. Takes effect after restart_php()."""

    @abstractmethod
    async def restart_php(self) -> None:
        """Restart PHP workers (FPM pool / panel restart action)."""

    @abstractmethod
    async def restore_backup(self, archive: bytes) -> None:
        """Undo this run's changes from the (decrypted) archive. roll_back() also switches PHP back."""

    async def check_rollback(self, archive: bytes, *, find_edits: bool = False) -> dict[str, str]:
        """Before a rollback, and without changing anything: an AdapterError if it cannot be done. With `find_edits`,
        returns the files that are neither as this run wrote them nor as they were before it, each with a hash of its
        contents ("" when it is gone)."""
        await self.php_version()  # the access works
        return {}

    async def roll_back(self, archive: bytes, version: str, *, unclear: bool = False) -> Restored:
        """Restore the backup and the earlier PHP. May be repeated. `unclear`: earlier calls may still take effect."""
        await self.restore_backup(archive)
        await self.set_php_version(version)
        await self.restart_php()
        found = await self.php_version()
        return Restored(found, same_version(self, found, version))

    # Migration agent (Phase 4)

    @abstractmethod
    async def read_code(self) -> dict[str, str]:
        """The site's code files, path -> text (read-only)."""

    async def read_file(self, path: str) -> str | None:
        """One file at the top of the site, or None (read-only)."""
        return (await self.read_code()).get(path)

    @abstractmethod
    async def create_staging(self) -> tuple[str, HostingAdapter]:
        """Copy the site (files, database, PHP version) to a staging site. Returns its domain and an adapter for it."""

    @abstractmethod
    async def open_staging(self) -> tuple[str, HostingAdapter] | None:
        """The staging site made earlier by create_staging(), if it still exists."""

    @abstractmethod
    async def write_files(self, files: dict[str, str]) -> None:
        """Write code files (on staging, or on production during a promotion)."""


def same_version(adapter: HostingAdapter, found: str, planned: str) -> bool:
    """Whether the host's answer is the planned version. A host that offers only PHP lines answers with the line."""
    if adapter.chooses_releases or found == planned:
        return found == planned
    a, b = parse_version(found), parse_version(planned)
    return a is not None and b is not None and a.branch == b.branch


# Which stored credential each access method uses.
CREDENTIAL_FOR_METHOD: dict[AccessMethod, CredentialKind] = {
    AccessMethod.cpanel: CredentialKind.cpanel_token,
    AccessMethod.plesk: CredentialKind.plesk_token,
    AccessMethod.plugin: CredentialKind.api_key,
}
METHOD_FOR_CREDENTIAL = {kind: method for method, kind in CREDENTIAL_FOR_METHOD.items()}


class AgentAdapter(HostingAdapter):
    """The Patchwarden server agent, with the dashboard-issued API key. Not built yet: every call refuses."""

    display_name = "Patchwarden agent"

    def __init__(self, domain: str, token: str, *, panel_url: str | None = None, panel_user: str | None = None):
        self.domain = domain
        self._token = token  # never logged

    def __repr__(self) -> str:
        return f"<{type(self).__name__} domain={self.domain}>"

    def _refuse(self):
        raise AdapterUnavailable(
            "adapter_not_connected",
            f"The {self.display_name} connection is not available in this build yet.",
        )

    async def php_version(self) -> str:
        self._refuse()

    async def available_versions(self) -> list[str]:
        self._refuse()

    async def create_backup(self, changing: Changing = ()) -> BackupData:
        self._refuse()

    async def verify_restore(self, archive: bytes) -> RestoreCheck:
        self._refuse()

    async def set_php_version(self, version: str) -> None:
        self._refuse()

    async def restart_php(self) -> None:
        self._refuse()

    async def restore_backup(self, archive: bytes) -> None:
        self._refuse()

    async def read_code(self) -> dict[str, str]:
        self._refuse()

    async def create_staging(self) -> tuple[str, HostingAdapter]:
        self._refuse()

    async def open_staging(self) -> tuple[str, HostingAdapter] | None:
        self._refuse()

    async def write_files(self, files: dict[str, str]) -> None:
        self._refuse()
