"""Patch agent: dry run, owner approval, backup -> before-checks -> switch -> restart -> after-checks.

The order is fixed and no step can be skipped. Nothing changes on a site
without an approval record. If anything fails after the switch, the backup
is restored and the old version put back automatically. A rollback is checked
first, then done, and repeated when the host has trouble that may pass; one that
the owner asks for and that cannot start leaves everything as it was. Every action writes
an audit_log entry; no entry, report or log line ever contains a credential.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session, object_session, sessionmaker
from sqlalchemy.orm.attributes import flag_modified

from ..commerce import billing
from ..config import Settings
from ..errors import AppError
from ..fakes import DemoWorld, FakeHostingAdapter
from ..migration.scanner import name_some
from ..models import (
    AccessMethod,
    AuditLog,
    Backup,
    Credential,
    PatchJob,
    PatchState,
    Platform,
    PluginAction,
    Site,
    User,
)
from ..scanner.fetch import FetchError, SafeFetcher
from ..scanner.service import site_address
from ..scanner.versions import FIXED_VERSIONS, LAST_DEAD_BRANCH, fmt, includes_fix, parse_version
from ..security import access
from ..security.crypto import CredentialVault
from .adapters import (
    CREDENTIAL_FOR_METHOD,
    MAY_PASS,
    AdapterError,
    HostingAdapter,
    RestoreCheck,
    same_version,
)
from .backups import BackupError, BackupStore
from .panel import pause
from .panels import REAL_ADAPTERS

log = logging.getLogger(__name__)

CHECK_LABELS = {"homepage": "Homepage", "login": "Login page", "form": "Checkout / form page"}
APPROVABLE = (PatchState.dry_run, PatchState.awaiting_approval)
ROLLBACK_WAITS = (5, 15, 30)  # before trying a rollback again: 10, 30 and 60 seconds (see panel.pause)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def audit(db: Session, *, user_id: int | None, site_id: int, action: str, **detail: Any) -> None:
    db.add(AuditLog(user_id=user_id, site_id=site_id, action=action, detail=detail))


# --- access -------------------------------------------------------------------

def saved_access(site: Site, method: AccessMethod) -> Credential | None:
    kind = CREDENTIAL_FOR_METHOD.get(method)
    return next((c for c in reversed(site.credentials) if c.kind == kind), None) if kind is not None else None


def build_adapter(site: Site, vault: CredentialVault, world: DemoWorld | None,
                  method: AccessMethod | None = None) -> HostingAdapter:
    """`method`: how an earlier change was made, to undo it the same way. Otherwise the way the site uses now."""
    adapter_cls = REAL_ADAPTERS.get(method or site.access_method)
    cred = saved_access(site, method or site.access_method)
    if cred is None and method is not None:
        raise AppError(409, "access_needed",
                       f"This change was made through {adapter_cls.display_name}, so undoing it needs a "
                       f"{adapter_cls.display_name} token for this site. Add one, then ask for the rollback again.")
    if cred is None:
        raise AppError(409, "no_access",
                       "Add a hosting panel API token (cPanel or Plesk) or the agent API key for this site first.")
    try:
        token = vault.decrypt(cred.encrypted_value)
    except ValueError:
        raise AppError(409, "credential_unreadable",
                       "The saved access token can no longer be read. Please add it again.") from None
    fake_host = world.get(site.domain) if world else None
    if fake_host is not None:
        return FakeHostingAdapter(fake_host, adapter_cls.display_name, token, world)
    return adapter_cls(site.domain, token, panel_url=cred.panel_url, panel_user=cred.panel_user)


def changed_through(job: PatchJob) -> AccessMethod | None:
    """The access method that made this change. None for jobs from before this was recorded."""
    try:
        return AccessMethod(job.report["access_method"])
    except (KeyError, TypeError, ValueError):
        return None


async def release_problem(adapter: HostingAdapter, planned: str) -> tuple[str | None, str | None]:
    """For a host that offers only PHP lines: (the release that the site really runs, what is wrong with it)."""
    if adapter.chooses_releases:
        return None, None
    release = await adapter.exact_version()
    if not same_version(adapter, release, planned):
        return release, (f"the site's pages run on PHP {release} instead of {planned}. A line in .htaccess or another "
                         "PHP selector may decide that")
    if not includes_fix(release):
        return release, f"the site runs PHP {release}, which does not have the PHP2Shell fix"
    return release, None


# --- checks -------------------------------------------------------------------

def check_targets(site: Site) -> list[tuple[str, str]]:
    paths = dict(site.check_paths or {})
    if site.platform == Platform.wordpress:
        paths.setdefault("login", "/wp-login.php")
    targets = [("homepage", "/")]
    targets += [(name, paths[name]) for name in ("login", "form") if paths.get(name)]
    return targets


async def run_checks(fetcher: SafeFetcher, site: Site) -> list[dict]:
    results = []
    address = site_address(site)
    for name, path in check_targets(site):
        entry = {"name": name, "label": CHECK_LABELS[name], "path": path}
        try:
            r = await fetcher.fetch(address + path)
            entry.update(status=r.status_code, ok=r.status_code < 400)
        except FetchError as exc:
            entry.update(status=None, ok=False, detail=exc.message)
        results.append(entry)
    return results


# --- dry run ------------------------------------------------------------------

def _pick_target(current: str, requested: str | None, available: list[str], *, host: str | None = None) -> str:
    """`host`: the name of a panel where the owner can choose only the PHP line, not the release."""
    cur = parse_version(current)
    if host and cur is not None and cur.branch in FIXED_VERSIONS:
        fixed = FIXED_VERSIONS[cur.branch]
        raise AppError(409, "host_updates_php",
                       f"With {host}, your account chooses only the PHP line, and this site is on PHP {fmt(cur.branch)}. The "
                       "hosting company installs the releases for the whole server. Ask them to update PHP "
                       f"{fmt(cur.branch)} to {fmt(fixed)} or newer.")
    if cur is None or (cur.patch is None and not host):
        raise AppError(409, "version_unreadable", "We could not read the exact PHP version from the host.")
    if cur.branch <= LAST_DEAD_BRANCH:
        raise AppError(409, "must_migrate",
                       f"PHP {fmt(cur.branch)} has no official patch. This site needs the Migration agent instead.")
    fixed = FIXED_VERSIONS.get(cur.branch)
    if fixed is None:
        raise AppError(409, "unsupported_version", f"PHP {current} is not in our release table yet.")

    def ok(v: str) -> bool:
        p = parse_version(v)
        return bool(p and p.patch is not None and p.branch == cur.branch
                    and (p.major, p.minor, p.patch) >= fixed and not p.suffix)

    if requested:
        if not ok(requested):
            raise AppError(422, "invalid_target",
                           f"Pick PHP {fmt(fixed)} or a newer {fmt(cur.branch)} release. "
                           "Moving to another PHP line is a migration, not a patch.")
        if requested not in available:
            raise AppError(422, "target_unavailable", f"The host does not offer PHP {requested} for this site.")
        target = requested
    else:
        candidates = [v for v in available if ok(v)]
        if not candidates:
            raise AppError(409, "no_fixed_version",
                           f"The host does not offer PHP {fmt(fixed)} or newer yet. Ask your host to add it.")
        target = max(candidates, key=lambda v: tuple(int(x) for x in v.split(".")))
    if parse_version(target).order <= cur.order:  # a test build (8.4.27RC1) comes before its release
        raise AppError(409, "already_patched", f"This site already runs PHP {current}, which includes the fix.")
    return target


def _plan(site: Site, adapter: HostingAdapter, from_v: str, to_v: str) -> dict:
    checks = [{"name": n, "label": CHECK_LABELS[n], "path": p} for n, p in check_targets(site)]
    check_text = ", ".join(f"{c['label'].lower()} ({c['path']})" for c in checks)
    return {
        "access": adapter.display_name,
        "from_version": from_v,
        "to_version": to_v,
        "checks": checks,
        "steps": [
            adapter.backup_plan.format(site=site.domain, panel=adapter.display_name),
            f"Check that the site works now: {check_text}.",
            f"Switch PHP for {site.domain} from {from_v} to {to_v}.",
            "Restart the PHP workers so the new version is live.",
            f"Check {check_text} again, and confirm that the site {adapter.runs} PHP {to_v}.",
            adapter.rollback_plan.format(old=from_v),
        ],
        "changes_made": "None. This is a dry run: nothing has been changed on the site.",
    }


async def create_dry_run(db: Session, *, site: Site, user: User, to_version: str | None,
                         vault: CredentialVault, world: DemoWorld | None,
                         state: PatchState = PatchState.dry_run, components: list[dict] | None = None,
                         origin: str | None = None) -> PatchJob:
    """A plan that changes nothing. WordPress Guard's "Fix it" creates it as awaiting_approval and may add
    plugin/theme updates that the plugin runs after approval."""
    if other_run(db, site.id):
        raise in_progress()
    adapter = build_adapter(site, vault, world)
    try:
        # Read-only calls: a dry run never changes anything.
        current = await adapter.php_version()
        available = await adapter.available_versions()
    except AdapterError as exc:
        raise AppError(502, exc.code, exc.message) from None
    target = _pick_target(current, to_version, available,
                          host=None if adapter.chooses_releases else adapter.display_name)
    plan = _plan(site, adapter, current, target)
    if components:
        plan["components"] = components
        plan["steps"] = plan["steps"] + [f"After PHP is updated, ask the Patchwarden plugin to update the {c['type']} "
                                         f"{c['slug']} to {c['fixed_in']} or newer." for c in components]
    report = {"plan": plan, "dry_run_at": now_iso(), "steps": []}
    if origin:
        report["origin"] = origin
    job = PatchJob(site_id=site.id, from_version=current, to_version=target, state=state, report=report,
                   requested_by=user.id)
    db.add(job)
    db.flush()
    audit(db, user_id=user.id, site_id=site.id, action="patch.dry_run", patch_job_id=job.id,
          from_version=current, to_version=target, origin=origin)
    db.commit()
    return job


# --- approval and rollback ----------------------------------------------------

def lock_site(db: Session, site_id: int) -> None:
    """Only one request at a time may start a change on a site: everybody who starts one takes this lock first, then
    looks for other runs, and keeps the lock until the new run is committed as running.

    It is an UPDATE that changes nothing. On PostgreSQL that locks the site's row until the end of the transaction, a
    second one waits for it, and (READ COMMITTED) its next SELECT sees what the first one has committed. SQLite has no
    row locks and ignores SELECT ... FOR UPDATE, but an UPDATE takes its one write lock, with the same effect."""
    db.execute(update(Site).where(Site.id == site_id).values(status=Site.status)
               .execution_options(synchronize_session=False))


_WAITS_FOR_PLUGIN = select(PluginAction.id).where(PluginAction.patch_job_id == PatchJob.id,
                                                  PluginAction.state.in_(("queued", "sent"))).exists()


def other_run(db: Session, site_id: int, job_id: int | None = None) -> bool:
    """Whether a run (other than `job_id`) is changing the site now. A job that only waits for the WordPress plugin is
    "running" too, but its PHP part is over, and the plugin may never come back: that does not count."""
    return db.scalar(select(PatchJob.id).where(PatchJob.site_id == site_id, PatchJob.state == PatchState.running,
                                               PatchJob.id != (job_id or 0), ~_WAITS_FOR_PLUGIN).limit(1)) is not None


def in_progress() -> AppError:
    return AppError(409, "patch_in_progress", "Another change is running on this site. Wait for it to finish.")


def _claim(db: Session, job: PatchJob, allowed: tuple[PatchState, ...], values: dict) -> None:
    """Atomically move a job to running, so a double click cannot start it twice, nor two jobs on one site."""
    lock_site(db, job.site_id)
    if other_run(db, job.site_id, job.id):
        db.rollback()
        raise in_progress()
    result = db.execute(
        update(PatchJob).where(PatchJob.id == job.id, PatchJob.state.in_(allowed))
        .values(state=PatchState.running, **values)
    )
    if result.rowcount != 1:
        db.rollback()
        raise AppError(409, "not_allowed_now", f"This change is {job.state.value.replace('_', ' ')}, so that is not possible now.")
    db.commit()
    db.refresh(job)


def approve(db: Session, job: PatchJob, user: User, settings: Settings | None = None) -> None:
    access.require(db, user, job.site, "approve")
    if access.separate_approver_required(db, job.site) and job.requested_by == user.id:
        raise AppError(403, "separate_approver_required",
                       "Your team requires a second person to approve changes. Ask an approver to approve this one.")
    approved_at = datetime.now(timezone.utc)
    # What this delivery costs is fixed now, when the work is approved (src/patchwarden/commerce/billing.py).
    entitlement = (billing.patch_entitlement(db, settings, job.site) if settings is not None else
                   {"item": "included" if billing.active_subscription(db, job.site) else "patch_fee"})
    _claim(db, job, APPROVABLE, {"approved_by": user.id, "approved_at": approved_at, "billing": entitlement})
    audit(db, user_id=user.id, site_id=job.site_id, action="patch.approved", patch_job_id=job.id,
          from_version=job.from_version, to_version=job.to_version, approved_at=approved_at.isoformat(),
          billing=entitlement["item"])
    db.commit()


def waits_for_plugin(job: PatchJob) -> bool:
    """PHP is done, and only the plugin/theme updates are open."""
    return job.state == PatchState.running and object_session(job).scalar(
        select(PatchJob.id).where(PatchJob.id == job.id, _WAITS_FOR_PLUGIN)) is not None


def _undoable(job: PatchJob) -> bool:
    if job.backup is None or job.backup.deleted_at is not None:
        return False
    return job.state == PatchState.succeeded or (bool((job.report or {}).get("changing"))
                                                 and (job.state == PatchState.failed or waits_for_plugin(job)))


def newer_change(job: PatchJob) -> PatchJob | None:
    """The latest change that came after this one and is still on the site. This one's backup knows nothing about it."""
    def order(j: PatchJob) -> tuple[str, int]:
        return (j.report or {}).get("started_at") or "", j.id

    def on_the_site(j: PatchJob) -> bool:
        report = j.report or {}
        return (bool(report.get("changing")) or (j.state == PatchState.succeeded and j.backup_id is not None)) \
            and not (report.get("rollback") or {}).get("restored")

    others = object_session(job).scalars(
        select(PatchJob).where(PatchJob.site_id == job.site_id, PatchJob.id != job.id, PatchJob.state.in_(
            (PatchState.succeeded, PatchState.failed, PatchState.running))).execution_options(populate_existing=True))
    return max((j for j in others if order(j) > order(job) and on_the_site(j)), key=order, default=None)


def newer_change_note(newer: PatchJob) -> str:
    return (f"A newer change is on this site: #{newer.id}, PHP {newer.from_version} to {newer.to_version}. Roll that "
            "one back first, then this one.")


def can_roll_back(job: PatchJob) -> bool:
    """After a success, and after a failure that may have left something changed, unless a newer change came on top."""
    return _undoable(job) and newer_change(job) is None


def request_rollback(db: Session, job: PatchJob, user: User, *, replace_edited: bool = False) -> None:
    """`replace_edited`: the owner's yes to replacing the files that an earlier request named in report.rollback.edited.
    It holds for their contents at that time (report.edited_seen), not for a later version of them."""
    access.require(db, user, job.site, "approve")
    if job.backup_id is None:
        raise AppError(409, "no_backup", "There is no backup for this change, so there is nothing to roll back to.")
    if job.backup is not None and job.backup.deleted_at is not None:
        raise AppError(409, "backup_expired",
                       "The backup for this change has passed its retention period and was deleted, "
                       "so it can no longer be rolled back automatically.")
    if (method := changed_through(job)) and saved_access(job.site, method) is None:
        name = REAL_ADAPTERS[method].display_name
        raise AppError(409, "access_needed", f"This change was made through {name}, so undoing it needs a {name} token "
                                             "for this site. Add one, then ask for the rollback again.")
    lock_site(db, job.site_id)
    db.refresh(job)
    if other_run(db, job.site_id, job.id):
        db.rollback()
        raise in_progress()
    undoable, waiting = _undoable(job), waits_for_plugin(job)
    if undoable and (newer := newer_change(job)):
        note = newer_change_note(newer)
        db.rollback()
        raise AppError(409, "newer_change", note)
    report = dict(job.report or {})
    earlier = report.get("rollback") or {}
    if earlier:
        report["rollback"] = {**earlier, "changing": False}  # that was another attempt
    request = {"from": job.state.value, "replace": report.get("edited_seen") or {} if replace_edited else {}}
    if undoable and waiting:
        from ..wpguard.service import cancel_component_updates

        request["from"] = PatchState.succeeded.value  # the PHP part, which is what a rollback undoes
        report["components"] = cancel_component_updates(db, job)
    allowed = (job.state,) if undoable else (PatchState.succeeded,)
    _claim(db, job, allowed, {"report": {**report, "rollback_request": request}})
    audit(db, user_id=user.id, site_id=job.site_id, action="patch.rollback_requested", patch_job_id=job.id,
          backup_id=job.backup_id, replace=sorted(request["replace"]))
    db.commit()


def rollback_not_started(db: Session, job: PatchJob, actor_id: int | None, why: str, *, lasting: bool = False,
                         **info: Any) -> None:
    """The owner's rollback could not start, so the job is again what it was. Except with a `lasting` cause, a damaged
    backup: then it has failed for good. (If an earlier attempt of the same rollback had begun to change things, that is
    a rollback that did not finish.)"""
    report = dict(job.report or {})
    request, earlier = report.pop("rollback_request", None) or {}, report.get("rollback") or {}
    begun = bool(earlier.get("changing"))
    job.state = PatchState.failed if begun or lasting else PatchState(request.get("from") or "succeeded")
    message = (f"The rollback did not finish: {why} Please contact your host now, or try the rollback again from the "
               "report page." if begun else f"The rollback did not start: {why} The site is as it was before you asked.")
    report["rollback"] = {"trigger": "owner", "reason": "the site owner asked for it", "changing": begun, "ok": False,
                          "started": begun, "detail": why, "at": now_iso(), **info}
    report.update(outcome=job.state.value, message=message)
    job.report = report
    audit(db, user_id=actor_id, site_id=job.site_id, action="patch.rollback_not_started", patch_job_id=job.id,
          message=message)
    db.commit()


# --- execution ----------------------------------------------------------------

class PatchRunner:
    def __init__(self, db: Session, job: PatchJob, adapter: HostingAdapter, fetcher: SafeFetcher,
                 settings: Settings, actor_id: int | None, store: BackupStore):
        self.db, self.job, self.adapter, self.fetcher = db, job, adapter, fetcher
        self.settings, self.actor_id, self.store = settings, actor_id, store
        self.site = job.site
        self.report = dict(job.report or {})
        self.report.setdefault("steps", [])

    # bookkeeping
    def _save(self) -> None:
        self.job.report = self.report
        flag_modified(self.job, "report")
        self.db.commit()

    def step(self, name: str, ok: bool, detail: str) -> None:
        self.report["steps"].append({"step": name, "ok": ok, "detail": detail, "at": now_iso()})
        self._save()

    def audit(self, action: str, **detail: Any) -> None:
        audit(self.db, user_id=self.actor_id, site_id=self.site.id, action=action,
              patch_job_id=self.job.id, backup_id=self.job.backup_id, **detail)
        self.db.commit()

    def finish(self, state: PatchState, message: str) -> None:
        self.job.state = state
        self.report.pop("rollback_request", None)
        if state == PatchState.succeeded:
            self.adapter.notes.pop("backup", None)
        if self.adapter.notes:
            self.report["notes"] = list(self.adapter.notes.values())
            message = " ".join([message, *self.report["notes"]])
        self.report.update(outcome=state.value, message=message, finished_at=now_iso())
        self._save()
        self.audit(f"patch.{state.value}", message=message)

    def _archive(self) -> bytes:
        b = self.job.backup
        if b is None or b.deleted_at is not None:
            raise AdapterError("backup_gone", "The backup is no longer kept (its retention period ended).")
        try:
            return self.store.read(b.location, b.checksum)
        except BackupError as exc:
            raise AdapterError("backup_unreadable", exc.message) from None

    # the patch
    async def run_patch(self, deploy: dict[str, str] | None = None) -> None:
        """The Phase 2 run. A migration promotion passes `deploy`: the tested staging code, copied
        to production after the before-checks and before the PHP switch (rolled back with the backup)."""
        job, adapter = self.job, self.adapter
        self.report.update(started_at=now_iso(), approved_by=job.approved_by,
                           approved_at=job.approved_at.isoformat() if job.approved_at else None)
        changed = False
        try:
            await adapter.clean_up()
            current = await adapter.php_version()
            if not same_version(adapter, current, job.from_version):
                self.step("precheck", False, f"The site now runs PHP {current}, not {job.from_version} as in the dry run.")
                return self.finish(PatchState.failed, "The site changed since the dry run. Nothing was changed. "
                                                      "Start a new dry run.")
            if not adapter.chooses_releases:
                # The check after the switch depends on this, so find out now whether it works on this site.
                release = await adapter.exact_version()
                if not same_version(adapter, release, current):
                    self.step("precheck", False, f"The site's pages run on PHP {release}, but its setting says "
                                                 f"{current}.")
                    return self.finish(PatchState.failed, f"{adapter.display_name} says PHP {current}, but the site's "
                                                          f"pages run on PHP {release}. Something else decides that, "
                                                          "such as a line in .htaccess or another PHP selector, so a "
                                                          "new setting may have no effect. Nothing was changed.")
                current = release

            # 1. backup: encrypted at rest, decrypted again and dry-run restored, or stop
            try:
                data = await adapter.create_backup(dict(sorted((deploy or {}).items())))
                stored = self.store.put(self.site.domain, data.archive, data.checksum)
                if stored.host_checksum_ok:
                    check = await adapter.verify_restore(self.store.read(stored.location, stored.checksum))
                else:
                    check = RestoreCheck(False, "The backup checksum does not match.")
            except AdapterError as exc:
                self.step("backup" if adapter.backup_tried else "precheck", False, exc.message)
                return self.finish(PatchState.failed, "The backup failed, so we stopped. Nothing was changed."
                                   if adapter.backup_tried else f"{exc.message} Nothing was changed.")
            except BackupError as exc:
                self.step("backup", False, exc.message)
                return self.finish(PatchState.failed, "The backup could not be stored safely, so we stopped. "
                                                      "Nothing was changed.")
            now = datetime.now(timezone.utc)
            backup = Backup(site_id=self.site.id, location=stored.location, checksum=stored.checksum,
                            verified=check.ok, encrypted=True, size=stored.size, created_at=now,
                            expires_at=self.store.expiry(now))
            self.db.add(backup)
            self.db.flush()
            job.backup_id = backup.id
            self.report["backup"] = {"id": backup.id, "location": stored.location, "checksum": stored.checksum,
                                     "verified": check.ok, "restore_dry_run": check.detail, "encrypted": True,
                                     "expires_at": backup.expires_at.isoformat()}
            self.audit("backup.created", location=stored.location, checksum=stored.checksum,
                       verified=check.ok, restore_dry_run=check.detail, encrypted=True)
            if not check.ok:
                self.step("backup", False, check.detail)
                return self.finish(PatchState.failed, "The backup could not be verified, so we stopped. "
                                                      "Nothing was changed.")
            self.step("backup", True, check.detail)

            # 2. before-state
            before = await run_checks(self.fetcher, self.site)
            self.report["before"] = {"php_version": current, "checks": before, "at": now_iso()}
            failing = [c for c in before if not c["ok"]]
            if failing:
                self.step("before_checks", False, _describe(failing))
                return self.finish(PatchState.failed, "The site was not working properly before the change ("
                                   + _describe(failing) + "), so we stopped. Nothing was changed.")
            self.step("before_checks", True, "All checks passed.")

            # The backup may have taken hours. Has somebody changed the version meanwhile?
            now_runs = await adapter.php_version()
            if not same_version(adapter, now_runs, job.from_version):
                self.step("precheck", False, f"The site {adapter.runs} PHP {now_runs} now, not {job.from_version}.")
                return self.finish(PatchState.failed, "Somebody changed the site's PHP version while we made the "
                                                      "backup, so we stopped. Nothing was changed by us. "
                                                      "Start a new dry run.")

            # From here on production changes. Record that first, so a run interrupted by a crash
            # or restart is recovered by restoring the backup (see recover()).
            self.report["changing"] = True
            self.report["access_method"] = self.site.access_method.value  # a rollback goes the same way
            self._save()
            changed = True
            if deploy:
                await adapter.write_files(deploy)
                self.audit("code.deployed", files=sorted(deploy))
                self.step("deploy", True, f"Copied {len(deploy)} tested file(s) from staging: "
                          + ", ".join(sorted(deploy)) + ".")

            # 3. switch, 4. restart
            await adapter.set_php_version(job.to_version)
            self.audit("php.version_changed", from_version=job.from_version, to_version=job.to_version)
            self.step("switch", True, f"PHP set to {job.to_version}.")
            await adapter.restart_php()
            self.audit("php.restarted")
            self.step("restart", True, adapter.restart_done)

            # 5. after-state
            after_version = await adapter.php_version()
            release, wrong = await release_problem(adapter, job.to_version)
            after = await run_checks(self.fetcher, self.site)
            self.report["after"] = {"php_version": release or after_version, "checks": after, "at": now_iso()}
            failing = [c for c in after if not c["ok"]]
            problems = []
            if not same_version(adapter, after_version, job.to_version):
                problems.append(f"the site {adapter.runs} PHP {after_version} instead of {job.to_version}")
            elif wrong:
                problems.append(wrong)
            if failing:
                problems.append(_describe(failing))
            if problems:
                reason = "; ".join(problems)
                self.step("after_checks", False, reason)
                return await self._rollback(trigger="automatic", reason=reason)
            self.step("after_checks", True, "All checks passed.")

            # 6. report
            self.finish(PatchState.succeeded,
                        f"PHP updated from {job.from_version} to {job.to_version}. All checks passed.")
        except AdapterError as exc:
            self.step("error", False, exc.message)
            if changed:
                return await self._rollback(trigger="automatic", reason=exc.message)
            self.finish(PatchState.failed, exc.message + " Nothing was changed.")
        except Exception as exc:  # noqa: BLE001 - never leave a job stuck in running
            log.error("Patch job %s crashed: %s", job.id, type(exc).__name__)
            self.db.rollback()
            if changed:
                return await self._rollback(trigger="automatic", reason="an unexpected error during the change")
            self.report.pop("changing", None)
            self.finish(PatchState.failed, "Something went wrong on our side. Nothing was changed.")

    async def run_rollback(self, resume: bool = False) -> None:
        await self._rollback(trigger="owner", reason="the site owner asked for it", resume=resume)

    async def recover(self) -> None:
        """Resume after an interruption (the server died or restarted while the job ran).

        If production had started to change, the outcome of the interrupted steps is unknown, so the
        safe move is to put the site back exactly as it was: restore the verified backup and the old
        PHP version, then re-check. If nothing had changed yet, run the patch again from the start.
        """
        self.report.setdefault("recoveries", []).append(now_iso())
        self._save()
        self.audit("job.recovered", changing=bool(self.report.get("changing")))
        if self.report.get("changing") and self.job.backup_id:
            await self._rollback(trigger="recovery",
                                 reason="the run was interrupted (the server stopped) during the change")
        else:
            await self.run_patch()

    async def _rollback(self, *, trigger: str, reason: str, resume: bool = False) -> None:
        """Check first, then change. Everything in here may be done twice, so trouble that may pass is tried again."""
        job, adapter, reason = self.job, self.adapter, reason.rstrip(". ")
        request = self.report.get("rollback_request") or {}
        # An earlier attempt of this rollback was interrupted halfway: finish it.
        begun = resume and bool((self.report.get("rollback") or {}).get("changing"))
        info: dict[str, Any] = {"trigger": trigger, "reason": reason, "started_at": now_iso(),
                                "backup_id": job.backup_id, "changing": begun}
        self.report["rollback"] = info
        # Calls from a run that died, or from a failed attempt, may still take effect.
        unclear = trigger == "recovery" or resume or request.get("from") == PatchState.failed.value
        for wait in (*ROLLBACK_WAITS, None):
            try:
                archive = self._archive()
                # After a change that never finished, odd contents may be our own broken upload, so nobody is asked.
                ask = trigger == "owner" and not info["changing"] and any(
                    s["step"] == "after_checks" and s["ok"] for s in self.report["steps"])
                edited = await adapter.check_rollback(archive, find_edits=ask)
                agreed = request.get("replace") or {}
                if any(agreed.get(path) != seen for path, seen in edited.items()):
                    self.report["edited_seen"] = edited
                    return self._not_started(
                        f"these files were changed after this update: {name_some(edited)}. A rollback replaces them "
                        "with the versions from before the update. If you want that, confirm it and ask for the "
                        "rollback again.",
                        edited=sorted(edited))
                info["changing"] = True
                self._save()
                back = await adapter.roll_back(archive, job.from_version, unclear=unclear)
                checks = await run_checks(self.fetcher, self.site)
                break
            except AdapterError as exc:
                if wait is None or exc.code not in MAY_PASS:
                    return self._rollback_failed(exc.message, lasting=exc.code == "backup_unreadable")
                await pause(wait)
            except Exception as exc:  # noqa: BLE001 - never leave a job stuck in running
                log.error("The rollback of patch job %s crashed: %s", job.id, type(exc).__name__)
                self.db.rollback()
                return self._rollback_failed("Something went wrong on our side.")
        self.audit("backup.restored", trigger=trigger)
        self.audit("php.version_changed", from_version=job.to_version, to_version=back.version, trigger=trigger)
        failing = [c for c in checks if not c["ok"]]
        info.update(php_version=back.version, checks=checks, finished_at=now_iso(), ok=back.ok and not failing,
                    restored=back.ok, left=back.left)
        info["detail"] = " ".join([adapter.rollback_done.format(old=back.version) if back.ok else
                                   f"The site {adapter.runs} PHP {back.version}, not its earlier PHP.",
                                   *([f"Still failing: {_describe(failing)}."] if failing else []),
                                   *(note for about, note in adapter.notes.items() if about != "backup")])
        self.step("rollback", info["ok"], info["detail"])
        why = {"automatic": "automatically because ", "recovery": "automatically, after an interruption, because "
               }.get(trigger, "because ")
        if info["ok"]:
            newer = ("" if same_version(adapter, back.version, job.from_version) else
                     f" (its earlier setting, which was PHP {job.from_version} at the time)")
            self.finish(PatchState.rolled_back,
                        f"The change was rolled back {why}{reason}. The site {adapter.runs} PHP {back.version} "
                        f"again{newer}, and its checks pass.")
        else:
            self.finish(PatchState.failed,
                        f"The change was rolled back {why}{reason}, but the site is still not healthy. "
                        "Please contact your host.")

    def _not_started(self, why: str, **info: Any) -> None:
        self._save()
        rollback_not_started(self.db, self.job, self.actor_id, why, **info)

    def _rollback_failed(self, why: str, *, lasting: bool = False) -> None:
        info = self.report["rollback"]
        if info["trigger"] == "owner" and not info["changing"]:
            return self._not_started(why, lasting=lasting)
        info.update(ok=False, detail=why)
        self.step("rollback", False, why)
        self.finish(PatchState.failed, f"The rollback did not finish: {why} Please contact your host now, or try the "
                                       "rollback again from the report page. The backup is kept at the location "
                                       "below.")


def _describe(failing: list[dict]) -> str:
    parts = []
    for c in failing:
        what = f"returned {c['status']}" if c.get("status") else (c.get("detail") or "did not answer")
        parts.append(f"{c['label'].lower()} {c['path']} {what}")
    return ", ".join(parts)


async def run_job(factory: sessionmaker[Session], settings: Settings, vault: CredentialVault,
                  world: DemoWorld | None, fetcher: SafeFetcher, store: BackupStore, job_id: int, actor_id: int,
                  mode: str, resume: bool = False) -> None:
    """Runs a patch or rollback. Called by the job queue (src/patchwarden/jobs.py); `resume` is set when an
    earlier attempt was interrupted."""
    with factory() as db:
        job = db.get(PatchJob, job_id)
        if job is None or job.state != PatchState.running:
            return
        components = (job.report.get("plan") or {}).get("components") or []
        if mode == "patch" and components and job.from_version == job.to_version:
            # WordPress Guard "Fix it" with plugin/theme updates only: no PHP change, no panel needed.
            _queue_components(db, job, "Approved. Waiting for the Patchwarden plugin to run the updates (it checks in hourly).")
            return
        # A rollback whose own job got lost comes back as a "patch" to recover (jobs.reconcile_orphans).
        if mode == "rollback" or (resume and job.report.get("rollback_request")):
            try:
                adapter = build_adapter(job.site, vault, world, changed_through(job))
            except AppError as exc:
                return rollback_not_started(db, job, actor_id, exc.message)
            await PatchRunner(db, job, adapter, fetcher, settings, actor_id, store).run_rollback(resume=resume)
            return
        if resume:
            await run_recovery(db, job, settings, vault, world, fetcher, store, actor_id)
        elif (runner := _runner(db, job, settings, vault, world, fetcher, store, actor_id)) is not None:
            await runner.run_patch()
        lock_site(db, job.site_id)  # the owner may ask for a rollback at this moment
        db.refresh(job)
        if components and job.state == PatchState.succeeded:
            _queue_components(db, job, job.report.get("message", "") +
                              " Plugin/theme updates are queued for the Patchwarden plugin.")
        db.commit()


def _runner(db: Session, job: PatchJob, settings: Settings, vault: CredentialVault, world: DemoWorld | None,
            fetcher: SafeFetcher, store: BackupStore, actor_id: int | None) -> PatchRunner | None:
    """None, and the job has failed, when the access was revoked between the approval and the run."""
    changing = bool(job.report.get("changing"))
    try:
        adapter = build_adapter(job.site, vault, world, changed_through(job) if changing else None)
    except AppError as exc:
        message = exc.message + (" The change had already begun, so the site may be half changed. Add the access "
                                 "again, then roll back from the report page." if changing else " Nothing was changed.")
        job.state = PatchState.failed
        job.report = {**job.report, "outcome": "failed", "message": message, "finished_at": now_iso()}
        audit(db, user_id=actor_id, site_id=job.site_id, action="patch.failed", patch_job_id=job.id, message=message)
        db.commit()
        return None
    return PatchRunner(db, job, adapter, fetcher, settings, actor_id, store)


async def run_recovery(db: Session, job: PatchJob, settings: Settings, vault: CredentialVault, world: DemoWorld | None,
                       fetcher: SafeFetcher, store: BackupStore, actor_id: int | None) -> None:
    if (runner := _runner(db, job, settings, vault, world, fetcher, store, actor_id)) is not None:
        await runner.recover()


def _queue_components(db: Session, job: PatchJob, message: str) -> None:
    from ..wpguard.service import queue_component_updates

    # Resumed after an interruption: the actions may already be queued; never queue them twice.
    if db.scalar(select(PluginAction.id).where(PluginAction.patch_job_id == job.id).limit(1)) is None:
        queue_component_updates(db, job)
    job.state = PatchState.running  # finished when the plugin reports back
    job.report = {**job.report, "message": message, "started_at": job.report.get("started_at") or now_iso()}
    db.commit()


def job_json(job: PatchJob) -> dict:
    b = job.backup
    return {
        "id": job.id,
        "site_id": job.site_id,
        "domain": job.site.domain,
        "state": job.state.value,
        "from_version": job.from_version,
        "to_version": job.to_version,
        "backup": ({"id": b.id, "location": b.location, "checksum": b.checksum, "verified": b.verified,
                    "encrypted": bool(b.encrypted), "created_at": b.created_at.isoformat(),
                    "expires_at": b.expires_at.isoformat() if b.expires_at else None,
                    "deleted_at": b.deleted_at.isoformat() if b.deleted_at else None} if b else None),
        "can_roll_back": can_roll_back(job),
        "approved_by": job.approved_by,
        "approved_at": job.approved_at.isoformat() if job.approved_at else None,
        "report": job.report,
        "report_url": f"/dashboard/patches/{job.id}",
        "created_at": job.created_at.isoformat(),
    }
