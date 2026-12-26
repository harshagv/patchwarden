"""WordPress Guard: the plugin connection, the site's safety score, and "Fix it".

- The plugin authenticates with an API key that the dashboard generates and
  shows once. Only its SHA-256 hash is stored.
- The plugin only calls out: it reports the PHP version and inventory, and it
  pulls actions that an owner has already approved. Patchwarden never connects
  into the WordPress site.
- "Fix it" never changes anything. It creates a Phase 2 patch job waiting for
  the owner's approval. Plugin/theme updates are queued for the plugin only
  after that approval.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..errors import AppError
from ..models import (
    AccessMethod,
    AuditLog,
    PatchJob,
    PatchState,
    Platform,
    PluginAction,
    PluginKey,
    Product,
    Risk,
    Scan,
    Site,
    Subscription,
    SubscriptionStatus,
    User,
    WatchCheck,
)
from ..scanner.detect import WpComponent
from ..scanner.fetch import ascii_host
from ..scanner.versions import FIXED_VERSIONS, assess, parse_version
from ..scanner.wordpress import VulnFeed
from ..watchdog import service as wd

KEY_PREFIX = "pw_"
PANEL_METHODS = (AccessMethod.cpanel, AccessMethod.plesk)
REPORT_FRESH = timedelta(hours=48)
MAX_COMPONENTS = 5000  # more than a 512 KB report of real plugins and themes can hold
SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 4}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


# --- keys -----------------------------------------------------------------------

def generate_key(db: Session, site: Site, user: User) -> str:
    """A new key for the site; any older key stops working. The caller shows it once."""
    for old in db.scalars(select(PluginKey).where(PluginKey.site_id == site.id, PluginKey.revoked_at.is_(None))):
        old.revoked_at = utcnow()
    key = KEY_PREFIX + secrets.token_urlsafe(32)
    db.add(PluginKey(site_id=site.id, key_hash=_hash(key), key_hint=key[:7] + "…"))
    db.add(AuditLog(user_id=user.id, site_id=site.id, action="plugin_key.created", detail={"hint": key[:7] + "…"}))
    db.commit()
    return key


def key_from_request(db: Session, presented: str | None) -> PluginKey:
    if not presented or not presented.startswith(KEY_PREFIX) or len(presented) > 100:
        raise AppError(401, "invalid_plugin_key", "The plugin's API key is missing or not valid. Paste a new key from the dashboard.")
    digest = _hash(presented)
    row = db.scalar(select(PluginKey).where(PluginKey.key_hash == digest))
    if row is None or row.revoked_at is not None or not hmac.compare_digest(row.key_hash, digest):
        raise AppError(401, "invalid_plugin_key", "The plugin's API key is missing or not valid. Paste a new key from the dashboard.")
    return row


def active_key(db: Session, site: Site) -> PluginKey | None:
    return db.scalar(select(PluginKey).where(PluginKey.site_id == site.id, PluginKey.revoked_at.is_(None))
                     .order_by(PluginKey.id.desc()).limit(1))


def disconnect(db: Session, key: PluginKey) -> None:
    key.revoked_at = utcnow()
    db.add(AuditLog(user_id=None, site_id=key.site_id, action="plugin_key.revoked",
                    detail={"hint": key.key_hint, "by": "plugin uninstall"}))
    db.commit()


# --- reports from the plugin ----------------------------------------------------

def _clean(value: Any, limit: int = 200) -> str:
    return str(value or "")[:limit]


def _bare_host(host: str) -> str:
    return ascii_host(host).removeprefix("www.")


def _host(url: str) -> str:
    try:
        return _bare_host(urlsplit(url).hostname or "")
    except ValueError:
        return ""


def _reported_items(report: dict) -> list[tuple[str, dict]]:
    """Every plugin and theme in the report. A report is taken whole or refused, never cut short."""
    out = []
    for kind in ("plugin", "theme"):
        items = report.get(f"{kind}s") or []
        if not isinstance(items, list):
            raise AppError(422, "invalid_report", "The plugin sent a report we could not read.")
        out += [(kind, i) for i in items if isinstance(i, dict) and i.get("slug")]
    if len(out) > MAX_COMPONENTS:
        raise AppError(413, "too_large", f"The report lists more than {MAX_COMPONENTS} plugins and themes, so we did not check it.")
    return out


async def ingest_report(db: Session, key: PluginKey, report: dict, feed: VulnFeed,
                        watchdog: wd.Watchdog | None, now: datetime | None = None) -> Scan:
    now = now or utcnow()
    site = key.site
    if _host(_clean(report.get("site_url"), 500)) != _bare_host(site.domain):
        raise AppError(409, "site_mismatch", "This key belongs to a different site. Paste the key for this site.")
    items = _reported_items(report)
    # The plugin runs on this domain with this site's key: that proves control of the site.
    from ..security.verification import mark_verified
    mark_verified(db, site, "plugin", None)
    php_version = _clean(report.get("php_version"), 64)
    parsed = parse_version(php_version)
    if parsed is None:
        raise AppError(422, "invalid_report", "The plugin's report did not include a PHP version.")

    components, inventory = [], {"plugins": [], "themes": []}
    for kind, item in items:
        # `slug` is for matching (the feed is in lower case); `folder` is the name on disk, which WordPress needs exactly.
        folder = _clean(item["slug"], 255)
        entry = {"slug": folder[:100].lower(), "folder": folder, "name": _clean(item.get("name")),
                 "version": _clean(item.get("version"), 32) or None, "active": bool(item.get("active")),
                 "update_available": _clean(item.get("update_available"), 32) or None}
        if kind == "plugin":
            entry["file"] = _clean(item.get("file"), 200)
            entry["must_use"] = item.get("must_use") is True
        inventory[f"{kind}s"].append(entry)
        comp = WpComponent(kind, entry["slug"], entry["version"])
        components.append({"type": kind, "slug": comp.slug, "folder": folder, "name": entry["name"],
                           "version": entry["version"], "active": entry["active"],
                           "update_available": entry["update_available"], "file": entry.get("file"),
                           "must_use": entry.get("must_use", False), "vulnerabilities": feed.match(comp)})

    a = assess(parsed)
    findings = {
        "source": "plugin", "version_source": "plugin", "php_detected": True, "summary": a.summary,
        "next_step": a.next_step, "fixed_version": a.fixed_version, "notes": list(a.notes),
        "wordpress": {"detected": True, "core_version": _clean(report.get("wp_version"), 32) or None,
                      "components": components, "feed": feed.name,
                      "issues": sum(len(c["vulnerabilities"]) for c in components)},
    }
    scan = Scan(site_id=site.id, detected_version=str(parsed), risk=a.risk, raw_headers={},
                scanned_url=f"plugin://{site.domain}", findings=findings, created_at=now)
    db.add(scan)
    site.platform = Platform.wordpress
    key.last_seen_at = now
    key.inventory = {"plugin_version": _clean(report.get("plugin_version"), 32), "received_at": now.isoformat(),
                     "php_version": str(parsed), "wp_version": findings["wordpress"]["core_version"], **inventory}
    db.flush()
    if watchdog is not None and wd.is_monitored(db, site):
        last = wd.Watchdog.last_version_check(db, site)
        check = WatchCheck(site_id=site.id, kind="version", scan_id=scan.id, detected_version=scan.detected_version,
                           risk=scan.risk, detail={"version_source": "plugin"}, created_at=now)
        db.add(check)
        db.flush()
        await watchdog._risk_alert(db, site, scan, last, check, now)
        await watchdog._match_site(db, site, scan.detected_version, now)
    db.commit()
    return scan


# --- the owner's view -----------------------------------------------------------

def latest_scan(db: Session, site: Site) -> Scan | None:
    """The best evidence we have: a fresh plugin report beats an outside scan."""
    plugin = db.scalar(select(Scan).where(Scan.site_id == site.id, Scan.scanned_url.like("plugin://%"))
                       .order_by(Scan.created_at.desc(), Scan.id.desc()).limit(1))
    if plugin is not None and utcnow() - plugin.created_at < REPORT_FRESH:
        return plugin
    return db.scalar(select(Scan).where(Scan.site_id == site.id).order_by(Scan.created_at.desc(), Scan.id.desc()).limit(1))


def wp_guard_subscription(db: Session, site: Site) -> Subscription | None:
    return db.scalar(select(Subscription).where(Subscription.site_id == site.id,
                                                Subscription.product == Product.wp_guard))


def set_wp_guard(db: Session, site: Site, user: User, enabled: bool) -> None:
    sub = wp_guard_subscription(db, site)
    if enabled:
        if sub is None:
            db.add(Subscription(site_id=site.id, product=Product.wp_guard, status=SubscriptionStatus.active))
        elif sub.status == SubscriptionStatus.cancelled:
            wd.change_status(db, sub, SubscriptionStatus.active, actor_id=user.id)
        site.platform = Platform.wordpress
    elif sub is not None and sub.status != SubscriptionStatus.cancelled:
        wd.change_status(db, sub, SubscriptionStatus.cancelled, actor_id=user.id)
    db.add(AuditLog(user_id=user.id, site_id=site.id, action="wp_guard.on" if enabled else "wp_guard.off", detail={}))
    db.commit()


def _components(scan: Scan | None) -> list[dict]:
    return ((scan.findings or {}).get("wordpress") or {}).get("components", []) if scan else []


def _can_update(c: dict, v: dict) -> bool:
    """There is a fixed release, and WordPress's own updater can install it (it cannot update must-use plugins)."""
    return v["status"] == "affected" and bool(v["fixed_in"]) and not c.get("must_use")


def fixable_components(scan: Scan | None) -> list[dict]:
    return [c for c in _components(scan) if any(_can_update(c, v) for v in c.get("vulnerabilities", []))]


def _component_advice(c: dict, v: dict, see_inside: str | None) -> str:
    """What the owner should do about one flaw. `see_inside`: how to let us see versions, when we cannot yet."""
    if v["status"] != "affected" and see_inside:
        return see_inside
    where = ("the wp-content/mu-plugins folder" if c.get("must_use") else
             "WordPress (Plugins)" if c["type"] == "plugin" else "WordPress (Appearance > Themes)")
    if v["status"] != "affected":
        then = f"Update it if it is older than {v['fixed_in']}." if v["fixed_in"] else \
            "There is no fixed version yet, so remove or replace it if you can."
        return f"We cannot tell which version is installed. Check it in {where}. {then}"
    if not v["fixed_in"]:
        return f"There is no fixed version yet. Remove it from {where}, or replace it with another {c['type']}."
    if c.get("must_use"):
        return (f"Update it to {v['fixed_in']} or newer. WordPress cannot update this kind of plugin, so ask your developer "
                f"or host to replace the file in {where}.")
    return f"Update it to {v['fixed_in']} or newer. Fix it can do this through the plugin, after you approve."


def _unknown_php(version: str | None, see_inside: str | None) -> dict:
    """The fix-list line for a PHP version we cannot score: not seen, seen only in part, or not in our table."""
    parsed = parse_version(version or "")
    if parsed is None:
        what, fix = "We cannot see which PHP version your site runs.", see_inside
    elif parsed.branch not in FIXED_VERSIONS:
        what = f"Your PHP ({version}) is not in our table yet, so we cannot tell if it is safe."
        fix = None
    elif parsed.patch is None:
        what = f"We can see that your site runs PHP {version}, but not the exact release, so we cannot tell if it is safe."
        fix = see_inside
    else:
        what, fix = f"We cannot tell if your PHP ({version}) is safe.", see_inside
    return {"what": what, "fix": fix or "Ask your host whether this PHP has the latest security fixes.", "fixable": False}


def safety(db: Session, site: Site) -> dict:
    """A 0-100 score and a plain-language fix list. No jargon on purpose."""
    scan = latest_scan(db, site)
    key = active_key(db, site)
    monitored = wd.is_monitored(db, site)
    score, fixes = 100, []
    risk = scan.risk if scan else Risk.unknown
    version = scan.detected_version if scan else None
    connected = key is not None and key.last_seen_at is not None
    from_plugin = scan is not None and scan.scanned_url.startswith("plugin://")
    see_inside = (None if from_plugin else
                  "The Patchwarden plugin has not reported lately. Check in WordPress that it is active." if connected else
                  "Install the Patchwarden plugin and paste your key, so we can check from the inside.")
    if risk == Risk.patch_now:
        score -= 40
        fixes.append({"what": f"Your PHP ({version}) has the serious flaw that lets attackers take over websites.",
                      "fix": f"Update PHP to {scan.findings.get('fixed_version')}. Press Fix it: you approve before anything changes.",
                      "fixable": True})
    elif risk == Risk.must_migrate:
        score -= 50
        fixes.append({"what": f"Your PHP ({version}) is too old to get security fixes.",
                      "fix": "Your site needs to move to a newer PHP. Press Fix it to plan the move.", "fixable": True})
    elif risk == Risk.unknown:
        score -= 15
        fixes.append(_unknown_php(version, see_inside))
    for c in _components(scan):
        for v in c.get("vulnerabilities", []):
            name = c.get("name") or c["slug"]
            if v["status"] == "affected":
                score -= SEVERITY_POINTS.get(v["severity"], 8)
                fixes.append({"what": f"The {c['type']} \"{name}\" has a known security problem.",
                              "fix": _component_advice(c, v, see_inside), "fixable": _can_update(c, v)})
            else:
                score -= 3
                fixes.append({"what": f"The {c['type']} \"{name}\" may have a known security problem.",
                              "fix": _component_advice(c, v, see_inside), "fixable": False})
    if not monitored:
        score -= 10
        fixes.append({"what": "Nobody is watching this site for new risks.",
                      "fix": "Turn on WordPress Guard: we check every day and tell you the day a new risk appears.",
                      "fixable": False})
    if not connected:
        fixes.append({"what": "The Patchwarden plugin is not connected yet.",
                      "fix": "Download the plugin, upload it in WordPress (Plugins > Add New > Upload), and paste your key.",
                      "fixable": False})
    score = max(0, min(100, score))
    return {
        "score": score,
        "grade": "Good" if score >= 85 else "Needs attention" if score >= 60 else "At risk",
        "php_version": version, "risk": risk.value,
        "checked_at": scan.created_at.isoformat() if scan else None,
        "evidence": "plugin" if from_plugin else ("outside scan" if scan else None),
        "fixes": fixes,
        "fixable": any(i["fixable"] for i in fixes),
        "monitored": monitored,
        "plugin": ({"connected": key.last_seen_at is not None, "hint": key.key_hint,
                    "last_seen_at": key.last_seen_at.isoformat() if key.last_seen_at else None,
                    "inventory": key.inventory} if key else {"connected": False}),
    }


# --- Fix it ---------------------------------------------------------------------

async def fix_it(db: Session, site: Site, user: User, *, vault, world) -> dict:
    """Route into the approval flow. Returns where to send the owner; never changes the site."""
    from ..migration import service as migrations
    from ..patch import service as patches

    scan = latest_scan(db, site)
    risk = scan.risk if scan else Risk.unknown
    if risk == Risk.must_migrate:
        if site.access_method not in PANEL_METHODS:
            raise AppError(409, "panel_token_needed",
                           "Moving PHP needs access to your hosting panel. Add your cPanel or Plesk API token first.")
        mig = await migrations.create_migration(db, site=site, user=user, to_version=None, vault=vault, world=world)
        return {"kind": "migration", "id": mig.id, "url": f"/dashboard/migrations/{mig.id}"}

    components = fixable_components(scan)
    key = active_key(db, site)
    updates = [{"type": c["type"], "slug": c.get("folder") or c["slug"], "file": c.get("file"),
                "from_version": c.get("version"),
                "fixed_in": next(v["fixed_in"] for v in c["vulnerabilities"] if _can_update(c, v))}
               for c in components] if key is not None and key.last_seen_at is not None else []

    job = advice = None
    if risk == Risk.patch_now:
        if site.access_method not in PANEL_METHODS:
            raise AppError(409, "panel_token_needed",
                           "Updating PHP needs access to your hosting panel (the WordPress plugin cannot change PHP). "
                           "Add your cPanel or Plesk API token first.")
        try:
            job = await patches.create_dry_run(db, site=site, user=user, to_version=None, vault=vault, world=world,
                                               state=PatchState.awaiting_approval, components=updates, origin="fix_it")
        except AppError as exc:
            if exc.code != "host_updates_php" or not updates:
                raise
            advice = exc.message  # only the host can update PHP; the plugin can still do its part
    started = {"kind": "patch", "advice": advice}
    if job is not None:
        return {**started, "id": job.id, "url": f"/dashboard/patches/{job.id}"}
    if updates:
        job = PatchJob(site_id=site.id, from_version=scan.detected_version or "", to_version=scan.detected_version or "",
                       state=PatchState.awaiting_approval, requested_by=user.id,
                       report={"origin": "fix_it", "dry_run_at": utcnow().isoformat(), "steps": [],
                               "plan": {"access": "Patchwarden plugin", "from_version": scan.detected_version,
                                        "to_version": scan.detected_version, "checks": [], "components": updates,
                                        "advice": advice,
                                        "steps": [f"Ask the Patchwarden plugin to update the {u['type']} {u['slug']} "
                                                  f"to {u['fixed_in']} or newer." for u in updates],
                                        "changes_made": "None yet. Nothing changes until you approve."}})
        db.add(job)
        db.flush()
        db.add(AuditLog(user_id=user.id, site_id=site.id, action="patch.dry_run",
                        detail={"patch_job_id": job.id, "origin": "fix_it", "components": [u["slug"] for u in updates]}))
        db.commit()
    elif components:
        raise AppError(409, "plugin_needed", "Connect the Patchwarden plugin first, so it can update the affected plugins for you.")
    elif any(v["status"] == "affected" for c in _components(scan) for v in c.get("vulnerabilities", [])):
        raise AppError(409, "nothing_to_fix", "There is no update we can run for you. The fix list says what you can do.")
    else:
        raise AppError(409, "nothing_to_fix", "There is nothing to fix right now. We will tell you if that changes.")
    return {**started, "id": job.id, "url": f"/dashboard/patches/{job.id}"}


def queue_component_updates(db: Session, job: PatchJob) -> list[PluginAction]:
    """After approval: hand the plan's plugin/theme updates to the plugin."""
    actions = []
    for u in (job.report.get("plan") or {}).get("components", []):
        action = PluginAction(site_id=job.site_id, patch_job_id=job.id, kind="update_component", payload=u,
                              approved_by=job.approved_by)
        db.add(action)
        actions.append(action)
    db.flush()
    if actions:
        db.add(AuditLog(user_id=job.approved_by, site_id=job.site_id, action="plugin_actions.queued",
                        detail={"patch_job_id": job.id, "actions": [a.id for a in actions]}))
    return actions


def cancel_component_updates(db: Session, job: PatchJob) -> list[dict]:
    """For a rollback of the PHP part. Returns the job's updates for the report. The caller holds the site's lock."""
    actions = db.scalars(select(PluginAction).where(PluginAction.patch_job_id == job.id)
                         .execution_options(populate_existing=True)).all()
    for a in actions:
        if a.state in ("queued", "sent"):
            a.result = {"ok": False, "version": None, "detail": "Cancelled, because a rollback was asked for." + (
                " The plugin had already fetched it, so it may have run." if a.state == "sent" else "")}
            a.state, a.finished_at = "failed", utcnow()
    return _component_states(actions)


def _component_states(actions) -> list[dict]:
    return [{"id": a.id, "slug": a.payload.get("slug"), "type": a.payload.get("type"), "state": a.state,
             "result": a.result} for a in actions]


def pull_actions(db: Session, key: PluginKey) -> list[dict]:
    from ..patch.service import lock_site

    lock_site(db, key.site_id)  # a rollback may cancel them at this moment
    actions = db.scalars(select(PluginAction).where(PluginAction.site_id == key.site_id,
                                                    PluginAction.state == "queued").order_by(PluginAction.id)).all()
    out = []
    for a in actions:
        a.state, a.sent_at = "sent", utcnow()
        out.append({"id": a.id, "kind": a.kind, "payload": a.payload})
    key.last_seen_at = utcnow()
    db.commit()
    return out


def action_result(db: Session, key: PluginKey, action_id: int, ok: bool, detail: str, version: str | None) -> PluginAction:
    from ..patch.service import lock_site

    lock_site(db, key.site_id)  # a rollback may cancel it at this moment
    a = db.get(PluginAction, action_id)
    if a is None or a.site_id != key.site_id or a.state not in {"sent", "queued"}:
        raise AppError(404, "action_not_found", "That action is not waiting for a result.")
    a.state, a.finished_at = ("done" if ok else "failed"), utcnow()
    a.result = {"ok": ok, "detail": _clean(detail, 500), "version": _clean(version, 32) or None}
    db.add(AuditLog(user_id=None, site_id=a.site_id, action=f"plugin_action.{a.state}",
                    detail={"action_id": a.id, "kind": a.kind, "slug": a.payload.get("slug"), **a.result}))
    if a.patch_job_id:
        _settle_job(db, db.get(PatchJob, a.patch_job_id))
    db.commit()
    return a


def _settle_job(db: Session, job: PatchJob) -> None:
    actions = db.scalars(select(PluginAction).where(PluginAction.patch_job_id == job.id)).all()
    report = dict(job.report)
    report["components"] = _component_states(actions)
    if all(a.state in {"done", "failed"} for a in actions) and job.state == PatchState.running:
        failed = [a.payload.get("slug") for a in actions if a.state == "failed"]
        job.state = PatchState.failed if failed else PatchState.succeeded
        report.update(outcome=job.state.value, finished_at=utcnow().isoformat(),
                      message=("The plugin could not update: " + ", ".join(failed) + ". Update them in WordPress."
                               if failed else "The plugin updated: " + ", ".join(a.payload.get("slug") for a in actions) + "."))
        db.add(AuditLog(user_id=None, site_id=job.site_id, action=f"patch.{job.state.value}",
                        detail={"patch_job_id": job.id, "message": report["message"]}))
    job.report = report
