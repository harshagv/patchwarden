"""Scanner agent: fetch a homepage, read the PHP version, score the risk, store the scan."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import date, datetime, timezone

import httpx
import idna
from sqlalchemy import select
from sqlalchemy.orm import Session, object_session

from ..config import Settings
from ..fakes import DemoWorld
from ..models import AuditLog, Platform, Risk, Scan, Site, User
from . import demo_sites
from .detect import VersionEvidence, detect_php_version, detect_wordpress, safe_headers
from .fetch import MAX_HOST_CHARS, BlockedTarget, FetchError, FetchResult, SafeFetcher, ascii_host, normalise_target
from .versions import PHP2SHELL_CVES, assess
from .wordpress import VulnFeed, WordPressOrgClient, check_components

log = logging.getLogger(__name__)

MAX_URL_CHARS = 2048  # scans.scanned_url


class TargetRejected(Exception):
    """The input cannot be scanned at all (bad address, or a private/internal target)."""

    def __init__(self, target: str, code: str, message: str):
        super().__init__(code)
        self.target = target
        self.code = code
        self.message = message


@dataclass
class ScanOutcome:
    domain: str
    scanned_url: str
    detected_version: str | None
    risk: Risk
    raw_headers: dict
    findings: dict


def host_of(url: str) -> str:
    return ascii_host(httpx.URL(url).raw_host.decode("ascii"))


def same_site(a: str, b: str) -> bool:
    """Two host names (as ascii_host gives them) of one website: only "www." may differ."""
    return a.removeprefix("www.") == b.removeprefix("www.")


def _own_evidence(domain: str, result: FetchResult) -> tuple[VersionEvidence, httpx.Headers, list[str]]:
    """What the scanned address says about its PHP: the evidence, the headers it came from, and notes.

    Normally that is the page the visitor ends on. When the address sends visitors on to another domain, a
    version that the address itself named on the way is the one that counts: the rest is somebody else's."""
    final = detect_php_version(result.headers)
    own_hops = [(headers, detect_php_version(headers)) for url, headers in result.hops
                if same_site(host_of(url), domain)]
    other = host_of(result.url)
    if same_site(other, domain):
        if not final.php_detected and any(e.php_detected for _, e in own_hops):
            final = VersionEvidence(None, None, True, "a redirect on this site was answered by PHP")
        return final, result.headers, []
    for headers, evidence in reversed(own_hops):
        if evidence.version or evidence.conflict:
            note = f"{domain} sends visitors on to {other}. The PHP version here is the one {domain} itself shows."
            if final.version:
                note += f" {other} shows PHP {final.version}."
            return evidence, headers, [note]
    return final, result.headers, []


class Scanner:
    def __init__(
        self,
        settings: Settings,
        *,
        site_transport: httpx.AsyncBaseTransport | None = None,
        resolver=None,
        wporg_transport: httpx.AsyncBaseTransport | None = None,
        demo_world: DemoWorld | None = None,
    ):
        self.settings = settings
        demo = settings.demo_sites
        self.fetcher = SafeFetcher(
            settings,
            transport=site_transport,
            resolver=resolver,
            demo_transport=demo_sites.demo_transport(demo_world) if demo else None,
            demo_suffix=demo_sites.DEMO_SUFFIX,
        )
        self.wporg = (
            WordPressOrgClient(transport=wporg_transport) if settings.wporg_api_enabled else None
        )
        self.demo_wporg = WordPressOrgClient(transport=demo_sites.demo_wporg_transport()) if demo else None
        self.feed = VulnFeed.load(settings.wp_vuln_feed_path)

    async def aclose(self) -> None:
        await self.fetcher.aclose()
        for client in (self.wporg, self.demo_wporg):
            if client:
                await client.aclose()

    async def scan(self, target: str, *, wordpress_requested: bool = False, today: date | None = None) -> ScanOutcome:
        try:
            url = normalise_target(target)
            _ = httpx.URL(url).host  # decodes an xn-- name: a malformed one raises here
            domain = host_of(url)
        except FetchError as exc:
            raise TargetRejected(target, exc.code, exc.message) from None
        except (httpx.InvalidURL, ValueError):
            raise TargetRejected(target, "invalid_url", "That does not look like a website address.") from None
        if not domain or len(domain) > MAX_HOST_CHARS:
            raise TargetRejected(target, "invalid_url", "That does not look like a website address.")

        try:
            return await self._scan(target, url, domain, wordpress_requested=wordpress_requested, today=today)
        except TargetRejected:
            raise
        except Exception as exc:  # noqa: BLE001 - one odd site must not stop a list or the hourly run
            # The name only: a typed address can hold a password, and an error text can quote it.
            log.error("Scan of %s failed: %s", domain, type(exc).__name__)
            return self._not_read(domain, url, "scan_failed", "Something went wrong on our side while reading it.",
                                  today=today)

    @staticmethod
    def _not_read(domain: str, url: str, code: str, message: str, *, today: date | None) -> ScanOutcome:
        a = assess(None, today=today)
        return ScanOutcome(domain, url[:MAX_URL_CHARS], None, a.risk, {}, {
            "cves": list(PHP2SHELL_CVES),
            "error": {"code": code, "message": message},
            "summary": "We could not read this site, so we cannot score it. " + message,
            "next_step": "Check the address and try again, or install the Patchwarden plugin or agent.",
            "php_detected": False,
            "version_source": None,
            "notes": [],
        })

    async def _scan(self, target: str, url: str, domain: str, *, wordpress_requested: bool,
                    today: date | None) -> ScanOutcome:
        started = asyncio.get_running_loop().time()
        try:
            result = await self.fetcher.fetch(url)
        except FetchError as exc:
            if isinstance(exc, BlockedTarget) and not exc.after_redirect:
                raise TargetRejected(target, exc.code, exc.message) from None
            if exc.code == "invalid_url" and not exc.after_redirect:
                raise TargetRejected(target, exc.code, exc.message) from None
            return self._not_read(domain, url, exc.code, exc.message, today=today)

        evidence, headers, notes = _own_evidence(domain, result)
        a = assess(evidence.version, today=today)
        summary = a.summary
        if evidence.conflict:
            summary = (f"This site names more than one PHP version ({' and '.join(evidence.conflict)}), so we cannot "
                       "tell which one is at risk. That is not proof it is safe.")
        findings: dict = {
            "cves": list(PHP2SHELL_CVES),
            "status_code": result.status_code,
            "final_url": result.url,
            "redirects": result.redirects,
            "version_source": evidence.source,
            "php_detected": evidence.php_detected,
            "php_hint": evidence.php_hint,
            "summary": summary,
            "next_step": a.next_step,
            "fixed_version": a.fixed_version,
            "notes": [*a.notes, *notes, *result.notes],
        }

        wp = detect_wordpress(result.headers, result.text, (domain, host_of(result.url)))
        if wp.is_wordpress or wordpress_requested:
            wporg = self.demo_wporg if domain.endswith(demo_sites.DEMO_SUFFIX) and self.demo_wporg else self.wporg
            left = self.settings.scan_timeout_seconds - (asyncio.get_running_loop().time() - started)
            components = await check_components(wp.components, self.feed, wporg, seconds=left)
            findings["wordpress"] = {
                "detected": wp.is_wordpress,
                "core_version": wp.core_version,
                "components": components,
                "feed": self.feed.name,
                "issues": sum(len(c["vulnerabilities"]) for c in components),
            }

        version = str(evidence.version) if evidence.version else None
        return ScanOutcome(domain, url[:MAX_URL_CHARS], version, a.risk, safe_headers(headers), findings)

    async def scan_many(
        self, targets: list[str], *, wordpress_requested: bool = False, today: date | None = None
    ) -> list[ScanOutcome | TargetRejected]:
        sem = asyncio.Semaphore(self.settings.scan_concurrency)

        async def one(t: str) -> ScanOutcome | TargetRejected:
            async with sem:
                try:
                    return await self.scan(t, wordpress_requested=wordpress_requested, today=today)
                except TargetRejected as exc:
                    return exc

        return await asyncio.gather(*(one(t) for t in targets))


def domain_spellings(domain: str) -> set[str]:
    """The forms one domain can have in sites.domain: xn-- names, and the Unicode ones stored earlier."""
    try:
        return {domain, idna.decode(domain)}
    except (UnicodeError, IndexError):  # not an international name, or not a name at all (an IP address)
        return {domain}


def site_address(site: Site) -> str:
    """Where to read a stored site again: over http or https, whichever its last successful scan used."""
    host = f"[{site.domain}]" if ":" in site.domain else site.domain
    db = object_session(site) if isinstance(site, Site) else None  # a staging copy has no history
    if db is not None:
        past = db.execute(select(Scan.scanned_url, Scan.findings).where(Scan.site_id == site.id,
                                                                        Scan.scanned_url.like("http%"))
                          .order_by(Scan.id.desc()).limit(100))
        worked = next((url for url, findings in past if not (findings or {}).get("error")), None)
        if worked:
            url = httpx.URL(worked)
            return f"{url.scheme}://{host}" + (f":{url.port}" if url.port else "")
    return f"https://{host}"


def store_scan(db: Session, outcome: ScanOutcome, *, user: User | None, wordpress_requested: bool = False) -> Scan:
    owner_id = user.id if user else None
    same_owner = Site.owner_id.is_(None) if owner_id is None else Site.owner_id == owner_id
    site = db.scalar(select(Site).where(same_owner, Site.domain.in_(domain_spellings(outcome.domain))).order_by(Site.id))
    if site is None:
        site = Site(owner_id=owner_id, domain=outcome.domain)
        db.add(site)
        db.flush()
    wp = outcome.findings.get("wordpress") or {}
    if wp.get("detected") or wordpress_requested:
        site.platform = Platform.wordpress

    scan = Scan(
        site_id=site.id,
        detected_version=outcome.detected_version,
        risk=outcome.risk,
        raw_headers=outcome.raw_headers,
        scanned_url=outcome.scanned_url,
        findings=outcome.findings,
    )
    db.add(scan)
    db.flush()
    db.add(AuditLog(user_id=owner_id, site_id=site.id, action="scan.created",
                    detail={"scan_id": scan.id, "risk": outcome.risk.value}))
    return scan


BATCH_CHUNK = 25


async def run_batch(factory, scanner: Scanner, batch_id: int, resume: bool = False) -> None:
    """Scan a ScanBatch in chunks. Each result and the progress counter commit together, so an interrupted
    batch resumes exactly where it stopped, without duplicate scans. A result that cannot be stored is listed
    as rejected, and the others are kept."""
    from ..models import ScanBatch

    with factory() as db:
        batch = db.get(ScanBatch, batch_id)
        if batch is None or batch.state in ("done", "failed"):
            return
        owner = db.get(User, batch.owner_id)
        batch.state = "running"
        db.commit()
        while batch.done < batch.total:
            chunk = batch.targets[batch.done:batch.done + BATCH_CHUNK]
            results = await scanner.scan_many(chunk, wordpress_requested=batch.wordpress)
            for target, r in zip(chunk, results):
                try:
                    if isinstance(r, TargetRejected):
                        batch.rejected = [*batch.rejected,
                                          {"input": target[:200], "error": r.code, "message": r.message}]
                    else:
                        scan = store_scan(db, r, user=owner, wordpress_requested=batch.wordpress)
                        scan.batch_id = batch.id
                    batch.done += 1
                    db.commit()
                except Exception as exc:  # noqa: BLE001 - one odd result must not fail the list
                    db.rollback()
                    log.error("Storing one result of list scan %s failed: %s", batch_id, type(exc).__name__)
                    batch.rejected = [*batch.rejected, {"input": target[:200], "error": "not_stored",
                                                        "message": "We could not save the result for this site."}]
                    batch.done += 1
                    db.commit()
        batch.state = "done"
        batch.finished_at = datetime.now(timezone.utc)
        db.add(AuditLog(user_id=owner.id if owner else None, action="scan_batch.done",
                        detail={"batch_id": batch.id, "total": batch.total, "rejected": len(batch.rejected)}))
        db.commit()
