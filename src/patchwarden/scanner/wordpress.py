"""WordPress plugin/theme check: WordPress.org lookup + a WPScan-style vulnerability feed.

The feed is a local JSON file (WP_VULN_FEED_PATH). The one shipped in
src/patchwarden/data/ is demo data with made-up IDs; swap in a real export when
you have one. The real WPScan API needs a paid token and is not used.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path

import httpx

from .detect import WpComponent

log = logging.getLogger(__name__)

WPORG_BASE = "https://api.wordpress.org"


MAX_LOOKUPS = 100  # WordPress.org lookups for one page; the page decides how many plugins it names
LOOKUPS_AT_ONCE = 10

_NUMBERS = re.compile(r"\d+(?:[.\-_]\d+)*")
_TAG = re.compile(r"[-_.~+ ]?(dev|alpha|a|beta|b|rc|pl|p)(?![a-z])[-_.]?(\d*)", re.IGNORECASE)
_TAG_RANK = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "pl": 5, "p": 5}  # 4: the release itself


def _version_key(text: str | None) -> tuple[tuple[int, ...], int, int] | None:
    """For comparing plugin versions in PHP's order (php.net, version_compare): 5.3.0-beta1 < 5.3.0-rc.2 < 5.3.0,
    except that 5.3 and 5.3.0 are the same release. None when there is no number to compare ("trunk")."""
    m = _NUMBERS.search(text or "")
    if m is None:
        return None
    # Digits past the 18th are cut: nobody numbers releases like that, and int() refuses very long text.
    numbers = [int(n[:18]) for n in re.split(r"[.\-_]", m[0])]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    tag = _TAG.match(text or "", m.end())
    if tag is None:
        return tuple(numbers), 4, 0
    return tuple(numbers), _TAG_RANK[tag[1].lower()], int(tag[2][:18] or 0)


@dataclass(frozen=True)
class FeedEntry:
    id: str
    kind: str
    slug: str
    title: str
    fixed_in: str | None
    severity: str
    cve: str | None = None


class VulnFeed:
    def __init__(self, name: str, entries: list[FeedEntry]):
        self.name = name
        self._by_key: dict[tuple[str, str], list[FeedEntry]] = {}
        for e in entries:
            self._by_key.setdefault((e.kind, e.slug), []).append(e)

    @classmethod
    def load(cls, path: Path) -> VulnFeed:
        data = json.loads(path.read_text())
        entries = [
            FeedEntry(
                id=item["id"],
                kind=item["type"],
                slug=item["slug"].lower(),
                title=item["title"],
                fixed_in=item.get("fixed_in"),
                severity=item.get("severity", "unknown"),
                cve=item.get("cve"),
            )
            for item in data.get("vulnerabilities", [])
        ]
        return cls(data.get("name", path.name), entries)

    def match(self, comp: WpComponent) -> list[dict]:
        hits = []
        installed = _version_key(comp.version_hint)
        for e in self._by_key.get((comp.kind, comp.slug), []):
            fixed = _version_key(e.fixed_in)
            if installed is None or (e.fixed_in and fixed is None):
                # We cannot see (or compare) the installed version: flag it, do not claim it.
                status = "check_needed"
            elif fixed is not None and installed >= fixed:
                continue
            else:  # older than the fix, or there is no fixed release yet
                status = "affected"
            hits.append({
                "id": e.id, "cve": e.cve, "title": e.title, "severity": e.severity,
                "fixed_in": e.fixed_in, "status": status,
            })
        return hits


class WordPressOrgClient:
    """Looks up public plugin/theme info. The host is fixed, never user-supplied."""

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None, timeout: float = 8.0):
        self._client = httpx.AsyncClient(base_url=WPORG_BASE, transport=transport, timeout=timeout, trust_env=False)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def info(self, kind: str, slug: str) -> dict | None:
        path = "/plugins/info/1.2/" if kind == "plugin" else "/themes/info/1.2/"
        action = "plugin_information" if kind == "plugin" else "theme_information"
        try:
            r = await self._client.get(path, params={"action": action, "request[slug]": slug})
        except httpx.HTTPError:
            log.info("WordPress.org lookup failed for %s %s", kind, slug)
            return {"lookup": "failed"}
        if r.status_code == 404:
            return None
        try:
            data = r.json()
        except ValueError:
            return {"lookup": "failed"}
        if not isinstance(data, dict) or data.get("error"):
            return None
        return {"lookup": "ok", "name": data.get("name"), "latest_version": data.get("version")}


async def check_components(
    components: list[WpComponent], feed: VulnFeed, wporg: WordPressOrgClient | None, *, seconds: float = 10.0
) -> list[dict]:
    """Every component is matched against the feed. WordPress.org is asked about the first MAX_LOOKUPS, a few at
    a time, for at most `seconds`; a lookup that was not made or not finished says {"lookup": "skipped"}."""
    deadline = asyncio.get_running_loop().time() + max(0.0, seconds)
    at_once = asyncio.Semaphore(LOOKUPS_AT_ONCE)

    async def look_up(n: int, comp: WpComponent) -> dict:
        if n >= MAX_LOOKUPS:
            return {"lookup": "skipped"}
        try:
            async with asyncio.timeout_at(deadline), at_once:
                info = await wporg.info(comp.kind, comp.slug)
        except TimeoutError:
            return {"lookup": "skipped"}
        return info if info is not None else {"lookup": "not_listed"}

    answers = await asyncio.gather(*(look_up(n, c) for n, c in enumerate(components))) if wporg is not None else []
    results = []
    for n, comp in enumerate(components):
        entry: dict = {"type": comp.kind, "slug": comp.slug, "version_hint": comp.version_hint}
        if wporg is not None:
            entry["wordpress_org"] = answers[n]
        entry["vulnerabilities"] = feed.match(comp)
        results.append(entry)
    return results
