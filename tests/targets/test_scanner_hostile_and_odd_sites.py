"""Sites that are broken, badly configured, or built to hurt the scanner.

The rule under test: one odd site never breaks a scan, a list, or the hourly Watchdog run for other sites.
- SPEC.md 10: every endpoint returns JSON errors {"error", "message"}; SPEC.md 4.1: "status unknown, never a guess".
- docs/TECHNICAL.md, "SSRF protection": a 10 s overall time limit and a 1 MB body cap per scan.
- README.md: the Watchdog re-checks every protected site every day and matches new CVEs every hour.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from patchwarden.app import create_app
from patchwarden.models import Alert, Risk, Scan, Site, WatchCheck
from patchwarden.scanner.service import ScanOutcome, TargetRejected
from patchwarden.watchdog.feeds import NvdSource

from ..spec.test_phase3_acceptance import nvd_item
from ..support.php_targets import (
    WP_GENERATOR,
    LocalWeb,
    Responder,
    WpOrg,
    make_scanner,
    monitor,
    page,
    raw_response,
    redirect_to,
    scan,
    scan_many,
    sign_in,
    wp_asset,
)

PROJECT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 11, 2, 6, 0, tzinfo=UTC)
OLD_84 = [("X-Powered-By", "PHP/8.4.13")]
WP_PAGE = page(WP_GENERATOR + wp_asset("/wp-content", "plugin", "contact-form-7", "5.9.8"))


@pytest.fixture
def web():
    with LocalWeb() as w:
        w.add("good-one.example", raw_response(OLD_84, page()))
        w.add("good-two.example", raw_response([("X-Powered-By", "PHP/8.3.36")], page()))
        yield w


@pytest.fixture
def api(settings, web, world, nvd, notifier):
    app = create_app(settings, scanner=make_scanner(settings, web, scan_timeout_seconds=2.0), demo_world=world,
                     notifier=notifier, sources=[NvdSource(transport=httpx.MockTransport(nvd.handler))])
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


# --- the odd sites --------------------------------------------------------------

@dataclass(frozen=True)
class Odd:
    id: str
    reply: bytes | Responder
    honest: tuple[str | None, ...] | None  # the versions an honest scan may report; None: not checked
    host: str = "odd.example"


SHOWN = ("8.4.13",)  # the headers say it and nothing is in the way
HIDDEN = (None,)
EITHER = ("8.4.13", None)  # a broken reply: the version from its headers, or "we could not read this site"


def charset(value: str, body: bytes = b"<html><body>Caf\xe9</body></html>") -> bytes:
    return raw_response(OLD_84, body, content_type=f"text/html; charset={value}")


def encoded(encoding: str, body: bytes) -> bytes:
    return raw_response([*OLD_84, ("Content-Encoding", encoding)], body)


def php(version: str) -> bytes:
    return raw_response([("X-Powered-By", f"PHP/{version}")], page())


GZIPPED = gzip.compress(WP_PAGE.encode() * 50)

# The page text is only used to look for WordPress. The version comes from the headers (SPEC.md 4.1), so a page
# with a strange charset still has a version. Browsers fall back to a default for unknown labels (WHATWG Encoding).
ODD_SITES = [
    Odd("charset-unknown", charset("bogus"), SHOWN),
    Odd("charset-mysql-name", charset("utf8mb4"), SHOWN),  # the MySQL name, copied into default_charset
    Odd("charset-none", charset("none"), SHOWN),
    Odd("charset-sent-twice", charset("UTF-8, text/html"), SHOWN),
    Odd("charset-unknown-to-python", charset("iso-8859-8-i"), SHOWN),  # valid on the web (WHATWG)
    Odd("charset-not-text-hex", charset("hex"), SHOWN),  # names of Python codecs that are not text encodings
    Odd("charset-not-text-zlib", charset("zlib"), SHOWN),
    Odd("charset-codec-that-fails", charset("undefined"), SHOWN),
    Odd("charset-empty", charset(""), SHOWN),
    Odd("charset-very-long", charset("a" * 3000), SHOWN),
    Odd("charset-utf16", charset("utf-16", page().encode("utf-16")), SHOWN),
    Odd("charset-utf16-odd-length", charset("utf-16", page().encode("utf-16") + b"x"), SHOWN),
    Odd("charset-wrong-utf8-for-latin1", charset("utf-8"), SHOWN),
    Odd("charset-latin1", charset("ISO-8859-1"), SHOWN),
    Odd("no-content-type", raw_response(OLD_84, b"\x00\xff\xfe\x80", content_type=None), SHOWN),

    Odd("gzip", encoded("gzip", GZIPPED), SHOWN),
    Odd("gzip-cut-short", encoded("gzip", GZIPPED[: len(GZIPPED) // 2]), EITHER),
    Odd("gzip-label-on-plain-text", encoded("gzip", WP_PAGE.encode()), EITHER),
    Odd("deflate-label-on-plain-text", encoded("deflate", WP_PAGE.encode()), EITHER),
    Odd("gzip-empty-body", encoded("gzip", b""), SHOWN),
    Odd("gzip-bomb", encoded("gzip", gzip.compress(b"\0" * 30_000_000)), EITHER),
    Odd("brotli-we-did-not-ask-for", encoded("br", b"\x8b\x02\x80\x3c\x68\x74\x6d\x6c\x3e\x03"), EITHER),
    Odd("encoding-unknown", encoded("snappy", b"\xff\x06\x00\x00sNaPpY"), EITHER),

    Odd("body-cut-short", raw_response(OLD_84, "<html>", length=5000), EITHER),
    Odd("bad-chunk", b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.4.13\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc", EITHER),
    Odd("closes-at-once", b"", HIDDEN),
    Odd("not-http", b"\x16\x03\x01\x02\x00\x01\x00", HIDDEN),
    Odd("no-reason-phrase", b"HTTP/1.1 200\r\nX-Powered-By: PHP/8.4.13\r\n\r\nhi", SHOWN),
    Odd("headers-too-big", raw_response([*OLD_84, ("X-Big", "a" * 200_000)], page()), EITHER),
    Odd("early-hints", b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n" + php("8.4.13"), SHOWN),

    # Over 4,300 digits int() refuses the text (docs.python.org, "Integer string conversion length limitation").
    Odd("version-huge-patch", php("8.4." + "9" * 5000), None),
    Odd("version-huge-minor", php("8." + "9" * 5000), None),
    Odd("version-huge-major", php("9" * 5000 + ".1.1"), None),
    Odd("version-large-numbers", php("999999.888888.777777"), ("999999.888888.777777",)),
    Odd("version-words", php("unknown"), HIDDEN),
    Odd("version-placeholder", php("x.y.z"), HIDDEN),
    Odd("version-major-only", php("8"), HIDDEN),
    Odd("version-nothing", raw_response([("X-Powered-By", "PHP/")], page()), HIDDEN),

    Odd("location-bad-idn", redirect_to("http://xn--a/", headers=OLD_84), EITHER),
    Odd("location-javascript", redirect_to("javascript:location.reload()", headers=OLD_84), EITHER),
    Odd("location-mailto", redirect_to("mailto:info@odd.example", headers=OLD_84), EITHER),
    Odd("location-bad-port", redirect_to("https://odd.example:port/", headers=OLD_84), EITHER),
    Odd("location-bad-ipv6", redirect_to("http://[bad/", headers=OLD_84), EITHER),
    Odd("location-no-host", redirect_to("https:///index.php", headers=OLD_84), EITHER),
    Odd("location-too-long", redirect_to("/" + "a" * 70_000, headers=OLD_84), EITHER),
    Odd("location-control-character", redirect_to("/\x01", headers=OLD_84), EITHER),
    Odd("location-empty", redirect_to("", headers=OLD_84), EITHER),
    Odd("international-name", php("8.4.13"), SHOWN, host="bücher.example"),
]
BY_ID = {o.id: o for o in ODD_SITES}
# One per kind of trouble, for the slower tests that go through a list, the API and the Watchdog.
KINDS = ["charset-unknown", "charset-not-text-hex", "charset-codec-that-fails", "gzip-label-on-plain-text",
         "body-cut-short", "not-http", "version-huge-patch", "location-bad-idn", "location-javascript",
         "international-name"]


def assert_storable(outcome: ScanOutcome) -> None:
    """Fits the scans and sites tables. PostgreSQL (production, SPEC.md 2) refuses text longer than its column;
    SQLite, used here, would hide that."""
    for value, column in ((outcome.detected_version, Scan.detected_version), (outcome.scanned_url, Scan.scanned_url),
                          (outcome.domain, Site.domain)):
        assert value is None or len(value) <= column.type.length
    json.dumps([outcome.raw_headers, outcome.findings])


@pytest.mark.parametrize("odd", ODD_SITES, ids=lambda o: o.id)
def test_scan_always_answers(settings, web, odd):
    web.add(odd.host, odd.reply)
    o = scan(settings, web, odd.host)  # TargetRejected would be wrong here: the address itself is fine
    assert isinstance(o, ScanOutcome) and o.findings["summary"] and o.findings["next_step"]
    if odd.honest is not None:
        assert o.detected_version in odd.honest
    if o.detected_version is None:
        assert o.risk == Risk.unknown
    assert_storable(o)


@pytest.mark.parametrize("encoding,label", [("utf-16", "utf-16"), ("latin-1", "ISO-8859-1"), ("utf-8", "UTF-8"),
                                            ("cp1251", "windows-1251"), ("shift_jis", "Shift_JIS")])
def test_wordpress_is_seen_in_any_real_charset(settings, web, encoding, label):
    web.add("wp.example", raw_response(OLD_84, WP_PAGE.encode(encoding), content_type=f"text/html; charset={label}"))
    wp = scan(settings, web, "wp.example").findings["wordpress"]
    assert (wp["core_version"], [c["slug"] for c in wp["components"]]) == ("6.6.2", ["contact-form-7"])


def test_gzip_page_is_read(settings, web):
    web.add("wp.example", encoded("gzip", GZIPPED))
    assert scan(settings, web, "wp.example").findings["wordpress"]["core_version"] == "6.6.2"


def test_very_long_version_suffix_can_be_stored(settings, web):
    """The number in front is readable, so the risk is known. What is kept has to fit scans.detected_version."""
    web.add("long.example", php("8.4.13-1+" + "a" * 300))
    o = scan(settings, web, "long.example")
    assert o.risk == Risk.patch_now and o.detected_version.startswith("8.4.13")
    assert_storable(o)


# --- size and time --------------------------------------------------------------

def test_body_over_the_cap_is_cut_and_still_scanned(settings, web):
    sent = []

    def endless(_request):
        yield b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.4.13\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"
        yield WP_PAGE.encode()
        for _ in range(2000):  # 128 MB if anybody reads it all
            sent.append(65536)
            yield b" " * 65536

    web.add("big.example", endless)
    o = scan(settings, web, "big.example")
    assert (o.detected_version, o.findings["wordpress"]["core_version"]) == ("8.4.13", "6.6.2")
    # The rest was left unread: only what fits in the cap and in socket buffers was ever sent.
    assert sum(sent) < 64_000_000


@pytest.mark.parametrize("where", ["body", "headers", "before-the-answer"])
def test_slow_site_stops_at_the_time_limit(settings, web, where):
    """Bytes keep coming, so no single read times out: only the overall limit ends it."""
    def drip(_request):
        if where != "before-the-answer":
            yield b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.4.13\r\n"
        if where == "body":
            yield b"\r\n"
        for i in range(400):
            if web.closing.wait(0.05):
                return
            if where != "before-the-answer":
                yield b"x" if where == "body" else b"X-Drip-%d: 1\r\n" % i

    web.add("slow.example", drip)
    started = time.monotonic()
    good, slow = scan_many(settings, web, ["good-one.example", "slow.example"], scan_timeout_seconds=0.5)
    assert time.monotonic() - started < 5  # the site itself would take 20 seconds
    assert (slow.risk, slow.findings["error"]["code"]) == (Risk.unknown, "timeout")
    assert good.detected_version == "8.4.13"


def _plugins_page(count: int, extra: str = "") -> bytes:
    return raw_response(OLD_84, page(WP_GENERATOR + extra + "".join(
        wp_asset("/wp-content", "plugin", f"a-plugin-{i:04d}", "1.0") for i in range(count))))


def test_page_with_hundreds_of_plugins_does_not_cause_hundreds_of_lookups(settings, web):
    """The page decides how many lookups we send to WordPress.org, one after another, each up to 8 seconds, and a
    free scan needs no account. Real sites show tens of plugins: 100 lookups for one page is a generous limit."""
    web.add("many.example", _plugins_page(600))
    org = WpOrg()
    o = scan(settings, web, "many.example", wporg=org)
    assert o.findings["wordpress"]["detected"] is True
    assert 0 < len(org.lookups) <= 100


def test_known_problem_is_flagged_among_hundreds_of_plugins(settings, web):
    """SPEC.md 4.4: "flag any with known CVEs". The match is against a local file, so no lookup limit excuses a miss."""
    web.add("many.example", _plugins_page(600, wp_asset("/wp-content", "plugin", "demo-contact-form", "2.3.0")))
    wp = scan(settings, web, "many.example").findings["wordpress"]
    assert wp["issues"] == 1


HOSTILE_HTML = {
    # Asset addresses with no closing quote, a meta tag that never ends, and tag openings with no end.
    "unquoted-assets": "/wp-content/plugins/a/" * 45_000,
    "endless-generator-tag": '<meta name="generator" ' * 43_000,
    "endless-meta-tags": "<meta" * 199_000,
    # For comparison: an ordinary page of the same size.
    "ordinary-large-page": WP_GENERATOR + wp_asset("/wp-content", "plugin", "akismet", "5.3") * 9_000,
}

_TIMED_SCAN = """
import asyncio, sys, time
from datetime import date
import httpx
from patchwarden.config import load_settings
from patchwarden.scanner.service import Scanner

html = sys.stdin.buffer.read()
settings = load_settings(load_dotenv_file=False)
assert len(html) <= settings.scan_max_body_bytes

async def resolver(host, port):
    return ["93.184.215.14"]

async def go():
    reply = lambda r: httpx.Response(200, headers={"X-Powered-By": "PHP/8.4.13"}, content=html)
    scanner = Scanner(settings, site_transport=httpx.MockTransport(reply), resolver=resolver,
                      wporg_transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    started = time.process_time()
    outcome = await scanner.scan("hostile.example", today=date(2026, 11, 2))
    print(outcome.detected_version, time.process_time() - started)

asyncio.run(go())
"""


@pytest.fixture(scope="module")
def timed_scans(tmp_path_factory) -> dict[str, str]:
    """Scan every page above in its own process, all at the same time. "" means it did not finish."""
    folder = tmp_path_factory.mktemp("timed")
    script = folder / "timed_scan.py"
    script.write_text(_TIMED_SCAN)
    env = {**os.environ, "APP_ENV": "test", "DATABASE_URL": "sqlite://", "PYTHONPATH": str(PROJECT / "src")}
    running = {}
    for name, html in HOSTILE_HTML.items():
        (folder / name).write_text(html)
        with (folder / name).open("rb") as stdin:
            running[name] = subprocess.Popen([sys.executable, str(script)], stdin=stdin, env=env,
                                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    deadline = time.monotonic() + 8
    results = {}
    for name, process in running.items():
        try:
            results[name] = process.communicate(timeout=max(0.1, deadline - time.monotonic()))[0]
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            results[name] = ""
    return results


@pytest.mark.parametrize("name", HOSTILE_HTML)
def test_html_cannot_make_the_scan_slow(timed_scans, name):
    """All inside the 1 MB cap. The work happens in one step that the 10 s time limit cannot interrupt, and that
    stops every other request too, so it runs in its own process here. CPU time is measured, not waiting time."""
    output = timed_scans[name]
    assert output, "the scan of one 1 MB page was still running after 8 seconds"
    version, _, seconds = output.splitlines()[-1].partition(" ")  # log lines come before the result
    assert version == "8.4.13", output
    assert float(seconds) < 2


# --- IPv6 -----------------------------------------------------------------------

def test_ipv6_only_host(settings, web):
    web.add("six.example", raw_response(OLD_84, page()), addresses=["2606:4700:4700::1111"])
    assert scan(settings, web, "six.example").detected_version == "8.4.13"
    assert web.dialled == ["2606:4700:4700::1111"]
    assert web.requests[0].host == "six.example"


def test_ipv6_only_host_with_an_internal_address_is_refused(settings, web):
    web.add("six.example", raw_response(OLD_84, page()), addresses=["2606:4700:4700::1111", "fd00::1"])
    with pytest.raises(TargetRejected) as exc:
        scan(settings, web, "six.example")
    assert exc.value.code == "blocked_private" and not web.dialled


def test_ipv6_address_typed_directly(settings, web):
    """RFC 9110 7.2 and RFC 3986 3.2.2: in the Host header an IPv6 address stands in square brackets. Web servers
    answer 400 without them."""
    web.sites["[2606:4700:4700::1111]"] = lambda _request: raw_response(OLD_84, page())
    scan(settings, web, "http://[2606:4700:4700::1111]/")
    assert [r.host for r in web.requests] == ["[2606:4700:4700::1111]"]


# --- neighbours -----------------------------------------------------------------

@pytest.mark.parametrize("kind", KINDS)
def test_scan_many_keeps_the_neighbours(settings, web, kind):
    odd = BY_ID[kind]
    web.add(odd.host, odd.reply)
    first, middle, last = scan_many(settings, web, ["good-one.example", odd.host, "good-two.example"])
    assert (first.detected_version, last.detected_version) == ("8.4.13", "8.3.36")
    assert isinstance(middle, (ScanOutcome, TargetRejected))


def test_scan_many_keeps_the_neighbours_of_an_unforeseen_error(settings, web):
    """Whatever goes wrong while reading one site stays with that site."""
    web.add("odd.example", b"")
    web.broken["odd.example"] = RuntimeError("something nobody thought of")
    results = scan_many(settings, web, ["good-one.example", "odd.example", "good-two.example"])
    assert (results[0].detected_version, results[2].detected_version) == ("8.4.13", "8.3.36")


@pytest.mark.parametrize("kind", KINDS)
def test_csv_batch_keeps_the_neighbours(api, web, kind):
    odd = BY_ID[kind]
    web.add(odd.host, odd.reply)
    auth = sign_in(api)
    csv = f"domain\ngood-one.example\n{odd.host}\ngood-two.example\n"
    r = api.post("/api/scans", files={"file": ("sites.csv", csv.encode(), "text/csv")}, headers=auth)
    assert r.status_code == 202, r.text
    body = api.get(r.json()["status_url"], headers=auth).json()
    versions = {s["domain"]: s["detected_version"] for s in body["scans"]}
    assert versions.get("good-one.example") == "8.4.13" and versions.get("good-two.example") == "8.3.36", body
    assert body["state"] == "done"
    assert body["count"] + len(body["rejected"]) == 3


@pytest.mark.parametrize("kind", KINDS)
def test_api_answers_in_plain_language(api, web, kind):
    odd = BY_ID[kind]
    web.add(odd.host, odd.reply)
    r = api.post("/api/scans", json={"domain": odd.host})
    assert r.status_code == 201, r.text
    assert r.json()["scans"][0]["summary"]


# --- the Watchdog ---------------------------------------------------------------

def _tick(api, nvd) -> None:
    """The hourly job, with one new CVE in the feed that matches good-one (PHP 8.4.13) only."""
    nvd.items.append(nvd_item("CVE-2026-999100", start="8.4.0", end_excl="8.4.27"))
    asyncio.run(api.app.state.watchdog.tick(NOW))


def _assert_good_sites_were_watched(api, nvd, sites: dict[str, int]) -> None:
    with api.app.state.sessionmaker() as db:
        checks = {c.site_id: c.detected_version for c in db.query(WatchCheck).filter_by(kind="version")}
        alerted = {a.site_id for a in db.query(Alert).filter_by(cve_id="CVE-2026-999100")}
    seen = {"good-one": checks.get(sites["good-one.example"]), "good-two": checks.get(sites["good-two.example"]),
            "cve_feed_polled": bool(nvd.requests)}
    assert seen == {"good-one": "8.4.13", "good-two": "8.3.36", "cve_feed_polled": True}
    assert sites["good-one.example"] in alerted and sites["good-two.example"] not in alerted


@pytest.mark.parametrize("kind", KINDS)
def test_watchdog_hour_survives_one_odd_site(api, web, nvd, kind):
    odd = BY_ID[kind]
    web.add(odd.host, odd.reply)
    auth = sign_in(api)
    sites = {h: monitor(api, auth, h) for h in ("good-one.example", odd.host, "good-two.example")}
    _tick(api, nvd)
    _assert_good_sites_were_watched(api, nvd, sites)


def test_watchdog_hour_survives_an_unforeseen_error(api, web, nvd):
    web.add("odd.example", b"")
    web.broken["odd.example"] = RuntimeError("something nobody thought of")
    auth = sign_in(api)
    sites = {h: monitor(api, auth, h) for h in ("good-one.example", "odd.example", "good-two.example")}
    _tick(api, nvd)
    _assert_good_sites_were_watched(api, nvd, sites)


# --- the report -----------------------------------------------------------------

SCRIPT = "<script>alert(1)</script>"
IMG = "<img src=x onerror=alert(2)>"


def test_html_in_headers_is_shown_as_text(api, web):
    """The reader of a report is the site's owner or their agency; the site's headers may be an attacker's."""
    web.add("xss.example", raw_response(
        [("X-Powered-By", f"PHP/8.4.13{SCRIPT}"), ("Server", IMG), ("X-Note", f'"\'>{SCRIPT}'),
         (f"X-{'a' * 10}", "{{ 7*7 }}")],
        page(WP_GENERATOR + wp_asset("/wp-content", "plugin", "demo-contact-form", "2.3.0"))))
    auth = sign_in(api)
    body = api.post("/api/scans", json={"domain": "xss.example"}, headers=auth).json()["scans"][0]
    with api.app.state.sessionmaker() as db:  # a verified owner sees everything, headers included
        db.get(Site, body["site_id"]).verified_at = NOW
        db.commit()

    link = urlsplit(body["share_url"])
    html = TestClient(api.app).get(f"{link.path}?{link.query}", headers={"Accept": "text/html"}).text
    assert "PHP 8.4.13" in html and "x-note" in html  # the full report, not a cut-down one
    api.post("/dashboard/login", data={"email": "owner@example.com", "password": "correct horse battery"})
    sites_page = api.get("/dashboard/sites").text
    assert "xss.example" in sites_page
    for text in (html, sites_page):
        assert SCRIPT not in text and "<img src=x" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "&lt;img src=x onerror=alert(2)&gt;" in html
    assert "{{ 7*7 }}" in html and "49</td>" not in html


def test_html_in_a_plugin_name_is_shown_as_text(settings, web, world, notifier):
    web.add("wp.example", raw_response(OLD_84, page(wp_asset("/wp-content", "plugin", "some-plugin", "1.0"))))
    scanner = make_scanner(settings, web, WpOrg({"some-plugin": {"name": f"Nice {SCRIPT}", "version": "1.0"}}))
    app = create_app(settings, scanner=scanner, demo_world=world, notifier=notifier, sources=[])
    with TestClient(app) as api:
        auth = sign_in(api)
        body = api.post("/api/scans", json={"domain": "wp.example"}, headers=auth).json()["scans"][0]
        with app.state.sessionmaker() as db:
            db.get(Site, body["site_id"]).verified_at = NOW
            db.commit()
        html = api.get(f"/scans/{body['id']}", headers={**auth, "Accept": "text/html"}).text
    assert "Nice &lt;script&gt;" in html and SCRIPT not in html
