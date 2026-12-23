"""The Scanner against the kinds of site it will meet: PHP applications, versions, proxies, redirects, names.

Everything runs through Scanner.scan (or the API) over real HTTP: see tests/support/php_targets.py.
Expected results come from SPEC.md section 4 ("status unknown, never a guessed version"), the risk table in
docs/TECHNICAL.md ("How the risk is scored"), and the behaviour of PHP, WordPress and HTTP named in each test.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from patchwarden.app import create_app
from patchwarden.models import Risk
from patchwarden.scanner.fetch import system_resolver
from patchwarden.scanner.service import Scanner, TargetRejected
from patchwarden.scanner.versions import assess, parse_version
from patchwarden.watchdog.feeds import NvdSource, version_affected

from ..support.php_targets import (
    BY_ID,
    TARGETS,
    TODAY,
    WP_GENERATOR,
    LocalWeb,
    PhpServer,
    WpOrg,
    make_scanner,
    needs_real_php,
    page,
    raw_response,
    real_php_version,
    redirect_to,
    scan,
    scan_many,
    sign_in,
    wp_asset,
)

FIXED_84 = [("X-Powered-By", "PHP/8.4.27")]
OLD_84 = [("X-Powered-By", "PHP/8.4.13")]


@pytest.fixture
def web():
    with LocalWeb() as w:
        yield w


@pytest.fixture
def api(settings, web, world, nvd, notifier):
    app = create_app(settings, scanner=make_scanner(settings, web), demo_world=world, notifier=notifier,
                     sources=[NvdSource(transport=httpx.MockTransport(nvd.handler))])
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def wp_components(outcome) -> set[tuple]:
    wp = outcome.findings.get("wordpress") or {"components": []}
    return {(c["type"], c["slug"], c["version_hint"]) for c in wp["components"]}


# --- every kind of site ---------------------------------------------------------

@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.id)
def test_catalogue(settings, web, target):
    web.add(target.host, target)
    o = scan(settings, web, target.host)

    assert (o.detected_version, o.risk) == (target.version, target.risk)
    assert o.findings["version_source"] == target.source
    if target.php_detected is not None:
        assert o.findings["php_detected"] is target.php_detected
    wp = o.findings.get("wordpress")
    assert bool(wp and wp["detected"]) is target.wordpress
    if target.wordpress and target.id != "wp-bedrock":
        # SPEC.md 4.4: "list installed plugin/theme slugs when the site exposes them".
        assert wp["core_version"] == target.core
        assert wp_components(o) == set(target.components)
    # README: the external scan is one homepage GET, with no login and no probing.
    assert [(r.method, r.path) for r in web.requests] == [("GET", "/")]
    # The SSRF check was on: the connection went to the checked public address.
    assert web.dialled == web.addresses[target.host]


def test_catalogue_as_one_list(settings, web):
    """All the sites in one scan_many: each result is the site's own, whatever its neighbours are."""
    for t in TARGETS:
        web.add(t.host, t)
    results = scan_many(settings, web, [t.host for t in TARGETS])
    assert [(r.domain, r.detected_version, r.risk) for r in results] == [(t.host, t.version, t.risk) for t in TARGETS]


def test_default_asset_version_is_not_a_plugin_version(settings, web):
    """WordPress puts its own version in ?ver= when a plugin gives none (wp_enqueue_style, $ver = false:
    "a version number is automatically added equal to current installed WordPress version").
    So ?ver=6.6.2 on a WordPress 6.6.2 page does not show the plugin's version, and docs/TECHNICAL.md says such a
    plugin is flagged "check needed". demo-gallery is vulnerable before 1.9.0 in the bundled feed."""
    web.add("wp.example", raw_response(OLD_84, page(
        WP_GENERATOR + '<link rel="stylesheet" href="/wp-includes/css/dashicons.min.css?ver=6.6.2" />'
        + wp_asset("/wp-content", "plugin", "demo-gallery", "6.6.2"))))
    wp = scan(settings, web, "wp.example").findings["wordpress"]
    gallery = next(c for c in wp["components"] if c["slug"] == "demo-gallery")
    assert [v["status"] for v in gallery["vulnerabilities"]] == ["check_needed"]


def test_known_wordpress_problem_is_flagged_on_any_host_name(settings, web):
    web.add("bakery.example", raw_response(OLD_84, page(
        wp_asset("/wp-content", "plugin", "demo-contact-form", "2.3.0")
        + wp_asset("/wp-content", "plugin", "demo-gallery", "1.9.2"))))
    org = WpOrg({"demo-gallery": {"name": "Demo Gallery", "version": "1.9.2"}})
    wp = scan(settings, web, "bakery.example", wporg=org).findings["wordpress"]
    by_slug = {c["slug"]: c for c in wp["components"]}
    assert [v["status"] for v in by_slug["demo-contact-form"]["vulnerabilities"]] == ["affected"]
    assert by_slug["demo-gallery"]["vulnerabilities"] == [] and wp["issues"] == 1
    assert by_slug["demo-gallery"]["wordpress_org"]["latest_version"] == "1.9.2"
    assert by_slug["demo-contact-form"]["wordpress_org"] == {"lookup": "not_listed"}
    assert sorted(org.lookups) == ["demo-contact-form", "demo-gallery"]


# --- PHP versions ---------------------------------------------------------------

@pytest.mark.parametrize("version,risk", [
    ("5.2.17", Risk.must_migrate), ("5.6.40", Risk.must_migrate), ("7.0.33", Risk.must_migrate),
    ("7.1.33", Risk.must_migrate), ("7.2.34", Risk.must_migrate), ("7.3.33", Risk.must_migrate),
    ("7.4.33", Risk.must_migrate), ("8.0.30", Risk.must_migrate), ("8.1.34", Risk.must_migrate),
    ("8.2.34", Risk.must_migrate), ("8.2.35", Risk.must_migrate),  # inside its last 90 days on TODAY
    ("8.3.0", Risk.patch_now), ("8.3.35", Risk.patch_now), ("8.3.36", Risk.safe),
    ("8.4.26", Risk.patch_now), ("8.4.27", Risk.safe), ("8.4.100", Risk.safe),
    ("8.5.11", Risk.patch_now), ("8.5.12", Risk.safe),
    # Not in the release table: recorded as seen, never scored.
    ("8.6.0", Risk.unknown), ("9.0.1", Risk.unknown), ("10.2.3", Risk.unknown),
    # Only the branch. 7.4 and 8.1 have no patched release at all, so the branch is enough.
    ("8.3", Risk.unknown), ("8.4", Risk.unknown), ("8.5", Risk.unknown), ("8.1", Risk.must_migrate),
    ("7.4", Risk.must_migrate),
])
def test_every_php_line(settings, web, version, risk):
    web.add("php.example", raw_response([("X-Powered-By", f"PHP/{version}")], page()))
    o = scan(settings, web, "php.example")
    assert (o.detected_version, o.risk) == (version, risk)


@pytest.mark.parametrize("version,risk", [
    ("8.1.2-1ubuntu2.14", Risk.must_migrate),
    ("8.4.13-1+deb12u1", Risk.patch_now),
    ("8.4.27-1+deb13u1", Risk.safe),
    ("8.3.36-1+ubuntu22.04.1+deb.sury.org+1", Risk.safe),
    ("7.0.33-0+deb9u12", Risk.must_migrate),
    ("8.3.20-1.el9.remi", Risk.patch_now),
    ("8.3.20-r0", Risk.patch_now),
    ("8.4.13-1.el8.cloudlinux", Risk.patch_now),
])
def test_distribution_builds(settings, web, version, risk):
    """docs/TECHNICAL.md: a distribution build is scored by its number, with a note about backported fixes.
    The endings are the package tags of Ubuntu, Debian, sury.org, Remi, Alpine and CloudLinux."""
    web.add("distro.example", raw_response([("Server", f"Apache/2.4.62 (Linux) PHP/{version} OpenSSL/3.0.15")], page()))
    o = scan(settings, web, "distro.example")
    assert (o.detected_version, o.risk, o.findings["version_source"]) == (version, risk, "server")
    if risk != Risk.must_migrate:
        assert any("backported" in n for n in o.findings["notes"])


PRE_RELEASES = ["8.4.27RC1", "8.4.27-dev", "8.4.27alpha1", "8.4.27beta2", "8.5.12RC1", "8.3.36RC2", "8.3.36-dev"]


@pytest.mark.parametrize("version", PRE_RELEASES)
def test_pre_release_of_a_fixed_version_is_not_safe(settings, web, version):
    """PHP's own order (php.net, version_compare): dev, then alpha, beta, RC, then the release itself.
    A pre-release comes before the release that carries the fix (SPEC.md 4.2: compare with the fixed versions)."""
    web.add("rc.example", raw_response([("X-Powered-By", f"PHP/{version}")], page()))
    o = scan(settings, web, "rc.example")
    assert o.detected_version == version
    assert o.risk != Risk.safe
    assert "includes the fix" not in o.findings["summary"]


def test_pre_release_of_a_fixed_82_does_not_claim_the_fix(settings, web):
    web.add("rc.example", raw_response([("X-Powered-By", "PHP/8.2.35RC1")], page()))
    o = scan(settings, web, "rc.example")
    assert o.risk == Risk.must_migrate
    assert "carries the fix" not in o.findings["summary"]


@pytest.mark.parametrize("version,affected", [("8.4.27RC1", True), ("8.4.27-dev", True), ("8.4.26", True),
                                              ("8.4.27", False), ("8.4.27-1+deb13u1", False)])
def test_watchdog_matches_pre_releases_like_php_does(version, affected):
    """Same order as above: 8.4.27RC1 is inside "8.4.0 up to, not including, 8.4.27"."""
    assert version_affected(version, [{"start_incl": "8.4.0", "end_excl": "8.4.27"}]) is affected


@pytest.mark.parametrize("headers,version,source", [
    ([("X-Powered-By", "ASP.NET"), ("X-Powered-By", "PHP/8.4.13")], "8.4.13", "x-powered-by"),
    ([("X-Powered-By", "PHP/8.4.13"), ("X-Powered-By", "PleskLin")], "8.4.13", "x-powered-by"),
    ([("X-Powered-By", "PleskLin"), ("X-Powered-By", "PHP/8.4.13")], "8.4.13", "x-powered-by"),
    ([("X-Powered-By", "PHP/8.4.13, PleskLin")], "8.4.13", "x-powered-by"),
    ([("X-Powered-By", "PHP/8.4.13, ASP.NET")], "8.4.13", "x-powered-by"),
    ([("X-Powered-By", "W3 Total Cache/2.7.6"), ("X-Powered-By", "PHP/8.4.13")], "8.4.13", "x-powered-by"),
    ([("x-pOwErEd-bY", "php/8.4.13")], "8.4.13", "x-powered-by"),
    ([("X-POWERED-BY", "Php/8.4.13")], "8.4.13", "x-powered-by"),
    ([("Server", "Apache/2.4.62 PHP/8.4.13"), ("X-Powered-By", "PleskLin")], "8.4.13", "server"),
    ([("Server", "nginx"), ("X-PHP-Version", "8.4.13")], "8.4.13", "x-php-version"),
])
def test_where_the_version_can_be(settings, web, headers, version, source):
    """Header names are case-insensitive and may repeat (RFC 9110 5.1 and 5.3)."""
    web.add("headers.example", raw_response(headers, page()))
    o = scan(settings, web, "headers.example")
    assert (o.detected_version, o.findings["version_source"], o.risk) == (version, source, Risk.patch_now)


@pytest.mark.parametrize("versions", [("8.4.27", "7.4.33"), ("7.4.33", "8.4.27")], ids="-then-".join)
def test_two_different_php_versions_are_not_called_safe(settings, web, versions):
    """A PHP front that passes on another PHP server's reply shows both versions. Which one is at risk cannot be
    told from outside, and one of them has no official fix: "safe" would be a guess (SPEC.md 4.1)."""
    web.add("two.example", raw_response([("X-Powered-By", f"PHP/{v}") for v in versions], page()))
    assert scan(settings, web, "two.example").risk != Risk.safe


# --- pages that are not a plain 200 ---------------------------------------------

@pytest.mark.parametrize("status", ["403 Forbidden", "404 Not Found", "500 Internal Server Error",
                                    "503 Service Unavailable", "401 Unauthorized", "202 Accepted"])
def test_error_pages_still_show_the_version(settings, web, status):
    """SPEC.md 4.1 reads the response headers: an error page has them too (a WAF, maintenance mode, a crash)."""
    web.add("down.example", raw_response(OLD_84, page(), status=status))
    o = scan(settings, web, "down.example")
    assert (o.detected_version, o.risk) == ("8.4.13", Risk.patch_now)
    assert o.findings["status_code"] == int(status[:3])


def test_error_page_without_a_version_is_unknown(settings, web):
    web.add("down.example", raw_response([("Server", "cloudflare")], "error code: 1020", status="403 Forbidden"))
    o = scan(settings, web, "down.example")
    assert (o.detected_version, o.risk) == (None, Risk.unknown)


def test_empty_body(settings, web):
    """PHP's "white page of death": headers, and nothing else."""
    web.add("white.example", raw_response(OLD_84, b""))
    assert scan(settings, web, "white.example").detected_version == "8.4.13"


# --- redirects ------------------------------------------------------------------

def test_http_to_https_and_apex_to_www(settings, web):
    def apex(request):
        if request.scheme == "http":
            return redirect_to("https://shop.example/", headers=[("X-Powered-By", "PHP/7.4.33")])
        return redirect_to("https://www.shop.example/", status="308 Permanent Redirect")

    web.add("shop.example", apex)
    web.add("www.shop.example", raw_response(FIXED_84, page()))
    o = scan(settings, web, "http://shop.example/")
    # The page the visitor ends on is the site; the redirecting server is not.
    assert (o.domain, o.detected_version, o.risk) == ("shop.example", "8.4.27", Risk.safe)
    assert o.findings["redirects"] == ["http://shop.example/", "https://shop.example/"]
    assert o.findings["final_url"] == "https://www.shop.example/"
    assert [(r.scheme, r.host) for r in web.requests] == [
        ("http", "shop.example"), ("https", "shop.example"), ("https", "www.shop.example")]


@pytest.mark.parametrize("location,path", [
    ("/en/", "/en/"), ("home.php", "/home.php"), ("?lang=en", "/?lang=en"), ("//shop.example/x", "/x"),
    ("HTTPS://SHOP.EXAMPLE/x", "/x"), ("https://shop.example:443/x", "/x"),
])
def test_relative_locations(settings, web, location, path):
    """RFC 9110 10.2.2: Location is a URI reference, resolved against the request's address."""
    web.add("shop.example", lambda r: redirect_to(location, status="302 Found") if r.path == "/"
            else raw_response(OLD_84, page()))
    assert scan(settings, web, "shop.example").detected_version == "8.4.13"
    assert [(r.path, r.host) for r in web.requests] == [("/", "shop.example"), (path, "shop.example")]


def test_as_many_redirects_as_allowed_then_one_more(settings, web):
    def hops(request):
        n = int(request.path.strip("/") or 0)
        return raw_response(OLD_84, page()) if n == limit else redirect_to(f"/{n + 1}", status="307 Temporary Redirect")

    web.add("hops.example", hops)
    limit = settings.scan_max_redirects
    assert scan(settings, web, "hops.example").detected_version == "8.4.13"
    limit += 1
    o = scan(settings, web, "hops.example")
    assert (o.risk, o.findings["error"]["code"]) == (Risk.unknown, "too_many_redirects")


def test_redirect_loop_is_unknown_and_stops(settings, web):
    web.add("loop.example", lambda r: redirect_to("https://loop.example/", headers=OLD_84))
    o = scan(settings, web, "loop.example")
    assert (o.detected_version, o.risk, o.findings["error"]["code"]) == (None, Risk.unknown, "too_many_redirects")
    assert len(web.requests) == settings.scan_max_redirects + 1


# --- what people type -----------------------------------------------------------

@pytest.mark.parametrize("typed", [
    "shop.example", "SHOP.Example", "shop.example.", "https://shop.example./", "HTTPS://Shop.Example",
    "  shop.example\n", "shop.example:443", "http://shop.example:80/", "shop.example/index.php?page=1&x=y",
    "https://shop.example/a%20b/?q=caf%C3%A9#top", "shop.example/café",
    "shop.example/login?next=https://shop.example/account",
])
def test_ways_to_write_an_address(settings, web, typed):
    web.add("shop.example", raw_response(OLD_84, page()))
    o = scan(settings, web, typed)
    assert (o.domain, o.detected_version) == ("shop.example", "8.4.13")
    assert web.requests[0].host in ("shop.example", "shop.example:443", "shop.example:80")


@pytest.mark.parametrize("typed", ["", "   ", "https://", "http://[::1", "shop.example:abc", "shop.example:99999",
                                   "shop\n.example", "xn--a.example", "."])
def test_not_an_address(settings, web, typed):
    with pytest.raises(TargetRejected) as exc:
        scan(settings, web, typed)
    assert exc.value.message and not web.requests


@pytest.mark.parametrize("typed,wire", [
    ("münchen.example", "xn--mnchen-3ya.example"), ("MÜNCHEN.example", "xn--mnchen-3ya.example"),
    ("https://xn--mnchen-3ya.example/", "xn--mnchen-3ya.example"), ("www.münchen.example", "www.xn--mnchen-3ya.example"),
    ("例え.example", "xn--r8jz45g.example"), ("пример.example", "xn--e1afmkfd.example"),
])
def test_international_domain_names(settings, web, typed, wire):
    """RFC 5890: on the wire (DNS, Host, TLS SNI) the name is its ASCII A-label form."""
    web.add(wire, raw_response(OLD_84, page()))
    o = scan(settings, web, typed)
    assert o.detected_version == "8.4.13"
    assert [r.host for r in web.requests] == [wire]


def test_redirect_to_an_international_domain_name(settings, web):
    web.add("muenchen.example", redirect_to("https://xn--mnchen-3ya.example/"))
    web.add("münchen.example", raw_response(OLD_84, page()))
    assert scan(settings, web, "muenchen.example").detected_version == "8.4.13"


def test_dns_is_asked_for_the_same_name_a_browser_uses(settings, web, monkeypatch):
    """faß.example and fass.example are two different domains (RFC 5894 7.2; UTS #46 non-transitional, as in every
    current browser). Looking up the wrong one would report another owner's PHP version."""
    asked = []
    real = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        name = host if isinstance(host, str) else (host or b"").decode()
        if not name.endswith(".example"):
            return real(host, *args, **kwargs)
        asked.append(name.encode("idna").decode())  # what CPython sends for a str host
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.9", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    web.add("faß.example", raw_response(OLD_84, page()))

    async def go():
        scanner = Scanner(settings, site_transport=web.transport, resolver=system_resolver)
        try:
            with contextlib.suppress(UnicodeError):  # a crash after the lookup has its own test above
                await scanner.scan("faß.example", today=TODAY)
        finally:
            await scanner.aclose()

    asyncio.run(go())
    assert asked == ["xn--fa-hia.example"]


# --- one site never sees another ------------------------------------------------

def test_cookies_do_not_travel_between_sites_on_one_address(settings, web):
    """Shared hosting and CDNs put many sites on one address. A cookie belongs to the host that set it
    (RFC 6265 5.3): sending it to a neighbour leaks one visitor session to another site."""
    shared = ["93.184.215.250"]
    web.add("first.example", raw_response([("Set-Cookie", "PHPSESSID=session-of-first; path=/")], page()), addresses=shared)
    web.add("second.example", raw_response(OLD_84, page()), addresses=shared)
    scan_many(settings, web, ["first.example", "second.example"], scan_concurrency=1)
    assert [r.header("cookie") for r in web.seen("second.example")] == [None]


# --- real PHP -------------------------------------------------------------------

@pytest.fixture(scope="module")
def php(tmp_path_factory):
    with PhpServer(tmp_path_factory.mktemp("php")) as server:
        yield server


@needs_real_php
@pytest.mark.parametrize("host,version,risk", [
    ("real-hidden.example", None, Risk.unknown),
    ("real-session.example", None, Risk.unknown),
    ("real-old.example", "7.4.33", Risk.must_migrate),
    ("real-plesk.example", "8.4.13", Risk.patch_now),
    ("real-error.example", "8.3.20", Risk.patch_now),
    ("real-gzip.example", "8.3.36", Risk.safe),
    ("real-latin1.example", "8.4.13", Risk.patch_now),
    ("real-redirect-hidden.example", "7.4.33", Risk.must_migrate),
    ("real-wordpress.example", "8.3.20", Risk.patch_now),
])
def test_real_php_server(settings, web, php, host, version, risk):
    web.add_php(host, php.port)
    web.add_php("real-old.example", php.port)
    o = scan(settings, web, host)
    assert "error" not in o.findings
    assert (o.detected_version, o.risk) == (version, risk)
    assert o.findings["php_detected"] is (host != "real-hidden.example")
    if host in ("real-gzip.example", "real-latin1.example", "real-wordpress.example"):
        assert wp_components(o) == {("plugin", "contact-form-7", "5.9.8")}


@needs_real_php
def test_real_php_default_settings_show_the_exact_version(settings, web, php):
    """php.net: expose_php is on by default, and PHP then sends X-Powered-By with PHP_VERSION."""
    web.add_php("real-default.example", php.port)
    o = scan(settings, web, "real-default.example")
    assert (o.detected_version, o.findings["version_source"]) == (real_php_version(), "x-powered-by")


@needs_real_php
def test_real_php_redirect_to_another_domain_keeps_its_own_version(settings, web, php):
    """PHP sends X-Powered-By with a redirect too. A domain that names its own version keeps it: the version at the
    other end belongs to somebody else (decision on ISS-0009). It is still mentioned."""
    web.add_php("real-redirect.example", php.port)
    web.add_php("real-old.example", php.port)
    o = scan(settings, web, "real-redirect.example")
    assert (o.domain, o.detected_version) == ("real-redirect.example", real_php_version())
    assert o.risk == assess(parse_version(real_php_version()), today=TODAY).risk
    assert any("real-old.example" in n and "7.4.33" in n for n in o.findings["notes"])


@needs_real_php
def test_second_scan_of_a_php_session_site_says_the_same(settings, web, php):
    """PHP sends Set-Cookie: PHPSESSID only to a visitor who does not send it back. Every scan is a new visitor
    (SPEC.md 4.5: "scans are re-runnable"), so a daily check keeps seeing PHP."""
    web.add_php("real-session.example", php.port)
    first, second = scan_many(settings, web, ["real-session.example"] * 2, scan_concurrency=1)
    assert first.findings["php_detected"] is True
    assert second.findings["php_detected"] is True


# --- the API and the report -----------------------------------------------------

def _report(api, share_url: str) -> str:
    link = urlsplit(share_url)
    r = TestClient(api.app).get(f"{link.path}?{link.query}", headers={"Accept": "text/html"})
    assert r.status_code == 200
    return r.text


@pytest.mark.parametrize("target_id,shown,badge", [
    ("plain-php", "PHP 8.4.13", "risk-patch_now"), ("wp-subdirectory", "PHP 8.4.27", "risk-safe"),
    ("drupal7-exposed", "PHP 7.4.33", "risk-must_migrate"), ("laravel-hidden", "Hidden", "risk-unknown"),
    ("mediawiki", "Hidden", "risk-unknown"), ("behind-cloudflare", "Hidden", "risk-unknown"),
])
def test_api_and_report(api, web, target_id, shown, badge):
    target = BY_ID[target_id]
    web.add(target.host, target)
    r = api.post("/api/scans", json={"domain": target.host})
    assert r.status_code == 201, r.text
    body = r.json()["scans"][0]
    assert (body["domain"], body["detected_version"], body["risk"]) == (target.host, target.version, target.risk.value)
    html = _report(api, body["share_url"])
    for text in ("Your version", "Your risk", "What to do next", target.host, shown, badge):
        assert text in html
    assert ("This is a WordPress site" in html or "plugin(s) and theme(s)" in html) is target.wordpress


def test_csv_of_varied_sites(api, web):
    """SPEC.md 4: POST /api/scans accepts a CSV of domains; each one is stored with its own result."""
    for t in TARGETS:
        web.add(t.host, t)
    csv = "domain\n" + "".join(f"{t.host}\n" for t in TARGETS)
    auth = sign_in(api)
    r = api.post("/api/scans", files={"file": ("sites.csv", csv.encode(), "text/csv")}, headers=auth)
    assert r.status_code == 202, r.text
    body = api.get(r.json()["status_url"], headers=auth).json()
    assert (body["state"], body["count"], body["rejected"]) == ("done", len(TARGETS), [])
    assert {s["domain"]: s["detected_version"] for s in body["scans"]} == {t.host: t.version for t in TARGETS}
