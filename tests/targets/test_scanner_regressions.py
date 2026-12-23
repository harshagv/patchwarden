"""One group of tests per fixed scanner or Watchdog issue that no other test covers. ISS-NNNN is the issue's number.

Each group was run against the code from before the fixes and failed there for the reason in its issue. Tests marked
"guard" pass on both: they hold what the fix must not change.
"""

from __future__ import annotations

import asyncio
import json
import re
import ssl
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import anyio
import certifi
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from patchwarden.app import create_app
from patchwarden.commerce import sbom
from patchwarden.models import Alert, Platform, Risk, Scan, Site, WatchCheck
from patchwarden.patch.service import run_checks
from patchwarden.scanner.fetch import BlockedTarget, FetchError, SafeFetcher
from patchwarden.scanner.service import TargetRejected
from patchwarden.watchdog.feeds import NvdSource

from ..conftest import demo
from ..spec.test_phase2_acceptance import add_site
from ..support.php_targets import (
    LocalWeb,
    make_scanner,
    page,
    raw_response,
    redirect_to,
    scan,
    sign_in,
    wp_asset,
)

NOW = datetime(2026, 11, 2, 6, 0, tzinfo=UTC)
OLD_84 = [("X-Powered-By", "PHP/8.4.13")]
PHP_74 = [("X-Powered-By", "PHP/7.4.33")]
API_LINK = ("Link", '<https://wp.example/wp-json/>; rel="https://api.w.org/"')


@pytest.fixture
def web():
    with LocalWeb() as w:
        yield w


@pytest.fixture
def api(settings, web, world, nvd, notifier) -> Iterator[TestClient]:
    app = create_app(settings, scanner=make_scanner(settings, web), demo_world=world, notifier=notifier,
                     sources=[NvdSource(transport=httpx.MockTransport(nvd.handler))])
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def with_fetcher(settings, web: LocalWeb, use):
    """Run `use(fetcher)` with the scanner's own fetcher."""
    async def go():
        scanner = make_scanner(settings, web)
        try:
            return await use(scanner.fetcher)
        finally:
            await scanner.aclose()

    return asyncio.run(go())


def dashboard(api) -> str:
    """Log in to the dashboard. Returns the CSRF token for its forms."""
    api.post("/dashboard/login", data={"email": "owner@example.com", "password": "correct horse battery"})
    return re.search(r'name="csrf" value="([0-9a-f]+)"', api.get("/dashboard/sites").text).group(1)


def add_scan(api, site_id: int, version: str | None, risk: Risk, *, wordpress: dict | None = None,
             verified: bool = False, created_at: datetime | None = None) -> int:
    with api.app.state.sessionmaker() as db:
        site = db.get(Site, site_id)
        if verified:
            site.verified_at, site.verify_method = NOW, "dns"
        row = Scan(site_id=site_id, detected_version=version, risk=risk, raw_headers={},
                   scanned_url=f"https://{site.domain}", findings={"summary": "s", "next_step": "n", "cves": [],
                                                                  **({"wordpress": wordpress} if wordpress else {})},
                   created_at=created_at or datetime.now(UTC))
        db.add(row)
        db.commit()
        return row.id


# --- ISS-0009: a redirect to another domain ---------------------------------------

@pytest.mark.parametrize("own,other,risk", [("7.4.33", "8.4.27", Risk.must_migrate), ("8.4.27", "7.4.33", Risk.safe)])
def test_0009_a_domain_keeps_its_own_version_when_it_redirects_elsewhere(settings, web, own, other, risk):
    web.add("old-brand.example", redirect_to("https://new-brand.example/", headers=[("X-Powered-By", f"PHP/{own}")]))
    web.add("new-brand.example", raw_response([("X-Powered-By", f"PHP/{other}")], page()))
    o = scan(settings, web, "old-brand.example")
    assert (o.domain, o.detected_version, o.risk) == ("old-brand.example", own, risk)
    assert any("new-brand.example" in n and other in n for n in o.findings["notes"])
    assert o.raw_headers["x-powered-by"] == f"PHP/{own}"  # the evidence shown is the evidence used


def test_0009_guard_without_an_own_version_the_last_page_counts(settings, web):
    web.add("old-brand.example", redirect_to("https://new-brand.example/", headers=[("Server", "nginx")]))
    web.add("new-brand.example", raw_response(OLD_84, page()))
    assert scan(settings, web, "old-brand.example").detected_version == "8.4.13"


# --- ISS-0030: webhook answers ----------------------------------------------------

def test_0030_a_webhook_answer_is_not_read_into_memory(settings, web):
    sent = []

    def endless(_request):
        yield b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
        for _ in range(1000):  # 64 MB if anybody reads it all
            sent.append(65536)
            yield b"x" * 65536

    web.add("hook.example", endless)
    assert with_fetcher(settings, web, lambda f: f.post_json("https://hook.example/x", b'{"a":1}')) == 200
    assert [r.method for r in web.requests] == ["POST"]
    assert sum(sent) < 32_000_000  # what fits in socket buffers, not the whole answer


# --- ISS-0031: more than one address ----------------------------------------------

V4 = [f"93.184.216.{n}" for n in range(1, 11)]
V6 = [f"2606:4700::{n}" for n in range(1, 11)]
PRIVATE = ["10.0.0.5", "127.0.0.1", "169.254.169.254", "::1", "fd00::1", "::ffff:10.0.0.1"]


@pytest.mark.parametrize("addresses,dead", [(V4[:2], V4[:1]), ([V6[0], V4[0]], V6[:1]), ([*V6[:4], V4[0]], V6[:4])],
                         ids=["dead-ipv4-first", "no-ipv6-route", "four-ipv6-then-ipv4"])
def test_0031_the_next_address_is_tried(settings, web, addresses, dead):
    """RFC 8305: a client with one unusable address goes on to the next, and does not try all IPv6 ones first."""
    web.add("shop.example", raw_response(PHP_74, page()), addresses=addresses)
    web.dead.update(dead)
    assert scan(settings, web, "http://shop.example").detected_version == "7.4.33"
    assert len(web.requests) == 1  # still one page request


@pytest.mark.parametrize("addresses", [V4, V6, [*V4[:5], *V6[:5]]], ids=["ipv4", "ipv6", "both"])
def test_0031_at_most_four_checked_addresses_are_tried(settings, web, addresses):
    web.add("shop.example", raw_response(PHP_74, page()), addresses=addresses)
    web.dead.update(addresses)
    o = scan(settings, web, "shop.example")
    assert (o.risk, o.findings["error"]["code"]) == (Risk.unknown, "unreachable")
    assert len(web.dialled) == len(set(web.dialled)) == 4
    assert set(web.dialled) <= set(addresses)


def test_0031_the_name_is_looked_up_once(settings, web):
    """A second lookup could answer with an internal address that nobody checked."""
    web.add("shop.example", raw_response(PHP_74, page()), addresses=V4[:3])
    web.dead.update(V4[:2])
    asked = []

    async def resolver(host, port):
        asked.append(host)
        return V4[:3] if len(asked) == 1 else ["10.0.0.5"]

    async def go():
        async with SafeFetcher(settings, transport=web.transport, resolver=resolver) as f:
            return await f.fetch("https://shop.example/")

    assert asyncio.run(go()).status_code == 200
    assert asked == ["shop.example"] and web.dialled == V4[:3]


def test_0031_guard_a_request_that_was_sent_is_not_sent_again(settings, web):
    """Only a failed connection moves on. A webhook delivered twice would be a second alert."""
    web.add("hook.example", b"", addresses=V4[:3])  # accepts, reads the request, hangs up
    with pytest.raises(FetchError):
        with_fetcher(settings, web, lambda f: f.post_json("https://hook.example/x", b"{}"))
    assert len(web.requests) == 1 and web.dialled == V4[:1]


@pytest.mark.parametrize("private", PRIVATE)
@pytest.mark.parametrize("position", range(7))
def test_ssrf_guard_a_mixed_answer_is_refused_wherever_the_private_address_stands(settings, web, private, position):
    """Also behind the four addresses that would be tried, and when the public ones do not answer."""
    addresses = [*V4[:3], *V6[:3]]
    web.dead.update(addresses)
    addresses.insert(position, private)
    web.add("rebind.example", raw_response(OLD_84, page()), addresses=addresses)
    with pytest.raises(TargetRejected) as exc:
        scan(settings, web, "rebind.example")
    assert exc.value.code == "blocked_private"
    with pytest.raises(BlockedTarget):
        with_fetcher(settings, web, lambda f: f.post_json("https://rebind.example/x", b"{}"))
    assert web.dialled == []


@pytest.mark.parametrize("position", range(7))
def test_ssrf_guard_a_mixed_answer_after_a_redirect_is_refused(settings, web, position):
    addresses = [*V4[:3], *V6[:3]]
    addresses.insert(position, "169.254.169.254")
    web.add("start.example", redirect_to("http://rebind.example/"), addresses=["93.184.215.1"])
    web.add("rebind.example", raw_response(OLD_84, page()), addresses=addresses)
    o = scan(settings, web, "start.example")
    assert (o.risk, o.findings["error"]["code"]) == (Risk.unknown, "blocked_private")
    assert web.dialled == ["93.184.215.1"]


# --- ISS-0032: sites that only answer on http -------------------------------------

@pytest.fixture
def http_only_site(api, web) -> tuple[int, dict]:
    """A site with nothing on port 443, which its owner scanned by its http address."""
    web.add("plain.example", raw_response(OLD_84, page()))
    web.http_only.add("plain.example")
    auth = sign_in(api)
    body = api.post("/api/scans", json={"domain": "http://plain.example"}, headers=auth).json()["scans"][0]
    assert body["detected_version"] == "8.4.13"
    return body["site_id"], auth


def test_0032_the_watchdog_reads_an_http_only_site_and_alerts(api, http_only_site):
    site_id, auth = http_only_site
    api.post(f"/api/sites/{site_id}/monitoring", json={"enabled": True}, headers=auth)
    asyncio.run(api.app.state.watchdog.run_version_checks(NOW))
    with api.app.state.sessionmaker() as db:
        check = db.query(WatchCheck).filter_by(site_id=site_id, kind="version").one()
        assert (check.detected_version, check.risk) == ("8.4.13", Risk.patch_now)
        assert db.query(Alert).filter_by(site_id=site_id).count() == 1


def test_0032_the_dashboard_scan_and_patch_checks_use_http(api, web, http_only_site):
    site_id, auth = http_only_site
    # A later attempt over https that failed does not count: the last scan that worked does.
    api.post("/api/scans", json={"domain": "https://plain.example"}, headers=auth)
    api.post(f"/dashboard/sites/{site_id}/scan", data={"csrf": dashboard(api)})
    with api.app.state.sessionmaker() as db:
        latest = db.query(Scan).filter_by(site_id=site_id).order_by(Scan.id.desc()).first()
        assert latest.detected_version == "8.4.13"
        checks = asyncio.run(run_checks(api.app.state.scanner.fetcher, db.get(Site, site_id)))
    assert [(c["name"], c["ok"]) for c in checks] == [("homepage", True)]


# --- ISS-0033: a broken page body -------------------------------------------------

@pytest.mark.parametrize("reply", [
    raw_response(PHP_74, "short", length=500),
    raw_response([*PHP_74, ("Content-Encoding", "gzip")], "<html>"),
    raw_response([*PHP_74, ("Content-Encoding", "deflate")], "<html>"),
    b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/7.4.33\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc",
], ids=["cut-short", "gzip-label", "deflate-label", "bad-chunk"])
def test_0033_a_broken_body_does_not_hide_the_version(settings, web, reply):
    """The headers arrived complete, and they name the version (SPEC.md 4.1)."""
    web.add("broken.example", reply)
    o = scan(settings, web, "broken.example")
    assert (o.detected_version, o.risk) == ("7.4.33", Risk.must_migrate)
    assert "error" not in o.findings
    assert o.findings["notes"]  # the owner is told that the page was not read to the end


# --- ISS-0039, ISS-0041, ISS-0042: what is WordPress -------------------------------

def test_0039_bedrock_plugins_are_listed_and_matched(settings, web):
    web.add("wp.example", raw_response([*OLD_84, API_LINK], page(
        wp_asset("https://wp.example/app", "theme", "sage")
        + wp_asset("https://wp.example/app", "plugin", "demo-contact-form", "2.3.0"))))
    wp = scan(settings, web, "wp.example").findings["wordpress"]
    assert {(c["type"], c["slug"], c["version_hint"]) for c in wp["components"]} == {
        ("theme", "sage", None), ("plugin", "demo-contact-form", "2.3.0")}
    assert wp["issues"] == 1


def test_0039_guard_an_app_folder_alone_is_not_wordpress(settings, web):
    web.add("app.example", raw_response(OLD_84, page('<script src="/app/plugins/demo-contact-form/a.js"></script>')))
    assert "wordpress" not in scan(settings, web, "app.example").findings


def test_0041_an_image_from_another_wordpress_does_not_make_a_site_wordpress(api, web):
    web.add("plain.example", raw_response(OLD_84, page(
        body='<img src="https://someone-else.example/wp-content/plugins/demo-contact-form/badge.png">')))
    body = api.post("/api/scans", json={"domain": "plain.example"}).json()["scans"][0]
    assert "wordpress" not in body["findings"]
    with api.app.state.sessionmaker() as db:
        assert db.get(Site, body["site_id"]).platform == Platform.custom


@pytest.mark.parametrize("base,headers", [
    ("/wp-content", []), ("https://wp.example/wp-content", []), ("https://www.wp.example/wp-content", []),
    ("https://i0.wp.com/wp.example/wp-content", []), ("https://cdn.example.net/wp-content", [API_LINK]),
], ids=["relative", "own-host", "www", "jetpack-cdn", "other-cdn-on-a-wordpress-page"])
def test_0041_guard_the_sites_own_assets_still_count(settings, web, base, headers):
    web.add("wp.example", raw_response([*OLD_84, *headers], page(wp_asset(base, "plugin", "akismet", "5.3"))))
    wp = scan(settings, web, "wp.example").findings["wordpress"]
    assert [c["slug"] for c in wp["components"]] == ["akismet"]


@pytest.mark.parametrize("tag,core", [
    ('<meta content="WordPress 6.5" name="generator">', "6.5"),
    ("<meta name=generator content=\"WordPress 6.5\">", "6.5"),
    ("<META CONTENT='WordPress 6.5.2' NAME='Generator' />", "6.5.2"),
    ('<meta name="generator" content="WordPress.com" />', None),
    ('<meta name="generator" content="WordPress 6.5-RC2">', "6.5-RC2"),
    ('<meta name="generator" content="WordPress 6.5">', "6.5"),  # guard
])
def test_0042_the_generator_tag_in_every_valid_form(settings, web, tag, core):
    """HTML: attributes come in any order, and simple values need no quotes."""
    web.add("wp.example", raw_response(OLD_84, page(tag)))
    wp = scan(settings, web, "wp.example").findings.get("wordpress")
    assert wp and wp["detected"] and wp["core_version"] == core


# --- ISS-0053: an address inside the address --------------------------------------

@pytest.mark.parametrize("typed", ["shop.example?u=http://other.example", "shop.example/#https://other.example",
                                   "shop.example/go/https://other.example/x"])
def test_0053_another_address_in_the_path_query_or_fragment(settings, web, typed):
    web.add("shop.example", raw_response(OLD_84, page()))
    o = scan(settings, web, typed)
    assert (o.domain, o.detected_version) == ("shop.example", "8.4.13")


def test_0053_adding_such_an_address_as_a_site(api):
    r = api.post("/api/sites", json={"domain": "shop.example/login?next=https://shop.example/account"},
                 headers=sign_in(api))
    assert r.status_code == 201 and r.json()["domain"] == "shop.example"


# --- ISS-0072: TLS connections on a shared address --------------------------------

class TlsWeb:
    """An https server for several names. It keeps connections open, and gives each name its own certificate, which
    is valid for that name alone. `seen` holds (TLS name of the connection, Host header) for each request."""

    def __init__(self, folder, names: list[str]):
        self.seen: list[tuple[str, str]] = []
        self.connections = 0
        self.ca = folder / "ca.pem"
        ca_key, ca_name = ec.generate_private_key(ec.SECP256R1()), x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Test-only CA")])
        self.ca.write_bytes(self._certificate(ca_name, ca_key, ca_name, ca_key, None))
        self.contexts = {}
        for name in names:
            key = ec.generate_private_key(ec.SECP256R1())
            pem = folder / f"{name}.pem"
            pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption())
                            + self._certificate(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]), key,
                                                ca_name, ca_key, name))
            self.contexts[name] = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.contexts[name].load_cert_chain(pem)

    @staticmethod
    def _certificate(subject, key, issuer, issuer_key, dns_name: str | None) -> bytes:
        now = datetime.now(UTC)  # TLS checks the validity against the real clock
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=dns_name is None, path_length=None), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                                  critical=False))
        if dns_name:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
        return builder.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    async def start(self) -> int:
        first = next(iter(self.contexts.values()))

        def choose(connection, name, _context):
            connection.context = self.contexts.get(name, first)

        first.sni_callback = choose
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0, ssl=first)
        return self._server.sockets[0].getsockname()[1]

    async def _serve(self, reader, writer):
        self.connections += 1
        context = writer.get_extra_info("ssl_object").context
        name = next(n for n, c in self.contexts.items() if c is context)
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
                length = re.search(r"(?i)\r\ncontent-length: *(\d+)", head)
                await reader.readexactly(int(length[1]) if length else 0)
                self.seen.append((name, re.search(r"(?i)\r\nhost: *(\S+)", head)[1]))
                writer.write(b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.4.13\r\nContent-Length: 2\r\n\r\nhi")
                await writer.drain()
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            writer.close()

    def close(self) -> None:
        self._server.close()


@pytest.fixture
def tls(tmp_path, monkeypatch):
    """Run `use(fetcher)` with a fetcher that has its own, unchanged network stack. Only two things outside it are
    replaced: which certificate authority is trusted, and where a TCP connection to a public address arrives."""
    server = TlsWeb(tmp_path, ["a.example", "b.example"])
    monkeypatch.setattr(certifi, "where", lambda: str(server.ca))
    real_connect = anyio.connect_tcp
    dialled = []

    def run(settings, use):
        async def resolver(host, port):
            return ["93.184.216.34"]

        async def go():
            port = await server.start()

            async def connect_tcp(remote_host, remote_port, **kwargs):
                dialled.append((remote_host, remote_port))
                return await real_connect("127.0.0.1", port, **kwargs)

            monkeypatch.setattr(anyio, "connect_tcp", connect_tcp)
            try:
                async with SafeFetcher(settings, resolver=resolver) as fetcher:
                    return await use(fetcher)
            finally:
                server.close()

        result = asyncio.run(go())
        assert dialled and set(dialled) == {("93.184.216.34", 443)}
        return result

    run.server = server
    return run


@pytest.mark.parametrize("second", ["scan", "webhook"])
def test_0072_two_sites_on_one_address_do_not_share_a_tls_connection(settings, tls, second):
    """Each host gets its own connection, with its own SNI name and its own certificate check (RFC 9110 4.3.4)."""
    async def use(fetcher):
        await fetcher.fetch("https://a.example/")
        if second == "scan":
            return (await fetcher.fetch("https://b.example/")).status_code
        return await fetcher.post_json("https://b.example/hook", b"{}")

    assert tls(settings, use) == 200
    assert tls.server.seen == [("a.example", "a.example"), ("b.example", "b.example")]


def test_0072_the_second_sites_certificate_is_checked(settings, tls):
    """A site whose own certificate is not valid is not read through a neighbour's connection."""
    async def use(fetcher):
        await fetcher.fetch("https://a.example/")
        with pytest.raises(FetchError) as exc:
            await fetcher.fetch("https://no-certificate.example/")
        return exc.value.code

    assert tls(settings, use) == "unreachable"
    assert tls.server.seen == [("a.example", "a.example")]


# --- ISS-0073: one spelling of an international name ------------------------------

UNICODE, ASCII = "münchen.example", "xn--mnchen-3ya.example"


@pytest.mark.parametrize("typed", [UNICODE, "https://MÜNCHEN.example/", ASCII])
def test_0073_a_site_is_stored_as_a_scan_stores_it(api, web, typed):
    auth = sign_in(api)
    r = api.post("/api/sites", json={"domain": typed}, headers=auth)
    assert (r.status_code, r.json().get("domain")) == (201, ASCII)
    web.add(ASCII, raw_response(OLD_84, page()))
    body = api.post("/api/scans", json={"domain": UNICODE}, headers=auth).json()["scans"][0]
    assert (body["site_id"], body["domain"]) == (r.json()["id"], ASCII)


@pytest.mark.parametrize("through", ["api", "dashboard"])
@pytest.mark.parametrize("typed", [UNICODE, ASCII])
@pytest.mark.parametrize("stored", [UNICODE, ASCII])  # the Unicode form: stored before the fix
def test_0073_one_domain_cannot_be_added_twice(api, stored, typed, through):
    auth = sign_in(api)
    owner = api.get("/api/sites", headers=auth)
    assert owner.json() == {"sites": []}
    first = api.post("/api/sites", json={"domain": "placeholder.example"}, headers=auth).json()["id"]
    with api.app.state.sessionmaker() as db:
        db.get(Site, first).domain = stored
        db.commit()
    if through == "api":
        r = api.post("/api/sites", json={"domain": typed}, headers=auth)
    else:
        r = api.post("/dashboard/sites", data={"csrf": dashboard(api), "domain": typed, "platform": "custom"},
                     follow_redirects=False)
    assert r.status_code == 409 and "already added" in r.text
    assert len(api.get("/api/sites", headers=auth).json()["sites"]) == 1


# --- ISS-0074: a flaw with no fixed release ---------------------------------------

@pytest.mark.parametrize("status", ["affected", "check_needed"])
def test_0074_the_report_does_not_ask_for_version_none(api, status):
    auth = sign_in(api)
    site_id = api.post("/api/sites", json={"domain": "wp.example"}, headers=auth).json()["id"]
    flaw = {"id": "X-1", "cve": None, "title": "t", "severity": "high", "fixed_in": None, "status": status}
    scan_id = add_scan(api, site_id, "8.4.13", Risk.patch_now, verified=True, wordpress={
        "detected": True, "core_version": "6.6.2", "issues": 1, "components": [
            {"type": "plugin", "slug": "abandoned-plugin", "version_hint": "1.0", "vulnerabilities": [flaw]}]})
    html = api.get(f"/scans/{scan_id}", headers={**auth, "Accept": "text/html"}).text
    line = next(x for x in html.splitlines() if "abandoned-plugin" in x)
    assert "None" not in line
    if status == "affected":
        assert "no fixed version" in line.lower() and "or newer" not in line


def test_0074_from_the_feed_to_the_report(settings, web, world, notifier, tmp_path):
    """The same through a real scan: a feed entry without fixed_in, and a plugin whose version is visible."""
    feed = tmp_path / "feed.json"
    feed.write_text(json.dumps({"name": "test", "vulnerabilities": [
        {"id": "X-1", "type": "plugin", "slug": "abandoned-plugin", "title": "t", "fixed_in": None, "severity": "high"}]}))
    web.add("wp.example", raw_response(OLD_84, page(wp_asset("/wp-content", "plugin", "abandoned-plugin", "1.0"))))
    s = replace(settings, wp_vuln_feed_path=feed)
    app = create_app(s, scanner=make_scanner(s, web), demo_world=world, notifier=notifier, sources=[])
    with TestClient(app) as api:
        auth = sign_in(api)
        body = api.post("/api/scans", json={"domain": "wp.example"}, headers=auth).json()["scans"][0]
        with app.state.sessionmaker() as db:
            db.get(Site, body["site_id"]).verified_at = NOW
            db.commit()
        html = api.get(f"/scans/{body['id']}", headers={**auth, "Accept": "text/html"}).text
    line = next(x for x in html.splitlines() if "abandoned-plugin" in x)
    assert "no fixed version" in line.lower() and "None" not in line


# --- ISS-0075: release candidates of the fixed version ----------------------------

@pytest.mark.parametrize("current", ["8.4.27RC1", "8.4.27-dev"])
def test_0075_a_pre_release_can_be_patched_to_the_release(client, auth_headers, world, current):
    """8.4.27RC1 comes before 8.4.27 (php.net, version_compare), so it does not have the fix yet."""
    world.get(demo("shop84")).php_version = current
    site_id = add_site(client, auth_headers, "shop84")
    r = client.post("/api/patches", json={"site_id": site_id}, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert (r.json()["from_version"], r.json()["to_version"]) == (current, "8.4.27")


@pytest.mark.parametrize("current", ["8.4.27", "8.4.27-1+deb13u1", "8.4.28"])
def test_0075_guard_a_fixed_release_is_not_patched_again(client, auth_headers, world, current):
    world.get(demo("shop84")).php_version = current
    site_id = add_site(client, auth_headers, "shop84")
    r = client.post("/api/patches", json={"site_id": site_id}, headers=auth_headers)
    assert (r.status_code, r.json()["error"]) == (409, "already_patched")


def test_0075_no_patched_statement_for_a_pre_release(api, web):
    web.add("rc.example", raw_response([("X-Powered-By", "PHP/8.4.27RC1")], page()))
    auth = sign_in(api)
    body = api.post("/api/scans", json={"domain": "rc.example"}, headers=auth).json()["scans"][0]
    with api.app.state.sessionmaker() as db:
        db.get(Site, body["site_id"]).verified_at = NOW
        db.commit()
    r = api.post(f"/api/sites/{body['site_id']}/attestations", headers=auth)
    assert (r.status_code, r.json().get("error")) == (409, "not_attestable")


# --- ISS-0076: the verification file ----------------------------------------------

FILE = "/.well-known/patchwarden-verification.txt"


@pytest.fixture
def no_dns(api):
    async def resolve_txt(_name):
        return []

    api.app.state.txt_resolver = resolve_txt


def _token(api, site_id: int, auth: dict) -> str:
    return api.post(f"/api/sites/{site_id}/verification", headers=auth).json()["token"]


def _check(api, site_id: int, auth: dict):
    return api.post(f"/api/sites/{site_id}/verification/check", headers=auth)


def _text(body: str) -> bytes:
    return raw_response([], body, content_type="text/plain")


def test_0076_an_http_only_site_can_be_verified_by_file(api, web, no_dns, http_only_site):
    site_id, auth = http_only_site
    token = _token(api, site_id, auth)
    web.add("plain.example", lambda r: _text(token) if r.path == FILE else raw_response(OLD_84, page()))
    r = _check(api, site_id, auth)
    assert r.status_code == 200 and r.json()["method"] == "file", r.text


@pytest.mark.parametrize("other", ["attacker.example", "owner.example.attacker.example", "notowner.example"])
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_0076_a_redirect_to_another_domain_does_not_verify(api, web, no_dns, scheme, other):
    """Many sites send unknown paths on to an address the visitor chose, or to a host that others can write to. The
    file has to come from the registered domain itself, or anyone could claim such a site."""
    auth = sign_in(api)
    web.add("owner.example", raw_response(OLD_84, page()))
    site_id = api.post("/api/scans", json={"domain": f"{scheme}://owner.example"},
                       headers=auth).json()["scans"][0]["site_id"]
    token = _token(api, site_id, auth)
    web.add("owner.example", redirect_to(f"{scheme}://{other}/token.txt", status="302 Found"))
    web.add(other, _text(token))
    r = _check(api, site_id, auth)
    assert (r.status_code, r.json().get("error")) == (409, "not_verified")
    with api.app.state.sessionmaker() as db:
        assert db.get(Site, site_id).verified_at is None


def test_0076_another_domain_on_the_way_back_to_this_one_does_not_verify(api, web, no_dns):
    """The other domain could point back at any page of this one, such as a comment that holds the token."""
    auth = sign_in(api)
    web.add("owner.example", raw_response(OLD_84, page()))
    site_id = api.post("/api/scans", json={"domain": "owner.example"}, headers=auth).json()["scans"][0]["site_id"]
    token = _token(api, site_id, auth)
    web.add("owner.example", lambda r: _text(token) if r.path == "/comments/1.txt"
            else redirect_to("https://attacker.example/"))
    web.add("attacker.example", redirect_to("https://owner.example/comments/1.txt"))
    assert _check(api, site_id, auth).status_code == 409


def test_0076_guard_a_site_that_answers_on_https_is_not_verified_over_http(api, web, no_dns):
    """Plain http is easier to forge on the way, so it is no way around an https site without the file."""
    auth = sign_in(api)
    web.add("owner.example", raw_response(OLD_84, page()))
    site_id = api.post("/api/scans", json={"domain": "http://owner.example"},
                       headers=auth).json()["scans"][0]["site_id"]
    token = _token(api, site_id, auth)
    web.add("owner.example", lambda r: _text(token) if r.scheme == "http" else raw_response(status="404 Not Found"))
    assert _check(api, site_id, auth).status_code == 409


def test_0076_guard_http_to_https_on_the_same_domain_still_verifies(api, web, no_dns):
    auth = sign_in(api)
    web.add("owner.example", raw_response(OLD_84, page()))
    site_id = api.post("/api/scans", json={"domain": "http://owner.example"},
                       headers=auth).json()["scans"][0]["site_id"]
    token = _token(api, site_id, auth)
    web.add("owner.example", lambda r: _text(token) if r.scheme == "https" else redirect_to(f"https://owner.example{r.path}"))
    assert _check(api, site_id, auth).status_code == 200


def test_0076_guard_a_file_with_another_token_does_not_verify(api, web, no_dns, http_only_site):
    site_id, auth = http_only_site
    _token(api, site_id, auth)
    web.add("plain.example", _text("someone-elses-token"))
    assert _check(api, site_id, auth).status_code == 409


# --- ISS-0077: references in the software inventory -------------------------------

def _bom(api, components: list[dict]) -> dict:
    auth = sign_in(api)
    site_id = api.post("/api/sites", json={"domain": "wp.example"}, headers=auth).json()["id"]
    add_scan(api, site_id, "8.4.13", Risk.patch_now,
             wordpress={"detected": True, "core_version": "6.6.2", "components": components})
    with api.app.state.sessionmaker() as db:
        return sbom.build(db, db.get(Site, site_id), now=NOW)


def _component(slug: str, version: str, *, must_use: bool = False, flaw: str | None = None) -> dict:
    flaws = [{"id": flaw, "cve": None, "title": "t", "severity": "high", "fixed_in": None, "status": "affected"}]
    return {"type": "plugin", "slug": slug, "version": version, "must_use": must_use,
            "vulnerabilities": flaws if flaw else []}


def test_0077_every_bom_ref_is_unique_and_leads_to_the_right_plugin(api):
    """CycloneDX 1.5: "every bom-ref must be unique within the BOM"."""
    bom = _bom(api, [_component("cache", "1.0", flaw="X-1"), _component("cache", "2.0", must_use=True, flaw="X-1"),
                     _component("akismet", "5.3")])
    by_ref = {c["bom-ref"]: c for c in bom["components"]}
    refs = [c["bom-ref"] for c in bom["components"]] + [v["bom-ref"] for v in bom["vulnerabilities"]]
    assert len(refs) == len(set(refs))
    assert sorted(bom["dependencies"][0]["dependsOn"]) == sorted(by_ref)
    assert sorted(by_ref[v["affects"][0]["ref"]]["version"] for v in bom["vulnerabilities"]) == ["1.0", "2.0"]


@pytest.mark.parametrize("must_use", [False, True])
def test_0077_guard_a_name_without_a_clash_keeps_its_ref(api, must_use):
    """Tools that compare two inventories go by the ref."""
    bom = _bom(api, [_component("akismet", "5.3", must_use=must_use)])
    assert "wordpress-plugin:akismet" in [c["bom-ref"] for c in bom["components"]]


@pytest.mark.parametrize("typed", ["not a site", "shop example.com", "https://my shop/"])
def test_text_that_is_not_an_address_is_refused_and_not_stored(client, auth_headers, typed):
    """A space cannot be in a host name (RFC 1123, 2.1). It used to be saved as a site called not%20a%20site."""
    scan = client.post("/api/scans", json={"domain": typed}, headers=auth_headers)
    site = client.post("/api/sites", json={"domain": typed}, headers=auth_headers)
    assert 400 <= scan.status_code < 500 and site.status_code == 422, (scan.text, site.text)
    assert client.get("/api/sites", headers=auth_headers).json()["sites"] == []
