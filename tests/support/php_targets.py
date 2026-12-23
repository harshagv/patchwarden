"""Realistic websites for the scanner and watchdog tests, served over real HTTP on 127.0.0.1.

How the pieces fit, so that nothing of the product is switched off:
- the Scanner gets a resolver that gives every test site a *public* address, so the SSRF check runs and passes;
- the Scanner gets a transport that takes the request it pinned to that public address and forwards it,
  unchanged (method, path, Host and other headers), to a server on a free local port;
- the reply is parsed by the real HTTP stack (httpx + h11), from the exact bytes the site sent.

`TARGETS` is the catalogue: what each kind of site sends, and what an honest scan says about it.
"""

from __future__ import annotations

import asyncio
import itertools
import re
import shutil
import socket
import socketserver
import subprocess
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import date
from pathlib import Path
from typing import Self

import httpx
import idna
import pytest

from patchwarden.models import Risk
from patchwarden.scanner.service import Scanner, ScanOutcome, TargetRejected

# After the fixes came out (Oct 21, 2026) and inside PHP 8.2's last 90 days. Tests always pass it: no wall clock.
TODAY = date(2026, 11, 2)

PHP = shutil.which("php")
needs_real_php = pytest.mark.skipif(PHP is None, reason="PHP is not installed (brew install php)")

HeaderList = list[tuple[str, str | bytes]]


# --- raw HTTP -------------------------------------------------------------------

@dataclass
class SeenRequest:
    """One request as the site received it."""

    method: str
    path: str
    scheme: str  # the scheme the scanner used; the local hop itself is always plain http
    headers: list[tuple[str, str]]

    def header(self, name: str) -> str | None:
        return next((v for k, v in self.headers if k.lower() == name.lower()), None)

    @property
    def host(self) -> str:
        return self.header("host") or ""


Reply = bytes | Iterable[bytes]
Responder = Callable[[SeenRequest], Reply]


def _b(value: str | bytes) -> bytes:
    return value if isinstance(value, bytes) else value.encode("latin-1")


def raw_response(headers: HeaderList | None = None, body: str | bytes = b"", *, status: str = "200 OK",
                 content_type: str | bytes | None = "text/html; charset=UTF-8", length: int | None = None) -> bytes:
    """The bytes of one HTTP/1.1 reply. Header names keep their case and may repeat."""
    payload = body.encode("utf-8") if isinstance(body, str) else body
    lines: HeaderList = list(headers or [])
    if content_type is not None:
        lines.append(("Content-Type", content_type))
    lines += [("Content-Length", str(len(payload) if length is None else length)), ("Connection", "close")]
    head = b"HTTP/1.1 " + status.encode() + b"\r\n" + b"".join(_b(k) + b": " + _b(v) + b"\r\n" for k, v in lines)
    return head + b"\r\n" + payload


def redirect_to(location: str | bytes, *, status: str = "301 Moved Permanently",
                headers: HeaderList | None = None) -> bytes:
    return raw_response([*(headers or []), ("Location", location)], "<p>Moved</p>", status=status)


def ascii_host(host: str) -> str:
    """The name as DNS and the Host header carry it (IDNA 2008 A-labels)."""
    host = host.rstrip(".").lower()
    return host if host.isascii() else idna.encode(host, uts46=True).decode()


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64
    web: LocalWeb


class _Handler(socketserver.BaseRequestHandler):
    server: _Server

    def handle(self) -> None:
        self.request.settimeout(10)
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                chunk = self.request.recv(65536)
                if not chunk:
                    return
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            length = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
            while length and len(body) < int(length[1]) and (chunk := self.request.recv(65536)):
                body += chunk  # all of it: closing on unread data would reset the connection
            reply = self.server.web.answer(data)
            for part in ([reply] if isinstance(reply, bytes) else reply):
                self.request.sendall(part)
        except OSError:
            pass  # the scanner hung up (size cap, time limit): normal


class LocalWeb:
    """A small internet: named sites with public addresses, all answered by one local server."""

    def __init__(self) -> None:
        self.sites: dict[str, Responder] = {}
        self.addresses: dict[str, list[str]] = {}
        self.ports: dict[str, int] = {}
        self.requests: list[SeenRequest] = []
        self.dialled: list[str] = []  # the addresses the scanner connected to
        self.broken: dict[str, Exception] = {}  # host -> an unexpected error raised by the transport
        self.dead: set[str] = set()  # addresses that do not accept a connection
        self.http_only: set[str] = set()  # hosts with nothing listening on port 443
        self.closing = threading.Event()
        self._ip = itertools.count(10)
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.web = self
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.closing.set()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(5)

    # sites

    def add(self, host: str, site: bytes | Responder | Target, *, addresses: list[str] | None = None) -> str:
        """Put a site online: fixed bytes, a function of the request, or a catalogue entry."""
        if isinstance(site, Target):
            reply = site.raw()
            responder: Responder = lambda _request: reply
        elif isinstance(site, bytes):
            responder = lambda _request: site
        else:
            responder = site
        key = ascii_host(host)
        self.sites[key] = responder
        # One address each, so that no two sites share anything by accident.
        self.addresses[key] = addresses or [f"93.184.215.{next(self._ip) % 240 + 1}"]
        return host

    def add_php(self, host: str, port: int) -> str:
        """Route a site to a real `php -S` server on `port`."""
        self.add(host, b"")
        self.ports[ascii_host(host)] = port
        return host

    def seen(self, host: str) -> list[SeenRequest]:
        return [r for r in self.requests if r.host.partition(":")[0] == ascii_host(host)]

    def answer(self, data: bytes) -> Reply:
        lines = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        method, path, _version = lines[0].split(" ", 2)
        headers = [(k, v.strip()) for k, _, v in (line.partition(":") for line in lines[1:])]
        scheme = next((v for k, v in headers if k.lower() == "x-test-scheme"), "http")
        request = SeenRequest(method, path, scheme, [h for h in headers if h[0].lower() != "x-test-scheme"])
        self.requests.append(request)
        site = self.sites.get(request.host.partition(":")[0]) or self.sites.get(request.host)
        if site is None:
            return raw_response([], "no such site", status="421 Misdirected Request")
        return site(request)

    # what the Scanner is given

    async def resolver(self, host: str, port: int) -> list[str]:
        try:
            return self.addresses[ascii_host(host)]
        except (KeyError, idna.IDNAError):
            raise OSError("no such host") from None

    @property
    def transport(self) -> httpx.AsyncBaseTransport:
        return _ForwardToLocal(self)


class _ClosingStream(httpx.AsyncByteStream):
    def __init__(self, stream: httpx.AsyncByteStream, transport: httpx.AsyncHTTPTransport):
        self._stream, self._transport = stream, transport

    async def __aiter__(self):
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()
        await self._transport.aclose()


class _ForwardToLocal(httpx.AsyncBaseTransport):
    """Carries a request pinned to a public address to the local server. Nothing else about it changes."""

    def __init__(self, web: LocalWeb):
        self.web = web

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.web.dialled.append(request.url.host)
        host = request.headers["host"].partition(":")[0]
        if host in self.web.broken:
            raise self.web.broken[host]
        if request.url.host in self.web.dead or (request.url.scheme == "https" and host in self.web.http_only):
            raise httpx.ConnectError("connection refused", request=request)
        local = request.url.copy_with(scheme="http", host="127.0.0.1", port=self.web.ports.get(host, self.web.port))
        # A new connection each time: a site never sees state left over from another site or event loop.
        inner = httpx.AsyncHTTPTransport(verify=False)  # plain http to 127.0.0.1: there is no certificate
        try:
            reply = await inner.handle_async_request(httpx.Request(
                request.method, local, headers=[*request.headers.raw, (b"X-Test-Scheme", request.url.raw_scheme)],
                stream=request.stream, extensions={"timeout": request.extensions.get("timeout", {})}))
        except BaseException:
            await inner.aclose()
            raise
        return httpx.Response(reply.status_code, headers=reply.headers, stream=_ClosingStream(reply.stream, inner),
                              extensions=reply.extensions)


# --- WordPress.org --------------------------------------------------------------

class WpOrg:
    """A stand-in for the WordPress.org API that records every lookup."""

    def __init__(self, known: dict[str, dict] | None = None):
        self.known = known or {}
        self.lookups: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        slug = request.url.params.get("request[slug]", "")
        self.lookups.append(slug)
        info = self.known.get(slug)
        return httpx.Response(200, json={"slug": slug, **info}) if info else httpx.Response(404, json={"error": "x"})

    @property
    def transport(self) -> httpx.AsyncBaseTransport:
        return httpx.MockTransport(self.handler)


# --- running the scanner --------------------------------------------------------

def make_scanner(settings, web: LocalWeb, wporg: WpOrg | None = None, **changes) -> Scanner:
    return Scanner(replace(settings, **changes), site_transport=web.transport, resolver=web.resolver,
                   wporg_transport=(wporg or WpOrg()).transport)


def scan(settings, web: LocalWeb, target: str, *, wporg: WpOrg | None = None, today: date = TODAY,
         **changes) -> ScanOutcome:
    """One Scanner.scan() from start to finish. TargetRejected, or a crash, comes out as raised."""
    async def go() -> ScanOutcome:
        scanner = make_scanner(settings, web, wporg, **changes)
        try:
            return await scanner.scan(target, today=today)
        finally:
            await scanner.aclose()

    return asyncio.run(go())


def scan_many(settings, web: LocalWeb, targets: list[str], *, today: date = TODAY,
              **changes) -> list[ScanOutcome | TargetRejected]:
    async def go():
        scanner = make_scanner(settings, web, **changes)
        try:
            return await scanner.scan_many(targets, today=today)
        finally:
            await scanner.aclose()

    return asyncio.run(go())


# --- a real PHP server ----------------------------------------------------------

ROUTER = r"""<?php
// One script, many sites: what a real PHP server puts on the wire for each of them.
$host = strtolower(explode(':', $_SERVER['HTTP_HOST'] ?? '')[0]);
$page = '<!doctype html><html><head><title>Shop</title></head><body>Hello</body></html>';
$wp = '<!doctype html><html><head><meta name="generator" content="WordPress 6.6.2" />'
    . '<link rel="stylesheet" href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.9.8" /></head></html>';
switch ($host) {
    case 'real-default.example':  echo $page; break;                       // expose_php=On, PHP's default
    case 'real-hidden.example':   header_remove('X-Powered-By'); echo $page; break;
    case 'real-session.example':  header_remove('X-Powered-By'); session_start(); echo $page; break;
    case 'real-old.example':      header('x-powered-by: PHP/7.4.33'); echo $page; break;
    case 'real-plesk.example':    header('X-Powered-By: PHP/8.4.13'); header('X-Powered-By: PleskLin', false); echo $page; break;
    case 'real-error.example':    http_response_code(500); header('X-Powered-By: PHP/8.3.20'); break;  // white page
    case 'real-gzip.example':     header('X-Powered-By: PHP/8.3.36'); header('Content-Encoding: gzip'); echo gzencode($wp); break;
    case 'real-latin1.example':   ini_set('default_charset', 'ISO-8859-1'); header('X-Powered-By: PHP/8.4.13'); echo "Caf\xe9 " . $wp; break;
    // One that hides its version sends visitors on, and one that shows it (PHP's default) does the same.
    case 'real-redirect-hidden.example': header_remove('X-Powered-By');
    case 'real-redirect.example': header('Location: https://real-old.example/', true, 301); break;
    case 'real-wordpress.example':
        header('X-Powered-By: PHP/8.3.20');
        header('Link: <https://real-wordpress.example/wp-json/>; rel="https://api.w.org/"');
        echo $wp; break;
    default: http_response_code(421); echo 'no such site';
}
"""


class PhpServer:
    """`php -S` on a free local port, with its own router and session folder."""

    def __init__(self, folder: Path):
        (folder / "sessions").mkdir()
        router = folder / "router.php"
        router.write_text(ROUTER, encoding="utf-8")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        # -n: ignore this computer's php.ini, so expose_php has its documented default (On).
        self._process = subprocess.Popen(
            [PHP, "-n", "-d", f"session.save_path={folder / 'sessions'}", "-d", "display_errors=0",
             "-S", f"127.0.0.1:{self.port}", str(router)],
            cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def __enter__(self) -> Self:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and self._process.poll() is None:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return self
            except OSError:
                time.sleep(0.05)
        self.__exit__()
        raise RuntimeError("php -S did not start")

    def __exit__(self, *_exc) -> None:
        self._process.terminate()
        self._process.wait(10)


def real_php_version() -> str:
    return subprocess.run([PHP, "-n", "-r", "echo PHP_VERSION;"], capture_output=True, text=True, timeout=20,
                          check=True).stdout.strip()


# --- the catalogue --------------------------------------------------------------

@dataclass(frozen=True)
class Target:
    """A website, and what an honest outside check says about it on TODAY."""

    id: str
    headers: HeaderList
    html: str | bytes
    version: str | None = None
    risk: Risk = Risk.unknown
    source: str | None = None
    php_detected: bool | None = None  # None: the spec does not say, so the tests do not either
    wordpress: bool = False
    core: str | None = None
    # (kind, slug, version seen in ?ver=)
    components: frozenset[tuple[str, str, str | None]] = field(default_factory=frozenset)
    status: str = "200 OK"

    @property
    def host(self) -> str:
        return f"{self.id}.example"

    def raw(self) -> bytes:
        return raw_response(self.headers, self.html, status=self.status)


def page(head: str = "", body: str = "<h1>Welcome</h1>") -> str:
    return f"<!doctype html><html lang=\"en\"><head><title>Shop</title>{head}</head><body>{body}</body></html>"


def exposed(version: str, risk: Risk) -> dict:
    """The expectation for a site that sends X-Powered-By: PHP/<version>."""
    return {"version": version, "risk": risk, "source": "x-powered-by", "php_detected": True}


def wp_asset(base: str, kind: str, slug: str, ver: str | None = None) -> str:
    query = f"?ver={ver}" if ver else ""
    return f'<link rel="stylesheet" href="{base}/{kind}s/{slug}/style.css{query}" media="all" />\n'


WP_GENERATOR = '<meta name="generator" content="WordPress 6.6.2" />\n'

TARGETS: list[Target] = [
    Target("plain-php", [("Server", "nginx"), ("X-Powered-By", "PHP/8.4.13")], page(),
           **exposed("8.4.13", Risk.patch_now)),
    Target("plain-php-mod", [("Server", "Apache/2.4.62 (Unix) OpenSSL/3.0.15 PHP/8.3.36 mod_perl/2.0.13")], page(),
           version="8.3.36", risk=Risk.safe, source="server", php_detected=True),
    # expose_php=Off is what most hardening guides say: nothing to read, so nothing to claim.
    Target("plain-php-hidden", [("Server", "nginx")], page()),

    # WordPress
    Target("wp-root", [("X-Powered-By", "PHP/8.3.20"),
                       ("Link", '<https://wp-root.example/wp-json/>; rel="https://api.w.org/"')],
           page(WP_GENERATOR + wp_asset("https://wp-root.example/wp-content", "plugin", "contact-form-7", "5.9.8")
                + wp_asset("https://wp-root.example/wp-content", "theme", "twentytwentyfour", "1.2")),
           **exposed("8.3.20", Risk.patch_now), wordpress=True, core="6.6.2",
           components=frozenset({("plugin", "contact-form-7", "5.9.8"), ("theme", "twentytwentyfour", "1.2")})),
    Target("wp-subdirectory", [("X-Powered-By", "PHP/8.4.27")],
           page(WP_GENERATOR + wp_asset("/blog/wp-content", "plugin", "akismet", "5.3")
                + '<script src="/blog/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'),
           **exposed("8.4.27", Risk.safe), wordpress=True, core="6.6.2",
           components=frozenset({("plugin", "akismet", "5.3")})),
    # roots.io/bedrock: core lives in /wp, plugins and themes in /app. Only core's own path is standard.
    Target("wp-bedrock", [("X-Powered-By", "PHP/8.3.36")],
           page('<link rel="stylesheet" href="https://wp-bedrock.example/wp/wp-includes/css/dist/block-library/'
                'style.min.css?ver=6.6.2" />' + wp_asset("https://wp-bedrock.example/app", "plugin", "akismet", "5.3")),
           **exposed("8.3.36", Risk.safe), wordpress=True),
    # Security plugins remove the generator tag: WordPress is visible, its version is not.
    Target("wp-no-generator", [("X-Powered-By", "PHP/8.1.33")],
           page(wp_asset("/wp-content", "plugin", "wordfence") + wp_asset("/wp-content", "theme", "astra", "4.8.1")),
           **exposed("8.1.33", Risk.must_migrate), wordpress=True,
           components=frozenset({("plugin", "wordfence", None), ("theme", "astra", "4.8.1")})),
    Target("wp-cdn-assets", [("X-Powered-By", "PHP/8.4.13")],
           page(WP_GENERATOR + wp_asset("https://cdn77.example-cdn.net/wp-content", "plugin", "elementor", "3.24.0")
                + wp_asset("//static.example-cdn.net/wp-content", "theme", "hello-elementor", "3.1.1")),
           **exposed("8.4.13", Risk.patch_now), wordpress=True, core="6.6.2",
           components=frozenset({("plugin", "elementor", "3.24.0"), ("theme", "hello-elementor", "3.1.1")})),
    # wp_localize_script() and wp_json_encode() write "/" as "\/": the usual form inside inline scripts.
    Target("wp-json-escaped", [("X-Powered-By", "PHP/8.4.13"),
                               ("Link", '<https://wp-json-escaped.example/wp-json/>; rel="https://api.w.org/"')],
           page(WP_GENERATOR, r'<script>var s = {"url":"https:\/\/wp-json-escaped.example\/wp-content\/plugins'
                              r'\/woocommerce\/assets\/js\/frontend\/cart.min.js?ver=9.3.3"};</script>'),
           **exposed("8.4.13", Risk.patch_now), wordpress=True, core="6.6.2",
           components=frozenset({("plugin", "woocommerce", "9.3.3")})),

    # Frameworks and applications. Each one shows a version only if PHP itself does.
    Target("laravel-hidden", [("Server", "nginx"), ("Set-Cookie", "XSRF-TOKEN=eyJpdiI6; path=/; samesite=lax"),
                              ("Set-Cookie", "laravel_session=eyJpdiI6; path=/; httponly; samesite=lax")], page()),
    Target("laravel-exposed", [("X-Powered-By", "PHP/8.3.12"),
                               ("Set-Cookie", "laravel_session=eyJpdiI6; path=/; httponly; samesite=lax")], page(),
           **exposed("8.3.12", Risk.patch_now)),
    Target("symfony", [("Cache-Control", "max-age=0, must-revalidate, private"), ("X-Debug-Token", "a1b2c3"),
                       ("Set-Cookie", "PHPSESSID=0123456789abcdef; path=/; secure; httponly; samesite=lax")], page(),
           php_detected=True),
    Target("drupal", [("X-Drupal-Cache", "HIT"), ("X-Drupal-Dynamic-Cache", "MISS"),
                      ("X-Generator", "Drupal 10 (https://www.drupal.org)")],
           page('<meta name="Generator" content="Drupal 10 (https://www.drupal.org)" />')),
    Target("drupal7-exposed", [("X-Powered-By", "PHP/7.4.33"), ("X-Generator", "Drupal 7 (http://drupal.org)")],
           page(), **exposed("7.4.33", Risk.must_migrate)),
    Target("joomla", [("Set-Cookie", "0a1b2c3d4e5f60718293a4b5c6d7e8f9=aabbcc; path=/; HttpOnly")],
           page('<meta name="generator" content="Joomla! - Open Source Content Management" />')),
    Target("magento", [("X-Magento-Cache-Debug", "MISS"), ("X-Magento-Tags", "FPC"),
                       ("Set-Cookie", "PHPSESSID=0123456789abcdef; Max-Age=3600; path=/; domain=magento.example; secure")],
           page('<script type="text/x-magento-init">{"*": {"Magento_Ui/js/core/app": {}}}</script>'),
           php_detected=True),
    Target("prestashop", [("Powered-By", "PrestaShop"), ("Set-Cookie", "PrestaShop-3f2a=def502; path=/; HttpOnly")],
           page('<meta name="generator" content="PrestaShop" />')),
    # "1.43.0" is MediaWiki's version, "phpBB" is not "PHP": neither says anything about the PHP version.
    Target("mediawiki", [("Vary", "Accept-Encoding, Cookie"), ("X-Request-Id", "8.4.27")],
           page('<meta name="generator" content="MediaWiki 1.43.0"/>')),
    Target("phpbb", [("Set-Cookie", "phpbb3_abcde_u=1; path=/; HttpOnly"),
                     ("Set-Cookie", "phpbb3_abcde_sid=0123456789abcdef; path=/; HttpOnly")],
           page('<!-- Powered by phpBB 3.3.12 -->')),
    Target("codeigniter", [("Set-Cookie", "ci_session=0123456789abcdef; path=/; HttpOnly; SameSite=Lax")], page()),
    Target("codeigniter-exposed", [("X-Powered-By", "PHP/5.6.40"), ("Set-Cookie", "ci_session=a%3A5; path=/")],
           page(), **exposed("5.6.40", Risk.must_migrate)),

    # A CDN or proxy in front removes what the server said.
    Target("behind-cloudflare", [("Server", "cloudflare"), ("CF-RAY", "8c1f2e3d4a5b6c7d-FRA"),
                                 ("CF-Cache-Status", "DYNAMIC"), ("Set-Cookie", "PHPSESSID=abc; path=/")], page(),
           php_detected=True),
    Target("behind-cloudfront", [("Server", "AmazonS3"), ("Via", "1.1 d1234.cloudfront.net (CloudFront)"),
                                 ("X-Cache", "Hit from cloudfront")], page(), php_detected=False),

    # Not PHP at all. Version numbers of other software must never be read as PHP's.
    Target("static-nginx", [("Server", "nginx/1.27.2")], page(), php_detected=False),
    Target("express", [("X-Powered-By", "Express"), ("Set-Cookie", "connect.sid=s%3A8.4.13; Path=/")], page(),
           php_detected=False),
    Target("aspnet", [("Server", "Microsoft-IIS/10.0"), ("X-AspNet-Version", "4.0.30319"),
                      ("X-Powered-By", "ASP.NET")], page(), php_detected=False),
    Target("nextjs", [("X-Powered-By", "Next.js 14.2.13")], page(), php_detected=False),
    Target("caching-plugin", [("X-Powered-By", "W3 Total Cache/2.7.6")], page()),
]

BY_ID = {t.id: t for t in TARGETS}
assert len(BY_ID) == len(TARGETS)


# --- through the app ------------------------------------------------------------

def sign_in(api, email: str = "owner@example.com") -> dict:
    """A test-only account on the in-memory app, and its login header."""
    login = {"email": email, "password": "correct horse battery"}
    api.post("/api/auth/register", json=login)
    return {"Authorization": f"Bearer {api.post('/api/auth/login', json=login).json()['access_token']}"}


def monitor(api, auth: dict, host: str) -> int:
    """Add a site and turn the Watchdog on for it, the way an owner does."""
    r = api.post("/api/sites", json={"domain": host}, headers=auth)
    assert r.status_code == 201, r.text
    site_id = r.json()["id"]
    r = api.post(f"/api/sites/{site_id}/monitoring", json={"enabled": True}, headers=auth)
    assert r.status_code == 200, r.text
    return site_id
