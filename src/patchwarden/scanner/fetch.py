"""Server-side fetch of a user-supplied URL, with SSRF protection.

Every hop (the first request and each redirect) is checked:
- http/https only, no user:password@ in the URL, allowed ports only;
- the host name must resolve to public addresses only (private, loopback,
  link-local, multicast, reserved and cloud-metadata ranges are refused);
- the connection goes to an address we checked (pinned), so a DNS answer
  that changes between check and connect cannot redirect us inside. When one
  checked address does not accept the connection, the next checked one is tried;
- redirects are capped, there is an overall time limit, and the body is
  read only up to a size cap. Proxy environment variables are ignored.
"""

from __future__ import annotations

import asyncio
import codecs
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from http.cookiejar import CookieJar, DefaultCookiePolicy
from itertools import zip_longest

import httpx
import idna

from ..config import Settings

Resolver = Callable[[str, int], Awaitable[list[str]]]

USER_AGENT = "Patchwarden-Scanner/0.1 (+external version check; no login attempted)"
BLOCKED_NAMES = ("localhost", "localhost.localdomain")
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
MAX_ADDRESSES = 4  # addresses of one host tried before giving up
MAX_HOST_CHARS = 253  # RFC 1035


class FetchError(Exception):
    """A fetch that did not produce a response. `message` is safe to show the owner."""

    def __init__(self, code: str, message: str):
        super().__init__(code)
        self.code = code
        self.message = message
        self.after_redirect = False  # True when the site itself sent us there


class BlockedTarget(FetchError):
    pass


@dataclass
class FetchResult:
    url: str
    status_code: int
    headers: httpx.Headers
    text: str
    redirects: list[str] = field(default_factory=list)
    hops: list[tuple[str, httpx.Headers]] = field(default_factory=list)  # each redirect: its address and headers
    notes: list[str] = field(default_factory=list)  # plain-language limits of this answer, safe to show


def ascii_host(host: str) -> str:
    """The one spelling of a host name used for DNS, Host, SNI and comparisons: lower case, no
    trailing dot, international names in their xn-- form (IDNA, UTS #46 non-transitional).
    Never raises: a name that has no valid xn-- form comes back lower-cased."""
    plain = host.strip().rstrip(".").lower()
    if plain.isascii() or len(plain) > MAX_HOST_CHARS:
        return plain
    try:
        labels = idna.uts46_remap(plain, std3_rules=False, transitional=False).rstrip(".").split(".")
        return ".".join(x if x.isascii() else idna.alabel(x).decode("ascii") for x in labels)
    except (UnicodeError, ValueError, IndexError):  # idna.IDNAError is a UnicodeError
        return plain


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(info[4][0] for info in infos))


def is_public_ip(raw: str) -> bool:
    ip = ipaddress.ip_address(raw.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped or ip.sixtofour
        if mapped is not None:
            return is_public_ip(str(mapped))
        if ip.teredo:
            return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def _try_order(addresses: list[str]) -> list[str]:
    """The addresses to try: the resolver's order, but IPv6 and IPv4 take turns (RFC 8305), so that a
    server without an IPv6 route still reaches the IPv4 ones."""
    first_is_v6 = ":" in addresses[0]
    same = [a for a in addresses if (":" in a) == first_is_v6]
    other = [a for a in addresses if (":" in a) != first_is_v6]
    return [a for pair in zip_longest(same, other) for a in pair if a is not None][:MAX_ADDRESSES]


def _host_header(url: httpx.URL, host: str) -> str:
    name = f"[{host}]" if ":" in host else host  # an IPv6 address stands in brackets (RFC 9110 7.2)
    return name if url.port is None else f"{name}:{url.port}"


def _decode(body: bytes, encoding: str | None) -> str:
    """The page text. An unknown or unusable charset label falls back to UTF-8, as browsers do."""
    try:
        # "punycode" is a Python codec, not a charset, and takes hours on a large page.
        if encoding and codecs.lookup(encoding).name != "punycode":
            return body.decode(encoding, errors="replace")
    except (LookupError, ValueError):  # not a codec, not a text codec, or one that gives up (UnicodeError)
        pass
    return body.decode("utf-8", errors="replace")


async def _set_location_aside(response: httpx.Response) -> None:
    """httpx builds the next request from Location even when it does not follow redirects, and raises when that
    is not a web address (about:blank, mailto:). Take it away before httpx looks; _send puts it back."""
    location = response.headers.get("location")
    if location is not None:
        del response.headers["location"]
        response.extensions["location"] = location


def normalise_target(raw: str) -> str:
    """Turn 'example.com' or 'https://example.com/x' into a URL to fetch."""
    raw = raw.strip()
    if not raw:
        raise FetchError("invalid_url", "Please enter a website address.")
    before, separator, _ = raw.partition("://")
    if not separator or any(c in before for c in "/?#"):  # a later "://" belongs to the path or the query
        raw = "https://" + raw
    return raw


def _no_cookies() -> CookieJar:
    return CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))


class SafeFetcher:
    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
        demo_transport: httpx.AsyncBaseTransport | None = None,
        demo_suffix: str = ".demo.patchwarden.test",
        keep_connections: int = 0,
    ):
        self.settings = settings
        self.resolver = resolver or system_resolver
        self.demo_suffix = demo_suffix
        timeout = httpx.Timeout(settings.scan_timeout_seconds, connect=min(5.0, settings.scan_timeout_seconds))
        common = dict(timeout=timeout, follow_redirects=False, trust_env=False,
                      headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"},
                      event_hooks={"response": [_set_location_aside]},
                      # Requests go to an address, and httpx would reuse an open connection by address: a second
                      # site there would get the TLS connection that was checked for the first one's name.
                      # Only a fetcher that talks to a single host may keep connections (patch/panel.py).
                      limits=httpx.Limits(max_connections=100, max_keepalive_connections=keep_connections))
        # The clients live as long as the app, so they keep no cookies: every scan is a new visitor.
        self._client = httpx.AsyncClient(transport=transport, cookies=_no_cookies(), **common)
        self._demo_client = (httpx.AsyncClient(transport=demo_transport, cookies=_no_cookies(), **common)
                             if demo_transport else None)

    async def aclose(self) -> None:
        await self._client.aclose()
        if self._demo_client:
            await self._demo_client.aclose()

    async def __aenter__(self) -> SafeFetcher:
        return self

    async def __aexit__(self, *_exc) -> None:
        await self.aclose()

    async def fetch(self, url: str) -> FetchResult:
        try:
            async with asyncio.timeout(self.settings.scan_timeout_seconds):
                return await self._fetch(url)
        except TimeoutError:
            raise FetchError("timeout", "The site took too long to answer.") from None

    async def _fetch(self, url: str) -> FetchResult:
        current = self._parse(url)
        hops: list[tuple[str, httpx.Headers]] = []
        try:
            return await self._follow(current, hops)
        except FetchError as exc:
            exc.after_redirect = bool(hops)
            raise

    async def _follow(self, current: httpx.URL, hops: list[tuple[str, httpx.Headers]]) -> FetchResult:
        cookies = httpx.Cookies()  # this visit only, filed under the real host names
        while True:
            response = await self._send(current, cookies)
            notes: list[str] = []
            try:
                location = response.headers.get("location")
                if response.is_redirect and location:
                    target = self._redirect_target(current, location)
                    if target is not None:
                        if len(hops) >= self.settings.scan_max_redirects:
                            raise FetchError("too_many_redirects", "The site redirected too many times.")
                        hops.append((str(current), response.headers))
                        cookies.extract_cookies(httpx.Response(response.status_code, headers=response.headers,
                                                               request=httpx.Request("GET", current)))
                        current = target
                        continue
                    notes.append("The site sent us on to something that is not a web address, so we read the "
                                 "answer it gave itself.")
                body, complete = await self._read_capped(response)
                if not complete:
                    notes.append("The page broke off while we were reading it, so we may not have seen every "
                                 "plugin and theme.")
            finally:
                await response.aclose()
            return FetchResult(
                url=str(current),
                status_code=response.status_code,
                headers=response.headers,
                text=_decode(body, response.charset_encoding),
                redirects=[url for url, _ in hops],
                hops=hops,
                notes=notes,
            )

    def _redirect_target(self, current: httpx.URL, location: str) -> httpx.URL | None:
        """Where a redirect leads, checked like any other address. None when it is not a web address at all
        (about:blank, mailto:, unreadable text): there is nowhere to go, so the redirect itself is the answer."""
        try:
            target = current.join(location)
            return self._parse(str(target)) if target.scheme in {"http", "https"} else None
        except BlockedTarget:
            raise
        except (FetchError, httpx.InvalidURL, ValueError):
            return None

    def _parse(self, url: str) -> httpx.URL:
        try:
            parsed = httpx.URL(url)
            _ = parsed.host  # decodes an xn-- name: a malformed one raises here
        except (httpx.InvalidURL, ValueError):
            raise FetchError("invalid_url", "That does not look like a website address.") from None
        if parsed.scheme not in {"http", "https"}:
            raise BlockedTarget("blocked_scheme", "Only http and https addresses can be scanned.")
        if parsed.userinfo:
            raise BlockedTarget("blocked_credentials", "Addresses with a username or password in them are not scanned.")
        host = ascii_host(parsed.raw_host.decode("ascii"))
        if not host or "%" in host:  # "not a site" becomes not%20a%20site: no such name can exist
            raise FetchError("invalid_url", "That does not look like a website address.")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port not in self.settings.scan_allowed_ports:
            raise BlockedTarget("blocked_port", "Only standard web ports can be scanned.")
        return parsed

    def _is_demo(self, host: str) -> bool:
        return self._demo_client is not None and self.settings.demo_sites and host.endswith(self.demo_suffix)

    async def _resolve_public(self, host: str, port: int) -> list[str]:
        """Every address of the host, all of them checked."""
        if host in BLOCKED_NAMES or host.endswith(BLOCKED_SUFFIXES):
            raise BlockedTarget("blocked_private", "Private or internal addresses cannot be scanned.")
        try:
            ipaddress.ip_address(host)
            addresses = [host]
        except ValueError:
            try:
                addresses = await self.resolver(host, port)
            except (OSError, UnicodeError):
                raise FetchError("dns_failed", "We could not find that website. Check the address.") from None
        if not addresses:
            raise FetchError("dns_failed", "We could not find that website. Check the address.")
        # Refuse if ANY answer is internal: a mixed answer is a rebinding trick.
        if not all(is_public_ip(a) for a in addresses):
            raise BlockedTarget("blocked_private", "Private or internal addresses cannot be scanned.")
        return addresses

    async def _send(self, url: httpx.URL, cookies: httpx.Cookies) -> httpx.Response:
        visit = httpx.Request("GET", url)
        cookies.set_cookie_header(visit)
        headers = {"Cookie": visit.headers["cookie"]} if "cookie" in visit.headers else {}
        try:
            if self._is_demo(ascii_host(url.raw_host.decode("ascii"))):
                assert self._demo_client is not None
                response = await self._demo_client.send(
                    self._demo_client.build_request("GET", url, headers=headers), stream=True)
            else:
                response = await self._send_pinned("GET", url, headers)
        except httpx.TimeoutException:
            raise FetchError("timeout", "The site took too long to answer.") from None
        except httpx.HTTPError:
            raise FetchError("unreachable", "We could not connect to the site.") from None
        if "location" in response.extensions:
            response.headers["location"] = response.extensions["location"]
        return response

    async def _send_pinned(self, method: str, url: httpx.URL, headers: dict[str, str],
                           content: bytes | None = None, limit: float | None = None) -> httpx.Response:
        """Send to an address of the host that passed the check. Only a failed connection moves on to the next
        checked address, so the request itself is never sent twice."""
        host = ascii_host(url.raw_host.decode("ascii"))
        port = url.port or (443 if url.scheme == "https" else 80)
        addresses = _try_order(await self._resolve_public(host, port))
        limit = limit or self.settings.scan_timeout_seconds
        timeout = httpx.Timeout(limit, connect=min(5.0, limit / len(addresses)))
        extensions = {"sni_hostname": host} if url.scheme == "https" else {}
        for left, ip in zip(range(len(addresses) - 1, -1, -1), addresses):
            request = self._client.build_request(method, url.copy_with(host=ip), content=content, timeout=timeout,
                                                 headers={"Host": _host_header(url, host), **headers},
                                                 extensions=extensions)
            try:
                return await self._client.send(request, stream=True)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                if not left:
                    raise
        raise AssertionError("unreachable: there is always at least one address")

    async def post_json(self, url: str, body: bytes, headers: dict[str, str] | None = None) -> int:
        """POST to a user-supplied URL (alert webhooks) with the same SSRF checks as a scan.

        No redirects are followed: a webhook that redirects is treated as failed.
        """
        try:
            async with asyncio.timeout(self.settings.scan_timeout_seconds):
                target = self._parse(url)
                if target.scheme != "https":
                    raise BlockedTarget("blocked_scheme", "Alert webhooks must use https.")
                response = await self._send_pinned("POST", target, headers or {}, body)
                await response.aclose()
                return response.status_code
        except TimeoutError:
            raise FetchError("timeout", "The webhook took too long to answer.") from None
        except FetchError:
            raise
        except httpx.HTTPError:
            raise FetchError("unreachable", "We could not reach the webhook.") from None

    async def request(self, method: str, url: str, *, headers: dict[str, str], content: bytes | None = None,
                      timeout: float, max_bytes: int) -> tuple[int, bytes]:
        """One https call with a secret in its headers (a hosting panel), with the same SSRF checks as a scan.

        The certificate has to be valid for the host name. No redirects are followed, so the secret goes to the
        checked address only, and an answer that breaks off or is too large is an error, never half an answer.
        """
        try:
            async with asyncio.timeout(timeout):
                target = self._parse(url)
                if target.scheme != "https":
                    raise BlockedTarget("blocked_scheme", "Only https addresses are used with an access token.")
                response = await self._send_pinned(method, target, headers, content, timeout)
                try:
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        body += chunk
                        if len(body) > max_bytes:
                            raise FetchError("too_large", "The answer was too large.")
                finally:
                    await response.aclose()
                return response.status_code, bytes(body)
        except (TimeoutError, httpx.TimeoutException):
            raise FetchError("timeout", "The server took too long to answer.") from None
        except httpx.HTTPError as exc:
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise FetchError("bad_certificate", "The server has no valid certificate for that name.") from None
            raise FetchError("unreachable", "We could not connect to the server.") from None

    async def _read_capped(self, response: httpx.Response) -> tuple[bytes, bool]:
        """The page up to the size cap, and whether it came through whole. A body that breaks off or does not
        unpack still leaves the headers, which arrived complete and name the PHP version."""
        cap = self.settings.scan_max_body_bytes
        chunks: list[bytes] = []
        size = 0
        complete = True
        try:
            async for chunk in response.aiter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= cap:
                    break
        except httpx.TimeoutException:
            raise FetchError("timeout", "The site took too long to answer.") from None
        except httpx.HTTPError:
            complete = False
        return b"".join(chunks)[:cap], complete
