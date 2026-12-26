"""Calls to a hosting panel's API (cPanel, Plesk) with the owner's token.

The panel address comes from the owner, so every call goes through SafeFetcher's checks: https only, a valid
certificate, public addresses only, the panel ports only, the checked address pinned, no redirects. The token goes
into a request header, never into an address, an error message or a log line.
"""

from __future__ import annotations

import asyncio
import json
import re
from abc import abstractmethod
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import httpx

from ..errors import AppError
from ..models import CredentialKind
from ..scanner.fetch import MAX_HOST_CHARS, FetchError, Resolver, SafeFetcher, ascii_host
from .adapters import AdapterError, HostingAdapter, Restored

# Tests replace these two. In production they stay None: the real network and the system's DNS.
TRANSPORT: httpx.AsyncBaseTransport | None = None
RESOLVER: Resolver | None = None

DEFAULT_PORT = {CredentialKind.cpanel_token: 2083, CredentialKind.plesk_token: 8443}
PANEL_PORTS = frozenset({443, 2083, 8443})
CALL_SECONDS = 60.0
MAX_ANSWER = 24 * 1024 * 1024  # a 2 MB file, with every byte written as a JSON escape, still fits
TRIES = 3  # for calls that only read
RETRY_AFTER = 2.0  # seconds. The longer waits are multiples of it (see pause()), so tests can switch all of them off
SETTLE = 15  # 30 seconds: how long to watch, each time, for a change that a call without an answer still makes
SETTLE_ROUNDS = 8
_USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?")


@dataclass(frozen=True)
class _Limits:
    """The part of Settings that SafeFetcher reads."""

    scan_allowed_ports: frozenset[int]
    scan_timeout_seconds: float = CALL_SECONDS
    scan_max_redirects: int = 3
    scan_max_body_bytes: int = 100_000
    demo_sites: bool = False


async def pause(times: float) -> None:
    await asyncio.sleep(RETRY_AFTER * times)


def open_fetcher(ports: frozenset[int], *, seconds: float = CALL_SECONDS, keep: int = 0) -> SafeFetcher:
    return SafeFetcher(_Limits(ports, seconds), transport=TRANSPORT, resolver=RESOLVER, keep_connections=keep)


def panel_address(kind: CredentialKind, raw: str | None) -> str | None:
    """'cp.host.example' or an address copied from the browser -> 'https://cp.host.example:2083'."""
    raw = (raw or "").strip()
    if not raw or kind not in DEFAULT_PORT:
        return None
    bad = AppError(422, "invalid_panel_address",
                   "That does not look like a panel address. Copy it from your browser, for example "
                   f"https://server.example.com:{DEFAULT_PORT[kind]}.")
    try:
        url = httpx.URL(raw if "://" in raw else "https://" + raw)
        host = ascii_host(url.raw_host.decode("ascii"))
        # httpx leaves out a scheme's usual port, but here ":443" and no port at all mean different things.
        port = url.port or (443 if re.match(r"(?:https://)?[^/?#]*:443(?:[/?#]|$)", raw, re.IGNORECASE) else None)
    except (httpx.InvalidURL, ValueError):
        raise bad from None
    if url.scheme != "https":
        raise AppError(422, "invalid_panel_address", "Use the panel's https address, so that the token is encrypted.")
    is_name = len(host) <= MAX_HOST_CHARS and "." in host and all(_LABEL.fullmatch(x) for x in host.split("."))
    if url.userinfo or not (is_name or ":" in host):
        raise bad
    if port in (2086, 2087):
        raise AppError(422, "invalid_panel_address", "That is WHM, the server administrator's panel. Use the address of "
                                                     "your cPanel account, which ends in :2083.")
    if port is None:
        port = DEFAULT_PORT[kind]
    if port not in PANEL_PORTS:
        raise AppError(422, "invalid_panel_address", "Patchwarden connects to panels on ports 2083 (cPanel), 8443 (Plesk) "
                                                     "and 443 only.")
    return f"https://{f'[{host}]' if ':' in host else host}:{port}"


def panel_username(kind: CredentialKind, raw: str | None) -> str | None:
    raw = (raw or "").strip()
    if not raw or kind != CredentialKind.cpanel_token:
        return None
    if not _USER.fullmatch(raw):
        raise AppError(422, "invalid_panel_user", "That does not look like a cPanel user name.")
    return raw


def shown(text: object, *secrets: str) -> str:
    """A short piece of a panel's own error text for the owner, without control characters or the token."""
    out = " ".join("".join(ch if ch.isprintable() else " " for ch in str(text)).split())
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[token]")
    return out[:200].rstrip(" .")


@dataclass(frozen=True)
class Reply:
    status: int
    body: bytes

    def json(self) -> Any:
        """The decoded body, or None when it is not JSON."""
        try:
            return json.loads(self.body)
        except (ValueError, RecursionError):
            return None


class PanelClient:
    """One panel, one token."""

    def __init__(self, name: str, base: str, headers: Mapping[str, str]):
        self.name, self.base = name, base
        self._headers = dict(headers)
        self._fetcher: SafeFetcher | None = None
        self.unclear = False  # a call that changes something got no answer, so it may still take effect

    def __repr__(self) -> str:
        return f"<PanelClient {self.name} {self.base}>"

    @asynccontextmanager
    async def session(self) -> AsyncIterator[None]:
        """Keep the connection open for a series of calls."""
        if self._fetcher is not None:
            yield
            return
        async with open_fetcher(PANEL_PORTS, keep=10) as fetcher:
            self._fetcher = fetcher
            try:
                yield
            finally:
                self._fetcher = None

    async def call(self, method: str, path: str, *, params: Mapping[str, str] | None = None, content: bytes | None = None,
                   content_type: str | None = None, headers: Mapping[str, str] | None = None,
                   seconds: float = CALL_SECONDS, again: bool = False, max_bytes: int = MAX_ANSWER) -> Reply:
        """`again`: the call only reads, so it may be repeated after a hiccup."""
        url = str(httpx.URL(self.base + path, params=params or None))
        send = {**self._headers, "Accept": "application/json", **(headers or {})}
        if content_type:
            send["Content-Type"] = content_type
        async with self.session():
            fetcher = self._fetcher
            assert fetcher is not None
            for left in range(TRIES - 1 if again else 0, -1, -1):
                try:
                    status, body = await fetcher.request(method, url, headers=send, content=content, timeout=seconds,
                                                         max_bytes=max_bytes)
                except asyncio.CancelledError:
                    self.unclear |= not again
                    raise
                except FetchError as exc:
                    self.unclear |= not again and exc.code in ("timeout", "unreachable", "too_large")
                    if left and exc.code in ("timeout", "unreachable"):
                        await asyncio.sleep(RETRY_AFTER)
                        continue
                    raise self._error(exc) from None
                if left and status in (429, 502, 503, 504):
                    await asyncio.sleep(RETRY_AFTER)
                    continue
                break
        self.unclear |= not again and status >= 500
        if status in (401, 403):
            raise AdapterError("auth_failed", f"{self.name} refused the access token. Check that the token still exists and "
                                              "that Patchwarden's server may use it, or create a new one and add it again.")
        if status == 429 or status >= 500:
            raise AdapterError("panel_error", f"{self.name} had a problem and did not finish the request (error {status}).")
        if 300 <= status < 400:
            raise AdapterError("not_a_panel", f"{self.name} sent us to another address instead of answering. Check the panel "
                                              "address: it has to be the panel's own, not the website's.")
        return Reply(status, body)

    def _error(self, exc: FetchError) -> AdapterError:
        text = {
            "bad_certificate": "The panel's certificate is not valid for that address, so we did not send the token. Use "
                               "the server name from your host's welcome mail as the panel address.",
            "timeout": f"{self.name} took too long to answer.",
            "unreachable": f"We could not connect to {self.name} at the saved address. Check the address, and that a "
                           "firewall does not block Patchwarden's server.",
            "dns_failed": "We could not find the saved panel address. Check it for typing errors.",
            "blocked_private": "The panel address leads to a private network, so we did not connect.",
            "too_large": f"{self.name} sent an answer that is too large.",
        }.get(exc.code, f"We could not use the saved {self.name} address.")
        return AdapterError("panel_" + exc.code, text)

    def not_a_panel(self) -> AdapterError:
        return AdapterError("not_a_panel", f"The saved address did not answer like {self.name}. Check the panel address.")

    def odd_answer(self, what: str) -> AdapterError:
        return AdapterError("odd_answer", f"{self.name} did not give {what} in a form we know, so we stopped.")


def check_token(name: str, token: str) -> str:
    if not token.isascii() or not token.isprintable():  # it goes into a header
        raise AdapterError("auth_failed", f"The saved {name} token has characters that no token has. Please add it again.")
    return token


class PanelAdapter(HostingAdapter):
    """What the panels have in common: a rollback puts back the exact setting that was saved, and it only counts as done
    when that stays."""

    runs = "is set to"  # what a panel tells us is its setting

    @abstractmethod
    def _client(self) -> PanelClient: ...

    @abstractmethod
    def _state(self, archive: bytes) -> dict:
        """The saved state, or an AdapterError."""

    @abstractmethod
    async def _is_back(self, state: dict) -> bool:
        """Whether the site has the saved PHP setting and files (read-only)."""

    async def roll_back(self, archive: bytes, version: str, *, unclear: bool = False) -> Restored:
        state, panel = self._state(archive), self._client()
        async with panel.session():
            await self.restore_backup(archive)
            if unclear or panel.unclear:
                await self._until_it_stays(archive, state)
            await self.restart_php()
            version = await self.php_version()
            if not await self._is_back(state):  # the last look at the site decides
                raise AdapterError("switch_failed", f"{self.display_name} did not keep what we put back.")
            return Restored(version, True)

    async def _until_it_stays(self, archive: bytes, state: dict) -> None:
        calm = 0
        for _ in range(SETTLE_ROUNDS):
            await pause(SETTLE)
            if await self._is_back(state):
                calm += 1
                if calm == 2:
                    return
            else:
                calm = 0
                await self.restore_backup(archive)
        raise AdapterError("still_changing", f"{self.display_name} kept changing the site after we had put it back.")
