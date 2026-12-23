"""Read PHP and WordPress signals from a public homepage response. No guessing."""

from __future__ import annotations

import re
from collections.abc import Collection
from dataclasses import dataclass, field

import httpx

from .fetch import ascii_host
from .versions import PhpVersion, parse_version

# Headers that can name the PHP version, in the order we trust them.
VERSION_HEADERS = ("x-powered-by", "server", "x-php-version")

_PHP_TOKEN = re.compile(r"\bPHP/(\S+)", re.IGNORECASE)
_PHP_SESSION_COOKIE = re.compile(r"(?:^|[;,]\s*)PHPSESSID=", re.IGNORECASE)

# The page is the site's text, so it may be built to hurt us: every pattern below is bounded or cannot overlap
# with itself, and each part of the page is looked at once.
_META_TAG = re.compile(r"<meta\b([^<>]*)>", re.IGNORECASE)
_IS_GENERATOR = re.compile(r"(?<![\w-])name\s*=\s*(?:[\"']\s*)?generator(?![\w-])", re.IGNORECASE)
_WP_CONTENT = re.compile(r"(?<![\w-])content\s*=\s*(?:[\"']\s*)?WordPress(?![\w-])([^\"']{0,40})", re.IGNORECASE)
_WP_CORE_VERSION = re.compile(r"\s+(\d{1,4}(?:\.\d{1,4}){0,3}(?:-[0-9a-z.-]{1,20})?)", re.IGNORECASE)
_ADDRESS = re.compile(r"[^\"'\s<>(),;&\\]+")  # one address in the page, up to whatever ends it
_WP_MARKER = re.compile(r"/wp-(content|includes)/", re.IGNORECASE)
_WP_ASSET = re.compile(r"/(?:wp-content|app)/(plugins|themes)/([a-z0-9][a-z0-9_-]{0,99})/", re.IGNORECASE)
_ASSET_VERSION = re.compile(r"[0-9][0-9a-z.\-]{0,31}", re.IGNORECASE)
# What a version looks like. Not a timestamp (1718000000), a date (20240611) or a hash (5e4dcc3b), which are
# common in ?ver= to get around browser caches.
_PLAUSIBLE_VERSION = re.compile(
    r"\d{1,4}(?:(?:\.\d+)+(?:[-.]?(?:dev|alpha|beta|rc|pl)[-.]?\d*|[a-z]\d*)?(?:-[a-z0-9.-]+)?)?", re.IGNORECASE)
_ADDRESS_HOST = re.compile(r"(?:^|[:=])//([^/]*)/?(.*)", re.DOTALL)


@dataclass
class VersionEvidence:
    version: PhpVersion | None
    source: str | None  # header the version came from
    php_detected: bool  # PHP seen even if the version is hidden
    php_hint: str | None = None
    conflict: tuple[str, ...] = ()  # the versions, when one reply names different ones


@dataclass
class WpComponent:
    kind: str  # "plugin" or "theme"
    slug: str
    version_hint: str | None = None  # from ?ver= on an asset URL; not proof


@dataclass
class WordPressEvidence:
    is_wordpress: bool
    core_version: str | None = None
    components: list[WpComponent] = field(default_factory=list)


def safe_headers(headers: httpx.Headers) -> dict[str, str]:
    """Headers to store. Cookie values are dropped: we keep only cookie names."""
    out: dict[str, str] = {}
    for name in {k.lower() for k in headers.keys()}:
        values = headers.get_list(name)
        if name == "set-cookie":
            out[name] = ", ".join(v.split("=", 1)[0].strip() + "=<redacted>" for v in values)
        else:
            out[name] = ", ".join(values)
    return dict(sorted(out.items()))


def _versions(headers: httpx.Headers) -> list[tuple[PhpVersion, str]]:
    found = []
    for name in VERSION_HEADERS:
        for value in headers.get_list(name):
            for text in [value] if name == "x-php-version" else _PHP_TOKEN.findall(value):
                v = parse_version(text)
                if v:
                    found.append((v, name))
    return found


def detect_php_version(headers: httpx.Headers) -> VersionEvidence:
    found = _versions(headers)
    if found:
        # "8.4" next to "8.4.13" is no contradiction: the exact one says more.
        exact = [(v, name) for v, name in found if v.patch is not None]
        if len({v.branch for v, _ in found}) > 1 or len({v.order for v, _ in exact}) > 1:
            # One PHP server passing on another one's reply, for example. We cannot tell which one matters.
            shown = tuple(dict.fromkeys(str(v) for v, _ in found))[:5]
            return VersionEvidence(None, None, True, f"it names more than one: {' and '.join(shown)}", shown)
        version, source = (exact or found)[0]
        return VersionEvidence(version, source, True)

    for value in headers.get_list("x-powered-by"):
        if re.search(r"\bPHP\b", value, re.IGNORECASE):
            return VersionEvidence(None, None, True, "X-Powered-By says PHP but hides the version")
    for value in headers.get_list("set-cookie"):
        if _PHP_SESSION_COOKIE.search(value):
            return VersionEvidence(None, None, True, "A PHP session cookie is set, but the version is hidden")
    return VersionEvidence(None, None, False)


def _generator(html: str) -> tuple[bool, str | None]:
    """Whether a generator tag names WordPress, and the core version it gives."""
    for tag in _META_TAG.finditer(html):
        content = _WP_CONTENT.search(tag[1])
        if content and _IS_GENERATOR.search(tag[1]):
            version = _WP_CORE_VERSION.match(content[1])
            return True, version[1] if version else None
    return False, None


def _on_site(before_path: str, hosts: Collection[str]) -> bool:
    """Whether an address belongs to the site itself. `before_path` is all that stands before /wp-content/.
    A CDN address counts when it names the site: i0.wp.com/shop.example/..., shop.example.cdn.example/..."""
    absolute = _ADDRESS_HOST.search(before_path)
    if not absolute or not hosts:
        return True  # relative, or the caller does not know the site's name
    host = ascii_host(absolute[1].rpartition("@")[2].partition(":")[0])
    folders = absolute[2].split("/", 5)[:5]
    return any(host == h or host.endswith("." + h) or host.startswith(h + ".") or f".{h}." in host
               or any(ascii_host(f).removeprefix("www.") == h for f in folders) for h in hosts)


def _plugin_version(hints: set[str], core_versions: set[str]) -> str | None:
    """The version the ?ver= values agree on. WordPress puts its own version there when a plugin gives none, and
    plugins also load libraries with the library's version, so a doubtful value counts as not seen."""
    left = {h for h in hints - core_versions if _PLAUSIBLE_VERSION.fullmatch(h)}
    return left.pop() if len(left) == 1 else None


def detect_wordpress(headers: httpx.Headers, html: str, site_hosts: Collection[str] = ()) -> WordPressEvidence:
    """`site_hosts`: the names of the site itself. An asset on another host is somebody else's WordPress, unless
    this page shows that it is WordPress too (then it is a CDN)."""
    hosts = {ascii_host(h).removeprefix("www.") for h in site_hosts}
    has_generator, core = _generator(html)
    is_wp = has_generator or "api.w.org" in " ".join(headers.get_list("link"))

    found: dict[tuple[str, str], set[str]] = {}
    core_hints: set[str] = set()
    # json_encode() writes "/" as "\\/": that is how plugin settings look inside inline scripts.
    for address in _ADDRESS.findall(html.replace("\\/", "/")):
        marker = _WP_MARKER.search(address)
        asset = _WP_ASSET.search(address)
        if not marker and not asset:
            continue
        if marker and not is_wp:
            is_wp = _on_site(address[: marker.start()], hosts)
        ver = address.rpartition("?ver=")[2] if "?ver=" in address else ""
        ver = ver if _ASSET_VERSION.fullmatch(ver) else ""
        if asset:
            key = ("plugin" if asset[1].lower() == "plugins" else "theme", asset[2].lower())
            hints = found.setdefault(key, set())
        else:
            hints = core_hints
        if ver:
            hints.add(ver)
    if not is_wp:
        return WordPressEvidence(False)

    # Without a generator tag, WordPress's own files show which ?ver= values may be the core version.
    core_versions = {core} if core else core_hints
    components = [WpComponent(kind, slug, _plugin_version(hints, core_versions))
                  for (kind, slug), hints in sorted(found.items())]
    return WordPressEvidence(True, core, components)
