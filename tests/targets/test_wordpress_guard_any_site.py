"""WordPress Guard on any WordPress site: the real plugin runs in the harness against a live Patchwarden.

Expected results come from docs/TECHNICAL.md (Phase 5: what the plugin reports, the score's points), README.md ("we
never guess") and how WordPress itself behaves (plugin and theme folders, home_url). WordPress core is not loaded.

The PHP 7.4 check of the plugin's source is static: only PHP 8.5 is installed here, so `php -l` proves that the source
is valid for 8.5, and a token scan looks for syntax and functions that arrived after 7.4. It is not a run on 7.4.
"""

from __future__ import annotations

import json
import subprocess
import threading
from collections.abc import Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path
from typing import Self

import pytest
from cryptography.fernet import Fernet

from patchwarden.config import load_settings
from patchwarden.fakes import DemoWorld
from patchwarden.models import Risk
from patchwarden.scanner.versions import assess, parse_version
from patchwarden.watchdog.notify import OutboxNotifier

from ..conftest import TEST_JWT_SECRET, FakeNvd
from ..support import wp_support
from ..support.wp_support import HARNESS, PHP, PLUGIN_DIR, LiveServer, WordPress, free_port, needs_php, php_version

pytestmark = needs_php

FORM = "demo-contact-form/demo-contact-form.php"  # below 2.4.1 it is in the demo feed as critical (25 points)
PHP_POINTS = {Risk.safe: 0, Risk.patch_now: 40, Risk.must_migrate: 50, Risk.unknown: 15}  # TECHNICAL.md, Phase 5
UNWATCHED = 10
_numbers = count(1)


def base_score() -> int:
    """The score of a site with nothing wrong but this machine's own PHP version, not watched."""
    return 100 - PHP_POINTS[assess(parse_version(php_version())).risk] - UNWATCHED


@pytest.fixture(scope="module")
def live(tmp_path_factory) -> Iterator[LiveServer]:
    """One live Patchwarden for the whole file; every test adds its own site."""
    with pytest.MonkeyPatch.context() as env:
        for key, value in {"APP_ENV": "test", "DATABASE_URL": "sqlite://", "JWT_SECRET": TEST_JWT_SECRET,
                           "CREDENTIAL_KEY": Fernet.generate_key().decode(), "DEMO_SITES": "true"}.items():
            env.setenv(key, value)
        settings = replace(load_settings(load_dotenv_file=False), backup_dir=tmp_path_factory.mktemp("backups"))
        with LiveServer(settings, DemoWorld.seeded(), FakeNvd(), OutboxNotifier(delivered=True),
                        tmp_path_factory.mktemp("live")) as server:
            server.auth = server.owner()
            yield server


class Shop:
    """One WordPress site, added to Patchwarden under `domain`, with the plugin active and the key saved."""

    def __init__(self, live: LiveServer, tmp_path: Path, *, domain: str | None = None, home_url: str | None = None,
                 **state):
        self.live = live
        self.domain = domain or f"site{next(_numbers)}.example"
        r = live.http.post("/api/sites", json={"domain": self.domain, "platform": "wordpress"}, headers=live.auth)
        assert r.status_code == 201, r.text
        self.id = r.json()["id"]
        self.key = live.http.post(f"/api/sites/{self.id}/plugin-key", headers=live.auth).json()["key"]
        self.wp = WordPress(tmp_path, live.url, home_url or f"https://{self.domain}")
        clean = {"plugins": {}, "active_plugins": [], "themes": {}, "stylesheet": "", "site_transients": {},
                 "available_updates": {}}
        self.wp.edit(**{**clean, **state})
        self.wp.run("activate")
        self.state = self.wp.run("save_key", self.key)

    @property
    def status(self) -> dict:
        return self.wp.state["options"]["patchwarden_status"]

    @property
    def view(self) -> dict:
        r = self.live.http.get(f"/api/sites/{self.id}/wp-guard", headers=self.live.auth)
        assert r.status_code == 200, r.text
        return r.json()

    @property
    def inventory(self) -> dict:
        assert self.status["ok"] is True, self.status
        return self.view["plugin"]["inventory"]

    def problems(self) -> list[str]:
        """The fix list without the line about nobody watching and the one about this machine's PHP."""
        return [f["what"] for f in self.view["fixes"] if f["what"].startswith("The ")]


# --- the inventory ----------------------------------------------------------------------------------------

def test_a_site_with_many_plugins(live, tmp_path):
    plugins = {f"tool-{n}/tool-{n}.php": {"Name": f"Tool {n}", "Version": f"1.{n}"} for n in range(150)}
    active = [f"tool-{n}/tool-{n}.php" for n in range(0, 150, 2)]
    shop = Shop(live, tmp_path, plugins=plugins, active_plugins=active,
                site_transients={"update_plugins": {"response": {"tool-7/tool-7.php": {"new_version": "9.9"}}}})
    got = {p["file"]: (p["slug"], p["version"], p["active"], p["update_available"])
           for p in shop.inventory["plugins"]}
    assert got == {f"tool-{n}/tool-{n}.php": (f"tool-{n}", f"1.{n}", n % 2 == 0, "9.9" if n == 7 else None)
                   for n in range(150)}
    assert shop.view["score"] == base_score() and shop.problems() == []


def test_no_plugin_is_dropped_without_a_word(live, tmp_path):
    """A report is either taken whole or refused. Leaving out plugins would show a site with a known flaw as fine."""
    plugins = {f"tool-{n}/tool-{n}.php": {"Name": f"Tool {n}", "Version": "1.0"} for n in range(520)}
    plugins["zz/zz.php"] = {"Name": "Last", "Version": "1.0"}
    plugins[FORM] = {"Name": "Demo Contact Form", "Version": "2.3.0"}
    shop = Shop(live, tmp_path, plugins=plugins)
    if shop.status["ok"]:
        assert shop.problems() == ['The plugin "Demo Contact Form" has a known security problem.']


def test_single_file_plugins(live, tmp_path):
    shop = Shop(live, tmp_path, plugins={"hello.php": {"Name": "Hello", "Version": "1.7.2"},
                                         "demo-contact-form.php": {"Name": "Form", "Version": "2.4.0"}},
                active_plugins=["hello.php"])
    assert [(p["slug"], p["file"], p["active"]) for p in shop.inventory["plugins"]] == [
        ("hello", "hello.php", True), ("demo-contact-form", "demo-contact-form.php", False)]
    assert shop.view["score"] == base_score() - 25
    assert shop.problems() == ['The plugin "Form" has a known security problem.']


def test_must_use_plugins_are_reported(live, tmp_path, monkeypatch):
    """WordPress runs wp-content/mu-plugins on every page, but lists them with get_mu_plugins(), not get_plugins().
    TECHNICAL.md: the plugin reports "plugins and themes (with versions ...)". The harness has no get_mu_plugins(), so
    a small wrapper adds it, as wp-admin/includes/plugin.php does."""
    wrapper = tmp_path / "harness_mu.php"
    wrapper.write_text("<?php\nfunction get_mu_plugins() { return $GLOBALS['H']['mu_plugins'] ?? array(); }\n"
                       f"require {json.dumps(str(HARNESS))};\n")
    monkeypatch.setattr(wp_support, "HARNESS", wrapper)
    shop = Shop(live, tmp_path, plugins={"hello.php": {"Name": "Hello", "Version": "1.7.2"}},
                mu_plugins={"demo-contact-form.php": {"Name": "Always On Form", "Version": "2.3.0"}})
    assert "Always On Form" in json.dumps(shop.inventory)
    assert shop.problems() == ['The plugin "Always On Form" has a known security problem.']


def test_child_theme_and_its_parent_are_both_checked(live, tmp_path):
    shop = Shop(live, tmp_path, stylesheet="shop-child",
                themes={"demo-storefront": {"Name": "Storefront", "Version": "3.1.0"},
                        "shop-child": {"Name": "Shop Child", "Version": "1.0", "Template": "demo-storefront"}})
    assert {t["slug"]: t["active"] for t in shop.inventory["themes"]} == {"demo-storefront": False, "shop-child": True}
    assert shop.view["score"] == base_score() - 8  # a medium flaw in the parent, which the child runs on
    assert shop.problems() == ['The theme "Storefront" has a known security problem.']


def test_non_ascii_and_very_long_names(live, tmp_path):
    long_name = "Größe & 商店 \"Ünïcode\" <b>Plugin</b> 🛒 " + "sehr lang " * 100
    shop = Shop(live, tmp_path, plugins={"a/a.php": {"Name": long_name, "Version": "1.0"},
                                         FORM: {"Name": "お問い合わせ", "Version": "2.3.0"}},
                themes={"t": {"Name": "Thème été", "Version": "1.0"}}, stylesheet="t")
    names = [p["name"] for p in shop.inventory["plugins"]]
    assert names[0] and long_name.startswith(names[0]) and names[1] == "お問い合わせ"
    assert shop.inventory["themes"][0]["name"] == "Thème été"
    assert shop.problems() == ['The plugin "お問い合わせ" has a known security problem.']


@pytest.mark.parametrize("header", [{"Name": "Form", "Version": ""}, {"Name": "Form"},
                                    {"Name": "Form", "Version": "trunk"}],
                         ids=["empty", "missing", "word"])
def test_unknown_plugin_version_is_a_maybe_not_a_yes(live, tmp_path, header):
    """TECHNICAL.md: a "maybe affected" plugin costs 3 points. README.md: "we never guess"."""
    shop = Shop(live, tmp_path, plugins={FORM: header})
    assert shop.problems() == ['The plugin "Form" may have a known security problem.']
    assert shop.view["score"] == base_score() - 3


def test_advice_for_an_unknown_plugin_version_fits_a_connected_site(live, tmp_path):
    """The Patchwarden plugin is installed and reporting, so "install the Patchwarden plugin" cannot be the fix."""
    shop = Shop(live, tmp_path, plugins={FORM: {"Name": "Form", "Version": ""}})
    view = shop.view
    assert view["plugin"]["connected"] is True and shop.problems()
    assert [f["fix"] for f in view["fixes"] if "Install the Patchwarden plugin" in f["fix"]] == []


# --- Fix it, for folder names as they are on disk ------------------------------------------------------------

@pytest.mark.parametrize("kind,folder", [("plugin", "demo-contact-form"), ("plugin", "Demo-Contact-Form"),
                                         ("theme", "demo-storefront"), ("theme", "Demo-Storefront")])
def test_fix_it_updates_what_it_offered_to_update(live, tmp_path, kind, folder):
    """The fix list says "Fix it can do this through the plugin". Folder names may hold capitals (many commercial
    themes and plugins do), and the server matches them to the feed in lower case."""
    file = f"{folder}/main.php"
    if kind == "plugin":
        state = {"plugins": {file: {"Name": "Form", "Version": "2.3.0"}}, "available_updates": {file: "2.5.0"}}
    else:
        state = {"themes": {folder: {"Name": "Front", "Version": "3.1.0"}}, "stylesheet": folder,
                 "available_updates": {f"theme:{folder}": "3.4.0"}}
    shop = Shop(live, tmp_path, **state)
    assert len(shop.problems()) == 1
    if assess(parse_version(php_version())).risk != Risk.safe:
        pytest.skip("this machine's PHP needs its own fix first, so there is no plugin-only job")
    r = live.http.post(f"/api/sites/{shop.id}/fix", headers=live.auth)
    assert r.status_code == 201, r.text
    job = f"/api/patches/{r.json()['id']}"
    assert live.http.post(f"{job}/approve", headers=live.auth).status_code == 202
    shop.wp.run("cron", "patchwarden_actions_event")
    done = live.http.get(job, headers=live.auth).json()
    assert done["state"] == "succeeded", done["report"]["message"] + " " + json.dumps(done["report"]["components"])
    assert shop.problems() == []


# --- the site's address ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("domain,home_url", [
    ("plain{n}.example", "https://plain{n}.example"),
    ("plain{n}.example", "http://plain{n}.example"),
    ("plain{n}.example", "https://www.plain{n}.example"),
    ("www.plain{n}.example", "https://plain{n}.example"),
    ("plain{n}.example", "https://plain{n}.example/blog"),
    ("plain{n}.example", "https://plain{n}.example/a/b/"),
    ("plain{n}.example", "https://plain{n}.example:8443"),
    ("Plain{n}.Example", "https://PLAIN{n}.example"),
    ("https://plain{n}.example/wp-admin/", "https://plain{n}.example"),
    ("shop.plain{n}.example", "https://shop.plain{n}.example"),
    # The same name in Unicode and in its ASCII form (RFC 5890: a U-label and its A-label are equivalent)
    ("bücher{n}.example", "https://bücher{n}.example"),
    ("bücher{n}.example", "https://{puny}.example"),
    ("{puny}.example", "https://{puny}.example"),
])
def test_report_is_accepted_from_the_sites_own_address(live, tmp_path, domain, home_url):
    n = next(_numbers)
    names = {"n": n, "puny": f"bücher{n}".encode("idna").decode()}
    shop = Shop(live, tmp_path, domain=domain.format(**names), home_url=home_url.format(**names))
    assert shop.state["http_log"][-1]["status"] == 200, shop.status
    assert shop.status["ok"] is True and shop.view["evidence"] == "plugin"


@pytest.mark.parametrize("home_url", ["https://other.example", "https://blog.{d}", "https://{d}.other.example",
                                      "https://other.example/{d}", "https://{d}@other.example", "not a url", ""])
def test_report_is_refused_from_another_address(live, tmp_path, home_url):
    domain = f"mine{next(_numbers)}.example"
    # WordPress() needs some address; the state is what home_url() returns.
    shop = Shop(live, tmp_path, domain=domain, home_url="https://placeholder.example")
    shop.wp.edit(home_url=home_url.format(d=domain))
    state = shop.wp.run("cron", "patchwarden_report_event")
    assert state["http_log"][-1]["status"] == 409 and shop.status["ok"] is False
    assert shop.view["evidence"] is None


# --- PHP versions ---------------------------------------------------------------------------------------------

class FakeServer:
    """Something that answers in place of Patchwarden, and keeps what the plugin sent."""

    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None):
        self.received: list[tuple[str, bytes]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                sent = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.received.append((self.path, sent))
                answer = body(self.path) if callable(body) else body
                self.send_response(status)
                for k, v in {"Content-Length": str(len(answer)), **(headers or {})}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(answer)

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self) -> Self:
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def report_with_php(live, tmp_path, version: str) -> dict:
    """The plugin's own report, with another PHP_VERSION (a constant, so the running PHP cannot fake it)."""
    shop = Shop(live, tmp_path, plugins={"hello.php": {"Name": "Hello", "Version": "1.7.2"}})
    with FakeServer(200, b'{"received": true}') as fake:
        wp = shop.wp
        wp.env["PATCHWARDEN_API_URL"] = fake.url
        wp.run("cron", "patchwarden_report_event")
        report = json.loads(fake.received[-1][1])
    assert report["php_version"] == php_version()
    r = live.http.post("/api/plugin/report", json={**report, "php_version": version},
                       headers={"X-Patchwarden-Key": shop.key})
    assert r.status_code == 200, r.text
    assert r.json()["php_version"] == version
    return shop.view


@pytest.mark.parametrize("version,risk", [
    ("5.6.40", "must_migrate"), ("7.4.33", "must_migrate"), ("7.4.3-4ubuntu2.29", "must_migrate"),
    ("8.0.30", "must_migrate"), ("8.1.2-1ubuntu2.14", "must_migrate"), ("8.1.99", "must_migrate"),
    ("8.3.6-0ubuntu0.24.04.5", "patch_now"), ("8.3.36", "safe"), ("8.4.26", "patch_now"), ("8.4.27", "safe"),
    ("8.4.27-1+deb13u1", "safe"), ("8.4.100", "safe"), ("8.5.0-dev", "patch_now"), ("8.5.12", "safe"),
    # 8.2 is left out: its result depends on today's date, and this path takes no date.
])
def test_php_versions_reported_from_inside(live, tmp_path, version, risk):
    view = report_with_php(live, tmp_path, version)
    assert (view["php_version"], view["risk"], view["evidence"]) == (version, risk, "plugin")
    assert view["score"] == 100 - PHP_POINTS[Risk(risk)] - UNWATCHED
    assert [version in f["what"] for f in view["fixes"] if "Your PHP" in f["what"]] == [True] * (risk != "safe")


def test_a_php_line_newer_than_our_table_is_unknown_but_not_unseen(live, tmp_path):
    """The plugin did report the version, so the fix list must not say "we cannot see" it or ask for the plugin."""
    view = report_with_php(live, tmp_path, "9.1.0")
    assert (view["php_version"], view["risk"], view["score"]) == ("9.1.0", "unknown", 75)
    assert [f for f in view["fixes"]
            if "cannot see which PHP" in f["what"] or "Install the Patchwarden plugin" in f["fix"]] == []


# --- when Patchwarden does not answer, or something else does ---------------------------------------------------

def test_server_unreachable_and_back_again(live, tmp_path):
    shop = Shop(live, tmp_path, plugins={FORM: {"Name": "Form", "Version": "2.5.0"}})
    good_url = shop.wp.env["PATCHWARDEN_API_URL"]
    shop.wp.env["PATCHWARDEN_API_URL"] = f"http://127.0.0.1:{free_port()}"
    shop.wp.run("cron", "patchwarden_actions_event")
    state = shop.wp.run("cron", "patchwarden_report_event")
    assert shop.status["ok"] is False and "Could not reach Patchwarden" in shop.status["message"]
    assert state["options"]["patchwarden_api_key"] == shop.key and len(state["cron"]) == 2  # it will try again
    assert "Could not reach Patchwarden" in shop.wp.run("settings_page")["output"]
    shop.wp.env["PATCHWARDEN_API_URL"] = good_url
    shop.wp.run("cron", "patchwarden_report_event")
    assert shop.status["ok"] is True


def test_uninstall_cleans_up_even_when_the_server_is_unreachable(live, tmp_path):
    shop = Shop(live, tmp_path)
    shop.wp.edit(options={**shop.wp.state["options"], "blogname": "Kept"})
    shop.wp.env["PATCHWARDEN_API_URL"] = f"http://127.0.0.1:{free_port()}"
    state = shop.wp.run("uninstall")
    assert state["options"] == {"blogname": "Kept"} and state["cron"] == []


@pytest.mark.parametrize("status,body", [
    (500, b"<h1>Server error</h1>"), (502, b""), (503, b'{"message": ""}'), (404, b"null"), (403, b'"no"'),
    (301, b""),
    (200, b"<!doctype html><title>Welcome to nginx</title>"), (200, b""), (200, b'{"received": tr'),
], ids=["500_html", "502_empty", "503_no_message", "404_null", "403_string", "301", "200_html", "200_empty",
        "200_cut_off"])
def test_an_answer_that_is_not_patchwardens_is_not_a_success(tmp_path, status, body):
    """The settings page shows "Connected. Your site was checked." after a report. That is only true when Patchwarden
    confirmed it ({"received": true, ...}, web/api/wpguard.py); a parked domain or a proxy page did not."""
    with FakeServer(status, body, {"Location": "http://127.0.0.1:9/"} if status == 301 else None) as fake:
        wp = WordPress(tmp_path, fake.url, "https://any.example")
        wp.run("activate")
        state = wp.run("save_key", "pw_" + "a" * 43)  # run() fails on any PHP warning or fatal error
        assert [path for path, _ in fake.received] == ["/api/plugin/report"]
        shown = state["options"]["patchwarden_status"]
        assert shown["ok"] is False and shown["message"], shown


@pytest.mark.parametrize("actions", [
    None, "all", {"id": 1}, [], [1, None, "x", []], [{"kind": "update_component"}],
    [{"id": 7}], [{"id": 7, "kind": "update_component"}], [{"id": 7, "kind": "update_component", "payload": "x"}],
    [{"id": 7, "kind": "update_component", "payload": {"type": "plugin", "slug": "x", "file": "../x.php"}}],
], ids=lambda a: json.dumps(a)[:40])
def test_malformed_actions_change_nothing(tmp_path, actions):
    with FakeServer(200, lambda path: json.dumps({"actions": actions, "received": True}).encode()) as fake:
        wp = WordPress(tmp_path, fake.url, "https://any.example")
        wp.run("activate")
        before = wp.run("save_key", "pw_" + "a" * 43)
        fake.received.clear()
        after = wp.run("cron", "patchwarden_actions_event")
        assert (after["plugins"], after["themes"]) == (before["plugins"], before["themes"])
        results = [json.loads(sent) for path, sent in fake.received if path.endswith("/result")]
        expected = 1 if isinstance(actions, list) and actions and isinstance(actions[0], dict) and "id" in actions[0] else 0
        assert [r["ok"] for r in results] == [False] * expected


# --- the plugin's source ------------------------------------------------------------------------------------

_NEWER_THAN_74 = r"""<?php
// Reports syntax and functions that arrived after PHP 7.4. Usage: php scan.php file...
// WordPress 5.9+ itself supplies str_contains, str_starts_with and str_ends_with, so those are fine.
const TOKENS = ['T_MATCH', 'T_NULLSAFE_OBJECT_OPERATOR', 'T_ATTRIBUTE', 'T_ENUM', 'T_READONLY',
    'T_PUBLIC_SET', 'T_PROTECTED_SET', 'T_PRIVATE_SET', 'T_PIPE'];
const FUNCS = ['fdiv', 'get_debug_type', 'get_resource_id', 'preg_last_error_msg', 'array_is_list', 'enum_exists',
    'fsync', 'fdatasync', 'json_validate', 'mb_str_pad', 'str_increment', 'str_decrement', 'array_find',
    'array_find_key', 'array_any', 'array_all', 'mb_trim', 'mb_ltrim', 'mb_rtrim', 'mb_ucfirst', 'mb_lcfirst',
    'array_first', 'array_last', 'memory_reset_peak_usage', 'ini_parse_quantity'];
$found = [];
foreach (array_slice($argv, 1) as $file) {
    $t = array_values(array_filter(PhpToken::tokenize(file_get_contents($file)), fn ($x) => !$x->isIgnorable()));
    foreach ($t as $i => $k) {
        $prev = $t[$i - 1] ?? null; $next = $t[$i + 1] ?? null; $prev2 = $t[$i - 2] ?? null;
        $add = function ($what) use (&$found, $file, $k) { $found[] = basename($file) . ":$k->line $what"; };
        if (in_array($k->getTokenName(), TOKENS, true)) { $add($k->getTokenName()); }
        if ($k->is(T_STRING) && $next?->text === '(' && !$prev?->is([T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION])
            && in_array(strtolower($k->text), FUNCS, true)) { $add("$k->text()"); }
        if ($k->is(T_STRING) && $next?->text === ':' && in_array($prev?->text, ['(', ','], true)) { $add('named argument'); }
        if ($k->text === '...' && $next?->text === ')') { $add('first-class callable'); }
        if ($k->is(T_THROW) && !in_array($prev?->text, [';', '{', '}', ':', ')'], true)) { $add('throw expression'); }
        if ($k->is(T_LNUMBER) && preg_match('/^0o/i', $k->text)) { $add('0o octal'); }
        if ($k->is(T_CATCH)) {
            for ($j = $i; $t[$j]->text !== ')'; $j++);
            if (!$t[$j - 1]->is(T_VARIABLE)) { $add('catch without a variable'); }
        }
        if ($k->is([T_FUNCTION, T_FN])) {
            for ($j = $i; $t[$j]->text !== '('; $j++);
            for ($depth = 0, $p = $j; ; $p++) {
                $depth += ($t[$p]->text === '(') - ($t[$p]->text === ')');
                if ($depth === 0) { break; }
                if ($t[$p]->is([T_PUBLIC, T_PROTECTED, T_PRIVATE])) { $add('constructor promotion'); }
                if ($t[$p]->is(T_NEW)) { $add('new in a default value'); }
                if ($t[$p]->text === '|' || $t[$p]->is(T_AMPERSAND_NOT_FOLLOWED_BY_VAR_OR_VARARG)) { $add('union type'); }
                if (strtolower($t[$p]->text) === 'mixed') { $add('mixed type'); }
            }
            if ($t[$p - 1]->text === ',') { $add('comma after the last parameter'); }
            for ($q = $p + 1; isset($t[$q]) && !in_array($t[$q]->text, ['{', ';', '=>'], true); $q++) {
                if ($t[$q]->text === '|' || in_array(strtolower($t[$q]->text), ['static', 'mixed', 'never'], true)) {
                    $add('return type');
                }
            }
        }
    }
}
echo json_encode($found);
"""
_NEW_SYNTAX = {
    "T_MATCH": "$a = match (1) { 1 => 2 };", "T_NULLSAFE": "$a?->b();", "T_ATTRIBUTE": "#[A]\nfunction s1() {}",
    "T_ENUM": "enum S2 { case A; }", "T_READONLY": "class S3 { public readonly int $a; }",
    "named argument": "f(a: 1);", "first-class callable": "$f = strlen(...);", "throw expression": "$a ?? throw new E;",
    "0o octal": "$a = 0o17;", "catch without": "try {} catch (E) {}", "promotion": "class S4 { function __construct(private $a) {} }",
    "new in a default": "function s5($a = new A) {}", "union type": "function s6(int|string $a) {}",
    "mixed type": "function s7(mixed $a) {}", "comma after": "function s8($a,) {}", "return type": "function s9(): static {}",
    "array_find()": "array_find($a, 'f');",
}
_OLD_SYNTAX = """<?php
class Old { private ?int $n = null; public function f( ?array $a, int ...$b ): ?string { return $a['x'] ?? null; } }
$f = fn( $x ) => $x ? 1 : 2; $a['k'] ??= 1; $g = [ ...$a, $b ]; try { f(); } catch ( A | B $e ) { throw $e; }
switch ( $a ) { case FOO: break; default: throw new E(); } if ( $a ) throw new E(); $x = $a ? FOO : BAR; $o->match( 1 );
"""


def _newer_syntax(tmp_path: Path, files: list[Path]) -> list[str]:
    scan = tmp_path / "scan.php"
    scan.write_text(_NEWER_THAN_74)
    r = subprocess.run([PHP, "-n", str(scan), *map(str, files)], capture_output=True, text=True, timeout=60, check=True)
    return json.loads(r.stdout)


def test_plugin_source_is_valid_and_needs_no_php_newer_than_it_declares(tmp_path):
    sources = sorted(PLUGIN_DIR.rglob("*.php"))
    assert len(sources) >= 4
    assert "Requires PHP:      7.4" in (PLUGIN_DIR / "patchwarden.php").read_text()
    r = subprocess.run([PHP, "-n", "-d", "display_errors=1", "-d", "error_reporting=-1", "-l", *map(str, sources)],
                       capture_output=True, text=True, timeout=60, check=False)
    assert r.returncode == 0 and "Deprecated" not in r.stdout, r.stdout
    assert _newer_syntax(tmp_path, sources) == []


def test_the_php_74_check_itself_works(tmp_path):
    files = []
    for n, code in enumerate(_NEW_SYNTAX.values()):
        files.append(tmp_path / f"new{n}.php")
        files[-1].write_text("<?php\n" + code)
    found = _newer_syntax(tmp_path, files)
    assert [w for n, w in enumerate(_NEW_SYNTAX) if not any(f.startswith(f"new{n}.php:") and w in f for f in found)] == []
    old = tmp_path / "old.php"
    old.write_text(_OLD_SYNTAX)
    assert _newer_syntax(tmp_path, [old]) == []
