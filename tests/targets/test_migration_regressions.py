"""Bugs that were found in the Migration agent and the WordPress plugin, and must not come back.

The ISS numbers are the issue reports that describe each bug. Expected results come from docs/TECHNICAL.md (Phase 4:
the staging code is promoted, but never the site's own database and config; Phase F: a tool that fails is reported),
the PHP manual, the documentation of each system for the place of its settings file, and WordPress core.

Docker is never used: a small stand-in program keeps a list of "containers" by name, as Docker does. Like the real
one, it leaves the container running when only the `docker run` command is stopped.
"""

from __future__ import annotations

import asyncio
import io
import json
import re
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Callable
from contextlib import suppress
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from patchwarden.fakes import FakeHost
from patchwarden.migration import service
from patchwarden.migration.sandbox import DockerSandbox, LocalSandbox, RunResult, tool_scan
from patchwarden.migration.scanner import apply_auto_fixes, build_plan, scan_files

from ..conftest import demo
from ..support.wp_support import PHP, LiveServer, WordPress, needs_php
from .test_migration_any_codebase import run_php
from .test_wordpress_guard_any_site import FakeServer, Shop
from .test_wordpress_guard_any_site import live as live  # noqa: PLC0414 - a fixture

FROM, TO = "7.4.33", "8.4.27"


def make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


def upload(http, auth: dict, files: dict[str, str], domain: str = "any-site.example"):
    site_id = http.post("/api/sites", json={"domain": domain}, headers=auth).json()["id"]
    return http.post("/api/migrations", data={"site_id": str(site_id), "from_version": FROM},
                     files={"file": ("site.zip", make_zip(files), "application/zip")}, headers=auth)


# --- ISS-0017: files with a lone CR at the end of each line --------------------------------------------------

CR_CODE = {
    "after_a_slash_comment": "<?php // header\nwhile (list($k, $v) = each($a)) {}\n",
    "after_a_hash_comment": "<?php\n# header\n\neach($a); # note\n$f = create_function('', '');\n",
    "after_a_heredoc": "<?php\n$t = <<<EOT\n  each($a)\nEOT;\neach($a);\n",
}


@pytest.mark.parametrize("name", CR_CODE)
def test_lone_cr_line_ends_give_the_same_report_as_lf(name):
    """PHP's own scanner ends a line and a // comment at \\n, \\r\\n or a lone \\r (NEWLINE in zend_language_scanner.l)."""
    def report(code: str) -> list[tuple]:
        return [(h["line"], h["column"], h["rule"], h["code"]) for h in scan_files({"a.php": code}, FROM, TO)["hits"]]

    expected = report(CR_CODE[name])
    assert expected, "fixture without a breaking change"
    assert report(CR_CODE[name].replace("\n", "\r")) == expected
    assert report(CR_CODE[name].replace("\n", "\r\n")) == expected


@needs_php
def test_php_itself_runs_the_code_after_a_comment_that_ends_with_cr(tmp_path):
    """The reason for the test above, checked with the real PHP."""
    assert run_php(tmp_path, {"cr": "<?php // header\recho 'ran';\r"})["cr"]["out"] == "ran"


# --- ISS-0047: files that are too large to scan --------------------------------------------------------------

BIG = "<?php each($a);" + " " * (2 * 1024 * 1024)


@pytest.mark.parametrize("folder", ["", "my-site/"])
def test_a_file_too_large_to_scan_is_named_in_the_plan(client, auth_headers, folder):
    r = upload(client, auth_headers, {f"{folder}lib/big.php": BIG, f"{folder}a.php": "<?php\neach($a);\n"})
    assert r.status_code == 201, r.text
    assert [(h["file"], h["line"]) for h in r.json()["breakage"]["hits"]] == [("a.php", 2)]
    assert [s for s in r.json()["plan"]["steps"] if re.search(r"(?<![\w/])lib/big\.php", s)], r.json()["plan"]["steps"]


def test_a_zip_with_only_too_large_files_says_so(client, auth_headers):
    r = upload(client, auth_headers, {"big.php": BIG})
    assert (r.status_code, r.json()["error"]) == (413, "too_large"), r.text  # not "We found no PHP files"
    assert "2 MB" in r.json()["message"]


# --- ISS-0050, ISS-0051 and php -l that never ran -------------------------------------------------------------

class Scripted:
    """A sandbox that answers with `answer(tool, files)` and keeps what it was given."""

    name = "scripted"

    def __init__(self, answer: Callable[[str, dict[str, str]], RunResult], tools=("php",)):
        self.answer, self.tools = answer, tools
        self.given: list[tuple[str, dict[str, str]]] = []

    def available(self, tool: str) -> bool:
        return tool in self.tools

    async def run(self, tool: str, args: list[str], files: dict[str, str]) -> RunResult:
        self.given.append((tool, dict(files)))
        return self.answer(tool, files)

    def files(self, tool: str) -> set[str]:
        return {p for t, files in self.given if t == tool for p in files}


def php_only(settings) -> LocalSandbox:
    sandbox = LocalSandbox(settings)
    sandbox.bins = {"php": PHP, "rector": None, "phpstan": None}
    return sandbox


@needs_php
@pytest.mark.parametrize("path", ["my file.php", "Mein Shop/in app/index 2.php", "INDEX.PHP", "x.module", "sub/Page.Inc"])
def test_a_syntax_error_is_found_whatever_the_file_is_called(settings, path):
    """Windows servers run INDEX.PHP, Drupal loads .module files, and names may hold spaces."""
    files = {path: "<?php\necho (;\n", "ok.php": "<?php echo 1;\n"}
    lint = asyncio.run(tool_scan(php_only(settings), files, TO))["tools"]["lint"]
    assert [(e["file"], e["line"]) for e in lint["errors"]] == [(path, 2)]
    assert lint["status"] == "ok"


def test_every_tool_gets_the_files_the_scan_calls_code():
    sandbox = Scripted(lambda tool, files: RunResult(0, "{}", ""), tools=("php", "rector", "phpstan"))
    asyncio.run(tool_scan(sandbox, {p: "<?php\n" for p in ("a.php", "INDEX.PHP", "x.module", "readme.txt")}, TO))
    for tool in ("php", "rector", "phpstan"):
        assert {p for p in sandbox.files(tool) if not p.startswith(".patchwarden-")} == {"a.php", "INDEX.PHP", "x.module"}
    # Rector and PHPStan look only at .php files unless their configuration names more.
    configs = {tool: next(t for p, t in files.items() if p.startswith(".patchwarden-"))
               for tool, files in sandbox.given if tool != "php"}
    assert re.search(r"withFileExtensions\(\[(?=[^\]]*'module')[^\]]*'PHP'|withFileExtensions\(\[(?=[^\]]*'PHP')[^\]]*'module'",
                     configs["rector"]), configs["rector"]
    assert re.search(r"fileExtensions:(?=(?:\s+- \w+)*\s+- PHP\b)(?:\s+- \w+)*\s+- module\b", configs["phpstan"])


def test_a_site_with_more_files_than_php_l_takes_is_partly_checked_and_says_so(client, auth_headers):
    sandbox = client.app.state.sandbox = Scripted(lambda tool, files: RunResult(0, "", ""))
    files = {f"f{n:04}.php": "<?php\n" for n in range(2001)}
    plan = upload(client, auth_headers, files).json()
    lint = plan["breakage"]["tools"]["tools"]["lint"]
    skipped = set(files) - sandbox.files("php")
    assert skipped, "the limit of php -l is higher now: use more files here"
    assert lint["status"] == "partial"
    assert lint["not_checked"] == {"count": len(skipped), "files": sorted(skipped)}
    assert [s for s in plan["plan"]["steps"] if "Not checked" in s and min(skipped) in s], plan["plan"]["steps"]


NEVER_RAN = {
    "docker_is_not_running": RunResult(125, "", "docker: Cannot connect to the Docker daemon. Is it running?"),
    "command_cannot_run": RunResult(126, "", "docker: permission denied"),
    "no_php_in_the_image": RunResult(127, "", "php: not found"),
    "out_of_memory": RunResult(137, "", ""),
    "php_did_not_start": RunResult(255, "", "PHP Fatal error:  Unable to start standard module in Unknown on line 0"),
    "timed_out": RunResult(-1, "", "timed out", timed_out=True),
}


@pytest.mark.parametrize("name", NEVER_RAN)
def test_php_l_that_never_ran_is_not_reported_as_ok(name):
    """125, 126 and 127 are `docker run`'s own exit codes; php -l itself only gives 0 or 255."""
    out = asyncio.run(tool_scan(Scripted(lambda tool, files: NEVER_RAN[name]), {"a.php": "<?php\n"}, TO))
    lint = out["tools"]["lint"]
    assert lint["status"] == ("timed_out" if name == "timed_out" else "failed")
    assert lint["errors"] == []  # that is no syntax error in the site's code
    assert "php -l" in lint["message"]


def test_a_php_program_that_is_gone_is_reported_and_does_not_block(settings, tmp_path):
    sandbox = php_only(settings)
    sandbox.bins["php"] = str(tmp_path / "gone" / "php")
    out = asyncio.run(tool_scan(sandbox, {"a.php": "<?php\n"}, TO))
    assert out["tools"]["lint"]["status"] == "failed"


def test_when_php_l_stops_half_way_the_rest_is_not_called_checked():
    def answer(tool: str, files: dict[str, str]) -> RunResult:
        return RunResult(0, "", "") if "f000.php" in files else RunResult(137, "", "")

    sandbox = Scripted(answer)
    files = {f"f{n:03}.php": "<?php\n" for n in range(300)}
    lint = asyncio.run(tool_scan(sandbox, files, TO))["tools"]["lint"]
    checked = set(sandbox.given[0][1])
    assert 0 < len(checked) < 300
    assert lint["status"] == "partial" and set(lint["not_checked"]["files"]) == set(files) - checked


# --- ISS-0021: each environment keeps its own settings ---------------------------------------------------------

# Where each system keeps them. The contents name no database, so only the place can tell what these are.
SETTINGS_FILES = [
    "wp-config.php",                                    # WordPress
    ".env.local.php",                                   # Symfony (composer dump-env)
    "LocalSettings.php",                                # MediaWiki
    "app/etc/env.php",                                  # Magento 2
    "app/config/parameters.php",                        # PrestaShop 1.7+
    "config/settings.inc.php",                          # PrestaShop 1.6
    "application/config/database.php", "application/config/config.php",  # CodeIgniter 3
    "application/config/production/database.php",       # CodeIgniter 3, per environment
    "typo3conf/LocalConfiguration.php", "typo3conf/AdditionalConfiguration.php",  # TYPO3 up to 11
    "config/system/settings.php", "config/system/additional.php",                 # TYPO3 12+
    "sites/default/settings.php", "sites/default/settings.local.php", "sites/shop.example/settings.php",  # Drupal
    "bootstrap/cache/config.php",                       # Laravel (artisan config:cache)
    "system/config/localconfig.php",                    # Contao
]
# Joomla's configuration.php has an ordinary name, so the place alone only counts at the top of a site.
JOOMLA_PLACES = {"": "configuration.php", "public_html/": "public_html/configuration.php"}

# Written-out database credentials (made up), in files whose names say nothing. {} is what differs per environment.
CREDENTIALS = {
    "lib/connect.php": "$c = mysqli_connect('localhost', 'shop_{}', 'demo-only-{}', 'shop');",
    "lib/pdo.php": "$c = new PDO('mysql:host=db;dbname=shop', 'shop', 'demo-only-{}');",
    "lib/postgres.php": "$c = pg_connect('host=db dbname=shop user=shop password=demo-only-{}');",
    "lib/url.php": "return ['url' => 'mysql://shop:demo-only-{}@db/shop'];",
    "store/config.php": "define('DB_USERNAME', 'shop'); define('DB_PASSWORD', 'demo-only-{}');",   # OpenCart
    "forum/config.php": "$dbhost = 'db'; $dbname = 'forum'; $dbuser = 'forum'; $dbpasswd = 'demo-only-{}';",  # phpBB
    "moodle/config.php": "$CFG = new stdClass(); $CFG->dbuser = 'moodle'; $CFG->dbpass = 'demo-only-{}';",
    "old/configuration.php":
        "class JConfig {{ public $host = 'db'; public $user = 'j'; public $password = 'demo-only-{}'; public $db = 'j'; }}",
    "ci/db.php": "$db['default']['hostname'] = 'db'; $db['default']['username'] = 'ci';"
                 " $db['default']['password'] = 'demo-only-{}'; $db['default']['database'] = 'ci';",
    "inc/settings.php": "return ['db' => ['host' => 'db', 'user' => 'app', 'password' => 'demo-only-{}', 'name' => 'app']];",
}

# Code with names or words that look like settings. {} is the developer's change.
ORDINARY_CODE = {
    # Laravel: "the values come from .env", so this file is the same everywhere and belongs to the code
    "config/database.php": "return ['connections' => ['mysql' => ['driver' => 'mysql', 'host' => env('DB_HOST', '127.0.0.1'),"
                           " 'database' => env('DB_DATABASE', 'laravel'), 'username' => env('DB_USERNAME', 'root'),"
                           " 'password' => env('DB_PASSWORD', ''), 'note' => '{}']]];",
    "config.php": "return ['per_page' => 10, 'note' => '{}'];",
    "admin/config.php": "$menu = ['orders', '{}'];",
    "src/settings.php": "class Settings_Page {{ public $title = '{}'; }}",
    "wp-content/plugins/shop/includes/settings.php": "function shop_settings() {{ return '{}'; }}",
    "wp-content/plugins/shop/configuration.php": "function shop_configuration() {{ return '{}'; }}",
    "lib/environment.php": "$c = new PDO(getenv('DSN'), getenv('DB_USER'), getenv('DB_PASSWORD')); $note = '{}';",
    "lib/login.php": "$user = $_POST['user']; $password = $_POST['password']; $label = 'Database password'; $note = '{}';",
}


def php(body: str, value: str) -> str:
    return "<?php\n" + body.format(*[value] * body.count("{}")) + "\n"


def promote(client, auth, world, label: str, live_files: dict[str, str], staging_files: dict[str, str]):
    """Staging, a developer's changes there, staging again, sign-off, promotion. Returns the migration as it was
    before the sign-off and at the end, and production's files."""
    domain = demo(label)
    world.hosts[domain] = FakeHost(domain=domain, php_version=FROM, available_versions=[FROM, TO],
                                   files={"index.php": "<?php echo 1;", **live_files}, pages={"/": 200})
    site_id = client.post("/api/sites", json={"domain": domain}, headers=auth).json()["id"]
    r = client.post(f"/api/sites/{site_id}/credentials", json={"kind": "plesk_token", "value": "demo-token-any-site"},
                    headers=auth)
    assert r.status_code == 201, r.text
    mig = client.post("/api/migrations", json={"site_id": site_id}, headers=auth).json()["id"]

    def call(what: str) -> dict:
        r = client.post(f"/api/migrations/{mig}/{what}", headers=auth)
        assert r.status_code < 300, r.text
        return client.get(f"/api/migrations/{mig}", headers=auth).json()

    call("staging")
    world.get(f"staging.{domain}").files.update(staging_files)
    tested = call("staging")
    assert tested["state"] == "staging_passed", tested["staging_report"]
    call("signoff")
    done = call("promote")
    assert done["state"] == "promoted", done["promotion"]
    return tested, done, world.get(domain).files


def settings_files(folder: str) -> dict[str, str]:
    paths = [folder + p for p in SETTINGS_FILES] + ([JOOMLA_PLACES[folder]] if folder in JOOMLA_PLACES else [])
    return {p: "$settings = ['environment' => '{}'];" for p in paths}


@pytest.mark.parametrize("bodies", [settings_files(""), settings_files("public_html/"), settings_files("sites-old/shop/"),
                                    CREDENTIALS],
                         ids=["known_files_at_the_top", "known_files_in_public_html", "known_files_in_a_subfolder",
                              "written_out_database_credentials"])
def test_production_keeps_its_own_settings(client, auth_headers, world, bodies):
    ours = {p: php(b, "production") for p, b in bodies.items()}
    theirs = {p: php(b, "staging") for p, b in bodies.items()}
    code = {"app.php": php("$note = '{}';", "fixed by the developer")}
    tested, done, production = promote(client, auth_headers, world, "keeps", ours, {**theirs, **code})
    assert [p for p in bodies if production[p] != ours[p]] == [], "overwritten with staging's settings"
    assert production["app.php"] == code["app.php"]
    # The owner is told, before the sign-off and in the result.
    assert [p for p in bodies if json.dumps(p) not in json.dumps(tested["staging_report"])] == []
    assert [p for p in bodies if json.dumps(p) not in json.dumps(done["promotion"])] == []


def test_ordinary_code_with_such_names_is_promoted(client, auth_headers, world):
    before = {p: php(b, "old") for p, b in ORDINARY_CODE.items()}
    after = {p: php(b, "fixed by the developer") for p, b in ORDINARY_CODE.items()}
    _tested, _done, production = promote(client, auth_headers, world, "code", before, after)
    assert [p for p in ORDINARY_CODE if production[p] != after[p]] == [], "still the old code on production"


def test_files_held_back_are_named_where_the_owner_reads(client, auth_headers, world):
    names = ["app/etc/env.php", "lib/connect.php"]
    body = "$c = mysqli_connect('localhost', 'shop', 'demo-only-{}');"
    ours, theirs = ({p: php(body, v) for p in names} for v in ("production", "staging"))
    same = {"LocalSettings.php": php("$a = '{}';", "same")}  # not different, so there is nothing to tell
    tested, done, _production = promote(client, auth_headers, world, "named", {**ours, **same}, theirs)
    for message in (tested["staging_report"]["message"], done["promotion"]["message"]):
        assert [n for n in names if n not in message] == [], message
        assert "LocalSettings.php" not in message and "demo-only" not in message
    client.post("/dashboard/login", data={"email": "owner@example.com", "password": "correct horse battery"})
    page = client.get(f"/dashboard/migrations/{done['id']}").text
    assert [n for n in names if n not in page] == []


# --- ISS-0024: other people are served while a large site is scanned -------------------------------------------

class Gate:
    """Holds a piece of work until someone else's request was answered. No time limit decides the result: a server
    that is blocked by the work cannot answer at all until the gate gives up."""

    def __init__(self, work: Callable):
        self.work, self.reached, self.open = work, threading.Event(), threading.Event()

    def __call__(self, *args, **kwargs):
        self.reached.set()
        self.open.wait(30)
        return self.work(*args, **kwargs)


@pytest.mark.parametrize("action,work", [("upload", "read_zip"), ("upload", "scan_files"),
                                         ("staging", "apply_auto_fixes"), ("staging", "code_hash")])
def test_another_request_is_answered_while_code_is_read_or_scanned(settings, world, nvd, notifier, tmp_path, monkeypatch,
                                                                   action, work):
    with LiveServer(settings, world, nvd, notifier, tmp_path) as server:
        auth = server.owner()
        site = server.http.post("/api/sites", json={"domain": demo("wp74")}, headers=auth).json()["id"]
        server.http.post(f"/api/sites/{site}/credentials", json={"kind": "cpanel_token", "value": "demo-token-1"},
                         headers=auth)
        plan = server.http.post("/api/migrations", json={"site_id": site}, headers=auth).json()
        gate = Gate(getattr(service, work))
        monkeypatch.setattr(service, work, gate)
        answers = []

        def slow() -> None:
            with httpx.Client(base_url=server.url, timeout=60) as http:
                if action == "upload":
                    answers.append(upload(http, auth, {"a.php": "<?php\neach($a);\n"}))
                else:
                    answers.append(http.post(f"/api/migrations/{plan['id']}/staging", headers=auth))

        thread = threading.Thread(target=slow, daemon=True)
        thread.start()
        try:
            assert gate.reached.wait(30), f"{work} was never called"
            try:
                other = server.http.get("/api/sites", headers=auth, timeout=10).status_code
            except httpx.TimeoutException:
                other = "no answer while the scan ran"
        finally:
            gate.open.set()
            thread.join(60)
        assert other == 200
        assert [r.status_code for r in answers] == [201 if action == "upload" else 202]


# --- ISS-0028 and ISS-0029: containers that are stopped, and their output ---------------------------------------

DOCKER = '''#!{python} -IS
import json, pathlib, sys, time
state = pathlib.Path({state!r})
command, *args = sys.argv[1:]
containers = state / "containers"
if command == "container":
    command, *args = args
if command == "run":
    name = args[args.index("--name") + 1] if "--name" in args else f"happy_name_{{time.monotonic_ns()}}"
    (containers / name).touch()
    mode = args[-1]
    if mode == "hang":
        for _ in range(600):  # until the test ends, 30 s at most
            if (state / "stop").exists():
                break
            time.sleep(0.05)
    elif mode == "flood":
        for _ in range(300):
            sys.stdout.write("x" * 1_000_000)
    else:
        print("done")
    (containers / name).unlink(missing_ok=True)  # --rm
elif command in ("rm", "kill", "stop"):
    missing = [a for a in args if not a.startswith("-") and not (containers / a).exists()]
    for a in args:
        if not a.startswith("-"):
            (containers / a).unlink(missing_ok=True)
    sys.exit(bool(missing))
elif "prune" in (command, *args):
    for c in containers.iterdir():
        c.unlink()
'''
# Someone else's containers, one of them with a name like ours (another Patchwarden on the same machine)
UNRELATED = {"shop-db-1", "pw-sbx-00000000000000000000000000000000"}


class DockerStandIn:
    def __init__(self, folder: Path):
        self.folder = folder
        (folder / "containers").mkdir()
        for name in UNRELATED:
            (folder / "containers" / name).touch()
        self.program = folder / "docker"
        self.program.write_text(DOCKER.format(python=sys.executable, state=str(folder)))
        self.program.chmod(0o755)

    @property
    def running(self) -> set[str]:
        return {p.name for p in (self.folder / "containers").iterdir()}

    async def wait_for(self, count: int) -> set[str]:
        """Our containers, once there are `count`."""
        deadline = time.monotonic() + 20
        while len(ours := self.running - UNRELATED) != count:
            assert time.monotonic() < deadline, f"expected {count} container(s), there are {ours}"
            await asyncio.sleep(0.02)
        return ours


@pytest.fixture
def docker(tmp_path):
    folder = tmp_path / "docker-stand-in"
    folder.mkdir()
    yield DockerStandIn(folder)
    (folder / "stop").touch()


CODE = {"a.php": "<?php\n"}


def test_a_run_that_ends_by_itself_leaves_other_containers_alone(docker, settings):
    r = asyncio.run(DockerSandbox(settings, str(docker.program)).run("php", ["quick"], CODE))
    assert (r.exit_code, r.stdout, docker.running) == (0, "done\n", UNRELATED)


@pytest.mark.parametrize("mode", ["hang", "flood"])
def test_after_a_timeout_or_too_much_output_only_our_container_is_removed(docker, settings, mode):
    timeout = 2 if mode == "hang" else 60
    sandbox = DockerSandbox(replace(settings, sandbox_timeout=timeout), str(docker.program))
    r = asyncio.run(sandbox.run("php", [mode], CODE))
    assert docker.running == UNRELATED
    assert r.exit_code != 0 and r.timed_out is (mode == "hang")
    assert len(r.stdout) <= 5 * 1024 * 1024


def test_a_cancelled_run_removes_its_own_container_and_not_that_of_another_run(docker, settings):
    async def scenario() -> tuple[set[str], set[str]]:
        sandbox = DockerSandbox(settings, str(docker.program))
        other = asyncio.create_task(sandbox.run("php", ["hang"], CODE))
        others = await docker.wait_for(1)
        task = asyncio.create_task(sandbox.run("php", ["hang"], CODE))
        await docker.wait_for(2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        left = docker.running
        (docker.folder / "stop").touch()  # the other run ends by itself
        with suppress(asyncio.CancelledError):
            assert (await other).exit_code == 0
        return left, others

    left, others = asyncio.run(scenario())
    assert left == UNRELATED | others


MEMORY = """
import asyncio, json, resource, sys
from types import SimpleNamespace
from patchwarden.migration.sandbox import DockerSandbox
unit = 1 if sys.platform == "darwin" else 1024  # bytes on macOS, KiB on Linux (getrusage(2))
peak = lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * unit
sandbox = DockerSandbox(SimpleNamespace(sandbox_image="x", sandbox_timeout=60), sys.argv[1])
asyncio.run(sandbox.run("php", ["quick"], {"a.php": ""}))
before = peak()
asyncio.run(sandbox.run("php", ["flood"], {"a.php": ""}))
print(json.dumps({"grew_mb": (peak() - before) / 1e6}))
"""


def test_the_output_of_a_tool_does_not_fill_the_memory(docker):
    """The tool writes 300 MB; at most 5 MB of it is kept. The limit here leaves room for buffers."""
    r = subprocess.run([sys.executable, "-c", MEMORY, str(docker.program)], capture_output=True, text=True, timeout=90,
                       check=False)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["grew_mb"] < 100


# --- text inside strings never reaches a report ------------------------------------------------------------------

LITERALS = {
    "call_in_a_string": '$x = "{$o->f("SECRET")}"; each($a);',
    "key_in_a_string": '$x = "{$a["SECRET"]} b"; each($a);',
    "two_strings_deep": '$x = "{$o->f("{$p->g("SECRET")}")}"; each($a);',
    "after_the_inner_string": '$x = "{$o->f("a")} SECRET"; each($a);',
    "in_backticks": '$x = `ls {$o->f("SECRET")}`; each($a);',
    "in_a_heredoc": '$x = <<<T\n{$o->f("SECRET")} ${b}\nT;',
    "brace_in_the_inner_string": '$x = "{$o->f("}")} SECRET"; each($a);',
    "old_interpolation": '$x = "${a["SECRET"]}"; each($a);',
}


@pytest.mark.parametrize("name", LITERALS)
def test_text_inside_a_string_with_code_never_reaches_the_report(name):
    """TECHNICAL.md: string contents are blanked out, so a password never reaches a report."""
    files = {"a.php": f"<?php\n{LITERALS[name]}\n"}
    report = scan_files(files, "5.6.40", TO)
    line = files["a.php"][:files["a.php"].index("SECRET")].count("\n") + 1
    assert line in {h["line"] for h in report["hits"]}, "the line has to be in the report for this test"
    assert "SECRET" not in json.dumps([report, build_plan(report), apply_auto_fixes(files, "5.6.40", TO)[1]])


# --- the WordPress plugin ----------------------------------------------------------------------------------------

def act(tmp_path: Path, payload: dict, wp_files: dict[str, str] | None = None, **state) -> tuple[dict, dict]:
    """Run one approved action through WP-Cron. Returns (WordPress afterwards, what the plugin reported)."""
    action = {"id": 7, "kind": "update_component", "payload": payload}
    with FakeServer(200, lambda path: json.dumps({"actions": [action], "received": True}).encode()) as fake:
        wp = WordPress(tmp_path, fake.url, "https://any.example")
        wp.edit(**state)
        for name, text in (wp_files or {}).items():
            path = tmp_path / "wp" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        wp.run("activate")
        wp.run("save_key", "pw_" + "a" * 43)
        after = wp.run("cron", "patchwarden_actions_event")
        [result] = [json.loads(sent) for path, sent in fake.received if path.endswith("/result")]
    return after, result


FORM = "demo-contact-form/demo-contact-form.php"


@needs_php
@pytest.mark.parametrize("payload", [{"type": "plugin", "slug": "demo-contact-form", "file": FORM},
                                     {"type": "theme", "slug": "demo-storefront"}], ids=["plugin", "theme"])
def test_wordpress_file_functions_are_loaded_before_the_updater(tmp_path, payload):
    """WordPress loads wp-admin/includes/file.php on admin pages, not under WP-Cron. The updater calls WP_Filesystem()
    from it and does not load it itself, so without it every update ends in a fatal error."""
    after, result = act(tmp_path, payload, {
        "wp-admin/includes/file.php": "<?php\nfunction WP_Filesystem() { return true; }\n",
        "wp-admin/includes/class-wp-upgrader.php":
            "<?php\n$GLOBALS['H']['file_php_was_loaded'] = function_exists( 'WP_Filesystem' );\n",
    }, available_updates={FORM: "2.5.0", "theme:demo-storefront": "3.4.1"})
    assert after["file_php_was_loaded"] is True
    assert result["ok"] is True, result


FOLDERS = {"Shop-Kit": {"Name": "Shop Kit", "Version": "1.0"}, "shop-kit": {"Name": "Another Kit", "Version": "1.0"}}


@needs_php
@pytest.mark.parametrize("kind", ["plugin", "theme"])
@pytest.mark.parametrize("wanted", ["Shop-Kit", "shop-kit"])
def test_folders_that_differ_only_in_case_are_not_updated(tmp_path, kind, wanted):
    """On Linux these are two different plugins, and the server matches names in lower case: it cannot know which one
    the owner approved. With only one of them installed, the same action updates it."""
    def state(names: list[str]) -> dict:
        if kind == "plugin":
            return {"plugins": {f"{n}/kit.php": FOLDERS[n] for n in names},
                    "available_updates": {f"{n}/kit.php": "2.0" for n in names}}
        return {"themes": {n: FOLDERS[n] for n in names}, "available_updates": {f"theme:{n}": "2.0" for n in names}}

    payload = {"type": kind, "slug": wanted, "file": f"{wanted}/kit.php"}
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
    after, result = act(tmp_path / "two", payload, **state(list(FOLDERS)))
    assert result["ok"] is False and {c["Version"] for c in after[f"{kind}s"].values()} == {"1.0"}
    after, result = act(tmp_path / "one", payload, **state([wanted]))
    assert result["ok"] is True and {c["Version"] for c in after[f"{kind}s"].values()} == {"2.0"}


@needs_php
@pytest.mark.parametrize("domain,home_url", [
    ("stra\u00dfe-a.example", "https://strasse-a.example"),     # RFC 5894 7.2: two names since IDNA 2008
    ("strasse-b.example", "https://stra\u00dfe-b.example"),
    ("shop-c.example", "https://sh\u043ep-c.example"),           # a Cyrillic letter that looks like an o
    ("b\u00fccher-d.example", "https://bucher-d.example"),
    ("shop-e.example", "https://shop-e.example.other.example"),
], ids=["sharp_s", "sharp_s_reversed", "cyrillic", "umlaut", "longer"])
def test_a_report_from_a_similar_domain_is_refused(live, tmp_path, domain, home_url):
    """The plain cases are in test_wordpress_guard_any_site.py. These are the names that only look the same."""
    shop = Shop(live, tmp_path, domain=domain, home_url=home_url)
    assert shop.state["http_log"][-1]["status"] == 409 and shop.status["ok"] is False
    assert shop.view["evidence"] is None
