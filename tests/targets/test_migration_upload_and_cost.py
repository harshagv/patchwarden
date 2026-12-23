"""Migration by upload: any zip gets a plan or a clear error (never a 500), and the scan's cost stays in proportion.

docs/TECHNICAL.md (Phase 4): "Upload a zip of the code instead ... The zip is read in memory with size limits and
is never extracted or run." The limits are in migration/service.py: 20 MB zipped, 2 MB for one file, 100 MB in all,
20,000 files. errors.py promises one error shape, {"error", "message"}, in plain language.

Cost tests: each input is well inside those limits and is scanned in its own process with a limit on CPU time (not
wall time, so a busy machine cannot fail them). The same amount of ordinary code takes well under one second.
"""

from __future__ import annotations

import io
import os
import signal
import stat
import struct
import subprocess
import sys
import zipfile
from dataclasses import replace

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from patchwarden.app import create_app
from patchwarden.config import load_settings
from patchwarden.fakes import DemoWorld
from patchwarden.migration.sandbox import LocalSandbox
from patchwarden.scanner import demo_sites
from patchwarden.scanner.service import Scanner
from patchwarden.watchdog.notify import OutboxNotifier

from ..conftest import TEST_JWT_SECRET
from ..support.wp_support import PHP, PROJECT, needs_php

BREAKING = "<?php\neach($a);\n"


def make_zip(entries: dict[str, str | bytes], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def patch_headers(data: bytes, *, flag: int = 0, method: int | None = None) -> bytes:
    """Set a flag bit or the compression method in every local and central file header."""
    out = bytearray(data)
    for signature, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        pos = out.find(signature)
        while pos != -1:
            old_flag, old_method = struct.unpack_from("<HH", out, pos + at)
            struct.pack_into("<HH", out, pos + at, old_flag | flag, old_method if method is None else method)
            pos = out.find(signature, pos + 4)
    return bytes(out)


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    """One app for the whole file (conftest's is per test, and signing up costs time). Offline, like conftest's."""
    with pytest.MonkeyPatch.context() as env:
        for key, value in {"APP_ENV": "test", "DATABASE_URL": "sqlite://", "JWT_SECRET": TEST_JWT_SECRET,
                           "CREDENTIAL_KEY": Fernet.generate_key().decode(), "DEMO_SITES": "true"}.items():
            env.setenv(key, value)
        settings = replace(load_settings(load_dotenv_file=False), public_base_url="http://testserver",
                           backup_dir=tmp_path_factory.mktemp("backups"))
        world = DemoWorld.seeded()
        scanner = Scanner(settings, wporg_transport=demo_sites.demo_wporg_transport(), demo_world=world)
        app = create_app(settings, scanner=scanner, demo_world=world, notifier=OutboxNotifier(delivered=True),
                         sources=[])
        with TestClient(app) as c:
            yield c


@pytest.fixture(scope="module")
def auth_headers(client):
    login = {"email": "owner@example.com", "password": "correct horse battery"}
    client.post("/api/auth/register", json=login)
    return {"Authorization": f"Bearer {client.post('/api/auth/login', json=login).json()['access_token']}"}


@pytest.fixture(scope="module")
def upload(client, auth_headers):
    site_id = client.post("/api/sites", json={"domain": "any-site.example"}, headers=auth_headers).json()["id"]

    def send(data: bytes, from_version: str = "7.4.33"):
        return client.post("/api/migrations", data={"site_id": str(site_id), "from_version": from_version},
                           files={"file": ("site.zip", data, "application/zip")}, headers=auth_headers)
    return send


def found(response) -> list[tuple[str, int]]:
    assert response.status_code == 201, response.text
    return [(h["file"], h["line"]) for h in response.json()["breakage"]["hits"]]


# --- zips that hold a site -----------------------------------------------------------------------------------

def _symlink_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("site/index.php", BREAKING)
        link = zipfile.ZipInfo("site/link.php")
        link.create_system = 3  # Unix, so the mode below counts
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(link, "/etc/passwd")
    return buf.getvalue()


def _name_bytes_zip() -> bytes:
    """An old Windows or Linux zip tool: the name is in a local code page, without the UTF-8 flag."""
    return make_zip({"site/index.php": BREAKING, "site/cafX.php": "<?php echo 1;"}).replace(b"cafX", b"caf\xe9")


GOOD_ZIPS = {
    # name: (zip, expected hits)
    "files_at_the_top": (make_zip({"index.php": BREAKING}), [("index.php", 2)]),
    "one_top_level_folder": (make_zip({"mysite/index.php": BREAKING, "mysite/lib/a.inc": BREAKING}),
                             [("index.php", 2), ("lib/a.inc", 2)]),
    "two_top_level_folders": (make_zip({"public/index.php": BREAKING, "app/a.php": BREAKING}),
                              [("app/a.php", 2), ("public/index.php", 2)]),
    "windows_separators": (make_zip({"mysite\\index.php": BREAKING, "mysite\\lib\\a.php": BREAKING}),
                           [("index.php", 2), ("lib/a.php", 2)]),
    "leading_dot_slash": (make_zip({"./index.php": BREAKING}), [("index.php", 2)]),
    "traversal_names_are_left_out": (make_zip({"index.php": BREAKING, "../../etc/evil.php": BREAKING,
                                               "a/../../evil.php": BREAKING, "..\\evil.php": BREAKING}),
                                     [("index.php", 2)]),
    "symlink_is_not_followed": (_symlink_zip(), [("index.php", 2)]),
    "name_in_a_local_code_page": (_name_bytes_zip(), [("index.php", 2)]),
    "nested_zip_next_to_code": (make_zip({"index.php": BREAKING, "backup.zip": make_zip({"old.php": BREAKING})}),
                                [("index.php", 2)]),
    "upper_case_extension": (make_zip({"INDEX.PHP": BREAKING}), [("INDEX.PHP", 2)]),
    "latin1_and_bom_source": (make_zip({"a.php": "<?php // caf\xe9\neach($a);".encode("latin-1"),
                                        "b.php": b"\xef\xbb\xbf" + BREAKING.encode()}), [("a.php", 2), ("b.php", 2)]),
    "empty_php_file": (make_zip({"index.php": BREAKING, "empty.php": ""}), [("index.php", 2)]),
    "stored_without_compression": (make_zip({"index.php": BREAKING}, zipfile.ZIP_STORED), [("index.php", 2)]),
}


@pytest.mark.parametrize("name", GOOD_ZIPS)
def test_zip_with_a_site_gets_a_plan_with_the_right_paths(upload, name):
    data, expected = GOOD_ZIPS[name]
    assert found(upload(data)) == expected


@pytest.mark.parametrize("prefix", ["", "mysite/", "mysite\\"])
def test_wordpress_in_a_folder_is_still_recognised(upload, prefix):
    data = make_zip({prefix + p: BREAKING for p in ("wp-includes/a.php", "wp-content/plugins/shop/shop.php")})
    r = upload(data)
    assert found(r) == [("wp-content/plugins/shop/shop.php", 2)]
    assert r.json()["breakage"]["skipped_wordpress_core"] == 1
    assert r.json()["breakage"]["hits"][0]["component"] == "plugin shop"


def test_zip_made_by_the_macos_finder(upload):
    """Finder's "Compress" adds a __MACOSX/ folder with a binary "._name" twin of each file (AppleDouble, RFC 1740).
    Those are not PHP code, and they must not stop the shared top-level folder from being dropped."""
    twin = b"\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X        " + b"\x00" * 60
    data = make_zip({"mysite/wp-includes/a.php": BREAKING, "__MACOSX/mysite/wp-includes/._a.php": twin,
                     "mysite/wp-content/themes/t/functions.php": BREAKING,
                     "__MACOSX/mysite/wp-content/themes/t/._functions.php": twin})
    r = upload(data)
    assert found(r) == [("wp-content/themes/t/functions.php", 2)]
    assert r.json()["breakage"]["files_scanned"] == 1


# --- zips we cannot use: a clear error ----------------------------------------------------------------------

def _damaged_data() -> bytes:
    """The stored checksum no longer matches the content, as after a bad download."""
    return make_zip({"index.php": BREAKING}, zipfile.ZIP_STORED).replace(b"each($a)", b"each($b)")


def _damaged_stream() -> bytes:
    data = bytearray(make_zip({"index.php": "<?php\n" + "echo rand();\n" * 200}))
    start = 30 + len("index.php")
    data[start:start + 8] = b"\xff" * 8
    return bytes(data)


def _bad_utf8_name() -> bytes:
    """The header says the name is UTF-8 (flag bit 11), but it is not."""
    return patch_headers(make_zip({"cafX.php": BREAKING}).replace(b"cafX", b"caf\xe9"), flag=0x800)


BAD_ZIPS = {
    "empty_upload": b"",
    "not_a_zip": b"<?php echo 1;",
    "rar_archive": b"Rar!\x1a\x07\x01\x00" + b"\x00" * 100,
    "cut_off_download": make_zip({"index.php": BREAKING * 50})[:-30],
    "empty_zip": make_zip({}),
    "no_php_at_all": make_zip({"readme.txt": "hi", "img/logo.png": b"\x89PNG"}),
    "only_a_nested_zip": make_zip({"site.zip": make_zip({"index.php": BREAKING})}),
    "only_traversal_names": make_zip({"../index.php": BREAKING}),
    "password_protected": patch_headers(make_zip({"index.php": BREAKING}), flag=0x1),
    "aes_encrypted": patch_headers(make_zip({"index.php": BREAKING}), flag=0x1, method=99),
    "unknown_compression": patch_headers(make_zip({"index.php": BREAKING}), method=98),
    "damaged_content": _damaged_data(),
    "damaged_compressed_stream": _damaged_stream(),
    "name_wrongly_marked_utf8": _bad_utf8_name(),
}


@pytest.mark.parametrize("name", BAD_ZIPS)
def test_unusable_zip_gets_a_clear_error(upload, name):
    r = upload(BAD_ZIPS[name])
    if name == "name_wrongly_marked_utf8" and r.status_code == 201:
        return  # reading it anyway is fine too
    body = r.json()
    assert 400 <= r.status_code < 500, (r.status_code, body)
    assert body["error"] != "internal_error" and body["message"].endswith("."), body


@pytest.mark.parametrize("from_version", ["7.4", "seven", "PHP", "-1", "7.4.33'--"])
def test_unclear_from_version_is_refused_or_read_never_a_crash(upload, from_version):
    r = upload(make_zip({"index.php": BREAKING}), from_version)
    assert r.status_code in (201, 409, 422), r.text


# --- with the real tools switched on (Phase F) --------------------------------------------------------------

@pytest.fixture
def use_sandbox(client):
    """Switch the shared app's sandbox for one test. Not monkeypatch.setattr: its undo deletes the value, because
    Starlette's app.state keeps values outside the object's __dict__."""
    before = client.app.state.sandbox

    def switch(sandbox: LocalSandbox) -> None:
        client.app.state.sandbox = sandbox
    yield switch
    client.app.state.sandbox = before


@needs_php
def test_folder_name_the_sandbox_refuses_does_not_block_the_plan(client, upload, use_sandbox):
    """TECHNICAL.md, Phase F: "A missing or failing tool is reported ... and never blocks the plan", and "Code paths
    with `..`, an absolute path or a leading `-` are refused"."""
    use_sandbox(LocalSandbox(client.app.state.settings))
    r = upload(make_zip({"index.php": BREAKING, "-old/index.php": BREAKING}))
    assert ("index.php", 2) in found(r)


@needs_php
def test_a_site_with_more_files_than_the_sandbox_takes_still_gets_a_plan(client, upload, use_sandbox):
    """A WordPress shop easily has over 5,000 PHP files (the upload limit is 20,000; the sandbox takes 5,000).
    Rector is not installed here, so PHP stands in for its binary: only the plan is checked, not Rector's result."""
    sandbox = LocalSandbox(client.app.state.settings)
    sandbox.bins = {"rector": PHP, "phpstan": None, "php": None}
    use_sandbox(sandbox)
    files = {f"lib/f{n}.php": "<?php\n" for n in range(5001)}
    assert found(upload(make_zip({"index.php": BREAKING, **files}))) == [("index.php", 2)]


# --- cost ---------------------------------------------------------------------------------------------------

CPU_SECONDS = 5
# name: a Python expression for one PHP file. Sizes: work that grows with the square of the input needs 40 CPU seconds
# or more here (measured on an M4 Max at smaller sizes, then scaled); work that grows in step with it stays under one.
COST = {
    "ordinary_code_control": "'<?php\\n' + \"echo str_replace('a', 'b', $x); // note\\n\" * 45000",
    "many_removed_calls": "'<?php\\n' + 'while (list($k) = each($a)) {}\\n' * 40000",
    "many_offsets_to_fix": "'<?php\\n' + 'echo $a{0};\\n' * 60000",
    "many_open_braces": "'<?php ' + '$a{' * 25000",
    "many_function_words": "'<?php ' + 'function ' * 100000",
    "spaces_after_function": "'<?php function' + ' ' * 120000 + ';'",
    "long_parameter_list": "'<?php function f(' + ', '.join(f'Foo $a{i} = null' for i in range(30000)) + ') {}'",
    "spaces_in_a_parameter_list": "'<?php f(a' + ' ' * 80000 + ');'",
    "define_with_a_long_array": "\"<?php define('L', [\" + '1,' * 70000 + '1]);'",
    "many_trigger_error_words": "'<?php ' + 'trigger_error($m) or ' * 40000",
    "many_unclosed_calls": "'<?php ' + 'get_magic_quotes_gpc(' * 30000 + ')'",
}
_CHILD = """
import resource, sys
from patchwarden.migration.scanner import scan_files
code = eval(sys.argv[1])
assert len(code) < 2 * 1024 * 1024
used = resource.getrusage(resource.RUSAGE_SELF)
limit = int(used.ru_utime + used.ru_stime) + 1 + int(sys.argv[2])
resource.setrlimit(resource.RLIMIT_CPU, (limit, limit + 5))
scan_files({"a.php": code}, "5.6.40", "8.4.27")
print("done")
"""


@pytest.fixture(scope="module")
def cost_runs():
    """All inputs side by side, one process each; the kernel stops a process that passes its CPU limit."""
    env = {**os.environ, "PYTHONPATH": str(PROJECT / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    running = {name: subprocess.Popen([sys.executable, "-c", _CHILD, expr, str(CPU_SECONDS)], env=env, text=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) for name, expr in COST.items()}
    try:
        yield {name: (*p.communicate(timeout=120), p.returncode) for name, p in running.items()}
    finally:
        for p in running.values():
            if p.poll() is None:
                p.kill()


@pytest.mark.parametrize("name", COST)
def test_scan_cost_stays_in_proportion_to_the_code(cost_runs, name):
    out, err, code = cost_runs[name]
    assert code != -signal.SIGXCPU, f"one file under 2 MB needs more than {CPU_SECONDS} seconds of CPU time"
    assert code == 0 and out.strip() == "done", err[-2000:]
