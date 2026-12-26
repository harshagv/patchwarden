"""The cPanel and Plesk connectors against pretend servers that answer in the documented formats."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from patchwarden.app import create_app
from patchwarden.db import Base, create_schema, make_engine, make_sessionmaker
from patchwarden.errors import AppError
from patchwarden.migration import service as migrations
from patchwarden.migration.scanner import live_versions, scan_files
from patchwarden.models import (
    AccessMethod,
    AuditLog,
    Backup,
    Credential,
    CredentialKind,
    Migration,
    MigrationState,
    PatchJob,
    PatchState,
    PluginAction,
    PluginKey,
    Scan,
    Site,
    User,
    utcnow,
)
from patchwarden.patch import cpanel, panel
from patchwarden.patch import service as patches
from patchwarden.patch.adapters import AdapterError
from patchwarden.patch.cpanel import CpanelAdapter, to_bytes, to_text
from patchwarden.patch.plesk import PleskAdapter, parse_xml
from patchwarden.scanner.service import Scanner
from patchwarden.wpguard import service as wpguard

from ..roadmap.test_phaseB_funnel import csrf, login
from ..support.panels import TOKEN, CpanelServer, PleskServer, folder_files, resolver
from ..support.panels_extra import StrictCpanel

ROOT = "/home/owner/public_html"
LIVE = {
    "index.php": b"<?php require 'lib/cart.php';\n",
    "lib/cart.php": b"<?php\nfunction cart() { return []; }\n",
    "lib/latin.php": b"<?php echo 'caf\xe9 \x80';\n",  # not UTF-8
    "lib/utf8.php": "<?php echo 'café €';\n".encode(),
    "logo.png": b"\x89PNG",
}


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(panel, "RESOLVER", resolver)
    monkeypatch.setattr(panel, "RETRY_AFTER", 0)
    monkeypatch.setattr(cpanel, "BACKUP_POLL", 0)
    monkeypatch.setattr(cpanel, "BACKUP_SECONDS", 0.2)
    monkeypatch.setattr(cpanel, "PHP_POLL", 0)
    monkeypatch.setattr(cpanel, "PHP_SECONDS", 0.1)


@pytest.fixture
def server(monkeypatch):
    s = CpanelServer(vhosts={"example.com": {"root": ROOT, "package": "ea-php81"}}, files=folder_files(ROOT, LIVE))
    monkeypatch.setattr(panel, "TRANSPORT", s.transport)
    return s


@pytest.fixture
def strict(monkeypatch):
    """The same account on the stricter server, which knows links and folders and can fail at any call."""
    s = StrictCpanel(vhosts={"example.com": {"root": ROOT, "package": "ea-php81"}}, files=folder_files(ROOT, LIVE))
    monkeypatch.setattr(panel, "TRANSPORT", s.transport)
    return s


@pytest.fixture
def plesk(monkeypatch):
    s = PleskServer()
    monkeypatch.setattr(panel, "TRANSPORT", s.transport)
    return s


def cp(domain="example.com", token=TOKEN, url="https://cp.host.test:2083", user="owner") -> CpanelAdapter:
    return CpanelAdapter(domain, token, panel_url=url, panel_user=user)


def pl(domain="example.com", token=TOKEN, url="https://plesk.host.test:8443") -> PleskAdapter:
    return PleskAdapter(domain, token, panel_url=url)


def run(coro):
    return asyncio.run(coro)


def refused(coro) -> AdapterError:
    with pytest.raises(AdapterError) as e:
        run(coro)
    assert TOKEN not in e.value.message
    return e.value


def add_staging(server: CpanelServer, *, package="ea-php81", root=f"{ROOT}/staging", **files: bytes) -> None:
    server.vhosts["staging.example.com"] = {"root": root, "package": package}
    server.files |= folder_files(root, {**LIVE, **files})


# --- the panel address ----------------------------------------------------------------

@pytest.mark.parametrize("kind,raw,expected", [
    ("cpanel_token", "cp.host.test", "https://cp.host.test:2083"),
    ("cpanel_token", " https://CP.host.test:2083/cpsess123/frontend/jupiter/index.html ", "https://cp.host.test:2083"),
    ("plesk_token", "plesk.host.test", "https://plesk.host.test:8443"),
    ("plesk_token", "https://plesk.host.test:443", "https://plesk.host.test:443"),
    ("plesk_token", "https://plesk.host.test/login_up.php", "https://plesk.host.test:8443"),
    ("cpanel_token", "", None), ("cpanel_token", None, None), ("api_key", "https://x.test", None),
])
def test_panel_address_is_taken_as_people_copy_it(kind, raw, expected):
    got = panel.panel_address(CredentialKind(kind), raw)
    assert got == expected


@pytest.mark.parametrize("raw", ["http://cp.host.test:2083", "https://owner:pw@cp.host.test:2083", "cp.host.test:22",
                                 "https://cp.host.test:2087", "localhost", "not a host", "https://", "cp..host.test",
                                 "https://cp.host.test:99999", "ftp://cp.host.test"])
def test_unusable_panel_addresses_are_refused(raw):
    with pytest.raises(AppError) as e:
        panel.panel_address(CredentialKind.cpanel_token, raw)
    assert e.value.status_code == 422 and "pw" not in e.value.message


@pytest.mark.parametrize("raw", ["a b", "x:y", "owner\r\nX: 1", "-x", "a" * 65])
def test_unusable_user_names_are_refused(raw):
    with pytest.raises(AppError):
        panel.panel_username(CredentialKind.cpanel_token, raw)


# --- the token stays safe -----------------------------------------------------------------

def test_the_token_is_never_sent_to_a_private_address(server):
    e = refused(cp(url="https://inside.host.test:2083").php_version())
    assert e.code == "panel_blocked_private" and server.requests == []


def test_a_redirect_is_not_followed(monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(302, headers={"location": "https://evil.test/"})

    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(handler))
    assert refused(cp().php_version()).code == "not_a_panel" and len(seen) == 1
    assert refused(pl().php_version()).code == "not_a_panel" and len(seen) == 2


def test_a_bad_certificate_is_explained(monkeypatch):
    def handler(request):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Hostname mismatch")

    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(handler))
    e = refused(cp().php_version())
    assert e.code == "panel_bad_certificate" and "did not send the token" in e.message


def test_the_token_is_not_in_addresses_logs_or_text(server, plesk, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(panel, "TRANSPORT", server.transport)
    adapter = cp()
    run(adapter.available_versions())
    monkeypatch.setattr(panel, "TRANSPORT", plesk.transport)
    other = pl()
    run(other.available_versions())
    assert server.requests and plesk.requests
    assert not any(TOKEN in str(r.url) for r in server.requests + plesk.requests)
    assert TOKEN not in caplog.text and "FTP-SECRET" not in caplog.text
    assert TOKEN not in repr(adapter) + repr(adapter._panel) + repr(other) + repr(other._panel)


def test_a_panel_that_repeats_the_token_does_not_leak_it(monkeypatch):
    def handler(request):
        return httpx.Response(200, json={"status": 0, "errors": [f"Bad token {TOKEN}\x1b[31m\n" + "x" * 900], "data": None})

    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(handler))
    e = refused(cp().php_version())
    assert "[token]" in e.message and "\x1b" not in e.message and len(e.message) < 300


@pytest.mark.parametrize("make", [cp, pl])
def test_wrong_and_unusable_tokens(server, plesk, monkeypatch, make):
    monkeypatch.setattr(panel, "TRANSPORT", (server if make is cp else plesk).transport)
    assert refused(make(token="wrong-token-123").php_version()).code == "auth_failed"
    assert refused(make(token="tökén-12345").php_version()).code == "auth_failed"


@pytest.mark.parametrize("make", [cp, pl])
@pytest.mark.parametrize("answer", [httpx.Response(200, text="<html>Welcome</html>"), httpx.Response(200, json=[1]),
                                    httpx.Response(200, json={"hello": 1}), httpx.Response(200, text="<a><b/></a>"),
                                    httpx.Response(404, text="nope"), httpx.Response(200, content=b"\xff\xfe"),
                                    httpx.Response(200, text="<!DOCTYPE packet [<!ENTITY a 'b'>]><packet>&a;</packet>")])
def test_something_that_is_not_the_panel(monkeypatch, make, answer):
    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(answer.status_code,
                                                                                         content=answer.content)))
    assert refused(make().php_version()).code == "not_a_panel"


def test_missing_address_or_user_is_explained():
    assert refused(cp(url=None).php_version()).code == "panel_address_needed"
    assert refused(cp(user=None).php_version()).code == "panel_address_needed"
    assert refused(pl(url=None).php_version()).code == "panel_address_needed"


def test_reads_are_tried_again_but_changes_are_not(server):
    server.fail_next = [503, 502]
    assert run(cp().php_version()) == "8.1"
    server.fail_next = [503] * 3
    assert refused(cp().php_version()).code == "panel_error"
    server.requests.clear()
    adapter = cp()
    server.fail_next = [503]
    assert refused(adapter._uapi("LangPHP/php_set_vhost_versions", version="ea-php84", vhost="example.com")
                   ).code == "panel_error"
    assert len(server.requests) == 1 and server.changes() == []


# --- cPanel: versions -----------------------------------------------------------------------

@pytest.mark.parametrize("wrapped", [True, False])
def test_cpanel_versions_are_lines_and_reading_changes_nothing(server, wrapped):
    server.wrapped = wrapped
    assert run(cp().php_version()) == "8.1"
    assert run(cp("www.example.com").php_version()) == "8.1"
    assert run(cp().available_versions()) == ["7.4", "8.1", "8.4"]
    assert server.changes() == []
    assert refused(cp("other.test").php_version()).code == "site_not_on_panel"


def test_cpanel_switch_changes_only_this_site(server):
    server.vhosts["blog.test"] = {"root": "/home/owner/blog", "package": "ea-php74"}
    run(cp().set_php_version("8.4"))
    assert {n: v["package"] for n, v in server.vhosts.items()} == {"example.com": "ea-php84", "blog.test": "ea-php74"}
    assert refused(cp().set_php_version("8.5")).code == "version_unavailable"


def test_cpanel_keeps_the_family_of_php_packages(server):
    server.installed = {"ea-php84": "8.4.27", "alt-php84": "8.4.27", "alt-php81": "8.1.34"}
    server.vhosts["example.com"]["package"] = "alt-php81"
    run(cp().set_php_version("8.4"))
    assert server.vhosts["example.com"]["package"] == "alt-php84"


def test_cpanel_refuses_when_other_sites_would_change_too(server):
    server.vhosts["blog.test"] = {"root": "/home/owner/blog", "package": "ea-php81", "follows": "example.com"}
    e = refused(cp().set_php_version("8.4"))
    assert e.code == "other_sites_follow" and "blog.test" in e.message
    assert refused(cp().create_backup()).code == "other_sites_follow"
    assert server.changes() == []


def test_cpanel_switch_that_does_not_stick_is_noticed(server):
    server.ignore_switch = True
    assert refused(cp().set_php_version("8.4")).code == "switch_failed"


@pytest.mark.parametrize("can_delete", [True, False])
def test_the_exact_release_is_measured_and_the_test_page_is_gone(server, can_delete):
    server.can_delete = can_delete
    assert run(cp().exact_version()) == "8.1.34"
    left = {p: b for p, b in server.files.items() if "patchwarden-" in p}
    assert left == {} if can_delete else (len(left) == 1 and set(left.values()) == {b""})


def test_the_test_page_is_removed_when_it_does_not_open(server):
    server.probe_opens = False
    assert refused(cp().exact_version()).code == "version_unreadable"
    assert not [p for p in server.files if "patchwarden-" in p]


# --- cPanel: files --------------------------------------------------------------------------

@pytest.mark.parametrize("data", [b"", b"plain", "café €".encode(), b"caf\xe9 \x80\xff", bytes(range(256)),
                                  "\U0010f6ff\U0010f800".encode() + b"\xe9"])
def test_every_byte_survives_as_text(data):
    text = to_text(data)
    text.encode()  # can be hashed, stored and sent
    assert to_bytes(text) == data


def test_a_file_that_cannot_be_kept_exactly_is_left_out(server):
    server.files[f"{ROOT}/private.php"] = "<?php // \U0010f7e9".encode()
    code = run(cp().read_code())
    assert "private.php" not in code and code.left_out == ["private.php"]


@pytest.mark.parametrize("twice", [False, True])
def test_code_is_read_and_written_byte_for_byte(server, twice):
    server.encode_twice = twice
    code = run(cp().read_code())
    assert set(code) == {"index.php", "lib/cart.php", "lib/latin.php", "lib/utf8.php"}
    assert code["lib/utf8.php"] == "<?php echo 'café €';\n"
    run(cp().write_files({**code, "new/deep/added.php": "<?php // é\n"}))
    assert server.code("example.com") == {**LIVE, "new/deep/added.php": "<?php // é\n".encode()}
    modes = {q["name"]: q["permissions"] for n, q in server.calls if n == "upload_files"}
    assert modes["cart.php"] == "0640" and modes["added.php"] == "0644"


def test_code_of_other_sites_and_generated_code_is_left_out(server):
    add_staging(server)
    server.files |= folder_files(ROOT, {"wp-content/cache/page.php": b"x", ".git/hook.php": b"x", "composer.lock": b"{}",
                                        "storage/framework/views/a.php": b"x", "big.php": b"x" * (2 * 1024 * 1024 + 1)})
    code = run(cp().read_code())
    assert set(code) == {"index.php", "lib/cart.php", "lib/latin.php", "lib/utf8.php", "composer.lock"}
    assert code.left_out == ["big.php"]


@pytest.mark.parametrize("path", ['say "hi".php', "../evil.php",
                                  "/etc/x.php", "a/../../x.php", "a//b.php", "", "a\\b.php", "a\n.php"])
def test_paths_cannot_leave_the_site(server, path):
    assert refused(cp().write_files({path: "x"})).code == "invalid_path"
    assert refused(cp().create_backup([path])).code == "invalid_path"
    assert server.changes() == []


def test_a_file_that_arrives_damaged_is_noticed(server):
    server.garble_upload_of = "cart.php"
    assert refused(cp().write_files({"lib/cart.php": "<?php // new\n"})).code == "write_failed"


# --- cPanel: backup and rollback --------------------------------------------------------------

def test_cpanel_backup_and_rollback_touch_exactly_the_changed_files(server):
    adapter = cp()
    backup = run(adapter.create_backup(["lib/cart.php", "lib/latin.php", "lib/added.php"]))
    assert backup.checksum == hashlib.sha256(backup.archive).hexdigest()
    check = run(adapter.verify_restore(backup.archive))
    assert check.ok and "backup-12.26.2026" in check.detail and "3 file(s)" in check.detail

    run(adapter.write_files({"lib/cart.php": "new", "lib/latin.php": "new", "lib/added.php": "new"}))
    server.files[f"{ROOT}/orders.php"] = b"made by the shop meanwhile"
    server.files[f"{ROOT}/index.php"] = b"edited by the owner meanwhile"
    run(adapter.restore_backup(backup.archive))
    assert server.code("example.com") == {**LIVE, "orders.php": b"made by the shop meanwhile",
                                          "index.php": b"edited by the owner meanwhile"}
    run(adapter.restore_backup(backup.archive))  # a second time does no harm


def test_cpanel_backup_that_does_not_finish_or_disappears(server):
    server.backup_finishes = False
    assert refused(cp().create_backup()).code == "backup_failed"
    assert "already making" in refused(cp().create_backup()).message and len(server.backups) == 1
    server.backup_finishes, server.progress = True, "none"
    backup = run(cp().create_backup())
    server.backups.clear()
    assert run(cp().verify_restore(backup.archive)).ok is False


@pytest.mark.parametrize("archive", [b"", b"{}", b"\x1f\x8b", b"null"])
def test_unreadable_saved_state_is_refused(server, plesk, archive):
    for adapter in (cp(), pl()):
        assert run(adapter.verify_restore(archive)).ok is False
        assert refused(adapter.restore_backup(archive)).code == "backup_unreadable"


# --- cPanel: staging --------------------------------------------------------------------------

def test_cpanel_uses_a_staging_copy_made_by_the_owner(server):
    assert run(cp().open_staging()) is None
    e = refused(cp().create_staging())
    assert e.code == "staging_needed" and "staging.example.com" in e.message and server.changes() == []
    add_staging(server)
    name, staging = run(cp().open_staging())
    assert name == "staging.example.com" and run(staging.php_version()) == "8.1"
    server.vhosts[name]["root"] = ROOT
    assert refused(cp().open_staging()).code == "staging_not_separate"


# --- through the app --------------------------------------------------------------------------

@pytest.fixture
def app_for(settings, world, notifier):
    def make(server) -> TestClient:
        scanner = Scanner(settings, demo_world=world, site_transport=server.transport, resolver=resolver)
        return TestClient(create_app(settings, scanner=scanner, demo_world=world, notifier=notifier, sources=[]))

    return make


def connect(client, kind: str, **extra) -> tuple[dict, int]:
    login = {"email": "owner@example.com", "password": "correct horse battery"}
    client.post("/api/auth/register", json=login)
    auth = {"Authorization": f"Bearer {client.post('/api/auth/login', json=login).json()['access_token']}"}
    site_id = client.post("/api/sites", json={"domain": "example.com"}, headers=auth).json()["id"]
    r = client.post(f"/api/sites/{site_id}/credentials", json={"kind": kind, "value": TOKEN, **extra}, headers=auth)
    assert r.status_code == 201 and TOKEN not in r.text
    return auth, site_id


def cpanel_site(client) -> tuple[dict, int]:
    return connect(client, "cpanel_token", panel_url="https://cp.host.test:2083", panel_user="owner")


def test_connection_test_and_patch_plan_with_cpanel(app_for, server):
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        r = client.post(f"/api/sites/{site_id}/test-connection", headers=auth).json()
        assert r == {"ok": True, "access": "cPanel", "php_version": "8.1", "available_versions": ["7.4", "8.1", "8.4"]}
        r = client.post("/api/patches", json={"site_id": site_id}, headers=auth)
        assert r.json()["error"] == "must_migrate"
        server.vhosts["example.com"]["package"] = "ea-php84"
        r = client.post("/api/patches", json={"site_id": site_id}, headers=auth)
        assert r.status_code == 409 and r.json()["error"] == "host_updates_php" and "8.4.27" in r.json()["message"]
        assert server.changes() == []
        with client.app.state.sessionmaker() as db:
            assert db.query(Credential).one().panel_url == "https://cp.host.test:2083"
            assert not any(TOKEN in str(a.detail) for a in db.query(AuditLog))


def test_the_dashboard_form_saves_the_address(app_for, server):
    with app_for(server) as client:
        _auth, site_id = cpanel_site(client)
        login(client)
        page = client.get(f"/dashboard/sites/{site_id}/connect")
        assert 'name="panel_url"' in page.text and 'name="panel_user"' in page.text
        send = {"csrf": csrf(page.text), "kind": "cpanel_token", "value": TOKEN, "panel_user": "owner"}
        client.post(f"/dashboard/sites/{site_id}/credentials", data={**send, "panel_url": "cp2.host.test"})
        r = client.post(f"/dashboard/sites/{site_id}/credentials", data={**send, "panel_url": "http://cp3.host.test"})
        assert "https address" in r.text
        with client.app.state.sessionmaker() as db:
            assert [c.panel_url for c in db.query(Credential).order_by(Credential.id)] == [
                "https://cp.host.test:2083", "https://cp2.host.test:2083"]


def plan(client, auth, site_id, **extra) -> dict:
    r = client.post("/api/migrations", json={"site_id": site_id, **extra}, headers=auth)
    assert r.status_code == 201, r.text
    return r.json()


def stage(client, auth, mig) -> dict:
    assert client.post(f"/api/migrations/{mig['id']}/staging", headers=auth).status_code == 202
    return client.get(f"/api/migrations/{mig['id']}", headers=auth).json()


def promote(client, auth, mig) -> dict:
    r = client.post(f"/api/migrations/{mig['id']}/signoff", headers=auth)
    assert r.status_code == 200, r.text
    r = client.post(f"/api/migrations/{mig['id']}/promote", headers=auth)
    assert r.status_code == 202, r.text
    return client.get(f"/api/migrations/{mig['id']}", headers=auth).json()


def test_a_whole_migration_through_cpanel(app_for, server):
    add_staging(server, **{"lib/cart.php": b"<?php\nfunction cart() { return [1]; }\n", "lib/added.php": b"<?php\n"})
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        assert client.post("/api/migrations", json={"site_id": site_id, "to_version": "8.4.27"},
                           headers=auth).json()["error"] == "invalid_target"
        mig = plan(client, auth, site_id)
        assert (mig["from_version"], mig["to_version"]) == ("8.1", "8.4") and server.changes() == []
        mig = stage(client, auth, mig)
        assert mig["state"] == "staging_passed", mig["staging_report"]
        assert mig["staging_report"]["php_version"] == "8.4.27"
        assert server.vhosts["example.com"]["package"] == "ea-php81" and server.code("example.com")["lib/cart.php"] == LIVE[
            "lib/cart.php"]
        mig = promote(client, auth, mig)
        assert mig["state"] == "promoted", mig["promotion"]
        assert mig["promotion"]["files"] == ["lib/added.php", "lib/cart.php"]
        live = {p: b for p, b in server.code("example.com").items() if not p.startswith("staging/")}
        assert live == {**LIVE, "lib/cart.php": b"<?php\nfunction cart() { return [1]; }\n", "lib/added.php": b"<?php\n"}
        assert server.vhosts["example.com"]["package"] == "ea-php84" and len(server.backups) == 1

        job = client.post(f"/api/patches/{mig['patch_job_id']}/rollback", headers=auth)
        assert job.status_code == 202, job.text
        job = client.get(f"/api/patches/{mig['patch_job_id']}", headers=auth).json()
        assert job["state"] == "rolled_back", job["report"]
        assert {p: b for p, b in server.code("example.com").items() if not p.startswith("staging/")} == LIVE
        assert server.vhosts["example.com"]["package"] == "ea-php81"
        assert TOKEN not in str(mig) + str(job)


@pytest.mark.parametrize("trouble", ["page breaks", "upload fails"])
def test_a_failed_promotion_puts_everything_back(app_for, server, trouble):
    add_staging(server, **{"lib/cart.php": b"<?php\nfunction cart() { return [1]; }\n", "lib/zadded.php": b"<?php\n"})
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        assert mig["state"] == "staging_passed"
        if trouble == "page breaks":
            server.broken_on = {"ea-php84"}
        else:
            server.refuse_upload_of = "zadded.php"
        mig = promote(client, auth, mig)
        assert mig["state"] == "promotion_failed"
        assert client.get(f"/api/patches/{mig['patch_job_id']}", headers=auth).json()["state"] == "rolled_back"
        assert {p: b for p, b in server.code("example.com").items() if not p.startswith("staging/")} == LIVE
        assert server.vhosts["example.com"]["package"] == "ea-php81"


def test_a_line_without_the_fix_does_not_pass_staging(app_for, server):
    add_staging(server)
    server.installed["ea-php84"] = "8.4.13"
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        assert mig["state"] == "staging_failed"
        assert any("does not have the PHP2Shell fix" in s["detail"] for s in mig["staging_report"]["steps"])
        assert server.vhosts["example.com"]["package"] == "ea-php81"


def test_a_line_that_lost_the_fix_before_the_promotion_is_rolled_back(app_for, server):
    add_staging(server)
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        server.installed["ea-php84"] = "8.4.13"
        mig = promote(client, auth, mig)
        assert mig["state"] == "promotion_failed" and "8.4.13" in mig["promotion"]["message"]
        assert server.vhosts["example.com"]["package"] == "ea-php81"


def test_migration_without_a_staging_copy_says_what_to_do(app_for, server):
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        assert mig["state"] == "staging_failed" and "WP Toolkit" in mig["staging_report"]["message"]
        assert server.changes() == []


# --- Plesk -------------------------------------------------------------------------------------

def test_plesk_versions_are_exact_and_reading_changes_nothing(plesk):
    assert run(pl().php_version()) == "8.4.13" and run(pl("www.example.com").php_version()) == "8.4.13"
    assert run(pl().available_versions()) == ["8.1.34", "8.4.13", "8.4.27"]  # not the CGI one, not the disabled one
    assert plesk.changes() == []
    assert refused(pl("other.test").php_version()).code == "site_not_on_panel"


def test_plesk_has_no_file_access_and_says_so(plesk):
    for call in (pl().read_code(), pl().open_staging(), pl().create_staging(), pl().write_files({"a.php": "x"}),
                 pl().create_backup(["a.php"])):
        assert refused(call).code == "files_unavailable"
    assert plesk.changes() == []


def test_plesk_backup_needs_the_command(plesk):
    plesk.commands.remove("pleskbackup")
    assert refused(pl().create_backup()).code == "backup_failed" and plesk.changes() == []


def test_plesk_switch_that_does_not_stick_is_noticed(plesk):
    plesk.ignore_switch = True
    assert refused(pl().set_php_version("8.4.27")).code == "switch_failed"
    assert refused(pl().set_php_version("8.4.28")).code == "version_unavailable"


@pytest.mark.parametrize("handlers", [{"a": 1}, [1], [{"fullVersion": "8.4.1"}], None])
def test_plesk_odd_handler_lists(plesk, handlers):
    plesk.handlers = handlers
    assert refused(pl().php_version()).code == "version_unreadable"


def patch(client, auth, site_id, to="8.4.27") -> dict:
    r = client.post("/api/patches", json={"site_id": site_id}, headers=auth)
    assert r.status_code == 201, r.text
    assert (r.json()["from_version"], r.json()["to_version"]) == ("8.4.13", to)
    assert client.post(f"/api/patches/{r.json()['id']}/approve", headers=auth).status_code in (200, 202)
    return client.get(f"/api/patches/{r.json()['id']}", headers=auth).json()


def test_a_whole_patch_through_plesk(app_for, plesk):
    with app_for(plesk) as client:
        auth, site_id = connect(client, "plesk_token", panel_url="plesk.host.test")
        job = patch(client, auth, site_id)
        assert job["state"] == "succeeded", job["report"]
        assert plesk.handler == "vendor-php84-fpm" and plesk.changes() == ["pleskbackup", "site"]
        assert "does not let us test it" in job["report"]["backup"]["restore_dry_run"]
        assert client.post(f"/api/patches/{job['id']}/rollback", headers=auth).status_code == 202
        assert client.get(f"/api/patches/{job['id']}", headers=auth).json()["state"] == "rolled_back"
        assert plesk.handler == "plesk-php84-fpm"
        assert TOKEN not in str(job) and "FTP-SECRET" not in str(job)


def test_plesk_rolls_back_when_the_site_breaks(app_for, plesk):
    plesk.broken_on = {"vendor-php84-fpm"}
    with app_for(plesk) as client:
        auth, site_id = connect(client, "plesk_token", panel_url="plesk.host.test")
        job = patch(client, auth, site_id)
        assert job["state"] == "rolled_back" and plesk.handler == "plesk-php84-fpm"


def test_plesk_stops_when_the_backup_fails(app_for, plesk):
    plesk.backup_code = 1
    with app_for(plesk) as client:
        auth, site_id = connect(client, "plesk_token", panel_url="plesk.host.test")
        job = patch(client, auth, site_id)
        assert job["state"] == "failed" and plesk.changes() == ["pleskbackup"] and plesk.handler == "plesk-php84-fpm"
        assert any("Not enough free disk space" in s["detail"] for s in job["report"]["steps"])


# --- nothing outside this site ------------------------------------------------------------------

def test_the_folders_of_other_websites_are_refused_before_any_change(strict):
    strict.add(f"{ROOT}/blog", {"index.php": b"live blog"})
    strict.vhosts["blog.test"] = {"root": f"{ROOT}/blog", "package": "ea-php81"}
    strict.add("/home/owner/staging", {**LIVE, "shop2/index.php": b"x"})
    strict.vhosts["staging.example.com"] = {"root": "/home/owner/staging", "package": "ea-php81"}
    strict.vhosts["shop2.test"] = {"root": "/home/owner/staging/shop2", "package": "ea-php81"}
    prod = cp()
    _name, staging = run(prod.open_staging())
    for path in ("blog/index.php", "shop2/index.php"):
        for call in (prod.write_files({"index.php": "x", path: "x"}), prod.create_backup({path: "x"}),
                     staging.write_files({path: "x"})):
            e = refused(call)
            assert e.code == "other_site" and path in e.message
    assert strict.changes() == [] and not any(p.startswith("shop2/") for p in run(staging.read_code()))


def test_links_are_named_and_never_followed(strict):
    strict.add("/home/owner/shared", {"a.php": b"<?php", "b.php": b"<?php"})
    strict.links |= {f"{ROOT}/lib/shared.php": "/home/owner/shared/a.php", f"{ROOT}/plugins": "/home/owner/shared",
                     f"{ROOT}/photo.png": f"{ROOT}/logo.png"}
    code = run(cp().read_code())
    assert code.left_out == ["lib/shared.php", "plugins/"] and not any("shared" in p or "plugins" in p for p in code)
    for path in ("lib/shared.php", "plugins/b.php", "plugins/new/c.php"):
        for call in (cp().write_files({"index.php": "x", path: "x"}), cp().create_backup([path])):
            e = refused(call)
            assert e.code == "linked_file" and path.partition("/")[0] in e.message
    assert strict.changes() == []


def test_leftover_test_pages_are_deleted_and_nothing_else(server):
    ours = f"patchwarden-{'a1' * 16}.php"
    others = {"patchwarden-abc.php": b"x", f"lib/{ours}": b"x"}
    server.files |= folder_files(ROOT, {ours: b"x", **others})
    assert ours not in run(cp().read_code())
    run(cp().clean_up())
    assert server.code("example.com") == {**LIVE, **others} and server.changes() == ["delete_file"]


def test_a_refused_file_is_named(server):
    e = refused(cp().write_files({'lib/a "b".php': "x"}))
    assert 'lib/a "b".php' in e.message and server.changes() == []
    server.refuse_upload_of = "cart.php"
    e = refused(cp().write_files({"lib/cart.php": "x"}))
    assert "cart.php" in e.message and "quota" in e.message


def test_a_website_that_cpanel_keeps_under_another_name_is_found(server):
    """An addon domain: cPanel answers with the subdomain that it made for it."""
    server.vhosts["shop.example.com"] = {"root": "/home/owner/shop.test", "package": "ea-php74"}
    server.files |= folder_files("/home/owner/shop.test", {"index.php": b"<?php"})
    server.domains = [{"domain": "shop.test", "servername": "shop.example.com", "type": "addon_domain",
                       "serveralias": "shop.test www.shop.test www.shop.example.com"}]
    assert run(cp("shop.test").php_version()) == run(cp("www.shop.test").php_version()) == "7.4"
    assert set(run(cp("shop.test").read_code())) == {"index.php"}
    run(cp("shop.test").set_php_version("8.4"))
    assert server.vhosts["shop.example.com"]["package"] == "ea-php84"
    assert server.vhosts["example.com"]["package"] == "ea-php81"
    assert refused(cp("other.test").php_version()).code == "site_not_on_panel"


# --- reading ------------------------------------------------------------------------------------

def test_code_that_programs_write_is_left_out(server):
    server.files |= folder_files(ROOT, {f"{folder}/a.php": b"x" for folder in (
        "wp-content/wflogs", "wp-content/upgrade", "sites/default/files/php/twig", "typo3temp/var",
        "administrator/cache")})
    server.files[f"{ROOT}/wp-content/plugins/upgrade/a.php"] = b"x"  # a plugin's own code
    assert set(run(cp().read_code())) == {"index.php", "lib/cart.php", "lib/latin.php", "lib/utf8.php",
                                          "wp-content/plugins/upgrade/a.php"}


def test_a_file_saved_during_the_reading_is_read_again(strict):
    def save(function, q):
        if function == "get_file_content" and q["file"] == "index.php":
            strict.on_call = None
            strict.files[f"{ROOT}/index.php"] = b"<?php // saved just now, and longer than before\n"

    strict.on_call = save
    assert run(cp().read_code())["index.php"] == "<?php // saved just now, and longer than before\n"


@pytest.mark.parametrize("limit", ["MAX_FOLDERS", "MAX_FILES", "MAX_TOTAL"])
def test_the_limits_apply_while_listing(server, monkeypatch, limit):
    monkeypatch.setattr(cpanel, limit, 3)
    server.files |= folder_files(ROOT, {f"{n}/{'d/' * 50}a.php": b"12" for n in range(4)})
    assert refused(cp().read_code()).code == "too_many_files"
    assert len(server.calls) < 40 and not any(n == "get_file_content" for n, _ in server.calls)


def test_reading_has_a_deadline(server, monkeypatch):
    monkeypatch.setattr(cpanel, "READ_SECONDS", 0)
    assert refused(cp().read_code()).code == "too_slow"


def test_the_code_is_converted_beside_the_event_loop(server, monkeypatch):
    threads = set()
    monkeypatch.setattr(cpanel, "to_text", lambda data: threads.add(threading.current_thread()) or to_text(data))
    run(cp().read_code())
    assert threads and threading.main_thread() not in threads


def test_one_named_file_is_read_alone(server):
    server.files[f"{ROOT}/composer.lock"] = b"{}"
    assert run(cp().read_file("composer.lock")) == "{}" and run(cp().read_file("none.lock")) is None
    assert [q["file"] for n, q in server.calls if n == "get_file_content"] == ["composer.lock"]


@pytest.mark.parametrize("code,outside", [
    ("<?php require __DIR__ . '/../vendor/autoload.php';", True), ("<?php include_once('../app/start.php');", True),
    ("<?php require dirname(__DIR__) . '/app.php';", True), ("<?php // require '../old.php';", False),
    ("<?php require __DIR__ . '/lib/a.php';", False), ("<?php echo '../x';", False)])
def test_code_above_the_web_folder_is_noticed(code, outside):
    assert scan_files({"index.php": code}, "8.1", "8.4")["code_outside"] is outside
    assert scan_files({"lib/deep/index.php": code}, "8.1", "8.4")["code_outside"] is False


def test_production_files_are_compared_by_their_text():
    live = cpanel.Codebase({"a.php": "x"}, ["b.php"])
    got = live_versions(["b.php", "a.php", "c.php"], live)
    assert got == {"a.php": hashlib.sha256(b"x").hexdigest(), "b.php": "not read", "c.php": None}


# --- the full backup ----------------------------------------------------------------------------

@pytest.mark.parametrize("hooks,info,script,says", [
    (True, True, [("inprogress", 5, "ready"), ("inprogress", 9, "ready"), ("complete", 9, "ready")], "cPanel finished"),
    (False, True, [("inprogress", 5, "inprogress"), ("none", 9, "ready")], "cannot confirm"),
    (True, False, [("", 0, ""), ("", 5, ""), ("", 9, "")], "cannot confirm")])
def test_a_backup_counts_only_when_it_is_whole(server, hooks, info, script, says):
    server.backup_hooks, server.has_backupinfo, server.backup_script = hooks, info, script
    backup = run(cp().create_backup())
    check = run(cp().verify_restore(backup.archive))
    assert check.ok and says in check.detail and server.backups[-1]["sizeBytes"] == 9


def test_a_backup_that_still_grows_is_not_taken(server):
    server.has_backupinfo = False
    server.backup_script = [("", n, "") for n in range(1, 20_000)]
    adapter = cp()
    assert refused(adapter.create_backup()).code == "backup_failed"
    assert "backup-12.26.2026_10-00-01_owner.tar.gz" in adapter.notes["backup"] and "MB" in adapter.notes["backup"]


def test_a_stuck_backup_stops_at_once(server, monkeypatch):
    monkeypatch.setattr(cpanel, "BACKUP_SECONDS", 60)
    server.backup_script = [("timeout", 5, "timeout")]
    assert "got stuck" in refused(cp().create_backup()).message


# --- Plesk's XML --------------------------------------------------------------------------------

@pytest.mark.parametrize("encoding", ["utf-8", "utf-16", "iso-8859-1"])
def test_a_document_type_is_refused_in_every_encoding(encoding):
    text = f'<?xml version="1.0" encoding="{encoding}"?><!DOCTYPE p [<!ENTITY a "{"A" * 99}">]><p>&a;</p>'
    with pytest.raises(ValueError):  # ParseError is one too
        parse_xml(text.encode(encoding))
    assert parse_xml(text.replace(text[text.index("<!"):text.index("<p>")], "").replace("&a;", "é").encode(
        encoding)).text == "é"


def test_a_huge_xml_answer_is_not_read(plesk):
    plesk.refusal = (1023, "x" * (2 * 1024 * 1024))
    assert refused(pl().php_version()).code == "panel_too_large"


@pytest.mark.parametrize("errcode,code", [(11003, "auth_failed"), (1001, "auth_failed"), (1023, "panel_refused")])
def test_only_key_errors_count_as_a_refused_key(plesk, errcode, code):
    plesk.refusal = (errcode, "no")
    assert refused(pl().php_version()).code == code


# --- rollbacks through the app ------------------------------------------------------------------

NEW = {"lib/cart.php": b"<?php\nfunction cart() { return [1]; }\n", "lib/added.php": b"<?php\n"}


def live(server) -> dict[str, bytes]:
    return {p: b for p, b in server.code("example.com").items() if not p.startswith("staging/")}


def promoted(client, server) -> tuple[dict, str]:
    """(authorization, address of the patch job) after a promotion that went well."""
    add_staging(server, **NEW)
    auth, site_id = cpanel_site(client)
    mig = promote(client, auth, stage(client, auth, plan(client, auth, site_id)))
    assert mig["state"] == "promoted", mig["promotion"]
    return auth, f"/api/patches/{mig['patch_job_id']}"


def roll_back(client, auth, job: str, **body) -> dict:
    r = client.post(f"{job}/rollback", json=body or None, headers=auth)
    assert r.status_code == 202, r.text
    return client.get(job, headers=auth).json()


def test_a_rollback_goes_on_after_trouble_that_passes(app_for, server):
    with app_for(server) as client:
        auth, job = promoted(client, server)
        server.fail_next = [503] * 8  # two whole attempts: a read is tried three times
        assert roll_back(client, auth, job)["state"] == "rolled_back" and live(server) == LIVE


def test_a_refused_token_is_not_tried_again_and_the_job_stays_as_it_was(app_for, server):
    with app_for(server) as client:
        auth, job = promoted(client, server)
        server.requests.clear()
        server.fail_next = [401] * 100
        after = roll_back(client, auth, job)
        assert len(server.requests) == 1 and after["state"] == "succeeded" and after["can_roll_back"]
        assert "did not start" in after["report"]["message"] and after["report"]["rollback"]["ok"] is False
        assert live(server) == {**LIVE, **NEW}
        server.fail_next = []
        assert roll_back(client, auth, job)["state"] == "rolled_back"


def test_a_rollback_does_not_write_into_another_folder(app_for, server):
    with app_for(server) as client:
        auth, job = promoted(client, server)
        server.vhosts["example.com"]["root"] = "/home/owner/new"
        server.files |= folder_files("/home/owner/new", {"index.php": b"other"})
        server.calls.clear()
        after = roll_back(client, auth, job)
        assert after["state"] == "succeeded" and server.changes() == []
        assert "/home/owner/new" in after["report"]["message"]


def test_a_rollback_says_what_it_could_not_put_back_and_who_changed_too(app_for, server):
    server.vhosts["example.com"]["default"] = True
    with app_for(server) as client:
        auth, job = promoted(client, server)
        server.vhosts["blog.test"] = {"root": "/home/owner/blog", "package": "ea-php84", "follows": "example.com"}
        after = roll_back(client, auth, job)
        assert after["state"] == "rolled_back"
        for text in ("the default of the server", "has its own setting, PHP 8.1", "changed too: blog.test"):
            assert text in after["report"]["message"]


def test_a_switch_that_takes_effect_late_does_not_survive_the_rollback(app_for, server, monkeypatch):
    """cPanel never answers the switch, and carries it out only after the rollback has set the old version."""
    waiting = []

    def handle(request):
        name = request.url.path.rpartition("/")[2]
        if name == "php_set_vhost_versions" and request.url.params["version"] == "ea-php84" and late["on"]:
            late["on"] = False
            waiting.append(4)
            raise httpx.ReadTimeout("no answer")
        if waiting and name == "php_get_vhost_versions" and ("php_set_vhost_versions", "ea-php81") in [
                (n, q.get("version")) for n, q in server.calls]:
            waiting[0] -= 1
            if waiting[0] == 0:
                server.vhosts["example.com"]["package"] = "ea-php84"
        return server.handle(request)

    late = {"on": False}
    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(handle))
    add_staging(server, **NEW)
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        late["on"] = True
        mig = promote(client, auth, mig)
        job = client.get(f"/api/patches/{mig['patch_job_id']}", headers=auth).json()
        assert waiting[0] <= 0 and job["state"] == "rolled_back", job["report"]
        assert server.vhosts["example.com"]["package"] == "ea-php81" and live(server) == LIVE


@pytest.mark.parametrize("file", ["cart.php", "added.php"])
def test_an_upload_that_arrives_late_does_not_survive_the_rollback(app_for, server, monkeypatch, file):
    waiting = []

    def handle(request):
        name = request.url.path.rpartition("/")[2]
        if name == "upload_files" and f'filename="{file}"'.encode() in request.content and late and not waiting:
            waiting.append(request)
            raise httpx.ReadTimeout("no answer")
        if waiting and late and server.changes()[-1:] == ["php_set_vhost_versions"]:  # the rollback has set PHP back
            late.clear()
            server.handle(waiting[0])
        return server.handle(request)

    late: list[int] = []
    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(handle))
    add_staging(server, **NEW)
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        server.calls.clear()
        late.append(1)
        mig = promote(client, auth, mig)
        assert waiting and not late and "rolled back" in mig["promotion"]["message"], mig["promotion"]
        assert live(server) == LIVE and server.vhosts["example.com"]["package"] == "ea-php81"


def test_a_late_plesk_switch_does_not_survive_the_rollback(app_for, plesk):
    real, waiting = plesk._run, []

    def slow(command, params):
        if command == "site":
            if not waiting:
                waiting.append(params)
                raise httpx.ReadTimeout("no answer")
            if len(waiting) == 1:  # the first switch back; the late one lands on top of it
                waiting.append(params)
                real(command, params)
                return real(command, waiting[0])
        return real(command, params)

    plesk._run = slow
    with app_for(plesk) as client:
        auth, site_id = connect(client, "plesk_token", panel_url="plesk.host.test")
        job = patch(client, auth, site_id)
        assert job["state"] == "rolled_back" and plesk.handler == "plesk-php84-fpm" and len(waiting) == 2


def test_a_rollback_that_broke_off_can_be_asked_for_again(app_for, server):
    with app_for(server) as client:
        auth, job = promoted(client, server)
        server.refuse_upload_of = "cart.php"  # the disk is full
        after = roll_back(client, auth, job)
        assert after["state"] == "failed" and after["can_roll_back"] and "did not finish" in after["report"]["message"]
        assert "cart.php" in after["report"]["message"] and "Nothing was changed" not in after["report"]["message"]
        login(client)
        page = client.get(after["report_url"]).text
        assert "Try the rollback to PHP 8.1 again" in page
        server.refuse_upload_of = None
        client.post(f"{after['report_url']}/rollback", data={"csrf": csrf(page)})
        assert client.get(job, headers=auth).json()["state"] == "rolled_back" and live(server) == LIVE


def test_files_changed_after_the_update_need_a_yes(app_for, server):
    with app_for(server) as client:
        auth, job = promoted(client, server)
        server.files[f"{ROOT}/lib/cart.php"] = b"<?php // plugin update\n"
        server.calls.clear()
        after = roll_back(client, auth, job)
        assert after["state"] == "succeeded" and after["report"]["rollback"]["edited"] == ["lib/cart.php"]
        assert "lib/cart.php" in after["report"]["message"] and server.changes() == []
        # A yes is for the files that were named, not for others.
        server.files[f"{ROOT}/lib/added.php"] = b"<?php // edited too\n"
        after = roll_back(client, auth, job, replace_edited=True)
        assert after["report"]["rollback"]["edited"] == ["lib/added.php", "lib/cart.php"] and server.changes() == []
        login(client)
        page = client.get(after["report_url"]).text
        assert 'name="replace_edited"' in page and "lib/added.php" in page
        client.post(f"{after['report_url']}/rollback", data={"csrf": csrf(page), "replace_edited": "yes"})
        assert client.get(job, headers=auth).json()["state"] == "rolled_back" and live(server) == LIVE


def test_state_saved_by_an_earlier_version_still_rolls_back(app_for, server):
    """Without the folder, the hashes and the access method."""
    with app_for(server) as client:
        auth, job = promoted(client, server)
        old = CpanelAdapter._state

        def earlier(self, archive):
            return {k: v for k, v in old(self, archive).items() if k not in ("root", "deployed", "default", "follows")}

        with client.app.state.sessionmaker() as db:
            row = db.query(PatchJob).one()
            row.report = {k: v for k, v in row.report.items() if k != "access_method"}
            db.commit()
        with pytest.MonkeyPatch.context() as patch_state:
            patch_state.setattr(CpanelAdapter, "_state", earlier)
            assert roll_back(client, auth, job)["state"] == "rolled_back"
        assert live(server) == LIVE and server.vhosts["example.com"]["package"] == "ea-php81"


def test_a_rollback_needs_the_access_that_made_the_change(app_for, server):
    with app_for(server) as client:
        auth, job = promoted(client, server)
        with client.app.state.sessionmaker() as db:
            site = db.query(Site).one()
            db.delete(site.credentials[0])
            site.access_method = AccessMethod.external
            db.commit()
        r = client.post(f"{job}/rollback", headers=auth)
        assert r.status_code == 409 and r.json()["error"] == "access_needed" and "cPanel token" in r.json()["message"]
        assert client.get(job, headers=auth).json()["state"] == "succeeded"


def test_a_token_revoked_in_the_middle_of_a_change_is_not_called_harmless(app_for, server):
    with app_for(server) as client:
        auth, job = promoted(client, server)
        with client.app.state.sessionmaker() as db:
            row = db.query(PatchJob).one()
            row.state = PatchState.running  # the server stopped during the change
            db.delete(row.site.credentials[0])
            db.commit()
            job_id, state = row.id, client.app.state
        run(patches.run_job(state.sessionmaker, state.settings, state.vault, None, state.scanner.fetcher,
                            state.backup_store, job_id, 1, "patch", resume=True))
        after = client.get(job, headers=auth).json()
        assert after["state"] == "failed" and after["can_roll_back"]
        assert "half changed" in after["report"]["message"] and "Nothing was changed" not in after["report"]["message"]


# --- promotions ---------------------------------------------------------------------------------

def test_the_owner_sees_which_live_files_a_promotion_replaces(app_for, server):
    add_staging(server, **NEW, **{f"many/{n:02}.php": b"<?php\n" for n in range(60)})
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        promotes = mig["staging_report"]["promotes"]
        assert len(promotes) == 62 and promotes["lib/added.php"] is None
        assert promotes["lib/cart.php"] == hashlib.sha256(LIVE["lib/cart.php"]).hexdigest()
        login(client)
        page = client.get(mig["report_url"]).text
        assert "replace the live versions" in page and "lib/cart.php" in page and "and 12 more" in page


def test_a_promotion_stops_when_production_changed_since_the_tests(app_for, server):
    add_staging(server, **NEW)
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        server.files[f"{ROOT}/lib/cart.php"] = b"<?php // a fix made on the live site\n"
        server.files[f"{ROOT}/other.php"] = b"<?php // not part of the promotion\n"
        before = dict(server.files)
        mig = promote(client, auth, mig)
        assert mig["state"] == "staging_failed" and mig["signed_off_by"] is None
        assert "lib/cart.php" in mig["promotion"]["message"] and "other.php" not in mig["promotion"]["message"]
        assert server.files == before and server.backups == []


def test_a_blocked_test_page_stops_a_promotion_before_anything_happens(app_for, server):
    add_staging(server, **NEW)
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        server.probe_opens = False
        mig = promote(client, auth, mig)
        job = client.get(f"/api/patches/{mig['patch_job_id']}", headers=auth).json()
        assert job["state"] == "failed" and not job["can_roll_back"]
        assert "Nothing was changed" in job["report"]["message"]
        assert "changing" not in job["report"] and server.backups == [] and live(server) == LIVE


def test_a_failed_promotion_names_the_backup_it_leaves(app_for, server):
    add_staging(server, **NEW)
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        server.broken_on = {"ea-php84"}
        message = promote(client, auth, mig)["promotion"]["message"]
        assert "rolled back" in message and "backup-12.26.2026_10-00-01_owner.tar.gz (5.0 MB)" in message
        assert ".." not in message.replace("….", "")


def test_a_promotion_that_loses_the_panel_halfway_says_so(app_for, strict):
    strict.add("/home/owner/staging", {**LIVE, **NEW})
    strict.vhosts["staging.example.com"] = {"root": "/home/owner/staging", "package": "ea-php81"}

    def lose(function, q):
        if function == "php_set_vhost_versions":
            strict.faults.arm("refused", 1, times=10_000)

    with app_for(strict) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        strict.on_call = lose
        message = promote(client, auth, mig)["promotion"]["message"]
        assert "did not finish" in message and "contact your host" in message and "Nothing was changed" not in message


# --- WordPress Guard and the pages --------------------------------------------------------------

def test_fix_it_updates_the_plugins_when_only_the_host_can_update_php(app_for, server):
    server.vhosts["example.com"]["package"] = "ea-php84"
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        plugin = {"slug": "forms", "folder": "forms", "file": "forms/forms.php", "type": "plugin", "version": "1.0",
                  "vulnerabilities": [{"id": "x", "status": "affected", "fixed_in": "1.1", "severity": "high"}]}
        with client.app.state.sessionmaker() as db:
            db.add(PluginKey(site_id=site_id, key_hash="x", key_hint="x", last_seen_at=utcnow()))
            db.add(Scan(site_id=site_id, detected_version="8.4.13", risk="patch_now", raw_headers={},
                        scanned_url="https://example.com/",
                        findings={"wordpress": {"detected": True, "core": None, "components": [plugin]}}))
            db.commit()
        r = client.post(f"/api/sites/{site_id}/fix", headers=auth)
        assert r.status_code == 201, r.text
        assert "8.4.27" in r.json()["advice"]
        job = client.get(f"/api/patches/{r.json()['id']}", headers=auth).json()
        assert job["state"] == "awaiting_approval" and job["from_version"] == job["to_version"] == "8.4.13"
        assert [c["slug"] for c in job["report"]["plan"]["components"]] == ["forms"] and server.changes() == []
        login(client)
        assert "PHP itself" in client.get(job["report_url"]).text


def test_the_connect_page_is_clear_about_keys_and_names(app_for, server):
    with app_for(server) as client:
        auth, _ = cpanel_site(client)
        site_id = client.post("/api/sites", json={"domain": "www.example.com"}, headers=auth).json()["id"]
        login(client)
        page = " ".join(client.get(f"/dashboard/sites/{site_id}/connect").text.split())
        assert "administrator key" in page and "one <strong>IP address</strong>" in page and "8.2 or older" in page
        assert "staging.example.com" in page and "staging.www." not in page


def test_the_plesk_plan_speaks_of_the_setting(app_for, plesk):
    with app_for(plesk) as client:
        auth, site_id = connect(client, "plesk_token", panel_url="plesk.host.test")
        steps = client.post("/api/patches", json={"site_id": site_id}, headers=auth).json()["report"]["plan"]["steps"]
        assert any("confirm that the site is set to PHP 8.4.27" in s for s in steps)


# --- one change at a time -----------------------------------------------------------------------

@pytest.fixture(params=["sqlite", "postgresql"])
def two_sessions(request, tmp_path):
    """A database where two sessions really are two connections. PostgreSQL only when an empty one is offered."""
    url = f"sqlite:///{tmp_path / 'claims.db'}"
    if request.param == "postgresql" and not (url := os.environ.get("TEST_POSTGRES_URL", "")):
        pytest.skip("TEST_POSTGRES_URL is not set")
    engine = make_engine(url)
    assert not inspect(engine).get_table_names(), "this test drops its tables afterwards, so it needs an empty database"
    create_schema(engine)
    yield make_sessionmaker(engine)
    Base.metadata.drop_all(engine)
    engine.dispose()


def claims(factory) -> dict:
    """Four ways to start a run on one site: name -> what to do with a session of its own."""
    with factory() as db:
        user = User(email="owner@example.com", password_hash="x")
        db.add(user)
        db.flush()
        site = Site(domain="example.com", owner_id=user.id)
        db.add(site)
        db.flush()
        backup = Backup(site_id=site.id, location="x", checksum="x")
        db.add(backup)
        db.flush()
        common = {"site_id": site.id, "from_version": "8.4.13", "to_version": "8.4.27", "requested_by": user.id}
        jobs = [PatchJob(**common, state=PatchState.awaiting_approval, report={}) for _ in range(2)]
        jobs.append(PatchJob(**common, state=PatchState.succeeded, report={"changing": True}, backup_id=backup.id))
        mig = Migration(site_id=site.id, from_version="8.1", to_version="8.4", source="host", plan={}, breakage={},
                        state=MigrationState.signed_off, signed_off_by=user.id, signed_off_at=utcnow())
        db.add_all([*jobs, mig])
        db.commit()
        ids, mig_id, user_id = [j.id for j in jobs], mig.id, user.id
    return {
        "approve": lambda db: patches.approve(db, db.get(PatchJob, ids[0]), db.get(User, user_id)),
        "approve another": lambda db: patches.approve(db, db.get(PatchJob, ids[1]), db.get(User, user_id)),
        "roll back": lambda db: patches.request_rollback(db, db.get(PatchJob, ids[2]), db.get(User, user_id)),
        "promote": lambda db: migrations.start_promotion(db, db.get(Migration, mig_id), db.get(User, user_id))}


@pytest.mark.parametrize("first,second", [("approve", "approve another"), ("approve", "roll back"),
                                          ("roll back", "approve"),
                                          ("promote", "roll back"), ("roll back", "promote"), ("promote", "approve")])
def test_two_requests_at_the_same_moment_cannot_both_start(two_sessions, monkeypatch, first, second):
    """The second request comes when the first one has just seen that nothing runs, and has not claimed its job yet."""
    start, results, looked, real = claims(two_sessions), {}, threading.Event(), patches.other_run

    def slow(db, *args):
        found = real(db, *args)
        if threading.current_thread().name == first and not looked.is_set():
            looked.set()
            time.sleep(0.5)  # enough for the second one to look too, if nothing stops it
        return found

    def request(name):
        with two_sessions() as db:
            try:
                start[name](db)
                results[name] = "started"
            except AppError as exc:
                results[name] = exc.code

    monkeypatch.setattr(patches, "other_run", slow)
    monkeypatch.setattr(migrations, "other_run", slow)
    threads = [threading.Thread(target=request, args=(name,), name=name) for name in (first, second)]
    threads[0].start()
    assert looked.wait(5)
    threads[1].start()
    for t in threads:
        t.join(20)
    assert results == {first: "started", second: "patch_in_progress"}
    with two_sessions() as db:
        assert db.query(PatchJob).filter_by(state=PatchState.running).count() == 1


def test_a_staging_run_does_not_start_beside_a_promotion_of_the_same_migration(two_sessions):
    start = claims(two_sessions)
    with two_sessions() as db:
        start["promote"](db)
        mig = db.query(Migration).one()
        with pytest.raises(AppError) as e:
            migrations.start_staging(db, mig, db.query(User).one())
        assert e.value.status_code == 409 and db.query(Migration).one().state == MigrationState.promoting


def test_a_version_changed_during_the_backup_stops_the_run(app_for, plesk, monkeypatch):
    real = plesk._run

    def backup(command, params):
        if command == "pleskbackup":
            plesk.handler = "plesk-php81-fpm"  # somebody else, in the panel
        return real(command, params)

    monkeypatch.setattr(plesk, "_run", backup)
    with app_for(plesk) as client:
        auth, site_id = connect(client, "plesk_token", panel_url="plesk.host.test")
        job = patch(client, auth, site_id)
        assert job["state"] == "failed" and "changing" not in job["report"] and plesk.changes() == ["pleskbackup"]
        assert "while we made the backup" in job["report"]["message"] and plesk.handler == "plesk-php81-fpm"


def waiting_for_the_plugin(client, plesk) -> tuple[dict, int, str]:
    """(authorization, site, job address): PHP is updated, and the plugin never checks in for its part."""
    auth, site_id = connect(client, "plesk_token", panel_url="plesk.host.test")
    update = {"type": "plugin", "slug": "forms", "file": "forms/forms.php", "fixed_in": "1.1"}
    job = client.post("/api/patches", json={"site_id": site_id, "to_version": "8.4.27"}, headers=auth).json()
    with client.app.state.sessionmaker() as db:
        row = db.get(PatchJob, job["id"])
        row.report = {**row.report, "plan": {**row.report["plan"], "components": [update]}}
        db.commit()
    path = f"/api/patches/{job['id']}"
    assert client.post(f"{path}/approve", headers=auth).status_code == 202
    job = client.get(path, headers=auth).json()
    assert job["state"] == "running" and plesk.handler == "vendor-php84-fpm" and job["can_roll_back"]
    return auth, site_id, path


def test_a_job_that_waits_for_the_plugin_does_not_block_php(app_for, plesk):
    plesk.handlers.append({"id": "new-php84-fpm", "fullVersion": "8.4.31", "version": "8.4", "type": "fpm",
                           "status": "enabled"})
    with app_for(plesk) as client:
        auth, site_id, waits = waiting_for_the_plugin(client, plesk)
        r = client.post("/api/patches", json={"site_id": site_id, "to_version": "8.4.31"}, headers=auth)
        assert r.status_code == 201, r.text
        newer = f"/api/patches/{r.json()['id']}"
        assert client.post(f"{newer}/approve", headers=auth).status_code == 202
        assert client.get(newer, headers=auth).json()["state"] == "succeeded" and plesk.handler == "new-php84-fpm"
        assert client.get(waits, headers=auth).json()["state"] == "running"
        assert roll_back(client, auth, newer)["state"] == "rolled_back" and plesk.handler == "vendor-php84-fpm"


def test_php_can_be_rolled_back_while_the_plugin_updates_wait(app_for, plesk):
    with app_for(plesk) as client:
        auth, _site_id, path = waiting_for_the_plugin(client, plesk)
        with client.app.state.sessionmaker() as db:
            action = db.query(PluginAction).one()
            key = PluginKey(site_id=action.site_id, key_hash="x", key_hint="x")
            db.add(key)
            db.commit()
            action_id = action.id
        after = roll_back(client, auth, path)
        assert after["state"] == "rolled_back" and plesk.handler == "plesk-php84-fpm"
        assert "Cancelled" in after["report"]["components"][0]["result"]["detail"]
        with client.app.state.sessionmaker() as db:
            key = db.query(PluginKey).one()
            assert wpguard.pull_actions(db, key) == []
            with pytest.raises(AppError):  # a late result does not touch the finished job
                wpguard.action_result(db, key, action_id, True, "done", "1.1")
        assert client.get(path, headers=auth).json()["state"] == "rolled_back"


def test_only_the_newest_change_can_be_rolled_back(app_for, plesk):
    plesk.handlers.append({"id": "new-php84-fpm", "fullVersion": "8.4.31", "version": "8.4", "type": "fpm",
                           "status": "enabled"})
    with app_for(plesk) as client:
        auth, site_id = connect(client, "plesk_token", panel_url="plesk.host.test")
        # Planned first, approved last: what counts is when the site was changed.
        last = client.post("/api/patches", json={"site_id": site_id, "to_version": "8.4.27"}, headers=auth).json()
        first = patch(client, auth, site_id, to="8.4.31")
        plesk.handler = "plesk-php84-fpm"
        client.post(f"/api/patches/{last['id']}/approve", headers=auth)
        first, last = f"/api/patches/{first['id']}", f"/api/patches/{last['id']}"
        assert client.get(last, headers=auth).json()["can_roll_back"]
        assert not client.get(first, headers=auth).json()["can_roll_back"]
        plesk.calls.clear()
        r = client.post(f"{first}/rollback", headers=auth)
        name = f"#{last.rpartition('/')[2]}"
        assert r.status_code == 409 and r.json()["error"] == "newer_change" and name in r.json()["message"]
        assert plesk.calls == []
        login(client)
        url = first.replace("/api/", "/dashboard/")
        page = client.get(url).text
        assert name in page and "back first" in page and f'action="{url}/rollback"' not in page
        assert roll_back(client, auth, last)["state"] == "rolled_back"
        assert client.get(first, headers=auth).json()["can_roll_back"]


# --- edited files, and what stays behind ---------------------------------------------------------

def test_a_yes_does_not_cover_a_later_edit(app_for, server):
    with app_for(server) as client:
        auth, job = promoted(client, server)
        server.files[f"{ROOT}/lib/cart.php"] = b"<?php // small edit\n"
        roll_back(client, auth, job)
        server.files[f"{ROOT}/lib/cart.php"] = b"<?php // weeks of work\n"
        server.calls.clear()
        after = roll_back(client, auth, job, replace_edited=True)
        assert after["state"] == "succeeded" and after["report"]["rollback"]["edited"] == ["lib/cart.php"]
        assert server.changes() == [] and server.files[f"{ROOT}/lib/cart.php"] == b"<?php // weeks of work\n"
        assert roll_back(client, auth, job, replace_edited=True)["state"] == "rolled_back" and live(server) == LIVE


def test_an_older_cpanel_deletes_through_api_2(app_for, server):
    server.can_delete, server.can_unlink = False, True
    with app_for(server) as client:
        auth, job = promoted(client, server)
        server.files[f"{ROOT}/lib/mine.php"] = b"<?php // the owner's\n"
        after = roll_back(client, auth, job)
        assert after["state"] == "rolled_back" and live(server) == {**LIVE, "lib/mine.php": b"<?php // the owner's\n"}
        assert after["report"]["rollback"]["left"] == [] and "notes" not in after["report"]
        asked = {q["sourcefiles"].rpartition("/")[2] for n, q in server.calls if n == "fileop"}
        assert "added.php" in asked and all(n == "added.php" or n.startswith("patchwarden-") for n in asked)


@pytest.mark.parametrize("name", ["a,b.php", "a%2Cb.php", "a&amp;b.php"])
def test_api_2_gets_no_name_that_could_mean_another_file(server, name):
    server.can_delete, server.can_unlink = False, True
    server.files[f"{ROOT}/{name}"] = b"x"
    assert run(cp()._remove(ROOT, name)) is False
    assert server.files[f"{ROOT}/{name}"] == b"" and not any(n == "fileop" for n, _ in server.calls)


def test_every_file_that_stays_behind_is_named(app_for, server):
    server.can_delete = False
    added = {f"new/{n:02}.php": b"<?php\n" for n in range(30)}
    add_staging(server, **added)
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = promote(client, auth, stage(client, auth, plan(client, auth, site_id)))
        assert mig["state"] == "promoted"
        text = str(mig) + str(client.get(f"/api/patches/{mig['patch_job_id']}", headers=auth).json())
        pages = [p.rpartition("/")[2] for p in server.files if "/patchwarden-" in p]
        assert len(pages) >= 3 and all(p in text for p in pages)
        after = roll_back(client, auth, f"/api/patches/{mig['patch_job_id']}")
        assert after["state"] == "rolled_back" and after["report"]["rollback"]["left"] == sorted(added)
        login(client)
        page = client.get(after["report_url"]).text
        assert "Still there, but empty (30)" in page and page.count("new/29.php") >= 2


# --- saying the real reason -----------------------------------------------------------------------

def test_a_refusal_before_the_backup_is_not_called_a_failed_backup(app_for, server):
    add_staging(server, **NEW)
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        mig = stage(client, auth, plan(client, auth, site_id))
        server.vhosts["blog.test"] = {"root": "/home/owner/blog", "package": "ea-php81", "follows": "example.com"}
        mig = promote(client, auth, mig)
        message = mig["promotion"]["message"]
        assert "blog.test" in message and "Nothing was changed" in message and "backup failed" not in message
        login(client)
        assert "blog.test" in client.get(mig["report_url"]).text and server.backups == []


@pytest.mark.parametrize("old", [{"state": "timeout", "stateSource": "marker"},
                                 {"state": "complete", "stateSource": "hook"}])
def test_an_old_backup_marker_is_not_about_the_new_backup(server, monkeypatch, old):
    looks = []

    def progress(q):  # the same old run, although its other fields go on changing
        looks.append(1)
        return {**old, "startedAtEpoch": 1000, "elapsedSeconds": len(looks)}

    monkeypatch.setattr(server, "_BackupInfo_progress", progress, raising=False)
    check = run(cp().verify_restore(run(cp().create_backup()).archive))
    assert check.ok and "cannot confirm" in check.detail


def test_a_backup_start_without_an_answer_may_have_left_a_file(app_for, server, monkeypatch):
    def handle(request):
        answer = server.handle(request)
        if request.url.path.endswith("fullbackup_to_homedir"):
            raise httpx.ReadTimeout("no answer")
        return answer

    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(handle))
    add_staging(server, **NEW)
    with app_for(server) as client:
        auth, site_id = cpanel_site(client)
        message = promote(client, auth, stage(client, auth, plan(client, auth, site_id)))["promotion"]["message"]
        assert "The backup failed" in message and "may have been left in the account's home folder" in message


def test_the_connect_page_says_that_nobody_tried_it_on_a_real_server(app_for, server):
    with app_for(server) as client:
        _auth, site_id = cpanel_site(client)
        login(client)
        page = client.get(f"/dashboard/sites/{site_id}/connect").text
        assert "not been tried on a real server yet" in page and "test account first" in page


@pytest.mark.parametrize("path,code,outside", [
    ("lib/a.php", "require dirname(__DIR__) . '/x.php';", False),
    ("lib/a.php", "require dirname(__DIR__, 2) . '/x.php';", True),
    ("lib/b/a.php", "require dirname(__DIR__, 2) . '/x.php';", False),
    ("a.php", "require dirname(__FILE__) . '/x.php';", False),
    ("a.php", "require dirname(__FILE__, 2) . '/x.php';", True),
    ("lib/a.php", "require dirname(dirname(__DIR__)) . '/x';", True),
    ("lib/a.php", "require dirname(__DIR__) . '/../x.php';", True),
    ("lib/a.php", "require __DIR__ . '/..' . '/x.php';", False),
    ("a.php", "require find(__DIR__, 3);", False)])
def test_levels_above_the_site_are_counted_from_the_file(path, code, outside):
    assert scan_files({path: f"<?php {code}\n"}, "8.1", "8.4")["code_outside"] is outside
