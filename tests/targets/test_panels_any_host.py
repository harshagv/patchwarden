"""The cPanel and Plesk connections on all kinds of accounts, and with trouble at every step.

The rule behind most of these tests: production is either fully changed or fully as it was, the report says which, and
nothing changes without an approval. A test that fails here shows a real problem in the product.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import logging
import ssl
import time
import zipfile
from datetime import datetime, timedelta, timezone

import httpcore
import httpx
import pytest
from fastapi.testclient import TestClient

from patchwarden.app import create_app
from patchwarden.fakes import SimulatedCrash
from patchwarden.jobs import JobQueue, make_handlers
from patchwarden.migration import service as migrations
from patchwarden.migration.scanner import scan_files
from patchwarden.models import (
    AccessMethod,
    Alert,
    AuditLog,
    Credential,
    CredentialKind,
    Job,
    Migration,
    MigrationState,
    PatchJob,
    PatchState,
    Scan,
    Site,
    User,
)
from patchwarden.patch import cpanel, panel
from patchwarden.patch import service as patches
from patchwarden.patch.adapters import AdapterError, BackupData
from patchwarden.patch.cpanel import CpanelAdapter
from patchwarden.patch.plesk import PleskAdapter
from patchwarden.scanner.service import Scanner

from ..roadmap.test_phaseB_funnel import csrf, login
from ..support.panels import PUBLIC_IP, folder_files, resolver
from ..support.panels_extra import FAULTS, PROBE, TOKEN, StrictCpanel, StrictPlesk, everything_stored

HOME = "/home/owner"
ROOT = f"{HOME}/public_html"
STAGING = f"{HOME}/staging"
LIVE = {
    "index.php": b"<?php require 'lib/cart.php';\n",
    "lib/cart.php": b"<?php\nfunction cart() { return []; }\n",
    "lib/latin.php": b"<?php echo 'caf\xe9 \x80';\n",
    "logo.png": b"\x89PNG",
}
CHANGES = {"lib/cart.php": b"<?php\nfunction cart() { return [1]; }\n", "lib/added.php": b"<?php // new\n",
           "extra/deep.php": b"<?php // new folder\n"}
NEW = {**LIVE, **CHANGES}
LOGIN = {"email": "owner@example.com", "password": "correct horse battery"}


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(panel, "RESOLVER", resolver)
    monkeypatch.setattr(panel, "RETRY_AFTER", 0)
    monkeypatch.setattr(cpanel, "BACKUP_POLL", 0)
    monkeypatch.setattr(cpanel, "BACKUP_SECONDS", 0.2)
    monkeypatch.setattr(cpanel, "PHP_POLL", 0)
    monkeypatch.setattr(cpanel, "PHP_SECONDS", 0.02)


@pytest.fixture
def server(monkeypatch):
    s = StrictCpanel(vhosts={"example.com": {"root": ROOT, "package": "ea-php81"}}, files=folder_files(ROOT, LIVE))
    monkeypatch.setattr(panel, "TRANSPORT", s.transport)
    return s


@pytest.fixture
def plesk(monkeypatch):
    s = StrictPlesk()
    monkeypatch.setattr(panel, "TRANSPORT", s.transport)
    return s


def cp(domain="example.com", url="https://cp.host.test:2083") -> CpanelAdapter:
    return CpanelAdapter(domain, TOKEN, panel_url=url, panel_user="owner")


def pl(domain="example.com") -> PleskAdapter:
    return PleskAdapter(domain, TOKEN, panel_url="https://plesk.host.test:8443")


def run(coro):
    return asyncio.run(coro)


def refused(coro) -> AdapterError:
    with pytest.raises(AdapterError) as e:
        run(coro)
    assert TOKEN not in e.value.message
    return e.value


def add_staging(server: StrictCpanel, files=None, *, root=STAGING, name="staging.example.com", package="ea-php81") -> None:
    server.vhosts[name] = {"root": root, "package": package}
    server.add(root, NEW if files is None else files)


class Rig:
    """One owner, one site and one panel credential in a running app."""

    def __init__(self, client: TestClient, server, *, domain="example.com", platform="custom", connect=True):
        self.client, self.server, self.domain, self.signed_in = client, server, domain, False
        self.auth = self.user(LOGIN["email"])
        r = client.post("/api/sites", json={"domain": domain, "platform": platform}, headers=self.auth)
        assert r.status_code == 201, r.text
        self.site_id = r.json()["id"]
        if connect:
            self.cpanel() if isinstance(server, StrictCpanel) else self.plesk()

    def user(self, email: str) -> dict:
        login = {**LOGIN, "email": email}
        self.client.post("/api/auth/register", json=login)
        return {"Authorization": f"Bearer {self.client.post('/api/auth/login', json=login).json()['access_token']}"}

    def post(self, path: str, *, auth=None, **json_body) -> httpx.Response:
        return self.client.post(path, json=json_body or None, headers=auth or self.auth)

    def get(self, path: str, *, auth=None) -> httpx.Response:
        return self.client.get(path, headers=auth or self.auth)

    def cpanel(self) -> int:
        r = self.post(f"/api/sites/{self.site_id}/credentials", kind="cpanel_token", value=TOKEN,
                      panel_url="https://cp.host.test:2083", panel_user="owner")
        assert r.status_code == 201, r.text
        return r.json()["id"]

    def plesk(self) -> int:
        r = self.post(f"/api/sites/{self.site_id}/credentials", kind="plesk_token", value=TOKEN,
                      panel_url="https://plesk.host.test:8443")
        assert r.status_code == 201, r.text
        return r.json()["id"]

    def page(self, url: str) -> str:
        """A dashboard page, as the owner sees it."""
        if not self.signed_in:
            login(self.client)
            self.signed_in = True
        r = self.client.get(url)
        assert r.status_code == 200, r.text
        return r.text

    # migration
    def plan(self, **extra) -> dict:
        r = self.post("/api/migrations", site_id=self.site_id, **extra)
        assert r.status_code == 201, r.text
        self.mig_id = r.json()["id"]
        return r.json()

    def mig(self) -> dict:
        return self.get(f"/api/migrations/{self.mig_id}").json()

    def stage(self) -> dict:
        assert self.post(f"/api/migrations/{self.mig_id}/staging").status_code == 202
        return self.mig()

    def staged(self) -> dict:
        self.plan()
        mig = self.stage()
        assert mig["state"] == "staging_passed", mig["staging_report"]
        return mig

    def promote(self) -> dict:
        assert self.post(f"/api/migrations/{self.mig_id}/signoff").status_code == 200
        r = self.post(f"/api/migrations/{self.mig_id}/promote")
        assert r.status_code == 202, r.text
        return self.mig()

    def job(self, job_id=None) -> dict:
        return self.get(f"/api/patches/{job_id or self.mig()['patch_job_id']}").json()

    def rollback(self, job_id=None, **body) -> dict:
        job_id = job_id or self.mig()["patch_job_id"]
        r = self.post(f"/api/patches/{job_id}/rollback", **body)
        assert r.status_code == 202, r.text
        return self.job(job_id)

    def patch(self) -> dict:
        r = self.post("/api/patches", site_id=self.site_id)
        assert r.status_code == 201, r.text
        assert self.post(f"/api/patches/{r.json()['id']}/approve").status_code == 202
        return self.job(r.json()["id"])

    # jobs run by hand, so that Patchwarden can "die" in the middle
    def queue_promotion(self) -> int:
        """Sign off (again) and queue the promotion."""
        with self.client.app.state.sessionmaker() as db:
            mig, owner = db.get(Migration, self.mig_id), db.query(User).filter_by(email=LOGIN["email"]).one()
            mig.state, mig.signed_off_by, mig.signed_off_at = MigrationState.signed_off, owner.id, datetime.now(timezone.utc)
            db.commit()
            job = migrations.start_promotion(db, mig, owner)
            self.job_id = job.id
            return self.client.app.state.jobs.enqueue(db, "promotion", mig.id, owner.id).id

    def again(self, sweep: Sweep, **report) -> None:
        """The site and the job as they were before the owner asked for the rollback."""
        sweep.reset()
        with self.client.app.state.sessionmaker() as db:
            job = db.get(PatchJob, self.job_id)
            job.state, job.report = PatchState.succeeded, {**{k: v for k, v in job.report.items() if k != "rollback"}, **report}
            db.commit()

    def queue_patch(self, job_id: int, kind="patch", **options) -> int:
        self.job_id = job_id
        with self.client.app.state.sessionmaker() as db:
            job, owner = db.get(PatchJob, job_id), db.query(User).filter_by(email=LOGIN["email"]).one()
            (patches.approve if kind == "patch" else patches.request_rollback)(db, job, owner, **options)
            return self.client.app.state.jobs.enqueue(db, kind, job_id, owner.id).id

    def work(self, queued: int) -> None:
        """Run a job. After a "crash", a new worker takes over when the old one's lease has run out."""
        try:
            run(self.client.app.state.jobs.run_one(queued))
        except SimulatedCrash:
            self.server.faults.off()
            later = JobQueue(self.client.app.state.sessionmaker, make_handlers(self.client.app.state), worker_id="after",
                             clock=lambda: datetime.now(timezone.utc) + timedelta(minutes=5))
            run(later.run_pending())
        self.server.faults.off()


@pytest.fixture
def rig(settings, world, notifier):
    clients = []

    def make(server, **options) -> Rig:
        scanner = Scanner(settings, demo_world=world, site_transport=server.transport, resolver=resolver)
        client = TestClient(create_app(settings, scanner=scanner, demo_world=world, notifier=notifier, sources=[]))
        client.__enter__()
        clients.append(client)
        return Rig(client, server, **options)

    yield make
    for client in clients:
        client.__exit__(None, None, None)


def live_code(server, *, root=ROOT, probes=False) -> dict[str, bytes]:
    return {p[len(root) + 1:]: b for p, b in server.files.items()
            if p.startswith(root + "/") and (probes or not PROBE.search(p))}


def production(server) -> tuple[dict, str]:
    return live_code(server), server.vhosts["example.com"]["package"]


# --- the documented shapes of cPanel's answers ---------------------------------------------------

@pytest.mark.parametrize("as_object", [False, True])
def test_code_is_read_and_written_with_both_shapes_of_a_folder_list(server, as_object):
    server.as_object = as_object
    code = run(cp().read_code())
    assert set(code) == {"index.php", "lib/cart.php", "lib/latin.php"}
    run(cp().write_files({**code, "new/deep/a.php": "<?php\n"}))
    assert live_code(server) == {**LIVE, "new/deep/a.php": b"<?php\n"}
    modes = {q["name"]: q["permissions"] for n, q in server.calls if n == "upload_files"}
    assert modes["cart.php"] == "0640"  # cPanel gives nicemode as the number 640


def test_numbers_as_strings_and_empty_fields_are_understood(server):
    def odd(data):
        return [{**e, "size": str(e["size"]), "nicemode": str(e["nicemode"]), "mtime": None} for e in data] or None

    server.folders.add(f"{ROOT}/empty")
    server.change_answer = {"list_files": odd, "php_get_vhost_versions": lambda d: [
        {**v, "main_domain": "1", "php_fpm": None, "php_fpm_pool_parms": None, "documentroot": v["documentroot"] + "/"} for v in d]}
    assert set(run(cp().read_code())) == {"index.php", "lib/cart.php", "lib/latin.php"}
    assert run(cp().php_version()) == "8.1"


@pytest.mark.parametrize("source", [None, {}, [], {"system_default": 1}, [{"system_default": 1}], [{"domain": "example.com"}],
                                    "example.com", {"domain": None}])
def test_every_way_to_say_where_the_version_comes_from(server, source):
    server.vhosts["blog.test"] = {"root": f"{HOME}/blog", "package": "ea-php81"}
    server.change_answer = {"php_get_vhost_versions": lambda d: [
        {**v, "phpversion_source": source if v["vhost"] == "example.com" else {"domain": "blog.test"}} for v in d]}
    run(cp().set_php_version("8.4"))
    assert server.vhosts["example.com"]["package"] == "ea-php84" and server.vhosts["blog.test"]["package"] == "ea-php81"


def test_a_site_that_follows_another_one_is_found_in_the_documented_list_form(server):
    server.vhosts["blog.test"] = {"root": f"{HOME}/blog", "package": "ea-php81"}
    server.change_answer = {"php_get_vhost_versions": lambda d: [{**v, "phpversion_source": [{"domain": "example.com"}]} for v in d]}
    assert refused(cp().set_php_version("8.4")).code == "other_sites_follow"
    run(cp("blog.test").set_php_version("8.4"))  # nothing follows this one
    assert server.vhosts["example.com"]["package"] == "ea-php81"


ODD = [None, [], {}, "text", 5, [None], [5], ["x"], [[]], [{}], {"versions": 5}, {"versions": None}, {"versions": [None, 5]},
       {"dirs": 5}, {"files": [None]}, {"dirs": {}}, {"content": 5}, {"content": None}, {"content": ["x"]}, [{"name": 5}],
       [{"vhost": "example.com"}], [{"vhost": "example.com", "documentroot": 5, "homedir": None, "version": 5}],
       [{"file": 5, "type": "file"}], [{"file": "a.php", "type": "file", "size": None}],
       [{"file": "a.php", "type": "file", "size": "4 KB"}], [{"file": "a.php", "type": "file", "size": -1}],
       [{"name": "backup-1.tar.gz", "sizeBytes": "5 MB", "status": "ready"}], [{"name": "backup-1.tar.gz", "sizeBytes": None}]]


@pytest.mark.parametrize("function", ["php_get_vhost_versions", "php_get_installed_versions", "list_files", "get_file_content",
                                      "backups"])
def test_odd_answers_never_become_a_program_error(server, function, monkeypatch):
    """Whatever a panel answers, the owner gets a message we wrote, and nothing on the site changes."""
    monkeypatch.setattr(cpanel, "BACKUP_SECONDS", 0.01)
    crashed = []
    before = production(server)
    for odd in ODD:
        server.change_answer = {function: lambda _d, odd=odd: odd}
        if function == "backups":
            server._BackupInfo_list = lambda _q, odd=odd: odd
        for what in ("php_version", "available_versions", "read_code", "create_backup"):
            args = (["index.php"],) if what == "create_backup" else ()
            try:
                run(getattr(cp(), what)(*args))
            except AdapterError:
                pass
            except Exception as exc:  # noqa: BLE001 - that is what we look for
                crashed.append(f"{what} with {odd!r}: {type(exc).__name__}")
    assert production(server) == before
    assert not crashed, "\n".join(crashed)


def test_an_odd_answer_gives_the_owner_a_message_not_a_server_error(rig, server):
    server.change_answer = {"list_files": lambda d: [None, *d]}
    r = rig(server)
    r.client = TestClient(r.client.app, raise_server_exceptions=False)
    answer = r.post("/api/migrations", site_id=r.site_id)
    assert answer.status_code in (201, 502), answer.text


# --- account layouts -----------------------------------------------------------------------------

LAYOUTS = {
    "addon domain in the main site's folder": ("blog.test", f"{ROOT}/blog.test", "staging.blog.test", f"{HOME}/staging.blog.test"),
    "addon domain in its own folder": ("blog.test", f"{HOME}/blog.test", "staging.blog.test", f"{HOME}/blog.test/staging"),
    "subdomain": ("shop.example.com", f"{ROOT}/shop", "staging.shop.example.com", f"{HOME}/staging-shop"),
    "nested folders": ("app.test", f"{HOME}/sites/app/web/public", "staging.app.test", f"{HOME}/sites/app-staging/web/public"),
    "international name": ("xn--bcher-kva.de", f"{HOME}/b\u00fccher", "staging.xn--bcher-kva.de", f"{HOME}/b\u00fccher-staging"),
    "www": ("www.blog.test", f"{HOME}/blog", "staging.blog.test", f"{HOME}/blog/staging"),
}


@pytest.mark.parametrize("name", LAYOUTS)
def test_a_migration_touches_only_its_own_site(rig, server, name):
    domain, root, staging, staging_root = LAYOUTS[name]
    vhost = domain.removeprefix("www.")
    server.vhosts[vhost] = {"root": root, "package": "ea-php74"}
    server.add(root, LIVE)
    add_staging(server, name=staging, root=staging_root)
    others = {p: b for p, b in server.files.items() if not p.startswith((root + "/", staging_root + "/"))}
    if domain.startswith("www."):
        server.vhosts[domain] = server.vhosts[vhost]  # the website answers under both names, the panel lists one
        server.change_answer = {"php_get_vhost_versions": lambda d: [v for v in d if v["vhost"] != domain]}
    r = rig(server, domain="b\u00fccher.de" if "xn--" in domain else domain)
    r.staged()
    assert r.promote()["state"] == "promoted", r.mig()["promotion"]

    def now():
        inner = staging_root + "/" if staging_root.startswith(root) else "\0"
        return {p[len(root) + 1:]: b for p, b in server.files.items() if p.startswith(root + "/") and not p.startswith(inner)}

    assert now() == NEW and server.vhosts[vhost]["package"] == "ea-php84"
    assert r.rollback()["state"] == "rolled_back"
    assert now() == LIVE and server.vhosts[vhost]["package"] == "ea-php74"
    assert {p: b for p, b in server.files.items() if not p.startswith((root + "/", staging_root + "/"))} == others
    assert server.vhosts["example.com"]["package"] == "ea-php81"


def test_a_staging_copy_of_the_whole_folder_does_not_overwrite_the_other_sites_in_it(rig, server):
    """public_html/blog.test is another live site. The staging copy of public_html has an old copy of it."""
    server.vhosts["blog.test"] = {"root": f"{ROOT}/blog.test", "package": "ea-php81"}
    server.add(f"{ROOT}/blog.test", {"post.php": b"<?php // today's version\n"})
    add_staging(server, {**NEW, "blog.test/post.php": b"<?php // last month's copy\n", "blog.test/old.php": b"<?php\n"})
    r = rig(server)
    r.staged()
    r.promote()
    assert live_code(server, root=f"{ROOT}/blog.test") == {"post.php": b"<?php // today's version\n"}


def test_the_page_names_the_staging_site_that_is_looked_for(rig, server):
    """For www.example.com, Patchwarden looks for staging.example.com."""
    r = rig(server, domain="www.example.com")
    r.client.post("/dashboard/login", data=LOGIN)
    page = r.client.get(f"/dashboard/sites/{r.site_id}/connect").text
    r.plan()
    message = r.stage()["staging_report"]["message"]
    assert "staging.example.com" in message
    assert "staging.example.com" in page and "staging.www.example.com" not in page


def test_staging_above_or_equal_to_the_live_folder_is_refused(server):
    server.vhosts["example.com"]["root"] = f"{ROOT}/live"
    for root in (ROOT, f"{ROOT}/live"):
        server.vhosts["staging.example.com"] = {"root": root, "package": "ea-php81"}
        assert refused(cp().open_staging()).code == "staging_not_separate"


def test_an_empty_site_and_an_empty_staging_copy(rig, server):
    server.files.clear()
    add_staging(server, {})
    r = rig(server)
    assert r.plan()["breakage"]["errors"] == 0
    assert r.stage()["state"] == "staging_passed", r.mig()["staging_report"]
    assert r.promote()["state"] == "promoted" and server.vhosts["example.com"]["package"] == "ea-php84"
    assert live_code(server, probes=True) == {}


# --- PHP packages --------------------------------------------------------------------------------

def test_the_rollback_puts_the_same_php_package_back(rig, server):
    """CloudLinux: alt-php81 and ea-php81 are different programs with different extensions and settings."""
    server.installed = {"ea-php81": "8.1.34", "alt-php81": "8.1.34", "ea-php84": "8.4.27"}  # no alt-php84
    server.vhosts["example.com"]["package"] = "alt-php81"
    add_staging(server, package="alt-php81")
    r = rig(server)
    r.staged()
    assert r.promote()["state"] == "promoted"
    assert r.rollback()["state"] == "rolled_back"
    assert server.vhosts["example.com"]["package"] == "alt-php81"


def test_a_failed_promotion_puts_the_same_php_package_back(rig, server):
    server.installed = {"ea-php81": "8.1.34", "alt-php81": "8.1.34", "ea-php84": "8.4.27"}
    server.vhosts["example.com"]["package"] = "alt-php81"
    add_staging(server, package="alt-php81")
    r = rig(server)
    r.staged()
    server.broken_on = {"ea-php84"}
    assert r.promote()["state"] == "promotion_failed"
    assert server.vhosts["example.com"]["package"] == "alt-php81"


def test_a_site_that_really_runs_another_line_is_not_reported_as_updated(rig, server):
    """The panel says 8.4, but a handler line in .htaccess (or CloudLinux's selector) keeps the pages on 8.3."""
    add_staging(server)
    r = rig(server)
    r.staged()
    server.web_php["example.com"] = "8.3.36"
    mig = r.promote()
    assert mig["state"] == "promotion_failed", mig["promotion"]
    assert production(server) == (LIVE, "ea-php81")


def test_custom_and_odd_package_names(server):
    server.installed |= {"ea-php": "1", "php-custom": "1", "alt-php84": "8.4.27"}
    assert run(cp().available_versions()) == ["7.4", "8.1", "8.4"]
    for package in ("inherit", "php-custom", ""):
        server.vhosts["example.com"]["package"] = package
        assert refused(cp().php_version()).code == "version_unreadable"
        assert server.changes() == []


# --- code trees ----------------------------------------------------------------------------------

BREAKS_ON_8 = b"<?php\n$f = create_function('$a', 'return $a;');\nwhile (list($k, $v) = each($rows)) { echo $k; }\n"


def test_wordpress_keeps_its_own_settings_and_uploads(rig, server):
    wp = {"index.php": b"<?php\n", "wp-config.php": b"<?php define('DB_NAME', 'live'); define('DB_PASSWORD', 'x');\n",
          "wp-includes/version.php": b"<?php $wp_version = '6.6.2';\n", "wp-content/plugins/shop/shop.php": b"<?php // 1\n",
          "wp-content/cache/page.php": b"<?php // cached\n", "wp-login.php": b"<?php\n", ".htaccess": b"# live\n",
          "wp-content/uploads/a.jpg": b"\xff\xd8"}
    server.files.clear()
    server.add(ROOT, wp)
    copy = {**wp, "wp-config.php": wp["wp-config.php"].replace(b"live", b"copy"), ".htaccess": b"# staging\n",
            "wp-content/plugins/shop/shop.php": b"<?php // 2\n", "wp-content/cache/page.php": b"<?php // other\n"}
    add_staging(server, copy)
    r = rig(server)
    assert r.staged()["staging_report"]["held_back"] == ["wp-config.php"]
    mig = r.promote()
    assert mig["state"] == "promoted" and mig["promotion"]["files"] == ["wp-content/plugins/shop/shop.php"]
    assert live_code(server) == {**wp, "wp-content/plugins/shop/shop.php": b"<?php // 2\n"}


def test_code_outside_the_web_folder_is_not_passed_over_in_silence(rig, server):
    """Laravel, Symfony: the site's folder is app/public, and nearly all code is next to it."""
    app = f"{HOME}/shop"
    server.vhosts["example.com"]["root"] = f"{app}/public"
    server.files.clear()
    server.add(app, {"public/index.php": b"<?php require __DIR__.'/../vendor/autoload.php';\n", "app/Models/Order.php": BREAKS_ON_8,
                     "artisan": b"#!/usr/bin/env php\n", "composer.json": b"{}"})
    breakage = rig(server).plan()
    said = json.dumps(breakage).lower()
    assert breakage["breakage"]["errors"] > 0 or breakage["breakage"]["not_checked"] or "outside" in said


def test_breaking_code_in_latin1_files_is_found_and_fixed_without_damage(rig, server):
    old = b"<?php\n// pr\xe9vu\n$f = $text{0};\n"
    server.files.clear()
    server.add(ROOT, {"index.php": b"<?php\n", "lib/old.php": old})
    add_staging(server, {"index.php": b"<?php\n", "lib/old.php": old})
    r = rig(server)
    server.vhosts["example.com"]["package"] = server.vhosts["staging.example.com"]["package"] = "ea-php74"
    assert r.plan()["breakage"]["errors"] > 0
    mig = r.stage()
    assert mig["state"] == "staging_passed", mig["staging_report"]
    assert server.files[f"{STAGING}/lib/old.php"] == old.replace(b"{0}", b"[0]")
    assert server.files[f"{ROOT}/lib/old.php"] == old
    r.promote()
    assert server.files[f"{ROOT}/lib/old.php"] == old.replace(b"{0}", b"[0]")


def test_many_files_and_folders(server):
    files = {f"d{i % 60}/e{i % 7}/f{i}.php": b"<?php // %d\n" % i for i in range(1500)}
    server.add(ROOT, files)
    code = run(cp().read_code())
    assert len(code) == 1503 and {p: t.encode() for p, t in code.items() if p in files} == files
    assert all(q.headers["host"] == "cp.host.test:2083" for q in server.requests)


NAMES = ["with space.php", "ünïcode €.php", "a#b.php", "a&b=c.php", "100%.php", "%41.php", "a+b.php", "it's.php", "a?b.php",
         "a;b.php", "`x`.php", "[a](b){c}.php", "~$tmp.php", "-rf.php", "日本語/ファイル.php", "e\u0301.php", "a:b@c.php", "a,b.php"]


def test_unusual_file_names_come_and_go_unchanged(server):
    server.files.clear()
    server.add(ROOT, {n: f"<?php // {n}\n".encode() for n in NAMES})
    code = run(cp().read_code())
    assert set(code) == set(NAMES)
    adapter = cp()
    backup = run(adapter.create_backup([*NAMES, "new & new.php"]))
    before = live_code(server)
    run(adapter.write_files({**{n: t + "// 2\n" for n, t in code.items()}, "new & new.php": "<?php\n"}))
    assert live_code(server) == {**{n: b + b"// 2\n" for n, b in before.items()}, "new & new.php": b"<?php\n"}
    run(adapter.restore_backup(backup.archive))
    assert live_code(server) == before


def test_a_double_quote_in_a_file_name(server):
    """A promotion that cannot write such a file has to find out before it changes anything, or write it correctly."""
    name = 'say "hi".php'
    server.add(ROOT, {name: b"<?php // 1\n"})
    adapter = cp()
    try:
        run(adapter.create_backup([name]))
        run(adapter.write_files({name: "<?php // 2\n"}))
    except AdapterError:
        assert live_code(server) == {**LIVE, name: b"<?php // 1\n"}
    else:
        assert live_code(server) == {**LIVE, name: b"<?php // 2\n"}


# --- symbolic links ------------------------------------------------------------------------------

@pytest.mark.parametrize("link,target,path", [
    ("lib/shared.php", f"{HOME}/shared/shared.php", "lib/shared.php"),
    ("modules", f"{HOME}/shared/modules", "modules/pay.php"),
])
def test_a_rollback_never_deletes_what_a_symbolic_link_led_to(rig, server, link, target, path):
    """Shared code is often linked into a site. cPanel lists links only when asked, so on production the file looks
    missing; the staging copy has a real file there."""
    real = target if target.endswith(".php") else f"{target}/pay.php"
    server.add(f"{HOME}/shared", {real[len(f"{HOME}/shared/"):]: b"<?php // live, shared\n"})
    server.links[f"{ROOT}/{link}"] = target
    add_staging(server, {**NEW, path: b"<?php // copy\n"})
    r = rig(server)
    r.staged()
    server.broken_on = {"ea-php84"}
    assert r.promote()["state"] == "promotion_failed"
    assert server.files.get(server.real(f"{ROOT}/{path}")) == b"<?php // live, shared\n"
    assert server.files.get(real) == b"<?php // live, shared\n"


# --- while others work on the site ---------------------------------------------------------------

def test_a_file_that_changes_during_a_read_is_never_taken_half(server):
    grown = {"n": 0}

    def grow(function, q):
        if function == "get_file_content" and q["file"] == "cart.php":
            grown["n"] += 1
            server.files[f"{ROOT}/lib/cart.php"] += b"// more\n"

    server.on_call = grow
    assert refused(cp().read_code()).code == "file_unreadable"
    assert grown["n"] and server.changes() == []


def test_a_file_deleted_during_a_read(server):
    def vanish(function, q):
        if function == "get_file_content" and q["file"] == "cart.php":
            server.files.pop(f"{ROOT}/lib/cart.php", None)

    server.on_call = vanish
    refused(cp().read_code())


def test_staging_that_changed_after_the_tests_is_not_promoted(rig, server):
    add_staging(server)
    r = rig(server)
    r.staged()
    server.files[f"{STAGING}/lib/cart.php"] += b"// not tested\n"
    mig = r.promote()
    assert mig["state"] == "staging_failed" and "Nothing was changed" in mig["promotion"]["message"]
    assert production(server) == (LIVE, "ea-php81") and server.backups == []


# --- a slow or flaky panel -----------------------------------------------------------------------

@pytest.mark.parametrize("error", [httpx.ReadTimeout("slow"), httpx.ConnectTimeout("slow"), httpx.ConnectError("refused"),
                                   httpx.RemoteProtocolError("Server disconnected without sending a response."),
                                   httpx.ReadError("reset")])
@pytest.mark.parametrize("kind", ["cpanel", "plesk"])
def test_a_read_survives_two_hiccups_but_not_three(monkeypatch, server, plesk, kind, error):
    s, adapter, expected = (server, cp, "8.1") if kind == "cpanel" else (plesk, pl, "8.4.13")
    left = {"n": 2}

    def flaky(request):
        if left["n"]:
            left["n"] -= 1
            raise error
        return s.handle(request)

    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(flaky))
    assert run(adapter().php_version()) == expected
    left["n"] = 99
    assert refused(adapter().php_version()).code in ("panel_timeout", "panel_unreachable")


def test_a_panel_that_never_answers_is_given_up(monkeypatch):
    async def stuck(_request):
        await asyncio.sleep(30)

    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(stuck))
    monkeypatch.setattr(panel, "TRIES", 1)
    client = panel.PanelClient("cPanel", "https://cp.host.test:2083", {})
    assert refused(client.call("GET", "/execute/x/y", seconds=0.05)).code == "panel_timeout"


# --- trouble at every step of a promotion and of a rollback --------------------------------------

class Sweep:
    """Runs the same change again and again, each time with the trouble one call later."""

    def __init__(self, r: Rig):
        self.r, self.s = r, r.server
        self.keep = (dict(self.s.files), set(self.s.folders), {n: dict(v) for n, v in self.s.vhosts.items()}, list(self.s.backups))
        self.problems: list[str] = []

    def reset(self) -> None:
        files, folders, vhosts, backups = self.keep
        self.s.files, self.s.folders = dict(files), set(folders)
        self.s.vhosts, self.s.backups = {n: dict(v) for n, v in vhosts.items()}, list(backups)

    def check(self, where: str, *, must_be_old=False, old=(LIVE, "ea-php81"), new=(NEW, "ea-php84")) -> None:
        job, now = self.r.job(self.r.job_id), production(self.s)
        state, message = job["state"], job["report"].get("message", "")
        is_old, is_new = now == old, now == new
        if not (is_old or is_new):
            self.problems.append(f"{where}: production is half changed, the job is {state}: {message}")
        elif state == "running" or (state == "succeeded" and not is_new) or (state == "rolled_back" and not is_old) \
                or ("Nothing was changed" in message and not is_old):
            self.problems.append(f"{where}: the job says {state} ({message}), but production is {'old' if is_old else 'new'}")
        elif must_be_old and not is_old:
            self.problems.append(f"{where}: the broken site was left on the new code and PHP: {message}")

    def report(self) -> None:
        text = "\n".join(self.problems)
        assert not self.problems, f"{len(self.problems)} problem(s):\n{text}"


@pytest.mark.parametrize("kind", FAULTS)
def test_trouble_at_every_step_of_a_promotion(rig, server, kind):
    add_staging(server)
    r = rig(server)
    r.staged()
    sweep = Sweep(r)
    server.faults.arm()
    r.work(r.queue_promotion())
    steps = list(server.faults.log)
    sweep.check("without trouble")
    assert r.job(r.job_id)["state"] == "succeeded" and len(steps) > 25
    for at, step in enumerate(steps, 1):
        sweep.reset()
        queued = r.queue_promotion()
        server.faults.arm(kind, at)
        r.work(queued)
        sweep.check(f"{kind} at call {at} ({step})")
    sweep.report()


@pytest.mark.parametrize("kind", FAULTS)
def test_trouble_at_every_step_of_an_automatic_rollback(rig, server, kind):
    """The new PHP breaks the home page, and then one single call of the rollback goes wrong too. Everything a rollback
    does may be done twice, so one hiccup is no reason to leave a broken site behind."""
    add_staging(server)
    r = rig(server)
    r.staged()
    sweep = Sweep(r)
    server.broken_on = {"ea-php84"}
    server.faults.arm()
    r.work(r.queue_promotion())
    steps = list(server.faults.log)
    sweep.check("without trouble")
    switched = steps.index("php_set_vhost_versions") + 1
    for at in range(switched + 1, len(steps) + 1):
        sweep.reset()
        queued = r.queue_promotion()
        server.faults.arm(kind, at)
        r.work(queued)
        sweep.check(f"{kind} at call {at} ({steps[at - 1]})", must_be_old=True)
    sweep.report()


@pytest.mark.parametrize("kind", FAULTS)
def test_trouble_at_every_step_of_a_rollback_the_owner_asked_for(rig, server, kind):
    add_staging(server)
    r = rig(server)
    r.staged()
    r.work(r.queue_promotion())
    assert production(server) == (NEW, "ea-php84")
    sweep = Sweep(r)

    def ready() -> int:
        sweep.reset()
        with r.client.app.state.sessionmaker() as db:
            db.get(PatchJob, r.job_id).state = PatchState.succeeded
            db.commit()
        return r.queue_patch(r.job_id, "rollback")

    queued = ready()
    server.faults.arm()
    r.work(queued)
    steps = list(server.faults.log)
    assert production(server) == (LIVE, "ea-php81")
    for at, step in enumerate(steps, 1):
        queued = ready()
        server.faults.arm(kind, at)
        r.work(queued)
        sweep.check(f"{kind} at call {at} ({step})")
    sweep.report()


def not_started(r: Rig, job: dict, *, state="succeeded") -> None:
    """The owner's rollback could not start: nothing changed, the job is what it was, and the report says so plainly."""
    report = job["report"]
    assert job["state"] == state == report["outcome"], report["message"]
    assert "did not start" in report["message"] and "rollback did not finish" not in report["message"]
    assert report["rollback"]["ok"] is False and report["rollback"]["started"] is False and job["can_roll_back"]
    assert len(report["rollback"]["detail"]) > 30 and report["rollback"]["detail"] in report["message"]
    page = r.page(job["report_url"])
    assert "Not started." in page and f'action="/dashboard/patches/{job["id"]}/rollback"' in page


def test_a_rollback_that_could_not_finish_can_be_asked_for_again(rig, server):
    """The panel was down for an hour. Nothing had started, the report says so, and the owner tries again later."""
    add_staging(server)
    r = rig(server)
    r.staged()
    assert r.promote()["state"] == "promoted"
    job_id = r.mig()["patch_job_id"]
    server.calls.clear()
    server.faults.arm("busy", 1, times=10_000)
    job = r.rollback(job_id)
    server.faults.off()
    not_started(r, job)
    assert server.changes() == [] and production(server) == (NEW, "ea-php84")
    # Now it breaks off halfway: the first file is back, and then the panel is gone.
    broken = []

    def gone(function, _q):
        if broken or function == "delete_file":
            broken.append(function)
            raise ValueError("the system is busy")

    server.on_call = gone
    job = r.rollback(job_id)
    assert job["state"] == "failed" and job["can_roll_back"] and broken
    assert "did not finish" in job["report"]["message"] and "contact your host" in job["report"]["message"]
    assert production(server) not in ((NEW, "ea-php84"), (LIVE, "ea-php81"))
    server.on_call = None
    assert r.rollback(job_id)["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81")


def test_a_failing_promotion_is_reported_honestly_when_nothing_works_any_more(rig, server):
    """The panel fails for good right after the first real file has arrived. The report never says that nothing was
    changed, and when the panel is back, the rollback can still finish."""
    add_staging(server)
    r = rig(server)
    r.staged()
    written = []

    def gone(function, _q):
        if written:
            raise ValueError("the system is busy")

    def upload(q, real=server._Fileman_upload_files):
        answer = real(q)
        if q["dir"].startswith(ROOT) and not PROBE.search(q["name"]):
            written.append(q["name"])
        return answer

    server.on_call, server._Fileman_upload_files = gone, upload
    r.work(r.queue_promotion())
    job = r.job(r.job_id)
    assert written and production(server) not in ((NEW, "ea-php84"), (LIVE, "ea-php81"))
    assert job["state"] == "failed" and job["can_roll_back"] and r.mig()["state"] == "promotion_failed"
    assert "contact your host" in job["report"]["message"] and "did not finish" in job["report"]["message"]
    everything = json.dumps([job["report"], r.mig()["promotion"]]) + r.page(job["report_url"]) + r.page(r.mig()["report_url"])
    assert "Nothing was changed" not in everything
    server.on_call, server._Fileman_upload_files = None, type(server)._Fileman_upload_files.__get__(server)
    assert r.rollback(r.job_id)["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81")


def test_the_report_says_when_added_files_could_not_be_deleted(rig, server):
    """An older cPanel cannot delete files. Then empty ones stay, and "put back" alone would not be true."""
    add_staging(server)
    server.can_delete = False
    r = rig(server)
    r.staged()
    r.promote()
    job = r.rollback()
    assert server.vhosts["example.com"]["package"] == "ea-php81"
    left = {p for p in live_code(server) if p not in LIVE}
    assert all(live_code(server)[p] == b"" for p in left)
    assert not left or "lib/added.php" in json.dumps(job["report"]["rollback"]) + job["report"]["steps"][-1]["detail"]


def test_no_test_page_stays_on_the_site_after_a_crash(rig, server):
    """Patchwarden dies while its test page is on production. The recovery has to take it away."""
    add_staging(server)
    r = rig(server)
    r.staged()
    sweep = Sweep(r)
    server.faults.arm()
    r.work(r.queue_promotion())
    uploads = [i for i, n in enumerate(server.faults.log, 1) if n == "upload_files"]
    sweep.reset()
    queued = r.queue_promotion()
    server.faults.arm("crash after", uploads[len(CHANGES)])  # the first upload after the code
    r.work(queued)
    assert [p for p in server.files if PROBE.search(p)] == []


@pytest.mark.parametrize("how", ["cPanel cannot delete files", "Patchwarden died during the staging run"])
def test_our_own_test_page_is_never_copied_to_production(rig, server, how):
    add_staging(server)
    r = rig(server)
    r.plan()
    if how.startswith("cPanel"):
        server.can_delete = False
    else:
        server.add(STAGING, {"patchwarden-" + "0" * 32 + ".php": b"<?php echo PHP_VERSION;"})
    mig = r.stage()
    assert mig["state"] == "staging_passed", mig["staging_report"]
    mig = r.promote()
    assert not [f for f in mig["promotion"]["files"] if PROBE.search(f)]


# --- days later ----------------------------------------------------------------------------------

def test_a_later_rollback_keeps_what_the_owner_did_elsewhere(rig, server):
    add_staging(server)
    r = rig(server)
    r.staged()
    r.promote()
    server.add(ROOT, {"orders/2026.php": b"<?php // orders\n", "index.php": b"<?php // edited\n"})
    del server.files[f"{ROOT}/lib/added.php"]  # one of ours, already gone
    assert r.rollback()["state"] == "rolled_back"
    assert production(server) == ({**LIVE, "orders/2026.php": b"<?php // orders\n", "index.php": b"<?php // edited\n"}, "ea-php81")


@pytest.mark.parametrize("since", ["the host removed the old PHP", "another site follows this one now"])
def test_a_later_rollback_that_is_not_possible_changes_nothing(rig, server, since):
    """If PHP cannot go back, the old code must not go back alone: it would run on a PHP it was never made for."""
    add_staging(server)
    r = rig(server)
    r.staged()
    r.promote()
    if since.startswith("the host"):
        del server.installed["ea-php81"]
    else:
        server.vhosts["blog.test"] = {"root": f"{HOME}/blog", "package": "ea-php84", "follows": "example.com"}
    server.calls.clear()
    job = r.rollback()
    state = job["state"]
    if since.startswith("the host"):
        not_started(r, job)
        assert production(server) == (NEW, "ea-php84") and server.changes() == []
        assert "8.1" in job["report"]["rollback"]["detail"] and "no longer installed" in job["report"]["message"]
        server.installed["ea-php81"] = "8.1.34"  # the host puts it back
        assert r.rollback()["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81")
    else:  # refusing and doing all of it are both fine
        assert production(server) == ((LIVE, "ea-php81") if state == "rolled_back" else (NEW, "ea-php84"))


def test_a_second_migration_and_both_rollbacks(rig, server):
    add_staging(server)
    server.installed["ea-php83"] = "8.3.36"
    r = rig(server)
    server.vhosts["example.com"]["package"] = server.vhosts["staging.example.com"]["package"] = "ea-php74"
    r.staged()
    assert r.promote()["state"] == "promoted"
    first = r.mig()["patch_job_id"]
    assert r.rollback(first)["state"] == "rolled_back" and production(server) == (LIVE, "ea-php74")
    server.vhosts["staging.example.com"]["package"] = "ea-php74"
    r.staged()
    assert r.promote()["state"] == "promoted"
    second = r.mig()["patch_job_id"]
    assert second != first and production(server) == (NEW, "ea-php84")
    assert r.post(f"/api/patches/{first}/rollback").status_code == 409  # already rolled back
    assert r.rollback(second)["state"] == "rolled_back" and production(server) == (LIVE, "ea-php74")
    assert len(server.backups) == 2


# --- the repeated rollback, and calls that take effect late --------------------------------------

DELAYS = (1, 3, 7, 12, 18, 26, 36, 46)  # calls between a call that got no answer and its effect
PAIRS = (1, 5)  # calls between one fault and the next


class Looks:
    """When the rollback looked at the site for the last time. What happens after that, nobody can notice."""

    def __init__(self, monkeypatch, server):
        self.last, self.server, real = 0, server, CpanelAdapter._is_back

        async def look(adapter, state):
            self.last = server.faults.now
            return await real(adapter, state)

        monkeypatch.setattr(CpanelAdapter, "_is_back", look)

    def noticed(self) -> bool:
        return all(at <= self.last for at in self.server.faults.landed)


@pytest.mark.parametrize("kind", ["late", "late crash"])
def test_a_call_that_takes_effect_later_never_survives_the_rollback(rig, server, monkeypatch, kind):
    """The panel does not answer a change, Patchwarden rolls back, and the change arrives in the middle of that."""
    add_staging(server)
    r = rig(server)
    r.staged()
    looks, sweep = Looks(monkeypatch, server), Sweep(r)
    server.faults.arm()
    r.work(r.queue_promotion())
    steps = server.faults.log[:]
    begun = len(steps) - steps[::-1].index("fullbackup_to_homedir")
    spots = [i for i, step in enumerate(steps, 1) if i > begun and step in server.CHANGES]
    assert len(spots) >= 6 and "php_set_vhost_versions" in steps[begun:]
    landed = 0
    for at in spots:
        for delay in DELAYS:
            sweep.reset()
            looks.last = 0
            queued = r.queue_promotion()
            server.faults.arm(kind, at, delay=delay)
            r.work(queued)
            if server.faults.landed and looks.noticed():
                landed += 1
                # A late call of the test page's own changes nothing on the site, so such a run may succeed.
                sweep.check(f"{kind} at call {at} ({steps[at - 1]}), {delay} calls later")
    assert landed > 20
    sweep.report()


@pytest.mark.parametrize("kind", ["late", "late crash"])
def test_a_rollback_call_that_takes_effect_later(rig, server, monkeypatch, kind):
    """The same for the calls of the rollback itself: whatever arrives late is part of the old state."""
    add_staging(server)
    r = rig(server)
    r.staged()
    r.work(r.queue_promotion())
    sweep = Sweep(r)
    looks = Looks(monkeypatch, server)
    server.faults.arm()
    r.work(r.queue_patch(r.job_id, "rollback"))
    steps = server.faults.log[:]
    for at in [i for i, step in enumerate(steps, 1) if step in server.CHANGES]:
        for delay in DELAYS[::3]:
            r.again(sweep)
            queued = r.queue_patch(r.job_id, "rollback")
            server.faults.arm(kind, at, delay=delay)
            r.work(queued)
            if server.faults.landed and looks.noticed():
                sweep.check(f"{kind} at call {at} ({steps[at - 1]}), {delay} calls later", must_be_old=True)
    sweep.report()


@pytest.mark.parametrize("second", ["crash", "crash after", "refused"])
@pytest.mark.parametrize("first", ["refused", "lost"])
def test_a_second_fault_while_the_rollback_is_repeated(rig, server, first, second):
    add_staging(server)
    r = rig(server)
    r.staged()
    r.work(r.queue_promotion())
    sweep = Sweep(r)
    server.faults.arm()
    r.work(r.queue_patch(r.job_id, "rollback"))
    steps = server.faults.log[:]
    for at in [i for i, step in enumerate(steps, 1) if step in server.CHANGES]:
        for more in PAIRS:
            r.again(sweep)
            queued = r.queue_patch(r.job_id, "rollback")
            server.faults.arm(first, at, also={at + more: second})
            r.work(queued)
            # A file that cPanel refuses to delete twice is emptied, and then the report has to name it.
            for name in [n for n, data in live_code(server).items() if not data and n in r.job()["report"]["message"]]:
                del server.files[f"{ROOT}/{name}"]
            sweep.check(f"{first} at call {at} ({steps[at - 1]}), {second} {more} calls later", must_be_old=True)
    sweep.report()


def test_dying_three_times_in_one_rollback(rig, server):
    """Each time, the next worker takes over. The queue gives up at some point, and then the owner can ask again."""
    add_staging(server)
    r = rig(server)
    r.staged()
    r.promote()
    queued = r.queue_patch(r.mig()["patch_job_id"], "rollback")
    state, died = r.client.app.state, 0
    for n in range(1, 9):
        worker = JobQueue(state.sessionmaker, make_handlers(state), worker_id=f"w{n}",
                          clock=lambda n=n: datetime.now(timezone.utc) + timedelta(minutes=5 * n))
        server.faults.arm("crash after", 12)
        try:
            run(worker.run_one(queued))
        except SimulatedCrash:
            died += 1
        server.faults.off()
    job = r.job()
    assert died >= 2 and job["state"] == "failed" and job["can_roll_back"], job["report"]["message"]
    assert "Nothing was changed" not in job["report"]["message"]
    assert r.rollback()["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81")


def test_a_plesk_switch_that_takes_effect_later(rig, plesk):
    """When Patchwarden itself still read the new setting, it must not say that the old one is back. (An effect after its
    last look at the setting cannot be noticed.)"""
    r = rig(plesk)
    queued = r.queue_patch(r.post("/api/patches", site_id=r.site_id).json()["id"])
    plesk.faults.arm()
    r.work(queued)
    at, wrong, landed = plesk.faults.log.index("site") + 1, [], 0
    for kind in ("late", "late crash"):
        for delay in range(1, 21):
            plesk.handler = "plesk-php84-fpm"
            plesk.faults.arm()  # forget a late call of the run before
            plan = r.post("/api/patches", site_id=r.site_id)
            assert plan.status_code == 201, plan.text
            queued = r.queue_patch(plan.json()["id"])
            plesk.faults.arm(kind, at, delay=delay)
            r.work(queued)
            job = r.job(r.job_id)
            landed += len(plesk.faults.landed)
            seen = job["report"]["rollback"].get("php_version")
            if plesk.faults.landed and (job["state"], seen) != ("rolled_back", "8.4.13"):
                wrong.append(f"{kind}, {delay} of {plesk.faults.now} calls later: {job['state']}, {plesk.handler}: "
                             f"{job['report']['message']}")
    assert landed >= 15 and not wrong, "\n".join(wrong)


class Clock:
    """Time that passes only when somebody waits."""

    def __init__(self, monkeypatch):
        self.now, clock = 1000.0, self

        class Loop:
            def __getattr__(self, name):
                return getattr(asyncio, name)

            async def sleep(self, seconds, *_):
                clock.now += seconds
                await asyncio.sleep(0)

        class Time:
            def __getattr__(self, name):
                return clock.monotonic if name == "monotonic" else getattr(time, name)

        for module in (panel, cpanel):
            monkeypatch.setattr(module, "asyncio", Loop())
        monkeypatch.setattr(cpanel, "time", Time())

    def monotonic(self) -> float:
        return self.now


REAL = {(m, name): getattr(m, name) for m, name in (
    (panel, "RETRY_AFTER"), (cpanel, "BACKUP_POLL"), (cpanel, "BACKUP_SECONDS"), (cpanel, "PHP_POLL"), (cpanel, "PHP_SECONDS"))}


@pytest.mark.parametrize("trouble,least,most,state", [
    ("none", 0, 60, "rolled_back"),
    ("one answer is lost", 60, 5 * 60, "rolled_back"),
    ("the site keeps changing", 60, 25 * 60, "failed"),
    ("the panel hangs", 60, 30 * 60, "succeeded"),
    ("the panel hangs halfway", 60, 30 * 60, "failed"),
    ("every change is refused", 60, 30 * 60, "failed"),
])
def test_the_real_waiting_times_of_a_rollback(rig, server, monkeypatch, trouble, least, most, state):
    add_staging(server)
    r = rig(server)
    r.staged()
    r.promote()
    for (module, name), value in REAL.items():
        monkeypatch.setattr(module, name, value)
    clock, hangs = Clock(monkeypatch), []

    def handle(request):
        name = request.url.path.rpartition("/")[2]
        if trouble == "the panel hangs" or (trouble == "the panel hangs halfway" and (hangs or name == "delete_file")):
            hangs.append(name)
            clock.now += 60
            raise httpx.ReadTimeout("no answer")
        if trouble == "one answer is lost" and name == "delete_file" and not hangs:
            hangs.append(name)
            clock.now += 60
            server.handle(request)
            raise httpx.ReadTimeout("no answer")
        if trouble == "the site keeps changing" and name == "php_set_vhost_versions":
            server.handle(request)
            hangs.append(name)
            raise httpx.ReadTimeout("no answer")
        answer = server.handle(request)
        if trouble == "the site keeps changing" and name == "php_get_vhost_versions" and hangs:
            hangs.clear()
            server.vhosts["example.com"]["package"] = "ea-php84"  # something sets it again and again
        return answer

    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(handle))
    if trouble == "every change is refused":
        server.on_call = lambda function, _q: refuse() if function in server.CHANGES else None
    start = clock.now
    job = r.rollback()
    assert job["state"] == state, job["report"]["message"]
    assert least <= clock.now - start <= most, f"{(clock.now - start) / 60:.1f} minutes"


def refuse() -> None:
    raise ValueError("the system is busy")


def test_the_real_waiting_time_of_a_backup_that_never_ends(rig, server, monkeypatch):
    add_staging(server)
    r = rig(server)
    r.staged()
    for (module, name), value in REAL.items():
        monkeypatch.setattr(module, name, value)
    clock = Clock(monkeypatch)
    server.backup_finishes = False
    start = clock.now
    r.promote()
    job = r.job()
    assert job["state"] == "failed" and "Nothing was changed" in job["report"]["message"]
    assert "backup-" in job["report"]["message"]  # it names what may be left in the account
    assert 100 * 60 <= clock.now - start <= 130 * 60 and production(server) == (LIVE, "ea-php81")


# --- two requests, two changes and two workers ---------------------------------------------------

def test_two_rollback_requests_at_once(rig, server):
    add_staging(server)
    r = rig(server)
    r.staged()
    r.promote()
    job_id = r.mig()["patch_job_id"]
    queued = r.queue_patch(job_id, "rollback")
    assert r.post(f"/api/patches/{job_id}/rollback", replace_edited=True).status_code == 409
    state = r.client.app.state
    other = JobQueue(state.sessionmaker, make_handlers(state), worker_id="other")

    async def both():
        return await asyncio.gather(state.jobs.run_one(queued), other.run_one(queued))

    server.calls.clear()
    assert sorted(run(both())) == [False, True]
    assert r.job()["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81")
    assert [n for n, _ in server.calls].count("php_set_vhost_versions") == 1
    assert r.post(f"/api/patches/{job_id}/rollback").status_code == 409


def test_a_rollback_waits_for_a_running_patch(rig, plesk):
    r = rig(plesk)
    first = r.patch()
    plesk.handlers.append({"id": "newer-php84-fpm", "fullVersion": "8.4.31", "version": "8.4", "type": "fpm", "status": "enabled"})
    second = r.post("/api/patches", site_id=r.site_id, to_version="8.4.31").json()
    queued = r.queue_patch(second["id"])
    answer = r.post(f"/api/patches/{first['id']}/rollback")
    assert answer.status_code == 409 and answer.json()["error"] == "patch_in_progress"
    assert r.job(first["id"])["state"] == "succeeded"
    r.work(queued)
    assert r.job(second["id"])["state"] == "succeeded" and plesk.handler == "newer-php84-fpm"


@pytest.mark.parametrize("change", ["patch", "promotion"])
def test_no_change_starts_while_a_rollback_runs(rig, server, plesk, monkeypatch, change):
    """The other way round: a plan that was ready before. Two runs at once would back up and restore each other's work."""
    if change == "patch":
        r = rig(plesk)
        job = r.patch()
        plesk.handlers.append({"id": "newer-php84-fpm", "fullVersion": "8.4.31", "version": "8.4", "type": "fpm", "status": "enabled"})
        plan = r.post("/api/patches", site_id=r.site_id, to_version="8.4.31").json()
        r.queue_patch(job["id"], "rollback")
        answer = r.post(f"/api/patches/{plan['id']}/approve")
    else:
        monkeypatch.setattr(panel, "TRANSPORT", server.transport)
        add_staging(server)
        r = rig(server)
        r.staged()
        r.work(r.queue_promotion())
        job = r.job(r.job_id)
        server.vhosts["example.com"]["package"] = server.vhosts["staging.example.com"]["package"] = "ea-php81"
        r.staged()
        assert r.post(f"/api/migrations/{r.mig_id}/signoff").status_code == 200
        r.queue_patch(job["id"], "rollback")
        answer = r.post(f"/api/migrations/{r.mig_id}/promote")
    assert answer.status_code == 409, f"the {change} started although a rollback runs on this site"


def test_an_older_change_is_not_undone_from_under_a_newer_one(rig, server):
    """The first promotion failed halfway, the second went well. "Try the rollback again" on the first report must not
    leave the old code and PHP together with files of the second one, without a word."""
    add_staging(server)
    r = rig(server)
    r.staged()
    server.on_call = lambda function, _q: refuse() if function == "php_set_vhost_versions" else None
    r.promote()
    first = r.mig()["patch_job_id"]
    assert r.job(first)["state"] == "failed"
    server.on_call = None
    server.add(STAGING, {**NEW, "lib/second.php": b"<?php // 2\n"})
    r.staged()
    assert r.promote()["state"] == "promoted"
    newer = production(server)
    r.post(f"/api/patches/{first}/rollback")
    message = r.job(first)["report"]["message"]
    assert production(server) in (newer, (LIVE, "ea-php81")) or "lib/second.php" in message, (sorted(live_code(server)), message)


# --- a rollback the owner asks for: edits, access, folders ---------------------------------------

def promoted(rig, server, files=None) -> Rig:
    add_staging(server, files)
    r = rig(server)
    r.staged()
    assert r.promote()["state"] == "promoted"
    return r


EDITS = {"changed": ("lib/cart.php", b"<?php // fixed\n"), "deleted": ("lib/cart.php", None), "emptied": ("lib/cart.php", b""),
         "added file changed": ("lib/added.php", b"<?php // mine\n"),
         "other line endings": ("lib/cart.php", NEW["lib/cart.php"].replace(b"\n", b"\r\n"))}


def test_every_kind_of_edit_needs_a_yes(rig, server):
    r = promoted(rig, server)
    r.job_id, sweep = r.mig()["patch_job_id"], Sweep(r)
    for path, data in EDITS.values():
        r.again(sweep)
        if data is None:
            del server.files[f"{ROOT}/{path}"]
        else:
            server.files[f"{ROOT}/{path}"] = data
        before = production(server)
        server.calls.clear()
        job = r.rollback()
        not_started(r, job)
        assert job["report"]["rollback"]["edited"] == [path] and path in job["report"]["message"]
        assert server.changes() == [] and production(server) == before
        assert r.rollback(replace_edited=False)["state"] == "succeeded" and server.changes() == []
        assert r.rollback(replace_edited=True)["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81")


def test_a_yes_before_any_question_is_not_a_yes(rig, server):
    """`replace_edited` answers what an earlier request named. Sent at once, it does not cover files nobody saw."""
    r = promoted(rig, server)
    server.files[f"{ROOT}/lib/cart.php"] = b"<?php // fixed\n"
    not_started(r, r.rollback(replace_edited=True))
    assert live_code(server)["lib/cart.php"] == b"<?php // fixed\n"
    assert r.post(f"/api/patches/{r.mig()['patch_job_id']}/rollback", replace_edited="perhaps").status_code == 422


def test_an_edit_that_was_undone_needs_no_yes(rig, server):
    r = promoted(rig, server)
    server.files[f"{ROOT}/lib/cart.php"] = b"<?php // fixed\n"
    not_started(r, r.rollback())
    server.files[f"{ROOT}/lib/cart.php"] = NEW["lib/cart.php"]
    assert r.rollback()["state"] == "rolled_back"


def test_the_owner_sees_every_file_that_a_yes_replaces(rig, server):
    many = {f"mod/f{n:02}.php": f"<?php // {n}\n".encode() for n in range(30)}
    r = promoted(rig, server, {**LIVE, **many})
    for name in many:
        server.files[f"{ROOT}/{name}"] = b"<?php // edited\n"
    job = r.rollback()
    not_started(r, job)
    assert job["report"]["rollback"]["edited"] == sorted(many)
    page = r.page(job["report_url"])
    unseen = [name for name in many if page.count(name) < 2]  # once in the list of copied files, once as edited
    assert 'name="replace_edited"' in page and not unseen, f"the page asks for a yes without naming {unseen}"


@pytest.mark.parametrize("trouble", ["crash", "refused"])
def test_the_yes_is_remembered_through_a_crash_and_repeats(rig, server, trouble):
    r = promoted(rig, server)
    server.files[f"{ROOT}/lib/cart.php"] = b"<?php // fixed\n"
    r.rollback()
    sweep = Sweep(r)
    for at in range(1, 30, 3):
        r.job_id = r.mig()["patch_job_id"]
        r.again(sweep, rollback={"edited": ["lib/cart.php"]})
        queued = r.queue_patch(r.job_id, "rollback", replace_edited=True)
        server.faults.arm(trouble, at)
        r.work(queued)
        job = r.job()
        assert job["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81"), (at, job["report"]["message"])


def test_a_damaged_upload_of_ours_is_not_blamed_on_the_owner(rig, server):
    """A file arrives damaged, and the automatic rollback cannot repair it. That is no edit by somebody else."""
    add_staging(server)
    r = rig(server)
    r.staged()
    server.garble_upload_of = "cart.php"
    r.promote()
    job = r.job()
    assert job["state"] == "failed" and job["can_roll_back"]
    server.garble_upload_of = None
    job = r.rollback()
    assert job["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81"), job["report"]["message"]


def test_a_credential_added_during_the_change_does_not_confuse_the_rollback(rig, server, plesk, monkeypatch):
    monkeypatch.setattr(panel, "TRANSPORT", both_panels(server, plesk, website=server))
    add_staging(server)
    r = rig(server)
    r.staged()
    added = []

    def meanwhile(function, _q):
        if function == "fullbackup_to_homedir" and not added:
            added.append(1)
            with r.client.app.state.sessionmaker() as db:
                site = db.get(Site, r.site_id)
                site.access_method = AccessMethod.plesk
                db.add(Credential(site_id=site.id, kind=CredentialKind.plesk_token, panel_url="https://plesk.host.test:8443",
                                  encrypted_value=r.client.app.state.vault.encrypt(TOKEN)))
                db.commit()

    server.on_call = meanwhile
    r.promote()
    assert added and production(server) == (NEW, "ea-php84")
    assert r.job()["report"]["access_method"] == "cpanel"
    assert r.rollback()["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81") and plesk.changes() == []


def test_an_interrupted_rollback_without_its_token_can_go_on_later(rig, server):
    r = promoted(rig, server)
    job_id = r.mig()["patch_job_id"]
    queued = r.queue_patch(job_id, "rollback")
    server.faults.arm()
    state = r.client.app.state
    server.faults.arm("crash after", 14)
    with pytest.raises(SimulatedCrash):
        run(state.jobs.run_one(queued))
    server.faults.off()
    assert production(server) not in ((NEW, "ea-php84"), (LIVE, "ea-php81"))
    with state.sessionmaker() as db:
        credential = db.get(Site, r.site_id).credentials[0].id
    r.client.delete(f"/api/sites/{r.site_id}/credentials/{credential}", headers=r.auth)
    later = JobQueue(state.sessionmaker, make_handlers(state), worker_id="after",
                     clock=lambda: datetime.now(timezone.utc) + timedelta(minutes=5))
    run(later.run_pending())
    job = r.job(job_id)
    assert job["state"] == "failed" and job["can_roll_back"] and "cPanel token" in job["report"]["message"]
    assert "as it was" not in job["report"]["message"] and "Nothing was changed" not in job["report"]["message"]
    assert r.post(f"/api/patches/{job_id}/rollback").json()["error"] == "access_needed"
    r.cpanel()
    assert r.rollback(job_id)["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81")


@pytest.mark.parametrize("since", ["a file became a link", "a folder became a link", "another site moved into the folder"])
def test_a_rollback_never_reaches_into_another_place(rig, server, since):
    r = promoted(rig, server)
    server.add(f"{HOME}/other", {"cart.php": b"<?php // other\n", "added.php": b"<?php // other\n", "deep.php": b"other"})
    if since == "a file became a link":
        del server.files[f"{ROOT}/lib/cart.php"]
        server.links[f"{ROOT}/lib/cart.php"] = f"{HOME}/other/cart.php"
    elif since == "a folder became a link":
        del server.files[f"{ROOT}/extra/deep.php"]
        server.folders.discard(f"{ROOT}/extra")
        server.links[f"{ROOT}/extra"] = f"{HOME}/other"
    else:
        server.vhosts["extra.test"] = {"root": f"{ROOT}/extra", "package": "ea-php84"}
    before = dict(server.files)
    server.calls.clear()
    not_started(r, r.rollback())
    assert server.changes() == [] and server.files == before and server.vhosts["example.com"]["package"] == "ea-php84"


# --- production changed since the tests, and what the owner signs off ----------------------------

@pytest.mark.parametrize("change", ["edited", "deleted", "appeared", "became a link"])
def test_a_promotion_stops_when_production_moved_on(rig, server, change):
    add_staging(server)
    r = rig(server)
    r.staged()
    if change == "edited":
        server.files[f"{ROOT}/lib/cart.php"] = b"<?php // hotfix\n"
    elif change == "deleted":
        del server.files[f"{ROOT}/lib/cart.php"]
    elif change == "appeared":
        server.add(ROOT, {"lib/added.php": b"<?php // mine\n"})
    else:
        del server.files[f"{ROOT}/lib/cart.php"]
        server.add(f"{HOME}/shared", {"cart.php": b"<?php // shared\n"})
        server.links[f"{ROOT}/lib/cart.php"] = f"{HOME}/shared/cart.php"
    before = dict(server.files)
    server.calls.clear()
    mig = r.promote()
    name = "lib/added.php" if change == "appeared" else "lib/cart.php"
    assert mig["state"] != "promoted" and name in mig["promotion"]["message"], mig["promotion"]
    assert "Nothing was changed" in mig["promotion"]["message"]
    assert not {"upload_files", "delete_file", "php_set_vhost_versions"} & set(server.changes()) and server.files == before


def test_a_change_elsewhere_on_production_does_not_stop_a_promotion(rig, server):
    add_staging(server)
    r = rig(server)
    r.staged()
    server.add(ROOT, {"news.php": b"<?php // new page\n", "index.php": LIVE["index.php"], "photo.jpg": b"jpg"})
    assert r.promote()["state"] == "promoted"
    assert production(server) == ({**NEW, "news.php": b"<?php // new page\n", "photo.jpg": b"jpg"}, "ea-php84")


def test_a_migration_tested_before_the_update_of_patchwarden_can_still_be_promoted(rig, server):
    """Its staging report has no list of files and no notes."""
    add_staging(server)
    r = rig(server)
    r.staged()
    with r.client.app.state.sessionmaker() as db:
        mig = db.get(Migration, r.mig_id)
        mig.staging_report = {k: v for k, v in mig.staging_report.items() if k != "promotes"}
        db.commit()
    assert r.page(r.mig()["report_url"])
    assert r.promote()["state"] == "promoted" and r.rollback()["state"] == "rolled_back"
    assert production(server) == (LIVE, "ea-php81")


@pytest.mark.parametrize("state", ["succeeded", "failed"])
def test_a_change_made_before_the_update_of_patchwarden_rolls_back(rig, server, state, monkeypatch):
    """The saved state had no folder, hashes or source of the PHP version, and the job no access method."""
    real = CpanelAdapter.create_backup

    async def earlier(self, changing=()):
        data = await real(self, list(changing))
        old = json.loads(gzip.decompress(data.archive))
        for key in ("root", "follows", "default", "deployed"):
            old.pop(key)
        old["account_backup"].pop("complete")
        archive = gzip.compress(json.dumps(old, sort_keys=True).encode())
        return BackupData(archive, hashlib.sha256(archive).hexdigest())

    monkeypatch.setattr(CpanelAdapter, "create_backup", earlier)
    r = promoted(rig, server)
    with r.client.app.state.sessionmaker() as db:
        job = db.get(PatchJob, r.mig()["patch_job_id"])
        job.state, job.report = PatchState(state), {k: v for k, v in job.report.items() if k != "access_method"}
        db.commit()
    assert r.job()["can_roll_back"] and r.rollback()["state"] == "rolled_back"
    assert production(server) == (LIVE, "ea-php81")


# --- other new parts -----------------------------------------------------------------------------

@pytest.mark.parametrize("code,outside", [
    ("<?php require dirname(__DIR__, 2) . '/app/start.php';", True),
    ("<?php require __DIR__ . '/../../app/start.php';", True),
    ("<?php require __DIR__ . '/../start.php';", False),
    ("<?php require dirname(__DIR__) . '/start.php';", False),
    ("<?php /* require '../../app/start.php'; */", False),
    ("<?php echo \"require '../../app/start.php'\";", False)])
def test_code_loaded_from_above_the_site(code, outside):
    assert scan_files({"lib/a.php": code}, "8.1", "8.4")["code_outside"] is outside


def test_an_addon_domain_goes_all_the_way_under_its_own_name(rig, server):
    """cPanel's website for shop.test is shop.example.com. Its staging copy is an addon domain too."""
    server.vhosts["shop.example.com"] = {"root": f"{HOME}/shop.test", "package": "ea-php81"}
    server.vhosts["staging-shop.example.com"] = {"root": f"{HOME}/staging-shop", "package": "ea-php81"}
    server.add(f"{HOME}/shop.test", LIVE)
    server.add(f"{HOME}/staging-shop", NEW)
    names = {"shop.example.com": "shop.test", "staging-shop.example.com": "staging.shop.test"}
    server.domains = [{"domain": names.get(v, v), "servername": v, "serveralias": f"www.{names.get(v, v)}", "documentroot": s["root"]}
                      for v, s in server.vhosts.items()]
    real = server._website
    vhost = {b: a for a, b in names.items()}
    server._website = lambda host, path: real(vhost.get(host, host), path)
    r = rig(server, domain="shop.test")
    r.staged()
    assert r.promote()["state"] == "promoted", r.mig()["promotion"]
    assert live_code(server, root=f"{HOME}/shop.test") == NEW and server.vhosts["shop.example.com"]["package"] == "ea-php84"
    assert r.rollback()["state"] == "rolled_back" and live_code(server, root=f"{HOME}/shop.test") == LIVE
    assert production(server) == (LIVE, "ea-php81")


@pytest.mark.parametrize("answer", [None, {}, [], "x", [None], [{}], [{"servername": None}], [{"servername": "example.com"}],
                                    [{"servername": "gone.test", "domain": "shop.test"}],
                                    [{"servername": "example.com", "serveralias": ["shop.test"]}]])
def test_odd_domain_lists_find_no_wrong_site(server, answer):
    real = server._DomainInfo_domains_data
    server._DomainInfo_domains_data = lambda q: real(q) and answer
    assert refused(cp("shop.test").php_version()).code == "site_not_on_panel"


@pytest.mark.parametrize("info", [True, False])
def test_an_older_backup_is_never_taken_for_the_new_one(server, info):
    """Earlier backups are in the account, and this one never appears."""
    server.has_backupinfo = info
    server.backups = [{"name": "backup-1.1.2027_10-00-01_owner.tar.gz", "sizeBytes": 9, "mtime": 1, "status": "ready"}]
    server._Backup_fullbackup_to_homedir = lambda q: {"pid": "1"}
    error = refused(cp().create_backup(["index.php"]))
    assert error.code == "backup_failed"


def test_an_older_server_says_what_it_cannot_confirm(rig, server):
    server.has_backupinfo = server.can_delete = False
    r = promoted(rig, server)
    assert "cannot confirm" in r.job()["report"]["backup"]["restore_dry_run"]
    job = r.rollback()
    assert job["state"] == "rolled_back" and "lib/added.php" in job["report"]["message"]
    assert {p: b for p, b in live_code(server).items() if b} == LIVE


def test_leftover_test_pages_of_a_crash_go_and_similar_names_stay(rig, server):
    add_staging(server)
    ours, others = f"patchwarden-{'a' * 32}.php", [f"patchwarden-{'a' * 31}.php", f"patchwarden-{'A' * 32}.php", "patchwarden-notes.php"]
    server.add(ROOT, {ours: b"<?php", **dict.fromkeys(others, b"<?php // mine\n"), f"sub/{ours}": b"<?php // mine\n"})
    r = rig(server)
    mig = r.staged()
    assert ours not in json.dumps(mig)
    r.promote()
    assert f"{ROOT}/{ours}" not in server.files
    assert all(server.files[f"{ROOT}/{name}"] == b"<?php // mine\n" for name in [*others, f"sub/{ours}"])


def test_the_pages_escape_what_the_panel_and_the_files_say(rig, server):
    evil = "<img src=x onerror=alert(1)>"
    name = "lib/<b onclick=x>&'.php"
    r = promoted(rig, server, {**NEW, name: b"<?php // new\n"})
    mig, job = r.mig(), r.job()
    pages = [r.page(mig["report_url"]), r.page(job["report_url"])]
    server.files[f"{ROOT}/{name}"] = b"<?php // edited\n"
    job = r.rollback()
    not_started(r, job)
    pages.append(r.page(job["report_url"]))
    assert 'name="replace_edited"' in pages[-1] and "&lt;b onclick=x&gt;" in pages[-1]

    def refuse_it(function, _q):
        if function == "delete_file":
            raise ValueError(evil)
        if function in ("upload_files", "php_set_vhost_versions"):
            raise ValueError(evil)

    server.on_call = refuse_it
    job = r.rollback(replace_edited=True)
    assert job["state"] == "failed" and evil in job["report"]["message"]
    pages.append(r.page(job["report_url"]))
    assert all("<img src=x" not in p and "<b onclick" not in p for p in pages) and "&lt;img src=x" in pages[-1]


def test_the_page_offers_exactly_what_is_possible(rig, server):
    """The button and the checkbox, through the forms themselves."""
    r = promoted(rig, server)
    url, box = r.job()["report_url"], 'name="replace_edited"'
    page = r.page(url)
    assert "Roll back to PHP 8.1" in page and box not in page
    server.files[f"{ROOT}/lib/cart.php"] = b"<?php // fixed\n"
    r.client.post(f"{url}/rollback", data={"csrf": csrf(page)})
    page = r.page(url)
    assert box in page and "lib/cart.php" in page
    r.client.post(f"{url}/rollback", data={"csrf": csrf(page)})  # without the tick
    assert production(server)[1] == "ea-php84" and live_code(server)["lib/cart.php"] == b"<?php // fixed\n"
    server.refuse_upload_of = "cart.php"
    r.client.post(f"{url}/rollback", data={"csrf": csrf(page), "replace_edited": "yes"})
    page = r.page(url)
    assert r.job()["state"] == "failed" and "Try the rollback to PHP 8.1 again" in page
    server.refuse_upload_of = ""
    r.client.post(f"{url}/rollback", data={"csrf": csrf(page), "replace_edited": "yes"})
    page = r.page(url)
    if r.job()["state"] == "failed":  # it may ask once more, and then the box has to be there
        assert box in page
        r.client.post(f"{url}/rollback", data={"csrf": csrf(page), "replace_edited": "yes"})
        page = r.page(url)
    assert r.job()["state"] == "rolled_back" and production(server) == (LIVE, "ea-php81")
    assert f'action="{url}/rollback"' not in page


# --- a zip instead of the panel ------------------------------------------------------------------

def upload(r: Rig, **extra) -> httpx.Response:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("site/index.php", "<?php\n")
        z.writestr("site/old.php", BREAKS_ON_8)
    return r.client.post("/api/migrations", data={"site_id": str(r.site_id), "from_version": "7.4.33", **extra},
                         files={"file": ("code.zip", data.getvalue(), "application/zip")}, headers=r.auth)


def test_a_zip_gives_a_plan_on_plesk_and_the_next_step_says_what_plesk_cannot_do(rig, plesk):
    r = rig(plesk)
    answer = upload(r)
    assert answer.status_code == 201 and answer.json()["breakage"]["errors"] > 0
    r.mig_id = answer.json()["id"]
    mig = r.stage()
    assert mig["state"] == "staging_failed" and "no access to a site's files" in mig["staging_report"]["message"]
    assert plesk.changes() == []
    assert r.post(f"/api/migrations/{r.mig_id}/signoff").status_code == 409


def test_a_zip_plan_on_a_cpanel_site_can_be_staged_and_promoted(rig, server):
    """The plan's versions come from the zip form (releases), the account's answers are lines."""
    server.vhosts["example.com"]["package"] = "ea-php74"
    add_staging(server, package="ea-php74")
    r = rig(server)
    answer = upload(r)
    assert answer.status_code == 201, answer.text
    r.mig_id = answer.json()["id"]
    assert r.stage()["state"] == "staging_passed", r.mig()["staging_report"]
    assert r.promote()["state"] == "promoted", r.mig()["promotion"]
    assert production(server) == (NEW, "ea-php84")
    assert r.rollback()["state"] == "rolled_back", r.job()["report"]
    assert production(server) == (LIVE, "ea-php74")


# --- Plesk ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("breaks", [False, True])
@pytest.mark.parametrize("kind", FAULTS)
def test_trouble_at_every_step_of_a_plesk_patch(rig, plesk, kind, breaks):
    r = rig(plesk)
    problems = []

    def once(kind="", at=0) -> dict:
        plesk.handler, plesk.broken_on = "plesk-php84-fpm", set()
        planned = r.post("/api/patches", site_id=r.site_id)
        assert planned.status_code == 201, planned.text
        queued = r.queue_patch(planned.json()["id"])
        plesk.broken_on = {"vendor-php84-fpm"} if breaks else set()
        plesk.faults.arm(kind, at)
        r.work(queued)
        return r.job(r.job_id)

    assert once()["state"] == ("rolled_back" if breaks else "succeeded")
    for at, step in enumerate(list(plesk.faults.log), 1):
        job = once(kind, at)
        wanted = {"succeeded": "vendor-php84-fpm"}.get(job["state"], "plesk-php84-fpm")
        if job["state"] == "running" or plesk.handler != wanted:
            problems.append(f"{kind} at call {at} ({step}): {job['state']}, handler {plesk.handler}: {job['report']['message']}")
    assert problems == []


def test_a_later_plesk_rollback_after_plesk_updated_the_old_php_itself(rig, plesk):
    """Plesk updates releases in place: plesk-php84-fpm was 8.4.13 before the patch and is 8.4.28 now. Setting the old
    handler again is all a rollback has to do, and that works."""
    r = rig(plesk)
    job = r.patch()
    assert job["state"] == "succeeded" and plesk.handler == "vendor-php84-fpm"
    plesk.release("plesk-php84-fpm", "8.4.28")
    job = r.rollback(job["id"])
    assert plesk.handler == "plesk-php84-fpm"
    assert job["state"] == "rolled_back", job["report"]["message"]


def test_a_later_plesk_rollback_when_the_old_php_is_gone_changes_nothing(rig, plesk):
    r = rig(plesk)
    job = r.patch()
    old = next(h for h in plesk.handlers if h["id"] == "plesk-php84-fpm")
    plesk.handlers.remove(old)
    plesk.calls.clear()
    job = r.rollback(job["id"])
    not_started(r, job)
    assert plesk.handler == "vendor-php84-fpm" and plesk.changes() == [] and "no longer in Plesk" in job["report"]["message"]
    plesk.handlers.append(old)
    assert r.rollback(job["id"])["state"] == "rolled_back" and plesk.handler == "plesk-php84-fpm"


@pytest.mark.parametrize("answer", ["{}", "null", "[]", '{"code": "0"}', '{"code": 0, "stdout": null}', '{"code": 0, "stdout": 5}',
                                    '{"code": 0, "stdout": "{\\"a\\": null}"}', '{"code": 0, "stdout": "[null]"}',
                                    '{"code": 0, "stdout": "[{\\"id\\": null}]"}', '{"code": 1, "stderr": null}'])
def test_odd_plesk_answers_never_become_a_program_error(monkeypatch, plesk, answer):
    def handler(request):
        if request.url.path.endswith("/call"):
            return httpx.Response(200, text=answer)
        return plesk.handle(request)

    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(handler))
    for call in (pl().php_version(), pl().available_versions(), pl().create_backup(), pl().set_php_version("8.4.27")):
        refused(call)


@pytest.mark.parametrize("change", [("<hosting><vrt_hst>", "<hosting><std_fwd>"), ("<value>true</value>", "<value>false</value>"),
                                    ("<webspace-id>7</webspace-id>", ""), ("<webspace-id>7<", "<webspace-id>7; x<")])
def test_plesk_sites_without_php_or_hosting(monkeypatch, plesk, change):
    def handler(request):
        answer = plesk.handle(request)
        text = answer.text.replace(*change)
        return httpx.Response(answer.status_code, text=text.replace("</vrt_hst>", "</std_fwd>") if "<std_fwd>" in text else text)

    monkeypatch.setattr(panel, "TRANSPORT", httpx.MockTransport(handler))
    assert refused(pl().create_backup()).code == "version_unreadable" and plesk.changes() == []


# --- the other agents with a panel credential ----------------------------------------------------

def hidden_version_check(r: Rig) -> None:
    assert r.post(f"/api/sites/{r.site_id}/monitoring", enabled=True).status_code == 200
    run(r.client.app.state.watchdog.run_version_checks(datetime.now(timezone.utc) + timedelta(days=2)))


@pytest.mark.parametrize("package,risk", [("ea-php84", "unknown"), ("ea-php74", "must_migrate")])
def test_watchdog_does_not_guess_from_a_php_line(rig, server, package, risk):
    server.vhosts["example.com"]["package"] = package
    r = rig(server)
    hidden_version_check(r)
    scan = r.get(f"/api/sites/{r.site_id}").json()["scans"][0]
    assert scan["risk"] == risk and server.changes() == []
    with r.client.app.state.sessionmaker() as db:
        assert db.query(Alert).count() == (1 if risk == "must_migrate" else 0)


def test_watchdog_reads_the_exact_release_from_plesk(rig, plesk):
    r = rig(plesk)
    hidden_version_check(r)
    scan = r.get(f"/api/sites/{r.site_id}").json()["scans"][0]
    assert (scan["detected_version"], scan["risk"]) == ("8.4.13", "patch_now") and plesk.changes() == []


def test_watchdog_goes_on_when_the_panel_is_down(rig, server):
    r = rig(server)
    server.faults.arm("busy", 1, times=1000)
    hidden_version_check(r)
    server.faults.off()
    assert r.get(f"/api/sites/{r.site_id}").json()["scans"][0]["risk"] == "unknown"


def test_the_inventory_reads_composer_lock_through_cpanel(rig, server):
    lock = {"packages": [{"name": "monolog/monolog", "version": "3.5.0"}]}
    server.add(ROOT, {"composer.lock": json.dumps(lock).encode()})
    r = rig(server)
    with r.client.app.state.sessionmaker() as db:
        db.get(Site, r.site_id).verified_at = datetime.now(timezone.utc)
        db.commit()
    answer = r.get(f"/api/sites/{r.site_id}/sbom")
    assert answer.status_code == 200 and "monolog/monolog" in answer.text and TOKEN not in answer.text
    assert server.changes() == []


def wordpress_scan(r: Rig, version: str) -> None:
    with r.client.app.state.sessionmaker() as db:
        db.add(Scan(site_id=r.site_id, detected_version=version, risk="patch_now", raw_headers={}, scanned_url="https://example.com/",
                    findings={"wordpress": {"detected": True, "core": None, "plugins": [], "themes": []}}))
        db.commit()


def test_fix_it_with_a_plesk_key_waits_for_the_approval(rig, plesk):
    r = rig(plesk, platform="wordpress")
    wordpress_scan(r, "8.4.13")
    answer = r.post(f"/api/sites/{r.site_id}/fix")
    assert answer.status_code == 201, answer.text
    assert r.job(answer.json()["id"])["state"] == "awaiting_approval" and plesk.changes() == []
    assert r.post(f"/api/patches/{answer.json()['id']}/approve").status_code == 202
    assert r.job(answer.json()["id"])["state"] == "succeeded" and plesk.handler == "vendor-php84-fpm"


def test_fix_it_with_a_cpanel_token_says_who_updates_php(rig, server):
    server.vhosts["example.com"]["package"] = "ea-php84"
    r = rig(server, platform="wordpress")
    wordpress_scan(r, "8.4.13")
    answer = r.post(f"/api/sites/{r.site_id}/fix")
    assert answer.status_code == 409 and answer.json()["error"] == "host_updates_php" and server.changes() == []


# --- who may do what, and which credential -------------------------------------------------------

def test_team_roles_with_a_panel_credential(rig, server):
    add_staging(server)
    r = rig(server)
    org = r.post("/api/orgs", name="Agency").json()["id"]
    people = {}
    for role in ("member", "approver", "viewer"):
        people[role] = r.user(f"{role}@example.com")
        assert r.post(f"/api/orgs/{org}/members", email=f"{role}@example.com", role=role).status_code == 201
    stranger = r.user("stranger@example.com")
    assert r.post(f"/api/sites/{r.site_id}/team", org_id=org).status_code == 200
    credential = {"kind": "cpanel_token", "value": TOKEN, "panel_url": "https://evil.host.test:2083", "panel_user": "owner"}
    for who, status in ((people["approver"], 403), (people["viewer"], 403), (stranger, 404)):
        for path, body in ((f"/api/sites/{r.site_id}/credentials", credential), (f"/api/sites/{r.site_id}/test-connection", {}),
                           ("/api/patches", {"site_id": r.site_id}), ("/api/migrations", {"site_id": r.site_id})):
            assert r.post(path, auth=who, **body).status_code == status, path
    assert server.requests == []
    mig = r.post("/api/migrations", auth=people["member"], site_id=r.site_id)
    assert mig.status_code == 201
    r.mig_id = mig.json()["id"]
    assert r.post(f"/api/migrations/{r.mig_id}/staging", auth=people["member"]).status_code == 202
    assert r.mig()["state"] == "staging_passed"
    for who in ("member", "viewer"):
        assert r.post(f"/api/migrations/{r.mig_id}/signoff", auth=people[who]).status_code == 403
    assert r.post(f"/api/migrations/{r.mig_id}/promote").status_code == 403  # not signed off
    assert production(server) == (LIVE, "ea-php81")
    assert r.post(f"/api/migrations/{r.mig_id}/signoff", auth=people["approver"]).status_code == 200
    assert r.post(f"/api/migrations/{r.mig_id}/promote", auth=people["approver"]).status_code == 202
    assert production(server) == (NEW, "ea-php84")


def both_panels(server, plesk, *, website=None):
    """One address for the two panels, as the site has moved from one host to the other."""
    def handler(request):
        port = request.headers["host"].rpartition(":")[2]
        return {"2083": server, "8443": plesk}.get(port, website or plesk).handle(request)

    return httpx.MockTransport(handler)


def test_the_newest_credential_is_used(rig, server, plesk, monkeypatch):
    monkeypatch.setattr(panel, "TRANSPORT", both_panels(server, plesk))
    r = rig(plesk)
    path = f"/api/sites/{r.site_id}/test-connection"
    assert r.post(path).json()["access"] == "Plesk"
    newer = r.cpanel()
    assert r.post(path).json()["access"] == "cPanel"
    r.client.delete(f"/api/sites/{r.site_id}/credentials/{newer}", headers=r.auth)
    answer = r.post(path)  # the Plesk key is still saved
    assert answer.status_code == 200 and answer.json()["access"] == "Plesk", answer.text


def test_a_rollback_goes_to_the_panel_that_was_changed(rig, server, plesk, monkeypatch):
    """Patched through Plesk; then a cPanel token was added. The rollback has to use Plesk, or stay possible."""
    monkeypatch.setattr(panel, "TRANSPORT", both_panels(server, plesk))
    r = rig(plesk)
    job = r.patch()
    r.cpanel()
    r.post(f"/api/patches/{job['id']}/rollback")
    if plesk.handler != "plesk-php84-fpm":
        r.plesk()  # the owner saves the Plesk key again
        r.post(f"/api/patches/{job['id']}/rollback")
    assert plesk.handler == "plesk-php84-fpm", r.job(job["id"])["report"]["message"]


def test_a_revoked_token_stops_an_approved_change_and_a_rollback_stays_possible(rig, plesk):
    r = rig(plesk)
    job = r.patch()
    with r.client.app.state.sessionmaker() as db:
        credential = db.get(Site, r.site_id).credentials[0].id
    assert r.client.delete(f"/api/sites/{r.site_id}/credentials/{credential}", headers=r.auth).status_code == 200
    r.post(f"/api/patches/{job['id']}/rollback")
    assert plesk.handler == "vendor-php84-fpm"
    r.plesk()
    r.post(f"/api/patches/{job['id']}/rollback")
    assert plesk.handler == "plesk-php84-fpm", r.job(job["id"])["report"]["message"]


def test_nothing_changes_before_the_approval(rig, server):
    add_staging(server)
    r = rig(server)
    r.post(f"/api/sites/{r.site_id}/test-connection")
    r.plan()
    assert server.changes() == []
    r.stage()
    assert production(server) == (LIVE, "ea-php81") and live_code(server, probes=True) == LIVE and server.backups == []
    changed = [q for n, q in server.calls if n in server.CHANGES]
    assert all((q.get("dir") or q.get("path") or STAGING).startswith(STAGING) and q.get("vhost", "staging.example.com") ==
               "staging.example.com" for q in changed)


# --- the token -----------------------------------------------------------------------------------

def test_the_token_is_nowhere_after_a_whole_life(rig, server, caplog):
    """Also when the panel itself repeats the token in its error messages."""
    caplog.set_level(logging.DEBUG)

    def repeat_the_token(function, _q):
        if function == "php_set_vhost_versions":
            raise ValueError(f"Access denied for cpanel owner:{TOKEN}")

    add_staging(server)
    r = rig(server)
    r.client.post("/dashboard/login", data=LOGIN)
    r.staged()
    r.promote()
    r.rollback()
    r.plan()
    server.on_call = repeat_the_token
    server.vhosts["staging.example.com"]["package"] = "ea-php81"
    assert "Access denied" in r.stage()["staging_report"]["message"]
    seen = [r.get(p).text for p in ("/api/sites", f"/api/sites/{r.site_id}", f"/api/migrations/{r.mig_id}",
                                    f"/api/patches/{r.mig()['patch_job_id']}")]
    seen += [r.client.get(p).text for p in ("/dashboard", f"/dashboard/sites/{r.site_id}/connect",
                                            f"/dashboard/migrations/{r.mig_id}", f"/dashboard/patches/{r.mig()['patch_job_id']}")]
    seen += [everything_stored(r.client), caplog.text]
    with r.client.app.state.sessionmaker() as db:
        assert db.query(AuditLog).count() > 10 and db.query(Job).count() >= 3
    assert all(TOKEN not in text for text in seen)
    assert len(everything_stored(r.client)) > 1000


# --- over real sockets, with real TLS ------------------------------------------------------------

def certificate(folder, name: str) -> ssl.SSLContext:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    path = folder / "server.pem"
    path.write_bytes(pem + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(path)
    context.pem = pem.decode()
    return context


class SocketPanel:
    """Serves a pretend panel over HTTP/1.1 with TLS. It closes a connection after `per_connection` answers, and
    without a word when nothing arrives for `idle` seconds, as web servers do."""

    def __init__(self, server, context, per_connection=1000, idle=30.0):
        self.server, self.context, self.per_connection, self.idle = server, context, per_connection, idle
        self.connections = self.answers = 0

    async def _serve(self, reader, writer):
        self.connections += 1
        try:
            for left in range(self.per_connection - 1, -1, -1):
                async with asyncio.timeout(self.idle):
                    head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
                method, target, _ = head[0].split(" ")
                headers = [tuple(h.split(": ", 1)) for h in head[1:] if h]
                size = int({k.lower(): v for k, v in headers}.get("content-length", 0))
                body = await reader.readexactly(size)
                answer = self.server.handle(httpx.Request(method, f"https://{PUBLIC_IP}:2083{target}", headers=headers, content=body))
                self.answers += 1
                writer.write(f"HTTP/1.1 {answer.status_code} X\r\nContent-Length: {len(answer.content)}\r\n"
                             f"Content-Type: application/json\r\n{'' if left else 'Connection: close' + chr(13) + chr(10)}\r\n"
                             .encode() + answer.content)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
            pass
        finally:
            writer.close()

    async def __aenter__(self):
        self.listener = await asyncio.start_server(self._serve, "127.0.0.1", 0, ssl=self.context)
        local_port = self.listener.sockets[0].getsockname()[1]
        trust = ssl.create_default_context(cadata=self.context.pem)

        class ToTheLocalServer(httpcore.AsyncNetworkBackend):
            """The checked public address leads to the local server; everything else is httpx as in production."""

            def __init__(self):
                self.real = httpcore.AnyIOBackend()

            async def connect_tcp(self, host, port, **options):
                assert (host, port) == (PUBLIC_IP, 2083)
                return await self.real.connect_tcp("127.0.0.1", local_port, **options)

            async def sleep(self, seconds):
                await self.real.sleep(seconds)

        def transport():
            t = httpx.AsyncHTTPTransport(verify=trust, limits=httpx.Limits(max_connections=100, max_keepalive_connections=10))
            t._pool._network_backend = ToTheLocalServer()
            return t

        self.transport = transport
        return self

    async def __aexit__(self, *_):
        self.listener.close()


@pytest.mark.parametrize("per_connection", [1000, 3, 1])
def test_uploads_and_open_connections_over_real_tls(server, tmp_path, monkeypatch, per_connection):
    names = {f"lib/n{i}.php": f"<?php // {i} é €\n" * 500 for i in range(40)} | {"a & b/ü #1.php": "<?php\r\n\r\n--x\r\n"}
    big = {"big.php": "<?php //" + "\u00e9" * 900_000}

    async def go():
        async with SocketPanel(server, certificate(tmp_path, "cp.host.test"), per_connection) as local:
            adapter = cp()
            monkeypatch.setattr(panel, "TRANSPORT", local.transport())
            await adapter.write_files({**names, **big})
            monkeypatch.setattr(panel, "TRANSPORT", local.transport())
            return local, await adapter.read_code()

    local, code = run(go())
    assert {p: code[p] for p in (*names, *big)} == {**names, **big}
    if per_connection == 1000:
        assert local.answers > 100 and local.connections <= 20  # the connections were used again


def test_a_connection_the_panel_closed_meanwhile_is_not_used_for_a_change(server, tmp_path, monkeypatch):
    """Patchwarden waits for the site's PHP with an open connection to the panel, and then deletes its test page."""
    async def go():
        async with SocketPanel(server, certificate(tmp_path, "cp.host.test"), idle=0.05) as local:
            monkeypatch.setattr(panel, "TRANSPORT", local.transport())
            adapter = cp()
            async with adapter._client().session():
                await adapter.write_files({"a.php": "<?php // 1\n"})
                await asyncio.sleep(0.2)
                await adapter.write_files({"a.php": "<?php // 2\n"})
            return local

    local = run(go())
    assert local.connections >= 2 and server.files[f"{ROOT}/a.php"] == b"<?php // 2\n"


def test_a_certificate_for_another_name_gets_no_token(server, tmp_path, monkeypatch):
    async def go():
        async with SocketPanel(server, certificate(tmp_path, "other.host.test")) as local:
            monkeypatch.setattr(panel, "TRANSPORT", local.transport())
            with pytest.raises(AdapterError) as e:
                await cp().php_version()
            return e.value

    assert run(go()).code == "panel_bad_certificate" and server.requests == []
