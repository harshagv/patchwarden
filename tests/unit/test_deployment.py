"""The Docker deployment: what docker-compose.yml promises, and a health check that notices a dead database."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from sqlalchemy.exc import OperationalError

PROJECT = Path(__file__).resolve().parents[2]
DEFAULT_PREFIX = "172.30.250"


@pytest.fixture(scope="module")
def compose() -> dict:
    return yaml.safe_load((PROJECT / "docker-compose.yml").read_text())


def _filled(value: str) -> str:
    """The value compose uses when .env sets neither TRUSTED_PROXIES nor COMPOSE_NET_PREFIX."""
    value = value.replace("${COMPOSE_NET_PREFIX:-%s}" % DEFAULT_PREFIX, DEFAULT_PREFIX)
    return re.sub(r"\$\{TRUSTED_PROXIES:-([^}]*)\}", r"\1", value)


def test_both_services_come_back_after_a_crash_or_reboot(compose):
    assert {name: s.get("restart") for name, s in compose["services"].items()} == {
        "db": "unless-stopped", "app": "unless-stopped"}


def test_backups_are_on_a_volume_the_app_user_can_write_to(compose):
    app = compose["services"]["app"]
    volumes = dict(v.split(":") for v in app["volumes"])
    assert "appdata" in compose["volumes"] and volumes["appdata"] == "/app/data"
    assert app["environment"]["BACKUP_DIR"].startswith("/app/data/")
    # Docker copies the folder's owner to a new volume, so the image must hold it before the chown.
    assert re.search(r"mkdir data && chown -R patchwarden /app", (PROJECT / "Dockerfile").read_text())


def test_a_proxy_on_the_server_is_trusted_and_the_port_stays_private(compose):
    """Without this every visitor shares one address: ten wrong logins by one of them locked everyone out."""
    app, net = compose["services"]["app"], compose["networks"]["default"]["ipam"]["config"][0]
    assert _filled(app["environment"]["TRUSTED_PROXIES"]) == _filled(net["gateway"]) == f"{DEFAULT_PREFIX}.1"
    assert _filled(net["subnet"]) == f"{DEFAULT_PREFIX}.0/24"
    # Trusting the gateway is only safe while nobody outside the server can reach the port.
    assert app["ports"] and all(p.startswith("127.0.0.1:") for p in app["ports"])
    assert "ports" not in compose["services"]["db"]


def test_health_check_notices_when_the_database_is_down(client, monkeypatch):
    assert client.get("/healthz").json() == {"status": "ok"}

    def refuse():
        raise OperationalError("SELECT 1", {}, Exception("connection to db:5432 failed"))

    monkeypatch.setattr(client.app.state.engine, "connect", refuse)
    r = client.get("/healthz")
    assert r.status_code == 503
    assert r.json() == {"error": "database_unavailable", "message": "The database is not answering."}
