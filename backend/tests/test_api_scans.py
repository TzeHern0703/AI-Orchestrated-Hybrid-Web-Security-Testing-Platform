"""API scope checks. A rejected target is refused before any DB write or enqueue,
so these run without Postgres or Redis."""

import pytest
from fastapi.testclient import TestClient

from app.core.safety import OutOfScopeError, lab_base_url
from app.main import app

client = TestClient(app)


@pytest.mark.parametrize(
    "target", ["example.com", "http://juiceshop:3000", "127.0.0.1", "juiceshop.evil.com", "localhost"]
)
def test_post_scan_rejects_non_lab_target(target):
    r = client.post("/scans", json={"target": target})
    assert r.status_code == 403
    assert "not a lab target" in r.json()["detail"]


def test_post_scan_validates_body():
    assert client.post("/scans", json={}).status_code == 422


def test_lab_base_url_resolves_known_target():
    assert lab_base_url(" JuiceShop ") == "http://juiceshop:3000"


def test_lab_base_url_rejects_mapping_that_points_off_lab(monkeypatch):
    from app.core import config

    settings = config.Settings(
        lab_allowed_hosts="juiceshop", lab_target_urls="juiceshop=http://example.com"
    )
    monkeypatch.setattr("app.core.safety.get_settings", lambda: settings)
    with pytest.raises(OutOfScopeError):
        lab_base_url("juiceshop")
