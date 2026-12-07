"""API scope checks. A rejected target is refused before any DB write or enqueue,
so these run without Postgres or Redis."""

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.safety import OutOfScopeError, lab_base_url
from app.core.scans import ScanStatus
from app.db.session import get_db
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


# --- POST /scans/{id}/cancel ---------------------------------------------------------------
# These exercise the endpoint logic without Postgres/Redis: a fake DB session returns a stub
# scan, and Celery's revoke is mocked so no broker is touched.

class _FakeScan:
    def __init__(self, status):
        self.id, self.status, self.error, self.finished_at = uuid4(), status, None, None


class _FakeDB:
    def __init__(self, scan):
        self.scan, self.committed = scan, False

    def get(self, _model, _pk):
        return self.scan

    def refresh(self, _obj):
        pass

    def commit(self):
        self.committed = True


def _mock_revoke(monkeypatch):
    import app.workers.celery_app as cel
    calls = []
    monkeypatch.setattr(cel.celery_app.control, "revoke", lambda *a, **k: calls.append((a, k)))
    return calls


@pytest.fixture
def _override_db():
    def _set(scan_or_none):
        app.dependency_overrides[get_db] = lambda: _FakeDB(scan_or_none)
    yield _set
    app.dependency_overrides.pop(get_db, None)


@pytest.mark.parametrize("status", ["queued", "running"])
def test_cancel_running_scan_revokes_and_marks_failed(status, monkeypatch, _override_db):
    scan = _FakeScan(status)
    _override_db(scan)
    calls = _mock_revoke(monkeypatch)

    r = client.post(f"/scans/{scan.id}/cancel")

    assert r.status_code == 200
    assert r.json()["status"] == "failed"
    assert scan.status == ScanStatus.FAILED and scan.error == "canceled by user"
    assert scan.finished_at is not None
    # revoked the exact task (task_id == scan id), with terminate so a running task is killed
    assert calls and calls[0][0][0] == str(scan.id) and calls[0][1]["terminate"] is True


@pytest.mark.parametrize("status", ["done", "failed"])
def test_cancel_finished_scan_is_409(status, monkeypatch, _override_db):
    scan = _FakeScan(status)
    _override_db(scan)
    calls = _mock_revoke(monkeypatch)

    r = client.post(f"/scans/{scan.id}/cancel")

    assert r.status_code == 409
    assert calls == []  # never try to revoke a finished scan


def test_cancel_missing_scan_is_404(monkeypatch, _override_db):
    _override_db(None)
    _mock_revoke(monkeypatch)
    r = client.post(f"/scans/{uuid4()}/cancel")
    assert r.status_code == 404
