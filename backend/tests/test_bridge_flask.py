"""FlaskOpenAPIBridge (VAmPI's Python/connexion stack) tests: OpenAPI operationId ->
view file, follow the view's imports to the model, path-param templatizing, and that a
concrete black-box sqli + a source sqli in the model correlate to CONFIRMED."""

from uuid import uuid4

import pytest

from app.core.bridges.flask_openapi import FlaskOpenAPIBridge
from app.core.correlation import CorrelationStatus, correlate
from app.core.findings import Finding, Severity, Source

SPEC = """
openapi: 3.0.1
paths:
  /users/v1/{username}:
    get:
      operationId: api_views.users.get_by_username
    delete:
      operationId: api_views.users.delete_user
  /users/v1/_debug:
    get:
      operationId: api_views.users.debug
  /books/v1:
    get:
      operationId: api_views.books.get_all_books
"""


@pytest.fixture()
def source(tmp_path):
    (tmp_path / "openapi_specs").mkdir()
    (tmp_path / "openapi_specs" / "openapi3.yml").write_text(SPEC, encoding="utf-8")
    (tmp_path / "api_views").mkdir()
    # the view imports the model where the SQLi actually lives
    (tmp_path / "api_views" / "users.py").write_text(
        "from models.user_model import User\n\ndef get_by_username(u):\n    return User.get_user(u)\n",
        encoding="utf-8")
    (tmp_path / "api_views" / "books.py").write_text("def get_all_books():\n    return []\n", encoding="utf-8")
    (tmp_path / "models").mkdir()
    (tmp_path / "models" / "user_model.py").write_text(
        "class User:\n    def get_user(u):\n        return 1\n", encoding="utf-8")
    return tmp_path


@pytest.fixture()
def bridge(source):
    return FlaskOpenAPIBridge(source)


def test_view_file_maps_to_its_endpoints(bridge):
    eps = bridge.endpoints_for("api_views/users.py")
    assert "GET /users/v1/{username}" in eps and "DELETE /users/v1/{username}" in eps
    assert bridge.endpoints_for("api_views/books.py") == ["GET /books/v1"]


def test_imported_model_file_inherits_the_view_endpoints(bridge):
    # the SQLi is in the model, reached via the view -> it must map to the view's endpoints
    assert "GET /users/v1/{username}" in bridge.endpoints_for("models/user_model.py")


def test_templatize_rewrites_concrete_paths_but_keeps_fixed_ones(bridge):
    assert bridge.templatize_endpoint("GET /users/v1/name1") == "GET /users/v1/{username}"
    assert bridge.templatize_endpoint("GET /users/v1/'") == "GET /users/v1/{username}"  # ZAP's injected path
    assert bridge.templatize_endpoint("GET /users/v1/_debug") == "GET /users/v1/_debug"  # fixed path kept
    assert bridge.templatize_endpoint("GET /books/v1") == "GET /books/v1"


def test_crossstack_confirmed_correlation_after_templatizing(bridge):
    sid = uuid4()
    bb = Finding(scan_id=sid, type="sqli", source=Source.BLACKBOX, tool="zap",
                 endpoint="GET /users/v1/'", http_param="username", severity=Severity.HIGH, confidence=0.3)
    wb = Finding(scan_id=sid, type="sqli", source=Source.WHITEBOX, tool="semgrep",
                 file_path="models/user_model.py", line_no=72, severity=Severity.HIGH, confidence=0.7)
    # tasks templatizes black-box endpoints with the bridge before correlating
    bb_t = bb.model_copy(update={"endpoint": bridge.templatize_endpoint(bb.endpoint)})

    corrs = correlate(sid, [bb_t, wb], bridge)
    confirmed = [c for c in corrs if c.status is CorrelationStatus.CONFIRMED]
    assert len(confirmed) == 1
    c = confirmed[0]
    assert c.type == "sqli" and c.endpoint == "GET /users/v1/{username}"
    assert c.file_path == "models/user_model.py" and c.line_no == 72
    assert {bb.id, wb.id} == set(c.finding_ids)
