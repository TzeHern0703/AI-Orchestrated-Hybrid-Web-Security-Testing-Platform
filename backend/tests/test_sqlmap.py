"""SqlmapWrapper tests. No network and no real sqlmap.

- Parsing runs on saved sqlmap console output (tests/fixtures).
- Request reconstruction runs on the real ZAP sqli candidates from the lab.
- The wrapper's confirmation loop runs against a fake sqlmap (run_sqlmap stubbed),
  proving it targets ONLY the scan's sqli candidates and confirms only the
  injectable ones.
"""

import json
from pathlib import Path
from uuid import uuid4

import pytest

from app.core.findings import Finding, Severity, Source
from app.core.safety import OutOfScopeError
from app.tools import sqlmap as sqlmap_mod
from app.tools.base import Target
from app.tools.sqlmap import SqlmapWrapper, build_request, parse_sqlmap_output
from app.tools.zap import parse_zap_alerts

FIXTURES = Path(__file__).parent / "fixtures"
LAB = Target(base_url="http://juiceshop:3000")


@pytest.fixture(scope="module")
def candidates():
    """The real ZAP sqli candidates from the lab: login `email` and search `q`."""
    alerts = json.loads((FIXTURES / "zap_juiceshop_alerts.json").read_text(encoding="utf-8"))
    cands = [f for f in parse_zap_alerts(alerts, uuid4()) if f.type == "sqli"]
    assert {(c.endpoint, c.http_param) for c in cands} == {
        ("POST /rest/user/login", "email"),
        ("GET /rest/products/search", "q"),
    }
    return cands


def _cand(endpoint, param, vector):
    return Finding(
        scan_id=uuid4(), type="sqli", source=Source.BLACKBOX, tool="zap",
        endpoint=endpoint, http_param=param, severity=Severity.HIGH, confidence=0.3,
        raw={"inputVector": vector},
    )


# --- parsing (saved sqlmap output) ------------------------------------------------
def test_parse_injectable_output():
    result = parse_sqlmap_output((FIXTURES / "sqlmap_injectable.txt").read_text(encoding="utf-8"))
    assert result is not None
    assert result["parameter"] == "q"
    assert result["dbms"] == "SQLite"
    assert "boolean-based blind" in result["techniques"]
    assert "UNION query" in result["techniques"]


def test_parse_not_injectable_output_is_none():
    assert parse_sqlmap_output((FIXTURES / "sqlmap_not_injectable.txt").read_text(encoding="utf-8")) is None


# --- request reconstruction -------------------------------------------------------
def test_build_request_get_query_param(candidates):
    search = next(c for c in candidates if c.http_param == "q")
    req = build_request(search, LAB)
    assert req is not None and req.param == "q"
    assert req.text.startswith("GET /rest/products/search?q=1 HTTP/1.1")
    assert "Host: juiceshop:3000" in req.text


def test_build_request_json_body(candidates):
    login = next(c for c in candidates if c.http_param == "email")
    req = build_request(login, LAB)
    assert req is not None and req.param == "email"
    assert req.text.startswith("POST /rest/user/login HTTP/1.1")
    assert "Content-Type: application/json" in req.text
    assert req.text.rstrip().endswith('{"email": "1"}')


def test_build_request_uses_validated_host_not_candidate_url():
    # even if a candidate's stored URL were tampered, the request targets the lab host
    evil = _cand("GET /x", "q", "querystring")
    evil.raw["url"] = "http://evil.example.com/x?q=1"
    req = build_request(evil, LAB)
    assert req is not None and "Host: juiceshop:3000" in req.text and "evil" not in req.text


def test_build_request_unreconstructable_returns_none():
    assert build_request(_cand("GET /x", "q", "weird-vector"), LAB) is None  # unknown vector
    assert build_request(_cand("GET /x", None, "querystring"), LAB) is None  # no param


# --- confirmation loop (fake sqlmap) ----------------------------------------------
class FakeSqlmap:
    """Returns the injectable transcript only for the chosen param; records calls."""

    def __init__(self, injectable_param):
        self.injectable_param = injectable_param
        self.params: list[str] = []
        self.inj = (FIXTURES / "sqlmap_injectable.txt").read_text(encoding="utf-8")
        self.clean = (FIXTURES / "sqlmap_not_injectable.txt").read_text(encoding="utf-8")

    def __call__(self, request, **kwargs):
        self.params.append(request.param)
        return self.inj if request.param == self.injectable_param else self.clean


def test_confirms_only_injectable_candidates(monkeypatch, candidates):
    fake = FakeSqlmap(injectable_param="q")
    monkeypatch.setattr(sqlmap_mod, "run_sqlmap", fake)
    sid = uuid4()

    findings = SqlmapWrapper(candidates=candidates).run(LAB, sid)

    # both real candidates are reconstructable, so both are tried...
    assert sorted(fake.params) == ["email", "q"]
    # ...but only the injectable one becomes a confirmed finding
    assert len(findings) == 1
    f = findings[0]
    assert (f.type, f.tool, f.source) == ("sqli", "sqlmap", Source.BLACKBOX)
    assert (f.endpoint, f.http_param) == ("GET /rest/products/search", "q")
    assert f.severity is Severity.HIGH and f.confidence == 0.9
    assert f.scan_id == sid
    assert "SQLite" in f.evidence
    assert f.raw["confirmed_from"]["tool"] == "zap"


def test_targets_only_candidates_and_skips_unreconstructable(monkeypatch):
    fake = FakeSqlmap(injectable_param="q")
    monkeypatch.setattr(sqlmap_mod, "run_sqlmap", fake)
    cands = [
        _cand("GET /rest/products/search", "q", "querystring"),
        _cand("GET /x", "weird", "mystery-vector"),  # un-reconstructable: never run
    ]
    findings = SqlmapWrapper(candidates=cands).run(LAB, uuid4())
    assert fake.params == ["q"]  # only the reconstructable candidate was driven
    assert len(findings) == 1


def test_no_candidates_is_a_clean_noop(monkeypatch):
    called = []
    monkeypatch.setattr(sqlmap_mod, "run_sqlmap", lambda *a, **k: called.append(1) or "")
    assert SqlmapWrapper(candidates=[]).run(LAB, uuid4()) == []
    assert called == []  # sqlmap never invoked


def test_scope_guard_refuses_non_lab_target(monkeypatch, candidates):
    called = []
    monkeypatch.setattr(sqlmap_mod, "run_sqlmap", lambda *a, **k: called.append(1) or "")
    with pytest.raises(OutOfScopeError):
        SqlmapWrapper(candidates=candidates).run(Target(base_url="http://example.com"), uuid4())
    assert called == []  # refused before any sqlmap run
