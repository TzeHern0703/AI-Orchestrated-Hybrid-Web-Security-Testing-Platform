"""BanditWrapper tests. No network, no real bandit: parsing runs on a saved Bandit JSON
sample; the Python-only gate (no-op on non-Python targets) and the filesystem scope are
checked without running anything."""

import json
from pathlib import Path
from uuid import uuid4

import pytest

from app.core.findings import Severity, Source
from app.tools import bandit as bandit_mod
from app.tools.bandit import BanditWrapper, classify_bandit, parse_bandit_json
from app.tools.base import Target

FIXTURE = Path(__file__).parent / "fixtures" / "bandit_vampi.json"
ROOT = Path("/opt/sources/vampi")


@pytest.fixture(scope="module")
def data():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


# --- parsing (saved real-shaped output) -------------------------------------------
def test_bandit_sqli_is_a_whitebox_finding(data):
    (f,) = parse_bandit_json(data, ROOT, uuid4())
    assert f.type == "sqli" and f.source is Source.WHITEBOX and f.tool == "bandit"
    assert f.file_path == "models/user_model.py" and f.line_no == 72
    assert f.endpoint is None and f.http_param is None and f.service is None  # no black-box locators
    assert f.severity is Severity.MEDIUM and f.confidence == 0.5
    assert f.raw["test_id"] == "B608"


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ({"test_id": "B608"}, "sqli"),
        ({"test_id": "B602"}, "command_injection"),
        ({"test_id": "B307"}, "rce"),
        ({"test_id": "B999", "issue_cwe": {"id": 89}}, "sqli"),  # unknown id -> CWE
        ({"test_id": "B999", "issue_cwe": {"id": 200}}, "info_disclosure"),
        ({"test_id": "B999", "issue_cwe": {"id": 0}}, "unclassified"),
    ],
)
def test_classify_bandit(result, expected):
    assert classify_bandit(result) == expected


def test_results_outside_source_root_are_dropped():
    data = {"results": [
        {"filename": "/opt/sources/vampi/models/user_model.py", "line_number": 72,
         "test_id": "B608", "issue_severity": "MEDIUM", "issue_confidence": "MEDIUM"},
        {"filename": "/etc/passwd", "line_number": 1,
         "test_id": "B608", "issue_severity": "HIGH", "issue_confidence": "HIGH"},
    ]}
    out = parse_bandit_json(data, ROOT, uuid4())
    assert [f.file_path for f in out] == ["models/user_model.py"]  # the escape is dropped


# --- Python-only gate -------------------------------------------------------------
def test_non_python_target_is_a_clean_noop(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(bandit_mod, "run_bandit", lambda *a, **k: called.append(1) or "{}")
    # juiceshop is configured as typescript -> bandit must not run
    out = BanditWrapper().run(Target(base_url="http://juiceshop:3000", source_dir=tmp_path), uuid4())
    assert out == [] and called == []


def test_python_target_runs_bandit_and_parses(monkeypatch, tmp_path, data):
    monkeypatch.setattr(bandit_mod, "run_bandit", lambda *a, **k: json.dumps(data))
    monkeypatch.setattr(bandit_mod, "parse_bandit_json",
                        lambda d, r, sid, tool="bandit": parse_bandit_json(d, ROOT, sid, tool))
    out = BanditWrapper().run(Target(base_url="http://vampi:5000", source_dir=tmp_path), uuid4())
    assert len(out) == 1 and out[0].type == "sqli" and out[0].source is Source.WHITEBOX
