"""SemgrepWrapper tests. No network and no real Semgrep: parsing runs on a saved
Semgrep JSON sample from the lab source; the filesystem scope is checked with
synthetic results; the wrapper's drive loop runs against a stubbed run_semgrep."""

import json
from pathlib import Path
from uuid import uuid4

import pytest

from app.core.findings import Severity, Source
from app.tools import semgrep as semgrep_mod
from app.tools.base import Target
from app.tools.semgrep import SemgrepWrapper, classify_semgrep, parse_semgrep_json

FIXTURE = Path(__file__).parent / "fixtures" / "semgrep_juiceshop.json"
ROOT = Path("/opt/sources/juice-shop")


@pytest.fixture(scope="module")
def data():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def findings(data):
    return parse_semgrep_json(data, ROOT, uuid4())


# --- parsing (saved real-shaped output) -------------------------------------------
def test_findings_are_whitebox_with_source_locators(findings):
    assert len(findings) == 2
    for f in findings:
        assert f.source is Source.WHITEBOX and f.tool == "semgrep"
        assert f.file_path and f.line_no and f.line_no >= 1
        assert f.endpoint is None and f.http_param is None and f.service is None  # no black-box locators


def test_sqli_findings_point_at_the_right_source_lines(findings):
    sqli = {(f.file_path, f.line_no) for f in findings if f.type == "sqli"}
    assert sqli == {("routes/search.ts", 23), ("routes/login.ts", 36)}
    assert all(f.severity is Severity.HIGH for f in findings if f.type == "sqli")


def test_evidence_and_raw_carry_the_match(findings):
    f = next(f for f in findings if f.file_path == "routes/search.ts")
    assert "sequelize.query" in f.evidence and f.confidence == 0.7
    assert f.raw["check_id"] == "sequelize-raw-query-sql-injection"


# --- filesystem scope -------------------------------------------------------------
def test_results_outside_the_source_root_are_dropped():
    data = {"results": [
        {"check_id": "x-sql", "path": "routes/search.ts", "start": {"line": 1},
         "extra": {"severity": "ERROR", "metadata": {}}},
        {"check_id": "x-sql", "path": "../../../etc/passwd", "start": {"line": 1},
         "extra": {"severity": "ERROR", "metadata": {}}},
        {"check_id": "x-sql", "path": "/etc/shadow", "start": {"line": 1},
         "extra": {"severity": "ERROR", "metadata": {}}},
    ]}
    out = parse_semgrep_json(data, ROOT, uuid4())
    assert [f.file_path for f in out] == ["routes/search.ts"]  # the two escapes are dropped


# --- classification ---------------------------------------------------------------
@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ({"check_id": "sequelize-raw-query-sql-injection"}, "sqli"),
        ({"check_id": "react-dangerously-set-xss"}, "xss"),
        ({"check_id": "node-child-process-command-injection"}, "command_injection"),
        ({"check_id": "js-eval-code-injection"}, "rce"),
        ({"check_id": "some-generic-rule", "extra": {"metadata": {"cwe": "CWE-89: SQLi"}}}, "sqli"),
        ({"check_id": "some-generic-rule", "extra": {"metadata": {"cwe": ["CWE-200: Info Exposure"]}}}, "info_disclosure"),
        ({"check_id": "unknowable", "extra": {"metadata": {}}}, "unclassified"),
    ],
)
def test_classify_semgrep(result, expected):
    assert classify_semgrep(result) == expected


# --- wrapper drive loop (stubbed semgrep) -----------------------------------------
def test_run_scans_only_the_mapped_root_and_parses(monkeypatch, tmp_path, data):
    captured = {}

    def fake_run(root, *, semgrep_bin, rules_dir, timeout_s):
        captured["root"] = root
        return json.dumps(data)

    monkeypatch.setattr(semgrep_mod, "run_semgrep", fake_run)
    # point the "root" at a real dir so is_dir() passes; results parse relative to it
    monkeypatch.setattr(semgrep_mod, "parse_semgrep_json",
                        lambda d, r, sid, tool="semgrep": parse_semgrep_json(d, ROOT, sid, tool))
    out = SemgrepWrapper().run(Target(source_dir=tmp_path), uuid4())

    assert captured["root"] == tmp_path.resolve()  # scanned only the mapped source
    assert len(out) == 2 and all(f.source is Source.WHITEBOX for f in out)


def test_missing_source_dir_raises(tmp_path):
    from app.tools.semgrep import SemgrepError

    missing = tmp_path / "nope"
    with pytest.raises(SemgrepError):
        SemgrepWrapper().run(Target(source_dir=missing), uuid4())
