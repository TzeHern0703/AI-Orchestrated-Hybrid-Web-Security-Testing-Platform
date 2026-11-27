"""NucleiWrapper tests. No network and no real nuclei: parsing runs on a saved,
untouched nuclei -jsonl capture from the lab Juice Shop (tests/fixtures)."""

import json
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest

from app.core.findings import Severity, Source
from app.core.safety import OutOfScopeError
from app.tools.base import Target
from app.tools.nuclei import FALLBACK_TYPE, NucleiError, NucleiWrapper, classify, parse_nuclei_jsonl

FIXTURE = Path(__file__).parent / "fixtures" / "nuclei_juiceshop.jsonl"
LAB = Target(base_url="http://juiceshop:3000")


@pytest.fixture
def parsed():
    text = FIXTURE.read_text(encoding="utf-8")
    scan_id = uuid4()
    return text, scan_id, parse_nuclei_jsonl(text, scan_id)


def test_every_line_becomes_a_blackbox_finding(parsed):
    text, scan_id, findings = parsed
    assert len(findings) == len(text.strip().splitlines()) == 13
    for f in findings:
        assert f.source is Source.BLACKBOX and f.tool == "nuclei" and f.scan_id == scan_id
        assert f.file_path is None and f.line_no is None  # never white-box locators
        assert f.endpoint.startswith("GET /") and "juiceshop" not in f.endpoint


def test_raw_is_untouched_nuclei_output(parsed):
    text, _, findings = parsed
    assert [f.raw for f in findings] == [json.loads(line) for line in text.strip().splitlines()]


def test_known_juiceshop_findings(parsed):
    _, _, findings = parsed
    by_template = {f.raw["template-id"]: f for f in findings}

    metrics = by_template["prometheus-metrics"]
    assert (metrics.type, metrics.endpoint, metrics.severity) == (
        "info_disclosure", "GET /metrics", Severity.MEDIUM,
    )
    assert by_template["swagger-api"].endpoint == "GET /api-docs/swagger.json"
    assert by_template["owasp-juice-shop-detect"].type == "technology"
    # tagged "tech" but also CWE-200: the tag must win over generic CWE-200
    assert by_template["fingerprinthub-web-fingerprints"].type == "technology"
    assert by_template["missing-sri"].type == "misconfiguration"

    headers = [f for f in findings if f.raw["template-id"] == "http-missing-security-headers"]
    assert len(headers) == 8
    assert {f.type for f in headers} == {"missing_security_header"}
    assert {f.endpoint for f in headers} == {"GET /"}  # "http://juiceshop:3000" -> "/"
    assert all("matcher: " in f.evidence for f in headers)


@pytest.mark.parametrize(
    ("info", "expected"),
    [
        ({"tags": ["cve", "sqli"], "classification": {"cwe-id": ["cwe-89"]}}, "sqli"),
        ({"tags": "xss,generic"}, "xss"),  # nuclei may give tags as a comma string
        ({"tags": ["cve"], "classification": {"cwe-id": ["CWE-22"]}}, "path_traversal"),
        ({"tags": ["lfi", "exposure"]}, "path_traversal"),  # specific beats generic
        ({"tags": ["exposure"], "classification": {"cwe-id": ["cwe-200"]}}, "info_disclosure"),
        ({"classification": {"cwe-id": ["cwe-200"]}}, "info_disclosure"),
        ({"tags": ["something-new"]}, FALLBACK_TYPE),
        ({}, FALLBACK_TYPE),
    ],
)
def test_classify(info, expected):
    assert classify(info) == expected


def test_param_method_and_unknown_severity():
    line = json.dumps({
        "type": "http", "template-id": "t", "matched-at": "http://juiceshop:3000/rest/user/login/?x=1",
        "request": "POST /rest/user/login HTTP/1.1\r\n", "fuzzing_parameter": "email",
        "info": {"name": "T", "severity": "unknown", "tags": ["sqli"]},
    })
    (f,) = parse_nuclei_jsonl(line + "\n\n", uuid4())
    assert (f.endpoint, f.http_param, f.type, f.severity) == (
        "POST /rest/user/login", "email", "sqli", Severity.INFO,
    )


def test_non_http_results_skipped():
    line = json.dumps({"type": "ssl", "matched-at": "juiceshop:443", "info": {}})
    assert parse_nuclei_jsonl(line, uuid4()) == []


# --- running ---------------------------------------------------------------------
@pytest.fixture
def fake_nuclei(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, fake_run.returncode, FIXTURE.read_text("utf-8"), "boom")

    fake_run.returncode = 0
    monkeypatch.setattr(subprocess, "run", fake_run)
    return fake_run, calls


@pytest.mark.parametrize("url", ["http://example.com", "http://10.0.0.5:3000", "http://juiceshop.evil.com"])
def test_scope_guard_refuses_non_lab_target_before_nuclei_starts(fake_nuclei, url):
    _, calls = fake_nuclei
    with pytest.raises(OutOfScopeError):
        NucleiWrapper().run(Target(base_url=url), uuid4())
    assert calls == []  # nuclei was never launched


def test_run_uses_offline_safe_flags(fake_nuclei):
    _, calls = fake_nuclei
    findings = NucleiWrapper().run(LAB, uuid4())
    assert len(findings) == 13
    (cmd,) = calls
    assert cmd[:3] == ["nuclei", "-u", "http://juiceshop:3000"]
    for flag in ("-disable-update-check", "-no-interactsh", "-disable-redirects", "-no-mhe"):
        assert flag in cmd
    assert not any("cves" in arg or "osint" in arg for arg in cmd)


def test_nonzero_exit_raises(fake_nuclei):
    fake_run, _ = fake_nuclei
    fake_run.returncode = 1
    with pytest.raises(NucleiError, match="boom"):
        NucleiWrapper().run(LAB, uuid4())
