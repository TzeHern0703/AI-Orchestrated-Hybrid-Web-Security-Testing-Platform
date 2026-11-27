"""GobusterWrapper tests. No network and no real gobuster: parsing runs on saved
gobuster output from the lab; the scope guard is checked without contacting anything."""

from pathlib import Path
from uuid import uuid4

import pytest

from app.core.findings import Severity, Source
from app.core.safety import OutOfScopeError
from app.tools.base import Target
from app.tools.gobuster import DISCOVERY_TYPE, GobusterWrapper, classify_path, parse_gobuster_output

FIXTURE = Path(__file__).parent / "fixtures" / "gobuster_juiceshop.txt"
BASE = "http://juiceshop:3000"
LAB = Target(base_url=BASE)


@pytest.fixture(scope="module")
def findings():
    return parse_gobuster_output(FIXTURE.read_text(encoding="utf-8"), BASE, uuid4())


def test_discovered_paths_are_blackbox_http_endpoints(findings):
    assert findings
    for f in findings:
        assert f.source is Source.BLACKBOX and f.tool == "gobuster"
        assert f.endpoint.startswith("GET /") and f.service is None  # HTTP, not recon
        assert "juiceshop" not in f.endpoint  # normalised: host dropped
        assert f.http_param is None


def test_endpoints_are_normalised(findings):
    eps = {f.endpoint for f in findings}
    assert "GET /ftp" in eps and "GET /robots.txt" in eps and "GET /metrics" in eps


@pytest.mark.parametrize(
    ("path", "type_", "severity"),
    [
        ("/administration", "exposed_panel", Severity.MEDIUM),
        ("/ftp", "info_disclosure", Severity.MEDIUM),
        ("/backup.zip", "info_disclosure", Severity.MEDIUM),
        ("/.git/config", "info_disclosure", Severity.MEDIUM),
        ("/metrics", "info_disclosure", Severity.LOW),
        ("/video", DISCOVERY_TYPE, Severity.INFO),
        ("/robots.txt", DISCOVERY_TYPE, Severity.INFO),
    ],
)
def test_classify_path(path, type_, severity):
    assert classify_path(path) == (type_, severity)


def test_interesting_exposures_flagged(findings):
    by_ep = {f.endpoint: f for f in findings}
    assert by_ep["GET /administration"].type == "exposed_panel"
    assert by_ep["GET /ftp"].type == "info_disclosure"
    assert by_ep["GET /video"].type == DISCOVERY_TYPE  # ordinary hit stays informational


def test_duplicate_endpoints_collapse():
    dup = "/x (Status: 200) [Size: 10]\n/x (Status: 200) [Size: 10]\n"
    assert len(parse_gobuster_output(dup, BASE, uuid4())) == 1


def test_scope_guard_refuses_non_lab_target():
    with pytest.raises(OutOfScopeError):
        GobusterWrapper().run(Target(base_url="http://example.com"), uuid4())
