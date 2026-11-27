"""NmapWrapper tests. No network and no real nmap: parsing runs on a saved nmap XML
sample from the lab; the scope guard is checked without contacting anything."""

from pathlib import Path
from uuid import uuid4

import pytest

from app.core.findings import Severity, Source
from app.core.safety import OutOfScopeError
from app.tools.base import Target
from app.tools.nmap import RECON_TYPE, NmapWrapper, parse_nmap_xml

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_juiceshop.xml"
LAB = Target(base_url="http://juiceshop:3000")


@pytest.fixture(scope="module")
def findings():
    return parse_nmap_xml(FIXTURE.read_text(encoding="utf-8"), "juiceshop", uuid4())


def test_only_open_ports_become_findings(findings):
    assert len(findings) == 1  # port 80 is closed and dropped


def test_recon_findings_use_service_locator_not_endpoint(findings):
    (f,) = findings
    assert f.source is Source.BLACKBOX and f.tool == "nmap"
    assert f.type == RECON_TYPE == "open_port"
    assert f.service == "juiceshop:3000/tcp http"
    assert f.endpoint is None and f.http_param is None  # never an HTTP endpoint
    assert f.file_path is None  # never a white-box locator
    assert f.severity is Severity.INFO


def test_version_banner_in_evidence_and_raw(findings):
    (f,) = findings
    assert "Node.js Express framework" in f.evidence
    assert f.raw["port"] == "3000" and f.raw["product"] == "Node.js Express framework"


def test_scope_guard_refuses_non_lab_target():
    with pytest.raises(OutOfScopeError):
        NmapWrapper().run(Target(base_url="http://example.com"), uuid4())
