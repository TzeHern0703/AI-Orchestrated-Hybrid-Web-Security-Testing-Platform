from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.core.findings import Finding, Severity, Source
from app.db.models import FindingRecord


def _bb(**kw):
    base = dict(
        scan_id=uuid4(), type="xss", source=Source.BLACKBOX, tool="t",
        endpoint="GET /search", severity=Severity.LOW, confidence=0.5,
    )
    return Finding(**(base | kw))


def _wb(**kw):
    base = dict(
        scan_id=uuid4(), type="xss", source=Source.WHITEBOX, tool="t",
        file_path="routes/search.ts", line_no=10, severity=Severity.LOW, confidence=0.5,
    )
    return Finding(**(base | kw))


def _recon(**kw):
    base = dict(
        scan_id=uuid4(), type="open_port", source=Source.BLACKBOX, tool="nmap",
        endpoint=None, service="juiceshop:3000/tcp http", severity=Severity.INFO, confidence=0.5,
    )
    return Finding(**(base | kw))


def test_valid_findings():
    assert _bb().endpoint == "GET /search"
    assert _wb().line_no == 10
    assert _recon().service == "juiceshop:3000/tcp http" and _recon().endpoint is None


@pytest.mark.parametrize(
    "make",
    [
        lambda: _bb(endpoint=None),  # black-box needs a locator...
        lambda: _recon(service=None),  # ...and recon needs its own
        lambda: _bb(service="h:1/tcp"),  # not both endpoint AND service
        lambda: _recon(http_param="q"),  # recon has no HTTP param
        lambda: _wb(service="h:1/tcp"),  # white-box has no black-box locators
        lambda: _bb(file_path="x.py"),
        lambda: _wb(file_path=None),
        lambda: _wb(http_param="q"),
        lambda: _bb(confidence=1.5),
        lambda: _wb(line_no=0),
        lambda: _bb(type="SQL Injection"),  # must be a normalised class
    ],
)
def test_invalid_findings_rejected(make):
    with pytest.raises(ValidationError):
        make()


def test_recon_round_trips_through_orm():
    f = _recon()
    assert Finding.model_validate(FindingRecord(**f.model_dump())) == f


def test_orm_mirrors_domain_model():
    assert set(Finding.model_fields) == set(FindingRecord.__table__.columns.keys())


def test_round_trip_through_orm_object():
    f = _wb()
    assert Finding.model_validate(FindingRecord(**f.model_dump())) == f
