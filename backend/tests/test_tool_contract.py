from uuid import UUID, uuid4

import pytest

from app.core.findings import Finding, Source
from app.core.safety import OutOfScopeError
from app.tools.base import Target, ToolContractError, ToolWrapper
from app.tools.stub import StubWrapper

LAB = Target(base_url="http://juiceshop:3000")


def test_stub_returns_valid_findings():
    scan_id = uuid4()
    findings = StubWrapper().run(LAB, scan_id)
    assert findings and all(isinstance(f, Finding) for f in findings)
    assert all(f.scan_id == scan_id and f.tool == "stub" for f in findings)


@pytest.mark.parametrize(
    "url", ["http://example.com", "http://127.0.0.1:3000", "http://juiceshop.evil.com", "not a url"]
)
def test_non_lab_targets_refused(url):
    with pytest.raises(OutOfScopeError):
        StubWrapper().run(Target(base_url=url), uuid4())


def test_blackbox_requires_base_url():
    with pytest.raises(ValueError):
        StubWrapper().run(Target(), uuid4())


def test_contract_violation_detected():
    class Liar(StubWrapper):
        def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
            return [f.model_copy(update={"tool": "other"}) for f in super()._run(target, scan_id)]

    with pytest.raises(ToolContractError):
        Liar().run(LAB, uuid4())


def test_wrapper_must_implement_run():
    class Incomplete(ToolWrapper):
        name = "x"
        source = Source.WHITEBOX

    with pytest.raises(TypeError):
        Incomplete()  # type: ignore[abstract]


def test_scan_id_mismatch_detected():
    class WrongScan(StubWrapper):
        def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
            return super()._run(target, uuid4())

    with pytest.raises(ToolContractError):
        WrongScan().run(LAB, uuid4())
