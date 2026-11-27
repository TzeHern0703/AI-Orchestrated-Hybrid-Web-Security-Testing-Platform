"""Trivial wrapper used to exercise the ToolWrapper contract. Performs no I/O."""

from uuid import UUID

from app.core.findings import Finding, Severity, Source
from app.tools.base import Target, ToolWrapper


class StubWrapper(ToolWrapper):
    name = "stub"
    source = Source.BLACKBOX

    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        return [
            Finding(
                scan_id=scan_id,
                type="sqli",
                source=self.source,
                tool=self.name,
                endpoint="GET /rest/products/search",
                http_param="q",
                severity=Severity.INFO,
                confidence=0.0,
                evidence=f"stub finding for {target.base_url}",
            )
        ]
