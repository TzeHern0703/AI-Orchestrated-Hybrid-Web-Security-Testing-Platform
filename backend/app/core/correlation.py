"""The correlation engine — the project's core research contribution.

After all tools run, this joins the two worlds: a white-box (source) finding and a
black-box (runtime) finding for the SAME vulnerability class on the SAME endpoint are
grouped into a `confirmed` correlation; unmatched findings become `blackbox_only` or
`whitebox_only`. The endpoint for a white-box finding comes from a pluggable Bridge
(file -> endpoint), so matching reduces to `type` + `endpoint` string equality — the
same normalised key every black-box tool already agrees on.

Confidence is simple, rule-based and fully explainable (no ML); every score carries a
`rationale`. See `_score_*` and CLAUDE.md.
"""

from collections import defaultdict
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from app.core.bridges.base import Bridge
from app.core.findings import Finding, Source
from app.core.taxonomy import FALLBACK_TYPE

# Classes that never correlate. Recon/discovery/informational types have no source
# counterpart (they would only ever be blackbox_only noise). The `unclassified` FALLBACK_TYPE
# is excluded too: it means "no tool could classify this", so two findings sharing it is NOT
# evidence of the same vulnerability — matching on it produces spurious `confirmed`
# correlations (e.g. a weak-JWT-key Bandit finding + an unlabeled ZAP login alert joined only
# by the fallback type), which is a false positive, the opposite of this engine's purpose.
NON_CORRELATABLE_TYPES = frozenset({"open_port", "content_discovery", "technology", FALLBACK_TYPE})


class CorrelationStatus(StrEnum):
    CONFIRMED = "confirmed"  # white-box AND black-box agree on type + endpoint
    BLACKBOX_ONLY = "blackbox_only"  # runtime finding with no source match
    WHITEBOX_ONLY = "whitebox_only"  # source finding with no runtime match


class Correlation(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    scan_id: UUID
    type: str
    status: CorrelationStatus
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = ""
    # Representative locators; linked findings carry the full detail.
    endpoint: str | None = None
    http_param: str | None = None
    file_path: str | None = None
    line_no: int | None = None
    finding_ids: list[UUID] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def _is_proven_exploit(f: Finding) -> bool:
    """A black-box finding that is a confirmed exploit, not a mere detector signal."""
    return f.tool == "sqlmap" or f.confidence >= 0.9


# --- confidence rules (explainable) -----------------------------------------------
def _score_confirmed(bbs: list[Finding]) -> tuple[float, str]:
    if any(_is_proven_exploit(f) for f in bbs):
        tools = sorted({f.tool for f in bbs if _is_proven_exploit(f)})
        return 0.95, f"confirmed: source matches a runtime finding proven by a real exploit ({', '.join(tools)})"
    return 0.85, "confirmed: source matches a runtime detector finding (not exploit-proven)"


def _score_blackbox_only(bbs: list[Finding]) -> tuple[float, str]:
    if any(f.tool == "sqlmap" for f in bbs):
        return 0.70, "blackbox_only: proven exploit (sqlmap) but no white-box source match"
    if max((f.confidence for f in bbs), default=0.0) >= 0.5:
        return 0.50, "blackbox_only: runtime detector finding, no white-box source match"
    return 0.40, "blackbox_only: low-confidence detector candidate, no white-box source match"


def _score_whitebox_only(bridged: bool) -> tuple[float, str]:
    if bridged:
        return 0.30, "whitebox_only: source maps to an endpoint but no runtime finding there (reachability unconfirmed)"
    return 0.30, "whitebox_only: source serves no known endpoint (e.g. example/fixture code); not reachable at runtime"


def correlate(scan_id: UUID, findings: list[Finding], bridge: Bridge | None) -> list[Correlation]:
    """Group a scan's findings into confirmed / blackbox_only / whitebox_only correlations."""
    bb = [f for f in findings
          if f.source is Source.BLACKBOX and f.endpoint and f.type not in NON_CORRELATABLE_TYPES]
    wb = [f for f in findings
          if f.source is Source.WHITEBOX and f.type not in NON_CORRELATABLE_TYPES]

    wb_eps: dict[UUID, set[str]] = {
        f.id: set(bridge.endpoints_for(f.file_path)) if bridge and f.file_path else set() for f in wb
    }
    bb_by_key: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in bb:
        bb_by_key[(f.type, f.endpoint)].append(f)  # type: ignore[arg-type]
    wb_by_key: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in wb:
        for ep in wb_eps[f.id]:
            wb_by_key[(f.type, ep)].append(f)

    correlations: list[Correlation] = []
    used_bb: set[UUID] = set()
    used_wb: set[UUID] = set()

    # confirmed: a (type, endpoint) key seen on BOTH sides
    for key in sorted(set(bb_by_key) & set(wb_by_key)):
        vuln_type, endpoint = key
        bbs, wbs = bb_by_key[key], wb_by_key[key]
        confidence, rationale = _score_confirmed(bbs)
        rep = wbs[0]
        correlations.append(Correlation(
            scan_id=scan_id, type=vuln_type, status=CorrelationStatus.CONFIRMED,
            confidence=confidence, rationale=rationale,
            endpoint=endpoint,
            http_param=next((b.http_param for b in bbs if b.http_param), None),
            file_path=rep.file_path, line_no=rep.line_no,
            finding_ids=[f.id for f in bbs] + [f.id for f in wbs],
        ))
        used_bb.update(f.id for f in bbs)
        used_wb.update(f.id for f in wbs)

    # blackbox_only: unmatched runtime findings, grouped by (type, endpoint, param)
    bb_only: dict[tuple[str, str, str | None], list[Finding]] = defaultdict(list)
    for f in bb:
        if f.id not in used_bb:
            bb_only[(f.type, f.endpoint, f.http_param)].append(f)  # type: ignore[index]
    for (vuln_type, endpoint, param), fs in bb_only.items():
        confidence, rationale = _score_blackbox_only(fs)
        correlations.append(Correlation(
            scan_id=scan_id, type=vuln_type, status=CorrelationStatus.BLACKBOX_ONLY,
            confidence=confidence, rationale=rationale,
            endpoint=endpoint, http_param=param, finding_ids=[f.id for f in fs],
        ))

    # whitebox_only: unmatched source findings, one per finding
    for f in wb:
        if f.id in used_wb:
            continue
        confidence, rationale = _score_whitebox_only(bool(wb_eps[f.id]))
        correlations.append(Correlation(
            scan_id=scan_id, type=f.type, status=CorrelationStatus.WHITEBOX_ONLY,
            confidence=confidence, rationale=rationale,
            file_path=f.file_path, line_no=f.line_no, finding_ids=[f.id],
        ))

    return correlations
