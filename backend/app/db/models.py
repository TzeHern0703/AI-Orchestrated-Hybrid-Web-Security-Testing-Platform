"""ORM tables. `FindingRecord` mirrors `app.core.findings.Finding` field-for-field,
so `FindingRecord(**finding.model_dump())` and `Finding.model_validate(record)`
both work. Keep them in sync (tests/test_findings.py checks it)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ScanRecord(Base):
    __tablename__ = "scans"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    target: Mapped[str] = mapped_column(String(255))  # lab hostname, e.g. "juiceshop"
    status: Mapped[str] = mapped_column(String(16), server_default="queued")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    # How the scan chose its tools: "fixed" (linear pipeline) | "ai" (orchestrated).
    mode: Mapped[str] = mapped_column(String(8), server_default="fixed")
    # Per-tool outcomes in run order: list of app.core.scans.ToolRun dicts.
    tool_runs: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, server_default="[]")
    # The A-vs-C bridge comparison for this scan (see core/bridge_compare.py); {} if none.
    bridge_comparison: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}")
    # AI orchestrator decision log (one entry per step); [] in fixed mode.
    decision_log: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, server_default="[]")

    __table_args__ = (
        CheckConstraint("status IN ('queued', 'running', 'done', 'failed')", name="status"),
        CheckConstraint("mode IN ('fixed', 'ai')", name="mode"),
    )


class FindingRecord(Base):
    __tablename__ = "findings"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    # Indexed via ix_findings_scan_id_type below (scan_id is its leading column).
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(64))  # normalised vuln class (correlation key)
    source: Mapped[str] = mapped_column(String(16))  # "blackbox" | "whitebox"
    tool: Mapped[str] = mapped_column(String(64))

    # Black-box locators: EITHER an HTTP endpoint OR a recon service (NULL for
    # white-box rows). See Finding for the rule.
    endpoint: Mapped[str | None] = mapped_column(Text)  # e.g. "GET /rest/products/search"
    http_param: Mapped[str | None] = mapped_column(String(255))  # e.g. "q" (only with endpoint)
    service: Mapped[str | None] = mapped_column(Text)  # recon: e.g. "juiceshop:3000/tcp http"

    # White-box locators: where in the source tree (NULL for black-box rows).
    file_path: Mapped[str | None] = mapped_column(Text)  # repo-relative, e.g. "routes/search.ts"
    line_no: Mapped[int | None] = mapped_column(Integer)  # 1-based

    severity: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[float] = mapped_column(Float)
    evidence: Mapped[str] = mapped_column(Text, server_default="")
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint("source IN ('blackbox', 'whitebox')", name="source"),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')", name="severity"
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="confidence_range"),
        CheckConstraint("line_no IS NULL OR line_no >= 1", name="line_no_positive"),
        CheckConstraint(
            "(source = 'blackbox' AND file_path IS NULL AND line_no IS NULL"
            " AND ((endpoint IS NOT NULL AND service IS NULL)"
            "      OR (service IS NOT NULL AND endpoint IS NULL AND http_param IS NULL)))"
            " OR (source = 'whitebox' AND file_path IS NOT NULL"
            " AND endpoint IS NULL AND http_param IS NULL AND service IS NULL)",
            name="locators_match_source",
        ),
        # The correlation engine pulls one scan's findings of a given class.
        Index("ix_findings_scan_id_type", "scan_id", "type"),
    )


class CorrelationRecord(Base):
    """One correlated vulnerability for a scan: the output of the correlation engine.

    Mirrors `app.core.correlation.Correlation` (minus `finding_ids`, which live in the
    `correlation_findings` join). A correlation groups >=1 contributing Finding.
    """

    __tablename__ = "correlations"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(64))  # the shared vuln class
    status: Mapped[str] = mapped_column(String(16))  # confirmed | blackbox_only | whitebox_only
    confidence: Mapped[float] = mapped_column(Float)
    rationale: Mapped[str] = mapped_column(Text, server_default="")  # why this status/score

    # Representative locators (the linked findings carry the full detail).
    endpoint: Mapped[str | None] = mapped_column(Text)
    http_param: Mapped[str | None] = mapped_column(String(255))
    file_path: Mapped[str | None] = mapped_column(Text)
    line_no: Mapped[int | None] = mapped_column(Integer)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint(
            "status IN ('confirmed', 'blackbox_only', 'whitebox_only')", name="status"
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="confidence_range"),
        CheckConstraint("line_no IS NULL OR line_no >= 1", name="line_no_positive"),
        Index("ix_correlations_scan_id", "scan_id"),
    )


class CorrelationFindingRecord(Base):
    """Join: which Findings a Correlation groups (>=1 per correlation)."""

    __tablename__ = "correlation_findings"

    correlation_id: Mapped[UUID] = mapped_column(
        ForeignKey("correlations.id", ondelete="CASCADE"), primary_key=True
    )
    finding_id: Mapped[UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
