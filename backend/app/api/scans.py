from collections import Counter, defaultdict
from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.correlation import CorrelationStatus
from app.core.findings import Finding
from app.core.safety import OutOfScopeError, lab_base_url
from app.core.scans import ScanStatus, ToolRun
from app.db.models import CorrelationFindingRecord, CorrelationRecord, FindingRecord, ScanRecord
from app.db.session import get_db

router = APIRouter(prefix="/scans", tags=["scans"])


class ScanMode(StrEnum):
    FIXED = "fixed"  # linear pipeline (default)
    AI = "ai"        # AI-orchestrated (with fixed-pipeline fallback)


class ScanCreate(BaseModel):
    target: str = Field(min_length=1, max_length=255, examples=["juiceshop"])
    mode: ScanMode = ScanMode.FIXED


class ScanCreated(BaseModel):
    scan_id: UUID
    status: ScanStatus


class CorrelationOut(BaseModel):
    id: UUID
    type: str
    status: CorrelationStatus
    confidence: float
    rationale: str
    endpoint: str | None
    http_param: str | None
    file_path: str | None
    line_no: int | None
    finding_ids: list[UUID]  # the findings this correlation groups


class CorrelationSummary(BaseModel):
    # Makes the false-positive reduction visible, e.g. by_type["sqli"] =
    # {"confirmed": 2, "whitebox_only": 4}.
    by_status: dict[str, int]
    by_type: dict[str, dict[str, int]]


class ScanDetail(BaseModel):
    scan_id: UUID
    target: str
    status: ScanStatus
    mode: ScanMode
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    tool_runs: list[ToolRun]  # per-tool outcomes, in run order
    findings: list[Finding]
    correlations: list[CorrelationOut]  # confirmed / blackbox_only / whitebox_only
    correlation_summary: CorrelationSummary
    bridge_comparison: dict  # A-vs-C: per-bridge confirmed sets, agreements, timing
    decision_log: list[dict]  # AI orchestrator steps (empty in fixed mode)


@router.post("", status_code=status.HTTP_202_ACCEPTED, response_model=ScanCreated)
def create_scan(body: ScanCreate, db: Session = Depends(get_db)) -> ScanCreated:
    target = body.target.strip().lower()
    try:
        lab_base_url(target)  # reject before anything is stored or queued
    except OutOfScopeError as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    scan = ScanRecord(id=uuid4(), target=target, status=ScanStatus.QUEUED, mode=body.mode)
    db.add(scan)
    db.commit()

    from app.workers.tasks import run_scan  # lazy: keeps API import light

    try:
        # task_id == scan id so POST /scans/{id}/cancel can revoke this exact task.
        run_scan.apply_async((str(scan.id),), task_id=str(scan.id))
    except Exception as exc:  # broker down: don't leave a scan queued forever
        scan.status, scan.error = ScanStatus.FAILED, f"enqueue failed: {exc}"
        db.commit()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "task queue unavailable") from exc
    return ScanCreated(scan_id=scan.id, status=ScanStatus(scan.status))


@router.post("/{scan_id}/cancel", response_model=ScanCreated)
def cancel_scan(scan_id: UUID, db: Session = Depends(get_db)) -> ScanCreated:
    """Stop a queued/running scan: revoke its Celery task (task_id == scan id) and mark it
    failed with error="canceled by user". Findings from tools that already finished are kept
    (each commits as it completes). A scan that is already done/failed -> 409."""
    scan = db.get(ScanRecord, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    if ScanStatus(scan.status) not in (ScanStatus.QUEUED, ScanStatus.RUNNING):
        raise HTTPException(status.HTTP_409_CONFLICT, f"scan is {scan.status}, not running")

    from app.workers.celery_app import celery_app  # lazy: keeps API import light

    try:
        # terminate=True also kills the task if it is already running (SIGTERM the worker
        # child); for a still-queued task it prevents it from starting.
        celery_app.control.revoke(str(scan_id), terminate=True, signal="SIGTERM")
    except Exception:  # broker hiccup: still record the user's intent below
        pass

    db.refresh(scan)  # only cancel if it hasn't finished in the meantime
    if ScanStatus(scan.status) in (ScanStatus.QUEUED, ScanStatus.RUNNING):
        scan.status, scan.error, scan.finished_at = ScanStatus.FAILED, "canceled by user", datetime.now(UTC)
        db.commit()
    return ScanCreated(scan_id=scan.id, status=ScanStatus(scan.status))


class ScanListItem(BaseModel):
    scan_id: UUID
    target: str
    mode: ScanMode
    status: ScanStatus
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    findings: int
    confirmed: int
    blackbox_only: int
    whitebox_only: int


@router.get("", response_model=list[ScanListItem])
def list_scans(db: Session = Depends(get_db)) -> list[ScanListItem]:
    """Additive, read-only: scans (newest first) with finding + correlation-bucket counts."""
    scans = db.scalars(select(ScanRecord).order_by(ScanRecord.created_at.desc())).all()
    finding_counts = dict(
        db.execute(select(FindingRecord.scan_id, func.count()).group_by(FindingRecord.scan_id)).all()
    )
    bucket_counts: dict[UUID, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for sid, bucket, n in db.execute(
        select(CorrelationRecord.scan_id, CorrelationRecord.status, func.count())
        .group_by(CorrelationRecord.scan_id, CorrelationRecord.status)
    ):
        bucket_counts[sid][bucket] = n
    return [
        ScanListItem(
            scan_id=s.id, target=s.target, mode=ScanMode(s.mode), status=ScanStatus(s.status),
            created_at=s.created_at, started_at=s.started_at, finished_at=s.finished_at,
            findings=finding_counts.get(s.id, 0),
            confirmed=bucket_counts[s.id].get("confirmed", 0),
            blackbox_only=bucket_counts[s.id].get("blackbox_only", 0),
            whitebox_only=bucket_counts[s.id].get("whitebox_only", 0),
        )
        for s in scans
    ]


@router.get("/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: UUID, db: Session = Depends(get_db)) -> ScanDetail:
    scan = db.get(ScanRecord, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    rows = db.scalars(
        select(FindingRecord)
        .where(FindingRecord.scan_id == scan_id)
        .order_by(FindingRecord.created_at, FindingRecord.id)
    )
    corr_rows = db.scalars(
        select(CorrelationRecord)
        .where(CorrelationRecord.scan_id == scan_id)
        .order_by(CorrelationRecord.status, CorrelationRecord.confidence.desc())
    ).all()
    links = db.execute(
        select(CorrelationFindingRecord.correlation_id, CorrelationFindingRecord.finding_id)
        .join(CorrelationRecord, CorrelationRecord.id == CorrelationFindingRecord.correlation_id)
        .where(CorrelationRecord.scan_id == scan_id)
    ).all()
    finding_ids: dict[UUID, list[UUID]] = defaultdict(list)
    for cid, fid in links:
        finding_ids[cid].append(fid)

    by_type: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for c in corr_rows:
        by_type[c.type][c.status] += 1

    return ScanDetail(
        scan_id=scan.id,
        target=scan.target,
        status=ScanStatus(scan.status),
        mode=ScanMode(scan.mode),
        created_at=scan.created_at,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        error=scan.error,
        tool_runs=[ToolRun.model_validate(r) for r in scan.tool_runs],
        findings=[Finding.model_validate(r) for r in rows],
        correlations=[
            CorrelationOut(
                id=c.id, type=c.type, status=CorrelationStatus(c.status), confidence=c.confidence,
                rationale=c.rationale, endpoint=c.endpoint, http_param=c.http_param,
                file_path=c.file_path, line_no=c.line_no, finding_ids=finding_ids.get(c.id, []),
            )
            for c in corr_rows
        ],
        correlation_summary=CorrelationSummary(
            by_status=dict(Counter(c.status for c in corr_rows)),
            by_type={t: dict(counts) for t, counts in by_type.items()},
        ),
        bridge_comparison=scan.bridge_comparison or {},
        decision_log=scan.decision_log or [],
    )
