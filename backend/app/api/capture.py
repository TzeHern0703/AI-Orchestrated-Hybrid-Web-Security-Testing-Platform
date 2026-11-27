"""Packet capture per scan (read-only, additive).

GET /scans/{id}/pcap  -> the scan's traffic as a Wireshark-compatible .pcap
GET /scans/{id}/wire  -> a summary of what actually crossed the wire (HTTP requests per
                         tool, response classes, recent + payload-carrying requests)

The capture comes from the `sniffer-<target>` sidecar (it shares the target's network
namespace). The worker runs one scan at a time, so the scan's started_at..finished_at
window IS that scan's traffic. This router only reads the read-only capture volume.
"""

import math
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.pcap import PcapError, ToolWindow, capture_files, packets_in_window, summarize_wire, write_pcap
from app.core.safety import OutOfScopeError, lab_base_url
from app.core.scans import ToolRun
from app.db.models import ScanRecord
from app.db.session import get_db

router = APIRouter(prefix="/scans", tags=["capture"])


def _epoch(dt: datetime) -> float:
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()


def _scan_window(scan: ScanRecord) -> tuple[float, float]:
    if scan.started_at is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "scan has not started yet: no traffic to show")
    pad = get_settings().capture_pad_s
    end = _epoch(scan.finished_at) if scan.finished_at else time.time()
    return _epoch(scan.started_at) - pad, end + pad


def _tool_windows(scan: ScanRecord) -> list[ToolWindow]:
    out = []
    for raw in scan.tool_runs or []:
        r = ToolRun.model_validate(raw)
        if r.started_at:
            out.append(ToolWindow(r.tool, _epoch(r.started_at), _epoch(r.finished_at) if r.finished_at else math.inf))
    return out


def _load(scan_id: UUID, db: Session):
    scan = db.get(ScanRecord, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    try:
        files = capture_files(get_settings().capture_dir, scan.target)
    except PcapError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    if not files:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, f"no packet capture for target {scan.target!r} (no sniffer configured)"
        )
    start, end = _scan_window(scan)
    return scan, files, start, end


@router.get("/{scan_id}/pcap")
def download_pcap(scan_id: UUID, db: Session = Depends(get_db)) -> StreamingResponse:
    scan, files, start, end = _load(scan_id, db)
    linktype, snaplen, packets = packets_in_window(files, start, end)
    return StreamingResponse(
        write_pcap(linktype, snaplen, packets),
        media_type="application/vnd.tcpdump.pcap",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan.target}-{scan_id}.pcap"'},
    )


@router.get("/{scan_id}/wire")
def wire_summary(scan_id: UUID, limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db)) -> dict:
    scan, files, start, end = _load(scan_id, db)
    try:
        port = urlsplit(lab_base_url(scan.target)).port
    except OutOfScopeError:
        port = None  # target no longer configured: still summarise, just don't filter by port
    linktype, _, packets = packets_in_window(files, start, end)
    summary = summarize_wire(linktype, packets, _tool_windows(scan), target_port=port, limit=limit)
    return {"scan_id": str(scan_id), "target": scan.target, "window": [start, end], **summary}
