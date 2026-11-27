from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class ToolRunStatus(StrEnum):
    DONE = "done"
    FAILED = "failed"


class ToolRun(BaseModel):
    """Outcome of one wrapper within a scan (stored in scans.tool_runs, in run order)."""

    tool: str
    status: ToolRunStatus
    findings: int = 0
    error: str | None = None
    commands: list[str] = Field(default_factory=list)  # the exact command(s) the tool ran
    started_at: datetime
    finished_at: datetime
