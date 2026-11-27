"""The Finding domain model: the keystone of the platform.

Every tool wrapper emits `Finding`s, and the correlation engine joins black-box
and white-box findings on `type` plus their locators. The ORM table
(`app.db.models.FindingRecord`) mirrors these fields one-to-one; a test
enforces that parity.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Source(StrEnum):
    BLACKBOX = "blackbox"  # observed by attacking the running app from outside
    WHITEBOX = "whitebox"  # observed by analysing source code


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid")

    id: UUID = Field(default_factory=uuid4)
    scan_id: UUID
    # Normalised vulnerability class, e.g. "sqli", "xss", "path_traversal".
    # This is the primary correlation key across sources, so tools must map
    # their native rule IDs onto it rather than emitting tool-specific names.
    type: str = Field(pattern=r"^[a-z0-9_]+$", max_length=64)
    source: Source
    tool: str = Field(min_length=1, max_length=64)

    # --- Black-box locators (set when source == blackbox, else None) ---------
    # A black-box finding is located by EITHER an HTTP endpoint OR a recon service,
    # never both. HTTP findings (detectors, discovery) set `endpoint`; host-level
    # recon (nmap) sets `service`, which the correlation engine ignores by `type`.
    #
    # endpoint:   HTTP method + path where the issue was observed,
    #             e.g. "GET /rest/products/search".
    # http_param: the request parameter that carried the payload, e.g. "q".
    #             None when the issue is not parameter-specific (e.g. a header).
    #             Only valid alongside `endpoint`, never `service`.
    # service:    a host:port/service recon locator with no HTTP semantics,
    #             e.g. "juiceshop:3000/tcp http". Not an endpoint: never built with
    #             normalize_endpoint(), never correlated against white-box findings.
    endpoint: str | None = None
    http_param: str | None = None
    service: str | None = None

    # --- White-box locators (set when source == whitebox, else None) ---------
    # file_path:  path relative to the analysed repo root,
    #             e.g. "routes/search.ts". Required for white-box.
    # line_no:    1-based line of the offending code; None for file-level issues.
    file_path: str | None = None
    line_no: int | None = Field(default=None, ge=1)

    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)  # tool's (or our) belief it is real
    evidence: str = ""  # human-readable proof: payload/response or code snippet
    raw: dict[str, Any] = Field(default_factory=dict)  # untouched tool output
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def _locators_match_source(self) -> "Finding":
        """A finding is located in exactly one world: HTTP/recon (black-box) or source."""
        if self.source is Source.BLACKBOX:
            if self.file_path is not None or self.line_no is not None:
                raise ValueError("black-box findings must not set white-box locators")
            has_http, has_service = bool(self.endpoint), bool(self.service)
            if has_http == has_service:  # both set, or neither
                raise ValueError("black-box findings require exactly one of `endpoint` or `service`")
            if has_service and self.http_param is not None:
                raise ValueError("recon (`service`) findings must not set `http_param`")
        else:
            if not self.file_path:
                raise ValueError("white-box findings require `file_path`")
            if self.endpoint is not None or self.http_param is not None or self.service is not None:
                raise ValueError("white-box findings must not set black-box locators")
        return self
