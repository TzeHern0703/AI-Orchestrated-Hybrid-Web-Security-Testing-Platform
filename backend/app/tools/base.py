"""Uniform interface every tool adapter (nmap, ZAP, sqlmap, Semgrep, ...) implements.

Subclasses set `name` and `source` and implement `_run`. Callers always use
`run`, which enforces the lab scope guard before the tool executes and checks
the output contract afterwards.
"""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar
from uuid import UUID

from pydantic import BaseModel

from app.core.findings import Finding, Source
from app.core.safety import ensure_lab_url


class Target(BaseModel):
    base_url: str | None = None  # black-box: running app, e.g. "http://juiceshop:3000"
    source_dir: Path | None = None  # white-box: checked-out source tree


class ToolContractError(Exception):
    """A wrapper returned findings that violate the interface contract."""


class ToolWrapper(ABC):
    name: ClassVar[str]
    source: ClassVar[Source]

    def run(self, target: Target, scan_id: UUID) -> list[Finding]:
        # _run may append the exact command(s) it executes here, for the dashboard's
        # methodology view (transparency). Reset per run; empty for tools that don't record.
        self.commands: list[str] = []
        if self.source is Source.BLACKBOX:
            if not target.base_url:
                raise ValueError(f"{self.name}: black-box tool needs target.base_url")
            ensure_lab_url(target.base_url)
        elif target.source_dir is None:
            raise ValueError(f"{self.name}: white-box tool needs target.source_dir")

        findings = self._run(target, scan_id)

        for f in findings:
            if f.tool != self.name or f.source != self.source or f.scan_id != scan_id:
                raise ToolContractError(
                    f"{self.name}: finding {f.id} has tool/source/scan_id "
                    f"({f.tool}, {f.source}, {f.scan_id}) not matching the wrapper"
                )
        return findings

    @abstractmethod
    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        """Execute the tool and normalise its output into Findings."""
