"""Bandit white-box SAST wrapper — the second source-analysing tool (Python only).

Bandit is pinned in an isolated venv (backend/Dockerfile) and runs fully offline against
the target's mapped source. It applies to PYTHON targets only: it runs when the target's
configured language is `python` (VAmPI) and cleanly no-ops otherwise (Juice Shop, which is
TS/JS — and whose few stray .py test files should NOT be scanned). Same white-box
filesystem scope as Semgrep: it reads only under the mapped source root, and results
outside it are dropped.

White-box findings set `file_path` (repo-relative) + `line_no`, never an HTTP/recon
locator, so they correlate exactly like Semgrep's — on VAmPI, Bandit corroborates the same
SQLi, and the confirmed correlation groups black-box + Semgrep + Bandit.
"""

import json
import logging
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from app.core.config import get_settings
from app.core.findings import Finding, Severity, Source
from app.core.taxonomy import FALLBACK_TYPE, GENERIC_CWE, SPECIFIC_CWE, cwe_key
from app.tools.base import Target, ToolWrapper

log = logging.getLogger(__name__)


class BanditError(RuntimeError):
    pass


# Bandit test id -> normalised vuln class (only the ones we map; else fall back to CWE).
_TEST_TYPES: dict[str, str] = {
    "B608": "sqli",  # hardcoded_sql_expressions
    "B610": "sqli", "B611": "sqli",  # django extra/rawsql
    "B602": "command_injection", "B603": "command_injection", "B604": "command_injection",
    "B605": "command_injection", "B606": "command_injection", "B609": "command_injection",
    "B307": "rce",  # eval
    "B301": "misconfiguration", "B403": "misconfiguration",  # pickle import/use
    "B201": "misconfiguration",  # flask debug=True
}
_SEVERITY = {"LOW": Severity.LOW, "MEDIUM": Severity.MEDIUM, "HIGH": Severity.HIGH}
_CONFIDENCE = {"LOW": 0.3, "MEDIUM": 0.5, "HIGH": 0.7}


def classify_bandit(result: dict[str, Any]) -> str:
    """Bandit test id > CWE (shared taxonomy) > fallback."""
    test_id = str(result.get("test_id", ""))
    if test_id in _TEST_TYPES:
        return _TEST_TYPES[test_id]
    key = cwe_key((result.get("issue_cwe") or {}).get("id"))
    if key in SPECIFIC_CWE:
        return SPECIFIC_CWE[key]
    if key in GENERIC_CWE:
        return GENERIC_CWE[key]
    return FALLBACK_TYPE


def _evidence(result: dict[str, Any]) -> str:
    msg = str(result.get("issue_text", "")).strip()
    code = str(result.get("code", "")).strip()
    parts = [p for p in (f"[{result.get('test_id')}] {msg}".strip(), f"code: {code}" if code else "") if p]
    return "; ".join(parts)[:4000]


def parse_bandit_json(data: dict[str, Any], root: Path, scan_id: UUID, tool: str = "bandit") -> list[Finding]:
    """Pure: Bandit --format json output -> white-box Findings, scoped to `root`."""
    root = Path(root).resolve()
    findings: list[Finding] = []
    for result in data.get("results", []):
        raw_path = Path(str(result.get("filename", "")))
        abspath = raw_path if raw_path.is_absolute() else root / raw_path
        try:
            rel = abspath.resolve().relative_to(root)
        except ValueError:
            log.warning("bandit: dropping result outside source scope: %s", raw_path)
            continue
        findings.append(
            Finding(
                scan_id=scan_id,
                type=classify_bandit(result),
                source=Source.WHITEBOX,
                tool=tool,
                file_path=str(rel).replace("\\", "/"),
                line_no=max(1, int(result.get("line_number", 1) or 1)),
                severity=_SEVERITY.get(str(result.get("issue_severity", "")).upper(), Severity.MEDIUM),
                confidence=_CONFIDENCE.get(str(result.get("issue_confidence", "")).upper(), 0.5),
                evidence=_evidence(result),
                raw=result,
            )
        )
    return findings


def run_bandit(root: Path, *, bandit_bin: str, timeout_s: int) -> str:
    """Drive Bandit recursively over `root`. Returns its JSON stdout."""
    cmd = [
        bandit_bin, "-r", str(root), "-f", "json", "-q",
        "-x", "node_modules,dist,build,.git,test,tests",  # excluded paths
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    except subprocess.TimeoutExpired as exc:
        raise BanditError(f"bandit timed out after {timeout_s}s") from exc
    # Exit codes: 0 = no issues, 1 = issues found; both are success. >1 with no JSON is an error.
    if proc.returncode > 1 and not proc.stdout.strip():
        raise BanditError(f"bandit exited {proc.returncode}: {proc.stderr.strip()[-2000:]}")
    return proc.stdout or "{}"


class BanditWrapper(ToolWrapper):
    name = "bandit"
    source = Source.WHITEBOX

    def __init__(self, bandit_bin: str | None = None, timeout_s: int | None = None) -> None:
        settings = get_settings()
        self.bandit_bin = bandit_bin or settings.bandit_bin
        self.timeout_s = timeout_s or settings.bandit_timeout_s

    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        assert target.source_dir is not None  # guaranteed by ToolWrapper.run()
        host = (urlsplit(target.base_url).hostname or "").lower() if target.base_url else ""
        if get_settings().target_languages.get(host) != "python":
            log.info("bandit: %r is not a Python target; skipping", host)
            return []
        root = Path(target.source_dir).resolve()
        if not root.is_dir():
            raise BanditError(f"mapped source directory does not exist: {root}")
        self.commands.append(f"bandit -r {root} -f json -q -x node_modules,dist,build,.git,test,tests")
        stdout = run_bandit(root, bandit_bin=self.bandit_bin, timeout_s=self.timeout_s)
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise BanditError(f"could not parse bandit JSON: {exc}") from exc
        findings = parse_bandit_json(data, root, scan_id, tool=self.name)
        log.info("bandit: %s findings under %s", len(findings), root)
        return findings
