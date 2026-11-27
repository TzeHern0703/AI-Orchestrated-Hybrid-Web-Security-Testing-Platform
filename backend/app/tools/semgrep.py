"""Semgrep white-box wrapper — the first SOURCE-analysing tool.

Semgrep is pinned in an isolated venv (backend/Dockerfile) and runs fully offline
against a baked-in, in-repo ruleset (no registry fetch). It reads SOURCE CODE, not the
running app, so the URL scope guard does NOT apply. Its scope is instead the target's
mapped source directory: the wrapper scans only that path, and any result whose file
resolves outside it is dropped (filesystem-scope safety). Callers go through
`ToolWrapper.run()`; the pipeline no-ops this tool for a target with no mapped source.

White-box findings set `file_path` (repo-relative) + `line_no`, and NEVER an HTTP/recon
locator — so they can be correlated with black-box findings by `type` and file<->route.
"""

import json
import logging
import subprocess
from pathlib import Path
from typing import Any
from uuid import UUID

from app.core.config import get_settings
from app.core.findings import Finding, Severity, Source
from app.core.taxonomy import FALLBACK_TYPE, GENERIC_CWE, SPECIFIC_CWE, cwe_key
from app.tools.base import Target, ToolWrapper

log = logging.getLogger(__name__)


class SemgrepError(RuntimeError):
    pass


# Rule-id keyword -> vuln class. Checked before CWE so our own rule ids classify even
# without CWE metadata; substring match keeps it robust to registry id prefixes.
_ID_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("sql", "sqli"),
    ("xss", "xss"),
    ("cross-site-scripting", "xss"),
    ("path-traversal", "path_traversal"),
    ("traversal", "path_traversal"),
    ("os-command", "command_injection"),
    ("command-injection", "command_injection"),
    ("child-process", "command_injection"),
    ("code-injection", "rce"),
    ("eval", "rce"),
    ("ssrf", "ssrf"),
    ("xxe", "xxe"),
    ("ssti", "ssti"),
    ("open-redirect", "open_redirect"),
)

_SEVERITY = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
_CONFIDENCE = {"HIGH": 0.7, "MEDIUM": 0.5, "LOW": 0.3}


def _cwe_keys(meta: dict[str, Any]) -> list[str]:
    """Extract taxonomy CWE keys (e.g. 'cwe-89') from Semgrep metadata."""
    value = meta.get("cwe")
    items = value if isinstance(value, list) else [value] if value else []
    keys = []
    for item in items:
        # item is e.g. "CWE-89: Improper Neutralization ...": take the CWE-NNN token.
        token = str(item).split(":", 1)[0]
        key = cwe_key(token)
        if key:
            keys.append(key)
    return keys


def classify_semgrep(result: dict[str, Any]) -> str:
    """Map a Semgrep result to a normalised vuln class.

    Priority: rule-id keyword > specific CWE > generic CWE > fallback.
    """
    check_id = str(result.get("check_id", "")).lower()
    for keyword, type_ in _ID_KEYWORDS:
        if keyword in check_id:
            return type_
    meta = result.get("extra", {}).get("metadata", {})
    keys = _cwe_keys(meta)
    for key in keys:
        if key in SPECIFIC_CWE:
            return SPECIFIC_CWE[key]
    for key in keys:
        if key in GENERIC_CWE:
            return GENERIC_CWE[key]
    return FALLBACK_TYPE


def _evidence(extra: dict[str, Any]) -> str:
    msg = str(extra.get("message", "")).strip()
    lines = str(extra.get("lines", "")).strip()
    parts = [p for p in (msg, f"code: {lines}" if lines else "") if p]
    return "; ".join(parts)[:4000]


def parse_semgrep_json(data: dict[str, Any], root: Path, scan_id: UUID, tool: str = "semgrep") -> list[Finding]:
    """Pure: Semgrep --json output -> white-box Findings, scoped to `root`.

    Any result whose file resolves outside `root` is dropped (filesystem scope), so a
    rule or symlink can never pull in code from outside the mapped source tree.
    """
    root = Path(root).resolve()
    findings: list[Finding] = []
    for r in data.get("results", []):
        raw_path = Path(str(r.get("path", "")))
        abspath = raw_path if raw_path.is_absolute() else root / raw_path
        try:
            rel = abspath.resolve().relative_to(root)
        except ValueError:
            log.warning("semgrep: dropping result outside source scope: %s", raw_path)
            continue
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        findings.append(
            Finding(
                scan_id=scan_id,
                type=classify_semgrep(r),
                source=Source.WHITEBOX,
                tool=tool,
                file_path=str(rel).replace("\\", "/"),
                line_no=max(1, int(r.get("start", {}).get("line", 1) or 1)),
                severity=_SEVERITY.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM),
                confidence=_CONFIDENCE.get(str(meta.get("confidence", "")).upper(), 0.5),
                evidence=_evidence(extra),
                raw=r,
            )
        )
    return findings


def run_semgrep(root: Path, *, semgrep_bin: str, rules_dir: str, timeout_s: int) -> str:
    """Drive Semgrep over `root` with the offline ruleset. Returns its JSON stdout."""
    cmd = [
        semgrep_bin, "scan",
        "--config", rules_dir,
        "--json", "--quiet",
        "--metrics=off", "--disable-version-check",
        "--no-git-ignore",
        "--exclude", "node_modules", "--exclude", "dist", "--exclude", "build",
        "--timeout", "30",  # per-rule-per-file seconds
        str(root),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    except subprocess.TimeoutExpired as exc:
        raise SemgrepError(f"semgrep timed out after {timeout_s}s") from exc
    # Exit codes: 0 = clean, 1 = findings reported; both are success. >1 is a real error.
    if proc.returncode > 1:
        raise SemgrepError(f"semgrep exited {proc.returncode}: {proc.stderr.strip()[-2000:]}")
    return proc.stdout or "{}"


class SemgrepWrapper(ToolWrapper):
    name = "semgrep"
    source = Source.WHITEBOX

    def __init__(self, rules_dir: str | None = None, timeout_s: int | None = None, semgrep_bin: str | None = None) -> None:
        settings = get_settings()
        self.semgrep_bin = semgrep_bin or settings.semgrep_bin
        self.rules_dir = rules_dir or settings.semgrep_rules_dir
        self.timeout_s = timeout_s or settings.semgrep_timeout_s

    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        assert target.source_dir is not None  # guaranteed by ToolWrapper.run()
        root = Path(target.source_dir).resolve()
        if not root.is_dir():
            raise SemgrepError(f"mapped source directory does not exist: {root}")
        self.commands.append(
            f"semgrep scan --config {self.rules_dir} --json --metrics=off --disable-version-check "
            f"--exclude node_modules --exclude dist --exclude build --timeout 30 {root}"
        )
        stdout = run_semgrep(root, semgrep_bin=self.semgrep_bin, rules_dir=self.rules_dir, timeout_s=self.timeout_s)
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise SemgrepError(f"could not parse semgrep JSON: {exc}") from exc
        findings = parse_semgrep_json(data, root, scan_id, tool=self.name)
        log.info("semgrep: %s findings under %s", len(findings), root)
        return findings
