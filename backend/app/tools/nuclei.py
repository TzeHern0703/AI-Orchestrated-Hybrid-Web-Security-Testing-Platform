"""Nuclei black-box wrapper.

Nuclei and its templates are baked into the image at pinned versions (see
backend/Dockerfile). Scans run fully offline: no update checks, no interactsh
out-of-band callbacks, no redirect following (so a target can't bounce us
off-lab). Callers MUST go through `ToolWrapper.run()` so the scope guard applies.
"""

import json
import subprocess
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any
from uuid import UUID

from app.core.config import get_settings
from app.core.endpoints import normalize_endpoint
from app.core.findings import Finding, Severity, Source
from app.core.taxonomy import FALLBACK_TYPE, GENERIC_CWE, SPECIFIC_CWE, cwe_key
from app.tools.base import Target, ToolWrapper

# Nuclei reports no confidence. 0.5 = "one tool says so, unconfirmed";
# the correlation engine is what raises or lowers it.
NUCLEI_CONFIDENCE = 0.5

# --- vuln-class mapping --------------------------------------------------------
# Priority: specific tags > specific CWE > generic tags > generic CWE > fallback.
# Generic CWE-200 must rank below tags, or e.g. tech-detection templates that
# carry CWE-200 would be classed as info_disclosure.
_SPECIFIC_TAGS: dict[str, str] = {
    "sqli": "sqli",
    "xss": "xss",
    "lfi": "path_traversal",
    "traversal": "path_traversal",
    "rfi": "file_inclusion",
    "rce": "rce",
    "cmdi": "command_injection",
    "ssti": "ssti",
    "ssrf": "ssrf",
    "xxe": "xxe",
    "redirect": "open_redirect",
    "csrf": "csrf",
    "cors": "cors_misconfig",
    "default-login": "default_credentials",
    "auth-bypass": "auth_bypass",
}
_GENERIC_TAGS: dict[str, str] = {
    "listing": "directory_listing",
    "headers": "missing_security_header",
    "exposure": "info_disclosure",
    "disclosure": "info_disclosure",
    "misconfig": "misconfiguration",
    "panel": "exposed_panel",
    "tech": "technology",
}

_SEVERITY = {s.value: s for s in Severity}  # nuclei "unknown" -> INFO via .get default


def classify(info: dict[str, Any]) -> str:
    """Map a nuclei `info` block onto our normalised vuln `type`."""
    tags = {str(t).lower() for t in _as_list(info.get("tags"))}
    cwes = {cwe_key(c) for c in _as_list((info.get("classification") or {}).get("cwe-id"))}
    tables = (
        (_SPECIFIC_TAGS, tags),
        (SPECIFIC_CWE, cwes),
        (_GENERIC_TAGS, tags),
        (GENERIC_CWE, cwes),
    )
    for table, keys in tables:
        for key, vuln_type in table.items():  # dict order = priority
            if key in keys:
                return vuln_type
    return FALLBACK_TYPE


def parse_nuclei_jsonl(text: str, scan_id: UUID, tool: str = "nuclei") -> list[Finding]:
    """Convert nuclei `-jsonl` output into Findings. Non-HTTP results are skipped."""
    findings = []
    for line in text.splitlines():
        if not line.strip():
            continue
        result = json.loads(line)
        if result.get("type") != "http":
            continue
        info = result.get("info") or {}
        matched_at = result.get("matched-at") or result.get("url") or ""
        findings.append(
            Finding(
                scan_id=scan_id,
                type=classify(info),
                source=Source.BLACKBOX,
                tool=tool,
                endpoint=normalize_endpoint(_method(result), matched_at),
                http_param=result.get("fuzzing_parameter") or None,
                severity=_SEVERITY.get(str(info.get("severity", "")).lower(), Severity.INFO),
                confidence=NUCLEI_CONFIDENCE,
                evidence=_evidence(result, info, matched_at),
                raw=result,
            )
        )
    return findings


class NucleiError(RuntimeError):
    pass


# Default template profile (~5.4k templates, ~4 min against Juice Shop at 50 req/s).
# Left out on purpose: cves/ (4.4k product-specific CVEs, irrelevant to the lab apps,
# and enough load to OOM-crash Juice Shop), and osint/, token-spray/, takeovers/,
# which contact third-party services by design. (The worker has no internet egress
# anyway, but there's no point running templates that can only fail.)
DEFAULT_TEMPLATES = (
    "http/technologies",
    "http/exposures",
    "http/misconfiguration",
    "http/exposed-panels",
    "http/vulnerabilities",
)


class NucleiWrapper(ToolWrapper):
    name = "nuclei"
    source = Source.BLACKBOX

    def __init__(
        self,
        templates: Sequence[str] = DEFAULT_TEMPLATES,  # relative to NUCLEI_TEMPLATES_DIR
        exclude_tags: Sequence[str] = ("dos",),
        rate_limit: int = 50,  # req/s; the nuclei default (150) can crash Juice Shop
        timeout_s: int | None = None,
    ) -> None:
        settings = get_settings()
        root = Path(settings.nuclei_templates_dir)
        self.templates = [str(root / t) for t in templates]
        self.exclude_tags = list(exclude_tags)
        self.rate_limit = rate_limit
        self.timeout_s = timeout_s or settings.nuclei_timeout_s

    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        assert target.base_url  # guaranteed by ToolWrapper.run()
        cmd = [
            "nuclei",
            "-u", target.base_url,
            "-jsonl", "-silent", "-no-color",
            "-disable-update-check",  # templates are baked in; never fetch at runtime
            "-no-interactsh",  # no out-of-band callbacks to public servers
            "-disable-redirects",  # a target must not be able to bounce us off-lab
            # Some templates call third-party hosts. Their (blocked) DNS failures
            # would otherwise count against the lab target and get it skipped.
            "-no-mhe",
            "-type", "http",
            "-rate-limit", str(self.rate_limit),
        ]
        for t in self.templates:
            cmd += ["-t", t]
        if self.exclude_tags:
            cmd += ["-etags", ",".join(self.exclude_tags)]
        self.commands.append(" ".join(cmd))

        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout_s, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise NucleiError(f"nuclei timed out after {self.timeout_s}s") from exc
        if proc.returncode != 0:
            raise NucleiError(f"nuclei exited {proc.returncode}: {proc.stderr.strip()[-2000:]}")
        return parse_nuclei_jsonl(proc.stdout, scan_id, tool=self.name)


# --- helpers ----------------------------------------------------------------------
def _as_list(value: Any) -> Iterable[Any]:
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return value


def _method(result: dict[str, Any]) -> str:
    request = result.get("request") or ""
    first = request.split(" ", 1)[0] if request else ""
    return first if first.isalpha() else "GET"


def _evidence(result: dict[str, Any], info: dict[str, Any], matched_at: str) -> str:
    parts = [f"{info.get('name', result.get('template-id'))} [{result.get('template-id')}]"]
    parts.append(f"matched at {matched_at}")
    if result.get("matcher-name"):
        parts.append(f"matcher: {result['matcher-name']}")
    if result.get("extracted-results"):
        parts.append("extracted: " + ", ".join(map(str, result["extracted-results"]))[:500])
    return "; ".join(parts)
