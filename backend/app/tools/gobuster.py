"""gobuster content-discovery wrapper.

Directory/file brute-forcing of the web target with a baked-in, pinned wordlist
(backend/Dockerfile). gobuster is installed at a pinned version. Callers MUST go
through `ToolWrapper.run()` so the scope guard applies.

Target-stability + noise lessons from ZAP are reused here:
- Gentle thread count so simple GET floods don't OOM the target.
- Juice Shop is a SPA that answers 200 with its Angular shell for ANY unknown path.
  Left alone, gobuster would report every wordlist entry as a hit. We measure that
  fallback response's length once and pass it to `--exclude-length`, so only paths
  whose response differs from the SPA shell (i.e. real files/dirs) are reported.
"""

import logging
import re
import subprocess
from uuid import UUID, uuid4

import httpx

from app.core.config import get_settings
from app.core.endpoints import normalize_endpoint
from app.core.findings import Finding, Severity, Source
from app.tools.base import Target, ToolWrapper

log = logging.getLogger(__name__)


class GobusterError(RuntimeError):
    pass


DISCOVERY_TYPE = "content_discovery"  # a discovery class the correlation engine ignores

# gobuster dir line, e.g. "ftp  (Status: 301) [Size: 179] [--> /ftp/]". v3.8 prints
# the path without a leading slash; older builds include one, so accept either.
_LINE = re.compile(r"^(?P<path>\S+)\s+\(Status:\s*(?P<status>\d+)\)\s*\[Size:\s*(?P<size>\d+)\]")

# Interesting exposures, matched (in order) against the discovered path, lower-cased.
# Each maps to a real vuln class + severity so it can correlate with other tools;
# everything else is ordinary content_discovery at INFO.
_INTERESTING: tuple[tuple[tuple[str, ...], str, Severity], ...] = (
    (("admin", "panel", "dashboard", "manage", "console", "/login"), "exposed_panel", Severity.MEDIUM),
    ((".git", ".svn", ".env", ".bak", ".old", "backup", ".sql", "dump", ".zip",
      ".tar", ".gz", "config", "secret", "credential", "/ftp"), "info_disclosure", Severity.MEDIUM),
    (("metrics", "actuator", "status", "debug", "trace", "phpinfo", "server-status"),
     "info_disclosure", Severity.LOW),
)


def classify_path(path: str) -> tuple[str, Severity]:
    low = path.lower()
    for keywords, type_, severity in _INTERESTING:
        if any(k in low for k in keywords):
            return type_, severity
    return DISCOVERY_TYPE, Severity.INFO


def parse_gobuster_output(stdout: str, base_url: str, scan_id: UUID, tool: str = "gobuster") -> list[Finding]:
    """Pure: gobuster dir output -> one Finding per discovered path."""
    findings: list[Finding] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        path, status, size = m.group("path"), m.group("status"), m.group("size")
        if not path.startswith("/"):
            path = "/" + path
        endpoint = normalize_endpoint("GET", base_url.rstrip("/") + path)
        if endpoint in seen:
            continue
        seen.add(endpoint)
        type_, severity = classify_path(path)
        findings.append(
            Finding(
                scan_id=scan_id,
                type=type_,
                source=Source.BLACKBOX,
                tool=tool,
                endpoint=endpoint,
                severity=severity,
                confidence=0.5,
                evidence=f"discovered {path} (HTTP {status}, {size} bytes)",
                raw={"path": path, "status": int(status), "size": int(size)},
            )
        )
    return findings


class GobusterWrapper(ToolWrapper):
    name = "gobuster"
    source = Source.BLACKBOX

    def __init__(
        self,
        wordlist: str | None = None,
        threads: int | None = None,
        timeout_s: int | None = None,
    ) -> None:
        settings = get_settings()
        self.wordlist = wordlist or settings.gobuster_wordlist
        self.threads = threads or settings.gobuster_threads
        self.timeout_s = timeout_s or settings.gobuster_timeout_s

    def _fallback_length(self, base_url: str) -> int | None:
        """Length of the response to a path that cannot exist (the SPA wildcard)."""
        probe = f"{base_url.rstrip('/')}/nope-{uuid4().hex}"
        try:
            resp = httpx.get(probe, timeout=10.0, follow_redirects=False)
        except httpx.HTTPError as exc:
            log.warning("gobuster: fallback probe failed (%s); not excluding any length", exc)
            return None
        return len(resp.content)

    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        assert target.base_url  # guaranteed by ToolWrapper.run()
        base = target.base_url
        cmd = [
            "gobuster", "dir",
            "-u", base,
            "-w", self.wordlist,
            "-t", str(self.threads),
            "-q",  # quiet: no banner/progress on stdout
            "--no-error",
            "--timeout", "10s",
        ]
        exclude = self._fallback_length(base)
        if exclude is not None:
            cmd += ["--exclude-length", str(exclude)]
        self.commands.append(" ".join(cmd))

        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout_s, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise GobusterError(f"gobuster timed out after {self.timeout_s}s") from exc
        if proc.returncode != 0:
            raise GobusterError(f"gobuster exited {proc.returncode}: {proc.stderr.strip()[-2000:]}")
        findings = parse_gobuster_output(proc.stdout, base, scan_id, tool=self.name)
        log.info("gobuster: %s discovered paths (excluded length %s)", len(findings), exclude)
        return findings
