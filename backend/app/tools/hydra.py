"""Hydra authentication brute-force wrapper (black-box).

Against a target's login, Hydra tries a small, baked-in credential wordlist and reports
any weak/valid credential it finds. Hydra is pinned + offline (installed from apt, see
backend/Dockerfile); the wordlists are small and the thread count gentle so it can't
DoS the target. Callers go through run() (scope guard applies).

Per-target login details (path, field names, JSON vs form, failure string) are CONFIG
(`TARGET_AUTH` / `settings.auth_config`), not schema. A target with no auth config is a
clean no-op. A crack -> one `weak_credentials` Finding (no white-box counterpart, so the
correlation engine leaves it blackbox_only); no crack -> no finding.
"""

import logging
import re
import subprocess
from uuid import UUID
from urllib.parse import urlsplit

from app.core.config import get_settings
from app.core.endpoints import normalize_endpoint
from app.core.findings import Finding, Severity, Source
from app.tools.base import Target, ToolWrapper

log = logging.getLogger(__name__)

WEAK_CREDENTIALS_TYPE = "weak_credentials"
# Hydra success line: "[3000][http-post-form] host: juiceshop   login: admin@..   password: admin123"
# Anchored on `host:` so it never matches the "[DATA] attacking ...login:...password..." line.
_FOUND = re.compile(r"host:\s*\S+\s+login:\s*(?P<user>\S+)\s+password:\s*(?P<password>\S+)")


class HydraError(RuntimeError):
    pass


def _escape(value: str) -> str:
    """Hydra uses ':' as its field separator; escape colons inside the body/headers."""
    return value.replace(":", r"\:")


def build_module(auth: dict) -> str:
    """Build Hydra's http-post-form module string from a target's auth config.

    Format: `path:body:failure-condition[:H=header]`, with every colon INSIDE a part
    escaped as `\\:` (Hydra uses ':' as its field separator). The 3rd field is the
    failure-indicator string (failure is Hydra's default; no `F=` prefix).
    """
    user_field = auth["user_field"]
    pass_field = auth["pass_field"]
    if auth.get("json"):
        body = f'{{"{user_field}":"^USER^","{pass_field}":"^PASS^"}}'
        header = "H=Content-Type: application/json"
    else:
        body = f"{user_field}=^USER^&{pass_field}=^PASS^"
        header = ""
    parts = [auth["path"], _escape(body), _escape(auth["failure"])]
    if header:
        parts.append(_escape(header))
    return ":".join(parts)


def parse_hydra_output(stdout: str, endpoint: str, scan_id: UUID, tool: str = "hydra") -> list[Finding]:
    """Pure: Hydra stdout -> a weak_credentials Finding per valid credential (or none)."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for line in stdout.splitlines():
        m = _FOUND.search(line)
        if not m:
            continue
        user, password = m.group("user").strip(), m.group("password").strip()
        if (user, password) in seen:
            continue
        seen.add((user, password))
        findings.append(
            Finding(
                scan_id=scan_id,
                type=WEAK_CREDENTIALS_TYPE,
                source=Source.BLACKBOX,
                tool=tool,
                endpoint=endpoint,
                severity=Severity.HIGH,
                confidence=0.9,  # Hydra got a real successful login
                evidence=f"valid credential found: {user}:{password}",
                raw={"user": user, "password": password, "line": line.strip()},
            )
        )
    return findings


def run_hydra(host: str, port: int, module: str, *, hydra_bin: str, users: str, passwords: str,
              threads: int, timeout_s: int) -> str:
    """Drive Hydra over the configured login. Returns stdout. Bounded + gentle."""
    cmd = [
        hydra_bin,
        "-L", users, "-P", passwords,
        "-s", str(port),
        "-t", str(threads),  # gentle: don't flood the target
        "-f",                 # stop at the first valid pair
        "-o", "/dev/stdout",
        host, "http-post-form", module,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    except subprocess.TimeoutExpired as exc:
        raise HydraError(f"hydra timed out after {timeout_s}s") from exc
    # Hydra exits non-zero in some "nothing found" cases; rely on output parsing, but a
    # usage/connection error (no recognizable output) is a real failure.
    if proc.returncode not in (0, 1) and "http-post-form" not in proc.stdout:
        raise HydraError(f"hydra exited {proc.returncode}: {proc.stderr.strip()[-2000:]}")
    return proc.stdout


class HydraWrapper(ToolWrapper):
    name = "hydra"
    source = Source.BLACKBOX

    def __init__(self, threads: int | None = None, timeout_s: int | None = None, hydra_bin: str = "hydra") -> None:
        settings = get_settings()
        self.users = settings.hydra_users_wordlist
        self.passwords = settings.hydra_pass_wordlist
        self.threads = threads or settings.hydra_threads
        self.timeout_s = timeout_s or settings.hydra_timeout_s
        self.hydra_bin = hydra_bin

    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        assert target.base_url  # guaranteed by ToolWrapper.run()
        parsed = urlsplit(target.base_url)
        auth = get_settings().auth_config(parsed.hostname or "")
        if auth is None:
            log.info("hydra: no auth config for %s; skipping", parsed.hostname)
            return []

        module = build_module(auth)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        endpoint = normalize_endpoint(auth.get("method", "POST"), auth["path"])
        self.commands.append(
            f'hydra -L {self.users} -P {self.passwords} -s {port} -t {self.threads} -f '
            f'{parsed.hostname} http-post-form "{module}"'
        )
        stdout = run_hydra(
            parsed.hostname or "", port, module, hydra_bin=self.hydra_bin,
            users=self.users, passwords=self.passwords, threads=self.threads, timeout_s=self.timeout_s,
        )
        findings = parse_hydra_output(stdout, endpoint, scan_id, tool=self.name)
        log.info("hydra: %s weak credential(s) on %s", len(findings), endpoint)
        return findings
