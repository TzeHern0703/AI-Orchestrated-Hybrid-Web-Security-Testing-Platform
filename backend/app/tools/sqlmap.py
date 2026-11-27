"""sqlmap black-box CONFIRMATION wrapper.

Unlike the detectors (nuclei, ZAP), sqlmap does not scan the whole target. It
reads the sqli candidates THIS scan already found (black-box `sqli` findings from
ZAP/nuclei), replays each candidate's request, and tries to confirm the injection
is genuinely exploitable. Confirmed points become high-confidence `sqli` findings
that sit alongside the original candidate. This is the first case of one tool's
output driving the next.

sqlmap is baked into the image at a pinned version (backend/Dockerfile) and runs
offline, non-destructively (confirm + minimal proof only: never --dump, --os-shell
or --sql-shell), and only against the lab target (ToolWrapper.run() -> scope guard).
Callers MUST go through run().
"""

import logging
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

from app.core.config import get_settings
from app.core.findings import Finding, Severity, Source
from app.tools.base import Target, ToolWrapper

log = logging.getLogger(__name__)

# A confirmed injection is as strong as a single tool gets on its own. The
# correlation engine (black-box vs white-box) is what can push this higher.
SQLMAP_CONFIDENCE = 0.9

# Non-destructive, non-interactive confirmation. Technique BEU = boolean/error/union
# only: no stacked queries (which can run multiple statements) and no slow time-based
# probes. level 3 / risk 2 is the modest profile that still reaches the lab's known
# injections: the search break-out needs level >= 3, and the login auth-bypass needs
# the OR-based boolean payloads that only appear at risk >= 2. --ignore-code lets
# sqlmap keep testing past the login's 401 baseline and the broken-payload 500 page.
_BASE_FLAGS = (
    "--batch",
    "--level=3",
    "--risk=2",
    "--technique=BEU",
    "--ignore-code=401,500",
    "--banner",
    "--current-user",
    "--timeout=15",
    "--retries=1",
    "--threads=2",
    "--flush-session",
    "--fresh-queries",
    "--disable-coloring",
)

# sqlmap prints this header once when a parameter is injectable. Its presence is
# the single reliable "confirmed" signal across versions.
_INJECTED_MARKER = "sqlmap identified the following injection point"
_PARAM_RE = re.compile(r"^Parameter:\s*(.+?)\s*\(", re.M)
_TYPE_RE = re.compile(r"^\s*Type:\s*(.+)$", re.M)
_DBMS_RE = re.compile(r"back-end DBMS:\s*(.+)")


class SqlmapError(RuntimeError):
    pass


@dataclass(frozen=True)
class _Request:
    """A raw HTTP request (sqlmap -r) plus the parameter to test."""

    text: str
    param: str
    vector: str


def load_sqli_candidates(scan_id: UUID) -> list[Finding]:
    """Black-box sqli findings already stored for this scan (excluding sqlmap's own)."""
    from sqlalchemy import select

    from app.db.models import FindingRecord
    from app.db.session import SessionLocal

    with SessionLocal() as db:
        rows = db.scalars(
            select(FindingRecord).where(
                FindingRecord.scan_id == scan_id,
                FindingRecord.type == "sqli",
                FindingRecord.source == Source.BLACKBOX.value,
                FindingRecord.tool != SqlmapWrapper.name,
            )
        ).all()
    return [Finding.model_validate(r) for r in rows]


def _dedup(candidates: list[Finding]) -> list[Finding]:
    """One confirmation per unique (endpoint, param): detectors often overlap."""
    seen: set[tuple[str | None, str | None]] = set()
    out: list[Finding] = []
    for c in candidates:
        key = (c.endpoint, c.http_param)
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def build_request(candidate: Finding, target: Target) -> _Request | None:
    """Reconstruct the candidate's HTTP request as a raw sqlmap request file.

    The lab host always comes from the validated target.base_url (never from the
    candidate's stored URL), so sqlmap can only ever hit the in-scope target. The
    parameter is placed back in whichever input vector the detector reported it in
    (query string, JSON body, form body, header or cookie). Returns None if the
    candidate carries no parameter or an input vector we can't reconstruct.
    """
    param = candidate.http_param
    if not param or not candidate.endpoint or not target.base_url:
        return None
    method, _, path = candidate.endpoint.partition(" ")
    if not path:
        return None
    host = urlsplit(target.base_url).netloc
    vector = str((candidate.raw or {}).get("inputVector", "")).lower()

    def req(line: str, headers: list[str], body: str = "") -> _Request:
        head = "\r\n".join([line, "Host: " + host, "Accept: */*", *headers])
        return _Request(text=head + "\r\n\r\n" + body, param=param, vector=vector or "auto")

    if vector == "json":
        return req(method + " " + path + " HTTP/1.1", ["Content-Type: application/json"],
                   '{"' + param + '": "1"}')
    if vector in {"form", "post", "urlencoded", "multipart"}:
        return req(method + " " + path + " HTTP/1.1",
                   ["Content-Type: application/x-www-form-urlencoded"], param + "=1")
    if vector == "cookie":
        return req(method + " " + path + " HTTP/1.1", ["Cookie: " + param + "=1"])
    if vector == "header":
        return req(method + " " + path + " HTTP/1.1", [param + ": 1"])
    if vector in {"querystring", "url", "get", "url_query", ""} and method == "GET":
        sep = "&" if "?" in path else "?"
        return req("GET " + path + sep + param + "=1 HTTP/1.1", [])
    return None  # unknown vector / un-reconstructable


def run_sqlmap(request: _Request, *, sqlmap_path: str, timeout_s: int, dbms: str = "") -> str:
    """Drive sqlmap over a request file. Returns its stdout (empty on timeout)."""
    with tempfile.TemporaryDirectory(prefix="sqlmap-") as tmp:
        req_file = Path(tmp) / "request.txt"
        req_file.write_text(request.text, encoding="utf-8")
        cmd = [
            sys.executable, sqlmap_path,
            "-r", str(req_file),
            "-p", request.param,
            *_BASE_FLAGS,
            *(["--dbms", dbms] if dbms else []),
            "--output-dir", tmp,
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
        except subprocess.TimeoutExpired:
            log.warning("sqlmap timed out after %ss confirming param %s", timeout_s, request.param)
            return ""
        return proc.stdout or ""


def parse_sqlmap_output(stdout: str) -> dict[str, object] | None:
    """Pure: sqlmap stdout -> injection summary, or None if not injectable."""
    if _INJECTED_MARKER not in stdout:
        return None
    param = _PARAM_RE.search(stdout)
    dbms = _DBMS_RE.search(stdout)
    techniques = [t.strip() for t in _TYPE_RE.findall(stdout)]
    return {
        "parameter": param.group(1) if param else None,
        "dbms": dbms.group(1).strip() if dbms else None,
        "techniques": techniques,
    }


class SqlmapWrapper(ToolWrapper):
    name = "sqlmap"
    source = Source.BLACKBOX

    def __init__(self, timeout_s: int | None = None, candidates: list[Finding] | None = None) -> None:
        settings = get_settings()
        self.sqlmap_path = settings.sqlmap_path
        self.timeout_s = timeout_s or settings.sqlmap_timeout_s
        self.dbms = settings.sqlmap_dbms
        self._candidates = candidates  # injected in tests; None -> read from the DB

    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        candidates = self._candidates if self._candidates is not None else load_sqli_candidates(scan_id)
        candidates = _dedup(candidates)
        if not candidates:
            log.info("sqlmap: no sqli candidates for scan %s; nothing to confirm", scan_id)
            return []

        findings: list[Finding] = []
        for c in candidates:
            request = build_request(c, target)
            if request is None:
                log.info("sqlmap: skip %s param=%s (no reconstructable request)", c.endpoint, c.http_param)
                continue
            self.commands.append(
                f"sqlmap -r <request:{c.endpoint}> -p {request.param} "
                + " ".join(_BASE_FLAGS) + (f" --dbms {self.dbms}" if self.dbms else "")
            )
            try:
                stdout = run_sqlmap(request, sqlmap_path=self.sqlmap_path, timeout_s=self.timeout_s, dbms=self.dbms)
            except Exception:  # one candidate must not sink the others
                log.exception("sqlmap: error confirming %s param=%s", c.endpoint, c.http_param)
                continue
            result = parse_sqlmap_output(stdout)
            if result is None:
                log.info("sqlmap: %s param=%s not confirmed injectable", c.endpoint, c.http_param)
                continue
            findings.append(self._finding(c, scan_id, result, stdout))
            log.info("sqlmap: CONFIRMED sqli %s param=%s (DBMS: %s)",
                     c.endpoint, c.http_param, result.get("dbms"))
        return findings

    def _finding(self, candidate: Finding, scan_id: UUID, result: dict[str, object], stdout: str) -> Finding:
        techniques = result.get("techniques") or []
        proof = ", ".join(techniques) if isinstance(techniques, list) else str(techniques)
        dbms = result.get("dbms")
        evidence = "sqlmap confirmed sqli in `" + str(candidate.http_param) + "`"
        if proof:
            evidence += " via " + proof
        if dbms:
            evidence += "; back-end DBMS: " + str(dbms)
        return Finding(
            scan_id=scan_id,
            type="sqli",
            source=self.source,
            tool=self.name,
            endpoint=candidate.endpoint,  # already normalised by the detector
            http_param=candidate.http_param,
            severity=Severity.HIGH,
            confidence=SQLMAP_CONFIDENCE,
            evidence=evidence,
            raw={
                "confirmed_from": {"tool": candidate.tool, "finding_id": str(candidate.id)},
                "parameter": result.get("parameter"),
                "dbms": dbms,
                "techniques": techniques,
                "stdout_tail": stdout[-8000:],
            },
        )
