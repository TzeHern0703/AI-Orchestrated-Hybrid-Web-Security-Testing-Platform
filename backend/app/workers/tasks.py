"""Scan pipeline: run an ordered list of black-box wrappers against one lab target.

- Each wrapper runs via ToolWrapper.run() (scope guard applies).
- Per-tool failures are isolated: a failing wrapper is recorded in scans.tool_runs
  and the next one still runs. The scan is `failed` only if every wrapper failed.
- Each wrapper's findings and its ToolRun are committed together as soon as that
  wrapper finishes, so GET /scans/{id} shows progress during long runs.
- Retry-safe: (re)starting a scan clears its findings and tool_runs in the same
  transaction that marks it `running`, so a rerun never duplicates findings.
"""

import logging
import time
from collections import Counter
from datetime import UTC, datetime
from uuid import UUID

from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import delete, select

from app.core.bridge_compare import summarize_comparison
from app.core.bridges import build_bridges
from app.core.config import get_settings
from app.core.correlation import correlate
from app.core.llm import GroqClient, LLMClient, LLMError, OllamaClient
from app.core.orchestrator import ActionResult, fallback_narration, orchestrate, summarize_result
from app.core.findings import Finding, Source
from app.core.safety import lab_base_url, lab_source_dir
from app.core.scans import ScanStatus, ToolRun, ToolRunStatus
from app.db.models import CorrelationFindingRecord, CorrelationRecord, FindingRecord, ScanRecord
from app.db.session import SessionLocal
from app.tools.bandit import BanditWrapper
from app.tools.base import Target, ToolWrapper
from app.tools.gobuster import GobusterWrapper
from app.tools.hydra import HydraWrapper
from app.tools.nmap import NmapWrapper
from app.tools.nuclei import NucleiWrapper
from app.tools.semgrep import SemgrepWrapper
from app.tools.sqlmap import SqlmapWrapper
from app.tools.zap import ZapWrapper
from app.workers.celery_app import SCAN_HARD_TIME_LIMIT_S, SCAN_SOFT_TIME_LIMIT_S, celery_app

log = logging.getLogger(__name__)

# Wrappers a scan can run, by name (SCAN_TOOLS picks the order): recon (nmap) ->
# discovery (gobuster) -> detect (nuclei, zap) -> white-box (semgrep) -> confirm
# (sqlmap). sqlmap must run after the detectors so their sqli candidates are
# persisted for it to read. semgrep is white-box (reads source, not the network).
WRAPPERS: dict[str, type[ToolWrapper]] = {
    "nmap": NmapWrapper,
    "gobuster": GobusterWrapper,
    "nuclei": NucleiWrapper,
    "zap": ZapWrapper,
    "hydra": HydraWrapper,
    "semgrep": SemgrepWrapper,
    "bandit": BanditWrapper,
    "sqlmap": SqlmapWrapper,
}


@celery_app.task(
    name="scans.run_scan",
    soft_time_limit=SCAN_SOFT_TIME_LIMIT_S,
    time_limit=SCAN_HARD_TIME_LIMIT_S,
)
def run_scan(scan_id: str, tools: list[str] | None = None) -> str:
    """queued -> running -> done | failed. `tools` defaults to SCAN_TOOLS."""
    sid = UUID(scan_id)
    tool_names = tools if tools is not None else get_settings().scan_tool_names

    with SessionLocal.begin() as db:
        scan = db.get(ScanRecord, sid)
        if scan is None:
            log.warning("run_scan: scan %s not found", sid)
            return "missing"
        if scan.status == ScanStatus.DONE:
            return scan.status
        db.execute(delete(CorrelationRecord).where(CorrelationRecord.scan_id == sid))  # cascades to the join
        db.execute(delete(FindingRecord).where(FindingRecord.scan_id == sid))
        scan.status, scan.tool_runs, scan.bridge_comparison, scan.decision_log = ScanStatus.RUNNING, [], {}, []
        scan.started_at, scan.finished_at, scan.error = _now(), None, None
        target_name, mode = scan.target, scan.mode

    try:
        target = Target(base_url=lab_base_url(target_name), source_dir=lab_source_dir(target_name))
        if mode == "ai":
            runs, decisions = _run_ai(sid, target, target_name, tool_names)
        else:
            runs, decisions = [_run_tool(name, target, sid) for name in tool_names], []
    except Exception as exc:  # incl. SoftTimeLimitExceeded: the whole scan is out of time
        log.exception("run_scan %s failed", sid)
        _finish(sid, ScanStatus.FAILED, f"{type(exc).__name__}: {exc}")
        return ScanStatus.FAILED

    with SessionLocal.begin() as db:
        db.get(ScanRecord, sid).decision_log = decisions

    failed = [r for r in runs if r.status is ToolRunStatus.FAILED]
    if runs and len(failed) == len(runs):
        _finish(sid, ScanStatus.FAILED, "all tools failed: " + "; ".join(f"{r.tool}: {r.error}" for r in failed))
        return ScanStatus.FAILED
    if not runs:
        _finish(sid, ScanStatus.FAILED, "no tools configured")
        return ScanStatus.FAILED

    _run_correlation(sid, target_name, target.source_dir)  # distinct post-tool stage
    _finish(sid, ScanStatus.DONE, None)
    log.info("run_scan %s done: %s", sid, [(r.tool, r.status.value, r.findings) for r in runs])
    return ScanStatus.DONE


def _run_tool(name: str, target: Target, sid: UUID) -> ToolRun:
    """Run one wrapper; persist its findings + outcome. Only a scan-wide timeout escapes."""
    started = _now()
    commands: list[str] = []
    try:
        wrapper_cls = WRAPPERS.get(name)
        if wrapper_cls is None:
            raise ValueError(f"unknown tool {name!r}; known: {sorted(WRAPPERS)}")
        if wrapper_cls.source is Source.WHITEBOX and target.source_dir is None:
            # White-box tool, but this target has no mapped source: clean no-op.
            log.info("run_scan %s: %s skipped (no source mapped for target)", sid, name)
            findings = []
        else:
            wrapper = wrapper_cls()
            findings = wrapper.run(target, sid)
            commands = getattr(wrapper, "commands", [])  # the exact command(s) it ran
    except SoftTimeLimitExceeded:
        raise
    except Exception as exc:
        log.exception("run_scan %s: tool %s failed", sid, name)
        run = ToolRun(
            tool=name, status=ToolRunStatus.FAILED, error=f"{type(exc).__name__}: {exc}"[:2000],
            started_at=started, finished_at=_now(),
        )
        findings = []
    else:
        run = ToolRun(
            tool=name, status=ToolRunStatus.DONE, findings=len(findings), commands=commands,
            started_at=started, finished_at=_now(),
        )

    with SessionLocal.begin() as db:
        db.add_all(FindingRecord(**f.model_dump()) for f in findings)
        scan = db.get(ScanRecord, sid)
        scan.tool_runs = [*scan.tool_runs, run.model_dump(mode="json")]
    return run


def _tool_summary(sid: UUID, tool: str) -> dict:
    """Compact, injection-safe summary of a tool's findings for the AI (counts + candidates)."""
    with SessionLocal() as db:
        rows = db.scalars(
            select(FindingRecord).where(FindingRecord.scan_id == sid, FindingRecord.tool == tool)
        ).all()
    by_type = dict(Counter(r.type for r in rows))
    sqli = sorted({(r.endpoint, r.http_param) for r in rows if r.type == "sqli" and r.endpoint})
    return {"by_type": by_type, "sqli_candidates": [list(x) for x in sqli]}


def _build_llm(settings) -> LLMClient:
    """Pick the orchestrator's LLM provider from config. Both reach the backend proxy; the
    worker stays sealed. `OllamaClient`/`GroqClient` are looked up as module globals so a
    test can monkeypatch either."""
    if (settings.llm_provider or "ollama").strip().lower() == "groq":
        return GroqClient(settings.llm_proxy_url, settings.groq_model, settings.llm_timeout_s)
    return OllamaClient(settings.llm_proxy_url, settings.ollama_model, settings.llm_timeout_s)


def _run_ai(sid: UUID, target: Target, target_name: str, tool_names: list[str]) -> tuple[list[ToolRun], list[dict]]:
    """AI-orchestrated run with a fixed-pipeline safety net.

    The orchestrator chooses tool order (and targeted confirmation) via the LLM; whatever it
    does not run — because it finished, returned an invalid action, erred, or the LLM was
    unreachable — is then run by the fixed pipeline. So coverage is always >= fixed mode.
    """
    settings = get_settings()
    llm = _build_llm(settings)
    runs: list[ToolRun] = []
    results: dict[str, ActionResult] = {}

    def run_tool(name: str) -> ActionResult:
        if name in results:
            return results[name]  # idempotent: never run a tool twice in one scan
        run = _run_tool(name, target, sid)  # goes through run() -> scope guard; persists
        runs.append(run)
        results[name] = ActionResult(tool=name, status=run.status.value, findings=run.findings,
                                     summary=_tool_summary(sid, name))
        return results[name]

    decisions: list[dict] = []
    try:
        _, decisions = orchestrate(target_name=target_name, available_tools=tool_names,
                                   llm=llm, run_tool=run_tool, max_steps=settings.orchestrator_max_steps)
    except SoftTimeLimitExceeded:
        raise  # the whole scan is out of time -> run_scan marks it failed
    except LLMError as exc:
        log.warning("run_scan %s: LLM unavailable (%s); falling back to fixed pipeline", sid, exc)
        decisions.append({"step": len(decisions) + 1, "action": "error", "reason": str(exc)[:300],
                          "tool": None, "outcome": "LLM error; handing off to fixed pipeline", "source": "ai",
                          "narration": "The AI assistant was unavailable, so I'm switching to the standard checklist.",
                          "result_summary": ""})

    # Safety net: run every tool the AI did not, in fixed order.
    for name in tool_names:
        if name not in results:
            res = run_tool(name)
            decisions.append({"step": len(decisions) + 1, "action": "run_" + name, "reason":
                              "fixed-pipeline safety net", "tool": name,
                              "outcome": f"{name} run by safety net", "source": "fallback",
                              "narration": fallback_narration(name), "result_summary": summarize_result(res)})

    # Stamp the provider/model that drove this run onto each step (recorded at run time, so the
    # UI shows the model actually in use — Groq vs Ollama — not a hard-coded guess).
    provider = (settings.llm_provider or "ollama").strip().lower()
    model = settings.groq_model if provider == "groq" else settings.ollama_model
    for d in decisions:
        d["model"], d["provider"] = model, provider
    return runs, decisions


def _run_correlation(sid: UUID, target_name: str, source_dir) -> None:
    """Post-tool stage: join black-box and white-box findings into correlations.

    Builds every configured bridge (A static, C coverage), persists the PRIMARY bridge's
    correlations, and records the A-vs-C comparison on the scan. Isolated like a tool: its
    outcome goes in tool_runs as `correlation`; a failure here never fails the scan.
    """
    started = _now()
    comparison: dict = {}
    try:
        with SessionLocal() as db:
            records = db.scalars(select(FindingRecord).where(FindingRecord.scan_id == sid)).all()
            findings = [Finding.model_validate(r) for r in records]

        endpoints = sorted({f.endpoint for f in findings if f.source is Source.BLACKBOX and f.endpoint})
        built = build_bridges(target_name, source_dir=source_dir, endpoints=endpoints)

        corr_by_bridge: dict[str, list] = {}
        timings: dict[str, dict[str, float]] = {}
        for name, (bridge, build_ms) in built.items():
            t0 = time.perf_counter()
            # Rewrite concrete black-box endpoints to the bridge's templated form (e.g.
            # /users/v1/name1 -> /users/v1/{username}); identity for bridges without params.
            # Done here, not in the engine, so correlate() is unchanged. finding ids are kept.
            matched = [f.model_copy(update={"endpoint": bridge.templatize_endpoint(f.endpoint)})
                       if f.endpoint else f for f in findings]
            corr_by_bridge[name] = correlate(sid, matched, bridge)
            timings[name] = {"build_ms": build_ms, "correlate_ms": round((time.perf_counter() - t0) * 1000, 2)}

        primary = next(iter(built), None)
        correlations = corr_by_bridge[primary] if primary else correlate(sid, findings, None)
        with SessionLocal.begin() as db:
            db.add_all(CorrelationRecord(**c.model_dump(exclude={"finding_ids"})) for c in correlations)
            db.flush()  # parent correlations must exist before their join rows
            db.add_all(
                CorrelationFindingRecord(correlation_id=c.id, finding_id=fid)
                for c in correlations for fid in c.finding_ids
            )
        comparison = summarize_comparison(corr_by_bridge, timings) if corr_by_bridge else {}
        run = ToolRun(tool="correlation", status=ToolRunStatus.DONE, findings=len(correlations),
                      started_at=started, finished_at=_now())
        log.info("run_scan %s correlation: %s correlations (primary=%s, bridges=%s)",
                 sid, len(correlations), primary, list(built))
    except Exception as exc:  # correlation must never sink a scan whose tools succeeded
        log.exception("run_scan %s: correlation stage failed", sid)
        run = ToolRun(tool="correlation", status=ToolRunStatus.FAILED,
                      error=f"{type(exc).__name__}: {exc}"[:2000], started_at=started, finished_at=_now())
    with SessionLocal.begin() as db:
        scan = db.get(ScanRecord, sid)
        scan.tool_runs = [*scan.tool_runs, run.model_dump(mode="json")]
        scan.bridge_comparison = comparison


def _finish(sid: UUID, status: ScanStatus, error: str | None) -> None:
    with SessionLocal.begin() as db:
        scan = db.get(ScanRecord, sid)
        scan.status, scan.finished_at = status, _now()
        scan.error = error[:4000] if error else None


def _now() -> datetime:
    return datetime.now(UTC)
