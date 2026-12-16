"""run_scan pipeline with mocked wrappers: aggregation, failure isolation, retries.

Unlike the other tests this needs the compose Postgres (with `alembic upgrade head`
applied) because persistence is the point. It is skipped if the DB is unreachable.
No network tools run: wrappers are StubWrapper subclasses.
"""

from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError

from app.core.findings import Finding, Severity, Source
from app.core.llm.base import LLMClient, LLMError, LLMResponse, ToolCall
from app.db.models import FindingRecord, ScanRecord
from app.db.session import SessionLocal, engine
from app.tools.stub import StubWrapper
from app.workers import tasks

try:
    with engine.connect() as _conn:
        _conn.execute(text("SELECT 1"))
except OperationalError:
    pytest.skip("Postgres not reachable (run inside the compose stack)", allow_module_level=True)


class ToolA(StubWrapper):
    name = "tool_a"


class ToolB(StubWrapper):
    name = "tool_b"

    def _run(self, target, scan_id: UUID) -> list[Finding]:
        return super()._run(target, scan_id) + super()._run(target, scan_id)  # 2 findings


class Exploding(StubWrapper):
    name = "exploding"

    def _run(self, target, scan_id: UUID) -> list[Finding]:
        raise RuntimeError("daemon unreachable")


class WhiteBox(StubWrapper):
    name = "whitebox"
    source = Source.WHITEBOX

    def _run(self, target, scan_id: UUID) -> list[Finding]:
        return [Finding(
            scan_id=scan_id, type="sqli", source=Source.WHITEBOX, tool=self.name,
            file_path="routes/search.ts", line_no=23, severity=Severity.HIGH, confidence=0.5,
        )]


@pytest.fixture(autouse=True)
def fake_wrappers(monkeypatch):
    monkeypatch.setattr(
        tasks, "WRAPPERS",
        {"tool_a": ToolA, "tool_b": ToolB, "exploding": Exploding, "whitebox": WhiteBox},
    )
    # Keep the correlation stage offline + fast: static bridge only (the coverage bridge's
    # probing is tested in test_coverage_bridge; here we exercise correlation + persistence).
    from app.core.bridges.express_static import StaticRouteBridge

    def static_only(target, *, source_dir, endpoints):
        return {"express_static": (StaticRouteBridge(source_dir), 0.0)} if source_dir else {}

    monkeypatch.setattr(tasks, "build_bridges", static_only)


@pytest.fixture
def scan_id():
    sid = uuid4()
    with SessionLocal.begin() as db:
        db.add(ScanRecord(id=sid, target="juiceshop", status="queued"))
    yield sid
    with SessionLocal.begin() as db:
        scan = db.get(ScanRecord, sid)
        if scan:
            db.delete(scan)  # cascades to findings


@pytest.fixture
def ai_scan_id():
    sid = uuid4()
    with SessionLocal.begin() as db:
        db.add(ScanRecord(id=sid, target="juiceshop", status="queued", mode="ai"))
    yield sid
    with SessionLocal.begin() as db:
        scan = db.get(ScanRecord, sid)
        if scan:
            db.delete(scan)


class ScriptedLLM(LLMClient):
    def __init__(self, script):
        self.script = list(script)
        self.calls = 0

    def chat(self, messages, tools):
        item = self.script[self.calls] if self.calls < len(self.script) else LLMResponse(ToolCall("finish"))
        self.calls += 1
        if isinstance(item, Exception):
            raise item
        return item


def _load(sid):
    with SessionLocal() as db:
        scan = db.get(ScanRecord, sid)
        tools = list(db.scalars(select(FindingRecord.tool).where(FindingRecord.scan_id == sid)))
        return scan, tools


def test_aggregates_and_isolates_a_failing_tool(scan_id):
    result = tasks.run_scan(str(scan_id), tools=["tool_a", "exploding", "tool_b"])

    scan, tools = _load(scan_id)
    assert result == scan.status == "done"
    assert scan.error is None
    assert sorted(tools) == ["tool_a", "tool_b", "tool_b"]  # findings from BOTH survivors
    runs = {r["tool"]: r for r in scan.tool_runs}
    # tools run in order, then the correlation stage is recorded last
    assert [r["tool"] for r in scan.tool_runs] == ["tool_a", "exploding", "tool_b", "correlation"]
    assert (runs["tool_a"]["status"], runs["tool_a"]["findings"]) == ("done", 1)
    assert (runs["tool_b"]["status"], runs["tool_b"]["findings"]) == ("done", 2)
    assert runs["exploding"]["status"] == "failed"
    assert "RuntimeError: daemon unreachable" in runs["exploding"]["error"]
    assert runs["correlation"]["status"] == "done"


def test_scan_fails_only_when_every_tool_fails(scan_id):
    assert tasks.run_scan(str(scan_id), tools=["exploding", "no_such_tool"]) == "failed"
    scan, tools = _load(scan_id)
    assert scan.status == "failed" and tools == []
    assert "all tools failed" in scan.error and "unknown tool 'no_such_tool'" in scan.error


def test_retry_replaces_findings_and_tool_runs(scan_id):
    tasks.run_scan(str(scan_id), tools=["tool_a", "tool_b"])
    with SessionLocal.begin() as db:
        db.get(ScanRecord, scan_id).status = "failed"  # simulate a redelivered/retried task
    tasks.run_scan(str(scan_id), tools=["tool_a", "tool_b"])

    scan, tools = _load(scan_id)
    assert scan.status == "done"
    assert sorted(tools) == ["tool_a", "tool_b", "tool_b"]  # not doubled
    assert len(scan.tool_runs) == 3  # tool_a, tool_b, correlation (not doubled on retry)


def test_done_scan_is_not_rerun(scan_id):
    tasks.run_scan(str(scan_id), tools=["tool_a"])
    assert tasks.run_scan(str(scan_id), tools=["tool_b"]) == "done"
    _, tools = _load(scan_id)
    assert tools == ["tool_a"]


def test_whitebox_tool_runs_when_target_has_mapped_source(scan_id, monkeypatch):
    monkeypatch.setattr(tasks, "lab_source_dir", lambda name: Path("/opt/sources/juice-shop"))
    tasks.run_scan(str(scan_id), tools=["tool_a", "whitebox"])

    scan, tools = _load(scan_id)
    assert scan.status == "done" and sorted(tools) == ["tool_a", "whitebox"]
    runs = {r["tool"]: r for r in scan.tool_runs}
    assert (runs["whitebox"]["status"], runs["whitebox"]["findings"]) == ("done", 1)


def test_whitebox_tool_noops_when_target_has_no_source(scan_id, monkeypatch):
    monkeypatch.setattr(tasks, "lab_source_dir", lambda name: None)
    tasks.run_scan(str(scan_id), tools=["tool_a", "whitebox"])

    scan, tools = _load(scan_id)
    assert scan.status == "done" and tools == ["tool_a"]  # whitebox produced nothing
    runs = {r["tool"]: r for r in scan.tool_runs}
    assert (runs["whitebox"]["status"], runs["whitebox"]["findings"]) == ("done", 0)  # clean no-op


def test_ai_mode_orchestrates_then_safety_net_runs_the_rest(ai_scan_id, monkeypatch):
    # AI picks tool_a, then finishes; the safety net runs tool_b.
    llm = ScriptedLLM([LLMResponse(ToolCall("run_tool_a"), "start with a"), LLMResponse(ToolCall("finish"), "done")])
    monkeypatch.setattr(tasks, "_build_llm", lambda settings: llm)  # pin the LLM regardless of LLM_PROVIDER

    assert tasks.run_scan(str(ai_scan_id), tools=["tool_a", "tool_b"]) == "done"
    scan, tools = _load(ai_scan_id)
    assert scan.mode == "ai" and sorted(tools) == ["tool_a", "tool_b", "tool_b"]  # both ran
    log = scan.decision_log
    assert log[0] == {**log[0], "tool": "tool_a", "source": "ai"}
    assert any(d["source"] == "fallback" and d["tool"] == "tool_b" for d in log)  # safety net


def test_ai_mode_falls_back_when_llm_unavailable(ai_scan_id, monkeypatch):
    monkeypatch.setattr(tasks, "_build_llm", lambda settings: ScriptedLLM([LLMError("ollama down")]))

    assert tasks.run_scan(str(ai_scan_id), tools=["tool_a", "tool_b"]) == "done"
    scan, tools = _load(ai_scan_id)
    assert sorted(tools) == ["tool_a", "tool_b", "tool_b"]  # full fixed coverage despite no LLM
    assert any(d["action"] == "error" for d in scan.decision_log)
    assert all(d["source"] == "fallback" for d in scan.decision_log if d["tool"])
