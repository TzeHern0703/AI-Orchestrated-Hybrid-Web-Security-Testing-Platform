"""Orchestrator tests with a deterministic mocked LLM: correct tool invocations, finish
handling, invalid-action handling, the already-run guard, and the max-steps guard.
The scope guard is NOT here — the orchestrator only passes tool NAMES to run_tool; the
target is fixed by the caller and every run still goes through run()->ensure_lab_url."""

import pytest

from app.core.llm.base import LLMClient, LLMError, LLMResponse, ToolCall
from app.core.orchestrator import ActionResult, fallback_narration, orchestrate, summarize_result

TOOLS = ["nmap", "gobuster", "nuclei", "zap", "semgrep", "sqlmap"]


class FakeLLM(LLMClient):
    def __init__(self, script):
        self.script = list(script)
        self.calls = 0

    def chat(self, messages, tools):
        item = self.script[self.calls] if self.calls < len(self.script) else LLMResponse(ToolCall("finish"))
        self.calls += 1
        if isinstance(item, Exception):
            raise item
        return item


def _call(action, reason="because"):
    return LLMResponse(tool_call=ToolCall(action), content=reason)


def _runner():
    ran = []

    def run_tool(name):
        ran.append(name)
        summary = {"by_type": {"sqli": 2}, "sqli_candidates": [["POST /rest/user/login", "email"]]} \
            if name == "zap" else {"by_type": {name: 1}}
        return ActionResult(tool=name, status="done", findings=1, summary=summary)

    return run_tool, ran


def test_runs_chosen_tools_in_order_then_finishes():
    run_tool, ran = _runner()
    llm = FakeLLM([_call("run_zap"), _call("run_sqlmap"), _call("run_semgrep"), _call("finish")])
    chosen, decisions = orchestrate(target_name="juiceshop", available_tools=TOOLS,
                                    llm=llm, run_tool=run_tool, max_steps=12)
    assert ran == chosen == ["zap", "sqlmap", "semgrep"]
    assert decisions[-1]["action"] == "finish"
    assert all(d["source"] == "ai" for d in decisions)
    assert decisions[0]["tool"] == "zap" and "done" in decisions[0]["outcome"]


def test_finish_immediately_runs_nothing():
    run_tool, ran = _runner()
    chosen, decisions = orchestrate(target_name="juiceshop", available_tools=TOOLS,
                                    llm=FakeLLM([_call("finish")]), run_tool=run_tool, max_steps=12)
    assert ran == chosen == [] and decisions[-1]["action"] == "finish"


def test_no_tool_call_is_treated_as_finish():
    run_tool, ran = _runner()
    llm = FakeLLM([LLMResponse(tool_call=None, content="I think we're done")])
    chosen, decisions = orchestrate(target_name="juiceshop", available_tools=TOOLS,
                                    llm=llm, run_tool=run_tool, max_steps=12)
    assert chosen == [] and decisions[-1]["action"] == "finish"


def test_invalid_action_ends_loop_for_fallback():
    run_tool, ran = _runner()
    llm = FakeLLM([_call("run_nuclei"), _call("run_make_coffee")])  # 2nd is not a tool
    chosen, decisions = orchestrate(target_name="juiceshop", available_tools=TOOLS,
                                    llm=llm, run_tool=run_tool, max_steps=12)
    assert chosen == ["nuclei"]
    assert "invalid action" in decisions[-1]["outcome"]


def test_already_run_tool_is_skipped_not_rerun():
    run_tool, ran = _runner()
    llm = FakeLLM([_call("run_nuclei"), _call("run_nuclei"), _call("finish")])
    chosen, decisions = orchestrate(target_name="juiceshop", available_tools=TOOLS,
                                    llm=llm, run_tool=run_tool, max_steps=12)
    assert ran == ["nuclei"]  # the second run_nuclei did not execute
    assert any(d["outcome"] == "skipped (already run)" for d in decisions)


def test_max_steps_guard_bounds_the_loop():
    run_tool, ran = _runner()
    script = [_call("run_" + t) for t in TOOLS]  # would run all 6 if unbounded
    chosen, decisions = orchestrate(target_name="juiceshop", available_tools=TOOLS,
                                    llm=FakeLLM(script), run_tool=run_tool, max_steps=2)
    assert len(chosen) == 2 and len(decisions) == 2


def test_llm_error_propagates_for_caller_fallback():
    run_tool, ran = _runner()
    with pytest.raises(LLMError):
        orchestrate(target_name="juiceshop", available_tools=TOOLS,
                    llm=FakeLLM([LLMError("ollama down")]), run_tool=run_tool, max_steps=12)


# --- plain-language narration (Phase N) ---------------------------------------------
def test_decision_carries_plain_language_narration_and_result_summary():
    run_tool, _ = _runner()
    llm = FakeLLM([_call("run_zap", "Let me test the search for injection"), _call("finish")])
    _, decisions = orchestrate(target_name="juiceshop", available_tools=TOOLS,
                               llm=llm, run_tool=run_tool, max_steps=12)
    assert decisions[0]["narration"] == "Let me test the search for injection"  # why, in human terms
    assert decisions[0]["result_summary"]  # what it found, in plain language


def test_narration_prefers_the_narration_argument_over_content():
    run_tool, _ = _runner()
    call = LLMResponse(tool_call=ToolCall("run_zap", {"narration": "The search looks injectable."}), content="because")
    _, decisions = orchestrate(target_name="juiceshop", available_tools=TOOLS,
                               llm=FakeLLM([call, _call("finish")]), run_tool=run_tool, max_steps=12)
    assert decisions[0]["narration"] == "The search looks injectable."


def test_narration_falls_back_to_a_canned_line_when_blank():
    run_tool, _ = _runner()
    _, decisions = orchestrate(target_name="juiceshop", available_tools=TOOLS,
                               llm=FakeLLM([LLMResponse(ToolCall("finish"), "")]), run_tool=run_tool, max_steps=12)
    assert decisions[-1]["narration"]  # non-empty, readable canned finish line


def test_result_summary_reads_in_plain_language_per_type():
    zap = ActionResult(tool="zap", status="done", findings=2, summary={"by_type": {"sqli": 2}})
    assert summarize_result(zap) == "Flagged 2 SQL-injection points."
    sqlmap = ActionResult(tool="sqlmap", status="done", findings=1, summary={"by_type": {"sqli": 1}})
    assert summarize_result(sqlmap) == "Confirmed 1 SQL-injection point by live exploitation."
    empty = ActionResult(tool="nmap", status="done", findings=0, summary={"by_type": {}})
    assert "nothing" in summarize_result(empty).lower()
    failed = ActionResult(tool="zap", status="failed", findings=0, summary={})
    assert "didn't finish" in summarize_result(failed)


def test_fallback_narration_names_the_tool_in_plain_language():
    assert fallback_narration("zap") == "Falling back to the standard checklist — running the web scanner next."
    assert "standard checklist" in fallback_narration("nmap")
