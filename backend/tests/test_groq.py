"""GroqClient tests via a fake proxy (httpx.MockTransport): OpenAI-shaped tool-call
parsing (arguments arrive as a JSON string), plain text, and failures -> LLMError. No real
Groq, no network. Also checks the provider switch (`_build_llm`) picks Groq from config."""

import httpx
import pytest

from app.core.config import Settings
from app.core.llm.base import LLMError
from app.core.llm.groq import GroqClient, _decode_arguments, _to_openai_messages


def _client(handler):
    return GroqClient("http://backend:8000/internal/llm", "llama-3.3-70b-versatile",
                      transport=httpx.MockTransport(handler))


def test_parses_a_tool_call_with_json_string_arguments():
    def handler(request):
        assert request.url.path.endswith("/openai")   # the cloud forwarder, not /chat
        return httpx.Response(200, json={"choices": [{"message": {
            "content": "running nuclei",
            "tool_calls": [{"id": "c1", "type": "function",
                            "function": {"name": "run_nuclei", "arguments": "{\"x\": 1}"}}]}}]})
    resp = _client(handler).chat([{"role": "user", "content": "go"}], tools=[])
    assert resp.tool_call is not None
    assert resp.tool_call.name == "run_nuclei" and resp.tool_call.arguments == {"x": 1}
    assert resp.content == "running nuclei"


def test_plain_text_reply_has_no_tool_call():
    def handler(request):
        return httpx.Response(200, json={"choices": [{"message": {"content": "all done"}}]})
    resp = _client(handler).chat([], tools=[])
    assert resp.tool_call is None and resp.content == "all done"


def test_tools_are_forwarded_with_tool_choice():
    seen = {}
    def handler(request):
        import json
        seen.update(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
    _client(handler).chat([], tools=[{"type": "function", "function": {"name": "run_nmap"}}])
    assert seen["tool_choice"] == "auto" and seen["tools"]


def test_upstream_error_becomes_llm_error():
    def handler(request):
        return httpx.Response(502, text="groq upstream failed")
    with pytest.raises(LLMError):
        _client(handler).chat([], tools=[])


def test_malformed_json_becomes_llm_error():
    def handler(request):
        return httpx.Response(200, text="not json")
    with pytest.raises(LLMError):
        _client(handler).chat([], tools=[])


def test_no_choices_becomes_llm_error():
    def handler(request):
        return httpx.Response(200, json={"choices": []})
    with pytest.raises(LLMError):
        _client(handler).chat([], tools=[])


def test_decode_arguments_tolerates_bad_input():
    assert _decode_arguments({"a": 1}) == {"a": 1}
    assert _decode_arguments("{\"a\": 1}") == {"a": 1}
    assert _decode_arguments("not json") == {}
    assert _decode_arguments("[1,2]") == {}   # not a dict
    assert _decode_arguments(None) == {}


def test_reasoning_field_becomes_the_reason_when_content_empty():
    def handler(request):
        return httpx.Response(200, json={"choices": [{"message": {
            "content": "", "reasoning": "nmap first for recon"}}]})
    resp = _client(handler).chat([], tools=[])
    assert resp.content == "nmap first for recon"


def test_to_openai_messages_fixes_the_orchestrator_history():
    # The orchestrator's Ollama-shaped history: assistant tool_call without id/type and a
    # dict arguments, then a bare tool message. Groq rejects that; this must repair it.
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "run_nmap", "arguments": {}}}]},
        {"role": "tool", "content": "{\"by_type\": {}}"},
    ]
    out = _to_openai_messages(msgs)
    assert out[0] == {"role": "system", "content": "sys"}   # plain messages untouched
    tc = out[1]["tool_calls"][0]
    assert tc["type"] == "function" and tc["id"] and isinstance(tc["function"]["arguments"], str)
    assert out[2]["tool_call_id"] == tc["id"]               # tool msg paired to the call


def test_to_openai_messages_round_trips_through_a_tool_call():
    # A second turn (with history) must reach the handler and parse — the exact path that
    # 400'd before the fix.
    def handler(request):
        import json
        body = json.loads(request.content)
        # every tool message must now carry a tool_call_id
        assert all("tool_call_id" in m for m in body["messages"] if m["role"] == "tool")
        return httpx.Response(200, json={"choices": [{"message": {
            "content": "confirm with sqlmap",
            "tool_calls": [{"id": "c9", "type": "function", "function": {"name": "run_sqlmap", "arguments": "{}"}}]}}]})
    history = [
        {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "run_zap", "arguments": {}}}]},
        {"role": "tool", "content": "{\"by_type\": {\"sqli\": 1}}"},
    ]
    resp = _client(handler).chat(history, tools=[{"type": "function", "function": {"name": "run_sqlmap"}}])
    assert resp.tool_call.name == "run_sqlmap"


def test_build_llm_selects_groq_from_config():
    from app.workers import tasks
    groq = tasks._build_llm(Settings(llm_provider="groq"))
    ollama = tasks._build_llm(Settings(llm_provider="ollama"))
    assert type(groq).__name__ == "GroqClient"
    assert type(ollama).__name__ == "OllamaClient"
