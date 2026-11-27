"""OllamaClient tests via a fake proxy (httpx.MockTransport): tool-call parsing, plain
text, and error -> LLMError. No real Ollama, no network."""

import httpx
import pytest

from app.core.llm.base import LLMError
from app.core.llm.ollama import OllamaClient


def _client(handler):
    return OllamaClient("http://backend:8000/internal/llm", "qwen2.5:7b",
                        transport=httpx.MockTransport(handler))


def test_parses_a_tool_call():
    def handler(request):
        assert request.url.path.endswith("/chat")
        return httpx.Response(200, json={"message": {"content": "running nuclei",
            "tool_calls": [{"function": {"name": "run_nuclei", "arguments": {}}}]}})
    resp = _client(handler).chat([{"role": "user", "content": "go"}], tools=[])
    assert resp.tool_call is not None
    assert resp.tool_call.name == "run_nuclei" and resp.content == "running nuclei"


def test_plain_text_reply_has_no_tool_call():
    def handler(request):
        return httpx.Response(200, json={"message": {"content": "all done"}})
    resp = _client(handler).chat([], tools=[])
    assert resp.tool_call is None and resp.content == "all done"


def test_upstream_error_becomes_llm_error():
    def handler(request):
        return httpx.Response(502, text="ollama upstream failed")
    with pytest.raises(LLMError):
        _client(handler).chat([], tools=[])


def test_malformed_json_becomes_llm_error():
    def handler(request):
        return httpx.Response(200, text="not json")
    with pytest.raises(LLMError):
        _client(handler).chat([], tools=[])
