"""Local Ollama provider, reached via the backend LLM proxy.

The sealed worker cannot reach the host Ollama directly (no egress). It POSTs the chat
request to the backend proxy (`llm_proxy_url`, on `core`); the backend (on `edge`) is the
single egress point and forwards to the host Ollama. This client therefore points at the
PROXY, speaks Ollama's /api/chat shape, and normalises the reply into an `LLMResponse`.
Any transport/parse problem becomes `LLMError`, which the orchestrator turns into the
rule-based fallback — the scan always completes.
"""

import logging

import httpx

from app.core.llm.base import LLMClient, LLMError, LLMResponse, ToolCall

log = logging.getLogger(__name__)


class OllamaClient(LLMClient):
    def __init__(self, proxy_url: str, model: str, timeout_s: int = 120, transport=None) -> None:
        self.chat_url = proxy_url.rstrip("/") + "/chat"
        self.model = model
        self._client = httpx.Client(timeout=timeout_s, transport=transport)

    def chat(self, messages: list[dict], tools: list[dict]) -> LLMResponse:
        body = {"model": self.model, "messages": messages, "tools": tools, "stream": False}
        try:
            resp = self._client.post(self.chat_url, json=body)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise LLMError(f"ollama chat failed: {exc}") from exc

        message = data.get("message") or {}
        tool_calls = message.get("tool_calls") or []
        content = str(message.get("content") or "")
        if tool_calls:
            fn = (tool_calls[0] or {}).get("function") or {}
            name = fn.get("name")
            if not name:
                raise LLMError(f"ollama returned a tool_call with no name: {tool_calls[0]!r}")
            args = fn.get("arguments")
            return LLMResponse(tool_call=ToolCall(name=str(name), arguments=args if isinstance(args, dict) else {}),
                               content=content)
        return LLMResponse(tool_call=None, content=content)
