"""Cloud LLM provider: any OpenAI-compatible chat API (Groq by default), reached via the
backend LLM proxy's /openai forwarder.

Like OllamaClient, the sealed worker does NOT call the provider directly: it POSTs the
OpenAI-shaped chat request to the backend proxy (`llm_proxy_url` + "/openai", on `core`);
the backend (on `edge`) is the single egress point and forwards it to the configured
OpenAI-compatible upstream (api.groq.com) with the API key, which lives ONLY on the
backend. This client speaks the OpenAI /chat/completions shape and normalises the reply
into an `LLMResponse`. Any transport/parse problem becomes `LLMError`, which the
orchestrator turns into the rule-based fallback — the scan always completes.

The orchestrator's tool specs are already OpenAI-shaped (`{"type":"function",...}`), so
`tools` passes straight through. OpenAI returns tool-call arguments as a JSON STRING, so
they are decoded here (the orchestrator ignores args anyway — actions carry none).
"""

import json
import logging

import httpx

from app.core.llm.base import LLMClient, LLMError, LLMResponse, ToolCall

log = logging.getLogger(__name__)


def _decode_arguments(raw: object) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


class GroqClient(LLMClient):
    def __init__(self, proxy_url: str, model: str, timeout_s: int = 120, transport=None) -> None:
        self.chat_url = proxy_url.rstrip("/") + "/openai"
        self.model = model
        self._client = httpx.Client(timeout=timeout_s, transport=transport)

    def chat(self, messages: list[dict], tools: list[dict]) -> LLMResponse:
        body: dict = {"model": self.model, "messages": messages, "stream": False, "temperature": 0}
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        try:
            resp = self._client.post(self.chat_url, json=body)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise LLMError(f"groq chat failed: {exc}") from exc

        choices = data.get("choices") or []
        if not choices:
            raise LLMError(f"groq returned no choices: {data!r}")
        message = (choices[0] or {}).get("message") or {}
        content = str(message.get("content") or "")
        tool_calls = message.get("tool_calls") or []
        if tool_calls:
            fn = (tool_calls[0] or {}).get("function") or {}
            name = fn.get("name")
            if not name:
                raise LLMError(f"groq returned a tool_call with no name: {tool_calls[0]!r}")
            return LLMResponse(tool_call=ToolCall(name=str(name), arguments=_decode_arguments(fn.get("arguments"))),
                               content=content)
        return LLMResponse(tool_call=None, content=content)
