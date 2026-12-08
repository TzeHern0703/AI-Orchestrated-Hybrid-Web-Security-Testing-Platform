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


def _to_openai_messages(messages: list[dict]) -> list[dict]:
    """Rewrite the orchestrator's (Ollama-shaped) history into STRICT OpenAI chat format.

    The orchestrator appends assistant tool-calls as `{"tool_calls": [{"function":
    {"name", "arguments": {}}}]}` and the result as a bare `{"role": "tool", "content":...}`.
    Ollama accepts that, but OpenAI-compatible APIs (Groq) require each assistant tool-call
    to carry an `id` + `type:"function"` with STRING arguments, and each following tool
    message to reference a matching `tool_call_id` — otherwise they return 400. The
    orchestrator stays provider-agnostic; this adaptation lives in the provider.
    """
    out: list[dict] = []
    pending_id: str | None = None   # the last assistant tool-call id, for the next tool msg
    n = 0
    for m in messages:
        role = m.get("role")
        if role == "assistant" and m.get("tool_calls"):
            calls = []
            for tc in m["tool_calls"]:
                n += 1
                cid = tc.get("id") or f"call_{n}"
                fn = tc.get("function") or {}
                args = fn.get("arguments")
                args = json.dumps(args) if isinstance(args, dict) else (args if isinstance(args, str) else "{}")
                calls.append({"id": cid, "type": "function",
                              "function": {"name": fn.get("name", ""), "arguments": args}})
                pending_id = cid
            out.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": calls})
        elif role == "tool":
            msg = {"role": "tool", "content": m.get("content", "")}
            tcid = m.get("tool_call_id") or pending_id
            if tcid:
                msg["tool_call_id"] = tcid
            out.append(msg)
            pending_id = None
        else:
            out.append(m)
    return out


class GroqClient(LLMClient):
    def __init__(self, proxy_url: str, model: str, timeout_s: int = 120, transport=None) -> None:
        self.chat_url = proxy_url.rstrip("/") + "/openai"
        self.model = model
        self._client = httpx.Client(timeout=timeout_s, transport=transport)

    def chat(self, messages: list[dict], tools: list[dict]) -> LLMResponse:
        body: dict = {"model": self.model, "messages": _to_openai_messages(messages),
                      "stream": False, "temperature": 0}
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
        # Reasoning models (e.g. gpt-oss) may leave `content` empty and put the rationale in
        # `reasoning`; use it so the orchestrator's per-step reason isn't blank.
        content = str(message.get("content") or message.get("reasoning") or "")
        tool_calls = message.get("tool_calls") or []
        if tool_calls:
            fn = (tool_calls[0] or {}).get("function") or {}
            name = fn.get("name")
            if not name:
                raise LLMError(f"groq returned a tool_call with no name: {tool_calls[0]!r}")
            return LLMResponse(tool_call=ToolCall(name=str(name), arguments=_decode_arguments(fn.get("arguments"))),
                               content=content)
        return LLMResponse(tool_call=None, content=content)
