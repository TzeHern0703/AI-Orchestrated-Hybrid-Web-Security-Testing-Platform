"""Backend LLM proxy — the single egress point for AI orchestration.

The sealed worker (no internet egress) cannot reach the host Ollama; the backend can (it
is on `edge`, which CLAUDE.md reserves for LLM egress). This endpoint forwards a chat
request to the ONE configured Ollama URL and nothing else — it is a fixed-destination
forwarder, not an open proxy, so it can't be used to reach arbitrary hosts (no SSRF). The
worker reaches it over `core`; the backend's own port is loopback-only on the host.
"""

import logging

import httpx
from fastapi import APIRouter, HTTPException, status

from app.core.config import get_settings

log = logging.getLogger(__name__)
router = APIRouter(prefix="/internal/llm", tags=["llm"])


@router.post("/chat")
async def chat(body: dict) -> dict:
    """Forward an Ollama /api/chat request to the configured host Ollama (fixed upstream)."""
    settings = get_settings()
    upstream = settings.ollama_url.rstrip("/") + "/api/chat"
    try:
        async with httpx.AsyncClient(timeout=settings.llm_timeout_s) as client:
            resp = await client.post(upstream, json=body)
            resp.raise_for_status()
            return resp.json()
    except httpx.HTTPError as exc:
        log.warning("LLM proxy: upstream Ollama call failed: %s", exc)
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"ollama upstream failed: {exc}") from exc


@router.post("/openai")
async def openai_chat(body: dict) -> dict:
    """Forward an OpenAI-compatible chat request to the configured cloud upstream (Groq).

    Same role as `/chat` for the cloud path: a FIXED-destination forwarder to
    `groq_base_url`/chat/completions (api.groq.com), not an open proxy (no SSRF). The API
    key is attached HERE, on the backend — the single egress point; it lives only on the
    backend and is never sent to or held by the sealed worker, and is never logged.
    """
    settings = get_settings()
    if not settings.groq_api_key:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "no GROQ_API_KEY configured")
    upstream = settings.groq_base_url.rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {settings.groq_api_key}"}
    try:
        async with httpx.AsyncClient(timeout=settings.llm_timeout_s) as client:
            resp = await client.post(upstream, json=body, headers=headers)
            resp.raise_for_status()
            return resp.json()
    except httpx.HTTPError as exc:
        log.warning("LLM proxy: upstream Groq call failed: %s", exc)  # never logs the key/headers
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"groq upstream failed: {exc}") from exc
