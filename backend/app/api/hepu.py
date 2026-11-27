"""Hepu -- ask about a scan (read-only explainer, additive).

POST /scans/{id}/hepu       -> streamed answer, NDJSON lines: {"delta": "..."} ... {"done": true}
                               (or {"error": "..."} if the model fails mid-way)
POST /scans/{id}/hepu/warm  -> have the model read the scan now so the first question is fast

The backend builds the brief from stored results and forwards to the same fixed Ollama
upstream as the LLM proxy. No tools are offered to the model, so Hepu can only answer with
text; it can never trigger a scan or touch the lab.
"""

import json
import time
from collections.abc import Iterator
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.scans import get_scan
from app.core import hepu
from app.core.config import get_settings
from app.db.session import get_db

router = APIRouter(prefix="/scans", tags=["hepu"])


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class HepuAsk(BaseModel):
    messages: list[ChatMessage] = Field(min_length=1, max_length=40)


def _brief(scan_id: UUID, db: Session) -> str:
    return hepu.build_brief(get_scan(scan_id, db).model_dump(mode="json"))  # 404 if missing


@router.post("/{scan_id}/hepu")
def ask_hepu(scan_id: UUID, body: HepuAsk, db: Session = Depends(get_db)) -> StreamingResponse:
    s = get_settings()
    try:
        messages = hepu.build_messages(_brief(scan_id, db), [m.model_dump() for m in body.messages])
    except hepu.HepuError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc

    def lines() -> Iterator[str]:
        try:
            for chunk in hepu.stream_answer(messages, s.ollama_url, s.hepu_model, s.hepu_num_ctx, s.hepu_timeout_s):
                yield json.dumps({"delta": chunk}) + "\n"
            yield json.dumps({"done": True, "model": s.hepu_model}) + "\n"
        except hepu.HepuError as exc:
            yield json.dumps({"error": f"Hepu couldn't answer: {exc}"}) + "\n"

    return StreamingResponse(lines(), media_type="application/x-ndjson")


@router.post("/{scan_id}/hepu/warm")
def warm_hepu(scan_id: UUID, db: Session = Depends(get_db)) -> dict:
    s = get_settings()
    t0 = time.monotonic()
    try:
        hepu.warm(_brief(scan_id, db), s.ollama_url, s.hepu_model, s.hepu_num_ctx, s.hepu_timeout_s)
    except hepu.HepuError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"Hepu couldn't start: {exc}") from exc
    return {"ready": True, "model": s.hepu_model, "seconds": round(time.monotonic() - t0, 1)}
