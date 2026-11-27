"""Serve a lab target's OpenAPI spec with an ABSOLUTE `servers` URL, for ZAP import.

A JSON-API target (e.g. VAmPI) has no spiderable HTML, so ZAP can't discover its
endpoints. ZAP imports the OpenAPI spec instead, but VAmPI's spec declares an empty
`servers` URL, which makes ZAP mis-base every path under `/openapi.json`. This endpoint
fetches the target's spec and rewrites `servers` to the target's absolute base URL, so
ZAP imports the correct endpoints. It only ever serves CONFIGURED lab targets (resolved +
scope-checked via `lab_base_url`), so it's not an open proxy. ZAP (on `lab`) reaches it on
the backend.
"""

import logging

import httpx
from fastapi import APIRouter, HTTPException, status

from app.core.config import get_settings
from app.core.safety import OutOfScopeError, lab_base_url

log = logging.getLogger(__name__)
router = APIRouter(prefix="/internal/openapi", tags=["openapi"])


@router.get("/{target}")
async def openapi_spec(target: str) -> dict:
    """The target's OpenAPI spec with `servers` set to its absolute lab base URL."""
    try:
        base = lab_base_url(target)  # resolves + scope-checks; refuses non-lab targets
    except OutOfScopeError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    spec_path = get_settings().target_openapi.get(target.strip().lower())
    if not spec_path:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no OpenAPI spec configured for {target!r}")
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(base.rstrip("/") + spec_path)
            resp.raise_for_status()
            spec = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"could not fetch spec: {exc}") from exc
    spec["servers"] = [{"url": base}]  # absolute -> ZAP bases every path correctly
    return spec
