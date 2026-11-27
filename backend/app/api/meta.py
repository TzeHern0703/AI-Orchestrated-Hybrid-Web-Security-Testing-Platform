"""Read-only metadata for the dashboard's new-scan form (configured targets + modes)."""

from fastapi import APIRouter

from app.core.config import get_settings

router = APIRouter(tags=["meta"])


@router.get("/targets")
def targets() -> dict:
    return {"targets": sorted(get_settings().target_urls.keys()), "modes": ["fixed", "ai"]}
