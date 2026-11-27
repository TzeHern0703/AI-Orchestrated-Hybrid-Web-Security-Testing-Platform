from fastapi import FastAPI

from app.api.capture import router as capture_router
from app.api.health import router as health_router
from app.api.hepu import router as hepu_router
from app.api.llm_proxy import router as llm_proxy_router
from app.api.meta import router as meta_router
from app.api.openapi_spec import router as openapi_spec_router
from app.api.scans import router as scans_router

app = FastAPI(title="AI-Orchestrated Hybrid Web Security Testing Platform")
app.include_router(health_router)
app.include_router(scans_router)
app.include_router(llm_proxy_router)
app.include_router(openapi_spec_router)
app.include_router(meta_router)
app.include_router(capture_router)
app.include_router(hepu_router)
