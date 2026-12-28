# ============================================
# FILE: src/main.py
# DESCRIPTION: FastAPI entry point
# ============================================

from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager

from src.api.routes import router, set_service
from src.api.platform_routes import platform_router
from src.api.dvd_proxy import proxy_router
from src.core.ids_service import IDSService
from src.security.auth import get_cors_origins


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan."""
    # Startup — preserve an existing service (e.g. from live-api command)
    from src.api.routes import ids_service as _existing
    if _existing is None:
        service = IDSService()
        set_service(service)
    yield
    # Shutdown
    pass


app = FastAPI(title="AERO-SHIELD IDS", version="1.0.0", lifespan=lifespan)

app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_cache_headers(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/assets/"):
        response.headers.setdefault("Cache-Control", "public, max-age=31536000, immutable")
    elif path == "/":
        response.headers.setdefault("Cache-Control", "no-cache")
    return response

app.include_router(router)
app.include_router(platform_router)
app.include_router(proxy_router)


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {"status": "healthy", "service": "AERO-SHIELD IDS"}


_FRONTEND_DIST = Path(__file__).resolve().parents[1] / "frontend" / "dist"
if (_FRONTEND_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(_FRONTEND_DIST / "assets")), name="frontend-assets")


@app.get("/", include_in_schema=False)
async def serve_react_index():
    """Serve built React SOC UI if frontend/dist exists, else API status."""
    index_html = _FRONTEND_DIST / "index.html"
    if index_html.is_file():
        return FileResponse(str(index_html))
    return {"service": "AERO-SHIELD IDS", "status": "ok", "docs": "/docs"}



if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5001)
