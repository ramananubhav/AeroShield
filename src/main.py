# ============================================
# FILE: src/main.py
# DESCRIPTION: FastAPI entry point
# ============================================

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from src.api.routes import router, set_service
from src.core.ids_service import IDSService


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

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {"status": "healthy", "service": "AERO-SHIELD IDS"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
