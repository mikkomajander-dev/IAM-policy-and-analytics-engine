from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.api.v1.router import router as api_v1_router
from app.auth.security import ensure_default_admin
from app.config import settings
from app.db.session import SessionLocal, init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with SessionLocal() as db:
        ensure_default_admin(db)
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Self-hosted IAM Policy, Access Graph, and Data Analytics Workbench",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_v1_router)

# Serve built frontend static bundle if present (single-command production mode)
_static_dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if _static_dist.is_dir():
    app.mount("/", StaticFiles(directory=str(_static_dist), html=True), name="frontend")
