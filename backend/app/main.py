from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from loguru import logger

from app.routes import scan, reports
from app.utils.config import settings
from app.utils.logging import LoggingMiddleware
from app.models.base import init_db


def create_app() -> FastAPI:
    app = FastAPI(
        title="API Security Scanner",
        description="Async API security scanner with modular checks.",
        version="1.0.0",
    )

    app.add_middleware(LoggingMiddleware)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.FRONTEND_ORIGIN],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Public scan/report APIs – no login required
    app.include_router(scan.router, prefix="/scan", tags=["scan"])
    app.include_router(reports.router, prefix="/report", tags=["report"])

    @app.on_event("startup")
    async def on_startup() -> None:
        logger.info("Starting API Security Scanner backend...")
        await init_db()

    return app


app = create_app()
