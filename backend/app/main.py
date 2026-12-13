from contextlib import asynccontextmanager
import logging
from typing import AsyncGenerator

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware

from backend.app.config import settings
from backend.app.database import db_manager
from backend.app.routers import entity, events, export, ingest
from backend.app.services.storage import storage_service

logger = logging.getLogger("attilan.app")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    try:
        await db_manager.connect()
    except Exception as exc:
        if not settings.ALLOW_DEGRADED_STARTUP:
            logger.critical("Database connection failed during startup: %s", exc)
            raise RuntimeError("Startup aborted: PostgreSQL connection failed") from exc
        logger.warning("ALLOW_DEGRADED_STARTUP=true: starting without initial PostgreSQL pool (%s)", exc)
    yield
    await db_manager.disconnect()


app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Exploratory local-first provenance and sequential hash-chain ledger prototype.",
    version="1.0.0",
    lifespan=lifespan,
)

if settings.cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["Authorization", "Content-Type", "X-Dual-Control-Authorization"],
    )

app.include_router(ingest.router)
app.include_router(entity.router)
app.include_router(events.router)
app.include_router(export.router)


@app.get("/health", tags=["System Health"])
async def health_check():
    """Verify PostgreSQL connectivity and MinIO WORM Object Lock + COMPLIANCE retention."""
    subsystem_status: dict[str, str] = {
        "postgres": "DOWN",
        "minio": "DOWN",
    }
    failures: list[str] = []
    worm_status: dict[str, object] | None = None

    # 1. PostgreSQL Ping Verification
    try:
        await db_manager.execute("SELECT 1")
        subsystem_status["postgres"] = "UP"
    except Exception as exc:
        subsystem_status["postgres"] = f"ERROR: {str(exc)}"
        failures.append(f"PostgreSQL ping failed: {str(exc)}")

    # 2. MinIO WORM Storage & COMPLIANCE Retention Verification
    try:
        worm_status = storage_service.verify_worm_compliance()
        subsystem_status["minio"] = "UP"
    except Exception as exc:
        subsystem_status["minio"] = f"ERROR: {str(exc)}"
        failures.append(f"MinIO WORM verification failed: {str(exc)}")

    if failures:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "status": "DEGRADED",
                "failures": failures,
                "subsystems": subsystem_status,
            },
        )

    return {
        "status": "OPERATIONAL",
        "platform": settings.PROJECT_NAME,
        "storage": "MinIO Object Lock (COMPLIANCE retention active)",
        "worm": worm_status,
        "subsystems": subsystem_status,
    }
