from contextlib import asynccontextmanager
import os

import asyncpg
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import http_exception_handler as fastapi_http_exception_handler
from fastapi.exceptions import HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from src.api.routes import router
from src.db.models import SCHEMA_SQL
from src.db.repository import Repository
from src.sentinel.anomaly_engine import AnomalyEngine


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.anomaly_engine = AnomalyEngine("models/anomaly_baseline.joblib")
    app.state.repository = Repository(None)
    app.state.incidents = []

    database_url = os.getenv("DATABASE_URL")
    if database_url:
        try:
            app.state.pool = await asyncpg.create_pool(database_url, min_size=1, max_size=10)
            async with app.state.pool.acquire() as connection:
                await connection.execute(SCHEMA_SQL)
            app.state.repository = Repository(app.state.pool)
        except (asyncpg.PostgresError, OSError):
            app.state.pool = None
    else:
        app.state.pool = None
    yield
    pool = getattr(app.state, "pool", None)
    if pool:
        await pool.close()


app = FastAPI(
    title="DataGuard Sentinel",
    version="0.1.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.getenv(
            "FRONTEND_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080",
        ).split(",")
        if origin.strip()
    ],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)
app.include_router(router)


def problem_response(status: int, title: str, detail: str, request: Request, type_uri: str = "about:blank"):
    return JSONResponse(
        status_code=status,
        headers={"Content-Type": "application/problem+json"},
        content={
            "type": type_uri,
            "title": title,
            "status": status,
            "detail": detail,
            "instance": str(request.url.path),
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    detail = "; ".join(
        f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
        for error in exc.errors()
    )
    return problem_response(422, "Unprocessable Entity", detail, request,
                            "https://dataguard.local/problems/validation")


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if exc.status_code == 403:
        detail = exc.detail
        if isinstance(detail, dict):
            return JSONResponse(
                status_code=403,
                headers={"Content-Type": "application/problem+json"},
                content=detail,
            )
        return problem_response(
            403,
            "Forbidden",
            str(detail),
            request,
            "https://dataguard.local/problems/cross-domain",
        )
    return await fastapi_http_exception_handler(request, exc)


@app.get("/health")
async def health(request: Request):
    repository = request.app.state.repository
    db_connected = await repository.ping()
    model_loaded = getattr(request.app.state.anomaly_engine, "model", None) is not None
    status = 200 if db_connected and model_loaded else 503
    return JSONResponse(
        status_code=status,
        content={
            "status": "healthy" if status == 200 else "degraded",
            "database": "connected" if db_connected else "disconnected",
            "isolation_forest": "loaded" if model_loaded else "not-loaded",
        },
    )
