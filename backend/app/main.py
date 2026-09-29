"""
Application entrypoint - wires together all five architectural layers:

  L1 Presentation   -> served separately by the React frontend
  L2 API Gateway     -> this FastAPI app: routing, JWT auth, rate limiting,
                        input validation (Pydantic), CORS, exception handling
  L3 Core AI Engine  -> app.services.ai_engine / report_generator
  L4 Data Service    -> app.services.data_service / nvd_client / cache
  L5 Logging & Audit -> app.core.logging_config / app.services.audit +
                        Prometheus instrumentation
"""
from __future__ import annotations

import time

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from prometheus_fastapi_instrumentator import Instrumentator
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from app.api.routes import admin, auth, history, system, vulnerabilities
from app.core.config import get_settings
from app.core.logging_config import configure_logging, get_logger
from app.core.rate_limit import limiter
from app.tasks.sync_scheduler import start_scheduler, stop_scheduler

settings = get_settings()
configure_logging()
logger = get_logger(__name__)

app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "AI-Powered Security Vulnerability Interpretation Assistant - translates CVE/NVD/OWASP "
        "data into plain-language severity, technical, and remediation guidance using an LLM."
    ),
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def request_logging_middleware(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = int((time.perf_counter() - start) * 1000)
    logger.info(
        "http_request",
        method=request.method,
        path=request.url.path,
        status_code=response.status_code,
        duration_ms=duration_ms,
    )
    response.headers["X-Response-Time-ms"] = str(duration_ms)
    return response


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": "Input validation failed", "errors": exc.errors()},
    )


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    logger.warning("http_exception", path=request.url.path, status_code=exc.status_code, detail=exc.detail)
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.error("unhandled_exception", path=request.url.path, error=str(exc))
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An unexpected error occurred. It has been logged for investigation."},
    )


app.include_router(auth.router, prefix=settings.API_V1_PREFIX)
app.include_router(vulnerabilities.router, prefix=settings.API_V1_PREFIX)
app.include_router(history.router, prefix=settings.API_V1_PREFIX)
app.include_router(admin.router, prefix=settings.API_V1_PREFIX)
app.include_router(system.router, prefix=settings.API_V1_PREFIX)

Instrumentator().instrument(app).expose(app, endpoint="/metrics")


@app.on_event("startup")
async def on_startup() -> None:
    logger.info("application_startup", environment=settings.ENVIRONMENT)
    start_scheduler()


@app.on_event("shutdown")
async def on_shutdown() -> None:
    logger.info("application_shutdown")
    stop_scheduler()


@app.get("/")
async def root():
    return {
        "name": settings.APP_NAME,
        "status": "running",
        "docs": "/api/docs",
    }
