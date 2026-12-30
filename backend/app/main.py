"""
APT Agents — FastAPI Main Application
"""
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from app.core.config import settings
from app.core.database import AsyncSessionLocal, engine, Base
from app.api.v1 import auth, organizations, projects, domains, scans, findings, reports, admin, billing, ci, easm, sast, swarm, remediation, github, audit, intel, guard, mcp
from app.services.owner_bootstrap import bootstrap_owner_admin
from app.services.scheduler_service import start_scheduler_background_loop
import asyncio


import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    print("[INFO] APT Agents API starting...")
    # Auto-initialize database tables if not existing
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    print("[INFO] Database tables verified.")

    try:
        async with AsyncSessionLocal() as session:
            await bootstrap_owner_admin(session)
    except Exception as boot_err:
        print(f"[WARN] Owner bootstrap skipped: {boot_err}")

    # Start automated recurring scan scheduler loop
    scheduler_task = asyncio.create_task(start_scheduler_background_loop())
    print("[INFO] Recurring scan scheduler loop initialized.")

    yield

    scheduler_task.cancel()
    print("[INFO] APT Agents API shutting down...")


app = FastAPI(
    title="APT Agents API",
    description="Autonomous AI Web Security Testing Platform",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url="/redoc" if settings.DEBUG else None,
)

# Strict Host & CORS Middleware
import os as _os
_allowed_hosts_raw = _os.getenv(
    "ALLOWED_HOSTS",
    "graystrike.co.uk,www.graystrike.co.uk,localhost,127.0.0.1,api,testserver",
)
_allowed_hosts = [h.strip() for h in _allowed_hosts_raw.split(",") if h.strip()]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_allowed_hosts)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Requested-With", "X-GrayStrike-Guard-Key"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    if settings.ENVIRONMENT == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    for leak_hdr in ("x-powered-by", "server"):
        if leak_hdr in response.headers:
            del response.headers[leak_hdr]
    if request.url.path.startswith(("/api/v1/auth", "/api/v1/admin")):
        response.headers["Cache-Control"] = "no-store"
    return response

# Routers
app.include_router(auth.router,          prefix="/api/v1/auth",          tags=["Authentication"])
app.include_router(organizations.router, prefix="/api/v1/organizations",  tags=["Organizations"])
app.include_router(projects.router,      prefix="/api/v1/projects",       tags=["Projects"])
app.include_router(domains.router,       prefix="/api/v1/domains",        tags=["Domains"])
app.include_router(scans.router,         prefix="/api/v1/scans",          tags=["Scans"])
app.include_router(findings.router,      prefix="/api/v1/findings",       tags=["Findings"])
app.include_router(reports.router,       prefix="/api/v1/reports",        tags=["Reports"])
app.include_router(billing.router,       prefix="/api/v1/billing",        tags=["Billing & Subscriptions"])
app.include_router(ci.router,            prefix="/api/v1/ci",             tags=["CI/CD Integration"])
app.include_router(easm.router,          prefix="/api/v1/easm",           tags=["Attack Surface Management"])
app.include_router(admin.router,         prefix="/api/v1/admin",          tags=["Admin"])
app.include_router(sast.router,          prefix="/api/v1/sast",           tags=["SAST - Static Analysis"])
app.include_router(swarm.router,         prefix="/api/v1/swarm",          tags=["Multi-Agent Swarm"])
app.include_router(remediation.router,   prefix="/api/v1/remediation",    tags=["Autonomous Remediation"])
app.include_router(github.router,        prefix="/api/v1/github",         tags=["GitHub App & CI/CD"])
app.include_router(audit.router,         prefix="/api/v1",                tags=["Unified URL Audit & Remediation"])
app.include_router(intel.router,         prefix="/api/v1/intel",          tags=["Threat Intelligence"])
app.include_router(guard.router,         prefix="/api/v1/guard",          tags=["AI Agent & Automation Runtime Guard"])
app.include_router(mcp.router,           prefix="/api/v1/mcp",            tags=["GrayStrike Safe Defensive MCP Server"])



@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "APT Agents API", "version": "1.0.0"}
