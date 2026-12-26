"""
PhishGuard — FastAPI Backend
==============================
Multi-layered AI phishing detection API.

Run:
    uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000

Or from project root:
    py -m uvicorn backend.main:app --reload
"""

import sys
import logging
from pathlib import Path
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

# Ensure project root is on sys.path for `ml.*` imports
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from .routers import url_check, email_check, attachment_check, dashboard, lists, sandbox_check
from .services.ml_service import ml_service
from .database import init_db, close_db
from .rate_limit import limiter

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Lifespan: load models on startup, cleanup on shutdown
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load ML models and initialize database on startup."""
    logger.info("PhishGuard API starting up…")
    await init_db()
    await ml_service.load_models()
    
    # NOTE: Retraining service disabled for MVP demo stability.
    # from .services.retraining_service import retraining_service
    # retraining_service.start()
    
    logger.info("Startup complete — API is ready")
    yield
    logger.info("PhishGuard API shutting down…")
    
    # from .services.retraining_service import retraining_service
    # retraining_service.stop()
    await close_db()


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="PhishGuard API",
    description=(
        "Multi-layered AI/ML phishing detection system. "
        "Combines XGBoost, Random Forest, GNN, DistilBERT NLP, "
        "and threat intelligence for real-time URL and email analysis."
    ),
    version="2.0.0",
    lifespan=lifespan,
)

# Attach rate limiter to app
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# ---------------------------------------------------------------------------
# CORS — allow browser extensions and dashboard origins
# ---------------------------------------------------------------------------

ALLOWED_ORIGINS = [
    # Dashboard (local dev servers)
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:5500",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:5500",
    # Backend itself (for Swagger UI)
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]

app.add_middleware(
    CORSMiddleware,
    # Allow all origins for local development to avoid CORS issues
    # with different local hostnames (localhost vs 127.0.0.1) or file:// access.
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Include routers
# ---------------------------------------------------------------------------

app.include_router(url_check.router, prefix="/api", tags=["URL Analysis"])
app.include_router(email_check.router, prefix="/api", tags=["Email Analysis"])
app.include_router(attachment_check.router, prefix="/api", tags=["Attachment Analysis"])
app.include_router(dashboard.router, prefix="/api", tags=["Dashboard"])
app.include_router(sandbox_check.router, prefix="/api", tags=["Sandbox Analysis"])
app.include_router(lists.router, prefix="/api", tags=["Lists"])


# ---------------------------------------------------------------------------
# Root / Health endpoints
# ---------------------------------------------------------------------------

@app.get("/")
async def root():
    return {
        "name": "PhishGuard API",
        "version": "2.0.0",
        "docs": "/docs",
        "health": "/api/health",
    }


@app.get("/api/health")
async def health_check():
    """
    Health check endpoint — returns API status and model readiness.
    """
    model_status = ml_service.get_status()
    return {
        "status": "healthy" if ml_service.is_ready() else "degraded",
        "version": "2.0.0",
        "models": model_status,
    }


# ---------------------------------------------------------------------------
# Serve Outlook add-in static files
# ---------------------------------------------------------------------------

OUTLOOK_DIR = PROJECT_ROOT / "email-integration" / "outlook"
if OUTLOOK_DIR.exists():
    app.mount("/outlook", StaticFiles(directory=str(OUTLOOK_DIR), html=True), name="outlook")
