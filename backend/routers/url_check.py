"""
PhishGuard — URL Check Router
===============================
Endpoints for URL phishing analysis.

  POST /api/check-url     — Fast multi-model verdict (~50-200ms)
  POST /api/explain-url   — On-demand feature-based explanation
  POST /api/check-url-batch — Batch URL analysis
"""

import logging

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from typing import Optional

from ..rate_limit import limiter

from ..services.ml_service import ml_service

logger = logging.getLogger(__name__)
router = APIRouter()


# ---------------------------------------------------------------------------
# Request / Response schemas
# ---------------------------------------------------------------------------

class URLCheckRequest(BaseModel):
    url: str = Field(..., description="The URL to analyze", examples=["https://paypal-secure.xyz/login"])

class URLCheckResponse(BaseModel):
    url: str
    verdict: str
    confidence: float
    phishing_probability: float
    tier: str
    action: str
    sandbox_needed: bool
    models_used: list[str]
    features: dict
    inference_time_ms: float
    domain_age_days: Optional[int] = None
    threat_intel_match: Optional[bool] = None
    threat_intel_source: Optional[str] = None
    ensemble_breakdown: Optional[dict] = None
    execution_trace: Optional[list[dict]] = None

class URLExplainResponse(BaseModel):
    url: str
    verdict: str
    confidence: float
    explanation: list[str]
    top_features: dict
    note: str
    execution_trace: Optional[list[dict]] = None

class URLBatchRequest(BaseModel):
    urls: list[str] = Field(..., description="List of URLs to analyze", max_length=50)

class URLBatchResponse(BaseModel):
    total: int
    results: list[URLCheckResponse]


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post("/check-url", response_model=URLCheckResponse)
@limiter.limit("60/minute")
async def check_url(request: Request, body: URLCheckRequest):
    """
    Fast multi-model ensemble verdict for a single URL.

    Runs: XGBoost + Random Forest ensemble (future: + GNN + Threat Intel).
    Returns verdict tier (BLOCK/WARNING/SUSPICIOUS/SAFE) with confidence
    and feature breakdown.

    **Latency target:** ~50–200ms | **Rate limit:** 60/min per IP
    """
    if not body.url or not body.url.strip():
        raise HTTPException(status_code=400, detail="URL cannot be empty")

    try:
        result = await ml_service.get_url_verdict(body.url.strip())
        return result
    except Exception as e:
        logger.error("URL check failed for %s: %s", body.url, e)
        return {
            "url": body.url,
            "verdict": "Error",
            "confidence": 0.0,
            "phishing_probability": 0.0,
            "tier": "ERROR",
            "action": "System degraded — model unavailable, retry later",
            "sandbox_needed": False,
            "models_used": [],
            "features": {},
            "inference_time_ms": 0.0,
        }


@router.post("/visual-check")
@limiter.limit("5/minute")
async def visual_check(request: Request, body: URLCheckRequest):
    """
    CNN brand impersonation check via Playwright screenshot + MobileNetV3 visual matching.

    Status: Architectural framework. Requires brand anchor embeddings for full functionality.
    Without anchors, returns a graceful 'no anchors loaded' response.
    """
    if not body.url or not body.url.strip():
        raise HTTPException(status_code=400, detail="URL cannot be empty")

    try:
        result = await ml_service.run_visual_check(body.url.strip())
        return result
    except Exception as e:
        logger.error("Visual check failed for %s: %s", body.url, e)
        return {"visual_threat": False, "confidence": 0.0, "message": f"Visual analysis unavailable: {e}"}


@router.post("/explain-url", response_model=URLExplainResponse)
@limiter.limit("30/minute")
async def explain_url(request: Request, body: URLCheckRequest):
    """
    Generate a human-readable explanation for why a URL was flagged.

    Returns a list of reasons based on extracted features.
    Future: full SHAP value explanations.

    **Latency:** ~500ms–1s
    """
    if not body.url or not body.url.strip():
        raise HTTPException(status_code=400, detail="URL cannot be empty")

    try:
        explanation = await ml_service.get_explanation(body.url.strip())
        return explanation
    except Exception as e:
        logger.error("URL explanation failed for %s: %s", body.url, e)
        return {
            "url": body.url,
            "verdict": "Error",
            "confidence": 0.0,
            "explanation": [f"Explanation unavailable: {e}"],
            "top_features": {},
            "note": "Error during analysis",
        }


@router.post("/check-url-batch", response_model=URLBatchResponse)
@limiter.limit("10/minute")
async def check_url_batch(request: Request, body: URLBatchRequest):
    """
    Analyze multiple URLs in a single request (max 50).
    Returns individual verdicts for each URL.

    **Rate limit:** 10/min per IP
    """
    if not body.urls:
        raise HTTPException(status_code=400, detail="URL list cannot be empty")

    results = []
    for url in body.urls:
        try:
            result = await ml_service.get_url_verdict(url.strip())
            results.append(result)
        except Exception as e:
            logger.error("Batch URL check failed for %s: %s", url, e)
            results.append({
                "url": url,
                "verdict": "Error",
                "confidence": 0.0,
                "phishing_probability": 0.0,
                "tier": "ERROR",
                "action": "Analysis failed for this URL",
                "sandbox_needed": False,
                "models_used": [],
                "features": {},
                "inference_time_ms": 0.0,
            })

    return {
        "total": len(results),
        "results": results,
    }
