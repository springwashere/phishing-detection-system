"""
PhishGuard — Dashboard Router
================================
Endpoints for the real-time monitoring dashboard.

  GET  /api/stats         — Aggregated scan statistics
  GET  /api/top-domains   — Most frequently scanned domains
  GET  /api/timeline      — Scan counts by day (last 7/30 days)
  GET  /api/recent-scans  — Latest scan log entries
  GET  /api/reports/quarantine — Reports waiting in the buffer
  POST /api/report        — User feedback (enters quarantine buffer)
"""

from fastapi import APIRouter, Query, HTTPException
from typing import Optional

from ..services.db_service import db_service
from ..models.schemas import UserReportCreate

router = APIRouter()


# ---------------------------------------------------------------------------
# Dashboard analytics
# ---------------------------------------------------------------------------

@router.get("/stats")
async def get_stats():
    """
    Aggregated statistics: total scans, phishing count, safe count,
    average confidence, average inference time, today's counts.
    """
    stats = await db_service.get_stats()
    return stats.model_dump()


@router.get("/top-domains")
async def get_top_domains(limit: int = Query(10, ge=1, le=100)):
    """Top N most frequently scanned URLs/domains."""
    domains = await db_service.get_top_domains(limit=limit)
    return [d.model_dump() for d in domains]


@router.get("/timeline")
async def get_timeline(days: int = Query(7, ge=1, le=90)):
    """
    Scan counts grouped by day for the last N days.
    Used for the dashboard line/bar chart.
    """
    points = await db_service.get_timeline(days=days)
    return [p.model_dump() for p in points]


@router.get("/recent-scans")
async def get_recent_scans(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """Most recent scan log entries (paginated)."""
    scans = await db_service.get_recent_scans(limit=limit, offset=offset)
    return {
        "total": await db_service.get_scan_count(),
        "limit": limit,
        "offset": offset,
        "results": scans,
    }


@router.get("/reports/quarantine")
async def get_quarantine(limit: int = Query(50, ge=1, le=100)):
    """Get user reports waiting in the quarantine buffer."""
    reports = await db_service.get_quarantined_reports(limit=limit)
    return reports


# ---------------------------------------------------------------------------
# User feedback (continuous learning)
# ---------------------------------------------------------------------------

@router.post("/report")
async def submit_report(report: UserReportCreate):
    """
    Submit user feedback on a verdict. The report enters the quarantine
    buffer — it is NEVER added directly to training data.

    Used by the browser extension "Report False Positive" button and
    the dashboard "Flag" action.
    """
    result = await db_service.create_report(report)
    return {
        "report_id": result.report_id,
        "status": result.status.value,
        "message": "Report received. It will be validated before entering training data.",
    }


# ---------------------------------------------------------------------------
# Export (basic — CSV/JSON)
# ---------------------------------------------------------------------------

@router.get("/export-logs")
async def export_logs(
    start_date: Optional[str] = Query(None, description="YYYY-MM-DD"),
    end_date: Optional[str] = Query(None, description="YYYY-MM-DD"),
    verdict: Optional[str] = Query(None, description="Filter by verdict"),
    limit: int = Query(10000, ge=1, le=100000),
):
    """
    Export scan logs as JSON (with optional date/verdict filters).
    """
    logs = await db_service.export_logs(
        start_date=start_date,
        end_date=end_date,
        verdict_filter=verdict,
        limit=limit,
    )
    return {
        "total": len(logs),
        "logs": logs,
    }
