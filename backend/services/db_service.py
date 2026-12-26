"""
PhishGuard — Database Service
===============================
CRUD operations for scan logs, user reports, domain lists, and dashboard aggregations.

All methods are async and use the shared SQLite connection from database.py.
"""

import json
import uuid
import logging
from datetime import datetime, timezone
from typing import Optional

from ..database import get_db
from ..models.schemas import (
    ScanLogCreate,
    ScanLogResponse,
    UserReportCreate,
    UserReportResponse,
    DashboardStats,
    TopDomain,
    TimelinePoint,
    ListEntry,
    ListEntryResponse,
    ReportStatus,
)

logger = logging.getLogger(__name__)


class DBService:
    """
    Database operations for the PhishGuard backend.
    Wraps all SQL queries behind clean async methods.
    """

    # ──────────────────────────────────────────────────────────────────
    # Scan Logs
    # ──────────────────────────────────────────────────────────────────

    async def log_scan(self, scan: ScanLogCreate) -> int:
        """
        Insert a scan result into the log. Returns the new row ID.
        Called automatically by ml_service after every inference.
        """
        async with get_db() as db:
            cursor = await db.execute(
                """
                INSERT INTO scan_logs
                    (scan_type, target, verdict, tier, confidence,
                     phishing_probability, models_used, inference_time_ms,
                     features, sandbox_needed, source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan.scan_type.value if hasattr(scan.scan_type, 'value') else scan.scan_type,
                    scan.target,
                    scan.verdict.value if hasattr(scan.verdict, 'value') else scan.verdict,
                    scan.tier.value if hasattr(scan.tier, 'value') else scan.tier,
                    scan.confidence,
                    scan.phishing_probability,
                    json.dumps(scan.models_used),
                    scan.inference_time_ms,
                    json.dumps(scan.features) if scan.features else None,
                    1 if scan.sandbox_needed else 0,
                    scan.source,
                ),
            )
            await db.commit()
            log_id = cursor.lastrowid
            logger.debug("Logged scan #%d: %s → %s (%.2f%%)",
                         log_id, scan.target[:50], scan.verdict, scan.confidence * 100)
            return log_id

    async def get_recent_scans(self, limit: int = 50, offset: int = 0) -> list[dict]:
        """Get the most recent scan logs."""
        async with get_db() as db:
            cursor = await db.execute(
                """
                SELECT * FROM scan_logs
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
            rows = await cursor.fetchall()
            columns = [d[0] for d in cursor.description]
            results = [dict(zip(columns, row)) for row in rows]
            for row in results:
                row["models_used"] = json.loads(row.get("models_used", "[]"))
                row["features"] = json.loads(row["features"]) if row.get("features") else None
                row["sandbox_needed"] = bool(row.get("sandbox_needed", 0))
            return results

    async def get_scan_count(self) -> int:
        """Total number of scans ever performed."""
        async with get_db() as db:
            cursor = await db.execute("SELECT COUNT(*) FROM scan_logs")
            row = await cursor.fetchone()
            return row[0] if row else 0

    async def update_scan_sandbox_verdict(self, target_url: str, new_verdict: str, new_tier: str) -> None:
        """
        Update the latest scan log for a given URL with a new verdict from the sandbox.
        """
        async with get_db() as db:
            cursor = await db.execute(
                "SELECT rowid FROM scan_logs WHERE target = ? ORDER BY created_at DESC LIMIT 1",
                (target_url,)
            )
            row = await cursor.fetchone()
            if row:
                log_rowid = row[0]
                await db.execute(
                    "UPDATE scan_logs SET verdict = ?, tier = ? WHERE rowid = ?",
                    (new_verdict, new_tier, log_rowid)
                )
                await db.commit()

    # ──────────────────────────────────────────────────────────────────
    # Dashboard Stats
    # ──────────────────────────────────────────────────────────────────

    async def get_stats(self) -> DashboardStats:
        """Aggregate statistics for the dashboard overview."""
        async with get_db() as db:
            # Total counts
            cursor = await db.execute("SELECT COUNT(*) FROM scan_logs")
            total = (await cursor.fetchone())[0]

            cursor = await db.execute(
                "SELECT COUNT(*) FROM scan_logs WHERE verdict = 'Phishing'"
            )
            phishing = (await cursor.fetchone())[0]

            cursor = await db.execute(
                "SELECT COUNT(*) FROM scan_logs WHERE verdict = 'Safe'"
            )
            safe = (await cursor.fetchone())[0]

            cursor = await db.execute(
                "SELECT COUNT(*) FROM scan_logs WHERE verdict IN ('Suspicious', 'Likely Phishing')"
            )
            suspicious = (await cursor.fetchone())[0]

            # Averages
            cursor = await db.execute(
                "SELECT AVG(confidence), AVG(inference_time_ms) FROM scan_logs"
            )
            row = await cursor.fetchone()
            avg_conf = row[0] or 0.0
            avg_ms = row[1] or 0.0

            # Today's counts
            cursor = await db.execute(
                "SELECT COUNT(*) FROM scan_logs WHERE date(created_at) = date('now')"
            )
            today_total = (await cursor.fetchone())[0]

            cursor = await db.execute(
                "SELECT COUNT(*) FROM scan_logs WHERE date(created_at) = date('now') AND verdict = 'Phishing'"
            )
            today_phishing = (await cursor.fetchone())[0]

            return DashboardStats(
                total_scans=total,
                total_phishing=phishing,
                total_safe=safe,
                total_suspicious=suspicious,
                avg_confidence=round(avg_conf, 4),
                avg_inference_ms=round(avg_ms, 2),
                scans_today=today_total,
                phishing_today=today_phishing,
            )

    async def get_top_domains(self, limit: int = 10) -> list[TopDomain]:
        """Most frequently scanned domains."""
        async with get_db() as db:
            # Extract domain from target (basic approach — works for URLs)
            cursor = await db.execute(
                """
                SELECT
                    target,
                    COUNT(*) as scan_count,
                    SUM(CASE WHEN verdict = 'Phishing' THEN 1 ELSE 0 END) as phishing_count,
                    MAX(created_at) as last_seen
                FROM scan_logs
                WHERE scan_type = 'url'
                GROUP BY target
                ORDER BY scan_count DESC
                LIMIT ?
                """,
                (limit,),
            )
            rows = await cursor.fetchall()
            return [
                TopDomain(
                    domain=row[0][:100],      # truncate long URLs
                    scan_count=row[1],
                    phishing_count=row[2],
                    last_seen=row[3] or datetime.now(timezone.utc).isoformat(),
                )
                for row in rows
            ]

    async def get_timeline(self, days: int = 7) -> list[TimelinePoint]:
        """
        Scan counts grouped by day for the last N days.
        Returns one TimelinePoint per day, padded with zeros for days with no activity.
        """
        from datetime import datetime, timedelta, timezone

        # Generate the last N days
        today = datetime.now(timezone.utc).date()
        date_list = [(today - timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]

        # Initialize dictionary with zeros
        timeline_dict = {
            d: TimelinePoint(timestamp=d, total=0, phishing=0, safe=0, suspicious=0)
            for d in date_list
        }

        async with get_db() as db:
            cursor = await db.execute(
                """
                SELECT
                    date(created_at) as day,
                    COUNT(*) as total,
                    SUM(CASE WHEN verdict = 'Phishing' THEN 1 ELSE 0 END) as phishing,
                    SUM(CASE WHEN verdict = 'Safe' THEN 1 ELSE 0 END) as safe,
                    SUM(CASE WHEN verdict IN ('Suspicious', 'Likely Phishing') THEN 1 ELSE 0 END) as suspicious
                FROM scan_logs
                WHERE date(created_at) >= date('now', ?)
                GROUP BY day
                ORDER BY day ASC
                """,
                (f"-{days - 1} days",),
            )
            rows = await cursor.fetchall()
            for row in rows:
                day_str = row[0]
                if day_str in timeline_dict:
                    timeline_dict[day_str] = TimelinePoint(
                        timestamp=day_str,
                        total=row[1],
                        phishing=row[2],
                        safe=row[3],
                        suspicious=row[4],
                    )

            return list(timeline_dict.values())

    # ──────────────────────────────────────────────────────────────────
    # User Reports (Continuous Learning)
    # ──────────────────────────────────────────────────────────────────

    async def create_report(self, report: UserReportCreate) -> UserReportResponse:
        """
        Store a user report in the quarantine buffer.
        Reports never go directly into training data.
        """
        report_id = f"rpt_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)

        async with get_db() as db:
            await db.execute(
                """
                INSERT INTO user_reports
                    (report_id, url, reported_verdict, original_system_verdict,
                     original_confidence, user_comment, source, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    report.url,
                    report.reported_verdict,
                    report.original_system_verdict.value if hasattr(report.original_system_verdict, 'value') else report.original_system_verdict,
                    report.original_confidence,
                    report.user_comment,
                    report.source,
                    ReportStatus.QUARANTINED.value,
                ),
            )
            await db.commit()

        logger.info("Report %s created for %s (%s)",
                     report_id, report.url[:50], report.reported_verdict)

        return UserReportResponse(
            report_id=report_id,
            status=ReportStatus.QUARANTINED,
            created_at=now,
            **report.model_dump(),
        )

    async def get_quarantined_reports(self, limit: int = 50) -> list[dict]:
        """Get reports waiting in the quarantine buffer."""
        async with get_db() as db:
            cursor = await db.execute(
                """
                SELECT * FROM user_reports
                WHERE status = 'quarantined'
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            )
            rows = await cursor.fetchall()
            columns = [d[0] for d in cursor.description]
            return [dict(zip(columns, row)) for row in rows]

    # ──────────────────────────────────────────────────────────────────
    # Whitelist / Blacklist
    # ──────────────────────────────────────────────────────────────────

    async def add_to_list(self, entry: ListEntry) -> int:
        """Add a domain to the whitelist or blacklist."""
        async with get_db() as db:
            cursor = await db.execute(
                """
                INSERT OR REPLACE INTO domain_lists (domain, list_type, reason, added_by)
                VALUES (?, ?, ?, ?)
                """,
                (entry.domain.lower(), entry.list_type, entry.reason, entry.added_by),
            )
            await db.commit()
            return cursor.lastrowid

    async def remove_from_list(self, domain: str, list_type: str) -> bool:
        """Remove a domain from a list. Returns True if found and deleted."""
        async with get_db() as db:
            cursor = await db.execute(
                "DELETE FROM domain_lists WHERE domain = ? AND list_type = ?",
                (domain.lower(), list_type),
            )
            await db.commit()
            return cursor.rowcount > 0

    async def get_list(self, list_type: str) -> list[dict]:
        """Get all entries in a whitelist or blacklist."""
        async with get_db() as db:
            cursor = await db.execute(
                "SELECT * FROM domain_lists WHERE list_type = ? ORDER BY created_at DESC",
                (list_type,),
            )
            rows = await cursor.fetchall()
            columns = [d[0] for d in cursor.description]
            return [dict(zip(columns, row)) for row in rows]

    async def is_whitelisted(self, domain: str) -> bool:
        """Check if a domain is in the whitelist."""
        async with get_db() as db:
            cursor = await db.execute(
                "SELECT 1 FROM domain_lists WHERE domain = ? AND list_type = 'whitelist'",
                (domain.lower(),),
            )
            return (await cursor.fetchone()) is not None

    async def is_blacklisted(self, domain: str) -> bool:
        """Check if a domain is in the blacklist."""
        async with get_db() as db:
            cursor = await db.execute(
                "SELECT 1 FROM domain_lists WHERE domain = ? AND list_type = 'blacklist'",
                (domain.lower(),),
            )
            return (await cursor.fetchone()) is not None

    # ──────────────────────────────────────────────────────────────────
    # Export
    # ──────────────────────────────────────────────────────────────────

    async def export_logs(
        self,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        verdict_filter: Optional[str] = None,
        limit: int = 10000,
    ) -> list[dict]:
        """
        Export scan logs with optional date and verdict filters.
        Used by /api/export-logs endpoint.
        """
        conditions = []
        params = []

        if start_date:
            conditions.append("created_at >= ?")
            params.append(start_date)
        if end_date:
            conditions.append("created_at <= ?")
            params.append(end_date)
        if verdict_filter:
            conditions.append("verdict = ?")
            params.append(verdict_filter)

        where_clause = " AND ".join(conditions) if conditions else "1=1"
        params.append(limit)

        async with get_db() as db:
            cursor = await db.execute(
                f"""
                SELECT * FROM scan_logs
                WHERE {where_clause}
                ORDER BY created_at DESC
                LIMIT ?
                """,
                params,
            )
            rows = await cursor.fetchall()
            columns = [d[0] for d in cursor.description]
            results = [dict(zip(columns, row)) for row in rows]
            for row in results:
                row["models_used"] = json.loads(row.get("models_used", "[]"))
                row["features"] = json.loads(row["features"]) if row.get("features") else None
                row["sandbox_needed"] = bool(row.get("sandbox_needed", 0))
            return results


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _dict_factory(cursor, row):
    """Convert sqlite3.Row to dict."""
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}


# ---------------------------------------------------------------------------
# Singleton
# ---------------------------------------------------------------------------

db_service = DBService()
