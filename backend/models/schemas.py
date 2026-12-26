"""
PhishGuard — Pydantic Schemas & Database Table Definitions
============================================================
Defines:
  - Pydantic models for API request/response validation
  - SQL table schemas for SQLite/PostgreSQL
  - Enums for verdict types
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class VerdictType(str, enum.Enum):
    SAFE = "Safe"
    SUSPICIOUS = "Suspicious"
    LIKELY_PHISHING = "Likely Phishing"
    PHISHING = "Phishing"
    UNKNOWN = "Unknown"


class VerdictTier(str, enum.Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    WARNING = "WARNING"
    BLOCK = "BLOCK"
    ERROR = "ERROR"


class ScanType(str, enum.Enum):
    URL = "url"
    EMAIL = "email"
    EMAIL_FULL = "email_full"
    ATTACHMENT = "attachment"
    VISUAL = "visual"
    SANDBOX = "sandbox"


class ReportStatus(str, enum.Enum):
    QUARANTINED = "quarantined"
    VALIDATED = "validated"
    REJECTED = "rejected"
    TRAINING = "in_training"


# ---------------------------------------------------------------------------
# Pydantic models — Scan Logs
# ---------------------------------------------------------------------------

class ScanLogCreate(BaseModel):
    """Data to log for every scan performed."""
    scan_type: ScanType
    target: str = Field(..., description="URL, email hash, or file hash that was scanned")
    verdict: VerdictType
    tier: VerdictTier
    confidence: float = Field(..., ge=0, le=1)
    phishing_probability: float = Field(0.0, ge=0, le=1)
    models_used: list[str] = Field(default_factory=list)
    inference_time_ms: float = 0.0
    features: Optional[dict] = None
    sandbox_needed: bool = False
    source: str = "api"  # "api", "extension", "email_addin"


class ScanLogResponse(ScanLogCreate):
    """Scan log record as returned from the database."""
    id: int
    created_at: datetime


# ---------------------------------------------------------------------------
# Pydantic models — User Reports (for continuous learning)
# ---------------------------------------------------------------------------

class UserReportCreate(BaseModel):
    """User-submitted feedback on a verdict."""
    url: str
    reported_verdict: str = Field(..., description="'false_positive' or 'missed_phishing'")
    original_system_verdict: VerdictType
    original_confidence: float = Field(..., ge=0, le=1)
    user_comment: Optional[str] = None
    source: str = "extension"


class UserReportResponse(UserReportCreate):
    """Report record as returned from the database."""
    report_id: str
    status: ReportStatus
    created_at: datetime


# ---------------------------------------------------------------------------
# Pydantic models — Dashboard Stats
# ---------------------------------------------------------------------------

class DashboardStats(BaseModel):
    """Aggregated statistics for the dashboard."""
    total_scans: int = 0
    total_phishing: int = 0
    total_safe: int = 0
    total_suspicious: int = 0
    avg_confidence: float = 0.0
    avg_inference_ms: float = 0.0
    scans_today: int = 0
    phishing_today: int = 0


class TopDomain(BaseModel):
    """A frequently scanned domain with its stats."""
    domain: str
    scan_count: int
    phishing_count: int
    last_seen: datetime


class TimelinePoint(BaseModel):
    """A single data point on the timeline chart."""
    timestamp: str  # ISO date or hour bucket
    total: int = 0
    phishing: int = 0
    safe: int = 0
    suspicious: int = 0


# ---------------------------------------------------------------------------
# Pydantic models — Whitelist/Blacklist
# ---------------------------------------------------------------------------

class ListEntry(BaseModel):
    """An entry in the whitelist or blacklist."""
    domain: str
    list_type: str = Field(..., description="'whitelist' or 'blacklist'")
    reason: Optional[str] = None
    added_by: str = "manual"  # "manual", "threat_intel", "system"


class ListEntryResponse(ListEntry):
    id: int
    created_at: datetime


# ---------------------------------------------------------------------------
# SQL Table Schemas (SQLite CREATE TABLE statements)
# ---------------------------------------------------------------------------

TABLES_SQL = """
-- Scan logs: every URL/email/attachment check is logged here
CREATE TABLE IF NOT EXISTS scan_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type       TEXT    NOT NULL DEFAULT 'url',
    target          TEXT    NOT NULL,
    verdict         TEXT    NOT NULL,
    tier            TEXT    NOT NULL DEFAULT 'SAFE',
    confidence      REAL    NOT NULL DEFAULT 0.0,
    phishing_probability REAL NOT NULL DEFAULT 0.0,
    models_used     TEXT    DEFAULT '[]',
    inference_time_ms REAL  DEFAULT 0.0,
    features        TEXT    DEFAULT NULL,
    sandbox_needed  INTEGER DEFAULT 0,
    source          TEXT    DEFAULT 'api',
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Index for dashboard queries (timeline, stats)
CREATE INDEX IF NOT EXISTS idx_scan_logs_created ON scan_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_scan_logs_verdict ON scan_logs(verdict);
CREATE INDEX IF NOT EXISTS idx_scan_logs_target  ON scan_logs(target);

-- User reports (continuous learning quarantine buffer)
CREATE TABLE IF NOT EXISTS user_reports (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id              TEXT    UNIQUE NOT NULL,
    url                    TEXT    NOT NULL,
    reported_verdict       TEXT    NOT NULL,
    original_system_verdict TEXT   NOT NULL,
    original_confidence    REAL    NOT NULL DEFAULT 0.0,
    user_comment           TEXT    DEFAULT NULL,
    source                 TEXT    DEFAULT 'extension',
    status                 TEXT    DEFAULT 'quarantined',
    reviewed_by            TEXT    DEFAULT NULL,
    reviewed_at            TIMESTAMP DEFAULT NULL,
    created_at             TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_reports_status ON user_reports(status);
CREATE INDEX IF NOT EXISTS idx_reports_url    ON user_reports(url);

-- Whitelist / Blacklist
CREATE TABLE IF NOT EXISTS domain_lists (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    domain      TEXT    NOT NULL,
    list_type   TEXT    NOT NULL,
    reason      TEXT    DEFAULT NULL,
    added_by    TEXT    DEFAULT 'manual',
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(domain, list_type)
);

CREATE INDEX IF NOT EXISTS idx_lists_domain ON domain_lists(domain);
CREATE INDEX IF NOT EXISTS idx_lists_type   ON domain_lists(list_type);

-- API keys (hashed)
CREATE TABLE IF NOT EXISTS api_keys (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key_hash    TEXT    UNIQUE NOT NULL,
    label       TEXT    DEFAULT 'default',
    is_active   INTEGER DEFAULT 1,
    rate_limit  INTEGER DEFAULT 60,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_used   TIMESTAMP DEFAULT NULL
);
"""
