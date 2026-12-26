"""
PhishGuard — Database Connection Layer
========================================
Async SQLite connection via aiosqlite.

Handles:
  - Database file creation & table initialization
  - Connection pooling (single-writer for SQLite)
  - Swappable backend via PHISHING_DB env var (sqlite/postgresql)

Usage:
    from backend.database import get_db, init_db

    # At startup:
    await init_db()

    # In a route:
    async with get_db() as db:
        await db.execute(...)
"""

import os
import logging
from pathlib import Path
from contextlib import asynccontextmanager

import aiosqlite

from .models.schemas import TABLES_SQL

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DB_MODE = os.environ.get("PHISHING_DB", "sqlite").lower()

# SQLite file location — next to the backend/ directory
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = _PROJECT_ROOT / "data" / "phishguard.db"


# ---------------------------------------------------------------------------
# SQLite implementation
# ---------------------------------------------------------------------------

_connection: aiosqlite.Connection | None = None


async def init_db():
    """
    Initialize the database: create the file, tables, and indexes.
    Called once at app startup.
    """
    global _connection

    if DB_MODE != "sqlite":
        logger.warning("Only SQLite is implemented. Falling back to SQLite.")

    # Ensure data directory exists
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    logger.info("Initializing SQLite database at %s", DB_PATH)

    _connection = await aiosqlite.connect(str(DB_PATH))

    # Enable WAL mode for better concurrent read performance
    await _connection.execute("PRAGMA journal_mode=WAL")
    # Enable foreign keys
    await _connection.execute("PRAGMA foreign_keys=ON")

    # Create all tables
    await _connection.executescript(TABLES_SQL)
    await _connection.commit()

    # Verify tables were created
    cursor = await _connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    )
    tables = [row[0] for row in await cursor.fetchall()]
    logger.info("Database ready — tables: %s", ", ".join(tables))


async def close_db():
    """Close the database connection. Called at app shutdown."""
    global _connection
    if _connection:
        await _connection.close()
        _connection = None
        logger.info("Database connection closed")


@asynccontextmanager
async def get_db():
    """
    Get the shared database connection.

    Usage:
        async with get_db() as db:
            await db.execute("SELECT ...")

    For SQLite, we use a single shared connection (single-writer).
    For PostgreSQL (future), this would yield from a connection pool.
    """
    if _connection is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")

    try:
        yield _connection
    except Exception:
        await _connection.rollback()
        raise


async def get_raw_connection() -> aiosqlite.Connection:
    """
    Get the raw connection object (for services that need direct access).
    Prefer get_db() context manager when possible.
    """
    if _connection is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    return _connection
