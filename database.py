"""SQLite storage for Contract X-Ray scan history.

Only analysis results are stored. The original uploaded contract text/file is
not saved by this module.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATABASE_PATH = BASE_DIR / "instance" / "contract_xray.db"


# ---------------------------------------------------------------------------
# Database connection
# ---------------------------------------------------------------------------


def get_database_path() -> Path:
    """Return the database path, allowing Render or local env configuration."""
    configured_path = os.getenv("CONTRACT_XRAY_DB", "").strip()

    if not configured_path:
        return DEFAULT_DATABASE_PATH

    path = Path(configured_path).expanduser()
    if not path.is_absolute():
        path = BASE_DIR / path
    return path


@contextmanager
def get_database_connection() -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection and always close it after use."""
    database_path = get_database_path()
    database_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(database_path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Table setup
# ---------------------------------------------------------------------------


def initialize_database() -> None:
    """Create the scan-history table when the application starts."""
    with get_database_connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company_name TEXT NOT NULL DEFAULT '',
                source_type TEXT NOT NULL DEFAULT 'text',
                source_name TEXT NOT NULL DEFAULT '',
                risk_score INTEGER NOT NULL DEFAULT 0,
                risk_level TEXT NOT NULL DEFAULT 'Low',
                total_flags INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL DEFAULT '',
                findings_json TEXT NOT NULL DEFAULT '[]',
                protection_email TEXT NOT NULL DEFAULT '',
                disclaimer TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC)"
        )


# ---------------------------------------------------------------------------
# Save and read scan history
# ---------------------------------------------------------------------------


def save_scan(
    result: dict[str, Any],
    source_type: str = "text",
    source_name: str = "",
) -> int:
    """Save an analysis result and return its new scan ID.

    Expected result format is the dictionary returned by
    engine.analyze_contract(). The original contract text is intentionally not
    accepted or stored here.
    """
    if not isinstance(result, dict):
        raise TypeError("Scan result must be a dictionary.")

    try:
        risk_score = int(result.get("risk_score", 0))
    except (TypeError, ValueError):
        risk_score = 0
    risk_score = max(0, min(100, risk_score))

    try:
        total_flags = int(result.get("total_flags", 0))
    except (TypeError, ValueError):
        total_flags = 0
    total_flags = max(0, total_flags)

    findings = result.get("findings", [])
    if not isinstance(findings, list):
        findings = []

    company_name = str(result.get("company_name", "") or "").strip()[:100]
    clean_source_type = str(source_type or "text").strip().lower()[:20] or "text"
    clean_source_name = Path(str(source_name or "").replace("\\", "/")).name[:255]
    risk_level = str(result.get("risk_level", "Low") or "Low")[:30]
    summary = str(result.get("summary", "") or "")[:2000]
    protection_email = str(result.get("protection_email", "") or "")[:12000]
    disclaimer = str(result.get("disclaimer", "") or "")[:2000]
    findings_json = json.dumps(findings, ensure_ascii=False)
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    with get_database_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO scans (
                company_name,
                source_type,
                source_name,
                risk_score,
                risk_level,
                total_flags,
                summary,
                findings_json,
                protection_email,
                disclaimer,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                company_name,
                clean_source_type,
                clean_source_name,
                risk_score,
                risk_level,
                total_flags,
                summary,
                findings_json,
                protection_email,
                disclaimer,
                created_at,
            ),
        )
        return int(cursor.lastrowid)


def get_scan_history(limit: int = 20) -> list[dict[str, Any]]:
    """Return recent scans for the dashboard, newest first.

    The history view contains summary information only. Use get_scan_by_id()
    when the complete findings and generated email are required.
    """
    try:
        safe_limit = int(limit)
    except (TypeError, ValueError):
        safe_limit = 20
    safe_limit = max(1, min(safe_limit, 100))

    with get_database_connection() as connection:
        rows = connection.execute(
            """
            SELECT
                id,
                company_name,
                source_type,
                source_name,
                risk_score,
                risk_level,
                total_flags,
                summary,
                created_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()

    return [dict(row) for row in rows]


def get_scan_by_id(scan_id: int) -> dict[str, Any] | None:
    """Return one complete scan result, or None when the ID does not exist."""
    try:
        safe_scan_id = int(scan_id)
    except (TypeError, ValueError):
        return None

    if safe_scan_id <= 0:
        return None

    with get_database_connection() as connection:
        row = connection.execute(
            "SELECT * FROM scans WHERE id = ?",
            (safe_scan_id,),
        ).fetchone()

    if row is None:
        return None

    scan = dict(row)
    try:
        scan["findings"] = json.loads(scan.pop("findings_json"))
    except (TypeError, json.JSONDecodeError):
        scan["findings"] = []
        scan.pop("findings_json", None)

    return scan


def delete_scan(scan_id: int) -> bool:
    """Delete one saved scan. Return True only when a row was removed."""
    try:
        safe_scan_id = int(scan_id)
    except (TypeError, ValueError):
        return False

    if safe_scan_id <= 0:
        return False

    with get_database_connection() as connection:
        cursor = connection.execute(
            "DELETE FROM scans WHERE id = ?",
            (safe_scan_id,),
        )
        return cursor.rowcount > 0
