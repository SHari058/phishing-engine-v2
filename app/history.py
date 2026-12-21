import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path("scan_history.db")


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL DEFAULT 0,
                confidence REAL,
                detections TEXT DEFAULT '[]',
                source TEXT DEFAULT 'extension_or_dashboard',
                user_email TEXT DEFAULT 'legacy@local',
                created_at TEXT NOT NULL
            )
            """
        )
        # Safe migration for existing databases that don't have user_email yet
        try:
            conn.execute(
                "ALTER TABLE scans ADD COLUMN user_email TEXT DEFAULT 'legacy@local'"
            )
        except sqlite3.OperationalError:
            pass
        conn.commit()


def log_scan(
    url: str,
    verdict: str,
    risk_score: int,
    confidence: Optional[float] = None,
    detections: Optional[List[Dict[str, Any]]] = None,
    source: str = "extension_or_dashboard",
    user_email: str = "legacy@local",
) -> None:
    normalized_email = (user_email or "legacy@local").strip().lower()
    with _get_conn() as conn:
        conn.execute(
            """
            INSERT INTO scans (url, verdict, risk_score, confidence, detections, source, user_email, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                url,
                verdict,
                int(risk_score),
                confidence,
                json.dumps(detections or []),
                source,
                normalized_email,
                datetime.utcnow().isoformat() + "Z",
            ),
        )
        conn.commit()


def get_history(
    limit: int = 100,
    verdict: Optional[str] = None,
    user_email: Optional[str] = None,
) -> List[Dict[str, Any]]:
    # If no user_email is provided, return nothing to protect user privacy
    if not user_email or not user_email.strip():
        return []

    normalized_email = user_email.strip().lower()
    query = "SELECT * FROM scans WHERE LOWER(user_email) = ?"
    params: List[Any] = [normalized_email]

    if verdict:
        query += " AND LOWER(verdict) = ?"
        params.append(verdict.strip().lower())

    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with _get_conn() as conn:
        rows = conn.execute(query, params).fetchall()

    results: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["detections"] = json.loads(item.get("detections") or "[]")
        except Exception:
            item["detections"] = []
        results.append(item)
    return results


def clear_history(user_email: Optional[str] = None) -> None:
    if not user_email or not user_email.strip():
        return
    normalized_email = user_email.strip().lower()
    with _get_conn() as conn:
        conn.execute("DELETE FROM scans WHERE LOWER(user_email) = ?", (normalized_email,))
        conn.commit()
