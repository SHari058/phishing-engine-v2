import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path("models/scan_history.db")


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score REAL NOT NULL,
                confidence REAL,
                detections_json TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'api',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def log_scan(
    url: str,
    verdict: str,
    risk_score: float,
    confidence: Optional[float] = None,
    detections: Optional[List[Dict[str, Any]]] = None,
    source: str = "api",
) -> None:
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO scans (url, verdict, risk_score, confidence, detections_json, source, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                url,
                verdict,
                float(risk_score),
                confidence,
                json.dumps(detections or []),
                source,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()


def get_history(limit: int = 100, verdict: Optional[str] = None) -> List[Dict[str, Any]]:
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        if verdict and verdict.lower() != "all":
            rows = conn.execute(
                "SELECT * FROM scans WHERE LOWER(verdict) = LOWER(?) ORDER BY id DESC LIMIT ?",
                (verdict, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()

    return [
        {
            "id": r["id"],
            "url": r["url"],
            "verdict": r["verdict"],
            "risk_score": r["risk_score"],
            "confidence": r["confidence"],
            "detections": json.loads(r["detections_json"]),
            "source": r["source"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def clear_history() -> None:
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM scans")
        conn.commit()
