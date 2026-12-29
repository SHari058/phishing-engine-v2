import hashlib
import hmac
import json
import secrets
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DB_PATH = Path("scan_history.db")


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_hex.encode("utf-8"), 120_000)
    return f"{salt_hex}${dk.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, expected_hex = stored_hash.split("$", 1)
        candidate = _hash_password(password, salt=salt_hex)
        return hmac.compare_digest(candidate, f"{salt_hex}${expected_hex}")
    except Exception:
        return False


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
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_email TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        try:
            conn.execute(
                "ALTER TABLE scans ADD COLUMN user_email TEXT DEFAULT 'legacy@local'"
            )
        except sqlite3.OperationalError:
            pass

        # Seed a default demo account if it does not exist yet
        demo_email = "demo@phishingguard.io"
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = ?", (demo_email,)
        ).fetchone()
        if not existing:
            conn.execute(
                "INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (
                    "Demo User",
                    demo_email,
                    _hash_password("Demo@1234"),
                    datetime.utcnow().isoformat() + "Z",
                ),
            )
        conn.commit()


def register_user(full_name: str, email: str, password: str) -> Tuple[Optional[Dict[str, str]], Optional[str], Optional[str]]:
    clean_email = (email or "").strip().lower()
    clean_name = (full_name or "").strip() or clean_email.split("@")[0]
    if not clean_email or "@" not in clean_email:
        return None, None, "Please enter a valid email address."
    if len(password or "") < 6:
        return None, None, "Password must be at least 6 characters."

    now = datetime.utcnow().isoformat() + "Z"
    pw_hash = _hash_password(password)
    token = secrets.token_urlsafe(32)

    with _get_conn() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = ?", (clean_email,)
        ).fetchone()
        if existing:
            return None, None, "An account with this email already exists. Please log in."
        conn.execute(
            "INSERT INTO users (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (clean_name, clean_email, pw_hash, now),
        )
        conn.execute(
            "INSERT INTO sessions (token, user_email, created_at) VALUES (?, ?, ?)",
            (token, clean_email, now),
        )
        conn.commit()

    return {"email": clean_email, "full_name": clean_name}, token, None


def authenticate_user(email: str, password: str) -> Tuple[Optional[Dict[str, str]], Optional[str], Optional[str]]:
    clean_email = (email or "").strip().lower()
    if not clean_email or not password:
        return None, None, "Email and password are required."

    with _get_conn() as conn:
        row = conn.execute(
            "SELECT full_name, email, password_hash FROM users WHERE LOWER(email) = ?",
            (clean_email,),
        ).fetchone()
        if not row or not _verify_password(password, row["password_hash"]):
            return None, None, "Invalid email or password."

        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions (token, user_email, created_at) VALUES (?, ?, ?)",
            (token, clean_email, datetime.utcnow().isoformat() + "Z"),
        )
        conn.commit()

    return {"email": row["email"], "full_name": row["full_name"]}, token, None


def get_user_by_token(token: Optional[str]) -> Optional[Dict[str, str]]:
    if not token:
        return None
    with _get_conn() as conn:
        row = conn.execute(
            """
            SELECT u.email, u.full_name
            FROM sessions s
            JOIN users u ON LOWER(u.email) = LOWER(s.user_email)
            WHERE s.token = ?
            """,
            (token.strip(),),
        ).fetchone()
    if not row:
        return None
    return {"email": row["email"], "full_name": row["full_name"]}


def revoke_token(token: Optional[str]) -> None:
    if not token:
        return
    with _get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token.strip(),))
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
