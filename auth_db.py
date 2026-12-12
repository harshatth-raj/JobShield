"""
JobShield Local Persistence & Authentication Store
================================================

Provides lightweight SQLite-backed user registration, login verification, and
non-sensitive investigation summary storage. Never stores raw offer messages,
recruiter emails, passwords in plaintext, or financial credentials.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from werkzeug.security import check_password_hash, generate_password_hash


DEFAULT_DB_PATH = Path(__file__).resolve().parent / "instance" / "jobshield.db"


def get_db_path() -> Path:
    custom = os.environ.get("JOBSHIELD_DB_PATH")
    return Path(custom) if custom else DEFAULT_DB_PATH


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db() -> None:
    """Create local authentication and non-sensitive case summary tables."""
    with _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                organization TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS investigation_summaries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                investigation_id TEXT NOT NULL,
                company_name TEXT NOT NULL,
                job_role TEXT NOT NULL DEFAULT '',
                risk_score INTEGER NOT NULL,
                raw_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                risk_classification TEXT NOT NULL,
                indicator_count INTEGER NOT NULL,
                sensitive_data_detected INTEGER NOT NULL DEFAULT 0,
                findings_json TEXT NOT NULL,
                recommendations_json TEXT NOT NULL,
                disclaimer TEXT NOT NULL,
                analyzed_at TEXT NOT NULL,
                UNIQUE(user_id, investigation_id),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )


def register_user(full_name: str, email: str, password: str, organization: str = "") -> dict[str, Any]:
    """Create a new local analyst account and return public profile metadata."""
    normalized_email = email.strip().lower()
    password_hash = generate_password_hash(password)
    created_at = datetime.now(timezone.utc).isoformat()

    with _connect() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE email = ?", (normalized_email,)
        ).fetchone()
        if existing is not None:
            raise ValueError("An account with this email address already exists.")

        cursor = conn.execute(
            """
            INSERT INTO users (full_name, email, organization, password_hash, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (full_name.strip(), normalized_email, organization.strip(), password_hash, created_at),
        )
        user_id = cursor.lastrowid

    return {
        "id": user_id,
        "full_name": full_name.strip(),
        "email": normalized_email,
        "organization": organization.strip(),
        "created_at": created_at,
    }


def authenticate_user(email: str, password: str) -> dict[str, Any] | None:
    """Verify credentials and return public user profile if valid."""
    normalized_email = email.strip().lower()
    with _connect() as conn:
        row = conn.execute(
            "SELECT id, full_name, email, organization, password_hash, created_at FROM users WHERE email = ?",
            (normalized_email,),
        ).fetchone()

    if row is None or not check_password_hash(row["password_hash"], password):
        return None

    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "organization": row["organization"],
        "created_at": row["created_at"],
    }


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    """Fetch public user profile by numeric ID."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT id, full_name, email, organization, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if row is None:
        return None
    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "organization": row["organization"],
        "created_at": row["created_at"],
    }


def save_user_investigation(user_id: int, report: dict[str, Any]) -> None:
    """Persist only non-sensitive assessment summary metadata for an authenticated user."""
    findings_summary = [
        {
            "rule_id": f.get("rule_id", ""),
            "title": f.get("title", ""),
            "severity": f.get("severity", "medium"),
            "points": f.get("points", 0),
            "explanation": f.get("explanation", ""),
        }
        for f in report.get("findings", [])
    ]

    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO investigation_summaries (
                user_id, investigation_id, company_name, job_role,
                risk_score, raw_score, risk_level, risk_classification,
                indicator_count, sensitive_data_detected,
                findings_json, recommendations_json, disclaimer, analyzed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, investigation_id) DO UPDATE SET
                company_name = excluded.company_name,
                job_role = excluded.job_role,
                risk_score = excluded.risk_score,
                raw_score = excluded.raw_score,
                risk_level = excluded.risk_level,
                risk_classification = excluded.risk_classification,
                indicator_count = excluded.indicator_count,
                sensitive_data_detected = excluded.sensitive_data_detected,
                findings_json = excluded.findings_json,
                recommendations_json = excluded.recommendations_json,
                disclaimer = excluded.disclaimer,
                analyzed_at = excluded.analyzed_at
            """,
            (
                user_id,
                report.get("investigation_id", ""),
                report.get("company_name", "Unspecified organization"),
                report.get("job_role", ""),
                int(report.get("risk_score", 0)),
                int(report.get("raw_score", 0)),
                report.get("risk_level", "low"),
                report.get("risk_classification", "Low Risk"),
                int(report.get("indicator_count", 0)),
                1 if report.get("sensitive_data_detected") else 0,
                json.dumps(findings_summary),
                json.dumps(report.get("recommendations", [])),
                report.get("disclaimer", ""),
                report.get("analyzed_at", datetime.now(timezone.utc).isoformat()),
            ),
        )


def list_user_investigations(user_id: int) -> list[dict[str, Any]]:
    """Return all non-sensitive investigation summaries for a user, newest first."""
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT investigation_id, company_name, job_role, risk_score, raw_score,
                   risk_level, risk_classification, indicator_count,
                   sensitive_data_detected, findings_json, recommendations_json,
                   disclaimer, analyzed_at
            FROM investigation_summaries
            WHERE user_id = ?
            ORDER BY analyzed_at DESC, id DESC
            LIMIT 100
            """,
            (user_id,),
        ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        results.append({
            "investigation_id": row["investigation_id"],
            "company_name": row["company_name"],
            "job_role": row["job_role"],
            "risk_score": row["risk_score"],
            "raw_score": row["raw_score"],
            "risk_level": row["risk_level"],
            "risk_classification": row["risk_classification"],
            "indicator_count": row["indicator_count"],
            "sensitive_data_detected": bool(row["sensitive_data_detected"]),
            "findings_summary": json.loads(row["findings_json"]),
            "recommendations": json.loads(row["recommendations_json"]),
            "disclaimer": row["disclaimer"],
            "analyzed_at": row["analyzed_at"],
        })
    return results


def delete_user_investigation(user_id: int, investigation_id: str) -> bool:
    """Delete a specific investigation summary owned by the user."""
    with _connect() as conn:
        cur = conn.execute(
            "DELETE FROM investigation_summaries WHERE user_id = ? AND investigation_id = ?",
            (user_id, investigation_id),
        )
        return cur.rowcount > 0


def clear_user_investigations(user_id: int) -> int:
    """Delete all investigation summaries owned by the user."""
    with _connect() as conn:
        cur = conn.execute(
            "DELETE FROM investigation_summaries WHERE user_id = ?",
            (user_id,),
        )
        return cur.rowcount
