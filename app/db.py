"""SQLite storage. Rows are only ever inserted."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from .models import Assessment, SoftwareRequest

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL REFERENCES requests(id),
    created_at TEXT NOT NULL,
    body TEXT NOT NULL
);
"""

LATEST = """
SELECT r.id, r.created_at, r.body AS request, a.body AS assessment
FROM requests r
JOIN assessments a ON a.id = (SELECT MAX(id) FROM assessments WHERE request_id = r.id)
"""


def connect(path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init(path: str) -> None:
    with closing(connect(path)) as connection:
        connection.executescript(SCHEMA)


def save(path: str, request: SoftwareRequest, assessment: Assessment) -> int:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(connect(path)) as connection, connection:
        request_id = connection.execute(
            "INSERT INTO requests (created_at, body) VALUES (?, ?)",
            (now, request.model_dump_json())).lastrowid
        connection.execute(
            "INSERT INTO assessments (request_id, created_at, body) VALUES (?, ?, ?)",
            (request_id, now, assessment.model_dump_json()))
    return request_id


def _row(row: sqlite3.Row) -> dict:
    return {"id": row["id"], "created_at": row["created_at"],
            "request": json.loads(row["request"]), "assessment": json.loads(row["assessment"])}


def list_all(path: str) -> list[dict]:
    with closing(connect(path)) as connection:
        return [_row(r) for r in connection.execute(LATEST + " ORDER BY r.id DESC")]


def get(path: str, request_id: int) -> dict | None:
    with closing(connect(path)) as connection:
        row = connection.execute(LATEST + " WHERE r.id = ?", (request_id,)).fetchone()
    return _row(row) if row else None
