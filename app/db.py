"""SQLite persistence for user accounts and capsule ownership.

Kept lightweight alongside the existing file-based `.qtc` capsule storage in
`storage/`. Unindexed capsules or rows with `owner_id IS NULL` behave as
anonymous/demo capsules for full backward compatibility.
"""

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

STORAGE = Path(__file__).resolve().parent.parent / "storage"
DB_PATH = STORAGE / "qtc.db"


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS capsule_owners (
                capsule_id TEXT PRIMARY KEY,
                owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                created_at TEXT NOT NULL
            )
            """
        )


def _public_user(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "created_at": row["created_at"],
    }


def create_user(username: str, password_hash: str, email: str | None = None) -> dict:
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    clean_email = email.strip() if email and email.strip() else None
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (username.strip(), clean_email, password_hash, created_at),
        )
        row = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _public_user(row)  # type: ignore[return-value]


def get_user_by_id(user_id: int) -> dict | None:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _public_user(row)


def get_auth_user_by_identifier(identifier: str) -> dict | None:
    """Look up a user by username or email, including password_hash for login verification."""
    clean = identifier.strip()
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (clean, clean),
        ).fetchone()
    if row is None:
        return None
    return dict(row)


def set_capsule_owner(capsule_id: str, owner_id: int | None, created_at: str) -> None:
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO capsule_owners (capsule_id, owner_id, created_at)
            VALUES (?, ?, ?)
            ON CONFLICT(capsule_id) DO UPDATE SET owner_id = excluded.owner_id
            """,
            (capsule_id, owner_id, created_at),
        )


def get_capsule_owner(capsule_id: str) -> int | None:
    with _connect() as conn:
        row = conn.execute(
            "SELECT owner_id FROM capsule_owners WHERE capsule_id = ?",
            (capsule_id,),
        ).fetchone()
    return row["owner_id"] if row is not None else None


def list_capsule_owners() -> dict[str, int | None]:
    with _connect() as conn:
        rows = conn.execute("SELECT capsule_id, owner_id FROM capsule_owners").fetchall()
    return {row["capsule_id"]: row["owner_id"] for row in rows}


init_db()
