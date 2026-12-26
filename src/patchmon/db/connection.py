"""SQLite WAL connection and migration manager."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def _apply_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA temp_store = MEMORY;")


class DatabaseManager:
    """Manages SQLite connections with WAL mode and schema migrations."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)

    def ensure_parent_dir(self) -> None:
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self.ensure_parent_dir()
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        _apply_pragmas(conn)
        try:
            yield conn
        finally:
            conn.close()

    def init_db(self) -> list[int]:
        """Initialize database and apply pending SQL migrations."""
        applied_now: list[int] = []
        with self.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
                );
                """
            )
            existing = {
                row["version"]
                for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            for sql_file in sorted(MIGRATIONS_DIR.glob("*.sql")):
                ver_str = sql_file.name.split("_", 1)[0]
                if not ver_str.isdigit():
                    continue
                version = int(ver_str)
                if version in existing:
                    continue
                sql_text = sql_file.read_text(encoding="utf-8")
                conn.executescript(sql_text)
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version) VALUES (?)",
                    (version,),
                )
                applied_now.append(version)
        return applied_now
