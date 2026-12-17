"""SQLite persistence: sessions, messages, investigations, findings, tasks,
checkpoints, file index, audit trail, program cache, AI usage.
One connection per thread (sqlite3 objects are not shared across threads)."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from . import paths
from .util import now_iso

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, title TEXT, created TEXT, updated TEXT,
    state TEXT, context_json TEXT);
CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, ts TEXT,
    role TEXT, content TEXT, meta_json TEXT);
CREATE TABLE IF NOT EXISTS investigations (id TEXT PRIMARY KEY, session_id TEXT, project TEXT,
    target TEXT, created TEXT, updated TEXT, state TEXT, data_json TEXT);
CREATE TABLE IF NOT EXISTS findings (id TEXT, investigation_id TEXT, state TEXT, data_json TEXT,
    PRIMARY KEY (id, investigation_id));
CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, session_id TEXT, investigation_id TEXT,
    kind TEXT, state TEXT, created TEXT, updated TEXT, progress REAL, current TEXT, params_json TEXT);
CREATE TABLE IF NOT EXISTS checkpoints (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, ts TEXT,
    step TEXT, data_json TEXT, file TEXT);
CREATE TABLE IF NOT EXISTS file_index (project TEXT, path TEXT, size INTEGER, mtime REAL, sha256 TEXT,
    lang TEXT, analyzed TEXT, findings_json TEXT, PRIMARY KEY (project, path));
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, session_id TEXT,
    investigation_id TEXT, actor TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS program_cache (key TEXT PRIMARY KEY, fetched TEXT, data_json TEXT);
CREATE TABLE IF NOT EXISTS ai_usage (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, provider TEXT,
    model TEXT, prompt_tokens INTEGER, completion_tokens INTEGER, cost_usd REAL, ok INTEGER, error TEXT);
"""


class DB:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else paths.db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._lock = threading.RLock()
        self.conn.executescript(SCHEMA)

    @property
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30)
            c.row_factory = sqlite3.Row
            self._local.conn = c
        return c

    def close_thread(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    def execute(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    def query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, args).fetchall()

    # ---------------------------------------------------------------- audit
    def audit(self, action: str, detail: str = "", actor: str = "osph",
              session_id: str = "", investigation_id: str = "") -> None:
        self.execute("INSERT INTO audit (ts, session_id, investigation_id, actor, action, detail) "
                     "VALUES (?,?,?,?,?,?)", (now_iso(), session_id, investigation_id, actor, action,
                                              detail[:4000]))

    def audit_for(self, investigation_id: str) -> list[dict]:
        rows = self.query("SELECT ts, actor, action, detail FROM audit WHERE investigation_id=? "
                          "ORDER BY id", (investigation_id,))
        return [dict(r) for r in rows]

    # ---------------------------------------------------------------- cache
    def cache_get(self, key: str):
        r = self.query("SELECT fetched, data_json FROM program_cache WHERE key=?", (key,))
        return (r[0]["fetched"], json.loads(r[0]["data_json"])) if r else (None, None)

    def cache_put(self, key: str, data) -> None:
        self.execute("INSERT OR REPLACE INTO program_cache VALUES (?,?,?)",
                     (key, now_iso(), json.dumps(data, ensure_ascii=False, default=str)))
