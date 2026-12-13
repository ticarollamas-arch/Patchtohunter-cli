"""Conversation sessions: history + context (grants, investigation, awaiting state)
persisted in SQLite so a session can be resumed after closing the terminal."""
from __future__ import annotations

import json

from ..core.util import new_id, now_iso, truncate


class Session:
    def __init__(self, db, sid: str | None = None):
        self.db = db
        self.id = sid or new_id("S")
        self.context: dict = {"grants": {}, "investigation_id": "", "awaiting": "", "project_hint": "",
                              "mode": "CHAT", "external_consent": None}
        self.title = ""
        if sid:
            r = db.query("SELECT title, context_json FROM sessions WHERE id=?", (sid,))
            if not r:
                raise KeyError(sid)
            self.title = r[0]["title"] or ""
            self.context.update(json.loads(r[0]["context_json"] or "{}"))
        else:
            db.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
                       (self.id, "", now_iso(), now_iso(), "open", json.dumps(self.context)))

    def save(self) -> None:
        self.db.execute("UPDATE sessions SET title=?, updated=?, context_json=? WHERE id=?",
                        (self.title, now_iso(), json.dumps(self.context, default=str), self.id))

    def add(self, role: str, content: str, meta: dict | None = None) -> None:
        self.db.execute("INSERT INTO messages (session_id, ts, role, content, meta_json) VALUES (?,?,?,?,?)",
                        (self.id, now_iso(), role, content, json.dumps(meta or {}, default=str)))
        if role == "user" and not self.title:
            self.title = truncate(content.replace("\n", " "), 60)
        self.save()

    def history(self, limit: int = 30) -> list[dict]:
        rows = self.db.query("SELECT role, content, ts FROM messages WHERE session_id=? ORDER BY id DESC LIMIT ?",
                             (self.id, limit))
        return [dict(r) for r in reversed(rows)]

    @property
    def grants(self) -> dict:
        return self.context.setdefault("grants", {})


def list_sessions(db, limit: int = 20) -> list[dict]:
    rows = db.query("SELECT s.id, s.title, s.updated, s.state, (SELECT COUNT(*) FROM messages m WHERE m.session_id=s.id) n "
                    "FROM sessions s ORDER BY s.updated DESC LIMIT ?", (limit,))
    return [dict(r) for r in rows]
