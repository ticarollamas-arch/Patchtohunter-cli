"""Cooperative tasks with real pause / resume / stop and persistent checkpoints.

How pausing works (and what it does NOT pretend):
* request_pause() stops scheduling new work: the worker blocks at the next safe
  point (between files / steps), saves a checkpoint and reports `paused`.
* Child processes registered with the task (test runs, git, builds) receive
  SIGSTOP on their process group, so they really stop consuming CPU; they get
  SIGCONT on resume. If the platform cannot suspend them, the state says so.
* Until the worker actually reaches a safe point the state is `pausing`, never
  `paused`. Status always reflects the real execution state.
"""
from __future__ import annotations

import json
import os
import signal
import threading
import time
import traceback
from dataclasses import dataclass, field
from typing import Callable

from . import paths
from .db import DB
from .util import atomic_write, new_id, now_iso

ACTIVE = ("queued", "running", "pausing", "paused", "stopping")


class TaskStopped(Exception):
    pass


class TaskControl:
    def __init__(self, task: "Task"):
        self.task = task
        self._pause = threading.Event()
        self._resume = threading.Event()
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self.procs: list = []
        self.suspended: list[int] = []

    # ---------------------------------------------------------------- processes
    def register_proc(self, proc) -> None:
        with self._lock:
            self.procs.append(proc)
            if self._pause.is_set():
                self._signal_proc(proc, signal.SIGSTOP)

    def unregister_proc(self, proc) -> None:
        with self._lock:
            if proc in self.procs:
                self.procs.remove(proc)

    def _signal_proc(self, proc, sig) -> bool:
        try:
            os.killpg(os.getpgid(proc.pid), sig)
            return True
        except (ProcessLookupError, PermissionError, OSError, AttributeError):
            return False

    # ---------------------------------------------------------------- control
    def request_pause(self) -> str:
        with self._lock:
            if self.task.state not in ("running", "queued"):
                return self.task.state
            self._pause.set()
            self._resume.clear()
            live = [p for p in self.procs if p.poll() is None]
            if live:
                self.suspended = [p.pid for p in live if self._signal_proc(p, signal.SIGSTOP)]
                self.task.save_checkpoint("pause-during-process")
                self.task.set_state("paused", f"processos suspensos (SIGSTOP): {self.suspended}"
                                    if self.suspended else "não foi possível suspender o processo")
            else:
                self.task.set_state("pausing", "aguardando ponto seguro")
            return self.task.state

    def resume(self) -> str:
        with self._lock:
            if self.task.state not in ("paused", "pausing"):
                return self.task.state
            for p in self.procs:
                if p.poll() is None:
                    self._signal_proc(p, signal.SIGCONT)
            self.suspended = []
            self._pause.clear()
            self._resume.set()
            self.task.set_state("running", "retomada a partir do checkpoint")
            return self.task.state

    def stop(self) -> str:
        with self._lock:
            if self.task.state not in ACTIVE:
                return self.task.state
            self._stop.set()
            self.task.set_state("stopping", "finalizando com segurança")
            for p in self.procs:
                if p.poll() is None:
                    self._signal_proc(p, signal.SIGCONT)
                    self._signal_proc(p, signal.SIGTERM)
            self._resume.set()
            return self.task.state

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    def safe_point(self) -> None:
        """Called by workers between units of work."""
        if self._stop.is_set():
            raise TaskStopped()
        if self._pause.is_set():
            self.task.save_checkpoint("safe-point")
            if self.task.state != "paused":
                self.task.set_state("paused", "checkpoint salvo; nenhuma operação nova agendada")
            while not self._resume.wait(0.2):
                if self._stop.is_set():
                    raise TaskStopped()
            if self._stop.is_set():
                raise TaskStopped()


@dataclass
class Task:
    kind: str
    title: str
    fn: Callable[["Task"], dict] | None = None
    session_id: str = ""
    investigation_id: str = ""
    params: dict = field(default_factory=dict)
    id: str = field(default_factory=lambda: new_id("T"))
    state: str = "queued"
    detail: str = ""
    progress: float = 0.0
    current: str = ""
    step: str = ""
    cursor: dict = field(default_factory=dict)     # resumable position
    result: dict = field(default_factory=dict)
    error: str = ""
    created: str = field(default_factory=now_iso)
    manager: "TaskManager | None" = None

    def __post_init__(self):
        self.control = TaskControl(self)
        self.thread: threading.Thread | None = None
        self.hooks: list[Callable[["Task", str], None]] = []   # run on every checkpoint

    # ---------------------------------------------------------------- progress
    def set_state(self, state: str, detail: str = "") -> None:
        self.state, self.detail = state, detail
        if self.manager:
            self.manager.persist(self)
            self.manager.emit({"type": "task_state", "task": self.id, "state": state, "detail": detail})

    def update(self, step: str | None = None, current: str | None = None,
               progress: float | None = None, **cursor) -> None:
        if step is not None:
            self.step = step
        if current is not None:
            self.current = current
        if progress is not None:
            self.progress = max(0.0, min(1.0, progress))
        if cursor:
            self.cursor.update(cursor)
        if self.manager:
            self.manager.emit({"type": "task_progress", "task": self.id, "step": self.step,
                               "current": self.current, "progress": self.progress})

    def log(self, message: str, tool: str = "") -> None:
        if self.manager:
            self.manager.emit({"type": "tool" if tool else "log", "task": self.id, "tool": tool,
                               "message": message})
            self.manager.db.audit(f"tool:{tool}" if tool else "task_log", message,
                                  actor=self.kind, session_id=self.session_id,
                                  investigation_id=self.investigation_id)

    def snapshot(self) -> dict:
        return {"task_id": self.id, "kind": self.kind, "title": self.title, "state": self.state,
                "step": self.step, "current": self.current, "progress": self.progress,
                "cursor": self.cursor, "params": self.params, "session_id": self.session_id,
                "investigation_id": self.investigation_id, "ts": now_iso()}

    def save_checkpoint(self, reason: str) -> str:
        for hook in list(self.hooks):
            try:
                hook(self, reason)
            except Exception:  # noqa: BLE001
                pass
        data = self.snapshot()
        data["reason"] = reason
        path = paths.sub("checkpoints") / f"{self.id}.json"
        atomic_write(path, json.dumps(data, indent=2, ensure_ascii=False, default=str))
        if self.manager:
            self.manager.db.execute("INSERT INTO checkpoints (task_id, ts, step, data_json, file) "
                                    "VALUES (?,?,?,?,?)", (self.id, data["ts"], self.step,
                                                          json.dumps(data, default=str), str(path)))
            self.manager.emit({"type": "checkpoint", "task": self.id, "file": str(path)})
        return str(path)

    # ---------------------------------------------------------------- run
    def _run(self) -> None:
        self.set_state("running")
        try:
            self.result = (self.fn(self) if self.fn else {}) or {}
            self.progress = 1.0
            self.set_state("done", "concluída")
        except TaskStopped:
            self.save_checkpoint("stopped")
            self.set_state("stopped", "interrompida pela pesquisadora; checkpoint e evidências preservados")
        except Exception as e:  # noqa: BLE001
            self.error = f"{type(e).__name__}: {e}"
            if self.manager:
                self.manager.db.audit("task_error", traceback.format_exc()[-3000:], actor=self.kind,
                                      session_id=self.session_id, investigation_id=self.investigation_id)
            self.save_checkpoint("failed")
            self.set_state("failed", self.error)
        finally:
            if self.manager:
                self.manager.emit({"type": "task_end", "task": self.id, "state": self.state})
                self.manager.db.close_thread()


class TaskManager:
    def __init__(self, db: DB):
        self.db = db
        self.tasks: dict[str, Task] = {}
        self._events: list[dict] = []
        self._cond = threading.Condition()
        self._listeners: list[Callable[[dict], None]] = []

    # ---------------------------------------------------------------- events
    def emit(self, ev: dict) -> None:
        ev.setdefault("ts", time.time())
        with self._cond:
            self._events.append(ev)
            if len(self._events) > 2000:
                del self._events[:1000]
            self._cond.notify_all()
        for cb in list(self._listeners):
            try:
                cb(ev)
            except Exception:  # noqa: BLE001
                pass

    def subscribe(self, cb: Callable[[dict], None]) -> None:
        self._listeners.append(cb)

    def events_since(self, ts: float, timeout: float = 15.0) -> list[dict]:
        with self._cond:
            new = [e for e in self._events if e["ts"] > ts]
            if not new:
                self._cond.wait(timeout)
                new = [e for e in self._events if e["ts"] > ts]
            return new

    # ---------------------------------------------------------------- lifecycle
    def persist(self, t: Task) -> None:
        self.db.execute("INSERT OR REPLACE INTO tasks VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (t.id, t.session_id, t.investigation_id, t.kind, t.state, t.created, now_iso(),
                         t.progress, t.current, json.dumps({"params": t.params, "cursor": t.cursor,
                                                           "step": t.step, "title": t.title},
                                                          default=str)))

    def start(self, task: Task) -> Task:
        task.manager = self
        self.tasks[task.id] = task
        self.persist(task)
        task.thread = threading.Thread(target=task._run, name=f"osph-{task.id}", daemon=True)
        task.thread.start()
        return task

    def active(self) -> Task | None:
        for t in reversed(list(self.tasks.values())):
            if t.state in ACTIVE:
                return t
        return None

    def latest(self) -> Task | None:
        return list(self.tasks.values())[-1] if self.tasks else None

    def wait_state(self, task: Task, states: tuple, timeout: float = 30.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if task.state in states:
                return True
            time.sleep(0.05)
        return task.state in states

    def stored(self, session_id: str | None = None, limit: int = 30) -> list[dict]:
        sql = "SELECT * FROM tasks"
        args: tuple = ()
        if session_id:
            sql += " WHERE session_id=?"
            args = (session_id,)
        rows = self.db.query(sql + " ORDER BY updated DESC LIMIT ?", args + (limit,))
        return [dict(r) for r in rows]

    def last_checkpoint(self, task_id: str) -> dict | None:
        r = self.db.query("SELECT data_json FROM checkpoints WHERE task_id=? ORDER BY id DESC LIMIT 1",
                          (task_id,))
        return json.loads(r[0]["data_json"]) if r else None
