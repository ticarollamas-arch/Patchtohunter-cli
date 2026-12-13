"""Optional local web interface (stdlib only). Binds to 127.0.0.1 by default,
requires a per-run token, rejects foreign Host headers (DNS rebinding) and uses
the same engine as the terminal."""
from __future__ import annotations

import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .. import __version__
from ..agents.orchestrator import WELCOME, Engine
from ..core import paths
from ..core.util import slug
from ..reports.writer import report_dir
from ..security.sandbox import detect_backend

STATIC = Path(__file__).parent / "static"
MAX_UPLOAD = 50 * 1024 * 1024


class NeedConfirmation(Exception):
    def __init__(self, question, detail):
        super().__init__(question)
        self.question, self.detail = question, detail


class WebUI:
    def __init__(self, tasks_emit):
        self.emit = tasks_emit
        self.out: list[dict] = []
        self.approved: set[str] = set()

    def reset(self, approved: str | None = None):
        self.out = []
        self.approved = {approved} if approved else set()

    def say(self, text): self.out.append({"type": "agent", "text": text})
    def stream_start(self): self.out.append({"type": "agent", "text": ""})

    def stream_token(self, tok):
        self.out[-1]["text"] += tok
        self.emit({"type": "token", "text": tok})

    def stream_end(self): pass

    def tool(self, name, detail):
        ev = {"type": "tool", "name": name, "detail": detail}
        self.out.append(ev)
        self.emit({"type": "tool", "tool": name, "message": detail})

    def confirm(self, question, detail=""):
        if question in self.approved:
            return True
        raise NeedConfirmation(question, detail)


class App:
    def __init__(self, host: str, port: int):
        self.host, self.port = host, port
        self.token = secrets.token_urlsafe(24)
        self.lock = threading.RLock()
        self.engine = Engine()
        self.ui = WebUI(self.engine.tasks.emit)
        self.engine.ui = self.ui

    def state(self) -> dict:
        e = self.engine
        conf = e.ai.configured()
        t = e.tasks.active() or e.tasks.latest()
        inv = e.inv
        return {
            "version": __version__, "session": e.session.id, "mode": e.mode, "sandbox": detect_backend(),
            "provider": (conf[0] + (" (verificado)" if e.ai.last_used.get("provider") == conf[0] else
                                    " (chave configurada; não verificado)")) if conf else "modo local (sem IA externa)",
            "model": (e.cfg.provider_cfg(conf[0]).get("model") or "(automático)") if conf else "—",
            "task": None if not t else {"id": t.id, "state": t.state, "step": t.step, "current": t.current,
                                        "progress": t.progress, "detail": t.detail,
                                        "steps": t.params.get("steps", []), "index": t.cursor.get("step_index", 0)},
            "investigation": None if not inv else {
                "id": inv.id, "project": inv.project, "findings": len(inv.findings),
                "states": {s: sum(1 for f in inv.findings if f.state == s) for s in {f.state for f in inv.findings}},
                "report_dir": str(report_dir(inv))},
        }


def make_handler(app: App):
    class H(BaseHTTPRequestHandler):
        server_version = "OSPH"

        def log_message(self, fmt, *args):  # quiet
            pass

        # ------------------------------------------------------------ guards
        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").lower()
            return host in {f"127.0.0.1:{app.port}", f"localhost:{app.port}", f"[::1]:{app.port}"} or \
                (app.host not in ("127.0.0.1", "localhost") and host.endswith(f":{app.port}"))

        def _auth(self) -> bool:
            tok = self.headers.get("X-OSPH-Token") or parse_qs(urlparse(self.path).query).get("token", [""])[0]
            return secrets.compare_digest(tok, app.token)

        def _send(self, code: int, body, ctype="application/json; charset=utf-8"):
            data = body if isinstance(body, bytes) else (json.dumps(body, ensure_ascii=False, default=str).encode()
                                                         if not isinstance(body, str) else body.encode())
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def _json(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 2_000_000:
                return {}
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return {}

        # ------------------------------------------------------------ routes
        def do_GET(self):
            if not self._host_ok():
                return self._send(403, {"error": "host não permitido"})
            u = urlparse(self.path)
            if u.path in ("/", "/index.html"):
                return self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
            if u.path in ("/app.js", "/style.css"):
                ctype = "text/javascript; charset=utf-8" if u.path.endswith(".js") else "text/css; charset=utf-8"
                return self._send(200, (STATIC / u.path[1:]).read_bytes(), ctype)
            if not self._auth():
                return self._send(401, {"error": "token inválido"})
            if u.path == "/api/state":
                return self._send(200, app.state())
            if u.path == "/api/summary":
                t = app.engine.tasks.latest()
                return self._send(200, {"text": app.engine.summary(t) if t and t.state in ("done", "failed", "stopped")
                                        else "", "task": t.id if t else None})
            if u.path == "/api/welcome":
                return self._send(200, {"text": WELCOME})
            if u.path == "/api/events":
                since = float(parse_qs(u.query).get("since", ["0"])[0] or 0)
                evs = app.engine.tasks.events_since(since, timeout=10)
                return self._send(200, {"events": evs[-200:], "now": time.time()})
            if u.path == "/api/reports":
                inv = app.engine.inv
                if not inv:
                    return self._send(200, {"files": []})
                d = report_dir(inv)
                files = sorted(p.name for p in d.iterdir()) if d.exists() else []
                return self._send(200, {"dir": str(d), "files": files})
            if u.path == "/api/file":
                inv = app.engine.inv
                name = parse_qs(u.query).get("name", [""])[0]
                if not inv or not re.fullmatch(r"[A-Za-z0-9_.\-]+", name):
                    return self._send(400, {"error": "nome inválido"})
                p = report_dir(inv) / name
                if not p.is_file():
                    return self._send(404, {"error": "não encontrado"})
                return self._send(200, p.read_bytes(), "text/plain; charset=utf-8")
            return self._send(404, {"error": "rota desconhecida"})

        def do_POST(self):
            if not self._host_ok():
                return self._send(403, {"error": "host não permitido"})
            if not self._auth():
                return self._send(401, {"error": "token inválido"})
            u = urlparse(self.path)
            if u.path == "/api/upload":
                n = int(self.headers.get("Content-Length") or 0)
                name = re.sub(r"[^A-Za-z0-9._-]", "_", self.headers.get("X-Filename") or "upload.bin")[:80]
                if n <= 0 or n > MAX_UPLOAD:
                    return self._send(413, {"error": "arquivo vazio ou maior que 50 MB"})
                dest = paths.sub("cache") / "uploads" / f"{int(time.time())}-{name}"
                dest.parent.mkdir(parents=True, exist_ok=True)
                remaining = n
                with open(dest, "wb") as f:
                    while remaining:
                        chunk = self.rfile.read(min(65536, remaining))
                        if not chunk:
                            break
                        f.write(chunk)
                        remaining -= len(chunk)
                return self._send(200, {"path": str(dest)})
            body = self._json()
            with app.lock:
                app.ui.reset(body.get("approve"))
                try:
                    if u.path == "/api/chat":
                        msg = str(body.get("message", ""))[:200_000]
                        app.engine.handle(msg)
                    elif u.path == "/api/pause":
                        app.engine.on_pause()
                    elif u.path == "/api/resume":
                        app.engine.on_resume()
                    elif u.path == "/api/stop":
                        app.engine.on_stop()
                    else:
                        return self._send(404, {"error": "rota desconhecida"})
                except NeedConfirmation as nc:
                    return self._send(200, {"out": app.ui.out, "confirm": nc.question, "detail": nc.detail})
                return self._send(200, {"out": app.ui.out, "state": app.state()})
    return H


def serve(host: str = "127.0.0.1", port: int = 8765, ready: threading.Event | None = None,
          app_holder: list | None = None) -> int:
    app = App(host, port)
    httpd = ThreadingHTTPServer((host, port), make_handler(app))
    if app_holder is not None:
        app_holder.append((app, httpd))
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '') else host}:{port}/?token={app.token}"
    print(f"OSPH web em {url}\n(somente local; o token muda a cada execução; Ctrl+C encerra)")
    if host not in ("127.0.0.1", "localhost"):
        print("ATENÇÃO: escutando fora do localhost. Use apenas em rede confiável.")
    if ready:
        ready.set()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
