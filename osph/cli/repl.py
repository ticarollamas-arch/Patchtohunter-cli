"""Interactive conversational REPL (`osph` / `osph chat` / `osph resume`)."""
from __future__ import annotations

import signal
import sys
import time

from .. import __version__
from ..agents.orchestrator import WELCOME, Engine
from ..core.config import Config
from ..core.db import DB
from ..security.sandbox import detect_backend
from ..sessions.manager import list_sessions
from .keys import KeyListener, sequences
from .ui import CYAN, DIM, EMERALD, HAVE_RICH, TerminalUI

SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
COMMANDS = ["/pause", "/resume", "/stop", "/status", "/checkpoint", "/tasks", "/help", "/provider", "/model",
            "/models", "/health", "/sessions", "/new", "/config", "/paste", "/usage", "/clear", "/quit", "/exit"]


def make_prompt():
    if not sys.stdin.isatty():
        return None
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import WordCompleter
        from prompt_toolkit.history import FileHistory

        from ..core import paths
        return PromptSession(history=FileHistory(str(paths.ensure() / "history.txt")),
                             completer=WordCompleter(COMMANDS, sentence=True), enable_history_search=False)
    except Exception:  # noqa: BLE001
        return None


class Repl:
    def __init__(self, session_id: str | None = None, cfg: Config | None = None, db: DB | None = None):
        self.cfg = cfg or Config()
        self.db = db or DB()
        self.ui = TerminalUI()
        self.engine = Engine(self.cfg, self.db, session_id, self.ui)
        self.prompt = make_prompt()
        self.seqs = sequences(self.cfg)
        self._sigint_pause = False
        self.pending_input = ""

    # ---------------------------------------------------------------- header
    def provider_line(self) -> tuple[str, str]:
        ai = self.engine.ai
        if self.cfg.get("osph.offline"):
            return "offline (análise local; IA externa desativada)", "—"
        conf = ai.configured()
        if not conf:
            return "nenhum configurado — modo local (use `osph config`)", "—"
        first = conf[0]
        used = ai.last_used
        if used and used.get("provider") == first:
            prov = f"{first} (conectado, verificado {used['ts'][11:16]})"
        else:
            prov = f"{first} (chave configurada; conexão ainda não verificada — /health)"
        if len(conf) > 1:
            prov += f" · failover: {', '.join(conf[1:4])}"
        model = self.cfg.provider_cfg(first).get("model") or "(automático no primeiro uso)"
        return prov, model

    def header(self) -> None:
        prov, model = self.provider_line()
        pending = [r for r in self.engine.tasks.stored(self.engine.session.id, 5)
                   if r["state"] in ("paused", "pausing", "running", "stopping")]
        status = f"pronto · sandbox: {detect_backend()} · modo {self.engine.mode}"
        if pending:
            status += f" · tarefa interrompida {pending[0]['id']} (diga 'pode continuar')"
        self.ui.banner(prov, model, self.engine.session.id, status)

    # ---------------------------------------------------------------- input
    def read(self) -> str:
        t = self.engine.tasks.active()
        badge = self.engine.mode.lower() + (" ⏸" if t and t.state == "paused" else "")
        pre, self.pending_input = self.pending_input, ""
        if "\r" in pre or "\n" in pre:            # a full line was typed during the task
            line, _, rest = pre.replace("\r", "\n").partition("\n")
            self.pending_input = rest
            self.ui.print(f"⬢ [{badge}] › {line}")
            return line
        if self.prompt:
            from prompt_toolkit.formatted_text import HTML
            return self.prompt.prompt(default=pre, message=HTML(f'<style fg="{EMERALD}"><b>⬢</b></style> '
                                           f'<style fg="{DIM}">[{badge}]</style> '
                                           f'<style fg="{CYAN}"><b>›</b></style> '))
        sys.stdout.write(f"⬢ [{badge}] › {pre}")
        sys.stdout.flush()
        line = sys.stdin.readline()
        if not line:
            raise EOFError
        return pre + line.rstrip("\n")

    def read_paste(self) -> str:
        self.ui.print("  cole o conteúdo; finalize com uma linha contendo apenas FIM")
        lines = []
        while True:
            try:
                ln = input()
            except EOFError:
                break
            if ln.strip() == "FIM":
                break
            lines.append(ln)
        return "\n".join(lines)

    # ---------------------------------------------------------------- task monitor
    def monitor(self) -> None:
        """While a task runs: live status line + pause shortcuts. Returns when the task ends or pauses."""
        t = self.engine.tasks.active()
        if not t or t.state not in ("running", "queued", "pausing"):
            return
        old = signal.getsignal(signal.SIGINT)

        def on_sigint(sig, frame):
            self._sigint_pause = True
        signal.signal(signal.SIGINT, on_sigint)
        i = 0
        try:
            with KeyListener(self.seqs) as kl:
                while True:
                    t = self.engine.tasks.active() or t
                    if t.state in ("done", "failed", "stopped"):
                        break
                    if t.state == "paused":
                        break
                    pressed = kl.poll(0.15)
                    if pressed or self._sigint_pause:
                        self._sigint_pause = False
                        self.ui.status_line("  ⏸ pausando com segurança…")
                        self.engine.on_pause()
                        break
                    steps = t.params.get("steps", [])
                    idx = t.cursor.get("step_index", 0)
                    self.ui.status_line(f"  {SPIN[i % len(SPIN)]} [{min(idx + 1, len(steps))}/{len(steps)}] "
                                        f"{t.step} · {t.current[-60:] if t.current else ''} · "
                                        f"{int(t.progress * 100)}%   (Ctrl+P/F8 pausa)")
                    i += 1
            self.pending_input += kl.leftover()
        finally:
            signal.signal(signal.SIGINT, old)
            with self.ui.lock:
                self.ui._clear_status()
        t = self.engine.tasks.latest()
        if t and t.state in ("done", "failed", "stopped"):
            self.engine.reply(self.engine.summary(t))

    # ---------------------------------------------------------------- slash commands handled by the CLI
    def command(self, line: str) -> bool:
        parts = line.strip().split(maxsplit=1)
        cmd, arg = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")
        e, ai = self.engine, self.engine.ai
        if cmd in ("/quit", "/exit", "/sair"):
            t = e.tasks.active()
            if t and t.state in ("running", "pausing"):
                t.control.request_pause()
                e.tasks.wait_state(t, ("paused", "done", "failed"), 20)
            self.ui.print("Sessão salva. Até logo!")
            return False
        if cmd == "/paste":
            text = self.read_paste()
            if text.strip():
                e.handle(text)
        elif cmd == "/provider":
            if arg:
                if arg not in ai.configured():
                    self.ui.print(f"Provedor '{arg}' sem chave/habilitação. Configurados: {', '.join(ai.configured()) or 'nenhum'}")
                else:
                    self.cfg.set("providers.active", arg)
                    self.cfg.save()
                    self.ui.print(f"✓ provedor ativo: {arg}")
            else:
                self.ui.print("Configurados (ordem de failover): " + (", ".join(ai.configured()) or "nenhum"))
        elif cmd == "/model":
            conf = ai.configured()
            if not conf:
                self.ui.print("Nenhum provedor configurado.")
            elif arg:
                self.cfg.provider_cfg(conf[0])["model"] = arg
                self.cfg.save()
                self.ui.print(f"✓ modelo de {conf[0]}: {arg}")
            else:
                self.ui.print(f"modelo de {conf[0]}: {self.cfg.provider_cfg(conf[0]).get('model') or '(automático)'}")
        elif cmd == "/models":
            conf = ai.configured()
            try:
                models = ai.list_models(arg or conf[0]) if conf else []
                self.ui.print("\n".join(models[:80]) or "sem modelos")
            except Exception as ex:  # noqa: BLE001
                self.ui.print(f"falha ao listar modelos: {ex}")
        elif cmd == "/health":
            for h in ai.health():
                self.ui.print(f"  {h['provider']:<12} {h.get('key', ''):<9} {h['status']} "
                              f"{h.get('latency_ms', '')}{'ms' if h.get('latency_ms') else ''} {h.get('note', '')}")
        elif cmd == "/usage":
            u = ai.session_usage
            self.ui.print(f"requisições {u['requests']} · tokens {u['prompt_tokens']}/{u['completion_tokens']} · "
                          f"custo estimado US$ {u['cost_usd']:.4f}")
        elif cmd == "/sessions":
            for s in list_sessions(self.db):
                self.ui.print(f"  {s['id']}  {s['updated'][:16]}  ({s['n']} msgs)  {s['title']}")
        elif cmd == "/new":
            self.engine = Engine(self.cfg, self.db, None, self.ui)
            self.ui.print(f"nova sessão: {self.engine.session.id}")
        elif cmd == "/config":
            g = e.session.grants
            self.ui.print(f"config: {self.cfg.path}\nautorizações desta sessão: {', '.join(g) or 'nenhuma'}\n"
                          f"envio externo: {self.cfg.get('osph.external_send')} · pesquisa online: "
                          f"{self.cfg.get('osph.network_research')} · offline: {self.cfg.get('osph.offline')}")
            if arg == "revoke":
                e.session.context["grants"] = {}
                e.session.save()
                self.ui.print("autorizações revogadas.")
        elif cmd == "/clear":
            if self.ui.console:
                self.ui.console.clear()
            self.header()
        else:
            e.handle(line)
        return True

    # ---------------------------------------------------------------- loop
    def run(self, resume: bool = False) -> int:
        self.header()
        if resume:
            t = self.engine.resume_from_checkpoint()
            if not t:
                self.engine.reply(WELCOME)
        else:
            self.engine.reply(WELCOME)
        self.monitor()
        while True:
            try:
                line = self.read()
            except KeyboardInterrupt:
                continue
            except EOFError:
                return 0 if self.command("/quit") is False else 0
            if not line.strip():
                continue
            try:
                if line.strip().startswith("/") and line.strip().split()[0].lower() in (
                        "/quit", "/exit", "/sair", "/paste", "/provider", "/model", "/models", "/health", "/usage",
                        "/sessions", "/new", "/config", "/clear"):
                    if not self.command(line):
                        return 0
                else:
                    self.engine.handle(line)
                self.monitor()
            except KeyboardInterrupt:
                self.ui.print("(interrompido)")
            except Exception as ex:  # noqa: BLE001
                self.ui.print(f"Erro: {type(ex).__name__}: {ex}")
                self.db.audit("repl_error", repr(ex), session_id=self.engine.session.id)


def run(session_id: str | None = None, resume: bool = False) -> int:
    if not HAVE_RICH:
        print("(dica: instale 'rich' e 'prompt_toolkit' para a interface completa)")
    return Repl(session_id).run(resume=resume)
