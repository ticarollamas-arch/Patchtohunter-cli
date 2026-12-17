"""Terminal UI. Same operational feel as ChatToGitBounty (Rich panels, gradient
bar, streaming, tool lines, confirmations) with OSPH's own identity:
emerald → cyan → violet, shield-hexagon logo with a patch mark."""
from __future__ import annotations

import sys
import threading

try:
    from rich.console import Console, Group
    from rich.markdown import Markdown
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    HAVE_RICH = True
except ImportError:  # pragma: no cover - fallback path
    HAVE_RICH = False

from .. import ORGANIZATION, RESEARCHER, __version__

EMERALD, CYAN, VIOLET, AMBER, RED = "#10B981", "#22D3EE", "#A78BFA", "#F59E0B", "#EF4444"
INK, MUTED, DIM, BG = "#E6EDF7", "#CBD5E1", "#64748B", "#06110F"

LOGO = [
    "     ▄▄████▄▄     ",
    "   ▄█▀      ▀█▄   ",
    "  █▀  ┌─┬─┐   ▀█  ",
    "  █   ├─┼─┤ ✓  █  ",
    "  █▄  └─┴─┘   ▄█  ",
    "   ▀█▄      ▄█▀   ",
    "     ▀▀████▀▀     ",
]


def _hex(c):
    c = c.lstrip("#")
    return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))


def _mix(a, b, t):
    (r1, g1, b1), (r2, g2, b2) = _hex(a), _hex(b)
    return "#{:02X}{:02X}{:02X}".format(round(r1 + (r2 - r1) * t), round(g1 + (g2 - g1) * t), round(b1 + (b2 - b1) * t))


def grad(t):
    t = max(0.0, min(1.0, t))
    return _mix(EMERALD, CYAN, t / 0.5) if t <= 0.5 else _mix(CYAN, VIOLET, (t - 0.5) / 0.5)


def hard_breaks(text: str) -> str:
    """Keep the line breaks the agent wrote (Markdown would join single newlines)."""
    out, fence = [], False
    for line in text.split("\n"):
        if line.strip().startswith("```"):
            fence = not fence
            out.append(line)
            continue
        out.append(line if fence or not line.strip() else line.rstrip() + "  ")
    return "\n".join(out)


class TerminalUI:
    def __init__(self, console=None, stdin_confirm=None):
        self.console = console or (Console(highlight=False) if HAVE_RICH else None)
        self.lock = threading.RLock()
        self._status_shown = False
        self._stream_buf: list[str] = []
        self.stdin_confirm = stdin_confirm   # injectable for tests

    # ---------------------------------------------------------------- low level
    def _clear_status(self):
        if self._status_shown:
            sys.stdout.write("\r\033[2K")
            sys.stdout.flush()
            self._status_shown = False

    def print(self, *a, **k):
        with self.lock:
            self._clear_status()
            if self.console:
                self.console.print(*a, **k)
            else:
                print(*a)

    # ---------------------------------------------------------------- UI protocol
    def say(self, text: str) -> None:
        if not text:
            return
        with self.lock:
            self._clear_status()
            if self.console:
                self.console.print(Text("◆ OSPH", style=f"bold {EMERALD}"))
                self.console.print(Markdown(hard_breaks(text)), width=min(self.console.width, 110))
                self.console.print()
            else:
                print(f"◆ OSPH\n{text}\n")

    def stream_start(self) -> None:
        with self.lock:
            self._clear_status()
            self._stream_buf = []
            if self.console:
                self.console.print(Text("◆ OSPH", style=f"bold {EMERALD}"))
            else:
                print("◆ OSPH")

    def stream_token(self, tok: str) -> None:
        self._stream_buf.append(tok)
        sys.stdout.write(tok)
        sys.stdout.flush()

    def stream_end(self) -> None:
        sys.stdout.write("\n\n")
        sys.stdout.flush()

    def tool(self, name: str, detail: str) -> None:
        with self.lock:
            self._clear_status()
            if self.console:
                t = Text("  ⚙ ", style=CYAN)
                t.append(name, style=f"bold {CYAN}")
                t.append(f"  {detail}", style=DIM)
                self.console.print(t)
            else:
                print(f"  ⚙ {name}  {detail}")

    def confirm(self, question: str, detail: str = "") -> bool:
        with self.lock:
            self._clear_status()
            if self.console:
                self.console.print(Text(f"  ? {question}", style=f"bold {AMBER}"))
                if detail:
                    self.console.print(Text(f"    {detail}", style=DIM))
            else:
                print(f"  ? {question}\n    {detail}")
            if self.stdin_confirm:
                ans = self.stdin_confirm(question)
            else:
                try:
                    ans = input("    [s/N] › ")
                except EOFError:
                    ans = ""
            return ans.strip().lower() in ("s", "sim", "y", "yes", "pode", "ok")

    # ---------------------------------------------------------------- status line
    def status_line(self, text: str) -> None:
        with self.lock:
            sys.stdout.write("\r\033[2K" + text[: max(20, (self.console.width if self.console else 100) - 1)])
            sys.stdout.flush()
            self._status_shown = True

    # ---------------------------------------------------------------- banner
    def banner(self, provider: str, model: str, session: str, status: str) -> None:
        if not self.console:
            print(f"OPENSOURCE PATCH HUNTER {__version__[:3]}\n{ORGANIZATION} — {RESEARCHER}\n"
                  f"Open Source Security Engineering & Patch Rewards\nProvider: {provider}\nModel: {model}\n"
                  f"Session: {session}\nStatus: {status}\n")
            return
        width = min(self.console.width, 112)
        title = Text()
        name = f"OPENSOURCE PATCH HUNTER {__version__[:3]}"
        for i, ch in enumerate(name):
            title.append(ch, style=f"bold {grad(i / max(1, len(name) - 1))}")
        sub = Text(f"{ORGANIZATION} — {RESEARCHER}", style=f"bold {INK}")
        tag = Text("Open Source Security Engineering & Patch Rewards", style=CYAN)
        info = Table.grid(padding=(0, 1))
        info.add_column(style=DIM, no_wrap=True)
        info.add_column(style=MUTED)
        info.add_row("Provider:", provider)
        info.add_row("Model:", model)
        info.add_row("Session:", session)
        info.add_row("Status:", status)
        logo = Text()
        for r, line in enumerate(LOGO):
            for ch in line:
                style = f"bold {EMERALD}" if ch == "✓" else (f"bold {grad(r / (len(LOGO) - 1))}" if ch.strip() else "")
                logo.append(ch, style=style)
            if r < len(LOGO) - 1:
                logo.append("\n")
        grid = Table.grid(padding=(0, 2))
        grid.add_column(no_wrap=True)
        grid.add_column()
        grid.add_row(logo, Group(Text(""), title, sub, tag, Text(""), info))
        bar = Text()
        for i in range(width - 4):
            bar.append("▀", style=grad(i / max(1, width - 5)))
        foot = Text("cyberhuntlab.com.br · zero especulação · nada é publicado automaticamente", style=DIM,
                    justify="right")
        self.console.print(Panel(Group(grid, foot, bar), border_style=EMERALD, style=f"on {BG}", width=width,
                                 padding=(0, 1)))
