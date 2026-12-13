"""Cooperative-pause shortcuts while a task runs.

* Ctrl+P (byte 0x10) and F8 (ESC [19~ / ESC O W in some terminals) by default.
* FN + P: the Fn key is handled by the keyboard firmware and is NOT visible to the
  operating system on most laptops. If your keyboard maps Fn+P to some key code,
  run `osph keys` to see the bytes it sends and add them to
  [keys] extra_sequences in ~/.opensourcepatchhunter/config.toml.
* Ctrl+C during a task also requests a pause (it never kills work silently).
"""
from __future__ import annotations

import os
import select
import sys

SEQ = {"ctrl+p": [b"\x10"], "f8": [b"\x1b[19~", b"\x1bOW", b"\x1b[[H"], "ctrl+g": [b"\x07"],
       "f9": [b"\x1b[20~"], "f7": [b"\x1b[18~"]}


def sequences(cfg) -> list[bytes]:
    out: list[bytes] = []
    for name in cfg.get("keys.pause", ["ctrl+p", "f8"]):
        out += SEQ.get(str(name).lower(), [])
    for raw in cfg.get("keys.extra_sequences", []) or []:
        try:
            out.append(bytes(str(raw), "utf-8").decode("unicode_escape").encode("latin-1"))
        except (UnicodeError, ValueError):
            pass
    return out


class KeyListener:
    """Context manager: puts the TTY in cbreak mode (no echo) and polls for keys."""

    def __init__(self, seqs: list[bytes]):
        self.seqs = seqs
        self.fd = None
        self.old = None
        self.buf = b""
        self.typed = b""          # ordinary keystrokes typed while the task runs (not swallowed)

    def __enter__(self):
        if sys.stdin.isatty():
            import termios
            import tty
            self.fd = sys.stdin.fileno()
            self.old = termios.tcgetattr(self.fd)
            tty.setcbreak(self.fd)
            # disable XON/XOFF-style signals that could swallow Ctrl+P on some terminals
            attrs = termios.tcgetattr(self.fd)
            attrs[3] &= ~termios.IEXTEN
            termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        return self

    def __exit__(self, *exc):
        if self.fd is not None and self.old is not None:
            import termios
            termios.tcsetattr(self.fd, termios.TCSADRAIN, self.old)

    def poll(self, timeout: float = 0.2) -> bool:
        """True when a pause shortcut was pressed."""
        if self.fd is None:
            import time
            time.sleep(timeout)
            return False
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return False
        try:
            self.buf += os.read(self.fd, 64)
        except OSError:
            return False
        hit = any(s in self.buf for s in self.seqs)
        if hit:
            for s in self.seqs:
                self.buf = self.buf.replace(s, b"")
        # keep printable text / Enter so the next prompt receives it
        if self.buf and not self.buf.startswith(b"\x1b") or len(self.buf) > 32:
            self.typed += bytes(c for c in self.buf if c >= 32 or c in (10, 13))
            self.buf = b""
        return hit

    def leftover(self) -> str:
        return self.typed.decode(errors="ignore")


def detect_keys() -> None:  # pragma: no cover - interactive
    """`osph keys`: print the bytes each key sends (to map Fn+P etc.)."""
    import termios
    import tty
    if not sys.stdin.isatty():
        print("Execute em um terminal interativo.")
        return
    print("Pressione teclas para ver a sequência (Ctrl+D para sair).")
    print("Observação: a tecla Fn normalmente não chega ao sistema operacional; se Fn+P não mostrar nada aqui, "
          "use Ctrl+P ou F8.")
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    tty.setraw(fd)
    try:
        while True:
            r, _, _ = select.select([fd], [], [], 30)
            if not r:
                break
            data = os.read(fd, 32)
            if data == b"\x04":
                break
            sys.stdout.write(f"{data!r}  → adicione em [keys] extra_sequences: \"{data.decode('latin-1').encode('unicode_escape').decode()}\"\r\n")
            sys.stdout.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
