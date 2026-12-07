#!/usr/bin/env python3
"""Keychain-aware session launcher for the rex-termius extension.

Runs an ssh/sftp command line (passed after ``--``) inside a Windows
pseudo-terminal and watches its output for authentication prompts. When the
remote side (or ssh itself) asks for a key passphrase or a password, the
answer is injected from the Termius vault, so the user never types or syncs
credentials. Secrets never appear on any command line and are never logged.

After the child exits, the final output stays on screen until the user
presses a key; the agent then exits and Rex closes the pane itself (the
block is created with exit.on_completion=true).

Usage (normally built by rex/termius.lua):
  python termius_agent.py [--host-id ID | --addr A [--user U] [--port P]]
                          [--password PW] -- COMMAND...
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"                    # CSI
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"           # OSC
    r"|\x1b[@-Z\\-_]")                              # Fe / others
PASSPHRASE_RE = re.compile(r"passphrase[^\n:]*:\s*$", re.I)
PASSWORD_RE = re.compile(r"(?:password|passcode)[^\n:]*:\s*$", re.I)
# Host-key acceptance prompts are never auto-answered, whatever the vault holds.
NEVER_RE = re.compile(r"yes/no|fingerprint|are you sure|continue connecting", re.I)

MAX_ANSWERS = 3        # per prompt category
MIN_INTERVAL = 0.7     # seconds between auto-answers
TAIL_BYTES = 4096

EXT_KEYS = {  # msvcrt extended codes -> terminal escape sequences
    "H": "\x1b[A", "P": "\x1b[B", "K": "\x1b[D", "M": "\x1b[C",
    "G": "\x1b[H", "O": "\x1b[F", "I": "\x1b[5~", "Q": "\x1b[6~",
    "R": "\x1b[2~", "S": "\x1b[3~",
}


def parse_args(argv: list[str]) -> tuple[dict, list[str]]:
    if "--" in argv:
        i = argv.index("--")
        opts_raw, target = argv[:i], argv[i + 1:]
    else:
        opts_raw, target = argv, []
    opts: dict = {}
    j = 0
    while j < len(opts_raw):
        a = opts_raw[j]
        if a.startswith("--") and j + 1 < len(opts_raw) and not opts_raw[j + 1].startswith("--"):
            opts[a[2:]] = opts_raw[j + 1]
            j += 2
        else:
            j += 1
    return opts, target


def resolve_host(host_id: str | None):
    """Look up the vault host (with secrets) by id; None if not found."""
    if not host_id:
        return None
    try:
        from termius_vault import load
        model = load(None, None, False)
    except SystemExit:      # load() exits on vault problems; run without injection
        return None
    except Exception:
        return None
    return next((h for h in model.hosts if h.id == host_id), None)


class PromptWatcher:
    """Tracks stripped output and answers auth prompts from the vault."""

    def __init__(self, host, override: str | None, write_pty) -> None:
        self.host = host
        self.override = override
        self.write_pty = write_pty
        self.lock = threading.Lock()
        self.tail = ""
        self.last_answer = 0.0
        self.counts = {"passphrase": 0, "password": 0}

    def feed(self, data: str) -> None:
        with self.lock:
            self.tail = (self.tail + data)[-TAIL_BYTES:]
            text = ANSI_RE.sub("", self.tail).replace("\r\n", "\n").replace("\r", "\n")
            line = text.rstrip().rsplit("\n", 1)[-1]
            if not line.endswith((":", " ")) or NEVER_RE.search(line):
                return
            kind = ("passphrase" if PASSPHRASE_RE.search(line)
                    else "password" if PASSWORD_RE.search(line)
                    else None)
            if kind is None or self.counts[kind] >= MAX_ANSWERS:
                return
            answer = self._answer_for(kind)
            if answer is None:
                return
            if time.monotonic() - self.last_answer < MIN_INTERVAL:
                return
            self.counts[kind] += 1
            self.last_answer = time.monotonic()
            self.tail = ""  # don't answer the same prompt twice on re-reads
        try:
            self.write_pty(answer + "\r")
        except Exception:
            pass

    def _answer_for(self, kind: str) -> str | None:
        if self.override:
            return self.override
        h = self.host
        if h is None:
            return None
        if kind == "passphrase":
            key = getattr(h, "key", None)
            return getattr(key, "passphrase", None) if key else None
        return getattr(h, "password", None) or None


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    opts, target = parse_args(sys.argv[1:])
    if not target:
        print("termius_agent: no command after --", file=sys.stderr)
        return 2

    try:
        from pywinpty import PtyProcess  # pywinpty 2.x
    except ImportError:
        from winpty import PtyProcess    # pywinpty 3.x

    host = resolve_host(opts.get("host-id"))
    if opts.get("host-id") and host is None:
        print("[termius] host not found in vault; connecting without keychain\n",
              file=sys.stdout)

    try:
        cols, rows = shutil.get_terminal_size((120, 32))
    except OSError:
        cols, rows = 120, 32
    env = dict(os.environ)
    env.setdefault("TERM", "xterm-256color")

    pty_write_lock = threading.Lock()

    def write_pty(s: str) -> None:
        with pty_write_lock:
            pty.write(s)

    watcher = PromptWatcher(host, opts.get("password"), write_pty)
    dead = threading.Event()

    try:
        pty = PtyProcess.spawn(target, cwd=os.environ.get("USERPROFILE") or None,
                               env=env, dimensions=(rows, cols))
    except Exception as exc:
        print(f"[termius] could not start {target[0]!r}: {exc}", file=sys.stderr)
        return 1

    def reader() -> None:
        try:
            while True:
                data = pty.read(4096)
                if not data:
                    break
                sys.stdout.write(data)
                sys.stdout.flush()
                watcher.feed(data)
        except EOFError:
            pass
        except Exception:
            pass
        finally:
            dead.set()

    threading.Thread(target=reader, daemon=True).start()

    import msvcrt
    while not dead.is_set():
        if msvcrt.kbhit():
            try:
                c = msvcrt.getwch()
            except (EOFError, KeyboardInterrupt):
                break
            if c in ("\xe0", "\x00"):
                try:
                    c2 = msvcrt.getwch()
                except (EOFError, KeyboardInterrupt):
                    break
                seq = EXT_KEYS.get(c2)
                if seq:
                    write_pty(seq)
            elif c == "\x03":
                pty.sendcontrol("c")
            elif c == "\b":
                write_pty("\x7f")
            elif c == "\r":
                write_pty("\r")
            elif ord(c) >= 32 or c == "\t":
                write_pty(c)
        else:
            time.sleep(0.02)

    try:
        status = pty.wait()
    except Exception:
        status = None
    try:
        sys.stdout.write(f"\n\x1b[2m[termius] session ended (exit "
                         f"{status if status is not None else '?'}). "
                         f"Press any key to close this pane.\x1b[0m\n")
        sys.stdout.flush()
    except Exception:
        pass
    try:
        msvcrt.getwch()
    except Exception:
        pass
    # Opsec: the ssh pane is closing, so drop any decrypted vault cache.
    try:
        from termius_vault import purge_cache
        purge_cache()
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
