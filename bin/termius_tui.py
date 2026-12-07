#!/usr/bin/env python3
"""Termius vault browser for a Rex pane: sidebar of groups + grid of host
cards, Termius-style.

Keys:
  type text    filter (label, address, user, group, tags)
  #            type a tag: valid tags move into the tag filter
  Up/Down      move by a row (same column)   Left/Right  one card
  PgUp/PgDn    jump a screen         Home/End    first / last host
  Tab          cycle group forward   Shift+Tab   cycle group back
  Enter        connect with ssh      Ctrl+S      connect with sftp
  Ctrl+W       native picker for open mode (popover / split / window)
  T            native tag filter     Ctrl+T      clear tag filter
  Ctrl+R       reload the vault
  Ctrl+C       quit                  Esc Esc     quit (chicken confirm)

Options:
  --demo       redact labels/groups/tags (shape-preserving) and addresses
               (xxx@x.x.x.x); launches are disabled. Also via env
               REX_TERMIUS_DEMO=1.

The UI lives on the alternate screen and is written with absolute cursor
positioning, so the pane never scrolls and stays a true one-page interface.
It polls for terminal size changes and re-lays out on resize.

Sessions are launched through `rex do termius_launch`; the Rex side runs
them under termius_agent.py, which answers password/passphrase prompts
from the vault (no manual entry, no key sync).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import msvcrt  # noqa: E402  (Windows only, runs inside a Rex terminal pane)

MODES = ("popover", "split", "window")
SIDEBAR_W = 22
CARD_W = 42
CARD_H = 4   # rows per card: header bar, meta, tags, bottom border
DIM = "\x1b[38;5;244m"
RST = "\x1b[0m"
TAG_C = 175
KEY_C = 222   # key icon color
PW_C = 180    # password icon color
KEY_IC = "🔑"  # certificate/key icon
PW_IC = "🔒"   # password icon
ACCENTS = (75, 114, 214, 170, 186, 147, 81, 222)
INV = "\x1b[7m \x1b[0m"


def accent(name: str) -> int:
    """Stable card-header color for a group name."""
    return ACCENTS[sum(name.encode("utf-8", "replace")) % len(ACCENTS)]


def clean(text: str) -> str:
    return "".join(ch for ch in str(text) if ch.isprintable())


def vlen(text: str) -> int:
    """Visible width of a string once ANSI escapes are stripped."""
    return len(re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[)\]][0-9A-B]", "", text))


def shift_down() -> bool:
    """True while Shift is held. ConPTY turns the Shift+Tab VT sequence back
    into a plain console key event, so msvcrt sees '\\t' either way and the
    shift state has to come from the keyboard directly."""
    try:
        import ctypes
        return bool(ctypes.windll.user32.GetAsyncKeyState(0x10) & 0x8000)
    except Exception:
        return False


def demo_enabled() -> bool:
    return ("--demo" in sys.argv[1:]
            or os.environ.get("REX_TERMIUS_DEMO", "").lower()
            in ("1", "true", "yes", "on"))


def demo_mask(text: str) -> str:
    """Hide content, keep shape: CM-Prod -> XX-Xxxx."""
    return "".join("X" if ch.isupper() else "x" if ch.islower()
                   else "n" if ch.isdigit() else ch for ch in text)


def rex_cli() -> str:
    c = os.environ.get("REX_TERMIUS_CLI")
    if c:
        return c
    local = os.environ.get("LOCALAPPDATA", "")
    cand = Path(local) / "Superlogical" / "Rex" / "rex.com"
    if local and cand.exists():
        return str(cand)
    return shutil.which("rex") or "rex"


def load_hosts() -> list[dict]:
    from termius_vault import load
    model = load(None, None, False)
    out = []
    for h in model.hosts:
        out.append({
            "id": h.id,
            "label": h.label or "",
            "address": h.address or "",
            "port": h.port or 22,
            "username": h.username or "",
            "group": h.group or "",
            "tags": h.tags or [],
            "keyId": h.key.id if h.key else None,
            "keyLabel": h.key.label if h.key else None,
            "hasPassword": bool(h.password),
        })
    out.sort(key=lambda h: (h["label"] or h["address"]).lower())
    return out


def term_size() -> tuple[int, int]:
    try:
        return os.get_terminal_size()
    except OSError:
        return 80, 24


class Ui:
    def __init__(self) -> None:
        self.hosts: list[dict] = []
        self.groups: list[str] = []
        self.group_sel = 0          # 0 = All, i>0 -> groups[i-1]
        self.query = ""
        self.tag_q: str | None = None   # None = text filter, str = tag entry
        self.sel = 0
        self.top = 0                # first card row drawn
        self.tag_filter: list[str] = []
        self.all_tags: list[str] = []
        self.msg = ""
        self.mode = "popover"
        self.error = ""
        self.demo = demo_enabled()
        self.armed = 0.0            # Esc-chicken arm timestamp
        self.picker_kind: str | None = None    # running native picker
        self.picker_result: tuple | None = None

    # -- data ---------------------------------------------------------------
    def reload(self) -> None:
        self.error = ""
        try:
            self.hosts = load_hosts()
            if self.demo:
                self.hosts = [self._mask(h) for h in self.hosts]
            self.all_tags = sorted({t for h in self.hosts for t in h["tags"]})
            groups = sorted({h["group"] for h in self.hosts if h["group"]})
            self.groups = groups
            if self.group_sel > len(self.groups):
                self.group_sel = 0
            self.sel = 0
            self.msg = f"loaded {len(self.hosts)} hosts"
        except Exception as exc:  # surfaced on screen, never crashes the pane
            self.hosts, self.groups = [], []
            self.error = f"{type(exc).__name__}: {exc}"

    @staticmethod
    def _mask(h: dict) -> dict:
        h = dict(h)
        h["label"] = demo_mask(h["label"])
        h["address"] = "x.x.x.x"
        h["username"] = "xxx" if h["username"] else ""
        h["group"] = demo_mask(h["group"])
        h["tags"] = [demo_mask(t) for t in h["tags"]]
        if h["keyLabel"]:
            h["keyLabel"] = "xxx"
        return h

    def _in_group(self, h: dict) -> bool:
        if self.group_sel == 0:
            return True
        g = self.groups[self.group_sel - 1]
        return h["group"] == g or h["group"].startswith(g + "/")

    def visible(self) -> list[dict]:
        out = [h for h in self.hosts if self._in_group(h)]
        if self.tag_filter:
            want = {t.casefold() for t in self.tag_filter}
            out = [h for h in out
                   if want.issubset({t.casefold() for t in h["tags"]})]
        q = self.query.casefold()
        if not q:
            return out
        def hay(h: dict) -> str:
            return " ".join([h["label"], h["address"], h["username"],
                             h["group"], " ".join(h["tags"])]).casefold()
        return [h for h in out if all(w in hay(h) for w in q.split())]

    def count_for(self, idx: int) -> int:
        if idx == 0:
            return len(self.hosts)
        g = self.groups[idx - 1]
        return sum(1 for h in self.hosts
                   if h["group"] == g or h["group"].startswith(g + "/"))

    def geom(self) -> dict | None:
        """Grid geometry for the current terminal, or None if too narrow."""
        cols, rows = term_size()
        gw = cols - SIDEBAR_W - 1
        if gw < 24:
            return None
        cols_n = max(1, gw // (CARD_W + 1))
        cw = max(12, min(CARD_W, (gw - (cols_n - 1)) // cols_n))
        used = cols_n * cw + (cols_n - 1)
        body_rows = rows - 3 - (1 if self.msg else 0)   # head+filter+status
        if rows >= 18:
            body_rows -= 2                               # host-preview drawer
        if self._side_hidden():
            body_rows -= 1                               # reserved group line
        grid_rows = max(1, body_rows // CARD_H)
        return {"cols_n": cols_n, "cw": cw, "grid_rows": grid_rows,
                "body_rows": max(0, body_rows), "page": cols_n * grid_rows,
                "sb": 1 if gw - used >= 1 else 0}

    # -- rendering ----------------------------------------------------------
    def render(self) -> None:
        cols, rows = term_size()
        o: list[str] = []
        shown = self.visible()
        if self.sel >= len(shown):
            self.sel = max(0, len(shown) - 1)

        brand = "\x1b[1m\x1b[38;5;75m TERM \x1b[38;5;220mTermius\x1b[0m"
        counts = f"  {len(shown)}/{len(self.hosts)} hosts"
        badge = "  \x1b[38;5;203mDEMO\x1b[0m" if self.demo else ""
        tail = f"open: \x1b[1m\x1b[38;5;114m{self.mode}\x1b[0m"
        head = brand + counts + badge
        if vlen(head) + vlen(tail) + 2 > cols:      # narrow: drop counts
            head = brand + badge
        if vlen(head) + vlen(tail) + 2 > cols:      # very narrow: bare brand
            head = " \x1b[1mTERM\x1b[0m"
            tail = "open: " + clean(self.mode)[:max(1, cols - vlen(head) - 2)]
        pad = max(1, cols - 1 - vlen(head) - vlen(tail))
        o.append(f"{head}{' ' * pad}{tail}\n")
        if self.tag_q is not None:
            line = f" {DIM}tag>{RST} #{clean(self.tag_q)}{INV}"
        else:
            line = f" {DIM}filter>{RST} {clean(self.query)}{INV}"
        if self.tag_filter:
            chips = " ".join("#" + clean(t)
                             for t in self.tag_filter[:6])[:cols - 20]
            line += f"  {DIM}│{RST} \x1b[38;5;{TAG_C}m{chips}{RST}"
        o.append(line + "\n")

        if self.error:
            o.append(f"\n \x1b[31m{self.error[:cols - 2]}\x1b[0m\n")
            o.append(" Ctrl+R retry   Ctrl+C quit\n")
            self._write(o)
            return

        g = self.geom()
        if g is None:
            self._draw_sidebar_wide(o, rows - 3 - (1 if self.msg else 0))
        else:
            self._draw_body(o, g, shown)
            if rows >= 18:
                self._draw_drawer(o, cols)
            if self._side_hidden():
                grp = ("All" if self.group_sel == 0
                       else clean(self.groups[self.group_sel - 1]))
                o.append(f" {DIM}group:{RST} \x1b[1m{grp[:cols - 9]}\x1b[0m\n")

        if self.msg:
            o.append(f"\x1b[38;5;114m{self.msg[:cols - 1]}\x1b[0m\n")
        self._draw_status(o, cols, g, shown)
        self._write(o)

    def _write(self, o: list[str]) -> None:
        """Lay the frame out with absolute positioning: never scrolls, and
        any leftover cells are cleared, so the pane is a true one-pager."""
        lines = "".join(o).split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        _, rows = term_size()
        # Park the cursor after the erase so ConPTY has no pending-wrap
        # state to reflow (this duplication caused ghost chars on resize).
        out = ["".join(f"\x1b[{i + 1};1H{ln}"
                       for i, ln in enumerate(lines[:rows])), "\x1b[0J",
               f"\x1b[{max(1, min(len(lines), rows))};1H"]
        sys.stdout.write("".join(out))
        sys.stdout.flush()

    def _sidebar_entries(self) -> list[tuple[str, int]]:
        return [("All", 0)] + [(g, i + 1) for i, g in enumerate(self.groups)]

    def _side_metrics(self, width: int) -> tuple[int, bool]:
        """(name_w, hidden): uniform name budget in a gutter `width` wide.
        Layout is ' dot NAME (count)': 2 spaces + dot + name + space + (n)."""
        digits = len(str(max(1, len(self.hosts))))
        name_w = width - 6 - digits
        return max(1, name_w), name_w < 4

    def _side_hidden(self) -> bool:
        return self._side_metrics(SIDEBAR_W)[1]

    @staticmethod
    def _trunc(name: str, w: int) -> str:
        return name if len(name) <= w else name[:w - 3] + "..."

    def _side_text(self, name: str, idx: int, width: int,
                   name_w: int, hidden: bool) -> tuple[str, str]:
        """(colored, plain) sidebar row of exactly `width` visible columns."""
        dot = "●" if idx else "·"
        count = self.count_for(idx)
        ac = accent(name if idx else "All")
        head = (f"\x1b[38;5;{ac}m{dot}{RST}" if idx
                else f"{DIM}{dot}{RST}")
        if hidden:
            rest = f" ({count})"
        else:
            shown = self._trunc(clean(name), name_w)
            rest = f" {shown:<{name_w}} ({count})"
        pad = " " * max(0, width - 2 - len(rest))
        return " " + head + rest + pad, " " + dot + rest + pad

    def _sidebar_cell(self, r: int) -> str:
        entries = self._sidebar_entries()
        if r >= len(entries):
            return " " * SIDEBAR_W
        name_w, hidden = self._side_metrics(SIDEBAR_W)
        name, idx = entries[r]
        colored, plain = self._side_text(name, idx, SIDEBAR_W, name_w, hidden)
        if idx == self.group_sel:
            return f"\x1b[7m{plain}\x1b[0m"
        return colored

    def _draw_sidebar_wide(self, o: list[str], body_rows: int) -> None:
        cols, _ = term_size()
        name_w, hidden = self._side_metrics(cols - 1)
        entries = self._sidebar_entries()
        for r in range(body_rows):
            if r < len(entries):
                name, idx = entries[r]
                colored, plain = self._side_text(name, idx, cols - 1,
                                                 name_w, hidden)
                if idx == self.group_sel:
                    o.append(f"\x1b[7m{plain}\x1b[0m\n")
                else:
                    o.append(colored + "\n")
            else:
                o.append("\n")

    def _draw_body(self, o: list[str], g: dict, shown: list[dict]) -> None:
        cols_n, cw = g["cols_n"], g["cw"]
        if shown:
            sel_row = self.sel // cols_n
            if sel_row < self.top:
                self.top = sel_row
            if sel_row >= self.top + g["grid_rows"]:
                self.top = sel_row - g["grid_rows"] + 1
        for r in range(g["body_rows"]):
            line = self._sidebar_cell(r) + f"{DIM}│{RST}"
            sub = r % CARD_H
            card_row = self.top + r // CARD_H
            cells = []
            for c in range(cols_n):
                idx = card_row * cols_n + c
                if card_row < 0 or idx < 0 or idx >= len(shown):
                    cells.append(" " * cw)
                else:
                    cells.append(self._card_line(shown[idx], cw, sub,
                                                 idx == self.sel))
            line += " ".join(cells)
            if g["sb"]:
                line += self._sb_char(r, g, shown)
            o.append(line + "\n")

    def _sb_char(self, r: int, g: dict, shown: list[dict]) -> str:
        cols_n = g["cols_n"]
        total_rows = max(1, (len(shown) + cols_n - 1) // cols_n)
        vis = g["grid_rows"]
        if total_rows <= vis:
            return " "
        thumb_h = max(1, round(vis * vis / total_rows))
        span = max(0, vis - thumb_h)
        frac = self.top / max(1, total_rows - vis)
        start = self.top + round(frac * span)
        card_row = self.top + r // CARD_H   # absolute card row for this line
        col, ch = (252, "█") if start <= card_row < start + thumb_h else (244, "·")
        return f"\x1b[38;5;{col}m{ch}{RST}"

    def _card_line(self, h: dict, cw: int, sub: int, selected: bool) -> str:
        inner = cw - 2
        ac = accent(h["group"] or "All")
        if sub == 0:
            name = clean(h["label"] or h["address"])[:cw - 1]
            bar = " " + name
            out = (f"\x1b[48;5;{ac}m\x1b[38;5;16m\x1b[1m{bar}"
                   + " " * max(0, cw - len(bar)) + RST)
        elif sub == 1:
            user = f"{h['username']}@" if h["username"] else ""
            meta = (" " + clean(f"{user}{h['address']}:{h['port']}"))[:inner]
            out = f"{DIM}│{RST}{meta.ljust(inner)}{DIM}│{RST}"
        elif sub == 2:
            tags = " ".join("#" + clean(t) for t in h["tags"][:2])
            marks = []
            if h["keyLabel"]:
                marks.append(f"\x1b[38;5;{KEY_C}m{KEY_IC}{RST}")
            if h.get("hasPassword"):
                marks.append(f"\x1b[38;5;{PW_C}m{PW_IC}{RST}")
            mw = 3 * len(marks) - 1 if marks else 0   # emoji ≈ 2 cells each
            gap = 1 if marks else 0
            tags = tags[:max(0, inner - mw - gap)]
            fill = " " * max(0, inner - len(tags) - mw - gap)
            body = (f"\x1b[38;5;{TAG_C}m{tags}{RST}{fill}"
                    + (" " if gap else "") + " ".join(marks))
            out = f"{DIM}│{RST}{body}{DIM}│{RST}"
        else:
            out = f"{DIM}└{'─' * inner}┘{RST}"
        if selected:
            return f"\x1b[7m{out}{RST}"
        return out

    # -- preview drawer and status bar --------------------------------------
    def _draw_drawer(self, o: list[str], cols: int) -> None:
        shown = self.visible()
        h = shown[self.sel] if shown else None
        if h is None:
            o.append("\n\n")
            return
        ac = accent(h["group"] or "All")
        title = clean(h["label"] or h["address"])[:max(1, cols - 8)]
        top = f"╭─ {title} "
        o.append(f"\x1b[38;5;{ac}m{top}{'─' * max(0, cols - len(top) - 1)}╮{RST}\n")
        user = (h["username"] + "@") if h["username"] else ""
        bits = [f"{user}{h['address']}:{h['port']}"]
        if h["group"]:
            bits.append(clean(h["group"]))
        if h["tags"]:
            bits.append(" ".join("#" + clean(t) for t in h["tags"]))
        bits.append("key:" + clean(h["keyLabel"]) if h["keyLabel"]
                    else ("password" if h.get("hasPassword") else "no auth"))
        body = (" " + " │ ".join(bits))[:cols - 3]
        o.append(f"{DIM}│{RST}{body.ljust(cols - 2)}{DIM}│{RST}\n")

    def _draw_status(self, o: list[str], cols: int, g: dict | None,
                     shown: list[dict]) -> None:
        grp = "All" if self.group_sel == 0 else self.groups[self.group_sel - 1]
        left = f" {grp}  {len(shown)}/{len(self.hosts)}"
        if g and self.hosts:
            cols_n = g["cols_n"]
            total_rows = max(1, (len(shown) + cols_n - 1) // cols_n)
            pages = max(1, -(-total_rows // g["grid_rows"]))
            page = min(self.top // g["grid_rows"] + 1, pages)
            left += f"  p{page}/{pages}"
        hints = ("↑↓←→ select │ Enter ssh │ Ctrl+S sftp │ Ctrl+W open… │"
                 " # tag │ T tags │ Tab/Shift+G group │ Ctrl+R reload"
                 " │ Esc×2 quit")
        room = cols - len(left) - 1
        if room < 12:
            line = left
        else:
            line = left + " " + (hints if len(hints) <= room
                                 else hints[:room - 1] + "…")
        o.append(f"\x1b[7m{line.ljust(cols)[:cols]}{RST}\n")

    # -- actions ------------------------------------------------------------
    def _rex_result(self, action: str, payload: dict | None,
                    timeout: int = 310) -> dict:
        cmd = [rex_cli(), "do", action, "--json"]
        inp = None
        if payload is not None:
            cmd += ["--args", "-"]
            inp = json.dumps(payload).encode("utf-8")
        proc = subprocess.run(cmd, input=inp, capture_output=True,
                              timeout=timeout)
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip()
            raise RuntimeError(err or f"rex do {action} exited "
                                      f"{proc.returncode}")
        text = proc.stdout.decode("utf-8", "replace")
        i = text.find("{")
        if i < 0:
            raise RuntimeError(f"no JSON result from rex do {action}")
        return json.JSONDecoder().raw_decode(text[i:])[0]

    def _cycle_mode(self) -> None:
        self.mode = MODES[(MODES.index(self.mode) + 1) % len(MODES)]

    # Native pickers run in a worker thread: `rex do` can take seconds, and
    # a synchronous call would freeze the UI (and surprise you when the
    # picker finally appears after you moved on).
    def _picker_start(self, kind: str, action: str,
                      payload: dict | None) -> None:
        if self.picker_kind:
            self.msg = f"{self.picker_kind} picker already opening"
            return
        self.msg = f"opening {kind} picker"
        self.picker_kind = kind
        threading.Thread(target=self._picker_run,
                         args=(kind, action, payload), daemon=True).start()

    def _picker_run(self, kind: str, action: str,
                    payload: dict | None) -> None:
        try:
            res = self._rex_result(action, payload)
        except Exception as exc:
            res = {"error": str(exc)}
        self.picker_result = (kind, res)

    def _picker_take(self) -> tuple | None:
        r = self.picker_result
        self.picker_result = None
        return r

    def _picker_apply(self, r: tuple) -> None:
        kind, res = r
        self.picker_kind = None
        if kind == "mode":
            m = res.get("mode")
            if m in MODES:
                self.mode = m
                self.msg = f"open mode: {m}"
            elif res.get("error"):
                self.msg = f"mode picker: {res['error']}"
            else:
                self._cycle_mode()
                self.msg = (f"mode picker: {res.get('why') or 'cancelled'};"
                            f" mode: {self.mode}")
        else:
            if res.get("error"):
                self.msg = f"tag picker: {res['error']}"
            elif res.get("ok"):
                self.tag_filter = [str(t) for t in (res.get("tags") or [])]
                self.sel = 0
                self.msg = ("tags: " + ", ".join(self.tag_filter)
                            if self.tag_filter else "tag filter cleared")
            else:
                self.msg = "tag picker closed"

    def pick_mode(self) -> None:
        self._picker_start("mode", "termius_ui_mode", None)

    def pick_tags(self) -> None:
        if self.demo:
            self.msg = "demo mode: tag picker disabled"
            return
        self._picker_start("tags", "termius_ui_tags",
                           {"selected": ",".join(self.tag_filter)})

    def commit_tag(self) -> None:
        t = (self.tag_q or "").strip()
        if not t:
            return
        hit = next((a for a in self.all_tags if a.casefold() == t.casefold()),
                   None)
        if hit is None:
            self.msg = f'no tag "{t}"'
            return
        if hit.casefold() not in {x.casefold() for x in self.tag_filter}:
            self.tag_filter.append(hit)
            self.sel = 0
        self.tag_q = None   # back to text-filter mode
        self.msg = "tags: " + ", ".join(self.tag_filter)

    def connect(self, kind: str) -> None:
        if self.demo:
            self.msg = "demo mode: launches disabled"
            return
        shown = self.visible()
        if not shown:
            self.msg = "nothing selected"
            return
        h = shown[self.sel]
        args = {
            "kind": kind,
            "mode": self.mode,
            "addr": h["address"],
            "port": str(h["port"] or ""),
            "user": h["username"],
            "label": h["label"] or h["address"],
            "host_id": h["id"],
            "key_id": h["keyId"] or "",
            "key_label": h["keyLabel"] or "",
        }
        try:
            proc = subprocess.run(
                [rex_cli(), "do", "termius_launch", "--args", "-"],
                input=json.dumps(args).encode("utf-8"),
                capture_output=True, timeout=60)
            if proc.returncode != 0:
                err = proc.stderr.decode("utf-8", "replace").strip()
                raise RuntimeError(err or f"rex do exited {proc.returncode}")
            dest = (f"{h['username']}@" if h["username"] else "") + h["address"]
            self.msg = f"launched {kind} {dest} ({self.mode})"
        except Exception as exc:
            self.msg = f"launch failed: {exc}"

    # -- input --------------------------------------------------------------
    def _cycle_group(self, step: int) -> None:
        self.group_sel = (self.group_sel + step) % (len(self.groups) + 1)
        self.sel = 0

    def handle_ext(self, c2: str) -> None:
        """Extended key codes (arrows, PgUp/PgDn, Home/End, Shift+Tab)."""
        n = len(self.visible())
        g = self.geom() or {"cols_n": 1, "page": 1}
        if c2 == "H":                       # Up: same column, one row up
            self.sel = max(self.sel - g["cols_n"], 0)
        elif c2 == "P":                     # Down: same column, one row down
            self.sel = min(self.sel + g["cols_n"], n - 1) if n else 0
        elif c2 == "K":                     # Left: one card
            self.sel = max(self.sel - 1, 0)
        elif c2 == "M":                     # Right: one card
            self.sel = min(self.sel + 1, n - 1) if n else 0
        elif c2 == "I":
            self.sel = max(self.sel - g["page"], 0)
        elif c2 == "Q":
            self.sel = min(self.sel + g["page"], n - 1) if n else 0
        elif c2 in ("G", "R"):
            self.sel = 0
        elif c2 in ("O", "S"):
            self.sel = max(n - 1, 0)
        elif c2 == "Z":                     # Shift+Tab
            self._cycle_group(-1)

    def _handle_esc(self) -> bool:
        """Esc press (or CSI sequence delivered as ESC bytes). True = quit."""
        # CSI bytes (e.g. Shift+Tab "\x1b[Z") can arrive split across reads
        # in a ConPTY pane; give follow-up bytes a moment before deciding.
        deadline = time.time() + 0.15
        while not msvcrt.kbhit() and time.time() < deadline:
            time.sleep(0.01)
        if msvcrt.kbhit():
            c2 = msvcrt.getwch()
            if c2 == "[":
                c3 = msvcrt.getwch()
                if c3 == "Z":
                    self._cycle_group(-1)
                else:
                    self.handle_ext({"A": "H", "B": "P", "C": "M", "D": "K",
                                     "H": "G", "F": "O"}.get(c3, ""))
                return False
            if c2 == "O":
                self.handle_ext({"H": "G", "F": "O"}.get(msvcrt.getwch(), ""))
                return False
        if self.armed:
            dt = time.time() - self.armed
            if dt > 3:
                self.armed = 0.0            # stale arm: treat as fresh press
            elif dt < 0.3:
                return False                # duplicate byte of same press
            else:
                return True
        self.armed = time.time()
        self.msg = "press Esc again to quit"
        return False

    def handle_key(self, c: str) -> int | None:
        """Handle one plain key. Returns 0 when the UI should quit."""
        if c == "\x03":
            return 0
        if c == "\x1b":
            if self._handle_esc():
                return 0
            return
        self.armed = 0.0
        if c == "\r":
            if self.tag_q is not None:
                self.commit_tag()
            else:
                self.connect("ssh")
        elif c == "\x13":   # Ctrl+S
            self.connect("sftp")
        elif c == "\x17":   # Ctrl+W
            self.pick_mode()
        elif c == "\x14":   # Ctrl+T
            if self.tag_filter:
                self.tag_filter = []
                self.sel = 0
                self.msg = "tag filter cleared"
        elif c == "T":      # Shift+T: native tag filter picker
            self.pick_tags()
        elif c == "\x12":   # Ctrl+R
            self.reload()
        elif c == "\t":
            self._cycle_group(-1 if shift_down() else 1)
        elif c == "G":      # Shift+G: group back (Shift+Tab can be eaten by UI)
            self._cycle_group(-1)
        elif c in ("\x7f", "\b"):
            if self.tag_q:
                self.tag_q = self.tag_q[:-1]
            elif self.tag_q == "":
                self.tag_q = None
            else:
                self.query = self.query[:-1]
                self.sel = 0
        elif ord(c) >= 32:
            if self.tag_q is None and c == "#":
                self.tag_q = ""
            elif self.tag_q is not None:
                if c == " " or c == "#":
                    self.commit_tag()
                else:
                    self.tag_q += c
                    if any(a.casefold() == self.tag_q.casefold()
                           for a in self.all_tags):
                        self.commit_tag()
            else:
                self.query += c
                self.sel = 0

    # -- input loop ----------------------------------------------------------
    def run(self) -> int:
        self.reload()
        last_size = term_size()
        while True:
            self.render()
            c = None
            while True:
                if msvcrt.kbhit():
                    c = msvcrt.getwch()
                    break
                if term_size() != last_size:
                    break
                r = self._picker_take()
                if r is not None:
                    self._picker_apply(r)
                    break
                if self.armed and time.time() - self.armed > 3:
                    self.armed = 0.0
                    break
                time.sleep(0.06)
            if c is None:
                last_size = term_size()
                continue
            if c in ("\xe0", "\x00"):
                self.armed = 0.0
                self.handle_ext(msvcrt.getwch())
                continue
            if self.handle_key(c) == 0:
                return 0


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    # Alternate screen + autowrap off + hidden cursor: nothing this app
    # writes ever enters the pane's scrollback.
    sys.stdout.write("\x1b[?1049h\x1b[2J\x1b[?7l\x1b[?25l")
    try:
        return Ui().run()
    finally:
        sys.stdout.write("\x1b[?25h\x1b[?7h\x1b[?1049l")
        sys.stdout.flush()
        # Opsec: the pane is closing, so no decrypted vault data stays on disk.
        try:
            from termius_vault import purge_cache
            purge_cache()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
