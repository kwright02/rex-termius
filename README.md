# rex-termius

> **Your Termius vault, as a first-class Rex pane.** `Ctrl+Alt+H` and a
> Termius-style grid of your hosts opens inside the multiplexer — filter it,
> tag it, hit `Enter`, and an ssh popover launches with your vault password
> typed in for you. The vault is decrypted on your machine and nowhere else.

![Release](https://img.shields.io/github/v/release/kwright02/rex-termius)
![License](https://img.shields.io/badge/license-GPL--3.0-blue)
![Platform](https://img.shields.io/badge/platform-Windows-lightgrey)
![Rex](https://img.shields.io/badge/Rex-1.0.x-8a2be2)
![Zero cloud](https://img.shields.io/badge/decrypts-locally-green)

**Status:** released, feedback welcome · **Author:** kwright02 ·
**Stack:** Rex Lua API + Python (no webview, no Electron, no server)

![The Termius browser pane](assets/grid.png)

## Why

If you keep your servers in Termius, switching to Rex usually means exporting
hosts or retyping passwords. rex-termius skips the export: it reads the
Termius desktop vault **straight off disk** — Chromium IndexedDB (LevelDB),
field-level libsodium secretbox, `localKey` from Windows Credential Manager —
and renders it as a live grid pane inside Rex. Nothing is uploaded, nothing
is cached remotely, and the decrypted cache is wiped the moment your panes
close.

## The tour

**The grid.** A sidebar of groups (accent dots + host counts) beside a grid
of host cards — coloured header bar per group, label, `user@address:port`,
tag chips, right-aligned auth icons (`🔑` vault key, `🔒` password). Typing
filters everything at once; selecting a host slides open a preview drawer.
It's a true one-pager on the alternate screen: never scrolls, re-lays itself
out when you resize, and lives in a normal Rex block beside your other panes.

**One-key connect.** `Enter` → ssh, `Ctrl+S` → sftp, into a floating popover
(default), a split, or a new window. Hosts with a Termius key get it exported
to `~\.ssh` (read-only ACL) and passed as `ssh -i`.

**The keychain agent.** Launches run under the keychain agent
(`termius-rs.exe agent`, Python fallback `termius_agent.py`), a pty wrapper
that watches ssh output and answers `password:` / `passphrase:` prompts
straight from the vault. It never answers host-key `yes/no` prompts (verify
fingerprints yourself), caps each prompt category at 3 answers, and never
puts secrets on a command line or in logs. When the session ends, the final
output stays on screen until a keypress — then the pane closes itself.

**Native pickers, no jank.** The open-mode and tag pickers are native Rex
pickers driven through `rex do … --json` on a worker thread — the grid keeps
responding while a picker is up, and degrades gracefully if the server
can't be reached.

**Opsec by default.** Decrypted vault reads touch disk only in
`<home>\.cache` while a pane or picker is using them; pickers purge as soon
as the read is in memory and the browser/session panes purge on exit. An
empty `.cache` while no Termius pane is open is the expected state.

## Quickstart

```powershell
git clone https://github.com/kwright02/rex-termius.git
cd rex-termius
.\install.ps1
```

`install.ps1` builds the Rust binaries (`cargo build --release` — the
preferred runtime), falls back to a `.venv` (pynacl, ccl_chromium_reader,
pywinpty) when cargo isn't installed, puts `termius.lua` in `%APPDATA%\rex`,
and adds a guarded block to `init.lua`.
Requirements: Windows, Termius desktop logged in at least once, Rex running,
Rust (or Python 3) on PATH. Restart Rex, press `Ctrl+Alt+H`.

## Keybinds

| Keys | Action |
| --- | --- |
| `Ctrl+Alt+H` | open the Termius browser pane |
| `Ctrl+Alt+F` | quick pick: sftp in a new window or split |
| `Ctrl+Alt+K` | export a vault key to `~\.ssh\termius_<label>.pem` |

`termius_ssh` / `termius_sftp` / `termius_keys` are also in the command
palette.

## Inside the grid

| Keys | Action |
| --- | --- |
| type any text | filter (label, address, user, group, tags) |
| `Up` / `Down` | move within the same grid column |
| `Left` / `Right` | move one card |
| `PgUp` / `PgDn` / `Home` / `End` | jump a screen / first / last |
| `Tab` / `Shift+Tab` / `Shift+G` | cycle sidebar group forward / back |
| `Enter` | connect `ssh` to the selected host |
| `Ctrl+S` | connect `sftp` instead |
| `Ctrl+W` | pick where launches open (native picker, non-blocking) |
| `#` + tag name | inline tag filter; valid tags commit and drop back to text filter |
| `T` | native multi-select tag picker (async, never freezes the grid) |
| `Ctrl+T` | clear the tag filter |
| `Ctrl+R` | re-read the vault (decrypts fresh every time) |
| `Esc` `Esc` | quit (two presses 0.3–3 s apart; duplicate bytes ignored) |
| `Ctrl+C` | quit immediately |

Sidebar group names truncate to a shared width so rows stay aligned; when
the pane gets too narrow the sidebar collapses to dot + count and the group
name moves to a status line.

![Tag and filter mode](assets/tags-filter.png)

## Under the hood

- **Vault reader** — direct LevelDB parse of Termius' IndexedDB store,
  secretbox envelope decode (`base64(0x04 0x01 | nonce24 | ct+MAC)`),
  `localKey` pulled from Credential Manager (`Termius/localKey`). Vendored
  from [`termius_export`](bin/vendor/) (MIT). Anything running as your user
  can already read that credential — this tool adds no new exposure surface.
- **Rust first** — the extension prefers `bin\termius-rs.exe` (TUI, agent,
  vault CLI) and `bin\termius-vault.exe` (windowless vault reads for the Rex
  server; built as a Windows GUI-subsystem binary so no console ever pops).
  The Python implementations under `bin/` remain a fully working fallback;
  set `REX_TERMIUS_BIN` to point at a different binary.
- **Agent pty** — portable-pty (Rust) / pywinpty (Python fallback): real
  interactive ssh with vault secrets injected on prompt, final output held
  until keypress, exit closes the block (`exit.on_completion`).
- **Cache hygiene** — `vault purge-cache` unlinks only plain
  `*.json` files in the cache dir; called by every pane/picker teardown.

## Demo mode

For screenshots, streams and demos:

```lua
REX_TERMIUS_DEMO = true    -- in init.lua, before require("termius")
```

(or `termius-rs.exe tui --demo` / `bin\termius_tui.py --demo` / env var).
Labels/addresses/usernames/groups
are masked (`CM-Prod` → `XX-Xxxx`) with a `DEMO` badge, and launches, the
agent and native pickers are disabled — a demo pane can never connect
anywhere.

![Demo mode masks everything sensitive](assets/demo.png)

## Config

Set in `init.lua` before `require("termius")` (install.ps1 writes the first):

```lua
REX_TERMIUS_HOME   = [[D:\somewhere\rex-termius]]  -- where bin/ + .venv live
REX_TERMIUS_BIN    = [[D:\somewhere\rex-termius\bin\termius-rs.exe]]  -- override the Rust binary
REX_TERMIUS_PYTHON = [[C:\path\to\python.exe]]     -- override the venv (Python fallback)
REX_TERMIUS_DEMO   = true                          -- masked screenshot-safe UI
```

<details>
<summary><b>Vault CLI</b> — use the reader standalone</summary>

```powershell
bin\termius-rs.exe hosts                     # Rust binary (preferred)
bin\termius-rs.exe key "CM"                  # PEM to stdout
.venv\Scripts\python.exe bin\termius_vault.py stats
.venv\Scripts\python.exe bin\termius_vault.py hosts
.venv\Scripts\python.exe bin\termius_vault.py keys
.venv\Scripts\python.exe bin\termius_vault.py key "CM"   # PEM to stdout
.venv\Scripts\python.exe bin\termius_vault.py keyfile "CM" "$env:USERPROFILE\.ssh\cm.pem"
.venv\Scripts\python.exe bin\termius_vault.py purge-cache   # wipe <home>\.cache\*.json
```

Overrides: `--data-dir` (or `TERMIUS_DATA`) for a non-default Termius
profile; `--local-key-file` to skip Credential Manager; `--copy` to snapshot
the LevelDB directory first if Termius is mid-compaction. `keyfile` locks the
PEM's ACL read-only for your user and is windowless-safe (runs under
`pythonw.exe`).
</details>

<details>
<summary><b>Layout</b></summary>

```
bin/termius-rs.exe     Rust: tui | agent | vault CLI (preferred runtime)
bin/termius-vault.exe  Rust: windowless vault CLI for the Rex server
rust/                  Rust crate (src/tui, src/agent.rs, src/vault/)
bin/termius_vault.py   Python fallback: hosts | keys | key | keyfile | stats | purge-cache
bin/termius_tui.py     Python fallback grid browser pane
bin/termius_agent.py   Python fallback pty launcher: vault password injection + pane lifecycle
bin/get-localkey.ps1   fallback localKey reader (Credential UI blocked etc.)
bin/vendor/            termius_export (MIT) - LevelDB/V8/crypto/keyring code
rex/termius.lua        the Rex extension (actions + keybinds)
```
</details>

<details>
<summary><b>Security notes</b></summary>

- `hosts` / `keys` CLI output contains no passwords or key material.
- The extension writes `~\.ssh\termius_*.pem` only when you launch a host
  with a vault key (or export one explicitly), with inherited permissions
  stripped and read-only ACL for your user via `icacls`.
- Decrypted host/key lists hit disk only in `<home>\.cache\*.json` and are
  purged by every picker and pane teardown. Empty `.cache` while no Termius
  pane is open = expected.
- `key <id>` prints private keys to stdout when **you** run it; the Lua
  extension never logs secrets.
</details>

<details>
<summary><b>Troubleshooting</b></summary>

- **`localKey not found`** — run `bin\get-localkey.ps1 > key.b64` and pass
  `--local-key-file key.b64`, or log into Termius once.
- **Pickers do not appear** — actions only show UI from a Rex client app;
  verify `rex keymap` lists the binds and a client is connected
  (`rex client ls`).
- **Stale hosts** — `Ctrl+R` in the browser pane always decrypts fresh.
- **Console windows popping up** — the extension expects
  `.venv\Scripts\pythonw.exe` for server-side decrypts; if you overrode
  `REX_TERMIUS_PYTHON` with `python.exe`, point it back at `pythonw.exe`.
</details>

---

*Built on the Rex Lua APIs (`rex.layout.block`, `rex.session.new_layer`,
`rex.ui.pick`, `rex.exec`) — same primitives the #showcase crowd uses.
Issues and feedback welcome.*
