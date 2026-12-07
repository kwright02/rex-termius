# rex-termius

Launch Termius vault SSH/SFTP sessions inside Rex multiplexer panes.

Reads the Termius desktop vault straight off disk (Chromium IndexedDB
LevelDB), decrypts it locally with the `localKey` from Windows Credential
Manager, and hands the hosts to Rex as pickers. Nothing is uploaded or cached
remotely; decrypted vault data touches disk only in a cache that is purged
when panes and pickers finish, beyond exported private keys you ask for.

## Install

```powershell
.\install.ps1
```

Puts `termius.lua` in `%APPDATA%\rex`, adds a guarded block to `init.lua`,
and builds `.venv` with its dependencies (pynacl, ccl_chromium_reader,
pywinpty). Requires: Termius desktop logged in at least once, the Rex app
running, Python 3 on PATH.

## Use (inside Rex)

| Keys | Action |
| --- | --- |
| `Ctrl+Alt+H` | Open the **Termius browser pane** (a persistent pane inside the mux) |
| `Ctrl+Alt+F` | Quick pick: `sftp` in a new window or split (command palette) |
| `Ctrl+Alt+K` | Export a vault key to `~\.ssh\termius_<label>.pem` (read-only ACL) |

The browser pane is a Termius-style grid: a sidebar of groups (with accent
dots and host counts) beside a grid of host cards - coloured header bar per
group, label, `user@address:port`, tags and right-aligned auth icons
(`🔑` = vault key, `🔒` = password). A scrollbar tracks the grid, an inverted
status bar pins group, selection count and page at the bottom, and selecting
a host slides open a preview drawer (`user@addr:port`, group, tags, auth
type). The pane is a true one-pager: it draws on the alternate screen with
absolute positioning, never scrolls, and re-lays itself out automatically
whenever you resize the window. It runs inside a Rex block, so it stays open
beside your other panes. Keys while it is focused:

| Keys | In the browser pane |
| --- | --- |
| type any text | filter (label, address, user, group, tags) |
| `Up` / `Down` | move within the same grid column |
| `Left` / `Right` | move one card |
| `PgUp` / `PgDn` / `Home` / `End` | jump a screen / first / last |
| `Tab` / `Shift+Tab` / `Shift+G` | cycle the sidebar group forward / back (physical Shift is polled directly, so `Shift+Tab` survives terminals that strip the modifier; `Shift+G` also goes back) |
| `Enter` | connect `ssh` to the selected host |
| `Ctrl+S` | connect `sftp` instead |
| `Ctrl+W` | pick where launches open (native picker, non-blocking) |
| `#` then a tag name | type a tag filter inline: a valid tag commits and drops straight back to filter mode, backspace steps back out |
| `T` | native multi-select tag picker (opens asynchronously, never freezes the grid) |
| `Ctrl+T` | clear the tag filter |
| `Ctrl+R` | re-read the vault (decrypts fresh every time) |
| `Esc` `Esc` | quit - two presses 0.3–3 s apart (instant duplicate bytes of one physical press are ignored, any other key cancels, and the first press just warns) |
| `Ctrl+C` | quit immediately |

Group names in the sidebar are all truncated to the same width (with
`...`) so rows stay aligned: the budget is whatever fits the gutter next to
the accent dot and the `(count)`. When the pane gets too narrow for any of
that, the sidebar drops to just the coloured dot and host count, and the
selected group's name moves to a reserved status line that only appears in
that mode.

Sessions open as a **popover** (a floating layer over the window) by
default. Hosts whose Termius entry references an SSH key get it exported
automatically and passed as `ssh -i`.

**Keychain:** launches run under `bin/termius_agent.py`, which watches the
ssh output and answers `password:` / `passphrase:` prompts straight from
the vault - no manual entry, no syncing keys to `~\.ssh` by hand. It never
answers host-key `yes/no` prompts (verify fingerprints yourself), answers
each prompt category at most 3 times, and never puts secrets on a command
line or in logs. When the session ends, the final output (e.g. a timeout)
stays on screen until you press a key, then the pane closes.
Decrypted vault reads are cached in `<home>\.cache` only while a picker is
using them: pickers purge the cache as soon as their read is in memory, and
the browser and session panes purge it on exit - so no decrypted vault data
sits on disk while no Termius pane is open.
The `Ctrl+W` and `T` pickers are native Rex pickers: the TUI calls the
extension's internal actions (`termius_ui_mode`, `termius_ui_tags`) through
`rex do … --json` in a worker thread - the grid keeps responding while the
picker opens, and it falls back to cycling the open mode (or an
unavailable message) when the server can't be reached.

## Demo mode

For screenshots, streams and demos, mask everything sensitive:

```lua
REX_TERMIUS_DEMO = true    -- in init.lua, before require("termius")
```

or run `bin\termius_tui.py --demo` / set the `REX_TERMIUS_DEMO` env var.
Demo mode shows a `DEMO` badge and replaces addresses with `x.x.x.x`,
usernames with `xxx@`, and group names with an `X`-pattern that keeps the
shape but not the name (`CM-Prod` → `XX-Xxxx`). Launches, the keychain
agent and the native pickers are disabled while it is on, so a demo pane
can never connect anywhere.

## Layout

```
bin/termius_vault.py   vault CLI: hosts | keys | key <id|label> | keyfile | stats | purge-cache
bin/termius_tui.py     the grid browser pane (runs inside a Rex block)
bin/termius_agent.py   pty launcher: vault password injection + pane lifecycle
bin/get-localkey.ps1   fallback localKey reader (Credential UI blocked etc.)
bin/vendor/            termius_export (MIT) - LevelDB/V8/crypto/keyring code
rex/termius.lua        the Rex extension (actions + keybinds)
```

## Vault CLI

```powershell
.venv\Scripts\python.exe bin\termius_vault.py stats
.venv\Scripts\python.exe bin\termius_vault.py hosts
.venv\Scripts\python.exe bin\termius_vault.py keys
.venv\Scripts\python.exe bin\termius_vault.py key "CM"   # PEM to stdout
.venv\Scripts\python.exe bin\termius_vault.py keyfile "CM" "$env:USERPROFILE\.ssh\cm.pem"
.venv\Scripts\python.exe bin\termius_vault.py purge-cache   # wipe <home>\.cache\*.json
```

`keyfile` writes the PEM, locks the ACL read-only and prints the path. It
spawns its children with `CREATE_NO_WINDOW`, so it is safe to run from the
Rex server under `pythonw.exe` (which is what the extension does - that is
also why no console window ever pops up).

Overrides: `--data-dir` (or `TERMIUS_DATA`) for a non-default Termius
profile; `--local-key-file` to skip Credential Manager; `--copy` to snapshot
the LevelDB directory first if Termius is mid-compaction.

## Extension config

Set before `require("termius")` in `init.lua` (install.ps1 does the first):

```lua
REX_TERMIUS_HOME   = [[D:\somewhere\rex-termius]]  -- where bin/ + .venv live
REX_TERMIUS_PYTHON = [[C:\path\to\python.exe]]     -- override the venv
REX_TERMIUS_DEMO   = true                          -- masked screenshot-safe UI
```

## Security notes

- The vault's field-level crypto is libsodium secretbox
  (`base64(0x04 0x01 | nonce24 | ct+MAC)`); the key sits in Credential
  Manager as the generic credential `Termius/localKey`. Anything running as
  your user can already read it; this tool adds no new exposure surface.
- `key` prints private keys to stdout. The Lua extension never logs them;
  it writes `~\.ssh\termius_*.pem` with inherited permissions stripped and
  your user granted read-only via `icacls`.
- `hosts`/`keys` output contains no passwords or key material.
- Decrypted cache lifetime is bounded by panes: the Lua extension writes
  decrypted host/key lists to `<home>\.cache\*.json`, purges them the moment
  a picker's read is in memory, and the TUI/agent panes purge on exit (via
  `termius_vault.py purge-cache`, which only unlinks plain `*.json` files in
  that directory). An empty `.cache` folder while no Termius pane is open is
  the expected state.

## Troubleshooting

- `localKey not found` - run `bin\get-localkey.ps1 > key.b64` and pass
  `--local-key-file key.b64`, or log into Termius once.
- Pickers do not appear - actions only show UI from a Rex client app; verify
  `rex keymap` lists the three binds and a client is connected (`rex client ls`).
- Stale hosts - press `Ctrl+R` in the browser pane; it always decrypts fresh.
  Picker reads use the `<home>\.cache` files (2-minute TTL) but are purged as
  soon as the picker has its data.
- Console windows popping up during vault reads - the extension uses
  `.venv\Scripts\pythonw.exe` (windowless) for all server-side decrypts.
  If you overrode `REX_TERMIUS_PYTHON` with `python.exe`, popups will come
  back; point it at `pythonw.exe` instead.
