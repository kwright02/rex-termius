-- rex-termius: Termius vault sessions inside Rex panes.
--
-- Two ways in:
--   termius_browse  opens a persistent Termius browser pane (Ctrl+Alt+H).
--                   It browses/filters the vault and launches ssh/sftp panes
--                   itself via `rex do termius_launch`.
--   termius_ssh / termius_sftp / termius_keys
--                   command-palette quick picks using rex.ui.pick.
--
-- The vault is decrypted locally: the Rust binary bin/termius-vault(.exe) is
-- preferred; bin/termius_vault.py + pythonw.exe is the fallback (localKey
-- comes from Windows Credential Manager; nothing leaves this machine).
-- Pane commands run termius-rs tui/agent, falling back to the Python scripts. Decrypted results
-- land in <home>/.cache only while a picker is using them: every picker
-- purges the cache once its read is in memory, and the browser/agent panes
-- purge on exit, so no decrypted vault data sits on disk while no Termius
-- pane is open (TTL: CACHE_SECONDS still dedupes back-to-back reads).
--
-- Config overrides (set in init.lua before require("termius"), or via env):
--   REX_TERMIUS_HOME    project dir containing bin/ and .venv/
--   REX_TERMIUS_BIN     termius-rs executable override (default: bin\ or
--                       rust\target\release\ termius-rs/termius-vault)
--   REX_TERMIUS_PYTHON  python executable for vault reads (default pythonw)

local M = {}

local SHELL_FLAVOR = "com.superlogical.terminal.shell"
local CACHE_SECONDS = 120

local function setting(name)
  return rawget(_G, name) or os.getenv(name)
end

local function file_exists(path)
  local f = io.open(path, "rb")
  if f then f:close() return true end
  return false
end

local function exe_suffix()
  local os_name = (os.getenv("OS") or "")
  if os_name:find("Windows") or package.config:sub(1, 1) == "\\" then
    return ".exe"
  end
  return ""
end

-- Prefer the native binaries over the Python runtime: pane_bin runs
-- tui/agent in a pane, exec_bin does windowless vault reads. Python is the
-- fallback when the binaries were never built (install.ps1 builds them).
local function find_bins(h)
  local exe = exe_suffix()
  local override = setting("REX_TERMIUS_BIN")
  if override and file_exists(override) then
    local vault = override:gsub("termius%-rs", "termius%-vault")
    if not file_exists(vault) then vault = override end
    return override, vault
  end
  for _, base in ipairs({ h:gsub("\\", "/") .. "/bin/termius",
                          h:gsub("\\", "/") .. "/rust/target/release/termius" }) do
    local pane, vault = base .. "-rs" .. exe, base .. "-vault" .. exe
    if file_exists(pane) and file_exists(vault) then return pane, vault end
  end
  return nil
end

-- Resolve project home and the interpreters. `pane_python` is a console
-- python for running the TUI in a block; `exec_python` is windowless so
-- server-side vault reads never pop a console.
local function locate()
  local candidates = {}
  local home = setting("REX_TERMIUS_HOME")
  if home then candidates[#candidates + 1] = home end
  local src = debug.getinfo(1, "S").source:match("@?(.*[/\\])")
  if src then candidates[#candidates + 1] = src .. ".." end
  candidates[#candidates + 1] =
    (os.getenv("USERPROFILE") or "") .. "\\Desktop\\rex-termius"
  for _, h in ipairs(candidates) do
    local script = h:gsub("\\", "/") .. "/bin/termius_vault.py"
    if file_exists(script) then
      local py = setting("REX_TERMIUS_PYTHON")
      local pane_python, exec_python
      if py then
        pane_python, exec_python = py, py
      else
        local venv = h:gsub("\\", "/") .. "/.venv/Scripts/"
        pane_python = file_exists(venv .. "python.exe")
          and (venv .. "python.exe") or "python"
        exec_python = file_exists(venv .. "pythonw.exe")
          and (venv .. "pythonw.exe") or pane_python
      end
      local pane_bin, exec_bin = find_bins(h)
      return h, pane_python, exec_python, script, pane_bin, exec_bin
    end
  end
  return nil
end

local function vault_error(what, detail)
  rex.ui.pick{
    title = "Termius: " .. what,
    items = { { id = "ok", title = (detail or ""):sub(1, 400) } },
  }
end

-- Run the vault CLI; returns decoded JSON, or nil plus a message.
-- Results are cached in <home>/.cache/<command>.json for CACHE_SECONDS.
local function vault(command, refresh)
  local home, _, exec_python, script, _, exec_bin = locate()
  if not home then
    return nil, "termius_vault.py not found; set REX_TERMIUS_HOME"
  end
  local cache_path = home:gsub("\\", "/") .. "/.cache/" .. command .. ".json"
  if not refresh then
    local f = io.open(cache_path, "rb")
    if f then
      local blob = f:read("*a")
      f:close()
      local ok, cached = pcall(rex.json.decode, blob)
      if ok and type(cached) == "table"
         and (os.time() - (cached.cached_at or 0)) < CACHE_SECONDS then
        return cached.data
      end
    end
  end
  local cmd = exec_bin and { exec_bin, command }
                       or { exec_python, script, command }
  local r, err = rex.exec(cmd, { timeout = 90 })
  if not r then return nil, err or "vault script failed to start" end
  if not r.ok then
    local msg = (r.stderr or ""):gsub("^%s+", ""):gsub("%s+$", "")
    return nil, (msg ~= "" and msg or ("exit code " .. r.code))
  end
  local ok, data = pcall(rex.json.decode, r.stdout)
  if not ok then return nil, "vault script returned invalid JSON" end
  local dir = home:gsub("\\", "/") .. "/.cache"
  local cf = io.open(cache_path, "wb")
  if not cf then
    -- Rare: the cache dir is missing (installer normally creates it).
    rex.exec({ "cmd", "/c", "mkdir", '"' .. dir .. '"' },
             { timeout = 10, stdout = false, stderr = false })
    cf = io.open(cache_path, "wb")
  end
  if cf then
    cf:write(rex.json.encode{ cached_at = os.time(), data = data })
    cf:close()
  end
  return data
end

-- Delete the decrypted vault cache (<home>/.cache/*.json). Called whenever a
-- transient picker has finished consuming a vault read, and by the TUI/agent
-- panes on exit, so decrypted vault data never outlives the pane that asked
-- for it. The vault script only unlinks plain *.json files in that dir.
local function purge_cache()
  local _, _, exec_python, script, _, exec_bin = locate()
  if not (exec_bin or exec_python) then return end
  rex.exec(exec_bin and { exec_bin, "purge-cache" }
                    or { exec_python, script, "purge-cache" },
           { timeout = 15, stdout = false, stderr = false })
end

local function display_name(h)
  if h.label and h.label ~= "" then return h.label end
  return h.address
end

local function host_subtitle(h)
  local user = (h.username and h.username ~= "") and (h.username .. "@") or ""
  local bits = { user .. h.address .. ":" .. tostring(h.port) }
  if h.group and h.group ~= "" then bits[#bits + 1] = h.group end
  if h.tags and #h.tags > 0 then bits[#bits + 1] = table.concat(h.tags, ",") end
  if h.keyLabel then bits[#bits + 1] = "key: " .. h.keyLabel end
  return table.concat(bits, "  ")
end

local function pick_host(title)
  local hosts, err = vault("hosts")
  purge_cache()
  if not hosts then
    vault_error("could not read vault", err)
    return nil
  end
  if #hosts == 0 then
    vault_error("vault is empty")
    return nil
  end
  table.sort(hosts, function(a, b)
    return display_name(a):lower() < display_name(b):lower()
  end)
  local items, by_id = {}, {}
  for i, h in ipairs(hosts) do
    items[i] = {
      id = tostring(i),
      title = display_name(h),
      subtitle = host_subtitle(h),
      icon = "server",
    }
    by_id[items[i].id] = h
  end
  local choice = rex.ui.pick{
    title = title,
    placeholder = "Filter hosts",
    items = items,
  }
  if choice == nil then return nil end
  return by_id[choice]
end

local MODES = {
  { id = "popover", title = "Popover pane" },
  { id = "split",   title = "Split right" },
  { id = "window",  title = "New window" },
}
local last_mode = "popover"

local function pick_mode()
  local mode = rex.ui.pick{
    title = "Where to open the session",
    items = MODES,
  }
  if mode == nil then return nil end
  last_mode = mode
  return mode
end

local function slug(text)
  local s = (tostring(text or ""):gsub("[^%w%.%-]", "_")):gsub("_+", "_")
  s = s:gsub("^_", ""):gsub("_$", ""):sub(1, 64)
  if s == "" then s = "key" end
  return s
end

-- Export a vault key to ~/.ssh once per server run; returns the path.
local exported = {}
local function export_key(k)
  if exported[k.id] then return exported[k.id] end
  local _, _, exec_python, script, _, exec_bin = locate()
  if not (exec_bin or exec_python) then return nil, "termius_vault.py not found" end
  local dir = (os.getenv("USERPROFILE") or ".") .. "\\.ssh"
  local path = dir .. "\\termius_" .. slug(k.label or k.id) .. ".pem"
  if file_exists(path) then
    exported[k.id] = path
    return path
  end
  -- The vault script writes the file and locks ACLs itself (windowless);
  -- nothing here shells out to cmd/icacls, so no console can pop up.
  local r, err = rex.exec(exec_bin and { exec_bin, "keyfile", k.id, path }
                                  or { exec_python, script, "keyfile", k.id, path },
                          { timeout = 90 })
  if not r then return nil, err or "vault script failed to start" end
  if not r.ok then
    local msg = (r.stderr or ""):gsub("^%s+", ""):gsub("%s+$", "")
    return nil, (msg ~= "" and msg or ("exit code " .. r.code))
  end
  if not file_exists(path) then return nil, "key export produced no file" end
  exported[k.id] = path
  return path
end

-- Open ssh/sftp in a pane. h: {id, address, port, username, keyId, keyLabel}.
-- key_path overrides vault-key handling entirely. The command runs under
-- bin/termius_agent.py, which answers password/passphrase prompts from the
-- vault, holds the final output until a keypress, then exits so Rex closes
-- the pane (exit.on_completion=true).
local function launch(h, kind, mode, key_path, host_id)
  local argv, prefix
  if kind == "sftp" then
    argv, prefix = { "sftp" }, "sftp "
  else
    argv, prefix = { "ssh" }, "ssh "
  end
  local port = tonumber(h.port)
  if port and port ~= 22 then
    argv[#argv + 1] = (kind == "sftp") and "-P" or "-p"
    argv[#argv + 1] = tostring(port)
  end
  if key_path == nil and h.keyId then
    local path, err = export_key({ id = h.keyId, label = h.keyLabel })
    if path then key_path = path
    else rex.log("warn", "termius: key export failed: " .. tostring(err)) end
  end
  if key_path and key_path ~= "" then
    argv[#argv + 1] = "-i"
    argv[#argv + 1] = key_path
  end
  local user = (h.username and h.username ~= "") and (h.username .. "@") or ""
  local dest = user .. h.address
  argv[#argv + 1] = dest

  local home, pane_python, _, _, pane_bin = locate()
  local agent = home and (home:gsub("\\", "/") .. "/bin/termius_agent.py")
  local command = argv
  local close_on_exit = false
  local runner
  if pane_bin then
    runner = { pane_bin, "agent" }
  elseif home and agent and file_exists(agent) then
    runner = { pane_python, agent }
  end
  if runner then
    -- Under the agent the pane closes when the agent exits (it holds the
    -- final output on screen until the user presses a key), so completion
    -- may close the block. Without the agent the raw ssh output would
    -- vanish instantly, so keep the pane open.
    close_on_exit = true
    command = runner
    if host_id then
      command[#command + 1] = "--host-id"
      command[#command + 1] = tostring(host_id)
    end
    command[#command + 1] = "--"
    for _, a in ipairs(argv) do command[#command + 1] = a end
  else
    rex.log("warn", "termius: no session agent (termius-rs/termius_agent.py);"
                    .. " no keychain injection")
  end

  local layout = rex.layout.block{
    flavor = SHELL_FLAVOR,
    label = prefix .. dest,
    options = { command = command, shell = "none",
                exit = { on_completion = close_on_exit } },
  }
  local _, err
  if mode == "window" then
    _, err = rex.session.new_window{
      layout = layout,
      window_label = prefix .. dest,
    }
  elseif mode == "popover" then
    _, err = rex.session.new_layer{
      bounds = { 0.10, 0.06, 0.80, 0.88 },
      focus = true,
      layout = layout,
    }
  else
    _, err = rex.session.new_split{
      direction = "horizontal",
      side = "after",
      focus = true,
      layout = layout,
    }
  end
  if err then vault_error("could not open session", tostring(err)) end
end

-- Helpers the TUI pane calls through `rex do ... --json` to raise native
-- pickers (open mode, tag filter). The result table prints as JSON on stdout.
rex.action{
  name = "termius_ui_mode",
  title = "Termius: Pick Open Mode (internal)",
  category = "Termius",
  run = function(ctx, args)
    local mode, why = rex.ui.pick{
      title = "Where to open the session",
      items = MODES,
    }
    if mode then last_mode = mode end
    return { mode = mode, why = why }
  end,
}

rex.action{
  name = "termius_ui_tags",
  title = "Termius: Pick Tags (internal)",
  category = "Termius",
  args = { selected = "string?" },
  run = function(ctx, args)
    local hosts, err = vault("hosts")
    purge_cache()
    if not hosts then return { error = err or "vault read failed" } end
    local seen, tags = {}, {}
    for _, h in ipairs(hosts) do
      for _, t in ipairs(h.tags or {}) do
        if not seen[t] then seen[t] = true tags[#tags + 1] = t end
      end
    end
    table.sort(tags)
    if #tags == 0 then return { error = "no tags in the vault" } end
    local chosen_now = {}
    for s in (args.selected or ""):gmatch("[^,]+") do chosen_now[s] = true end
    local items = {}
    for i, t in ipairs(tags) do
      items[i] = { id = t, title = t, icon = "tag",
                   selected = chosen_now[t] or nil }
    end
    local chosen, why = rex.ui.pick{
      title = "Filter hosts by tags",
      placeholder = "Filter tags",
      multiple = true,
      confirm = "Apply tags",
      items = items,
    }
    return { ok = chosen ~= nil, tags = chosen, why = why }
  end,
}

-- Launcher used by the TUI pane through `rex do termius_launch --args -`.
rex.action{
  name = "termius_launch",
  title = "Termius: Launch (internal)",
  category = "Termius",
  run = function(ctx, args)
    args = args or {}
    local kind = (args.kind == "sftp") and "sftp" or "ssh"
    local mode = (args.mode == "window" or args.mode == "popover")
      and args.mode or "split"
    local addr = args.addr
    if type(addr) ~= "string" or addr == "" or addr:find("%c") then
      return { error = "addr must be a plain string" }
    end
    local h = {
      address = addr,
      port = tonumber(args.port),
      username = (type(args.user) == "string") and args.user or "",
      keyId = (type(args.key_id) == "string" and args.key_id ~= "")
        and args.key_id or nil,
      keyLabel = (type(args.key_label) == "string") and args.key_label or nil,
    }
    local host_id = (type(args.host_id) == "string") and args.host_id or nil
    local key = (type(args.key) == "string" and args.key ~= "") and args.key or nil
    launch(h, kind, mode, key, host_id)
    return { ok = true }
  end,
}

-- The embedded browser: a pane running bin/termius_tui.py.
rex.action{
  name = "termius_browse",
  title = "Termius: Open Browser Pane",
  category = "Termius",
  run = function(ctx, args)
    local home, pane_python, _, script, pane_bin = locate()
    if not home then
      vault_error("not installed", "termius_vault.py not found; run install.ps1")
      return
    end
    local tui = home:gsub("\\", "/") .. "/bin/termius_tui.py"
    if not pane_bin and not file_exists(tui) then
      vault_error("missing browser", tui .. " not found")
      return
    end
    local layout = rex.layout.block{
      flavor = SHELL_FLAVOR,
      label = "Termius",
      options = {
        command = pane_bin
          and ((REX_TERMIUS_DEMO and { pane_bin, "tui", "--demo" }
                                    or { pane_bin, "tui" }))
          or ((REX_TERMIUS_DEMO and { pane_python, tui, "--demo" }
                                  or { pane_python, tui })),
        shell = "none",
        -- The browser exits on Ctrl+C/Esc; let the pane go with it.
        exit = { on_completion = true },
      },
    }
    local _, err = rex.session.new_split{
      direction = "horizontal",
      side = "after",
      focus = true,
      layout = layout,
    }
    if err then vault_error("could not open browser", tostring(err)) end
  end,
}

local function session_action(name, title, kind)
  rex.action{
    name = name,
    title = title,
    category = "Termius",
    run = function(ctx, args)
      local h = pick_host(title)
      if not h then return end
      local mode = pick_mode()
      if not mode then return end
      launch(h, kind, mode, nil, h.id)
    end,
  }
end

session_action("termius_ssh", "Termius: SSH...", "ssh")
session_action("termius_sftp", "Termius: SFTP...", "sftp")

rex.action{
  name = "termius_keys",
  title = "Termius: Export SSH Key...",
  category = "Termius",
  run = function(ctx, args)
    local keys, err = vault("keys")
    purge_cache()
    if not keys then
      vault_error("could not read vault", err)
      return
    end
    if #keys == 0 then
      vault_error("no keys in vault")
      return
    end
    local items, by_id = {}, {}
    for i, k in ipairs(keys) do
      items[i] = {
        id = k.id,
        title = (k.label ~= "" and k.label) or k.id,
        subtitle = (k.hasPrivateKey and "private key" or "no private material")
          .. (k.hasPassphrase and " (passphrase)" or "")
          .. (k.linked and "" or "  [unused]"),
        icon = "person",
      }
      by_id[k.id] = k
    end
    local choice = rex.ui.pick{
      title = "Export an SSH key",
      placeholder = "Filter keys",
      items = items,
    }
    if choice == nil then return end
    local path, eerr = export_key(by_id[choice])
    if not path then
      vault_error("key export failed", eerr)
      return
    end
    rex.ui.pick{
      title = "Key exported (read-only, for ssh -i)",
      items = { { id = "ok", title = path } },
    }
  end,
}

rex.bind("ctrl+alt+h", "termius_browse")
rex.bind("ctrl+alt+f", "termius_sftp")
rex.bind("ctrl+alt+k", "termius_keys")

return M
