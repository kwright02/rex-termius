# rex-termius installer
#
# Installs the Rex extension into %APPDATA%\rex and builds the Rust
# binaries (preferred runtime); falls back to a Python virtualenv used to
# decrypt the Termius vault. Re-runnable.
#
# Steps are explicit on purpose; read them before running.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$rexDir = Join-Path $env:APPDATA 'rex'
$rex = Join-Path $env:LOCALAPPDATA 'Superlogical\Rex\rex.com'

# 1. Python venv with the third-party deps.
#    pynacl: XSalsa20-Poly1305. ccl_chromium_reader: Chromium IndexedDB reader
#    (pinned commit; not on PyPI). pywinpty: pseudo-terminal for the
#    keychain-aware session agent (bin/termius_agent.py).
if (-not (Test-Path (Join-Path $root '.venv\Scripts\python.exe'))) {
    python -m venv (Join-Path $root '.venv')
}
$pip = Join-Path $root '.venv\Scripts\pip.exe'
& $pip install --quiet pynacl pywinpty
if (-not (& $pip show ccl_chromium_reader 2>$null)) {
    $zip = Join-Path $env:TEMP 'ccl_chromium_reader.zip'
    $url = 'https://github.com/cclgroupltd/ccl_chromium_reader/archive/' +
           '52bb3431f25db2a5b527c3291e21879a006994e9.zip'
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
    & $pip install --quiet $zip
    Remove-Item $zip -ErrorAction SilentlyContinue
}

# 2. Rust binaries (preferred runtime). When cargo is present, build the
#    release binaries and drop them in bin/. The Lua layer prefers these and
#    falls back to the Python scripts above when they are absent.
$haveCargo = $null -ne (Get-Command cargo -ErrorAction SilentlyContinue)
if ($haveCargo) {
    Push-Location (Join-Path $root 'rust')
    try {
        & cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
        $rel = Join-Path $root 'rust\target\release'
        foreach ($b in 'termius-rs.exe', 'termius-vault.exe') {
            Copy-Item (Join-Path $rel $b) (Join-Path $root 'bin') -Force
        }
        Write-Host "Built Rust binaries (termius-rs, termius-vault)."
    } catch {
        Write-Warning "Rust build skipped: $_  (falling back to Python)"
    } finally {
        Pop-Location
    }
} else {
    Write-Warning "cargo not found; using Python fallback. Install Rust to use the native binaries."
}

# 3. Extension file, plus the dirs the runtime writes to (so it never has
#    to shell out to mkdir at run time).
New-Item -ItemType Directory -Force $rexDir | Out-Null
New-Item -ItemType Directory -Force (Join-Path $root '.cache') | Out-Null
New-Item -ItemType Directory -Force (Join-Path $env:USERPROFILE '.ssh') | Out-Null
Copy-Item (Join-Path $root 'rex\termius.lua') (Join-Path $rexDir 'termius.lua') -Force

# 4. init.lua: insert the require once, between markers, preserving anything
#    the user already has in the file.
$init = Join-Path $rexDir 'init.lua'
$begin = '-- rex-termius:begin'
$end = '-- rex-termius:end'
$block = @(
    $begin
    "REX_TERMIUS_HOME = [[$root]]"
    'require("termius")'
    $end
)
$lines = if (Test-Path $init) { @(Get-Content $init) } else { @() }
$cleaned = @()
$skip = $false
foreach ($line in $lines) {
    if ($line -eq $begin) { $skip = $true; continue }
    if ($line -eq $end)   { $skip = $false; continue }
    if (-not $skip) { $cleaned += $line }
}
[IO.File]::WriteAllLines($init, ($cleaned + $block), (New-Object Text.UTF8Encoding $false))

# 5. Load it.
& $rex config check
if ($LASTEXITCODE -ne 0) { throw 'rex config check reported errors' }
& $rex config reload
Write-Host "Installed. In Rex: Ctrl+Alt+H Termius browser pane, Ctrl+Alt+F sftp pick, Ctrl+Alt+K export key."
