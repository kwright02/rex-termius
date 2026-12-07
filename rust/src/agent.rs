//! Keychain-aware pty session launcher. Rust port of bin/termius_agent.py.
//!
//! Launches the target command (everything after `--`) inside a pty, mirrors
//! its output on stdout, forwards the parent keyboard to it, and answers
//! passphrase/password prompts from the vault.
//!
//! Hard security rule carried over from Python: host-key prompts are *never*
//! auto-answered.

use crate::vault::{self, Host};
use crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use regex::{Regex, RegexBuilder};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// How much of the pty output stream we keep around when looking for a prompt.
const TAIL_BYTES: usize = 4096;
/// Cap on the number of answers sent for a given prompt kind.
const MAX_ANSWERS: usize = 3;
/// Minimum spacing between two answers.
const MIN_INTERVAL: Duration = Duration::from_millis(700);
/// Master read chunk size (matches the Python `f.read(4096)`).
const READ_CHUNK: usize = 4096;
/// Keyboard poll period (matches the Python 0.02 s msvcrt loop).
const KEY_POLL: Duration = Duration::from_millis(20);
/// `shutil.get_terminal_size((120, 32))` fallback.
const DEFAULT_COLS: u16 = 120;
const DEFAULT_ROWS: u16 = 32;
/// How long the parent waits for the reader to drain after the child dies.
const EOF_GRACE: Duration = Duration::from_millis(500);
/// Consecutive console errors after which we stop polling the keyboard.
const MAX_POLL_ERRORS: u32 = 50;

const ANSI_PATTERN: &str = concat!(
    r"\x1b\[[0-?]*[ -/]*[@-~]",
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)",
    r"|\x1b[@-Z\x2d_]",
);
const NEVER_PATTERN: &str = "yes/no|fingerprint|are you sure|continue connecting";
const PASSPHRASE_PATTERN: &str = r"passphrase[^\n:]*:\s*$";
const PASSWORD_PATTERN: &str = r"(?:password|passcode)[^\n:]*:\s*$";

fn ansi_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(ANSI_PATTERN).expect("static ANSI pattern compiles"))
}

fn never_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(NEVER_PATTERN)
            .case_insensitive(true)
            .build()
            .expect("static never pattern compiles")
    })
}

fn passphrase_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(PASSPHRASE_PATTERN)
            .case_insensitive(true)
            .build()
            .expect("static passphrase pattern compiles")
    })
}

fn password_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(PASSWORD_PATTERN)
            .case_insensitive(true)
            .build()
            .expect("static password pattern compiles")
    })
}

// ---------------------------------------------------------------- entry point

pub fn run(argv: &[String]) -> i32 {
    let (opts, target) = parse_args(argv);
    if target.is_empty() {
        eprintln!("termius_agent: no command after --");
        return 2;
    }

    let host_id = opts.get("host-id").map(String::as_str).filter(|id| !id.is_empty());
    let host = resolve_host(host_id);
    if host_id.is_some() && host.is_none() {
        // Python prints this only when --host-id was given but no host matched.
        print_stdout("[termius] host not found in vault; connecting without keychain\n");
    }

    let (cols, rows) = terminal_size();

    let pty_system = native_pty_system();
    let pair = match pty_system.openpty(PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }) {
        Ok(p) => p,
        Err(e) => {
            spawn_failed(&target, &e);
            return 1;
        }
    };

    let mut cmd = CommandBuilder::new(&target[0]);
    cmd.args(&target[1..]);
    if let Some(cwd) = spawn_cwd() {
        cmd.cwd(cwd);
    }
    if cmd.get_env("TERM").is_none() {
        cmd.env("TERM", "xterm-256color");
    }

    let mut child = match pair.slave.spawn_command(cmd) {
        Ok(c) => c,
        Err(e) => {
            spawn_failed(&target, &e);
            return 1;
        }
    };

    let reader = match pair.master.try_clone_reader() {
        Ok(r) => r,
        Err(e) => {
            spawn_failed(&target, &e);
            return 1;
        }
    };
    let pty_out: WriteHandle = match pair.master.take_writer() {
        Ok(w) => Arc::new(Mutex::new(w)),
        Err(e) => {
            spawn_failed(&target, &e);
            return 1;
        }
    };

    let watcher = Arc::new(Mutex::new(PromptWatcher::new(
        host,
        opts.get("password").cloned(),
    )));

    // Reader thread: mirror the pty on stdout and feed the prompt watcher.
    let dead = Arc::new(AtomicBool::new(false));
    {
        let watcher = Arc::clone(&watcher);
        let writer = Arc::clone(&pty_out);
        let dead = Arc::clone(&dead);
        thread::spawn(move || {
            let _guard = DeadGuard(Arc::clone(&dead));
            let mut reader = reader;
            // ConPTY emits an ESC[6n cursor-position query when the pseudo
            // console starts and holds the child's output until it is
            // answered; there is no real terminal behind this pty, so the
            // agent replies for it (winpty/pywinpty did this transparently).
            let mut tail: Vec<u8> = Vec::new();
            loop {
                let mut buf = vec![0u8; READ_CHUNK];
                let n = match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let mut probe = std::mem::take(&mut tail);
                probe.extend_from_slice(&buf[..n]);
                if probe.windows(4).any(|w| w == b"\x1b[6n") {
                    pty_write(&writer, b"\x1b[1;1R");
                }
                tail.extend_from_slice(&buf[n.saturating_sub(3)..n]);
                write_lossy(&buf[..n]);
                // Watcher lock is taken before the pty write lock, and that
                // order is the only one used, so this cannot deadlock.
                // The answer goes to the pty (via `pty_write`), not to stdout;
                // the child echoes it back if the terminal asks for it.
                lock_watcher(&watcher).feed(&buf[..n], Instant::now(), |text| {
                    pty_write(&writer, text.as_bytes());
                });
            }
        });
    }

    // Parent keyboard: forward keypresses to the pty until the child dies.
    let raw = enable_raw_mode().is_ok();
    let mut poll_errors: u32 = 0;
    while !dead.load(Ordering::SeqCst) && poll_errors < MAX_POLL_ERRORS {
        if raw {
            match event::poll(KEY_POLL) {
                Ok(true) => match event::read() {
                    Ok(Event::Key(key)) => {
                        if let Some(bytes) = translate_key(key) {
                            pty_write(&pty_out, &bytes);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => poll_errors += 1,
                },
                Ok(false) => {}
                Err(_) => poll_errors += 1,
            }
        } else {
            thread::sleep(KEY_POLL);
        }
        if dead.load(Ordering::SeqCst) {
            break;
        }
        // Belt and braces: if the child is gone but the master never reported
        // EOF, stop after a short grace period for the reader to drain.
        if child.try_wait().ok().flatten().is_some() {
            let deadline = Instant::now() + EOF_GRACE;
            while !dead.load(Ordering::SeqCst) && Instant::now() < deadline {
                thread::sleep(KEY_POLL);
            }
            break;
        }
    }
    // Restore the console before printing so the "press any key" wait behaves
    // like Python (which prints first, then blocks in msvcrt.getwch).
    if raw {
        let _ = disable_raw_mode();
    }

    let status = child.wait().ok();
    print_stdout(&format!(
        "\n\x1b[2m[termius] session ended (exit {}). Press any key to close this \
         pane.\x1b[0m\n",
        status_text(status.as_ref())
    ));
    wait_for_keypress();

    vault::purge_cache(None);
    0
}

/// Marks the session dead even if the reader thread unwinds.
struct DeadGuard(Arc<AtomicBool>);

impl Drop for DeadGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

// ------------------------------------------------------------------ arguments

/// Python `parse_args`: `--key value` opts before the literal `--`, target
/// command after it. Returns `(opts, target)`.
fn parse_args(argv: &[String]) -> (HashMap<String, String>, Vec<std::ffi::OsString>) {
    let dash = argv.iter().position(|a| a == "--");
    let opt_tokens: &[String] = match dash {
        Some(i) => &argv[..i],
        None => argv,
    };
    let target: Vec<std::ffi::OsString> = match dash {
        Some(i) => argv[i + 1..].iter().map(std::ffi::OsString::from).collect(),
        None => Vec::new(),
    };

    let mut opts = HashMap::new();
    let mut j = 0;
    while j < opt_tokens.len() {
        let token = &opt_tokens[j];
        if token.starts_with("--") && j + 1 < opt_tokens.len() && !opt_tokens[j + 1].starts_with("--") {
            opts.insert(token[2..].to_string(), opt_tokens[j + 1].clone());
            j += 2;
        } else {
            j += 1;
        }
    }
    (opts, target)
}

/// Python `shutil.get_terminal_size((120, 32))`: `COLUMNS`/`LINES` win
/// per-dimension when they parse to a positive integer, then the real console,
/// then the fallback.
fn terminal_size() -> (u16, u16) {
    terminal_size_with(&|name| std::env::var(name).ok())
}

fn terminal_size_with(lookup: &dyn Fn(String) -> Option<String>) -> (u16, u16) {
    let (console_cols, console_rows) = crossterm::terminal::size().unwrap_or((DEFAULT_COLS, DEFAULT_ROWS));
    (
        env_dim(lookup, "COLUMNS").unwrap_or(console_cols),
        env_dim(lookup, "LINES").unwrap_or(console_rows),
    )
}

fn env_dim(lookup: &dyn Fn(String) -> Option<String>, name: &str) -> Option<u16> {
    lookup(name.to_string())?
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0)
        .and_then(|v| u16::try_from(v).ok())
}

/// Python: `os.environ.get("USERPROFILE") or None` on Windows, `$HOME` else.
fn spawn_cwd() -> Option<String> {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn print_stdout(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

/// Python `sys.stdout.buffer.write(bytes)` with utf-8 `errors="replace"`.
fn write_lossy(bytes: &[u8]) {
    print_stdout(&String::from_utf8_lossy(bytes));
}

fn spawn_failed<E: std::fmt::Display>(target: &[std::ffi::OsString], err: &E) {
    // Python: `[termius] could not start {target[0]!r}: {exc}`
    let cmd = target
        .first()
        .map(|a| a.to_string_lossy().into_owned())
        .unwrap_or_default();
    eprintln!("[termius] could not start {cmd:?}: {err}");
}

// ----------------------------------------------------------------- vault glue

/// Python `resolve_host`: no id → no vault access at all; any load error
/// (including the unimplemented-vault panic) → no keychain.
fn resolve_host(host_id: Option<&str>) -> Option<Host> {
    let host_id = host_id.filter(|id| !id.is_empty())?;
    let model = load_vault_quietly()?;
    model.hosts.into_iter().find(|h| h.id == host_id)
}

fn load_vault_quietly() -> Option<vault::VaultModel> {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(|| vault::load(None, None, false));
    std::panic::set_hook(previous);
    result.ok().and_then(|r| r.ok())
}

// -------------------------------------------------------------- PromptWatcher

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PromptKind {
    Passphrase,
    Password,
}

/// Watches the pty output stream and answers passphrase/password prompts.
///
/// `now` is injected and the pty write is a closure so the whole decision
/// table is unit-testable without a real pty.
struct PromptWatcher {
    host: Option<Host>,
    /// `--password` override.
    override_answer: Option<String>,
    tail: String,
    last_answer: Option<Instant>,
    counts: [usize; 2],
}

impl PromptWatcher {
    fn new(host: Option<Host>, override_answer: Option<String>) -> Self {
        Self {
            host,
            override_answer,
            tail: String::new(),
            last_answer: Option::None,
            counts: [0; 2],
        }
    }

    /// Feed one chunk of pty output. `write` receives the exact bytes to send
    /// to the pty (answer + `\r`); returns it too, for tests.
    fn feed<W: FnMut(&str)>(&mut self, data: &[u8], now: Instant, mut write: W) -> Option<String> {
        let answer = self.decide(data, now);
        if let Some(answer) = &answer {
            write(answer);
        }
        answer
    }

    /// Pure decision half of `feed`: update state and return the answer.
    fn decide(&mut self, data: &[u8], now: Instant) -> Option<String> {
        self.push_tail(data);
        let text = normalize(ansi_re().replace_all(&self.tail, "").as_ref());
        let line = rstrip_py(&text);
        let line = line.rsplit('\n').next().unwrap_or("");
        if !(line.ends_with(':') || line.ends_with(' ')) {
            return None;
        }
        // Security: never answer a host-key / confirmation prompt.
        if never_re().is_match(line) {
            return None;
        }
        let kind = if passphrase_re().is_match(line) {
            PromptKind::Passphrase
        } else if password_re().is_match(line) {
            PromptKind::Password
        } else {
            return None;
        };

        if self.counts[usize::from(kind == PromptKind::Password)] >= MAX_ANSWERS {
            return None;
        }
        let answer = self.answer_for(kind)?;
        // Rate-limit; does not consume the per-kind cap (same as Python).
        if self
            .last_answer
            .map_or(false, |last| now.checked_duration_since(last) < Some(MIN_INTERVAL))
        {
            return None;
        }

        self.counts[usize::from(kind == PromptKind::Password)] += 1;
        self.last_answer = Some(now);
        self.tail.clear();
        Some(format!("{answer}\r"))
    }

    fn push_tail(&mut self, data: &[u8]) {
        self.tail.push_str(&String::from_utf8_lossy(data));
        if self.tail.len() > TAIL_BYTES {
            let mut start = self.tail.len() - TAIL_BYTES;
            while !self.tail.is_char_boundary(start) {
                start += 1;
            }
            self.tail.drain(..start);
        }
    }

    /// Python `answer_for`: override wins, then vault key passphrase / host
    /// password. An empty override is falsy in Python and is skipped.
    fn answer_for(&self, kind: PromptKind) -> Option<String> {
        if let Some(ov) = &self.override_answer {
            if !ov.is_empty() {
                return Some(ov.clone());
            }
        }
        let host = self.host.as_ref()?;
        match kind {
            PromptKind::Passphrase => host.key.as_ref()?.passphrase.clone(),
            PromptKind::Password => host.password.clone().filter(|p| !p.is_empty()),
        }
    }
}

fn lock_watcher(watcher: &Arc<Mutex<PromptWatcher>>) -> MutexGuard<'_, PromptWatcher> {
    watcher.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn pty_write(writer: &WriteHandle, bytes: &[u8]) {
    let mut guard = writer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = guard.write_all(bytes);
    let _ = guard.flush();
}

type WriteHandle = Arc<Mutex<Box<dyn Write + Send>>>;

// ------------------------------------------------------------- keyboard input

/// Maps a crossterm key event to the bytes pywinpty/msvcrt would have sent
/// (Python `EXT_KEYS` + the `ord(c) >= 32` fallback). `None` = ignore.
fn translate_key(key: KeyEvent) -> Option<Vec<u8>> {
    // The Windows console backend reports both Press and Release events.
    if key.kind == KeyEventKind::Release {
        return None;
    }
    // msvcrt's getwch has no modifier model at all: whatever it hands us is
    // the plain character, so only control/alt/super combos are dropped
    // (Shift already shows up in the character itself).
    let blocked = key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER);
    if key.code == KeyCode::Char('c') && key.modifiers.intersects(KeyModifiers::CONTROL) {
        // pywinpty `sendcontrol("c")`; ConPTY takes the raw ETX byte.
        return Some(vec![0x03]);
    }
    if blocked {
        return None;
    }
    let seq: &[u8] = match key.code {
        KeyCode::Up => b"\x1b[A",
        KeyCode::Down => b"\x1b[B",
        KeyCode::Right => b"\x1b[C",
        KeyCode::Left => b"\x1b[D",
        KeyCode::Home => b"\x1b[H",
        KeyCode::End => b"\x1b[F",
        KeyCode::PageUp => b"\x1b[5~",
        KeyCode::PageDown => b"\x1b[6~",
        KeyCode::Insert => b"\x1b[2~",
        KeyCode::Delete => b"\x1b[3~",
        KeyCode::Backspace => b"\x7f",
        KeyCode::Enter => b"\r",
        KeyCode::Tab => b"\t",
        KeyCode::Char(c) => {
            let mut buf = [0u8; 4];
            return Some(c.encode_utf8(&mut buf).as_bytes().to_vec());
        }
        // Esc and F-keys: Python drops anything below ord(' ') that is not in
        // EXT_KEYS, so they are not forwarded.
        _ => return None,
    };
    Some(seq.to_vec())
}

/// Python's post-session `msvcrt.getwch()`: block for exactly one keypress.
/// Without a console (redirected stdin) raw mode is unavailable and the wait
/// is skipped rather than hanging.
fn wait_for_keypress() {
    if enable_raw_mode().is_err() {
        return;
    }
    let mut errors: u32 = 0;
    while errors < MAX_POLL_ERRORS {
        match event::poll(Duration::from_millis(50)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) if key.kind != KeyEventKind::Release => break,
                Ok(_) => {}
                Err(_) => errors += 1,
            },
            Ok(false) => {}
            Err(_) => errors += 1,
        }
    }
    let _ = disable_raw_mode();
}

/// Python `str.rstrip()`: also strips the C1 separators `\x1c`-`\x1f` that
/// Python considers whitespace but Rust does not.
fn rstrip_py(text: &str) -> &str {
    let cut = text
        .char_indices()
        .rfind(|(_, c)| !(c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(c)))
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    &text[..cut]
}

/// Python newline normalisation + `rstrip()` before taking the last line.
fn normalize(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn status_text(status: Option<&portable_pty::ExitStatus>) -> String {
    status
        .map(|s| s.exit_code().to_string())
        .unwrap_or_else(|| "?".to_string())
}

// ---------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::KeyEntry;
    use crossterm::event::KeyEventState;

    fn key_entry(passphrase: Option<&str>) -> KeyEntry {
        KeyEntry {
            id: "key-1".to_string(),
            label: "id_ed25519".to_string(),
            private_key: None,
            passphrase: passphrase.map(str::to_string),
            has_passphrase: passphrase.is_some(),
            linked: false,
        }
    }

    fn host(password: Option<&str>, passphrase: Option<&str>) -> Host {
        Host {
            id: "host-1".to_string(),
            label: "box".to_string(),
            address: "example.com".to_string(),
            port: 22,
            username: "root".to_string(),
            group: String::new(),
            tags: Vec::new(),
            key: passphrase.map(|p| key_entry(Some(p))),
            password: password.map(str::to_string),
        }
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    /// Feeds chunks, collecting what would be written to the pty.
    fn feeds(w: &mut PromptWatcher, items: &[(Instant, &str)]) -> Vec<String> {
        items
            .iter()
            .map(|(now, data)| {
                let mut out = Vec::new();
                let answer = w.feed(data.as_bytes(), *now, |text| out.push(text.to_string()));
                assert_eq!(
                    out,
                    answer.clone().into_iter().collect::<Vec<String>>()
                );
                answer.unwrap_or_default()
            })
            .filter(|a| !a.is_empty())
            .collect()
    }

    fn at(secs: u64) -> Instant {
        Instant::now() + Duration::from_secs(secs)
    }

    // -- parse_args ---------------------------------------------------------

    #[test]
    fn parse_args_splits_target_at_double_dash() {
        let (opts, target) = parse_args(&argv(&[
            "--host-id", "h1", "--password", "x", "--", "ssh", "user@host", "-t", "ls",
        ]));
        assert_eq!(opts.get("host-id").map(String::as_str), Some("h1"));
        assert_eq!(opts.get("password").map(String::as_str), Some("x"));
        assert_eq!(
            target,
            argv(&["ssh", "user@host", "-t", "ls"])
                .iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn parse_args_no_double_dash_means_no_target() {
        let (opts, target) = parse_args(&argv(&["--host-id", "h1"]));
        assert!(target.is_empty());
        assert_eq!(opts.get("host-id").map(String::as_str), Some("h1"));
    }

    #[test]
    fn parse_args_empty_target_after_dashdash() {
        let (_, target) = parse_args(&argv(&["--host-id", "h1", "--"]));
        assert!(target.is_empty());
    }

    #[test]
    fn parse_args_pairs_key_value_and_skips_bare_flags() {
        // A trailing flag has no value; a flag followed by a flag is skipped.
        let (opts, target) = parse_args(&argv(&["--verbose", "--host-id", "--password", "p", "--", "cmd"]));
        assert!(!opts.contains_key("verbose"));
        assert!(!opts.contains_key("host-id"));
        assert_eq!(opts.get("password").map(String::as_str), Some("p"));
        assert_eq!(target, vec![std::ffi::OsString::from("cmd")]);
    }

    #[test]
    fn parse_args_last_duplicate_wins_and_target_is_untouched() {
        let (opts, target) = parse_args(&argv(&[
            "--host-id", "a", "--host-id", "b", "--", "--not-an-opt", "x",
        ]));
        assert_eq!(opts.get("host-id").map(String::as_str), Some("b"));
        assert_eq!(
            target,
            vec![std::ffi::OsString::from("--not-an-opt"), std::ffi::OsString::from("x")]
        );
    }

    #[test]
    fn parse_args_password_keeps_weird_characters() {
        // Values are taken verbatim; a value that itself starts with `--` is
        // treated as the next flag (same rule as Python).
        let weird = "y3$! #%:~\"'\\|<>&`^*()_+={}[]\\;,.?/-";
        let (opts, _) = parse_args(&argv(&["--password", weird, "--", "ssh"]));
        assert_eq!(opts.get("password").map(String::as_str), Some(weird));
    }

    // -- PromptWatcher decision table --------------------------------------

    #[test]
    fn passphrase_prompt_answered_from_vault_key() {
        let mut w = PromptWatcher::new(Some(host(None, Some("pw-from-key"))), None);
        assert_eq!(
            feeds(&mut w, &[(at(0), "Enter passphrase for key '/x/id': ")]),
            vec!["pw-from-key\r"]
        );
    }

    #[test]
    fn password_prompt_answered_from_vault_host() {
        let mut w = PromptWatcher::new(Some(host(Some("s3cret"), None)), None);
        assert_eq!(
            feeds(&mut w, &[(at(0), "root@example.com's password: ")]),
            vec!["s3cret\r"]
        );
    }

    #[test]
    fn passphrase_takes_priority_over_password_word_in_line() {
        let mut w = PromptWatcher::new(Some(host(Some("pw"), Some("pp"))), None);
        let answered = feeds(&mut w, &[(at(0), "password: enter passphrase for key: ")]);
        assert_eq!(answered, vec!["pp\r"]);
    }

    #[test]
    fn override_beats_vault_for_both_kinds() {
        let mut w = PromptWatcher::new(Some(host(Some("pw"), Some("pp"))), Some("ovr".to_string()));
        assert_eq!(
            feeds(
                &mut w,
                &[
                    (at(0), "Enter passphrase for key: "),
                    (at(2), "password: "),
                ]
            ),
            vec!["ovr\r", "ovr\r"]
        );
    }

    #[test]
    fn empty_values_are_not_answers() {
        // Empty --password is falsy in Python: fall through to the vault.
        let mut w = PromptWatcher::new(Some(host(Some("pw"), None)), Some(String::new()));
        assert_eq!(feeds(&mut w, &[(at(0), "password: ")]), vec!["pw\r"]);
        // Empty vault password is falsy too: no answer at all.
        let mut w = PromptWatcher::new(Some(host(Some(""), None)), None);
        assert!(feeds(&mut w, &[(at(0), "password: ")]).is_empty());
        // An empty passphrase still answers with a bare CR (Python parity).
        let mut w = PromptWatcher::new(Some(host(None, Some(""))), None);
        assert_eq!(feeds(&mut w, &[(at(0), "passphrase: ")]), vec!["\r"]);
    }

    #[test]
    fn host_key_prompt_never_answered_even_with_vault_data() {
        // Ends with ':' after rstrip, so the prompt shape check passes and the
        // NEVER_RE guard is what saves us.
        for line in [
            "Are you sure you want to continue connecting (yes/no): ",
            "The authenticity of host 'x' can't be established. SHA256 fingerprint: ",
            "Please type yes to continue connecting: ",
        ] {
            let mut w = PromptWatcher::new(Some(host(Some("pw"), Some("pp"))), Some("ovr".to_string()));
            assert!(feeds(&mut w, &[(at(0), line)]).is_empty(), "answered {line:?}");
        }
        // Classic ssh banner ends with '?' so the shape check rejects it.
        let mut w = PromptWatcher::new(Some(host(Some("pw"), Some("pp"))), Some("ovr".to_string()));
        assert!(
            feeds(
                &mut w,
                &[(at(0), "Are you sure you want to continue connecting (yes/no)? ")]
            )
            .is_empty()
        );
    }

    #[test]
    fn non_prompt_lines_are_ignored() {
        let mut w = PromptWatcher::new(Some(host(Some("pw"), Some("pp"))), None);
        assert!(
            feeds(
                &mut w,
                &[
                    (at(0), "Last login: Mon Jan 1 00:00:00 2024 from 10.0.0.1\n"),
                    (at(1), "Permission denied, please try again.\n"),
                    (at(2), "Enter the password of the encrypted key file\n"),
                ]
            )
            .is_empty()
        );
    }

    #[test]
    fn prompt_split_across_chunks_is_still_matched() {
        let mut w = PromptWatcher::new(Some(host(Some("pw"), None)), None);
        assert_eq!(
            feeds(&mut w, &[(at(0), "root@box's pass"), (at(1), "word: ")]),
            vec!["pw\r"]
        );
    }

    #[test]
    fn ansi_is_stripped_before_matching() {
        let mut w = PromptWatcher::new(Some(host(None, Some("hunter2"))), None);
        let chunk = "\x1b[?25l\x1b]0;user@box\x07\r\n\x1b[1;33mEnter passphrase\x1b[0m\x1bM for key '/x': ";
        assert_eq!(feeds(&mut w, &[(at(0), chunk)]), vec!["hunter2\r"]);
    }

    #[test]
    fn crlf_and_cr_become_newlines_and_only_last_line_counts() {
        let mut w = PromptWatcher::new(Some(host(Some("pw"), None)), None);
        assert_eq!(
            feeds(&mut w, &[(at(0), "banner\r\nsecond\rroot@example.com's password: \r\n")]),
            vec!["pw\r"]
        );
    }

    #[test]
    fn tail_buffer_is_capped() {
        let mut w = PromptWatcher::new(Some(host(Some("pw"), None)), None);
        let noise = "x".repeat(TAIL_BYTES * 2);
        assert!(!feeds(&mut w, &[(at(0), &noise), (at(1), "password: ")]).is_empty());
        assert!(w.tail.len() <= TAIL_BYTES);
    }

    #[test]
    fn max_answers_cap_per_kind() {
        let mut w = PromptWatcher::new(Some(host(Some("pw"), Some("pp"))), None);
        let mut items = Vec::new();
        for i in 0..(MAX_ANSWERS + 2) as u64 {
            items.push((at(1 + i * 2), "password: "));
        }
        let answered = feeds(&mut w, &items);
        assert_eq!(answered.len(), MAX_ANSWERS);
        // Per-kind: the passphrase kind still has its own budget.
        let mut items = Vec::new();
        for i in 0..(MAX_ANSWERS + 2) as u64 {
            items.push((at(100 + i * 2), "passphrase: "));
        }
        assert_eq!(feeds(&mut w, &items).len(), MAX_ANSWERS);
        assert_eq!(w.counts, [MAX_ANSWERS, MAX_ANSWERS]);
    }

    #[test]
    fn min_interval_gates_rapid_answers_without_consuming_the_cap() {
        let mut w = PromptWatcher::new(Some(host(Some("pw"), None)), None);
        let base = at(0);
        let answered = feeds(
            &mut w,
            &[
                (base, "password: "),
                (base + MIN_INTERVAL / 2, "password: "),
                (base + MIN_INTERVAL + Duration::from_millis(50), "password: "),
            ],
        );
        assert_eq!(answered, vec!["pw\r", "pw\r"]);
        assert_eq!(w.counts, [0, 2]);
        assert_eq!(w.last_answer, Some(base + MIN_INTERVAL + Duration::from_millis(50)));
    }

    #[test]
    fn answering_clears_the_tail_so_repeats_need_rereading() {
        let mut w = PromptWatcher::new(Some(host(Some("pw"), None)), None);
        assert_eq!(feeds(&mut w, &[(at(0), "password: ")]), vec!["pw\r"]);
        assert_eq!(w.tail, "");
        // The stale prompt is gone, so a follow-up chunk cannot re-answer it.
        assert!(feeds(&mut w, &[(at(5), "")]).is_empty());
    }

    #[test]
    fn no_vault_data_means_no_answer() {
        let mut w = PromptWatcher::new(None, None);
        assert!(feeds(&mut w, &[(at(0), "Enter passphrase for key: ")]).is_empty());
        assert!(feeds(&mut w, &[(at(1), "password: ")]).is_empty());
        assert_eq!(w.counts, [0, 0]);
    }

    // -- helpers ------------------------------------------------------------

    #[test]
    fn rstrip_matches_python_trailing_whitespace() {
        assert_eq!(rstrip_py("abc \t\r\n"), "abc");
        assert_eq!(rstrip_py("abc\u{1c}\u{1d}\u{1e}\u{1f}"), "abc");
        assert_eq!(rstrip_py("abc\u{a0}\u{3000}"), "abc");
        assert_eq!(rstrip_py("  keep  "), "  keep");
        assert_eq!(rstrip_py(""), "");
    }

    #[test]
    fn ansi_re_strips_csi_osc_and_fe() {
        assert_eq!(ansi_re().replace_all("\x1b[1;33mred\x1b[0m", ""), "red");
        assert_eq!(ansi_re().replace_all("\x1b]0;title\x07body", ""), "body");
        assert_eq!(ansi_re().replace_all("\x1b]0;title\x1b\\body", ""), "body");
        assert_eq!(ansi_re().replace_all("\x1bMbell", ""), "bell");
        assert_eq!(ansi_re().replace_all("a\x1b[38;5;196mb", ""), "ab");
        // A lone ESC that starts nothing is left alone.
        assert_eq!(ansi_re().replace_all("a\x1b", ""), "a\x1b");
    }

    #[test]
    fn terminal_size_respects_columns_and_lines() {
        let cases: HashMap<String, String> = HashMap::from([
            ("COLUMNS".to_string(), "  80  ".to_string()),
            ("LINES".to_string(), "24".to_string()),
        ]);
        let (cols, rows) = terminal_size_with(&|name| cases.get(&name).cloned());
        assert_eq!((cols, rows), (80, 24));

        // Non-positive / unparsable values fall back per dimension.
        let cases: HashMap<String, String> = HashMap::from([
            ("COLUMNS".to_string(), "0".to_string()),
            ("LINES".to_string(), "nope".to_string()),
        ]);
        let (cols, rows) = terminal_size_with(&|name| cases.get(&name).cloned());
        let (cc, cr) = crossterm::terminal::size().unwrap_or((DEFAULT_COLS, DEFAULT_ROWS));
        assert_eq!((cols, rows), (cc, cr));

        let (cols, rows) = terminal_size_with(&|_| None);
        assert!(cols > 0 && rows > 0);
    }

    #[test]
    fn ext_keys_and_control_keys_map_to_escape_sequences() {
        let key = |code| KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        };
        let bytes = |code: KeyCode| translate_key(key(code));
        assert_eq!(bytes(KeyCode::Up), Some(b"\x1b[A".to_vec()));
        assert_eq!(bytes(KeyCode::Down), Some(b"\x1b[B".to_vec()));
        assert_eq!(bytes(KeyCode::Left), Some(b"\x1b[D".to_vec()));
        assert_eq!(bytes(KeyCode::Right), Some(b"\x1b[C".to_vec()));
        assert_eq!(bytes(KeyCode::Home), Some(b"\x1b[H".to_vec()));
        assert_eq!(bytes(KeyCode::End), Some(b"\x1b[F".to_vec()));
        assert_eq!(bytes(KeyCode::PageUp), Some(b"\x1b[5~".to_vec()));
        assert_eq!(bytes(KeyCode::PageDown), Some(b"\x1b[6~".to_vec()));
        assert_eq!(bytes(KeyCode::Insert), Some(b"\x1b[2~".to_vec()));
        assert_eq!(bytes(KeyCode::Delete), Some(b"\x1b[3~".to_vec()));
        assert_eq!(bytes(KeyCode::Backspace), Some(b"\x7f".to_vec()));
        assert_eq!(bytes(KeyCode::Enter), Some(b"\r".to_vec()));
        assert_eq!(bytes(KeyCode::Tab), Some(b"\t".to_vec()));
        assert_eq!(bytes(KeyCode::Char('a')), Some(b"a".to_vec()));
        assert_eq!(bytes(KeyCode::Esc), None);
        assert_eq!(bytes(KeyCode::F(1)), None);

        // Shifted letters still pass through (msvcrt hands back 'A').
        assert_eq!(
            translate_key(KeyEvent {
                code: KeyCode::Char('A'),
                modifiers: KeyModifiers::SHIFT,
                kind: KeyEventKind::Press,
                state: KeyEventState::NONE,
            }),
            Some(b"A".to_vec())
        );
        // Ctrl+C becomes the ETX byte; other Ctrl combos are dropped.
        assert_eq!(
            translate_key(KeyEvent {
                code: KeyCode::Char('c'),
                modifiers: KeyModifiers::CONTROL,
                kind: KeyEventKind::Press,
                state: KeyEventState::NONE,
            }),
            Some(vec![0x03])
        );
        assert_eq!(
            translate_key(KeyEvent {
                code: KeyCode::Char('x'),
                modifiers: KeyModifiers::CONTROL,
                kind: KeyEventKind::Press,
                state: KeyEventState::NONE,
            }),
            None
        );
        // Release events must not double-send on Windows.
        assert_eq!(
            translate_key(KeyEvent {
                code: KeyCode::Char('a'),
                modifiers: KeyModifiers::NONE,
                kind: KeyEventKind::Release,
                state: KeyEventState::NONE,
            }),
            None
        );
    }

    #[test]
    fn resolve_host_without_id_skips_the_vault() {
        assert!(resolve_host(None).is_none());
        assert!(resolve_host(Some("")).is_none());
    }

    #[test]
    fn vault_panics_degrade_to_no_keychain() {
        // vault::load is currently todo!(); the panic must not escape.
        assert!(resolve_host(Some("host-1")).is_none());
    }
}
