//! `rex` CLI subprocess calls (Python `_rex_result` / `connect`).

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Do not allocate a console window for the child (Windows only).
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Python `rex_cli()`: env override, then the installed Rex CLI, then PATH.
pub fn rex_cli() -> String {
    if let Ok(p) = std::env::var("REX_TERMIUS_CLI")
        && !p.is_empty()
    {
        return p;
    }
    if let Ok(la) = std::env::var("LOCALAPPDATA")
        && !la.is_empty()
    {
        let cand = std::path::Path::new(&la)
            .join("Superlogical")
            .join("Rex")
            .join("rex.com");
        if cand.exists() {
            return cand.to_string_lossy().into_owned();
        }
    }
    which("rex").unwrap_or_else(|| "rex".to_string())
}

/// Minimal `shutil.which("rex")`: look for an executable on PATH.
fn which(prog: &str) -> Option<String> {
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
            .split(';')
            .filter(|e| !e.is_empty())
            .map(|e| e.to_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&std::env::var("PATH").unwrap_or_default()) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for ext in &exts {
            let name = if ext.is_empty() {
                prog.to_string()
            } else {
                format!("{prog}{ext}")
            };
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn spawn_captured(prog: &str, args: &[String]) -> std::io::Result<std::process::Child> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.spawn()
}

/// Spawn, feed `stdin`, and collect stdout/stderr, killing the child on timeout.
fn run(prog: &str, args: &[String], stdin: &[u8], timeout: Duration) -> Result<Output, String> {
    let mut child = spawn_captured(prog, args)
        .map_err(|e| format!("{prog}: {e}"))?;
    {
        let mut si = child.stdin.take();
        if let Some(w) = si.as_mut() {
            let _ = w.write_all(stdin);
            let _ = w.flush();
        }
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("rex do timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("rex: {e}"));
            }
        }
    };
    let out = child
        .wait_with_output()
        .map_err(|e| format!("rex: {e}"))?;
    Ok(Output {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

#[derive(Debug)]
struct Output {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Python `_rex_result()`: `rex do <action> --json [--args -]` → parsed JSON.
pub fn rex_do(action: &str, payload: Option<serde_json::Value>, timeout: Duration) -> Result<serde_json::Value, String> {
    let prog = rex_cli();
    let mut args = vec!["do".to_string(), action.to_string(), "--json".to_string()];
    let mut stdin = Vec::new();
    if let Some(p) = payload {
        args.push("--args".to_string());
        args.push("-".to_string());
        stdin = serde_json::to_vec(&p).unwrap_or_default();
    }
    let out = run(&prog, &args, &stdin, timeout)?;
    if out.code != 0 {
        let err = out.stderr.trim();
        return Err(if err.is_empty() {
            format!("rex do {action} exited {}", out.code)
        } else {
            err.to_string()
        });
    }
    let text = &out.stdout;
    let i = text
        .find('{')
        .ok_or_else(|| format!("no JSON result from rex do {action}"))?;
    let mut vals = serde_json::Deserializer::from_str(&text[i..]).into_iter::<serde_json::Value>();
    vals.next()
        .ok_or_else(|| format!("no JSON result from rex do {action}"))?
        .map_err(|e| format!("no JSON result from rex do {action}: {e}"))
}

/// Python `connect()`'s subprocess: `rex do termius_launch --args -`.
pub fn termius_launch(args: serde_json::Value) -> Result<(), String> {
    let prog = rex_cli();
    let argv = vec![
        "do".to_string(),
        "termius_launch".to_string(),
        "--args".to_string(),
        "-".to_string(),
    ];
    let stdin = serde_json::to_vec(&args).unwrap_or_default();
    let out = run(&prog, &argv, &stdin, Duration::from_secs(60))?;
    if out.code != 0 {
        let err = out.stderr.trim();
        return Err(if err.is_empty() {
            format!("rex do exited {}", out.code)
        } else {
            err.to_string()
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rex_cli_honours_env_override() {
        // Serialised through a lock so it cannot race other tests that read env.
        let _g = crate::tui::tests::ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: the lock above serialises every env mutation in this crate.
        unsafe { std::env::set_var("REX_TERMIUS_CLI", r"C:\fake\rex.com") };
        assert_eq!(rex_cli(), r"C:\fake\rex.com");
        // SAFETY: see above.
        unsafe { std::env::remove_var("REX_TERMIUS_CLI") };
    }

    #[test]
    fn rex_cli_falls_back_to_rex() {
        let _g = crate::tui::tests::ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: see above.
        unsafe { std::env::remove_var("REX_TERMIUS_CLI") };
        // Whatever is on PATH, the result must be non-empty.
        assert!(!rex_cli().is_empty());
    }

    #[test]
    fn missing_executable_reports_an_error() {
        let err = run(r"Z:\definitely\not\here.exe", &[], &[], Duration::from_millis(50))
            .expect_err("missing exe must fail");
        assert!(err.contains("definitely") || err.contains("rex"), "{err}");
    }
}
