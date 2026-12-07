//! Windowless vault CLI for Rex server-side exec (replaces pythonw runs).
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let code = match argv.first().map(|s| s.as_str()) {
        Some("hosts") | Some("keys") | Some("key") | Some("keyfile") | Some("stats")
        | Some("purge-cache") => termius_rs::cli::vault_main(&argv),
        _ => {
            eprintln!("usage: termius-vault <hosts|keys|key|keyfile|stats|purge-cache> [...]");
            2
        }
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}
