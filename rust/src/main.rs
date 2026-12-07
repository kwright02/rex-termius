//! termius-rs: Termius vault reader, grid TUI, and keychain session agent.
//!
//! argv is dispatched directly:
//!   termius-rs hosts|keys|key|keyfile|stats|purge-cache [...]   (vault CLI)
//!   termius-rs tui [--demo]
//!   termius-rs agent [opts] -- COMMAND...

use std::process::ExitCode;

use termius_rs::{agent, cli, tui};

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let code = match argv.first().map(|s| s.as_str()) {
        Some("tui") => match tui::run(argv.iter().any(|a| a == "--demo")) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("termius-rs: {e}");
                1
            }
        },
        Some("agent") => agent::run(&argv[1..]),
        Some("hosts") | Some("keys") | Some("key") | Some("keyfile") | Some("stats")
        | Some("purge-cache") => cli::vault_main(&argv),
        Some("help") | Some("--help") | None => {
            eprintln!(
                "usage: termius-rs <hosts|keys|key|keyfile|stats|purge-cache|tui|agent> [...]"
            );
            2
        }
        Some(other) => {
            eprintln!("termius-rs: unknown command {other:?}");
            2
        }
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}
