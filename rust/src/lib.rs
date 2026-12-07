//! termius-rs library: Termius vault reader, grid TUI, keychain agent.
//!
//! Two console binaries consume this lib:
//!   termius-rs     — tui/agent panes (console subsystem) + manual vault CLI
//!   termius-vault  — windowless vault CLI for Rex server-side exec

pub mod agent;
pub mod cli;
pub mod tui;
pub mod vault;
