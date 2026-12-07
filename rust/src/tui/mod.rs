//! Host-grid TUI. Port of bin/termius_tui.py.
//!
//! Layout/colour strings are produced by [`render::Ui`] exactly as the Python
//! wrote them; [`ansi`] parses those strings back into styled cells and paints
//! them into a ratatui buffer, and the event loop below reproduces the Python's
//! render → (key | resize | picker result | Esc-arm expiry) wait cycle.

mod ansi;
mod demo;
mod keys;
mod render;
mod rex;

use std::error::Error;
use std::io::{self, Write};
use std::sync::mpsc;
use std::time::Duration;

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::terminal::{
    DisableLineWrap, EnableLineWrap, EnterAlternateScreen, LeaveAlternateScreen,
    disable_raw_mode, enable_raw_mode,
};
use crossterm::{execute, terminal};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use ratatui::Terminal;

use render::PickerResult;

/// One animation/poll tick, matching the Python's `time.sleep(0.06)`.
const POLL: Duration = Duration::from_millis(60);
/// A stale Esc arm (Python: `time.time() - armed > 3`).
const ARM_TTL: Duration = Duration::from_secs(3);

/// Enter/leave raw mode + alternate screen, like the Python's `main()`.
struct Guard;

impl Guard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut out = io::stdout().lock();
        execute!(out, EnterAlternateScreen, DisableLineWrap, Hide)?;
        out.flush()?;
        Ok(Guard)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // Python restores the screen in a `finally`, ignoring failures.
        let mut out = io::stdout().lock();
        let _ = execute!(out, Show, EnableLineWrap, LeaveAlternateScreen);
        let _ = out.flush();
        let _ = disable_raw_mode();
        drop(out);
        // Opsec: the pane is closing, so no decrypted vault data stays on disk.
        crate::vault::purge_cache(None);
    }
}

pub fn run(demo: bool) -> Result<(), Box<dyn Error + Send + Sync>> {
    let _guard = Guard::enter()?;
    let mut term = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let (tx, rx) = mpsc::channel::<Option<PickerResult>>();

    let mut ui = render::Ui::new(Vec::new(), "popover", demo);
    ui.picker_tx = Some(tx);
    if demo {
        ui.hosts = demo::demo_hosts();
        ui.reindex();
        ui.msg = format!("loaded {} hosts", ui.hosts.len());
    } else {
        ui.reload();
    }

    let mut size = terminal::size().unwrap_or((80, 24));
    ui.set_size(size.0 as usize, size.1 as usize);
    term.resize(Rect::new(0, 0, size.0, size.1))?;

    loop {
        let lines = ui.render_lines();
        term.draw(|frame| render::paint(frame, &lines))?;

        let mut key = None;
        loop {
            if event::poll(POLL)? {
                match event::read()? {
                    // Press and Repeat: msvcrt reported auto-repeat as ordinary
                    // keystrokes, so a held arrow keeps moving the selection.
                    Event::Key(k)
                        if matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                    {
                        key = Some(k);
                        break;
                    }
                    Event::Resize(_, _) => break,
                    _ => continue,
                }
            }
            if terminal::size().unwrap_or(size) != size {
                break;
            }
            if let Ok(res) = rx.try_recv() {
                ui.apply_picker(res);
                break;
            }
            if let Some(armed) = ui.armed
                && armed.elapsed() > ARM_TTL
            {
                ui.armed = None;
            }
        }

        match key {
            Some(k) => {
                if keys::handle(&mut ui, &k) {
                    break;
                }
            }
            None => {
                let new = terminal::size().unwrap_or(size);
                if new != size {
                    size = new;
                    ui.set_size(new.0 as usize, new.1 as usize);
                    term.resize(Rect::new(0, 0, new.0, new.1))?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

