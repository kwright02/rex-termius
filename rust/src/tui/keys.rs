//! crossterm key events → the Python's `handle_key` / `handle_ext` inputs.

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use super::render::Ui;

/// Deliver one key press to the UI. Returns `true` when the UI should quit.
pub fn handle(ui: &mut Ui, ev: &KeyEvent) -> bool {
    if matches!(ev.kind, KeyEventKind::Release) {
        return false;
    }
    let ctrl = ev.modifiers.contains(KeyModifiers::CONTROL);
    match ev.code {
        KeyCode::Char(c) if ctrl => {
            // msvcrt delivered a single control byte for these (0x03, 0x13…);
            // crossterm reports the letter plus the CONTROL modifier.
            if let Some(code) = control_code(c) {
                return ui.handle_key(code);
            }
            false
        }
        KeyCode::Char(c) if ev.modifiers.contains(KeyModifiers::ALT) => {
            // Windows/VT both surface Alt+<c> as ESC followed by <c>.
            if ui.handle_key('\x1b') {
                return true;
            }
            ui.handle_key(c)
        }
        KeyCode::Char(c) => ui.handle_key(c),
        KeyCode::Enter => ui.handle_key('\r'),
        KeyCode::Backspace => ui.handle_key('\x7f'),
        KeyCode::Tab => {
            ui.handle_tab(false);
            false
        }
        KeyCode::BackTab => {
            ui.handle_tab(true);
            false
        }
        KeyCode::Esc => ui.handle_key('\x1b'),
        KeyCode::Up => ext(ui, 'H'),
        KeyCode::Down => ext(ui, 'P'),
        KeyCode::Left => ext(ui, 'K'),
        KeyCode::Right => ext(ui, 'M'),
        KeyCode::PageUp => ext(ui, 'I'),
        KeyCode::PageDown => ext(ui, 'Q'),
        KeyCode::Home => ext(ui, 'G'),
        KeyCode::End => ext(ui, 'O'),
        KeyCode::Insert => ext(ui, 'R'),
        KeyCode::Delete => ext(ui, 'S'),
        // F-keys etc.: the Python read them as an extended pair that
        // `handle_ext` ignored.
        _ => false,
    }
}

fn ext(ui: &mut Ui, c2: char) -> bool {
    ui.handle_ext(c2);
    false
}

/// Ctrl+<letter> → the byte msvcrt would have produced.
fn control_code(c: char) -> Option<char> {
    let lower = c.to_ascii_lowercase();
    if lower.is_ascii_lowercase() {
        char::from_u32(lower as u32 - 'a' as u32 + 1)
    } else {
        match c {
            '@' | ' ' => Some('\0'),
            '[' => Some('\x1b'),
            '\\' => Some('\x1c'),
            ']' => Some('\x1d'),
            '^' => Some('\x1e'),
            // The Windows console sends 0x1F for Ctrl+_ and Ctrl+/, and 0x7F
            // only for Ctrl+Backspace (which crossterm reports as Backspace).
            '_' | '?' => Some('\x1f'),
            _ => None,
        }
    }
}
