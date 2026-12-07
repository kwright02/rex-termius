//! ANSI/SGR helpers.
//!
//! The renderer deliberately builds the *same* escape sequences the Python TUI
//! (`bin/termius_tui.py`) wrote straight to stdout. That keeps the hard-won
//! alignment maths identical: every card line is exactly `cw` visible
//! characters, so the `┌`/`│`/`└` frame columns line up across a grid row.
//! The lines are then parsed back into styled segments and painted into a
//! ratatui buffer (which ratatui diffs against the previous frame).

use std::sync::OnceLock;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};

pub const DIM: &str = "\x1b[38;5;244m";
pub const RST: &str = "\x1b[0m";

/// Accent colours cycled through by group/card name, mirroring `ACCENTS`.
pub const ACCENTS: [u8; 8] = [75, 114, 214, 170, 186, 147, 81, 222];

pub fn fg(c: u8) -> String {
    format!("\x1b[38;5;{c}m")
}

/// Python `accent()`: accent colour index from the utf-8 byte sum of a name.
pub fn accent(name: &str) -> u8 {
    let sum: usize = name.as_bytes().iter().map(|b| *b as usize).sum();
    ACCENTS[sum % ACCENTS.len()]
}

/// Python `str.isprintable()` for the characters a vault can plausibly contain:
/// a space counts; control characters, all whitespace, format characters
/// (zero-width, bidi controls, BOM...), soft hyphen and private-use code
/// points do not. Unassigned code points are the one class Python excludes and
/// we cannot detect without unicode tables; they never occur in vault data.
fn py_printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    if c.is_control() || c.is_whitespace() {
        return false;
    }
    !matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{070f}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e000}'..='\u{f8ff}'
            | '\u{f0000}'..='\u{ffffd}'
            | '\u{100000}'..='\u{10fffd}'
    )
}

/// Python `clean()`: keep only printable characters (a space counts, other
/// whitespace and control characters do not; emoji count).
pub fn clean(s: &str) -> String {
    s.chars().filter(|&c| py_printable(c)).collect()
}

/// Python's `round()`: banker's rounding (ties to even), which `f64::round`
/// does not do.
pub fn py_round(x: f64) -> f64 {
    x.round_ties_even()
}

/// `str.ljust(width)`: character based, never truncates.
pub fn ljust(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n >= w {
        s.to_string()
    } else {
        let mut out = String::with_capacity(s.len() + (w - n));
        out.push_str(s);
        out.extend(std::iter::repeat_n(' ', w - n));
        out
    }
}

/// Python `s[:n]` for any `n`: a positive `n` keeps the first `n` characters,
/// a negative `n` drops that many characters from the end, and `0` (or a
/// negative beyond the length) yields an empty string.
pub fn clip(s: &str, n: i64) -> String {
    let len = s.chars().count() as i64;
    let keep = if n < 0 { (len + n).max(0) } else { n.min(len) };
    s.chars().take(keep as usize).collect()
}

/// Python `vlen()`: visible length after stripping escape sequences.
pub fn vlen(s: &str) -> usize {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[)\]][0-9A-B]").expect("valid vlen regex")
    });
    re.replace_all(s, "").chars().count()
}

/// Display width in terminal columns: like [`vlen`] but wide graphemes (emoji)
/// count 2, which is how the console — and ratatui's painter — advance.
/// Test-only: it mirrors what `paint_line` actually consumes.
#[cfg(test)]
pub fn dwidth(s: &str) -> usize {
    parse(s)
        .iter()
        .map(|seg| ratatui::text::Span::raw(&seg.text).width())
        .sum()
}

/// A run of text with the style it should be painted with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seg {
    pub text: String,
    pub style: Style,
}

/// Parse an ANSI string (SGR colours + reverse video) into styled segments.
///
/// Unknown CSI / charset selects are swallowed exactly like [`vlen`] does, so
/// both agree on what is "visible".
pub fn parse(s: &str) -> Vec<Seg> {
    let mut segs: Vec<Seg> = Vec::new();
    let mut style = Style::default();
    let mut buf = String::new();
    let mut i = 0usize;
    while i < s.len() {
        let c = s[i..].chars().next().expect("byte on a char boundary");
        let clen = c.len_utf8();
        if c == '\x1b' {
            if let Some((params, final_byte, next)) = csi_at(s, i) {
                if final_byte == 'm' {
                    if !buf.is_empty() {
                        segs.push(Seg { text: std::mem::take(&mut buf), style });
                    }
                    style = apply_sgr(style, params);
                }
                i = next;
                continue;
            }
            if let Some(next) = charset_at(s, i) {
                i = next;
                continue;
            }
            // A stray escape is not printable; Python's clean() would drop it.
            i += clen;
            continue;
        }
        buf.push(c);
        i += clen;
    }
    if !buf.is_empty() {
        segs.push(Seg { text: buf, style });
    }
    segs
}

/// Match `ESC [ params final` (params are `[0-9;?]`) the way `vlen`'s regex does.
fn csi_at(s: &str, at: usize) -> Option<(&str, char, usize)> {
    let rest = &s[at..];
    if !rest.starts_with("\x1b[") {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut j = 2usize;
    while j < bytes.len() && matches!(bytes[j], b'0'..=b'9' | b';' | b'?') {
        j += 1;
    }
    let final_byte = rest[j..].chars().next()?;
    if !final_byte.is_ascii_alphabetic() {
        return None;
    }
    let params = &rest[2..j];
    Some((params, final_byte, at + j + final_byte.len_utf8()))
}

/// Match `ESC ) d` / `ESC ] B` style charset selects (`\x1b[)\]][0-9A-B]`).
fn charset_at(s: &str, at: usize) -> Option<usize> {
    let rest = &s[at..];
    let mut chars = rest.chars();
    if chars.next() != Some('\x1b') {
        return None;
    }
    let mid = chars.next()?;
    if mid != ')' && mid != ']' {
        return None;
    }
    let third = chars.next()?;
    if !third.is_ascii_digit() && !matches!(third, 'A'..='B') {
        return None;
    }
    Some(at + 1 + '\x1b'.len_utf8() + mid.len_utf8() + third.len_utf8())
}

fn apply_sgr(style: Style, params: &str) -> Style {
    let mut st = style;
    let codes: Vec<u16> = params.split(';').map(|p| p.parse().unwrap_or(0)).collect();
    let mut k = 0usize;
    while k < codes.len() {
        match codes[k] {
            0 => st = Style::default(),
            1 => st = st.add_modifier(Modifier::BOLD),
            22 => st = st.remove_modifier(Modifier::BOLD),
            7 => st = st.add_modifier(Modifier::REVERSED),
            27 => st = st.remove_modifier(Modifier::REVERSED),
            39 => st.fg = None,
            49 => st.bg = None,
            c @ (30..=37) => st.fg = Some(Color::Indexed(c as u8)),
            c @ (40..=47) => st.bg = Some(Color::Indexed(c as u8)),
            c @ (90..=97) => st.fg = Some(Color::Indexed(c as u8 - 90 + 8)),
            c @ (100..=107) => st.bg = Some(Color::Indexed(c as u8 - 100 + 8)),
            c @ (38 | 48) if codes.get(k + 1) == Some(&5) => {
                let idx = codes.get(k + 2).copied().unwrap_or(0) as u8;
                let color = Some(Color::Indexed(idx));
                if c == 38 {
                    st.fg = color;
                } else {
                    st.bg = color;
                }
                k += 2;
            }
            _ => {}
        }
        k += 1;
    }
    st
}

/// Paint one already-rendered line onto row `y` of `buf`.
///
/// Cells the line does not reach keep whatever they had; the caller clears the
/// buffer first (`Frame::buffer_mut()` arrives reset from ratatui's diff).
pub fn paint_line(buf: &mut Buffer, y: u16, line: &str) {
    if y >= buf.area.bottom() || buf.area.width == 0 {
        return;
    }
    let mut x = buf.area.left();
    for seg in parse(line) {
        if seg.text.is_empty() {
            continue;
        }
        let (nx, _) = buf.set_stringn(x, y, seg.text, usize::MAX, seg.style);
        if nx == x {
            break; // no room left in the buffer
        }
        x = nx;
    }
}

/// Paint a whole screenful (one entry per row, starting at the buffer's top).
pub fn paint_lines(buf: &mut Buffer, lines: &[String], area: Rect) {
    if buf.area.width == 0 || buf.area.height == 0 {
        return;
    }
    for (i, line) in lines.iter().enumerate() {
        let y = buf.area.top() + i as u16;
        if y >= area.bottom() {
            break;
        }
        paint_line(buf, y, line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlen_strips_sgr() {
        assert_eq!(vlen("\x1b[38;5;75mTERM\x1b[0m"), 4);
        assert_eq!(vlen("plain"), 5);
    }

    #[test]
    fn parse_applies_colours_and_reverse() {
        let segs = parse("\x1b[7mSEL\x1b[0m dim");
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].text, "SEL");
        assert!(segs[0].style.add_modifier.contains(Modifier::REVERSED));
        assert_eq!(segs[1].text, " dim");
        assert_eq!(segs[1].style, Style::default());
    }

    #[test]
    fn parse_256_colour() {
        let segs = parse(&format!("{}AB", fg(222)));
        assert_eq!(segs[0].style.fg, Some(Color::Indexed(222)));
        assert_eq!(segs[0].text, "AB");
    }

    #[test]
    fn ljust_and_clip() {
        assert_eq!(ljust("ab", 4), "ab  ");
        assert_eq!(ljust("abcdef", 4), "abcdef");
        assert_eq!(clip("abcdef", 3), "abc");
        assert_eq!(clip("abcdef", 100), "abcdef");
        // Python `s[:n]` with a negative n drops n chars from the end.
        assert_eq!(clip("abcdef", -1), "abcde");
        assert_eq!(clip("abcdef", -100), "");
    }

    #[test]
    fn clean_drops_what_python_isprintable_rejects() {
        assert_eq!(clean("a b"), "a b");
        assert_eq!(clean("a\tb\nc\u{7f}d"), "abcd");
        // Zero-width / bidi / BOM / soft-hyphen / private-use are format chars.
        assert_eq!(clean("a\u{200b}b\u{202e}c\u{feff}d\u{ad}e\u{e000}f"), "abcdef");
        // Emoji and CJK are printable in Python, so they survive.
        assert_eq!(clean("🚀日本語"), "🚀日本語");
    }

    #[test]
    fn accent_is_stable_and_in_palette() {
        let a = accent("home-server");
        assert!(ACCENTS.contains(&a));
        assert_eq!(a, accent("home-server"));
    }
}
