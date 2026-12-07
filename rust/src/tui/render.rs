//! Screen model — the Rust mirror of the `Ui` class in `bin/termius_tui.py`.
//!
//! Every observable string the Python wrote to stdout is reproduced here, then
//! painted into a ratatui buffer (see [`super::ansi`]).

use std::collections::HashSet;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use crate::vault::Host;

use super::ansi::{DIM, RST, accent, clean, clip, fg, ljust, paint_lines, py_round, vlen};
use super::rex;

pub const MODES: [&str; 3] = ["popover", "split", "window"];
pub const SIDEBAR_W: usize = 22;
pub const CARD_W: usize = 42;
pub const CARD_H: usize = 4;

const TAG_C: u8 = 175;
const KEY_C: u8 = 222;
const PW_C: u8 = 180;
const KEY_IC: &str = "🔑";
const PW_IC: &str = "🔒";
/// `INV = "\x1b[7m \x1b[0m"` — the block cursor at the end of the filter line.
const INV: &str = "\x1b[7m \x1b[0m";

/// `self.tag_q`: `Off` = text filter, `Entry(s)` = tag entry in progress.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum TagQ {
    #[default]
    Off,
    Entry(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geom {
    pub cols_n: usize,
    pub cw: usize,
    pub grid_rows: usize,
    pub body_rows: usize,
    pub page: usize,
    pub sb: bool,
}

/// What a native picker (`rex do termius_ui_mode` / `termius_ui_tags`) returned.
pub type PickerResult = (String, serde_json::Value);

pub struct Ui {
    pub hosts: Vec<Host>,
    pub groups: Vec<String>,
    pub group_sel: usize,
    pub query: String,
    pub tag_q: TagQ,
    pub sel: usize,
    pub top: usize,
    pub tag_filter: Vec<String>,
    pub all_tags: Vec<String>,
    pub msg: String,
    pub mode: String,
    pub error: String,
    pub demo: bool,
    pub cols: usize,
    pub rows: usize,
    /// Esc-chicken arm timestamp (`None` = unarmed).
    pub armed: Option<Instant>,
    pub picker_kind: Option<String>,
    pub picker_tx: Option<Sender<Option<PickerResult>>>,
}

impl Ui {
    pub fn new(hosts: Vec<Host>, mode: &str, demo: bool) -> Self {
        let mut ui = Ui {
            hosts,
            groups: Vec::new(),
            group_sel: 0,
            query: String::new(),
            tag_q: TagQ::Off,
            sel: 0,
            top: 0,
            tag_filter: Vec::new(),
            all_tags: Vec::new(),
            msg: String::new(),
            mode: normalise_mode(mode),
            error: String::new(),
            demo,
            cols: 80,
            rows: 24,
            armed: None,
            picker_kind: None,
            picker_tx: None,
        };
        ui.reindex();
        ui
    }

    pub fn set_size(&mut self, cols: usize, rows: usize) {
        self.cols = cols.max(1);
        self.rows = rows.max(1);
    }

    // -- data ---------------------------------------------------------------

    /// Recompute `groups`/`all_tags` from `hosts` (the tail of Python `reload()`).
    pub fn reindex(&mut self) {
        let mut tags: Vec<String> = self.hosts.iter().flat_map(|h| h.tags.clone()).collect();
        tags.sort();
        tags.dedup();
        self.all_tags = tags;
        let mut groups: Vec<String> = self
            .hosts
            .iter()
            .map(|h| h.group.clone())
            .filter(|g| !g.is_empty())
            .collect();
        groups.sort();
        groups.dedup();
        self.groups = groups;
        if self.group_sel > self.groups.len() {
            self.group_sel = 0;
        }
        self.sel = 0;
    }

    /// Python `reload()`: re-read the vault (a no-op refresher in demo mode).
    pub fn reload(&mut self) {
        self.error = String::new();
        if self.demo {
            // Demo never touches the vault: the built-in fixtures stay put.
            self.reindex();
            self.msg = format!("loaded {} hosts", self.hosts.len());
            return;
        }
        match crate::vault::load(None, None, false) {
            Ok(model) => {
                crate::vault::purge_cache(None);
                let mut hosts = model.hosts;
                for h in &mut hosts {
                    if h.port == 0 {
                        h.port = 22;
                    }
                }
                hosts.sort_by_cached_key(|h| label_of(h).to_lowercase());
                self.hosts = hosts;
                self.reindex();
                self.msg = format!("loaded {} hosts", self.hosts.len());
            }
            Err(e) => {
                self.hosts.clear();
                self.groups.clear();
                self.error = format!("VaultError: {e}");
            }
        }
    }

    fn in_group(&self, h: &Host) -> bool {
        if self.group_sel == 0 {
            return true;
        }
        let g = &self.groups[self.group_sel - 1];
        h.group == *g || h.group.starts_with(&format!("{g}/"))
    }

    pub fn visible(&self) -> Vec<Host> {
        let mut out: Vec<Host> = self.hosts.iter().filter(|h| self.in_group(h)).cloned().collect();
        if !self.tag_filter.is_empty() {
            let want: HashSet<String> = self.tag_filter.iter().map(|t| t.to_lowercase()).collect();
            out.retain(|h| {
                let have: HashSet<String> = h.tags.iter().map(|t| t.to_lowercase()).collect();
                want.is_subset(&have)
            });
        }
        let q = self.query.to_lowercase();
        if q.is_empty() {
            return out;
        }
        let words: Vec<&str> = q.split_whitespace().collect();
        out.retain(|h| {
            let hay = format!(
                "{} {} {} {} {}",
                h.label,
                h.address,
                h.username,
                h.group,
                h.tags.join(" ")
            )
            .to_lowercase();
            words.iter().all(|w| hay.contains(w))
        });
        out
    }

    pub fn count_for(&self, idx: usize) -> usize {
        if idx == 0 {
            return self.hosts.len();
        }
        let g = &self.groups[idx - 1];
        self.hosts
            .iter()
            .filter(|h| h.group == *g || h.group.starts_with(&format!("{g}/")))
            .count()
    }

    /// Python `geom()`.
    pub fn geom(&self) -> Option<Geom> {
        let gw = self.cols as i64 - SIDEBAR_W as i64 - 1;
        if gw < 24 {
            return None;
        }
        let gw = gw as usize;
        let cols_n = (gw / (CARD_W + 1)).max(1);
        let cw = ((gw - (cols_n - 1)) / cols_n).clamp(12, CARD_W);
        let used = cols_n * cw + (cols_n - 1);
        let mut body_rows = self.rows as i64 - 3 - i64::from(!self.msg.is_empty());
        if self.rows >= 18 {
            body_rows -= 2; // host-preview drawer
        }
        if self.side_hidden() {
            body_rows -= 1; // reserved group line
        }
        let body_rows = body_rows.max(0) as usize;
        let grid_rows = (body_rows / CARD_H).max(1);
        Some(Geom {
            cols_n,
            cw,
            grid_rows,
            body_rows,
            page: cols_n * grid_rows,
            sb: gw > used,
        })
    }

    // -- rendering ----------------------------------------------------------

    /// Build one frame: one string per screen row, ANSI included (rows past the
    /// content are simply absent, which is what the Python's `_write` cleared).
    pub fn render_lines(&mut self) -> Vec<String> {
        let cols = self.cols;
        let rows = self.rows;
        let mut o: Vec<String> = Vec::new();
        let shown = self.visible();
        if self.sel >= shown.len() {
            self.sel = shown.len().saturating_sub(1);
        }

        let brand = "\x1b[1m\x1b[38;5;75m TERM \x1b[38;5;220mTermius\x1b[0m";
        let counts = format!("  {}/{} hosts", shown.len(), self.hosts.len());
        let badge = if self.demo {
            "  \x1b[38;5;203mDEMO\x1b[0m".to_string()
        } else {
            String::new()
        };
        let mut tail = format!("open: \x1b[1m\x1b[38;5;114m{}\x1b[0m", self.mode);
        let mut head = format!("{brand}{counts}{badge}");
        if vlen(&head) + vlen(&tail) + 2 > cols {
            head = format!("{brand}{badge}");
        }
        if vlen(&head) + vlen(&tail) + 2 > cols {
            head = " \x1b[1mTERM\x1b[0m".to_string();
            let n = (cols as i64 - vlen(&head) as i64 - 2).max(1);
            tail = format!("open: {}", clip(&clean(&self.mode), n));
        }
        let pad = (cols as i64 - 1 - vlen(&head) as i64 - vlen(&tail) as i64).max(1) as usize;
        o.push(format!("{head}{}{tail}", " ".repeat(pad)));

        let mut line = match &self.tag_q {
            TagQ::Off => format!(" {DIM}filter>{RST} {}{INV}", clean(&self.query)),
            TagQ::Entry(t) => format!(" {DIM}tag>{RST} #{}{INV}", clean(t)),
        };
        if !self.tag_filter.is_empty() {
            let chips = clip(
                &self
                    .tag_filter
                    .iter()
                    .take(6)
                    .map(|t| format!("#{}", clean(t)))
                    .collect::<Vec<_>>()
                    .join(" "),
                cols as i64 - 20,
            );
            line += &format!("  {DIM}│{RST} {}{chips}{RST}", fg(TAG_C));
        }
        o.push(line);

        if !self.error.is_empty() {
            o.push(String::new());
            o.push(format!(
                " \x1b[31m{}\x1b[0m",
                clip(&self.error, cols as i64 - 2)
            ));
            o.push(" Ctrl+R retry   Ctrl+C quit".to_string());
            return clamp_rows(o, rows);
        }

        match self.geom() {
            None => {
                self.draw_sidebar_wide(&mut o, rows as i64 - 3 - i64::from(!self.msg.is_empty()))
            }
            Some(g) => {
                self.draw_body(&mut o, &g, &shown);
                if rows >= 18 {
                    self.draw_drawer(&mut o, cols, &shown);
                }
                if self.side_hidden() {
                    let grp = if self.group_sel == 0 {
                        "All".to_string()
                    } else {
                        clean(&self.groups[self.group_sel - 1])
                    };
                    o.push(format!(
                        " {DIM}group:{RST} \x1b[1m{}\x1b[0m",
                        clip(&grp, cols as i64 - 9)
                    ));
                }
            }
        }

        if !self.msg.is_empty() {
            o.push(format!("{}{}\x1b[0m", fg(114), clip(&self.msg, cols as i64 - 1)));
        }
        self.draw_status(&mut o, cols, self.geom(), &shown);
        clamp_rows(o, rows)
    }

    fn draw_sidebar_wide(&self, o: &mut Vec<String>, body_rows: i64) {
        let cols = self.cols;
        let (name_w, hidden) = self.side_metrics(cols.saturating_sub(1));
        let entries = self.sidebar_entries();
        for r in 0..body_rows.max(0) as usize {
            if r < entries.len() {
                let (name, idx) = &entries[r];
                let (colored, plain) = self.side_text(name, *idx, cols - 1, name_w, hidden);
                if *idx == self.group_sel {
                    o.push(format!("\x1b[7m{plain}\x1b[0m"));
                } else {
                    o.push(colored);
                }
            } else {
                o.push(String::new());
            }
        }
    }

    fn draw_body(&mut self, o: &mut Vec<String>, g: &Geom, shown: &[Host]) {
        let cols_n = g.cols_n;
        let cw = g.cw;
        if !shown.is_empty() {
            let sel_row = self.sel / cols_n;
            if sel_row < self.top {
                self.top = sel_row;
            }
            if sel_row >= self.top + g.grid_rows {
                self.top = sel_row - g.grid_rows + 1;
            }
        }
        for r in 0..g.body_rows {
            let mut line = format!("{}{DIM}│{RST}", self.sidebar_cell(r));
            let sub = r % CARD_H;
            let card_row = self.top + r / CARD_H;
            let mut cells: Vec<String> = Vec::with_capacity(cols_n);
            for c in 0..cols_n {
                let idx = card_row * cols_n + c;
                if idx >= shown.len() {
                    cells.push(" ".repeat(cw));
                } else {
                    cells.push(self.card_line(&shown[idx], cw, sub, idx == self.sel));
                }
            }
            line += &cells.join(" ");
            if g.sb {
                line += &self.sb_char(r, g, shown);
            }
            o.push(line);
        }
    }

    pub(crate) fn sb_char(&self, r: usize, g: &Geom, shown: &[Host]) -> String {
        let cols_n = g.cols_n;
        let total_rows = shown.len().div_ceil(cols_n).max(1);
        let vis = g.grid_rows;
        if total_rows <= vis {
            return " ".to_string();
        }
        let thumb_h = py_round(vis as f64 * vis as f64 / total_rows as f64).max(1.0) as usize;
        let span = vis.saturating_sub(thumb_h);
        let frac = self.top as f64 / total_rows.saturating_sub(vis).max(1) as f64;
        let start = self.top + py_round(frac * span as f64).max(0.0) as usize;
        let card_row = self.top + r / CARD_H;
        let (col, ch) = if start <= card_row && card_row < start + thumb_h {
            (252, "█")
        } else {
            (244, "·")
        };
        format!("{}{ch}{RST}", fg(col))
    }

    pub(crate) fn card_line(&self, h: &Host, cw: usize, sub: usize, selected: bool) -> String {
        let inner = cw - 2;
        let ac = accent(&if h.group.is_empty() {
            "All".to_string()
        } else {
            h.group.clone()
        });
        let out = if sub == 0 {
            let name = clip(&clean(&label_of(h)), cw as i64 - 1);
            let bar = format!(" {name}");
            format!(
                "\x1b[48;5;{ac}m\x1b[38;5;16m\x1b[1m{bar}{}{RST}",
                " ".repeat(cw.saturating_sub(bar.chars().count()))
            )
        } else if sub == 1 {
            let user = if h.username.is_empty() {
                String::new()
            } else {
                format!("{}@", h.username)
            };
            let meta = clip(
                &clean(&format!(" {user}{}:{}", h.address, h.port)),
                inner as i64,
            );
            format!("{DIM}│{RST}{}{DIM}│{RST}", ljust(&meta, inner))
        } else if sub == 2 {
            let tags = h
                .tags
                .iter()
                .take(2)
                .map(|t| format!("#{}", clean(t)))
                .collect::<Vec<_>>()
                .join(" ");
            let mut marks: Vec<String> = Vec::new();
            if h.key.as_ref().is_some_and(|k| !k.label.is_empty()) {
                marks.push(format!("{}{KEY_IC}{RST}", fg(KEY_C)));
            }
            if h.password.as_deref().is_some_and(|p| !p.is_empty()) {
                marks.push(format!("{}{PW_IC}{RST}", fg(PW_C)));
            }
            let mw = if marks.is_empty() { 0 } else { 3 * marks.len() - 1 };
            let gap = usize::from(!marks.is_empty());
            // Python: `tags[:max(0, inner - mw - gap)]`.
            let tags = clip(&tags, (inner as i64 - mw as i64 - gap as i64).max(0));
            let fill = " ".repeat(
                (inner as i64 - tags.chars().count() as i64 - mw as i64 - gap as i64).max(0)
                    as usize,
            );
            let mut body = format!("{}{tags}{RST}{fill}", fg(TAG_C));
            if gap > 0 {
                body.push(' ');
            }
            body += &marks.join(" ");
            format!("{DIM}│{RST}{body}{DIM}│{RST}")
        } else {
            format!("{DIM}└{}┘{RST}", "─".repeat(inner))
        };
        if selected {
            format!("\x1b[7m{out}{RST}")
        } else {
            out
        }
    }

    fn draw_drawer(&self, o: &mut Vec<String>, cols: usize, shown: &[Host]) {
        let Some(h) = shown.get(self.sel) else {
            o.push(String::new());
            o.push(String::new());
            return;
        };
        let ac = accent(&if h.group.is_empty() {
            "All".to_string()
        } else {
            h.group.clone()
        });
        let title = clip(&clean(&label_of(h)), (cols as i64 - 8).max(1));
        let top = format!("╭─ {title} ");
        o.push(format!(
            "{}{top}{}╮{RST}",
            fg(ac),
            "─".repeat((cols as i64 - top.chars().count() as i64 - 1).max(0) as usize)
        ));
        let user = if h.username.is_empty() {
            String::new()
        } else {
            format!("{}@", h.username)
        };
        let mut bits = vec![format!("{}{}:{}", user, h.address, h.port)];
        if !h.group.is_empty() {
            bits.push(clean(&h.group));
        }
        if !h.tags.is_empty() {
            bits.push(
                h.tags
                    .iter()
                    .map(|t| format!("#{}", clean(t)))
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        bits.push(match h.key.as_ref() {
            Some(k) if !k.label.is_empty() => format!("key:{}", clean(&k.label)),
            _ => {
                if h.password.as_deref().is_some_and(|p| !p.is_empty()) {
                    "password".to_string()
                } else {
                    "no auth".to_string()
                }
            }
        });
        let body = clip(&format!(" {}", bits.join(" │ ")), cols as i64 - 3);
        o.push(format!(
            "{DIM}│{RST}{}{DIM}│{RST}",
            ljust(&body, cols.saturating_sub(2))
        ));
    }

    fn draw_status(&self, o: &mut Vec<String>, cols: usize, g: Option<Geom>, shown: &[Host]) {
        let grp = if self.group_sel == 0 {
            "All".to_string()
        } else {
            self.groups[self.group_sel - 1].clone()
        };
        let mut left = format!(" {grp}  {}/{}", shown.len(), self.hosts.len());
        if let Some(g) = g
            && !self.hosts.is_empty()
        {
            let cols_n = g.cols_n;
            let total_rows = shown.len().div_ceil(cols_n).max(1);
            let pages = ((total_rows as f64 / g.grid_rows as f64).ceil() as usize).max(1);
            let page = (self.top / g.grid_rows + 1).min(pages);
            left += &format!("  p{page}/{pages}");
        }
        let hints = "↑↓←→ select │ Enter ssh │ Ctrl+S sftp │ Ctrl+W open… │ # tag │ T tags │ Tab/Shift+G group │ Ctrl+R reload │ Esc×2 quit";
        let room = cols as i64 - left.chars().count() as i64 - 1;
        let line = if room < 12 {
            left
        } else {
            let h = if hints.chars().count() <= room as usize {
                hints.to_string()
            } else {
                format!("{}…", clip(hints, room - 1))
            };
            format!("{left} {h}")
        };
        o.push(format!(
            "\x1b[7m{}\x1b[0m",
            clip(&ljust(&line, cols), cols as i64)
        ));
    }

    // -- sidebar helpers ----------------------------------------------------

    pub(crate) fn sidebar_entries(&self) -> Vec<(String, usize)> {
        let mut e = vec![("All".to_string(), 0usize)];
        e.extend(
            self.groups
                .iter()
                .cloned()
                .enumerate()
                .map(|(i, g)| (g, i + 1)),
        );
        e
    }

    /// `(name_w, hidden)` for a gutter `width` wide.
    pub(crate) fn side_metrics(&self, width: usize) -> (usize, bool) {
        let digits = digit_count(self.hosts.len().max(1));
        let name_w = width as i64 - 6 - digits as i64;
        (name_w.max(1) as usize, name_w < 4)
    }

    pub(crate) fn side_hidden(&self) -> bool {
        self.side_metrics(SIDEBAR_W).1
    }

    fn trunc(name: &str, w: usize) -> String {
        if name.chars().count() <= w {
            name.to_string()
        } else {
            format!("{}...", clip(name, w as i64 - 3))
        }
    }

    /// `(colored, plain)` sidebar row of exactly `width` visible columns.
    pub(crate) fn side_text(
        &self,
        name: &str,
        idx: usize,
        width: usize,
        name_w: usize,
        hidden: bool,
    ) -> (String, String) {
        // Python: `dot = "●" if idx else "·"` — "All" (idx 0) gets the dim
        // hollow dot, real groups get the filled one.
        let dot = if idx == 0 { "·" } else { "●" };
        let count = self.count_for(idx);
        let ac = accent(if idx == 0 { "All" } else { name });
        let head = if idx == 0 {
            format!("{DIM}{dot}{RST}")
        } else {
            format!("{}{dot}{RST}", fg(ac))
        };
        let rest = if hidden {
            format!(" ({count})")
        } else {
            let shown = Self::trunc(&clean(name), name_w);
            format!(" {} ({count})", ljust(&shown, name_w))
        };
        // Python: `pad = " " * max(0, width - 2 - len(rest))`; `rest` excludes
        // the leading space and the dot (one visible column).
        let pad = " ".repeat((width as i64 - 2 - rest.chars().count() as i64).max(0) as usize);
        (
            format!(" {head}{rest}{pad}"),
            format!(" {dot}{rest}{pad}"),
        )
    }

    pub(crate) fn sidebar_cell(&self, r: usize) -> String {
        let entries = self.sidebar_entries();
        if r >= entries.len() {
            return " ".repeat(SIDEBAR_W);
        }
        let (name_w, hidden) = self.side_metrics(SIDEBAR_W);
        let (name, idx) = &entries[r];
        let (colored, plain) = self.side_text(name, *idx, SIDEBAR_W, name_w, hidden);
        if *idx == self.group_sel {
            format!("\x1b[7m{plain}\x1b[0m")
        } else {
            colored
        }
    }

    // -- actions ------------------------------------------------------------

    fn picker_start(&mut self, kind: &str, action: &str, payload: Option<serde_json::Value>) {
        if let Some(k) = self.picker_kind.clone() {
            self.msg = format!("{k} picker already opening");
            return;
        }
        let Some(tx) = self.picker_tx.clone() else {
            self.msg = "picker unavailable".to_string();
            return;
        };
        self.msg = format!("opening {kind} picker");
        self.picker_kind = Some(kind.to_string());
        let action = action.to_string();
        let kind = kind.to_string();
        std::thread::spawn(move || {
            let res = match rex::rex_do(&action, payload, Duration::from_secs(310)) {
                Ok(v) => v,
                Err(e) => serde_json::json!({ "error": e }),
            };
            let _ = tx.send(Some((kind, res)));
        });
    }

    /// Apply a picker result the event loop received (`_picker_take` + `_picker_apply`).
    pub fn apply_picker(&mut self, res: Option<PickerResult>) {
        self.picker_kind = None;
        let Some((kind, res)) = res else { return };
        if kind == "mode" {
            let m = res.get("mode").and_then(|v| v.as_str()).unwrap_or("");
            if MODES.contains(&m) {
                self.mode = m.to_string();
                self.msg = format!("open mode: {m}");
            } else if let Some(e) = res.get("error").and_then(|v| v.as_str()) {
                self.msg = format!("mode picker: {e}");
            } else {
                self.cycle_mode();
                let why = res.get("why").and_then(|v| v.as_str()).unwrap_or("cancelled");
                self.msg = format!("mode picker: {why}; mode: {}", self.mode);
            }
        } else if let Some(e) = res.get("error").and_then(|v| v.as_str()) {
            self.msg = format!("tag picker: {e}");
        } else if res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            self.tag_filter = res
                .get("tags")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().map(json_text).collect())
                .unwrap_or_default();
            self.sel = 0;
            self.msg = if self.tag_filter.is_empty() {
                "tag filter cleared".to_string()
            } else {
                format!("tags: {}", self.tag_filter.join(", "))
            };
        } else {
            self.msg = "tag picker closed".to_string();
        }
    }

    pub fn cycle_mode(&mut self) {
        let i = MODES.iter().position(|m| *m == self.mode).unwrap_or(0);
        self.mode = MODES[(i + 1) % MODES.len()].to_string();
    }

    pub fn pick_mode(&mut self) {
        self.picker_start("mode", "termius_ui_mode", None);
    }

    pub fn pick_tags(&mut self) {
        if self.demo {
            self.msg = "demo mode: tag picker disabled".to_string();
            return;
        }
        self.picker_start(
            "tags",
            "termius_ui_tags",
            Some(serde_json::json!({ "selected": self.tag_filter.join(",") })),
        );
    }

    pub fn commit_tag(&mut self) {
        let t = match &self.tag_q {
            TagQ::Entry(t) => t.trim().to_string(),
            TagQ::Off => return,
        };
        if t.is_empty() {
            return;
        }
        let hit = self
            .all_tags
            .iter()
            .find(|a| a.to_lowercase() == t.to_lowercase())
            .cloned();
        let Some(hit) = hit else {
            self.msg = format!("no tag \"{t}\"");
            return;
        };
        if !self
            .tag_filter
            .iter()
            .any(|x| x.to_lowercase() == hit.to_lowercase())
        {
            self.tag_filter.push(hit.clone());
            self.sel = 0;
        }
        self.tag_q = TagQ::Off;
        self.msg = format!("tags: {}", self.tag_filter.join(", "));
    }

    pub fn connect(&mut self, kind: &str) {
        if self.demo {
            self.msg = "demo mode: launches disabled".to_string();
            return;
        }
        let shown = self.visible();
        if shown.is_empty() {
            self.msg = "nothing selected".to_string();
            return;
        }
        let h = &shown[self.sel.min(shown.len() - 1)];
        let args = serde_json::json!({
            "kind": kind,
            "mode": self.mode,
            "addr": h.address,
            "port": if h.port != 0 { h.port.to_string() } else { String::new() },
            "user": h.username,
            "label": label_of(h),
            "host_id": h.id,
            "key_id": h.key.as_ref().map(|k| k.id.clone()).unwrap_or_default(),
            "key_label": h.key.as_ref().map(|k| k.label.clone()).unwrap_or_default(),
        });
        match rex::termius_launch(args) {
            Ok(()) => {
                let dest = if h.username.is_empty() {
                    h.address.clone()
                } else {
                    format!("{}@{}", h.username, h.address)
                };
                self.msg = format!("launched {kind} {dest} ({})", self.mode);
            }
            Err(e) => self.msg = format!("launch failed: {e}"),
        }
    }

    pub fn cycle_group(&mut self, step: i64) {
        let n = self.groups.len() as i64 + 1;
        self.group_sel = ((self.group_sel as i64 + step).rem_euclid(n)) as usize;
        self.sel = 0;
    }

    /// Extended keys (arrows, PgUp/PgDn, Home/End, Shift+Tab) — Python `handle_ext`.
    pub fn handle_ext(&mut self, c2: char) {
        self.armed = None;
        let n = self.visible().len();
        let g = self.geom().unwrap_or(Geom {
            cols_n: 1,
            cw: CARD_W,
            grid_rows: 1,
            body_rows: 0,
            page: 1,
            sb: false,
        });
        match c2 {
            'H' => self.sel = self.sel.saturating_sub(g.cols_n),
            'P' => self.sel = if n == 0 { 0 } else { (self.sel + g.cols_n).min(n - 1) },
            'K' => self.sel = self.sel.saturating_sub(1),
            'M' => self.sel = if n == 0 { 0 } else { (self.sel + 1).min(n - 1) },
            'I' => self.sel = self.sel.saturating_sub(g.page),
            'Q' => self.sel = if n == 0 { 0 } else { (self.sel + g.page).min(n - 1) },
            'G' | 'R' => self.sel = 0,
            'O' | 'S' => self.sel = n.saturating_sub(1),
            'Z' => self.cycle_group(-1),
            _ => {}
        }
    }

    /// Esc press (Python's `_handle_esc` minus the CSI byte-gathering, which
    /// crossterm's parser already did for us). `true` = quit.
    pub fn esc(&mut self) -> bool {
        if let Some(t) = self.armed {
            let dt = t.elapsed();
            if dt > Duration::from_secs(3) {
                self.armed = None; // stale arm: treat as a fresh press
            } else if dt < Duration::from_millis(300) {
                return false; // duplicate byte of the same press
            } else {
                return true;
            }
        }
        self.armed = Some(Instant::now());
        self.msg = "press Esc again to quit".to_string();
        false
    }

    /// One plain key, as the Python's `handle_key` would have seen it.
    /// Returns `true` when the UI should quit.
    pub fn handle_key(&mut self, c: char) -> bool {
        if c == '\x03' {
            return true;
        }
        if c == '\x1b' {
            return self.esc();
        }
        self.armed = None;
        match c {
            '\r' => {
                if matches!(self.tag_q, TagQ::Entry(_)) {
                    self.commit_tag();
                } else {
                    self.connect("ssh");
                }
            }
            '\x13' => self.connect("sftp"),
            '\x17' => self.pick_mode(),
            '\x14' if !self.tag_filter.is_empty() => {
                self.tag_filter.clear();
                self.sel = 0;
                self.msg = "tag filter cleared".to_string();
            }
            'T' => self.pick_tags(),
            '\x12' => self.reload(),
            '\t' => self.cycle_group(1),
            'G' => self.cycle_group(-1),
            '\x7f' | '\u{8}' => match &self.tag_q {
                TagQ::Entry(t) if !t.is_empty() => {
                    let t: String = t.chars().take(t.chars().count() - 1).collect();
                    self.tag_q = TagQ::Entry(t);
                }
                TagQ::Entry(_) => self.tag_q = TagQ::Off,
                TagQ::Off => {
                    self.query.pop();
                    self.sel = 0;
                }
            },
            c if c as u32 >= 32 => {
                if matches!(self.tag_q, TagQ::Off) && c == '#' {
                    self.tag_q = TagQ::Entry(String::new());
                } else if let TagQ::Entry(prev) = &self.tag_q {
                    let mut t = prev.clone();
                    if c == ' ' || c == '#' {
                        self.tag_q = TagQ::Entry(t);
                        self.commit_tag();
                    } else {
                        t.push(c);
                        let probe = t.to_lowercase();
                        let exact = self.all_tags.iter().any(|a| a.to_lowercase() == probe);
                        self.tag_q = TagQ::Entry(t);
                        if exact {
                            self.commit_tag();
                        }
                    }
                } else {
                    self.query.push(c);
                    self.sel = 0;
                }
            }
            _ => {}
        }
        false
    }

    /// Shift-aware Tab (Python asks `GetAsyncKeyState`; crossterm reports it).
    pub fn handle_tab(&mut self, shift: bool) {
        self.armed = None;
        self.cycle_group(if shift { -1 } else { 1 });
    }
}

/// `h["label"] or h["address"] or ""`.
pub fn label_of(h: &Host) -> String {
    if !h.label.is_empty() {
        h.label.clone()
    } else if !h.address.is_empty() {
        h.address.clone()
    } else {
        String::new()
    }
}

/// Python's `str(t)` for picker-provided tag values.
fn json_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn normalise_mode(m: &str) -> String {
    if MODES.contains(&m) {
        m.to_string()
    } else {
        "popover".to_string()
    }
}

fn digit_count(n: usize) -> usize {
    n.to_string().chars().count()
}

fn clamp_rows(mut o: Vec<String>, rows: usize) -> Vec<String> {
    o.truncate(rows);
    o
}

/// Paint rendered lines onto a frame buffer (used by `run` and by the tests).
pub fn paint(frame: &mut ratatui::Frame<'_>, lines: &[String]) {
    let area = frame.area();
    let buf = frame.buffer_mut();
    paint_lines(buf, lines, area);
}
