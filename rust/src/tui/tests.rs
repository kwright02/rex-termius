//! Behavioural tests for the ported TUI (ratatui `TestBackend`).

use std::sync::Mutex;
use std::time::{Duration, Instant};

use ratatui::backend::TestBackend;
use ratatui::Terminal;

use super::demo::demo_hosts;
use super::render::{CARD_H, SIDEBAR_W, Ui};
use crate::vault::{Host, KeyEntry};

/// Serialises the two `rex_cli` tests that mutate the environment.
pub(crate) static ENV_LOCK: Mutex<()> = Mutex::new(());

#[allow(clippy::too_many_arguments)]
fn host(
    label: &str,
    address: &str,
    port: u16,
    username: &str,
    group: &str,
    tags: &[&str],
    key: Option<(&str, &str)>,
    password: Option<&str>,
) -> Host {
    Host {
        id: format!("h-{label}"),
        label: label.to_string(),
        address: address.to_string(),
        port,
        username: username.to_string(),
        group: group.to_string(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
        key: key.map(|(id, kl)| KeyEntry {
            id: id.to_string(),
            label: kl.to_string(),
            private_key: None,
            passphrase: None,
            has_passphrase: false,
            linked: true,
        }),
        password: password.map(|p| p.to_string()),
    }
}

fn ui_with(hosts: Vec<Host>) -> Ui {
    Ui::new(hosts, "popover", true)
}

fn mixed_hosts() -> Vec<Host> {
    let mut h = vec![
        host("x", "10.0.0.1", 22, "root", "", &[], None, None),
        host(
            "build",
            "build01.internal",
            22,
            "builder",
            "work/linux",
            &["ci", "rust"],
            Some(("k1", "id_ed25519")),
            None,
        ),
        host(
            "db-primary",
            "10.4.1.21",
            5432,
            "postgres",
            "work/db",
            &["db", "prod"],
            Some(("k2", "infra")),
            Some("pw"),
        ),
        host(
            "db-replica-eu-west-1-postgres-cluster-0001",
            "10.4.1.22",
            0,
            "postgres",
            "work/db",
            &["db"],
            None,
            Some("pw2"),
        ),
        host("edge", "edge.lab", 22, "", "lab", &["net", "edge", "extra"], None, None),
        host(
            "zip-code-relay-for-long-distance-builds",
            "zip.internal",
            2222,
            "ci",
            "work/linux",
            &["ci", "long-tag-name-for-truncation-check"],
            Some(("k3", "ci")),
            None,
        ),
        host(
            "nanopi-neo-lan-01",
            "192.168.4.19",
            22,
            "pi",
            "lab/monitoring",
            &["arm"],
            None,
            None,
        ),
        host("grafana", "grafana.lab", 22, "graf", "lab/monitoring", &["metrics", "net", "obs"], Some(("k4", "gk")), Some("p")),
    ];
    h.sort_by_cached_key(|h| h.label.to_lowercase());
    h
}

/// Render through a real ratatui `TestBackend` and return one plain string per
/// screen row (the buffer's cells, quotes from `TestBackend`'s display removed).
fn screen(ui: &mut Ui, cols: u16, rows: u16) -> Vec<String> {
    let mut term = Terminal::new(TestBackend::new(cols, rows)).expect("test backend");
    let lines = ui.render_lines();
    term.draw(|frame| super::render::paint(frame, &lines))
        .expect("draw");
    term.backend()
        .to_string()
        .lines()
        .map(|l| {
            let l = l.strip_prefix('"').unwrap_or(l);
            match l.find("\" Hidden by multi-width symbols") {
                Some(i) => l[..i].to_string(),
                None => l.strip_suffix('"').unwrap_or(l).to_string(),
            }
        })
        .collect()
}

fn ch(line: &str, x: usize) -> char {
    line.chars().nth(x).unwrap_or('~')
}

// -- layout ----------------------------------------------------------------

/// The hard-won invariant: every card in a grid row starts at exactly the same
/// column, selected or not, whatever the length of its name.
#[test]
fn grid_frames_align_across_rows_and_columns() {
    for selected in [0usize, 3, 5] {
        let mut ui = ui_with(mixed_hosts());
        ui.set_size(120, 40);
        ui.sel = selected;
        let g = ui.geom().expect("geometry");
        assert_eq!(g.cols_n, 2, "two columns at 120 cols");
        assert_eq!(g.cw, 42, "cards clamp to CARD_W");
        let n = ui.visible().len();
        let scr = screen(&mut ui, 120, 40);
        for idx in 0..n {
            let row = idx / g.cols_n;
            let col = idx % g.cols_n;
            let left = SIDEBAR_W + 1 + col * (g.cw + 1);
            let right = left + g.cw - 1;
            let meta = &scr[2 + row * CARD_H + 1];
            let foot = &scr[2 + row * CARD_H + 3];
            assert_eq!(ch(meta, left), '│', "meta left frame, card {idx}");
            assert_eq!(ch(meta, right), '│', "meta right frame, card {idx}");
            assert_eq!(ch(foot, left), '└', "foot left frame, card {idx}");
            assert_eq!(ch(foot, right), '┘', "foot right frame, card {idx}");
            assert_eq!(meta.chars().count(), 120, "row width, card {idx}");
            assert_eq!(foot.chars().count(), 120, "foot width, card {idx}");
        }
        // The gutter separator never moves either.
        for row in 0..g.body_rows {
            assert_eq!(ch(&scr[2 + row], SIDEBAR_W), '│', "gutter row {row}");
        }
    }
}

/// The alignment maths in `_card_line`: unselected padding is `inner-len(name)`
/// and the mark gutter is `3*len(marks)-1` *columns* (each emoji is 2 cells
/// wide), so every cell — selected, unselected, any sub-row — is exactly `cw`
/// terminal columns wide.
#[test]
fn every_card_cell_is_exactly_card_width() {
    use super::ansi::dwidth;
    let ui = ui_with(mixed_hosts());
    let mut marks_seen = 0;
    for h in &ui.hosts {
        if h.key.is_some() || h.password.is_some() {
            marks_seen += 1;
        }
        for selected in [false, true] {
            for sub in 0..CARD_H {
                let cell = ui.card_line(h, 42, sub, selected);
                assert_eq!(dwidth(&cell), 42, "{:?} sub {sub} sel {selected}", h.label);
            }
        }
    }
    assert!(marks_seen >= 3, "fixtures cover the mark gutter");
}

/// Regression: the sidebar dot marks "All" vs the groups, not selected vs not
/// (Python `dot = "●" if idx else "·"`), and reverse video must not swap it.
#[test]
fn sidebar_dot_marks_the_all_row_not_the_selection() {
    let mut ui = ui_with(mixed_hosts());
    ui.set_size(120, 40);
    let scr = screen(&mut ui, 120, 40);
    assert_eq!(ch(&scr[2], 1), '·', "All row keeps the hollow dot");
    for (row, line) in scr.iter().enumerate().take(7).skip(3) {
        assert_eq!(ch(line, 1), '●', "group row {row} uses the filled dot");
    }
    ui.group_sel = 1;
    let scr = screen(&mut ui, 120, 40);
    assert_eq!(ch(&scr[2], 1), '·', "unselected All still hollow");
    assert_eq!(ch(&scr[3], 1), '●', "selected group keeps its filled dot");
}

fn unicode_hosts() -> Vec<Host> {
    let mut h = vec![
        host(
            "日本語サーバー",
            "tokyo.internal",
            22,
            "ops",
            "lab/asia",
            &["tokyo", "asia"],
            None,
            None,
        ),
        host(
            "emoji 🚀 box",
            "rocket.local",
            22,
            "tim",
            "work/linux",
            &["fun", "ci"],
            Some(("k7", "🔑 ci")),
            None,
        ),
        host("bad\u{1}name", "ctrl.local", 22, "a\tb", "lab", &["edge\u{200b}case"], None, None),
        host(
            "ünïcödé – dash",
            "uni.local",
            8022,
            "üser",
            "lab/asia",
            &["ünicode", "a", "b", "c", "d", "e", "f", "g"],
            None,
            Some("pw"),
        ),
    ];
    h.sort_by_cached_key(|h| h.label.to_lowercase());
    h
}

/// Wide cells (CJK/emoji), control bytes and zero-width characters: the port
/// reproduces Python's padding math exactly, which pads the card *header* by
/// characters (so a double-width glyph overflows by one cell, as the Python
/// console does) and every other card row to exactly `cw` cells.
#[test]
fn wide_and_invisible_characters_cannot_break_the_card_geometry() {
    use super::ansi::{clean, dwidth, vlen};
    let ui = ui_with(unicode_hosts());
    for h in &ui.hosts {
        let name = clean(if h.label.is_empty() { &h.address } else { &h.label });
        let extra = dwidth(&name) - name.chars().count();
        for sub in 0..CARD_H {
            for selected in [false, true] {
                let cell = ui.card_line(h, 42, sub, selected);
                if sub == 0 {
                    assert_eq!(vlen(&cell), 42, "{:?} header chars", h.label);
                    assert_eq!(dwidth(&cell), 42 + extra, "{:?} header cells", h.label);
                } else {
                    assert_eq!(dwidth(&cell), 42, "{:?} sub {sub} cells", h.label);
                }
            }
        }
    }
    let mut ui = ui_with(unicode_hosts());
    ui.set_size(120, 40);
    let g = ui.geom().expect("geometry");
    let scr = screen(&mut ui, 120, 40);
    let left = SIDEBAR_W + 1;
    for idx in 0..ui.visible().len() {
        let foot = &scr[2 + (idx / g.cols_n) * CARD_H + 3];
        assert_eq!(ch(foot, left), '└', "card {idx} foot frame column");
        assert_eq!(ch(foot, left + g.cw - 1), '┘', "card {idx} foot right frame");
    }
}

#[test]
fn narrow_terminals_fall_back_to_the_wide_sidebar() {
    let mut ui = ui_with(mixed_hosts());
    ui.set_size(30, 24);
    assert!(ui.geom().is_none(), "no grid when the body is < 24 wide");
    let scr = screen(&mut ui, 30, 24);
    let row = scr[2].trim_end();
    // `_side_text` pads to the sidebar width, so the row spans the terminal and
    // ends with the count; the point is that the group row is drawn wide and no
    // cards are drawn.
    assert!(row.starts_with(' ') && row.contains("All"), "{row:?}");
    assert!(row.ends_with(')'), "padded count column: {row:?}");
    assert_eq!(row.chars().count(), 29, "sidebar width is cols-1: {row:?}");
    assert!(
        scr.iter().all(|l| !l.contains('└')),
        "no cards while the sidebar is wide:\n{}",
        scr.join("\n")
    );
}

// -- filter ----------------------------------------------------------------

#[test]
fn filter_narrows_visible_cards() {
    let mut ui = ui_with(demo_hosts());
    ui.set_size(120, 40);
    let all = ui.visible().len();
    assert!(all >= 10, "demo fixtures are loaded");

    for c in "db".chars() {
        assert!(!ui.handle_key(c));
    }
    let hits = ui.visible();
    assert!(!hits.is_empty() && hits.len() < all);
    assert!(
        hits.iter()
            .all(|h| h.label.contains("db") || h.tags.iter().any(|t| t == "db")),
        "{hits:?}"
    );

    let g = ui.geom().unwrap();
    let scr = screen(&mut ui, 120, 40);
    // The first `hits.len()` slots still hold cards; the next slot is blank.
    let first_blank = hits.len() / g.cols_n;
    let blank_row = &scr[2 + first_blank * CARD_H + 1];
    let left = SIDEBAR_W + 1 + (hits.len() % g.cols_n) * (g.cw + 1);
    assert_eq!(ch(blank_row, left), ' ', "slot after the last hit is blank");

    // Backspace out the filter and everything comes back.
    for _ in 0..2 {
        ui.handle_key('\x7f');
    }
    assert!(ui.query.is_empty());
    assert_eq!(ui.visible().len(), all);
}

#[test]
fn filter_entry_edits_the_query_and_resets_selection() {
    let mut ui = ui_with(demo_hosts());
    ui.set_size(120, 40);
    ui.handle_ext('M');
    ui.handle_ext('M');
    assert_eq!(ui.sel, 2);
    for c in "prod".chars() {
        ui.handle_key(c);
    }
    assert_eq!(ui.query, "prod");
    assert_eq!(ui.sel, 0, "filtering restarts the selection");
    ui.handle_key('\x7f');
    assert_eq!(ui.query, "pro");
}

// -- keys ------------------------------------------------------------------

#[test]
fn arrow_and_page_keys_move_the_selection() {
    let mut ui = ui_with(demo_hosts());
    ui.set_size(120, 40);
    let g = ui.geom().unwrap();
    let n = ui.visible().len();

    ui.handle_ext('M');
    assert_eq!(ui.sel, 1);
    ui.handle_ext('K');
    assert_eq!(ui.sel, 0);
    ui.handle_ext('K', );
    assert_eq!(ui.sel, 0, "left at the first card is clamped");
    ui.handle_ext('P');
    assert_eq!(ui.sel, g.cols_n);
    ui.handle_ext('H');
    assert_eq!(ui.sel, 0);
    ui.handle_ext('O');
    assert_eq!(ui.sel, n - 1);
    ui.handle_ext('O');
    assert_eq!(ui.sel, n - 1, "End is clamped");
    ui.handle_ext('G');
    assert_eq!(ui.sel, 0, "Home goes first");
    ui.handle_ext('Q');
    assert_eq!(ui.sel, g.page.min(n - 1));
    ui.handle_ext('G');
    ui.handle_ext('I');
    assert_eq!(ui.sel, 0, "PgUp clamps at zero");
}

#[test]
fn ctrl_c_quits() {
    let mut ui = ui_with(demo_hosts());
    assert!(ui.handle_key('\x03'), "Ctrl+C quits");
}

#[test]
fn esc_arms_then_quits_and_ignores_duplicate_bytes() {
    let mut ui = ui_with(demo_hosts());
    assert!(!ui.handle_key('\x1b'), "first Esc only arms");
    assert_eq!(ui.msg, "press Esc again to quit");
    assert!(ui.armed.is_some());

    // A duplicate ESC byte of the same press (<300 ms) must not quit.
    ui.armed = Some(Instant::now() - Duration::from_millis(50));
    assert!(!ui.handle_key('\x1b'), "duplicate Esc is ignored");

    ui.armed = Some(Instant::now() - Duration::from_millis(400));
    assert!(ui.handle_key('\x1b'), "second Esc quits");

    // A stale arm (>3 s) is treated as a fresh press.
    let mut ui2 = ui_with(demo_hosts());
    ui2.armed = Some(Instant::now() - Duration::from_secs(4));
    assert!(!ui2.handle_key('\x1b'), "stale arm re-arms");
    assert_eq!(ui2.msg, "press Esc again to quit");

    // Any other key disarms.
    let mut ui3 = ui_with(demo_hosts());
    ui3.armed = Some(Instant::now());
    ui3.handle_key('j');
    assert!(ui3.armed.is_none(), "a plain key clears the arm");
    ui3.armed = Some(Instant::now());
    ui3.handle_ext('M');
    assert!(ui3.armed.is_none(), "an extended key clears the arm");
}

#[test]
fn tab_and_g_cycle_groups() {
    let mut ui = ui_with(demo_hosts());
    assert!(!ui.groups.is_empty());
    let n = ui.groups.len();
    ui.handle_tab(false);
    assert_eq!(ui.group_sel, 1);
    assert_eq!(ui.visible().len(), ui.count_for(1));
    ui.handle_tab(true);
    assert_eq!(ui.group_sel, 0, "Shift+Tab goes back to All");
    ui.handle_key('G');
    assert_eq!(ui.group_sel, n, "G wraps backwards to the last group");
    ui.handle_key('\t');
    assert_eq!(ui.group_sel, 0, "Tab wraps forwards to All");
}

#[test]
fn tag_entry_commits_or_reports_a_missing_tag() {
    let mut ui = ui_with(demo_hosts());
    assert!(ui.all_tags.contains(&"ci".to_string()));

    ui.handle_key('#');
    assert_eq!(ui.tag_q, super::render::TagQ::Entry(String::new()));
    for c in "ci".chars() {
        ui.handle_key(c);
    }
    // Typing an exact tag name auto-commits it.
    assert_eq!(ui.tag_q, super::render::TagQ::Off);
    assert_eq!(ui.tag_filter, vec!["ci".to_string()]);
    assert_eq!(ui.msg, "tags: ci");

    // Unknown tag: rejected on commit, entry stays open.
    ui.handle_key('#');
    for c in "nope".chars() {
        ui.handle_key(c);
    }
    ui.handle_key(' ');
    assert_eq!(ui.msg, "no tag \"nope\"");
    assert_eq!(ui.tag_filter, vec!["ci".to_string()]);
    ui.handle_key('\x7f'); // one char back
    ui.handle_key('\x7f');
    ui.handle_key('\x7f');
    ui.handle_key('\x7f');
    ui.handle_key('\x7f'); // empty entry -> back to the text filter
    assert_eq!(ui.tag_q, super::render::TagQ::Off);

    // Ctrl+T clears the filter.
    ui.handle_key('\x14');
    assert!(ui.tag_filter.is_empty());
    assert_eq!(ui.msg, "tag filter cleared");
}

#[test]
fn demo_mode_blocks_launches_and_the_tag_picker() {
    let mut ui = ui_with(demo_hosts());
    ui.set_size(120, 40);
    ui.handle_key('\r');
    assert_eq!(ui.msg, "demo mode: launches disabled");
    ui.handle_key('\x13');
    assert_eq!(ui.msg, "demo mode: launches disabled");
    ui.pick_tags();
    assert_eq!(ui.msg, "demo mode: tag picker disabled");

    // Nothing selected is reported instead of launching. `connect` checks demo
    // mode first (Python order), so use a non-demo UI with no hosts; the empty
    // visible list returns before any `rex` subprocess is spawned.
    let mut empty = Ui::new(Vec::new(), "popover", false);
    empty.connect("ssh");
    assert_eq!(empty.msg, "nothing selected");
}

#[test]
fn mode_cycles_and_reload_stays_off_the_vault_in_demo() {
    let mut ui = ui_with(demo_hosts());
    assert_eq!(ui.mode, "popover");
    ui.cycle_mode();
    assert_eq!(ui.mode, "split");
    ui.cycle_mode();
    ui.cycle_mode();
    assert_eq!(ui.mode, "popover", "mode cycles through the three modes");
    assert_eq!(Ui::new(vec![], "bogus", true).mode, "popover");

    // Demo reload must not touch `crate::vault::load` (still `todo!()`).
    ui.handle_key('\x12');
    let n = ui.hosts.len();
    assert_eq!(ui.msg, format!("loaded {n} hosts"));
}

// -- chrome ----------------------------------------------------------------

#[test]
fn header_filter_and_status_are_rendered() {
    let mut ui = ui_with(demo_hosts());
    ui.set_size(120, 40);
    let scr = screen(&mut ui, 120, 40);
    assert!(scr[0].contains("TERM"), "brand: {:?}", scr[0]);
    assert!(scr[0].contains("Termius"));
    assert!(scr[0].contains("DEMO"), "demo badge: {:?}", scr[0]);
    assert!(scr[0].contains(&format!("/{} hosts", ui.hosts.len())));
    assert!(
        scr[0].trim_end().ends_with("popover"),
        "mode tail: {:?}",
        scr[0]
    );
    assert!(scr[1].starts_with(" filter>"), "filter line: {:?}", scr[1]);

    let status = scr.iter().last().unwrap();
    assert!(status.starts_with(" All "), "status: {status:?}");
    assert!(status.contains("Enter ssh"));
    assert!(status.contains('│'));

    let g = ui.geom().unwrap();
    let drawer_top = &scr[2 + g.body_rows];
    assert!(drawer_top.contains('╭'), "drawer top: {drawer_top:?}");
    assert!(drawer_top.contains('╮'), "drawer top: {drawer_top:?}");
}

#[test]
fn error_screen_replaces_the_body() {
    let mut ui = ui_with(demo_hosts());
    ui.set_size(120, 40);
    ui.error = "VaultError: no vault".to_string();
    let scr = screen(&mut ui, 120, 40);
    // Python prints a blank row, the message, the retry hint, then returns, so
    // nothing below the hint is drawn (TestBackend pads the rest with spaces).
    assert!(scr[0].contains("Termius"), "header still drawn: {:?}", scr[0]);
    assert!(scr[2].trim_end().is_empty(), "{:?}", scr[2]);
    assert!(scr[3].contains("no vault"), "{:?}", scr[3]);
    assert!(scr[4].contains("Ctrl+R retry"));
    assert!(
        scr[5..].iter().all(|l| l.trim_end().is_empty()),
        "error screen stops after the hint row:\n{}",
        scr.join("\n")
    );
}
