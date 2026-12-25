//! Subscription usage per provider, shown by the `/usage` popup.

use std::cell::Cell;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap};

use crate::app::App;
use crate::catalog::ProviderId;
use crate::llm::{self, UsageUpdate};
use crate::process;
use crate::theme::Theme;

/// Providers that report subscription usage, in tab order.
pub const TABS: [ProviderId; 2] = [ProviderId::Claude, ProviderId::Antigravity];
/// A successful report is shown again until this long after it arrived.
const FRESH: Duration = Duration::from_secs(60);
const AGY_TIMEOUT: Duration = Duration::from_secs(20);
/// Cells in a usage bar.
const BAR_CELLS: usize = 20;

/// A single quota window, e.g. the Claude 5h session or the Antigravity weekly limit.
#[derive(Debug, Clone, PartialEq)]
pub struct Window {
    pub title: String,
    /// Percent of the limit used; None when the source does not report it.
    pub used_pct: Option<f32>,
    /// Unix seconds when the window resets.
    pub resets_at: Option<u64>,
}

/// A titled section of windows, one per model family on Antigravity.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub title: Option<String>,
    pub note: Option<String>,
    pub windows: Vec<Window>,
}

pub type Report = Result<Vec<Group>, String>;

/// The latest report of one provider, plus any fetch still running for it.
#[derive(Default)]
pub struct Slot {
    report: Option<Report>,
    fetched: Option<Instant>,
    rx: Option<Receiver<Report>>,
}

pub struct UsagePopup {
    tab: usize,
    scroll: Cell<usize>,
    tab_areas: [Cell<Rect>; TABS.len()],
}

impl UsagePopup {
    fn new(tab: usize) -> Self {
        Self {
            tab,
            scroll: Cell::new(0),
            tab_areas: [Cell::new(Rect::default()), Cell::new(Rect::default())],
        }
    }
}

impl App {
    /// Opens the `/usage` popup on the current provider's tab and refreshes
    /// whichever reports are missing or old.
    pub fn open_usage(&mut self) {
        self.picker = None;
        self.commands = None;
        self.settings = None;
        self.theme_picker = None;
        self.sessions = None;
        self.compact = None;
        let tab = TABS
            .iter()
            .position(|provider| *provider == self.provider)
            .unwrap_or(0);
        self.usage = Some(UsagePopup::new(tab));
        for index in 0..TABS.len() {
            self.refresh_usage_slot(index);
        }
    }

    fn refresh_usage_slot(&mut self, index: usize) {
        let provider = TABS[index];
        let slot = &mut self.usage_slots[index];
        if slot.rx.is_some() {
            return;
        }
        let fresh = slot.fetched.is_some_and(|at| at.elapsed() < FRESH);
        if fresh && slot.report.as_ref().is_some_and(|report| report.is_ok()) {
            return;
        }
        // A failed report is replaced by the loading state while it retries.
        if slot.report.as_ref().is_some_and(|report| report.is_err()) {
            slot.report = None;
        }
        let (tx, rx) = channel();
        slot.rx = Some(rx);
        thread::spawn(move || {
            let report = fetch(provider);
            let _ = tx.send(report);
            llm::wake();
        });
    }

    /// Takes in finished usage fetches, whether or not the popup is open, so
    /// reopening it soon after shows the data right away.
    pub fn poll_usage_popup(&mut self) {
        for slot in &mut self.usage_slots {
            let Some(rx) = &slot.rx else {
                continue;
            };
            match rx.try_recv() {
                Ok(report) => {
                    slot.report = Some(report);
                    slot.fetched = Some(Instant::now());
                    slot.rx = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    slot.report = Some(Err("The usage fetch stopped unexpectedly.".into()));
                    slot.fetched = Some(Instant::now());
                    slot.rx = None;
                }
            }
        }
    }

    pub fn handle_usage_key(&mut self, key: &KeyEvent) {
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return;
        }
        if key.code == KeyCode::Esc {
            self.usage = None;
            return;
        }
        let Some(popup) = &mut self.usage else {
            return;
        };
        let len = TABS.len();
        let previous = |tab: usize| (tab + len - 1) % len;
        let next = |tab: usize| (tab + 1) % len;
        match key.code {
            KeyCode::Left | KeyCode::Char('h') | KeyCode::BackTab => {
                popup.tab = previous(popup.tab);
                popup.scroll.set(0);
            }
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Tab => {
                popup.tab = next(popup.tab);
                popup.scroll.set(0);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                popup.scroll.set(popup.scroll.get().saturating_sub(1));
            }
            KeyCode::Down | KeyCode::Char('j') => {
                popup.scroll.set(popup.scroll.get() + 1);
            }
            KeyCode::PageUp => {
                popup.scroll.set(popup.scroll.get().saturating_sub(10));
            }
            KeyCode::PageDown => {
                popup.scroll.set(popup.scroll.get() + 10);
            }
            _ => {}
        }
    }

    /// A click selects the tab it lands on. False elsewhere.
    pub fn click_usage(&mut self, at: (u16, u16)) -> bool {
        let Some(popup) = &mut self.usage else {
            return false;
        };
        let point = at.into();
        let Some(index) = popup
            .tab_areas
            .iter()
            .position(|area| area.get().contains(point))
        else {
            return false;
        };
        if popup.tab != index {
            popup.tab = index;
            popup.scroll.set(0);
        }
        true
    }

    /// The wheel scrolls the popup body by `direction` lines (+1 up, -1 down).
    pub fn wheel_usage(&mut self, direction: i32) {
        let Some(popup) = &self.usage else {
            return;
        };
        let current = popup.scroll.get();
        let step = 3;
        popup.scroll.set(if direction > 0 {
            current.saturating_sub(step)
        } else {
            current + step
        });
    }
}

fn fetch(provider: ProviderId) -> Report {
    match provider {
        ProviderId::Claude => fetch_claude(),
        ProviderId::Antigravity => fetch_antigravity(),
        ProviderId::OpencodeGo => Err("OpenCode Go does not report subscription usage.".into()),
    }
}

fn fetch_claude() -> Report {
    let usage = llm::fetch_claude_usage()?;
    claude_report(&usage)
}

fn claude_report(usage: &UsageUpdate) -> Report {
    let mut windows = Vec::new();
    if let Some(used) = usage.five_hour_used_pct {
        windows.push(Window {
            title: "Current session".into(),
            used_pct: Some(used),
            resets_at: usage.five_hour_resets_at,
        });
    }
    if let Some(used) = usage.seven_day_used_pct {
        windows.push(Window {
            title: "Current week (all models)".into(),
            used_pct: Some(used),
            resets_at: usage.seven_day_resets_at,
        });
    }
    if windows.is_empty() {
        return Err("Claude reported no usage windows.".into());
    }
    Ok(vec![Group {
        title: None,
        note: None,
        windows,
    }])
}

fn fetch_antigravity() -> Report {
    // `agy usage --json` prints the quotas the CLI itself tracks; the
    // subcommand never spends a turn.
    let output = process::output(
        Command::new("agy").args(["usage", "--json"]),
        AGY_TIMEOUT,
        &AtomicBool::new(false),
    )
    .map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => "The Antigravity CLI (agy) was not found on PATH.".into(),
        _ => format!("Could not run the Antigravity CLI: {err}"),
    })?;

    if output.code == Some(124) {
        return Err("agy usage timed out.".into());
    }
    if output.code != Some(0) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let line = stderr
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("");
        let line = line.strip_prefix("Error:").map(str::trim).unwrap_or(line);
        return Err(if line.is_empty() {
            "agy usage failed.".into()
        } else {
            format!("agy usage failed: {line}")
        });
    }

    let value: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("invalid agy usage output: {err}"))?;
    parse_agy_usage(&value)
}

/// Reads the quota groups `agy usage --json` prints into usage windows.
fn parse_agy_usage(value: &serde_json::Value) -> Report {
    let groups = value
        .pointer("/command/data/groups")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "agy usage output has no quota groups.".to_string())?;
    if groups.is_empty() {
        return Err("agy reported no quota groups.".into());
    }

    let mut report = Vec::new();
    for group in groups {
        let title = group
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let mut windows = Vec::new();
        for bucket in group
            .get("buckets")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            let title = match bucket.get("window").and_then(serde_json::Value::as_str) {
                Some("5h") => "Current session (5h)".to_string(),
                Some("weekly") => "Current week".to_string(),
                _ => bucket
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Limit")
                    .to_string(),
            };
            let used_pct = bucket
                .get("remaining_fraction")
                .and_then(serde_json::Value::as_f64)
                .filter(|remaining| remaining.is_finite())
                .map(|remaining| (((1.0 - remaining) * 100.0) as f32).clamp(0.0, 100.0));
            let resets_at = bucket.get("reset_time").and_then(llm::parse_reset);
            windows.push(Window {
                title,
                used_pct,
                resets_at,
            });
        }
        // The short window comes first, as in the Claude tab.
        windows.sort_by_key(|window| !window.title.starts_with("Current session"));
        // A group without buckets still says which models it covers.
        let note = if windows.is_empty() {
            group
                .get("description")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
                .or_else(|| Some("No quota reported for these models.".into()))
        } else {
            None
        };
        report.push(Group {
            title,
            note,
            windows,
        });
    }
    Ok(report)
}

fn format_reset(at: u64) -> Option<String> {
    let second = i64::try_from(at).ok()?;
    let zoned = jiff::Timestamp::from_second(second)
        .ok()?
        .to_zoned_datetime(jiff::tz::TimeZone::system());
    let time = zoned.strftime("%b %-d, %-I:%M%P").to_string();
    let zone = zoned
        .time_zone()
        .iana_name()
        .map(str::to_string)
        .unwrap_or_else(|| zoned.strftime("%Z").to_string());
    Some(format!("Resets {time} ({zone})"))
}

fn bar(pct: f32, theme: Theme) -> Vec<Span<'static>> {
    let used = ((pct.clamp(0.0, 100.0) / 100.0) * BAR_CELLS as f32).round() as usize;
    let used = used.min(BAR_CELLS);
    vec![
        Span::styled("█".repeat(used), Style::default().fg(theme.quota)),
        Span::styled(
            "░".repeat(BAR_CELLS - used),
            Style::default().fg(theme.border),
        ),
    ]
}

pub fn draw(frame: &mut Frame, app: &App, popup: &UsagePopup, theme: Theme) {
    let screen = frame.area();
    let width = screen.width.min(88);
    let height = screen.height.min(24);
    let area = Rect::new(
        screen.x + (screen.width - width) / 2,
        screen.y + (screen.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, area);
    app.overlay.set(area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(" Usage ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.panel));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    for area in &popup.tab_areas {
        area.set(Rect::default());
    }
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let muted = Style::default().fg(theme.muted);
    let bold = Style::default().fg(theme.fg).add_modifier(Modifier::BOLD);

    // Tabs, each in its own rectangle so a click can select it.
    let mut x = inner.x;
    for (index, provider) in TABS.iter().enumerate() {
        let label = format!(" {} ", provider.label());
        let width = label.chars().count() as u16;
        if x + width > inner.right() {
            break;
        }
        let rect = Rect::new(x, inner.y, width, 1);
        popup.tab_areas[index].set(rect);
        let style = if index == popup.tab {
            Style::default()
                .fg(theme.highlight_fg())
                .bg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            muted
        };
        frame.render_widget(Paragraph::new(Line::from(Span::styled(label, style))), rect);
        x += width + 1;
    }
    if inner.height < 3 {
        return;
    }

    let note = if app.provider == ProviderId::OpencodeGo {
        "OpenCode Go does not report subscription usage."
    } else {
        ""
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(note, muted))),
        Rect::new(inner.x, inner.y + 1, inner.width, 1),
    );
    if inner.height < 5 {
        return;
    }

    let slot = &app.usage_slots[popup.tab];
    let mut lines: Vec<Line> = Vec::new();
    match &slot.report {
        Some(Ok(groups)) => {
            for (index, group) in groups.iter().enumerate() {
                if index > 0 {
                    lines.push(Line::default());
                }
                if let Some(title) = &group.title {
                    lines.push(Line::from(Span::styled(
                        title.clone(),
                        Style::default()
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    )));
                }
                if let Some(note) = &group.note {
                    lines.push(Line::from(Span::styled(note.clone(), muted)));
                }
                for window in &group.windows {
                    lines.push(Line::from(Span::styled(window.title.clone(), bold)));
                    match window.used_pct {
                        Some(pct) => {
                            let mut spans = bar(pct, theme);
                            spans.push(Span::styled(
                                format!("  {}% used", pct.round() as i32),
                                bold,
                            ));
                            lines.push(Line::from(spans));
                        }
                        None => {
                            lines.push(Line::from(Span::styled("Quota info unavailable", muted)))
                        }
                    }
                    lines.push(match window.resets_at.and_then(format_reset) {
                        Some(reset) => Line::from(Span::styled(reset, muted)),
                        None => Line::default(),
                    });
                    lines.push(Line::default());
                }
            }
            while lines.last().is_some_and(|line| line.width() == 0) {
                lines.pop();
            }
        }
        Some(Err(err)) => {
            lines.push(Line::from(Span::styled(
                err.clone(),
                Style::default().fg(theme.warn),
            )));
        }
        None if slot.rx.is_some() => {
            lines.push(Line::from(Span::styled("Loading usage…", muted)));
        }
        None => {
            lines.push(Line::from(Span::styled("No usage data.", muted)));
        }
    }

    let body = Rect::new(inner.x, inner.y + 2, inner.width, inner.height - 3);
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let total = paragraph.line_count(body.width) as usize;
    let max_scroll = total.saturating_sub(body.height as usize);
    let scroll = popup.scroll.get().min(max_scroll);
    popup.scroll.set(scroll);
    frame.render_widget(paragraph.scroll((scroll as u16, 0)), body);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "←→ tab · ↑↓ scroll · esc close",
            muted,
        ))),
        Rect::new(inner.x, inner.bottom() - 1, inner.width, 1),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::SLASH_COMMANDS;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    const AGY_FIXTURE: &str = r#"{
      "status": "SUCCESS",
      "command": {
        "name": "usage",
        "data": {
          "description": "Within each group, models share a weekly limit and a 5-hour limit.",
          "groups": [
            {
              "name": "Gemini Models",
              "description": "Models within this group: Gemini Neon, Gemini Carbon",
              "buckets": [
                {"id": "gemini-weekly", "name": "Weekly Limit Remaining", "window": "weekly",
                 "remaining_fraction": 0.3595151901245117, "reset_time": "2026-12-30T13:05:13Z"},
                {"id": "gemini-5h", "name": "Five Hour Limit Remaining", "window": "5h",
                 "remaining_fraction": 0.5301833748817444, "reset_time": "2026-12-25T22:22:20Z"}
              ]
            },
            {
              "name": "Claude and GPT models",
              "description": "Models within this group: Claude Opus 5.5, Claude Sonnet 5.5",
              "buckets": [
                {"id": "3p-weekly", "name": "Weekly Limit Remaining", "window": "weekly",
                 "remaining_fraction": 0.4288540780544281, "reset_time": "2026-12-30T23:16:04Z"},
                {"id": "3p-5h", "name": "Five Hour Limit Remaining", "window": "5h",
                 "remaining_fraction": 1}
              ]
            }
          ]
        }
      }
    }"#;

    fn claude_fixture() -> serde_json::Value {
        serde_json::json!({
            "five_hour": {
                "utilization": 34.5,
                "resets_at": "2026-12-25T21:00:00.000000+00:00"
            },
            "seven_day": {
                "utilization": 12.0,
                "resets_at": "2026-12-28T00:00:00Z"
            }
        })
    }

    fn agy_report() -> Vec<Group> {
        let value: serde_json::Value = serde_json::from_str(AGY_FIXTURE).unwrap();
        parse_agy_usage(&value).unwrap()
    }

    /// An app with both slots holding fresh reports, so opening `/usage`
    /// does not start a fetch.
    fn seeded(provider: ProviderId) -> App {
        let mut app = App::new();
        app.provider = provider;
        app.usage_slots[0].report =
            Some(claude_report(&llm::parse_claude_usage(&claude_fixture())));
        app.usage_slots[0].fetched = Some(Instant::now());
        app.usage_slots[1].report = Some(Ok(agy_report()));
        app.usage_slots[1].fetched = Some(Instant::now());
        app
    }

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| crate::ui::draw(frame, app)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::from(code));
    }

    #[test]
    fn usage_is_a_registered_slash_command_that_opens_on_the_current_provider() {
        assert!(SLASH_COMMANDS.iter().any(|c| c.name == "/usage"));
        assert!(
            crate::app::filter_slash("/us")
                .iter()
                .any(|c| c.name == "/usage")
        );

        let expected = [
            (ProviderId::Claude, 0),
            (ProviderId::Antigravity, 1),
            // OpenCode Go has no usage of its own; the Claude tab opens.
            (ProviderId::OpencodeGo, 0),
        ];
        for (provider, tab) in expected {
            let mut app = seeded(provider);
            app.input.set("/usage");
            press(&mut app, KeyCode::Enter);
            let popup = app.usage.as_ref().expect("/usage opens the popup");
            assert_eq!(popup.tab, tab, "{provider:?}");
        }
    }

    #[test]
    fn opencode_go_has_no_tab_and_says_so() {
        let mut app = seeded(ProviderId::OpencodeGo);
        app.open_usage();
        let text = screen(&mut app, 90, 30);
        assert!(text.contains("Claude") && text.contains("Antigravity"));
        assert!(text.contains("OpenCode Go does not report subscription usage."));
        assert_eq!(TABS.len(), 2);
        assert!(!TABS.contains(&ProviderId::OpencodeGo));
        assert!(fetch(ProviderId::OpencodeGo).is_err());
    }

    #[test]
    fn claude_usage_maps_session_and_weekly_windows() {
        let report = claude_report(&llm::parse_claude_usage(&claude_fixture())).unwrap();
        assert_eq!(report.len(), 1);
        let windows = &report[0].windows;
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].title, "Current session");
        assert_eq!(windows[0].used_pct, Some(34.5));
        assert_eq!(windows[0].resets_at, Some(1_798_232_400));
        assert_eq!(windows[1].title, "Current week (all models)");
        assert_eq!(windows[1].used_pct, Some(12.0));
        assert_eq!(windows[1].resets_at, Some(1_798_416_000));
    }

    #[test]
    fn claude_usage_without_windows_is_an_error() {
        let report = claude_report(&llm::parse_claude_usage(&serde_json::json!({})));
        assert!(report.is_err());
    }

    #[test]
    fn agy_usage_splits_gemini_and_claude_groups_with_used_percent() {
        let report = agy_report();
        assert_eq!(report.len(), 2);
        assert_eq!(report[0].title.as_deref(), Some("Gemini Models"));
        assert_eq!(report[1].title.as_deref(), Some("Claude and GPT models"));

        // 5h windows come before weekly ones, whatever order agy prints them in.
        let gemini = &report[0].windows;
        assert_eq!(gemini.len(), 2);
        assert_eq!(gemini[0].title, "Current session (5h)");
        assert_eq!(gemini[0].resets_at, Some(1_798_237_340));
        let used = gemini[0].used_pct.unwrap();
        assert!((used - 46.98).abs() < 0.01, "{used}");
        assert_eq!(gemini[1].title, "Current week");
        let used = gemini[1].used_pct.unwrap();
        assert!((used - 64.05).abs() < 0.01, "{used}");
        assert_eq!(gemini[1].resets_at, Some(1_798_635_913));

        let claude = &report[1].windows;
        assert_eq!(claude[0].title, "Current session (5h)");
        // A full bucket without a reset time reports 0% used and no reset.
        assert_eq!(claude[0].used_pct, Some(0.0));
        assert_eq!(claude[0].resets_at, None);
        assert_eq!(claude[1].title, "Current week");
        assert_eq!(claude[1].resets_at, Some(1_798_672_564));
    }

    #[test]
    fn agy_usage_keeps_missing_percentages_unavailable() {
        let value = serde_json::json!({"command": {"data": {"groups": [
            {"name": "Gemini Models", "buckets": [{"id": "gemini-weekly", "window": "weekly"}]},
            {"name": "Claude and GPT models", "description": "Models within this group: none", "buckets": []}
        ]}}});
        let report = parse_agy_usage(&value).unwrap();
        assert_eq!(report[0].windows[0].used_pct, None);
        assert_eq!(report[0].note, None);
        assert!(report[1].windows.is_empty());
        assert_eq!(
            report[1].note.as_deref(),
            Some("Models within this group: none")
        );

        let missing = serde_json::json!({"status": "SUCCESS"});
        assert!(parse_agy_usage(&missing).is_err());
        let empty = serde_json::json!({"command": {"data": {"groups": []}}});
        assert!(parse_agy_usage(&empty).is_err());
    }

    #[test]
    fn arrow_h_l_and_tab_switch_tabs_and_esc_closes() {
        let mut app = seeded(ProviderId::Claude);
        app.open_usage();
        assert_eq!(app.usage.as_ref().unwrap().tab, 0);

        press(&mut app, KeyCode::Right);
        assert_eq!(app.usage.as_ref().unwrap().tab, 1);
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.usage.as_ref().unwrap().tab, 0);
        press(&mut app, KeyCode::Left);
        assert_eq!(app.usage.as_ref().unwrap().tab, 1);
        press(&mut app, KeyCode::Char('h'));
        assert_eq!(app.usage.as_ref().unwrap().tab, 0);
        press(&mut app, KeyCode::Char('l'));
        assert_eq!(app.usage.as_ref().unwrap().tab, 1);
        press(&mut app, KeyCode::BackTab);
        assert_eq!(app.usage.as_ref().unwrap().tab, 0);

        press(&mut app, KeyCode::Esc);
        assert!(app.usage.is_none());
    }

    #[test]
    fn pasting_while_open_does_not_leak_into_the_chat_input() {
        let mut app = seeded(ProviderId::Claude);
        app.open_usage();
        app.handle_paste("hidden text".into());
        assert!(app.input.is_empty());
        assert!(app.usage.is_some());
        press(&mut app, KeyCode::Esc);
        assert!(app.input.is_empty());
    }

    #[test]
    fn scrolling_keys_move_the_body_and_ctrl_or_alt_are_ignored() {
        let mut app = seeded(ProviderId::Claude);
        app.open_usage();
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.usage.as_ref().unwrap().scroll.get(), 2);
        press(&mut app, KeyCode::Up);
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.usage.as_ref().unwrap().scroll.get(), 0);

        app.handle_key(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::CONTROL));
        app.handle_key(KeyEvent::new(KeyCode::Char('l'), KeyModifiers::ALT));
        app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::ALT));
        assert_eq!(app.usage.as_ref().unwrap().tab, 0);
        assert!(app.usage.is_some());
    }

    #[test]
    fn clicking_a_tab_selects_it() {
        let mut app = seeded(ProviderId::Claude);
        app.open_usage();
        screen(&mut app, 90, 24);
        let antigravity = app.usage.as_ref().unwrap().tab_areas[1].get();
        assert!(antigravity.width > 0);
        assert!(app.click_usage((antigravity.x + 1, antigravity.y)));
        assert_eq!(app.usage.as_ref().unwrap().tab, 1);
        // A click outside both tabs leaves the selection alone.
        assert!(!app.click_usage((1, 1)));
        assert_eq!(app.usage.as_ref().unwrap().tab, 1);
    }

    #[test]
    fn claude_tab_shows_bars_percentages_and_reset_lines() {
        let mut app = seeded(ProviderId::Claude);
        app.open_usage();
        let text = screen(&mut app, 90, 24);
        for part in [
            "Usage",
            "Current session",
            "35% used",
            "Current week (all models)",
            "12% used",
            "Resets ",
            "█",
            "░",
            "←→ tab · ↑↓ scroll · esc close",
        ] {
            assert!(text.contains(part), "{part} missing: {text}");
        }
        assert!(!text.contains("Current week (all models)Quota"));
    }

    #[test]
    fn antigravity_tab_shows_gemini_and_claude_groups() {
        let mut app = seeded(ProviderId::Antigravity);
        app.open_usage();
        let text = screen(&mut app, 90, 24);
        for part in [
            "Gemini Models",
            "Claude and GPT models",
            "Current session (5h)",
            "Current week",
            "47% used",
            "64% used",
            "57% used",
            "Resets ",
        ] {
            assert!(text.contains(part), "{part} missing: {text}");
        }
        // A bucket without a reset time leaves the reset row empty, not wrong.
        assert!(!text.contains("Resets None"));
    }

    #[test]
    fn a_bucket_without_a_percentage_says_so_instead_of_zero() {
        let mut app = seeded(ProviderId::Antigravity);
        app.usage_slots[1].report = Some(Ok(vec![Group {
            title: Some("Gemini Models".into()),
            note: None,
            windows: vec![Window {
                title: "Current week".into(),
                used_pct: None,
                resets_at: None,
            }],
        }]));
        app.open_usage();
        let text = screen(&mut app, 90, 24);
        assert!(text.contains("Quota info unavailable"), "{text}");
        assert!(!text.contains("0% used"), "{text}");
        assert!(!text.contains('█'), "{text}");
    }

    #[test]
    fn errors_and_loading_render_inside_the_tab() {
        let mut app = seeded(ProviderId::Claude);
        app.open_usage();
        let text = screen(&mut app, 90, 24);
        assert!(text.contains("Current session"), "{text}");

        // A manual error is drawn as-is without starting a fetch.
        app.usage_slots[0].report = Some(Err("Claude OAuth token not found".into()));
        let text = screen(&mut app, 90, 24);
        assert!(text.contains("Claude OAuth token not found"), "{text}");

        app.usage_slots[0].report = None;
        let (tx, rx) = channel();
        app.usage_slots[0].rx = Some(rx);
        let text = screen(&mut app, 90, 24);
        assert!(text.contains("Loading usage…"), "{text}");
        tx.send(Ok(claude_report(&llm::parse_claude_usage(
            &claude_fixture(),
        ))
        .unwrap()))
            .unwrap();
        app.poll_usage_popup();
        assert!(app.usage_slots[0].rx.is_none());
        let text = screen(&mut app, 90, 24);
        assert!(text.contains("Current session"), "{text}");
    }

    #[test]
    fn a_fresh_report_is_not_refetched_but_errors_and_old_ones_are() {
        let mut app = seeded(ProviderId::Claude);
        app.open_usage();
        assert!(app.usage_slots[0].rx.is_none());
        assert!(app.usage_slots[1].rx.is_none());

        app.usage_slots[0].report = Some(Err("failed".into()));
        app.usage_slots[1].fetched = Some(Instant::now() - FRESH - Duration::from_secs(1));
        app.open_usage();
        assert!(app.usage_slots[0].rx.is_some());
        assert!(app.usage_slots[1].rx.is_some());
        // The stale error is hidden while the retry runs.
        assert!(app.usage_slots[0].report.is_none());
        // Detach the fetch threads from the test so they cannot linger on drop.
        app.usage_slots[0].rx = None;
        app.usage_slots[1].rx = None;
    }

    #[test]
    fn the_wheel_scrolls_the_popup_body() {
        let mut app = seeded(ProviderId::Antigravity);
        app.open_usage();
        screen(&mut app, 90, 24);
        let overlay = app.overlay.get();
        assert!(app.usage.as_ref().unwrap().scroll.get() == 0);
        // 90x24 shows all of Antigravity already; shrink so scrolling has room.
        screen(&mut app, 90, 12);
        let _ = overlay;
        app.wheel_usage(-1);
        assert_eq!(app.usage.as_ref().unwrap().scroll.get(), 3);
        app.wheel_usage(1);
        assert_eq!(app.usage.as_ref().unwrap().scroll.get(), 0);
    }
}
