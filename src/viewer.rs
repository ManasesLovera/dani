//! `dani sessions`: a full-screen view of the sessions of every project,
//! refreshed from their files.

use std::io::{self, Write, stdout};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::catalog::{self, ProviderId};
use crate::sessions::{self, Cache, Session, Status};
use crate::theme::{self, Theme};
use crate::{config, display_path, input, logo, runner};

const REFRESH: Duration = Duration::from_secs(1);
const SIDEBAR: u16 = 36;
const HEADER: u16 = 7;

struct Entry {
    session: Session,
    /// A runner works for it.
    alive: bool,
}

#[derive(Default)]
struct Viewer {
    entries: Vec<Entry>,
    selected: usize,
    sidebar: bool,
    /// The selected session is open; only without the sidebar.
    detail: bool,
    scroll: u16,
    /// Ctrl+D was pressed once on the selected session.
    confirm: bool,
    message: Option<String>,
}

impl Viewer {
    /// Takes a fresh listing, staying on the selected session.
    fn set(&mut self, entries: Vec<Entry>) {
        let id = self.selected().map(|entry| entry.session.id.clone());
        self.entries = entries;
        let found = id
            .as_ref()
            .and_then(|id| self.entries.iter().position(|entry| entry.session.id == *id));
        match found {
            Some(index) => self.selected = index,
            None => {
                self.selected = self.selected.min(self.entries.len().saturating_sub(1));
                // What was open or about to be deleted is gone.
                if id.is_some() {
                    self.detail = false;
                    self.confirm = false;
                }
            }
        }
    }

    fn selected(&self) -> Option<&Entry> {
        self.entries.get(self.selected)
    }

    fn select(&mut self, delta: isize) {
        let last = self.entries.len().saturating_sub(1);
        self.selected = self.selected.saturating_add_signed(delta).min(last);
        self.scroll = 0;
    }

    /// Returns what the key asks of the outside world.
    fn handle_key(&mut self, key: KeyEvent) -> Action {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let confirmed = std::mem::take(&mut self.confirm);
        self.message = None;
        match key.code {
            KeyCode::Char('c') if ctrl => return Action::Quit,
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Char('d') if ctrl => {
                if let Some(entry) = self.selected() {
                    let (id, name) = (entry.session.id.clone(), entry.session.name().to_string());
                    if confirmed {
                        return Action::Delete(id);
                    }
                    self.confirm = true;
                    self.message = Some(format!("Ctrl+D again to delete \"{name}\"."));
                }
            }
            KeyCode::Esc if !self.detail => return Action::Quit,
            KeyCode::Esc | KeyCode::Backspace => self.detail = false,
            KeyCode::Left => {
                self.sidebar = !self.sidebar;
                self.detail = false;
            }
            KeyCode::Enter if !self.sidebar && !self.entries.is_empty() => {
                self.detail = true;
                self.scroll = 0;
            }
            KeyCode::Up | KeyCode::Char('k') => self.select(-1),
            KeyCode::Down | KeyCode::Char('j') => self.select(1),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(5),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(5),
            _ => {}
        }
        Action::None
    }
}

#[derive(Debug, PartialEq)]
enum Action {
    None,
    Quit,
    Delete(String),
}

/// The theme saved in `config.toml`, and the provider and model it names.
fn settings() -> (Theme, String) {
    let saved = config::load();
    let provider = saved
        .provider
        .as_deref()
        .and_then(ProviderId::from_slug)
        .unwrap_or(ProviderId::OpencodeGo);
    let choice = saved
        .theme
        .as_deref()
        .and_then(|slug| theme::THEMES.iter().position(|(id, _)| *id == slug))
        .unwrap_or(1);
    let found = saved
        .model
        .as_deref()
        .and_then(|id| catalog::find_model(provider, id))
        .unwrap_or_else(|| catalog::default_model(provider));
    if saved.unified_providers {
        let label = catalog::unified_label(found);
        return (theme::active(ProviderId::Claude, choice), label);
    }
    (theme::active(provider, choice), format!("{} / {}", provider.label(), found.id))
}

fn refresh(viewer: &mut Viewer, cache: &mut Cache, base: &PathBuf, root: &PathBuf) {
    let entries = cache
        .list(base)
        .into_iter()
        .map(|session| {
            let alive = sessions::working(&session, &root.join(&session.id));
            Entry { session, alive }
        })
        .collect();
    viewer.set(entries);
}

pub fn run(terminate: &AtomicBool) -> io::Result<()> {
    let (theme, model) = settings();
    let (base, root) = (sessions::base_dir(), runner::state_root());
    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen, Hide)?;
    let result = event_loop(terminate, theme, &model, &base, &root);
    let _ = stdout().flush();
    disable_raw_mode()?;
    execute!(stdout(), LeaveAlternateScreen, Show)?;
    result
}

fn event_loop(
    terminate: &AtomicBool,
    theme: Theme,
    model: &str,
    base: &PathBuf,
    root: &PathBuf,
) -> io::Result<()> {
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout()))?;
    terminal.clear()?;
    let keys = input::spawn_key_reader();
    let mut viewer = Viewer::default();
    let mut cache = Cache::default();
    let mut read: Option<Instant> = None;
    while !terminate.load(Ordering::Relaxed) {
        if read.is_none_or(|at| at.elapsed() >= REFRESH) {
            refresh(&mut viewer, &mut cache, base, root);
            read = Some(Instant::now());
        }
        terminal.draw(|frame| draw(frame, &viewer, theme, model, sessions::now()))?;
        match keys.recv_timeout(Duration::from_millis(200)) {
            Ok(input::InputEvent::Key(key)) => match viewer.handle_key(key) {
                Action::Quit => break,
                Action::Delete(id) => {
                    if let Err(err) = sessions::delete(base, &root.join(&id), &id) {
                        viewer.message = Some(format!("Not deleted: {err}."));
                    }
                    read = None;
                }
                Action::None => {}
            },
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

fn dot(status: Status, theme: Theme) -> Span<'static> {
    let (glyph, color): (&str, Color) = match status {
        Status::NeedsInput => ("●", theme.effort),
        Status::Running => ("●", theme.accent),
        Status::Queued => ("○", theme.muted),
        Status::Failed => ("●", theme.warn),
        Status::Stopped => ("■", theme.muted),
        Status::Done => ("●", theme.ok),
        Status::Idle => ("○", theme.border),
    };
    Span::styled(format!("{glyph} "), Style::default().fg(color))
}

/// `#22`, or `PR 2` for several pull requests.
fn pr_label(session: &Session) -> Option<String> {
    let mut numbers: Vec<u32> = session.board.tasks.iter().filter_map(|task| task.pr).collect();
    numbers.sort_unstable();
    numbers.dedup();
    match numbers.as_slice() {
        [] => None,
        [one] => Some(format!("#{one}")),
        many => Some(format!("PR {}", many.len())),
    }
}

/// Task names, then how they stand.
fn summary(entry: &Entry) -> String {
    let names: Vec<&str> =
        entry.session.board.tasks.iter().map(|task| task.title.as_str()).collect();
    let counts = sessions::counts(&entry.session, entry.alive);
    if names.is_empty() { counts } else { format!("{counts} — {}", names.join(", ")) }
}

/// The first line of the rows to show, so that line `end` is in view.
fn offset(end: usize, height: u16) -> u16 {
    end.saturating_sub(height as usize).min(u16::MAX as usize) as u16
}

fn selectable(selected: bool, style: Style, theme: Theme) -> Style {
    if selected {
        style.bg(theme.panel).add_modifier(Modifier::BOLD)
    } else {
        style
    }
}

fn draw(frame: &mut Frame, viewer: &Viewer, theme: Theme, model: &str, now: u64) {
    let base = Style::default().fg(theme.fg).bg(theme.bg);
    frame.render_widget(Block::default().style(base), frame.area());
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(HEADER),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    draw_header(frame, viewer, header, theme, model);

    if viewer.entries.is_empty() {
        let text = "No sessions yet. Run `dani` in a project folder and send a prompt.";
        frame.render_widget(
            Paragraph::new(text).style(Style::default().fg(theme.muted)).wrap(Wrap { trim: true }),
            body,
        );
    } else if viewer.sidebar {
        let [left, right] =
            Layout::horizontal([Constraint::Length(SIDEBAR.min(body.width / 2)), Constraint::Min(0)])
                .areas(body);
        draw_sidebar(frame, viewer, left, theme);
        draw_detail(frame, viewer, right, theme, now);
    } else if viewer.detail {
        draw_detail(frame, viewer, body, theme, now);
    } else {
        draw_list(frame, viewer, body, theme, now);
    }

    let hints = if viewer.detail {
        "esc back · pgup/pgdn scroll · ← sidebar · ctrl+d delete · q quit"
    } else if viewer.sidebar {
        "↑↓/jk select · ← hide sidebar · pgup/pgdn scroll · ctrl+d delete · q quit"
    } else {
        "↑↓/jk select · enter open · ← sidebar · ctrl+d delete · q quit"
    };
    let line = match &viewer.message {
        Some(message) => Span::styled(message.clone(), Style::default().fg(theme.warn)),
        None => Span::styled(hints, Style::default().fg(theme.muted)),
    };
    frame.render_widget(Paragraph::new(Line::from(line)), footer);
}

fn draw_header(frame: &mut Frame, viewer: &Viewer, area: Rect, theme: Theme, model: &str) {
    let [art, text] =
        Layout::horizontal([Constraint::Length(14), Constraint::Min(0)]).areas(area);
    frame.render_widget(logo::Logo, Rect { width: art.width.min(12), height: art.height.min(6), ..art });
    let total = |status| {
        viewer
            .entries
            .iter()
            .map(|entry| sessions::count(&entry.session, entry.alive, status))
            .sum::<usize>()
    };
    let muted = Style::default().fg(theme.muted);
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("dani {}", env!("CARGO_PKG_VERSION")),
            Style::default().fg(theme.accent).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(format!("all projects · {model}"), muted)),
        Line::from(Span::styled(
            format!(
                "{} awaiting input · {} completed",
                total(Status::NeedsInput),
                total(Status::Done)
            ),
            muted,
        )),
    ];
    frame.render_widget(Paragraph::new(lines), text);
}

fn draw_list(frame: &mut Frame, viewer: &Viewer, area: Rect, theme: Theme, now: u64) {
    let muted = Style::default().fg(theme.muted);
    let mut lines = Vec::new();
    for (index, entry) in viewer.entries.iter().enumerate() {
        let selected = index == viewer.selected;
        let session = &entry.session;
        let mut spans = vec![
            dot(sessions::status(session, entry.alive), theme),
            Span::styled(
                session.name().to_string(),
                selectable(selected, Style::default().fg(theme.fg), theme),
            ),
        ];
        if let Some(pr) = pr_label(session) {
            spans.push(Span::styled(format!("  {pr}"), Style::default().fg(theme.path)));
        }
        spans.push(Span::styled(format!("  {}", sessions::age(session.updated_at, now)), muted));
        lines.push(Line::from(spans));
        lines.push(Line::from(Span::styled(
            format!("  {} · {}", display_path(&session.cwd), summary(entry)),
            muted,
        )));
    }
    let scroll = offset((viewer.selected + 1) * 2, area.height);
    frame.render_widget(Paragraph::new(lines).scroll((scroll, 0)), area);
}

fn draw_sidebar(frame: &mut Frame, viewer: &Viewer, area: Rect, theme: Theme) {
    let block = Block::default().borders(Borders::RIGHT).border_style(Style::default().fg(theme.border));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let [head, rows] =
        Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(inner);
    let muted = Style::default().fg(theme.muted);
    let waiting = viewer
        .entries
        .iter()
        .filter(|entry| sessions::status(&entry.session, entry.alive) == Status::NeedsInput)
        .count();
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled("Sessions", Style::default().add_modifier(Modifier::BOLD))),
            Line::from(Span::styled(
                format!("All {} / Needs input {waiting}", viewer.entries.len()),
                muted,
            )),
        ]),
        head,
    );

    let mut lines = Vec::new();
    let mut selected_end = 0;
    let mut folder = None;
    for (index, entry) in viewer.entries.iter().enumerate() {
        let cwd = &entry.session.cwd;
        if folder != Some(cwd) {
            folder = Some(cwd);
            let name = cwd.file_name().map_or_else(|| cwd.to_string_lossy(), |n| n.to_string_lossy());
            lines.push(Line::from(Span::styled(name.into_owned(), Style::default().fg(theme.path))));
        }
        let selected = index == viewer.selected;
        lines.push(Line::from(vec![
            Span::raw(" "),
            dot(sessions::status(&entry.session, entry.alive), theme),
            Span::styled(
                entry.session.name().to_string(),
                selectable(selected, Style::default().fg(theme.fg), theme),
            ),
        ]));
        if selected {
            selected_end = lines.len();
        }
    }
    let scroll = offset(selected_end, rows.height);
    frame.render_widget(Paragraph::new(lines).scroll((scroll, 0)), rows);
}

fn detail_lines(entry: &Entry, theme: Theme, now: u64) -> Vec<Line<'static>> {
    let session = &entry.session;
    let muted = Style::default().fg(theme.muted);
    let mut lines = vec![
        Line::from(Span::styled(
            session.name().to_string(),
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(display_path(&session.cwd), Style::default().fg(theme.path))),
        Line::from(Span::styled(
            format!(
                "{}/{} · {} · {}",
                session.provider,
                session.model,
                session.short_id(),
                sessions::age(session.updated_at, now)
            ),
            muted,
        )),
    ];
    if session.board.tasks.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("No tasks.", muted)));
    }
    for task in &session.board.tasks {
        let status = sessions::task_status(task, entry.alive);
        lines.push(Line::from(""));
        let mut head = vec![
            dot(status, theme),
            Span::raw(format!("#{} {}", task.id, task.title)),
            Span::styled(format!("  {}", status.label()), muted),
        ];
        if let Some(pr) = task.pr {
            head.push(Span::styled(format!("  PR #{pr}"), Style::default().fg(theme.path)));
        }
        lines.push(Line::from(head));
        let steps: Vec<String> = task
            .steps
            .iter()
            .enumerate()
            .map(|(index, step)| {
                let mark = if index == task.current && task.steps.len() > 1 { "▸" } else { "" };
                format!("{mark}{}", step.worker)
            })
            .collect();
        lines.push(Line::from(Span::styled(format!("  {}", steps.join(" → ")), muted)));
        if let Some(workspace) = &task.workspace {
            let changes = &task.changes.stat;
            lines.push(Line::from(Span::styled(format!("  {} {changes}", workspace.branch), muted)));
        }
        for note in task.note.lines() {
            lines.push(Line::from(Span::styled(format!("  {note}"), Style::default().fg(theme.warn))));
        }
        let report = task.steps.iter().rev().find_map(|step| step.report.as_deref());
        for text in report.into_iter().flat_map(str::lines).take(6) {
            lines.push(Line::from(format!("  {text}")));
        }
    }
    lines
}

fn draw_detail(frame: &mut Frame, viewer: &Viewer, area: Rect, theme: Theme, now: u64) {
    let Some(entry) = viewer.selected() else {
        return;
    };
    let area = Rect { x: area.x + 1, width: area.width.saturating_sub(1), ..area };
    let text = Paragraph::new(detail_lines(entry, theme, now)).wrap(Wrap { trim: false });
    // Stop at the last line, however long the key is held.
    let most = offset(text.line_count(area.width), area.height);
    frame.render_widget(text.scroll((viewer.scroll.min(most), 0)), area);
}

#[cfg(test)]
mod tests {
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::sessions::tests::{save, temp};

    fn key(viewer: &mut Viewer, code: KeyCode) -> Action {
        viewer.handle_key(KeyEvent::from(code))
    }

    fn viewer(name: &str) -> (Viewer, PathBuf) {
        let dir = temp(name);
        let base = dir.join("sessions");
        save(&base, "0a", "/p/alpha", "first job");
        save(&base, "0b", "/p/beta", "second job");
        sessions::update(&base, "0b", None, |s| s.board.tasks[0].pr = Some(22)).unwrap();
        let mut viewer = Viewer::default();
        refresh(&mut viewer, &mut Cache::default(), &base, &dir.join("run"));
        (viewer, dir)
    }

    fn screen(viewer: &Viewer) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let theme = theme::active(ProviderId::Claude, 1);
        terminal.draw(|frame| draw(frame, viewer, theme, "model", sessions::now())).unwrap();
        terminal.backend().buffer().content().iter().map(|cell| cell.symbol()).collect()
    }

    #[test]
    fn keys_move_open_toggle_and_quit() {
        let (mut viewer, dir) = viewer("keys");
        key(&mut viewer, KeyCode::Char('j'));
        key(&mut viewer, KeyCode::Down);
        assert_eq!(viewer.selected, 1);
        key(&mut viewer, KeyCode::Char('k'));
        assert_eq!(viewer.selected, 0);
        key(&mut viewer, KeyCode::Enter);
        assert!(viewer.detail);
        assert_eq!(key(&mut viewer, KeyCode::Esc), Action::None);
        assert!(!viewer.detail);
        key(&mut viewer, KeyCode::Enter);
        key(&mut viewer, KeyCode::Backspace);
        assert!(!viewer.detail);
        key(&mut viewer, KeyCode::Left);
        assert!(viewer.sidebar);
        key(&mut viewer, KeyCode::Left);
        assert!(!viewer.sidebar);
        for code in [KeyCode::Esc, KeyCode::Char('q')] {
            assert_eq!(key(&mut viewer, code), Action::Quit);
        }
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(viewer.handle_key(ctrl_c), Action::Quit);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleting_takes_two_presses_and_a_refresh_keeps_the_selection() {
        let (mut viewer, dir) = viewer("viewer-delete");
        let ctrl_d = KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL);
        key(&mut viewer, KeyCode::Down);
        let id = viewer.selected().unwrap().session.id.clone();
        assert_eq!(viewer.handle_key(ctrl_d), Action::None);
        assert_eq!(viewer.handle_key(ctrl_d), Action::Delete(id.clone()));

        let base = dir.join("sessions");
        save(&base, "0c", "/p/gamma", "third job");
        refresh(&mut viewer, &mut Cache::default(), &base, &dir.join("run"));
        assert_eq!(viewer.selected().unwrap().session.id, id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_layout_shows_the_sessions_of_all_projects() {
        let (mut viewer, dir) = viewer("layouts");
        let list = screen(&viewer);
        for part in ["dani 0.", "0 awaiting input · 2 completed", "first job", "second job", "#22"] {
            assert!(list.contains(part), "{part}: {list}");
        }
        viewer.sidebar = true;
        let side = screen(&viewer);
        for part in ["All 2 / Needs input 0", "alpha", "beta", "#1 "] {
            assert!(side.contains(part), "{part}: {side}");
        }
        viewer.set(Vec::new());
        assert!(screen(&viewer).contains("No sessions yet"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn several_pull_requests_are_counted() {
        let (viewer, dir) = viewer("prs");
        let mut session = viewer.entries.iter().find(|e| e.session.id == "0b").unwrap().session.clone();
        assert_eq!(pr_label(&session).as_deref(), Some("#22"));
        let mut other = session.board.tasks[0].clone();
        other.pr = Some(23);
        session.board.tasks.push(other);
        assert_eq!(pr_label(&session).as_deref(), Some("PR 2"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
