//! The task panel on the right: a list of every task, or one of them with
//! what its agent is doing.

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use crate::app::App;
use crate::catalog::{ModelInfo, ProviderId};
use crate::claude_view::{fit, wrap};
use crate::tasks::{State, Task};
use crate::theme::Theme;
use crate::ui;

/// Narrower screens show the panel only on request, over the chat.
const WIDE: u16 = 110;
/// Rows of a task in the list, with the blank one after it.
const ROWS: usize = 3;

/// A restart or stop that waits for Enter, so a typed letter cannot do it.
pub struct Confirm {
    restart: bool,
    task: usize,
    /// None restarts from the step the task is at.
    step: Option<usize>,
    /// The key that asked, typed out if the user goes on writing.
    typed: char,
    /// The key was refused, so nothing waits for Enter; only the letter is
    /// kept in case the user is typing a word.
    refused: bool,
    /// Models a restart can use, and why the step failed on each before.
    models: Vec<(&'static ModelInfo, Option<String>)>,
    chosen: usize,
}

#[derive(Default)]
pub struct Sidebar {
    pub confirm: Option<Confirm>,
    /// The user's choice; None shows it when there are tasks and room.
    shown: Option<bool>,
    /// Keys go to the panel.
    pub focused: bool,
    selected: usize,
    /// The task on display; None shows the list.
    open: Option<usize>,
    /// The step on display; None follows the current one.
    step: Option<usize>,
    /// Rows scrolled up from the newest.
    scroll: u16,
    /// The list window follows the selected task after a wheel move, even
    /// while the panel does not own the keyboard.
    list_scrolled: bool,
    /// Task rows that fit in the list body of the last draw.
    room: usize,
    pub area: Rect,
    close: Rect,
    back: Rect,
    rows: Vec<(Rect, usize)>,
}

impl App {
    fn sidebar_shown(&self, width: u16) -> bool {
        !self.board.tasks.is_empty() && self.sidebar.shown.unwrap_or(width >= WIDE)
    }

    pub fn open_sidebar(&mut self) {
        self.sidebar.shown = Some(true);
        self.sidebar.focused = true;
        self.sidebar.list_scrolled = false;
    }

    fn close_sidebar(&mut self) {
        self.sidebar.confirm = None;
        self.sidebar.shown = Some(false);
        self.sidebar.focused = false;
        self.sidebar.list_scrolled = false;
    }

    /// Shows the panel, then moves the keys to it, then hides it.
    pub fn toggle_sidebar(&mut self) {
        if self.sidebar.focused {
            self.close_sidebar();
        } else {
            self.open_sidebar();
        }
    }

    fn open_task(&mut self, id: usize) {
        self.sidebar.confirm = None;
        self.sidebar.open = Some(id);
        self.sidebar.step = None;
        self.sidebar.scroll = 0;
        self.sidebar.focused = true;
        self.sidebar.selected =
            self.board.tasks.iter().position(|task| task.id == id).unwrap_or_default();
    }

    /// The task and step on display.
    pub(crate) fn displayed(&self) -> Option<(&Task, usize)> {
        let task = self.board.task(self.sidebar.open?)?;
        Some((task, self.sidebar.step.unwrap_or(task.current).min(task.steps.len() - 1)))
    }

    /// Drops panel state that points at tasks the runner removed.
    pub fn prune_sidebar_tasks(&mut self) {
        if self.sidebar.open.is_some_and(|id| self.board.task(id).is_none()) {
            self.sidebar.open = None;
        }
        self.sidebar.focused &= !self.board.tasks.is_empty();
        let gone = |confirm: &Confirm| self.board.task(confirm.task).is_none();
        if self.sidebar.confirm.as_ref().is_some_and(gone) {
            self.sidebar.confirm = None;
        }
        if !self.board.tasks.is_empty() {
            self.sidebar.selected = self.sidebar.selected.min(self.board.tasks.len() - 1);
        }
    }

    /// A wheel notch over the panel: `direction` is +1 for up and -1 for
    /// down. An open task scrolls its transcript. In the list, a focused
    /// panel moves the selection, while an unfocused one scrolls the window
    /// itself by one task per notch. Focus stays where it was.
    pub(crate) fn wheel_sidebar(&mut self, direction: i32) {
        let Some(last) = self.board.tasks.len().checked_sub(1) else {
            return;
        };
        if self.displayed().is_some() {
            let delta = direction * 3;
            self.sidebar.scroll =
                (i32::from(self.sidebar.scroll) + delta).clamp(0, u16::MAX.into()) as u16;
            return;
        }
        self.sidebar.selected = self.sidebar.selected.min(last);
        if self.sidebar.focused {
            self.sidebar.selected = if direction > 0 {
                self.sidebar.selected.saturating_sub(1)
            } else {
                (self.sidebar.selected + 1).min(last)
            };
            return;
        }
        // Unfocused, the window is what scrolls: start from where the list is
        // anchored now, move it one task, and park the selection on the row
        // that moved into view.
        let room = self.sidebar.room.max(1);
        let max_first = self.board.tasks.len().saturating_sub(room);
        let first = list_first(self, room);
        let next_first = if direction > 0 {
            first.saturating_sub(1)
        } else {
            (first + 1).min(max_first)
        };
        self.sidebar.selected = if next_first == first {
            if max_first == 0 {
                // Every task fits: walk the selection like the focused list.
                if direction > 0 {
                    self.sidebar.selected.saturating_sub(1)
                } else {
                    (self.sidebar.selected + 1).min(last)
                }
            } else if direction > 0 {
                // Already at that end of the list: the edge row takes it.
                first
            } else {
                (first + room - 1).min(last)
            }
        } else {
            (next_first + room - 1).min(last)
        };
        self.sidebar.list_scrolled = true;
    }

    /// Who gets what is typed, while a task is open in the panel.
    pub fn message_target(&self) -> Option<(usize, String)> {
        let (task, step) = self.displayed().filter(|_| self.sidebar.focused)?;
        Some((task.id, task.steps[step].label()))
    }

    /// Asks to confirm a restart or stop of `id`, or says why it cannot be done.
    /// `shown` is the step on display in an open task.
    fn ask_confirm(&mut self, typed: char, id: usize, shown: Option<usize>) {
        let Some(task) = self.board.task(id) else { return };
        let restart = typed.eq_ignore_ascii_case(&'r');
        let mut models = Vec::new();
        let mut refusal = None;
        let step = if restart {
            match self.board.restart_target(id, shown) {
                Ok(at) => {
                    models = self
                        .board
                        .restart_models(id, at, Some(&self.chat))
                        .into_iter()
                        .map(|choice| (choice.model, choice.failed))
                        .collect();
                    shown
                }
                Err(err) => {
                    refusal = Some(format!("Could not restart: {err}"));
                    None
                }
            }
        } else if matches!(task.state, State::Running | State::Queued | State::NeedsYou) {
            Some(task.current)
        } else {
            refusal = Some(format!("Could not stop: task {id} has already ended"));
            None
        };
        let chosen = models.iter().position(|(_, failed)| failed.is_none()).unwrap_or(0);
        let refused = refusal.is_some();
        if let Some(refusal) = refusal {
            self.set_error(refusal);
        }
        self.sidebar.confirm =
            Some(Confirm { restart, task: id, step, typed, refused, models, chosen });
    }

    /// Keys while a restart or stop waits to be confirmed. Returns true if the
    /// key is used up.
    pub(crate) fn handle_confirm_key(&mut self, key: &KeyEvent) -> bool {
        let Some(mut confirm) = self.sidebar.confirm.take() else {
            return false;
        };
        if !self.sidebar.focused {
            return false;
        }
        if confirm.refused && !matches!(key.code, KeyCode::Char(_)) {
            return false;
        }
        match key.code {
            KeyCode::Enter if key.modifiers.is_empty() => self.carry_out(confirm),
            KeyCode::Esc => {}
            KeyCode::Left | KeyCode::Right if confirm.restart => {
                let count = confirm.models.len().max(1);
                let step = if key.code == KeyCode::Left { count - 1 } else { 1 };
                confirm.chosen = (confirm.chosen + step) % count;
                self.sidebar.confirm = Some(confirm);
            }
            // The user was typing after all: both letters go where they would
            // have gone without the panel's keys.
            KeyCode::Char(ch) if (key.modifiers - KeyModifiers::SHIFT).is_empty() => {
                if self.open_question().is_none() && self.approval().is_none() {
                    if self.displayed().is_none() {
                        self.sidebar.focused = false;
                    }
                    self.input.insert_char(confirm.typed);
                    self.input.insert_char(ch);
                }
            }
            _ => return false,
        }
        true
    }

    fn carry_out(&mut self, confirm: Confirm) {
        let Confirm { restart, task, step, models, chosen, .. } = confirm;
        if !restart {
            if let Some(step) = step {
                self.request_stop_step(task, step);
            }
            return;
        }
        // Name a model only to change it.
        let current = self.board.task(task).and_then(|found| {
            found.steps.get(step.unwrap_or(found.current))?.model()
        });
        let model = models
            .get(chosen)
            .map(|(model, _)| *model)
            .filter(|model| {
                current.is_none_or(|now| (now.provider, now.id) != (model.provider, model.id))
            })
            .map(|model| format!("{}/{}", model.provider.slug(), model.id));
        self.request_restart(task, step, model);
    }

    /// The question the confirmation asks.
    fn confirm_text(&self) -> Option<String> {
        let confirm = self.sidebar.confirm.as_ref().filter(|confirm| !confirm.refused)?;
        let task = self.board.task(confirm.task)?;
        let at = confirm.step.unwrap_or(task.current);
        let step = task.steps.get(at)?;
        let what = format!("{} (step {}) of task {}", step.label(), at + 1, task.id);
        if !confirm.restart {
            return Some(format!("Stop {what}? enter to confirm · esc to cancel"));
        }
        let Some((model, failed)) = confirm.models.get(confirm.chosen) else {
            return Some(format!("Restart {what}? enter to confirm · esc to cancel"));
        };
        let failed = failed.as_ref().map(|why| format!(" (failed: {why})")).unwrap_or_default();
        Some(format!(
            "Restart {what} on {}{failed}? ‹ › model · enter to confirm · esc to cancel",
            model.name
        ))
    }

    /// Returns true if the key was for the panel.
    pub fn handle_sidebar_key(&mut self, key: &KeyEvent) -> bool {
        if !self.sidebar.focused || self.board.tasks.is_empty() || self.input.starts_with('/') {
            return false;
        }
        let ctrl_x = key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('x');
        let wheel = key.modifiers.contains(KeyModifiers::ALT);
        let last = self.board.tasks.len() - 1;
        self.sidebar.selected = self.sidebar.selected.min(last);
        // j and k stand in for the arrows. An open task has a message field, so
        // there they take shift, and only until something is typed.
        let plain = (key.modifiers - KeyModifiers::SHIFT).is_empty();
        let listing = self.displayed().is_none();
        let scrolling = !listing && self.input.is_empty();
        let code = match key.code {
            KeyCode::Char('j') if plain && listing => KeyCode::Down,
            KeyCode::Char('k') if plain && listing => KeyCode::Up,
            KeyCode::Char('J') if plain && scrolling => KeyCode::Down,
            KeyCode::Char('K') if plain && scrolling => KeyCode::Up,
            code => code,
        };

        // Restart and stop take a letter only while nothing is typed.
        let letter = match key.code {
            KeyCode::Char(ch @ ('r' | 'R' | 's' | 'S')) if plain && self.input.is_empty() => Some(ch),
            _ => None,
        };

        let Some((task, step)) = self.displayed() else {
            let selected = self.board.tasks[self.sidebar.selected].id;
            if let Some(ch) = letter {
                self.ask_confirm(ch, selected, None);
                return true;
            }
            match code {
                KeyCode::Up => self.sidebar.selected = self.sidebar.selected.saturating_sub(1),
                KeyCode::Down => self.sidebar.selected = (self.sidebar.selected + 1).min(last),
                KeyCode::Home if key.modifiers.is_empty() => self.sidebar.selected = 0,
                KeyCode::End if key.modifiers.is_empty() => self.sidebar.selected = last,
                KeyCode::Enter if key.modifiers.is_empty() => self.open_task(selected),
                KeyCode::Right if key.modifiers.is_empty() => self.open_task(selected),
                KeyCode::Esc | KeyCode::Left => {
                    // On a narrow screen the panel covers the chat.
                    if self.screen_area.width < WIDE {
                        self.close_sidebar();
                    }
                    self.sidebar.focused = false;
                }
                _ if ctrl_x => self.stop_task(selected),
                _ => {
                    // Typing goes to the main chat. Shift is part of typing:
                    // modifyOtherKeys reports shifted printable characters with
                    // KeyModifiers::SHIFT.
                    if matches!(key.code, KeyCode::Char(_)) && plain {
                        self.sidebar.focused = false;
                    }
                    return false;
                }
            }
            return true;
        };

        let (id, steps, worker) = (task.id, task.steps.len(), task.steps[step].worker.clone());
        if let Some(ch) = letter {
            self.ask_confirm(ch, id, Some(step));
            return true;
        }
        let mut scroll = |delta: i32| {
            self.sidebar.scroll = (i32::from(self.sidebar.scroll) + delta).clamp(0, u16::MAX.into()) as u16;
        };
        match code {
            KeyCode::Up => scroll(1),
            KeyCode::Down => scroll(-1),
            KeyCode::Char('w') if wheel => scroll(3),
            KeyCode::Char('s') if wheel => scroll(-3),
            KeyCode::PageUp => scroll(10),
            KeyCode::PageDown => scroll(-10),
            KeyCode::Home if key.modifiers.is_empty() => self.sidebar.scroll = u16::MAX,
            KeyCode::End if key.modifiers.is_empty() => self.sidebar.scroll = 0,
            KeyCode::Tab => {
                self.sidebar.step = Some((step + 1) % steps);
                self.sidebar.scroll = 0;
            }
            KeyCode::Esc if !self.input.is_empty() => self.input.clear(),
            KeyCode::Esc | KeyCode::Left => self.sidebar.open = None,
            KeyCode::Enter if key.modifiers.is_empty() => {
                let text = self.input.trim().to_string();
                if text.is_empty() {
                    return true;
                }
                // Agents take no images; leave those for the main chat.
                match self.send_task_message(id, Some(&worker), &text) {
                    Ok(done) => {
                        self.input.clear();
                        self.set_notice(done);
                        self.sidebar.step = None;
                    }
                    Err(err) => self.set_notice(format!("Could not send: {err}")),
                }
            }
            _ if ctrl_x => self.stop_task(id),
            _ => return false,
        }
        true
    }

    fn stop_task(&mut self, id: usize) {
        let text = self.request_stop_task(id);
        self.set_notice(text);
    }

    /// Deletes tasks for the main agent and keeps the panel on what is left.
    /// The job it returns finishes the work and reports on it.
    pub fn delete_tasks(&mut self, ids: &[usize]) -> impl FnOnce() -> String + Send + use<> {
        let selected = self.board.tasks.get(self.sidebar.selected).map(|task| task.id);
        let job = self.board.delete(ids, &self.chat.cwd);
        let tasks = &self.board.tasks;
        // The same task, or else the one after it.
        self.sidebar.selected = selected
            .and_then(|id| tasks.iter().position(|task| task.id >= id))
            .unwrap_or(tasks.len().saturating_sub(1));
        if self.sidebar.open.is_some_and(|id| self.board.task(id).is_none()) {
            self.sidebar.open = None;
        }
        self.sidebar.focused &= !self.board.tasks.is_empty();
        job
    }

    /// Returns true if the click landed on something in the panel.
    pub fn click_sidebar(&mut self, at: (u16, u16)) -> bool {
        self.sidebar.confirm = None;
        let over = |area: Rect| area.contains(at.into());
        if !over(self.sidebar.area) {
            self.sidebar.focused = false;
            return false;
        }
        if over(self.sidebar.close) {
            self.close_sidebar();
        } else if over(self.sidebar.back) {
            self.sidebar.open = None;
            self.sidebar.focused = true;
        } else if let Some(&(_, id)) = self.sidebar.rows.iter().find(|(area, _)| over(*area)) {
            self.open_task(id);
        } else {
            // Anywhere else on the panel takes the keys without opening
            // anything, and keeps the click from selecting chat text.
            self.sidebar.focused = true;
        }
        true
    }
}

/// Columns of the panel when it sits beside the chat.
fn width(app: &App, screen: u16) -> u16 {
    if app.sidebar_shown(screen) && screen >= WIDE {
        (u32::from(screen) * 31 / 100).clamp(36, 72) as u16
    } else {
        0
    }
}

/// Columns left for the chat.
pub fn chat_width(app: &App, screen: u16) -> u16 {
    screen - width(app, screen)
}

/// The first task shown in the list window, given how many rows fit.
fn list_first(app: &App, room: usize) -> usize {
    let total = app.board.tasks.len();
    let max_first = total.saturating_sub(room);
    if app.sidebar.focused || app.sidebar.list_scrolled {
        (app.sidebar.selected + 1).saturating_sub(room).min(max_first)
    } else {
        // Unattended, keep the oldest unfinished task in view.
        let live = app
            .board
            .tasks
            .iter()
            .position(|task| !matches!(task.state, State::Done | State::Stopped))
            .unwrap_or(total);
        live.min(max_first)
    }
}

/// Counts for the status bar, while the panel is hidden.
pub fn summary(app: &App, screen: u16) -> Option<String> {
    if app.board.tasks.is_empty() || app.sidebar_shown(screen) {
        return None;
    }
    Some(format!("{} · ctrl+t", counts(app)))
}

fn counts(app: &App) -> String {
    let approval = app.board.tasks.iter().filter(|task| task.needs_approval()).count();
    let answer = app.board.tasks.iter().filter(|task| task.needs_answer()).count();
    let parts = [
        (approval, "to approve"),
        (answer, "to answer"),
        (app.board.count(State::NeedsYou), "need you"),
        (app.board.count(State::Running) - approval - answer, "running"),
        (app.board.count(State::Queued), "queued"),
        (app.board.count(State::Done), "done"),
        (app.board.count(State::Failed), "failed"),
        (app.board.count(State::Stopped), "stopped"),
    ];
    let parts: Vec<String> = parts
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, label)| format!("{count} {label}"))
        .collect();
    parts.join(" · ")
}

fn duration(elapsed: Duration) -> String {
    match elapsed.as_secs() {
        secs if secs < 60 => format!("{secs}s"),
        secs if secs < 3600 => format!("{}m {}s", secs / 60, secs % 60),
        secs => format!("{}h {}m", secs / 3600, secs % 3600 / 60),
    }
}

fn fg(color: Color) -> Style {
    Style::default().fg(color)
}

fn title_style(app: &App, theme: Theme) -> Style {
    let color = if app.provider == ProviderId::Claude && theme.bg == Color::Reset {
        Color::Rgb(72, 150, 140)
    } else {
        theme.accent
    };
    fg(color).add_modifier(Modifier::BOLD)
}

fn glyph(app: &App, task: &Task, theme: Theme) -> Span<'static> {
    let (glyph, color) = match task.state {
        State::Running if task.needs_user() => ("!", theme.warn),
        State::Running => (app.spinner(), theme.accent),
        State::Queued => ("○", theme.muted),
        State::NeedsYou => ("!", theme.warn),
        State::Done => ("✔", theme.ok),
        State::Failed => ("✗", theme.warn),
        State::Stopped => ("■", theme.muted),
    };
    Span::styled(format!("{glyph} "), fg(color).add_modifier(Modifier::BOLD))
}

/// What to say about the state, beyond its glyph.
fn state_text(app: &App, task: &Task) -> String {
    match task.state {
        State::Running if task.needs_approval() => "needs approval".to_string(),
        State::Running if task.needs_answer() => "needs answer".to_string(),
        State::Running if task.rounds > 0 => format!("round {}", task.rounds + 1),
        State::Running => "running".to_string(),
        State::Queued if task.awaiting_workers => "waiting for workers".to_string(),
        State::Queued => match app.board.waits_for(task) {
            Some(id) => format!("after task {id}"),
            None => "queued".to_string(),
        },
        State::NeedsYou => "needs you".to_string(),
        State::Done => "done".to_string(),
        State::Failed => "failed".to_string(),
        State::Stopped => "stopped".to_string(),
    }
}

/// `coder → reviewer`, with the step at work standing out.
fn steps(task: &Task, theme: Theme) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    for (index, step) in task.steps.iter().enumerate() {
        if index > 0 {
            spans.push(Span::styled(" → ", fg(theme.muted)));
        }
        let style = if index == task.current && task.state != State::Done {
            fg(theme.path).add_modifier(Modifier::BOLD)
        } else {
            fg(theme.muted)
        };
        spans.push(Span::styled(step.label(), style));
    }
    spans
}

/// `[ Open ]  enter to open · …`, most useful first; what does not fit goes.
fn footer(action: &str, hints: &[&str], width: u16, theme: Theme) -> Line<'static> {
    let button = if action.is_empty() { String::new() } else { format!("[ {action} ]  ") };
    let mut text = String::new();
    for hint in hints {
        let gap = if text.is_empty() { "" } else { " · " };
        if (button.chars().count() + text.chars().count() + gap.len() + hint.chars().count()) > width as usize {
            break;
        }
        text.push_str(gap);
        text.push_str(hint);
    }
    Line::from(vec![
        Span::styled(button, fg(theme.path).add_modifier(Modifier::BOLD)),
        Span::styled(text, fg(theme.muted)),
    ])
}

/// Draws the panel to the right of the chat, which takes up `chat`'s rows, or
/// over it on a narrow screen.
pub fn draw(frame: &mut Frame, app: &mut App, rows: Rect, theme: Theme) {
    app.sidebar.area = Rect::default();
    app.sidebar.close = Rect::default();
    app.sidebar.back = Rect::default();
    app.sidebar.rows.clear();
    let screen = rows.width;
    if !app.sidebar_shown(screen) || rows.height < 8 || rows.width < 20 {
        return;
    }
    let area = match width(app, screen) {
        0 => rows,
        width => Rect::new(rows.right() - width, rows.y, width, rows.height),
    };
    app.sidebar.area = area;
    frame.render_widget(Clear, area);
    let bg = if theme.bg == Color::Reset { Color::Rgb(38, 38, 38) } else { theme.panel };
    let edge = if app.sidebar.focused { theme.path } else { theme.border };
    frame.render_widget(
        Block::default().borders(Borders::LEFT).border_style(fg(edge)).style(Style::default().bg(bg)),
        area,
    );
    app.sidebar.close = Rect::new(area.right() - 3, area.y, 3, 1);
    frame.render_widget(Paragraph::new(Span::styled(" × ", fg(theme.muted))), app.sidebar.close);

    let pad = if area.width < 50 { 2 } else { 4 };
    let inner = Rect::new(area.x + pad, area.y + 1, area.width - pad - 2, area.height - 2);
    let foot = Rect::new(inner.x, inner.bottom() - 1, inner.width, 1);
    let question: Vec<Line> = app.confirm_text().map_or_else(Vec::new, |text| {
        let width = inner.width as usize;
        wrap(&text, width, width, 6)
            .into_iter()
            .map(|row| Line::from(Span::styled(row, fg(theme.warn).add_modifier(Modifier::BOLD))))
            .collect()
    });
    let asked = (question.len() as u16).min(inner.height.saturating_sub(5));
    let body = Rect::new(inner.x, inner.y, inner.width, inner.height - 2 - asked);
    if asked > 0 {
        let area = Rect::new(inner.x, body.bottom() + 1, inner.width, asked);
        frame.render_widget(Paragraph::new(question), area);
    }
    let foot_line = if app.displayed().is_some() {
        draw_task(frame, app, body, theme)
    } else {
        draw_list(frame, app, body, theme)
    };
    frame.render_widget(Paragraph::new(foot_line), foot);
}

fn more(frame: &mut Frame, area: Rect, text: String, theme: Theme) {
    frame.render_widget(Paragraph::new(Span::styled(text, fg(theme.muted))), area);
}

fn draw_list(frame: &mut Frame, app: &mut App, area: Rect, theme: Theme) -> Line<'static> {
    let width = area.width as usize;
    let counts_line = match ui::cyber_status(app) {
        Some(cyber) => format!("{} · {cyber}", counts(app)),
        None => counts(app),
    };
    let head = vec![
        Line::from(Span::styled("Tasks", title_style(app, theme))),
        Line::from(Span::styled(fit(&counts_line, width), fg(theme.muted))),
    ];
    frame.render_widget(Paragraph::new(head), Rect { height: 2, ..area });

    let total = app.board.tasks.len();
    app.sidebar.selected = app.sidebar.selected.min(total - 1);
    // One row stays free for "↓ n more".
    let list = Rect::new(area.x, area.y + 3, area.width, area.height.saturating_sub(4));
    let room = (list.height as usize / ROWS).max(1);
    app.sidebar.room = room;
    let first = list_first(app, room);

    let mut rows = Vec::new();
    for (nth, task) in app.board.tasks.iter().enumerate().skip(first).take(room) {
        let y = list.y + ((nth - first) * ROWS) as u16;
        if y + 1 >= area.bottom() {
            break;
        }
        let selected = app.sidebar.focused && nth == app.sidebar.selected;
        let time = task.elapsed().map(duration).unwrap_or_default();
        let pr = task.pr.map(|number| format!("#{number}"));
        let pr_width = pr.as_ref().map_or(0, |label| label.len() + 1);
        let room = width.saturating_sub(4 + pr_width + time.len() + 1);
        let title = fit(&format!("{}. {}", task.id, task.title), room);
        let pad = room.saturating_sub(unicode_width::UnicodeWidthStr::width(title.as_str()));
        let mut style = fg(theme.fg);
        if selected || task.state == State::Running {
            style = style.add_modifier(Modifier::BOLD);
        }
        let mut detail = vec![Span::raw("    ")];
        detail.extend(steps(task, theme));
        let loud = task.needs_user() || matches!(task.state, State::NeedsYou | State::Failed);
        detail.push(Span::styled(
            format!(" · {}", state_text(app, task)),
            fg(if loud { theme.warn } else { theme.muted }),
        ));
        let mut headline = vec![
            Span::styled(if selected { "❯ " } else { "  " }, fg(theme.path)),
            glyph(app, task, theme),
            Span::styled(title, style),
            Span::styled(" ".repeat(pad), fg(theme.muted)),
        ];
        if let Some(pr) = pr {
            headline.push(Span::styled(
                format!(" {pr}"),
                fg(theme.path).add_modifier(Modifier::BOLD),
            ));
        }
        headline.push(Span::styled(format!(" {time}"), fg(theme.muted)));
        let lines = vec![Line::from(headline), Line::from(detail)];
        let row = Rect::new(list.x, y, list.width, 2);
        frame.render_widget(Paragraph::new(lines), row);
        rows.push((row, task.id));
    }
    let below = total - first - rows.len();
    app.sidebar.rows = rows;
    if first > 0 {
        more(frame, Rect::new(area.x, area.y + 2, area.width, 1), format!("↑ {first} more"), theme);
    }
    if below > 0 {
        more(frame, Rect::new(area.x, area.bottom() - 1, area.width, 1), format!("↓ {below} more"), theme);
    }

    if app.sidebar.focused {
        footer(
            "Open",
            &["enter to open", "R restart", "S stop", "wheel", "ctrl+x to stop", "esc to leave"],
            area.width,
            theme,
        )
    } else {
        footer("", &["ctrl+t/click to focus", "wheel to scroll"], area.width, theme)
    }
}

fn draw_task(frame: &mut Frame, app: &mut App, area: Rect, theme: Theme) -> Line<'static> {
    let Some((task, shown)) = app.displayed() else {
        return Line::default();
    };
    let width = area.width as usize;
    let muted = fg(theme.muted);
    let mut head = vec![Line::from(Span::styled("‹ All tasks", fg(theme.path)))];
    for row in wrap(&format!("{}. {}", task.id, task.title), width, width, 2) {
        head.push(Line::from(Span::styled(row, title_style(app, theme))));
    }
    let mut status = vec![glyph(app, task, theme), Span::styled(state_text(app, task), fg(theme.fg))];
    if let Some(pr) = task.pr {
        status.push(Span::styled(format!(" · #{pr}"), fg(theme.path).add_modifier(Modifier::BOLD)));
    }
    if let Some(elapsed) = task.elapsed() {
        status.push(Span::styled(format!(" · {}", duration(elapsed)), muted));
    }
    if task.cost_usd() > 0.0 {
        status.push(Span::styled(format!(" · ${:.2}", task.cost_usd()), muted));
    }
    head.push(Line::from(status));
    if let Some(space) = &task.workspace {
        head.push(Line::from(Span::styled(fit(&format!("⎇ {}", space.branch), width), muted)));
    }
    if !task.changes.stat.is_empty() {
        head.push(Line::from(Span::styled(fit(&task.changes.stat, width), muted)));
    }
    if !task.note.is_empty() {
        for row in wrap(&task.note, width, width, 3) {
            head.push(Line::from(Span::styled(row, fg(theme.warn))));
        }
    }
    head.push(Line::default());
    // The step on display is marked like an open tab.
    let mut tabs = Vec::new();
    for (index, step) in task.steps.iter().enumerate() {
        if index > 0 {
            tabs.push(Span::styled(" → ", muted));
        }
        let style = if index == shown {
            fg(theme.path).add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            muted
        };
        tabs.push(Span::styled(step.label(), style));
    }
    if task.steps.len() > 1 {
        tabs.push(Span::styled("  tab to switch", muted));
    }
    head.push(Line::from(tabs));
    if let Some(model) = task.steps[shown].model() {
        let text = format!("{} · {}", model.name, model.provider.label());
        head.push(Line::from(Span::styled(fit(&text, width), muted)));
    }
    // The note already says why the step at work failed.
    let noted = crate::llm::safe_error(&crate::secrets::redact(&task.note), 600);
    if let Some(error) = task.steps[shown].last_error.as_ref().filter(|error| error.text != noted) {
        let text = format!("Last error {}: {}", error.at, error.text);
        for row in wrap(&text, width, width, 3) {
            head.push(Line::from(Span::styled(row, fg(theme.warn))));
        }
    }
    if let Some(budget) = task.steps[shown].chat.as_ref().and_then(|chat| chat.budget_status()) {
        for row in wrap(&budget, width, width, 2) {
            head.push(Line::from(Span::styled(row, fg(theme.warn))));
        }
    }
    head.push(Line::default());

    let (id, prompt) = (task.id, task.prompt.clone());
    let active = matches!(task.state, State::Running | State::Queued | State::NeedsYou);
    let needs_you = task.state == State::NeedsYou;
    let height = (head.len() as u16).min(area.height.saturating_sub(3));
    frame.render_widget(Paragraph::new(head), Rect { height, ..area });
    app.sidebar.back = Rect::new(area.x, area.y, 11.min(area.width), 1);

    // The transcript views draw the main chat, so the agent's takes its place.
    let log = Rect::new(area.x, area.y + height, area.width, area.height - height - 1);
    let index = app.board.tasks.iter().position(|task| task.id == id).unwrap_or_default();
    let lines = match app.board.tasks[index].steps[shown].chat.take() {
        Some(mut chat) => {
            std::mem::swap(&mut app.chat, &mut chat);
            let (lines, _) = ui::provider_lines(app, theme, log.width);
            std::mem::swap(&mut app.chat, &mut chat);
            app.board.tasks[index].steps[shown].chat = Some(chat);
            lines
        }
        None => {
            let mut lines = vec![Line::from(Span::styled("Not started yet. Its task:", muted)), Line::default()];
            lines.extend(prompt.lines().map(|line| Line::from(Span::styled(line.to_string(), fg(theme.fg)))));
            lines
        }
    };
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let hidden = paragraph.line_count(log.width).saturating_sub(log.height as usize) as u16;
    app.sidebar.scroll = app.sidebar.scroll.min(hidden);
    frame.render_widget(paragraph.scroll((hidden - app.sidebar.scroll, 0)), log);
    if app.sidebar.scroll > 0 {
        let text = format!("↓ {} more", app.sidebar.scroll);
        more(frame, Rect::new(area.x, area.bottom() - 1, area.width, 1), text, theme);
    }

    if !app.sidebar.focused {
        footer("", &["ctrl+t/click to type", "wheel to scroll"], area.width, theme)
    } else if !app.input.is_empty() {
        footer("Send", &["enter to send", "esc to clear"], area.width, theme)
    } else if needs_you {
        let hints = ["esc to go back", "ctrl+x to stop", "R restart", "S stop", "↑↓/JK/wheel to scroll"];
        footer("", &hints, area.width, theme)
    } else if active {
        let hints = ["esc to go back", "ctrl+x to stop", "S stop", "↑↓/JK/wheel to scroll"];
        footer("", &hints, area.width, theme)
    } else {
        footer("", &["esc to go back", "R restart", "↑↓/JK/wheel to scroll"], area.width, theme)
    }
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::{ChatMessage, Role};
    use crate::input::{InputEvent, MouseInput, MouseKind};
    use crate::tasks::tests::busy_board;

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| ui::draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        let rows: Vec<String> = (0..height)
            .map(|y| {
                let row: String = (0..width).map(|x| buffer[(x, y)].symbol()).collect();
                row.trim_end().to_string()
            })
            .collect();
        rows.join("\n")
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_input(InputEvent::Key(KeyEvent::from(code)));
    }

    fn ctrl(app: &mut App, ch: char) {
        app.handle_input(InputEvent::Key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)));
    }

    fn wheel_at(app: &mut App, kind: MouseKind, at: (u16, u16)) {
        app.handle_input(InputEvent::Mouse(MouseInput { kind, x: at.0, y: at.1 }));
    }

    fn over_sidebar(app: &App) -> (u16, u16) {
        let area = app.sidebar.area;
        (area.x + 2, area.y + area.height / 2)
    }

    /// Gives task 2's current step enough lines to scroll.
    fn long_transcript(app: &mut App) {
        let task = app.board.tasks.iter_mut().find(|task| task.id == 2).unwrap();
        let step = task.current;
        let chat = task.steps[step].chat.as_mut().expect("task 2's step has a chat");
        for line in 0..30 {
            chat.messages.push(ChatMessage {
                role: Role::Assistant,
                text: format!("line {line} of the transcript"),
                images: Vec::new(),
                reasoning: String::new(),
                calls: Vec::new(),
                native: false,
                finish_reason: None,
                at: None,
                by: None,
                untrusted_nonce: None,
            });
        }
    }

    #[track_caller]
    fn has(screen: &str, texts: &[&str]) {
        for text in texts {
            assert!(screen.contains(text), "{text:?} not in\n{screen}");
        }
    }

    #[test]
    fn a_wide_screen_lists_tasks_beside_the_chat_in_every_layout() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            let text = screen(&mut app, 140, 34);
            has(&text, &["Tasks", "2 running · 1 queued · 1 done", "1. One", "coder → reviewer", "after task 3", "Task one is finished."]);
            // The chat keeps out of the panel.
            assert!(app.transcript_area.right() <= app.sidebar.area.x);
            // The input keeps the full width below both.
            assert!(app.input_area.y >= app.sidebar.area.bottom());
        }
    }

    #[test]
    fn a_task_opens_and_goes_back_to_the_list() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Enter);
            let text = screen(&mut app, 140, 34);
            has(&text, &["‹ All tasks", "2. Two", "esc to go back · ctrl+x to stop", "message reviewer about task 2"]);
            assert!(!text.contains("1. One"), "{text}");

            press(&mut app, KeyCode::Tab);
            has(&screen(&mut app, 140, 34), &["Fixed the parser", "message coder about task 2"]);

            press(&mut app, KeyCode::Esc);
            has(&screen(&mut app, 140, 34), &["1. One", "❯ "]);
            press(&mut app, KeyCode::Esc);
            assert!(!app.sidebar.focused);
        }
    }

    #[test]
    fn typing_reaches_the_open_agent_or_else_the_main_chat() {
        let mut app = busy_board(ProviderId::Claude);
        ctrl(&mut app, 't');
        press(&mut app, KeyCode::Char('h'));
        assert!(!app.sidebar.focused);
        assert_eq!(app.input, "h");
        app.input.clear();

        ctrl(&mut app, 't');
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        for ch in "hurry".chars() {
            press(&mut app, KeyCode::Char(ch));
        }
        let sent = app.messages.len();
        press(&mut app, KeyCode::Enter);
        assert_eq!((app.input.as_str(), app.messages.len()), ("", sent));
        assert!(app.active_notice().unwrap().contains("reviewer gets the message"));

        ctrl(&mut app, 'x');
        assert_eq!(app.board.task(2).unwrap().state, State::Stopped);
    }

    #[test]
    fn ctrl_enter_jumps_to_bottom_from_focused_task_list() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            assert!(app.sidebar.focused);
            app.scroll = 5;
            let selected = app.sidebar.selected;

            app.handle_input(InputEvent::Key(KeyEvent::new(
                KeyCode::Enter,
                KeyModifiers::CONTROL,
            )));

            assert_eq!(app.scroll, 0, "{provider:?}");
            assert_eq!(app.sidebar.open, None, "{provider:?}");
            assert_eq!(app.sidebar.selected, selected, "{provider:?}");
        }
    }

    #[test]
    fn ctrl_home_and_ctrl_end_jump_from_focused_task_list() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            app.scroll = 5;
            app.handle_input(InputEvent::Key(KeyEvent::new(
                KeyCode::End,
                KeyModifiers::CONTROL,
            )));
            assert_eq!(app.scroll, 0, "{provider:?}");
            app.scroll = 5;
            app.handle_input(InputEvent::Key(KeyEvent::new(
                KeyCode::Home,
                KeyModifiers::CONTROL,
            )));
            assert_eq!(app.scroll, u16::MAX, "{provider:?}");
        }
    }

    #[test]
    fn shifted_typing_leaves_the_focused_task_list() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            assert!(app.sidebar.focused);

            app.handle_input(InputEvent::Key(KeyEvent::new(
                KeyCode::Char('!'),
                KeyModifiers::SHIFT,
            )));
            assert!(!app.sidebar.focused, "{provider:?}");
            assert_eq!(app.input, "!", "{provider:?}");

            app.input.clear();
            app.handle_input(InputEvent::Key(KeyEvent::new(
                KeyCode::Char('H'),
                KeyModifiers::SHIFT,
            )));
            assert_eq!(app.input, "H", "{provider:?}");
        }
    }

    #[test]
    fn j_and_k_pick_a_task_like_the_arrows() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            let last = app.board.tasks.len() - 1;
            for _ in 0..=last {
                press(&mut app, KeyCode::Char('j'));
            }
            assert_eq!(app.sidebar.selected, last);
            press(&mut app, KeyCode::Char('k'));
            assert_eq!(app.sidebar.selected, last - 1);
            assert!(app.sidebar.focused && app.input.is_empty());
        }
    }

    #[test]
    fn shift_j_and_k_scroll_an_open_task_until_a_message_is_typed() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            press(&mut app, KeyCode::Enter);
            press(&mut app, KeyCode::Char('K'));
            press(&mut app, KeyCode::Char('K'));
            press(&mut app, KeyCode::Char('J'));
            assert_eq!((app.sidebar.scroll, app.input.as_str()), (1, ""));

            for ch in "jkJK".chars() {
                press(&mut app, KeyCode::Char(ch));
            }
            assert_eq!((app.sidebar.scroll, app.input.as_str()), (1, "jkJK"));
        }
    }

    #[test]
    fn shell_styling_stays_off_while_messaging_an_open_agent() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Enter);
            let text = screen(&mut app, 140, 34);
            assert!(text.contains("message reviewer about task 2"), "{text}");

            for ch in "!ls".chars() {
                press(&mut app, KeyCode::Char(ch));
            }
            assert!(!app.shell_mode());
            let text = screen(&mut app, 140, 34);
            assert!(text.contains("!ls"), "{text}");
            assert!(!text.contains("esc exit shell mode"), "{text}");
            assert!(!text.contains("Run a command"), "{text}");
            assert!(!text.contains("how does app.rs work?"), "{text}");

            app.input.clear();
            press(&mut app, KeyCode::Char('!'));
            assert!(!app.shell_mode());
            let glyph = match provider {
                ProviderId::Claude => "❯",
                ProviderId::OpencodeGo => ">",
                ProviderId::Antigravity => "✦",
            };
            let text = screen(&mut app, 140, 34);
            assert!(text.contains(&format!("{glyph} !")), "{text}");
            assert!(!text.contains("Run a command"), "{text}");
            assert!(!text.contains("how does app.rs work?"), "{text}");
            assert!(!text.contains("esc exit shell mode"), "{text}");
        }
    }

    #[test]
    fn j_and_k_type_without_focus() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            for ch in "jkJK".chars() {
                press(&mut app, KeyCode::Char(ch));
            }
            assert_eq!((app.sidebar.selected, app.input.as_str()), (0, "jkJK"));
        }
    }

    #[test]
    fn clicks_on_the_slash_list_do_not_reach_the_panel_below() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            app.input = "/".into();
            let mut covered = 0;
            for height in 12..30 {
                screen(&mut app, 140, height);
                let list = app.overlay.get();
                for (row, _) in app.sidebar.rows.clone() {
                    if list.contains(row.as_position()) {
                        covered += 1;
                        app.handle_input(InputEvent::Mouse(MouseInput { kind: MouseKind::Down, x: row.x, y: row.y }));
                        assert!(app.sidebar.open.is_none(), "{provider:?}");
                    }
                }
            }
            assert!(covered > 0, "{provider:?}");
        }
    }

    #[test]
    fn clicks_open_close_and_go_back() {
        let mut app = busy_board(ProviderId::Claude);
        let click = |app: &mut App, area: Rect| {
            app.handle_input(InputEvent::Mouse(MouseInput { kind: MouseKind::Down, x: area.x + 1, y: area.y }));
            app.handle_input(InputEvent::Mouse(MouseInput { kind: MouseKind::Up, x: area.x + 1, y: area.y }));
            screen(app, 140, 34)
        };
        screen(&mut app, 140, 34);
        let third = app.sidebar.rows[2].0;
        has(&click(&mut app, third), &["‹ All tasks", "3. Three"]);
        let back = app.sidebar.back;
        has(&click(&mut app, back), &["1. One"]);
        let close = app.sidebar.close;
        let text = click(&mut app, close);
        assert!(!text.contains("1. One"));
        has(&text, &["2 running · 1 queued · 1 done · ctrl+t"]);
    }

    #[test]
    fn a_narrow_screen_shows_counts_until_asked() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            let text = screen(&mut app, 100, 26);
            has(&text, &["2 running · 1"]);
            assert!(!text.contains("1. One"));
            ctrl(&mut app, 't');
            has(&screen(&mut app, 100, 26), &["1. One"]);
            press(&mut app, KeyCode::Esc);
            assert!(!screen(&mut app, 100, 26).contains("1. One"));
        }
    }

    #[test]
    fn deleting_tasks_keeps_the_panel_on_what_is_left() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            app.board.stop(2).unwrap();
            ctrl(&mut app, 't');
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Enter);
            has(&screen(&mut app, 140, 34), &["‹ All tasks", "2. Two"]);

            // An earlier task goes: the open one stays open and selected.
            let _ = app.delete_tasks(&[1]);
            has(&screen(&mut app, 140, 34), &["‹ All tasks", "2. Two"]);
            assert_eq!(app.sidebar.selected, 0);

            // The open one goes: back to the list, on the next task.
            let _ = app.delete_tasks(&[2]);
            let text = screen(&mut app, 140, 34);
            has(&text, &["3. Three", "4. Four", "❯ "]);
            assert!(!text.contains("2. Two") && !text.contains("‹ All tasks"), "{text}");
            assert_eq!(app.sidebar.selected, 0);

            // The last ones go: the panel leaves and lets go of the keys.
            press(&mut app, KeyCode::End);
            app.board.stop(3).unwrap();
            app.board.stop(4).unwrap();
            let _ = app.delete_tasks(&[3, 4]);
            assert!(app.board.tasks.is_empty() && !app.sidebar.focused);
            screen(&mut app, 140, 34);
            press(&mut app, KeyCode::Down);
        }
    }

    #[test]
    fn task_rows_show_a_pr_number_only_when_there_is_one() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            let text = screen(&mut app, 140, 34);
            assert!(!text.contains('#'), "{provider:?}: {text}");

            app.board.tasks[0].pr = Some(6);
            let text = screen(&mut app, 140, 34);
            let row = text.lines().find(|line| line.contains("1. One")).expect(&text);
            has(row, &["1. One", "#6"]);
            assert_eq!(text.matches("#6").count(), 1, "{provider:?}: {text}");
            assert!(!text.lines().find(|line| line.contains("2. Two")).unwrap().contains('#'));

            ctrl(&mut app, 't');
            press(&mut app, KeyCode::Enter);
            has(&screen(&mut app, 140, 34), &["‹ All tasks", "1. One", " · #6"]);
        }
    }

    #[test]
    fn a_pr_number_fits_on_a_narrow_row_without_moving_the_time() {
        let mut app = busy_board(ProviderId::Claude);
        app.board.tasks[0].pr = Some(6);
        ctrl(&mut app, 't');
        for width in [40, 60, 100] {
            let text = screen(&mut app, width, 24);
            let row = text.lines().find(|line| line.contains("1. One")).expect(&text);
            has(row, &["1. One", "#6"]);
            assert!(row.chars().count() <= width as usize, "{width}: {row:?}");
            has(&text, &["coder → reviewer", "running"]);
        }
    }

    #[test]
    fn wheel_over_the_unfocused_list_reveals_tasks_below_and_above() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            app.input = "draft".into();
            let text = screen(&mut app, 140, 20);
            assert!(!app.sidebar.focused, "{provider:?}");
            assert!(!text.contains("4. Four"), "{provider:?}: {text}");
            let last = app.board.tasks.len() - 1;
            let at = over_sidebar(&app);
            app.scroll = 4;

            for _ in 0..last + 2 {
                wheel_at(&mut app, MouseKind::WheelDown, at);
            }
            assert_eq!(app.sidebar.selected, last, "{provider:?}");
            assert!(!app.sidebar.focused, "{provider:?}");
            assert_eq!((app.input.as_str(), app.scroll), ("draft", 4), "{provider:?}");
            assert!(app.selection.is_none(), "{provider:?}");
            let text = screen(&mut app, 140, 20);
            has(&text, &["4. Four", "↑ "]);
            assert!(!text.contains("↓ "), "{provider:?}: {text}");

            // Clamped at the top: back to the first task, nothing above it.
            for _ in 0..last + 2 {
                wheel_at(&mut app, MouseKind::WheelUp, at);
            }
            assert_eq!(app.sidebar.selected, 0, "{provider:?}");
            assert!(!app.sidebar.focused, "{provider:?}");
            let text = screen(&mut app, 140, 20);
            has(&text, &["1. One", "↓ "]);
            assert!(!text.contains("↑ "), "{provider:?}: {text}");
        }
    }

    #[test]
    fn one_unfocused_wheel_notch_moves_the_window_by_one_task() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            let text = screen(&mut app, 140, 20);
            has(&text, &["2. Two", "3. Three", "↑ 1 more"]);
            assert!(!text.contains("1. One") && !text.contains("4. Four"), "{provider:?}: {text}");
            let at = over_sidebar(&app);

            wheel_at(&mut app, MouseKind::WheelDown, at);
            assert_eq!(app.sidebar.selected, 3, "{provider:?}");
            let text = screen(&mut app, 140, 20);
            has(&text, &["3. Three", "4. Four"]);
            assert!(!text.contains("1. One") && !text.contains("2. Two"), "{provider:?}: {text}");

            wheel_at(&mut app, MouseKind::WheelUp, at);
            let text = screen(&mut app, 140, 20);
            has(&text, &["2. Two", "3. Three"]);
            assert!(!text.contains("1. One") && !text.contains("4. Four"), "{provider:?}: {text}");

            // With every task unfinished, one notch down reveals the next task.
            let mut app = busy_board(provider);
            app.board.tasks[0].state = State::Running;
            let text = screen(&mut app, 140, 20);
            has(&text, &["1. One", "2. Two", "↓ 2 more"]);
            let at = over_sidebar(&app);
            wheel_at(&mut app, MouseKind::WheelDown, at);
            let text = screen(&mut app, 140, 20);
            has(&text, &["2. Two", "3. Three"]);
            assert!(!text.contains("1. One"), "{provider:?}: {text}");
        }
    }

    #[test]
    fn wheel_over_the_focused_list_moves_the_selection_and_keeps_focus() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            screen(&mut app, 140, 20);
            assert!(app.sidebar.focused, "{provider:?}");
            let last = app.board.tasks.len() - 1;
            let at = over_sidebar(&app);

            for _ in 0..last + 2 {
                wheel_at(&mut app, MouseKind::WheelDown, at);
            }
            assert_eq!(app.sidebar.selected, last, "{provider:?}");
            assert!(app.sidebar.focused, "{provider:?}");
            assert_eq!(app.scroll, 0, "{provider:?}");
            let text = screen(&mut app, 140, 20);
            let row = text.lines().find(|line| line.contains("4. Four")).expect(&text);
            has(row, &["❯ "]);

            for _ in 0..last + 2 {
                wheel_at(&mut app, MouseKind::WheelUp, at);
            }
            assert_eq!(app.sidebar.selected, 0, "{provider:?}");
            assert!(app.sidebar.focused, "{provider:?}");
        }
    }

    #[test]
    fn wheel_over_the_narrow_overlay_scrolls_the_list_focused_or_not() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            screen(&mut app, 100, 20);
            let area = app.sidebar.area;
            assert_eq!(area.width, 100, "{provider:?}");
            assert!(app.sidebar.focused, "{provider:?}");
            let at = over_sidebar(&app);
            let last = app.board.tasks.len() - 1;
            app.scroll = 3;
            for _ in 0..last + 2 {
                wheel_at(&mut app, MouseKind::WheelDown, at);
            }
            assert_eq!(app.sidebar.selected, last, "{provider:?}");
            assert!(app.sidebar.focused, "{provider:?}");
            assert_eq!(app.scroll, 3, "{provider:?}");
            has(&screen(&mut app, 100, 20), &["4. Four", "↑ "]);

            // Typing leaves the panel shown but unfocused; the wheel keeps
            // working without taking the keys back or touching the input.
            press(&mut app, KeyCode::Char('h'));
            assert!(!app.sidebar.focused, "{provider:?}");
            screen(&mut app, 100, 20);
            let at = over_sidebar(&app);
            app.scroll = 3;
            for _ in 0..last + 2 {
                wheel_at(&mut app, MouseKind::WheelUp, at);
            }
            assert_eq!(app.sidebar.selected, 0, "{provider:?}");
            assert!(!app.sidebar.focused, "{provider:?}");
            assert_eq!(app.input, "h", "{provider:?}");
            assert_eq!(app.scroll, 3, "{provider:?}");
        }
    }

    #[test]
    fn wheel_over_an_open_task_scrolls_its_transcript_not_the_chat() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            long_transcript(&mut app);
            ctrl(&mut app, 't');
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Enter);
            screen(&mut app, 140, 20);
            assert!(app.sidebar.focused && app.displayed().is_some(), "{provider:?}");
            app.scroll = 4;
            let at = over_sidebar(&app);

            wheel_at(&mut app, MouseKind::WheelUp, at);
            wheel_at(&mut app, MouseKind::WheelUp, at);
            assert_eq!(app.sidebar.scroll, 6, "{provider:?}");
            assert_eq!(app.scroll, 4, "{provider:?}");
            assert!(app.sidebar.focused, "{provider:?}");

            wheel_at(&mut app, MouseKind::WheelDown, at);
            assert_eq!(app.sidebar.scroll, 3, "{provider:?}");
            wheel_at(&mut app, MouseKind::WheelDown, at);
            wheel_at(&mut app, MouseKind::WheelDown, at);
            assert_eq!(app.sidebar.scroll, 0, "{provider:?}");
            assert_eq!(app.scroll, 4, "{provider:?}");

            // Unfocused too: focus does not move and the chat keeps its scroll.
            app.sidebar.focused = false;
            wheel_at(&mut app, MouseKind::WheelUp, at);
            assert_eq!(app.sidebar.scroll, 3, "{provider:?}");
            assert!(!app.sidebar.focused, "{provider:?}");
            assert_eq!(app.scroll, 4, "{provider:?}");

            // The draw clamps the wheel's scroll to the hidden lines.
            app.sidebar.scroll = u16::MAX;
            screen(&mut app, 140, 20);
            assert!(app.sidebar.scroll > 0 && app.sidebar.scroll < u16::MAX, "{provider:?}");
        }
    }

    #[test]
    fn wheel_over_the_chat_scrolls_it_by_three_lines() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            screen(&mut app, 140, 20);
            let chat = app.transcript_area;
            let at = (chat.x + 2, chat.y + 2);
            assert!(!app.sidebar.area.contains(at.into()), "{provider:?}");

            wheel_at(&mut app, MouseKind::WheelUp, at);
            assert_eq!(app.scroll, 3, "{provider:?}");
            wheel_at(&mut app, MouseKind::WheelUp, at);
            assert_eq!(app.scroll, 6, "{provider:?}");
            wheel_at(&mut app, MouseKind::WheelDown, at);
            assert_eq!(app.scroll, 3, "{provider:?}");
            for _ in 0..4 {
                wheel_at(&mut app, MouseKind::WheelDown, at);
            }
            assert_eq!(app.scroll, 0, "{provider:?}");

            // A focused sidebar does not take wheel events over the chat.
            ctrl(&mut app, 't');
            assert!(app.sidebar.focused, "{provider:?}");
            screen(&mut app, 140, 20);
            let selected = app.sidebar.selected;
            let chat = app.transcript_area;
            let at = (chat.x + 2, chat.y + 2);
            wheel_at(&mut app, MouseKind::WheelUp, at);
            assert_eq!(app.scroll, 3, "{provider:?}");
            assert_eq!(app.sidebar.selected, selected, "{provider:?}");
            assert!(app.sidebar.focused, "{provider:?}");

            // Over the input area nothing scrolls.
            app.scroll = 2;
            let input = app.input_area;
            let at = (input.x + 2, input.y);
            wheel_at(&mut app, MouseKind::WheelUp, at);
            wheel_at(&mut app, MouseKind::WheelDown, at);
            assert_eq!(app.scroll, 2, "{provider:?}");
            assert_eq!(app.sidebar.selected, selected, "{provider:?}");
        }
    }

    #[test]
    fn wheel_over_a_popup_does_not_scroll_behind_it() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            let selected = app.sidebar.selected;
            app.input = "/".into();
            screen(&mut app, 140, 20);
            app.scroll = 2;
            let overlay = app.overlay.get();
            assert!(!overlay.is_empty(), "{provider:?}");
            let at = (overlay.x + 1, overlay.y);
            wheel_at(&mut app, MouseKind::WheelUp, at);
            wheel_at(&mut app, MouseKind::WheelDown, at);
            assert_eq!(app.scroll, 2, "{provider:?}");
            assert_eq!(app.sidebar.selected, selected, "{provider:?}");
            assert!(app.sidebar.focused, "{provider:?}");
        }
    }

    #[test]
    fn clicking_blank_sidebar_space_focuses_it_without_starting_a_selection() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            screen(&mut app, 140, 20);
            assert!(!app.sidebar.focused, "{provider:?}");
            let area = app.sidebar.area;
            // The padding beside the header is not a row or a button.
            let at = (area.x + 1, area.y + 1);
            app.handle_input(InputEvent::Mouse(MouseInput { kind: MouseKind::Down, x: at.0, y: at.1 }));
            assert!(app.sidebar.focused, "{provider:?}");
            assert!(app.selection.is_none(), "{provider:?}");
            assert_eq!(app.sidebar.open, None, "{provider:?}");
            app.handle_input(InputEvent::Mouse(MouseInput { kind: MouseKind::Up, x: at.0, y: at.1 }));

            // Clicking the chat leaves the panel and may select there.
            let chat = app.transcript_area;
            let outside = (chat.x + 2, chat.y + 2);
            app.handle_input(InputEvent::Mouse(MouseInput { kind: MouseKind::Down, x: outside.0, y: outside.1 }));
            assert!(!app.sidebar.focused, "{provider:?}");
            assert!(app.selection.is_some(), "{provider:?}");
            app.handle_input(InputEvent::Mouse(MouseInput { kind: MouseKind::Up, x: outside.0, y: outside.1 }));
            app.selection = None;
        }
    }

    #[test]
    fn clicking_blank_overlay_sidebar_space_focuses_it() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            press(&mut app, KeyCode::Char('h'));
            assert!(!app.sidebar.focused, "{provider:?}");
            screen(&mut app, 100, 20);
            let area = app.sidebar.area;
            assert_eq!(area.width, 100, "{provider:?}");
            let at = (area.x + 1, area.y + 1);
            app.handle_input(InputEvent::Mouse(MouseInput { kind: MouseKind::Down, x: at.0, y: at.1 }));
            assert!(app.sidebar.focused, "{provider:?}");
            assert!(app.selection.is_none(), "{provider:?}");
            assert_eq!(app.input, "h", "{provider:?}");
        }
    }

    #[test]
    fn any_size_can_be_drawn() {
        let mut app = busy_board(ProviderId::Claude);
        ctrl(&mut app, 't');
        for open in [false, true] {
            if open {
                press(&mut app, KeyCode::Enter);
            }
            for (width, height) in [(1, 1), (20, 8), (24, 14), (40, 12), (110, 9), (111, 16), (300, 80)] {
                screen(&mut app, width, height);
            }
        }
    }

    fn text(app: &mut App, typed: &str) {
        for ch in typed.chars() {
            press(app, KeyCode::Char(ch));
        }
    }

    fn state(app: &App, id: usize) -> State {
        app.board.task(id).unwrap().state
    }

    #[test]
    fn restart_and_stop_in_the_list_wait_for_enter() {
        for provider in ProviderId::ALL {
            let mut app = busy_board(provider);
            ctrl(&mut app, 't');
            press(&mut app, KeyCode::Down);

            press(&mut app, KeyCode::Char('s'));
            assert_eq!(state(&app, 2), State::Running, "the letter alone does nothing");
            has(&screen(&mut app, 140, 34), &["Stop reviewer", "of task 2?"]);
            press(&mut app, KeyCode::Esc);
            assert!(app.sidebar.confirm.is_none() && app.sidebar.focused);
            assert_eq!(state(&app, 2), State::Running);

            press(&mut app, KeyCode::Char('S'));
            press(&mut app, KeyCode::Enter);
            assert_eq!(state(&app, 2), State::Stopped);

            press(&mut app, KeyCode::Char('r'));
            assert_eq!(state(&app, 2), State::Stopped);
            has(&screen(&mut app, 140, 34), &["Restart reviewer", "enter"]);
            press(&mut app, KeyCode::Enter);
            assert_eq!(state(&app, 2), State::Queued, "{:?}", app.active_notice());
            assert!(app.input.is_empty());
        }
    }

    #[test]
    fn words_starting_with_r_or_s_are_typed_whole() {
        for (open, stopped, word) in
            [(false, false, "run"), (false, true, "run"), (false, false, "Stop"), (true, true, "run"), (true, false, "Stop")]
        {
            let mut app = busy_board(ProviderId::Claude);
            if stopped {
                app.board.stop(2).unwrap();
            }
            ctrl(&mut app, 't');
            press(&mut app, KeyCode::Down);
            if open {
                press(&mut app, KeyCode::Enter);
            }
            text(&mut app, word);
            assert_eq!(app.input, word, "open: {open}, stopped: {stopped}");
            assert_eq!(app.sidebar.focused, open);
            assert!(app.sidebar.confirm.is_none());
            assert_eq!(state(&app, 2), if stopped { State::Stopped } else { State::Running });
        }
    }

    #[test]
    fn an_open_task_takes_r_and_s_only_with_an_empty_message() {
        let mut app = busy_board(ProviderId::Claude);
        ctrl(&mut app, 't');
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        text(&mut app, "x");
        text(&mut app, "rs");
        assert_eq!(app.input, "xrs");
        assert!(app.sidebar.confirm.is_none());
        app.input.clear();

        press(&mut app, KeyCode::Char('s'));
        press(&mut app, KeyCode::Enter);
        assert_eq!(state(&app, 2), State::Stopped);
        // The step on display is the one restarted.
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Char('R'));
        has(&screen(&mut app, 140, 34), &["Restart coder (step 1)"]);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.board.task(2).unwrap().current, 0);
        assert_eq!(state(&app, 2), State::Queued);
    }

    #[test]
    fn r_and_s_without_panel_focus_are_typing() {
        let mut app = busy_board(ProviderId::Claude);
        ctrl(&mut app, 't');
        app.sidebar.focused = false;
        text(&mut app, "rS");
        assert_eq!(app.input, "rS");
        assert!(app.sidebar.confirm.is_none());
        assert_eq!(state(&app, 2), State::Running);
    }

    #[test]
    fn no_approval_pops_up_over_a_confirmation() {
        let mut app = busy_board(ProviderId::Claude);
        ctrl(&mut app, 't');
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('s'));
        app.board.chat_mut(2).unwrap().pending_tool = Some(crate::tools::ToolCall::ListTasks);
        app.tick += 100;
        app.poll_tasks();
        assert_eq!(app.agent_prompt, None);
        press(&mut app, KeyCode::Esc);
        app.tick += 100;
        app.poll_tasks();
        assert_eq!(app.agent_prompt, Some(2));
    }
}
