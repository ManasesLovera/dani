//! The session this dani works in, and the `/sessions` popup that switches it.

use std::fs::File;
use std::path::{Path, PathBuf};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};

use crate::app::{App, Role, intro_messages};
use crate::catalog::{self, ProviderId};
use crate::runlog::RunLog;
use crate::runner::{self, RunnerClient};
use crate::sessions::{self, Session};
use crate::sidebar::Sidebar;
use crate::tasks::{Board, BoardState, ChatState};
use crate::theme::Theme;
use crate::{auth, display_path};

/// The session being worked in. Without one, as in most tests, nothing is
/// written to disk.
pub struct ActiveSession {
    base: PathBuf,
    /// Holds the runner folders of all sessions.
    root: PathBuf,
    pub id: String,
    /// Keeps other dani processes from opening or deleting it.
    _open: Option<File>,
    saved: Option<Fingerprint>,
    failed: bool,
}

/// What has to change for the session to be saved again.
type Fingerprint = (usize, bool, ProviderId, &'static str, usize);

impl ActiveSession {
    pub fn runtime(&self) -> PathBuf {
        self.root.join(&self.id)
    }
}

pub struct SessionsPicker {
    /// Each session, and whether a runner works for it.
    pub entries: Vec<(Session, bool)>,
    /// Row 0 starts a new session; row `n` is `entries[n - 1]`.
    pub selected: usize,
    /// Ctrl+D was pressed once on the selected session.
    confirm: bool,
    message: Option<String>,
}

impl App {
    /// Starts a new, empty session kept under `base`.
    pub fn start_session(&mut self, base: PathBuf, root: PathBuf) {
        let id = sessions::new_id();
        let open = sessions::hold(&root.join(&id));
        self.session = Some(ActiveSession { base, root, id, _open: open, saved: None, failed: false });
    }

    fn fingerprint(&self) -> Fingerprint {
        (self.messages.len(), self.awaiting(), self.provider, self.model, self.board.tasks.len())
    }

    /// Saves after a prompt, a reply or a change of model or tasks.
    pub fn autosave(&mut self) {
        let now = self.fingerprint();
        if self.session.as_ref().is_some_and(|session| session.saved != Some(now)) {
            self.save_session();
        }
    }

    /// Writes the chat, and the board too unless a runner owns it. A session
    /// where nothing happened yet is not written.
    pub fn save_session(&mut self) {
        let now = self.fingerprint();
        let Some(active) = &self.session else {
            return;
        };
        let used = !self.board.tasks.is_empty()
            || self.messages.iter().any(|message| matches!(message.role, Role::User | Role::Shell));
        let mut chat = ChatState::from_conversation(&self.chat);
        chat.streaming = false;
        chat.pending_tool = None;
        chat.question = None;
        chat.scroll = 0;
        let title = sessions::title_from(&self.chat.messages)
            .or_else(|| self.board.tasks.first().map(|task| task.title.clone()));
        let board = (self.runner.is_none() && !self.runner_lost).then(|| self.board.to_state());
        let provider = self.chat.provider.slug();
        let model = self.chat.model;
        let create = used.then(|| self.chat.cwd.clone());
        let result = sessions::update(&active.base, &active.id, create.as_deref(), |session| {
            if session.title.is_empty() {
                session.title = title.unwrap_or_default();
            }
            session.provider = provider.to_string();
            session.model = model.to_string();
            session.chat = Some(chat);
            if let Some(board) = board {
                session.board = board;
            }
        });
        let Some(active) = &mut self.session else {
            return;
        };
        active.saved = Some(now);
        match result {
            Ok(()) => active.failed = false,
            // Say so once, not after every reply.
            Err(err) if !std::mem::replace(&mut active.failed, true) => {
                self.system(format!("Could not save the session: {err}"));
            }
            Err(_) => {}
        }
    }

    /// `title (id)` of the current session, for `/help`.
    pub fn session_label(&self) -> Option<String> {
        let active = self.session.as_ref()?;
        let title = sessions::title_from(&self.messages).unwrap_or_else(|| "new session".into());
        Some(format!("{title} ({})", sessions::short_id(&active.id)))
    }

    pub fn open_sessions(&mut self) {
        if self.session.is_none() {
            return;
        }
        self.save_session();
        self.picker = None;
        self.commands = None;
        self.sessions = Some(SessionsPicker {
            entries: self.session_entries(),
            selected: 0,
            confirm: false,
            message: None,
        });
    }

    fn session_entries(&self) -> Vec<(Session, bool)> {
        let Some(active) = &self.session else {
            return Vec::new();
        };
        sessions::list(&active.base)
            .into_iter()
            .map(|session| {
                let alive = sessions::working(&session, &active.root.join(&session.id));
                (session, alive)
            })
            .collect()
    }

    pub fn handle_sessions_key(&mut self, key: KeyEvent) {
        let Some(picker) = &mut self.sessions else {
            return;
        };
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let confirmed = std::mem::take(&mut picker.confirm);
        picker.message = None;
        let rows = picker.entries.len() + 1;
        match key.code {
            KeyCode::Esc => self.sessions = None,
            KeyCode::Up | KeyCode::Char('k') => picker.selected = (picker.selected + rows - 1) % rows,
            KeyCode::Down | KeyCode::Char('j') => picker.selected = (picker.selected + 1) % rows,
            KeyCode::Char('d') if ctrl => self.delete_selected_session(confirmed),
            KeyCode::Enter => {
                let target = picker
                    .selected
                    .checked_sub(1)
                    .and_then(|index| picker.entries.get(index))
                    .map(|(session, _)| session.id.clone());
                match self.switch_session(target.as_deref()) {
                    Ok(()) => self.sessions = None,
                    Err(err) => {
                        if let Some(picker) = &mut self.sessions {
                            picker.message = Some(err);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn delete_selected_session(&mut self, confirmed: bool) {
        let (Some(picker), Some(active)) = (&mut self.sessions, &self.session) else {
            return;
        };
        let Some((session, _)) = picker.selected.checked_sub(1).and_then(|i| picker.entries.get(i))
        else {
            return;
        };
        if session.id == active.id {
            picker.message = Some("The current session cannot be deleted.".to_string());
        } else if !confirmed {
            picker.confirm = true;
            picker.message = Some(format!("Ctrl+D again to delete \"{}\".", session.name()));
        } else {
            match sessions::delete(&active.base, &active.root.join(&session.id), &session.id) {
                Ok(()) => {
                    picker.entries.remove(picker.selected - 1);
                    picker.selected = picker.selected.min(picker.entries.len());
                }
                Err(err) => picker.message = Some(format!("Not deleted: {err}.")),
            }
        }
    }

    /// Saves this session and moves to another, or to a new one. A saved
    /// session brings its chat, tasks, model and folder.
    pub fn switch_session(&mut self, target: Option<&str>) -> Result<(), String> {
        let Some(active) = &self.session else {
            return Err("sessions are not available".to_string());
        };
        if target == Some(active.id.as_str()) {
            return Ok(());
        }
        if self.awaiting() || !self.queue.is_empty() {
            return Err("Finish or interrupt (Esc) the current turn first.".to_string());
        }
        let (base, root) = (active.base.clone(), active.root.clone());
        let id = target.map_or_else(sessions::new_id, str::to_string);
        let open = sessions::hold(&root.join(&id)).ok_or("That session is open in another dani.")?;
        let saved = match target {
            Some(id) => Some(sessions::load(&base, id).ok_or("That session cannot be read.")?),
            None => None,
        };
        let cwd = saved.as_ref().map_or_else(|| self.cwd.clone(), |session| session.cwd.clone());
        if !cwd.is_dir() {
            return Err(format!("Its folder {} no longer exists.", display_path(&cwd)));
        }
        self.save_session();
        // The real app follows the folder, for relative paths; tests must not
        // move their process.
        if self.runner_enabled {
            std::env::set_current_dir(&cwd)
                .map_err(|err| format!("Cannot use {}: {err}", display_path(&cwd)))?;
        }

        self.clear_for_switch();
        self.path = display_path(&cwd);
        self.cwd = cwd;
        self.session = Some(ActiveSession {
            base,
            root,
            id,
            _open: Some(open),
            saved: None,
            failed: false,
        });

        let mut board = BoardState::default();
        match saved {
            Some(session) => {
                let model = ProviderId::from_slug(&session.provider)
                    .and_then(|provider| catalog::find_model(provider, &session.model));
                if let Some(model) = model {
                    self.select_model(model, false);
                }
                match &session.chat {
                    Some(chat) => self.restore_chat(chat),
                    None => self.chat.messages = intro_messages(),
                }
                board = session.board;
            }
            None => self.chat.messages = intro_messages(),
        }
        self.load_agents();
        self.board.apply_state(board);
        self.connect_session();
        self.auth_status = ProviderId::ALL.map(auth::status);
        Ok(())
    }

    /// Drops all that belongs to the session being left. Its runner keeps
    /// working on its own.
    fn clear_for_switch(&mut self) {
        self.cleanup_temp_images();
        self.chat.reset();
        let mut board = Board::new(Vec::new(), self.board.home.clone());
        board.ready = self.board.ready;
        board.settings = self.board.settings.clone();
        self.board = board;
        self.sidebar = Sidebar::default();
        self.agent_prompt = None;
        self.disconnect_runner();
        self.attachments.clear();
        self.next_image_id = 1;
        self.transcript_cache.replace(None);
    }

    fn restore_chat(&mut self, saved: &ChatState) {
        self.chat.messages = saved.chat_messages();
        if let Some(effort) = ["low", "medium", "high", "xhigh"].into_iter().find(|e| *e == saved.effort)
        {
            self.effort = effort;
        }
        self.mode_index = saved.mode_index;
        self.context_used_pct = saved.context_used_pct;
        self.context_tokens = saved.context_tokens;
        self.session_cost_usd = saved.session_cost_usd;
        self.claude_session = saved.claude_session.clone();
    }

    /// Listens to the session's runner if one is up.
    fn connect_session(&mut self) {
        let Some(active) = &self.session else {
            return;
        };
        let dir = active.runtime();
        self.log = RunLog::client(&dir);
        let found = runner::inspect(&dir).and_then(|found| {
            found
                .map(|found| Ok((found, RunnerClient::connect(&dir)?)))
                .transpose()
        });
        match found {
            Ok(Some((found, client))) => {
                self.set_runner(client);
                self.adopt_connection(&dir, found);
            }
            Ok(None) => {
                // No runner: anything still marked running was interrupted.
                self.board.mark_interrupted();
                self.save_session();
            }
            Err(err) => {
                // Its tasks are not ours to run or save.
                self.runner_lost = runner::is_alive(&dir);
                self.log.event("handshake_failed", &[("error", &err.to_string())]);
                self.system(format!("Could not connect to the task runner: {err}"));
            }
        }
    }

    /// Starts the runner of the current session and connects to it.
    pub fn start_runner(&mut self) -> std::io::Result<()> {
        let dir = match &self.session {
            Some(active) => active.runtime(),
            None => return Err(std::io::Error::other("there is no session")),
        };
        // A live runner owns the board. So did a lost one that has since
        // exited: what it saved is newer than the copy here.
        self.runner_lost |= runner::is_alive(&dir);
        // The runner reads the session, so it has to be there.
        self.save_session();
        self.log = RunLog::client(&dir);
        let connected = runner::ensure_supervisor(&self.cwd, &dir)
            .and_then(|found| Ok((found, RunnerClient::connect(&dir)?)));
        let (found, client) = connected.inspect_err(|err| {
            self.runner_lost |= runner::is_alive(&dir);
            self.log.event("runner_start_failed", &[("error", &err.to_string())]);
        })?;
        self.set_runner(client);
        self.adopt_connection(&dir, found);
        Ok(())
    }

    /// Keeps what the handshake said. A runner outlives updates, and a busy one
    /// is not restarted, since that would stop its tasks.
    fn adopt_connection(&mut self, dir: &Path, found: runner::Connection) {
        self.runner_protocol = found.protocol;
        self.runner_outdated = found.outdated;
        self.pending_notices.extend(found.notices);
        self.log.event(
            "handshake",
            &[
                ("protocol", &found.protocol.to_string()),
                ("outdated", &found.outdated.to_string()),
                ("restarted", &found.restarted.to_string()),
            ],
        );
        if found.outdated || runner::runs_replaced_binary(dir) {
            self.system(OUTDATED_RUNNER.to_string());
        }
    }
}

const OUTDATED_RUNNER: &str = "dani was updated, but the task runner of this session still runs \
    another build, so its tasks miss the newest fixes. It is replaced once its tasks have \
    finished.";

pub fn draw(frame: &mut Frame, app: &App, picker: &SessionsPicker, theme: Theme) {
    let screen = frame.area();
    let width = screen.width.saturating_sub(4).min(96);
    let height = screen.height.saturating_sub(2).min(30);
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
        .title(" Sessions ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.panel));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 2 {
        return;
    }

    let fg = Style::default().fg(theme.fg);
    let muted = Style::default().fg(theme.muted);
    let current = app.session.as_ref().map(|session| session.id.as_str());
    let row = |index: usize, text: String| {
        let selected = index == picker.selected;
        let style = if selected { fg.add_modifier(Modifier::BOLD) } else { fg };
        Line::from(vec![
            Span::styled(if selected { "› " } else { "  " }, Style::default().fg(theme.accent)),
            Span::styled(text, style),
        ])
    };
    let mut lines = vec![row(0, "+ New session".to_string())];
    let mut selected_end = 1;
    let mut folder = None;
    let now = sessions::now();
    for (index, (session, alive)) in picker.entries.iter().enumerate() {
        if folder != Some(&session.cwd) {
            folder = Some(&session.cwd);
            lines.push(Line::from(Span::styled(
                display_path(&session.cwd),
                Style::default().fg(theme.path),
            )));
        }
        let mark = if current == Some(session.id.as_str()) { " (current)" } else { "" };
        lines.push(row(index + 1, format!("{}{mark}", session.name())));
        lines.push(Line::from(Span::styled(
            format!(
                "    {} · {}/{} · {} · {}",
                sessions::age(session.updated_at, now),
                session.provider,
                session.model,
                session.short_id(),
                sessions::counts(session, *alive),
            ),
            muted,
        )));
        if index + 1 == picker.selected {
            selected_end = lines.len();
        }
    }

    let list = Rect::new(inner.x, inner.y, inner.width, inner.height - 1);
    let scroll = selected_end.saturating_sub(list.height as usize);
    frame.render_widget(Paragraph::new(lines).scroll((scroll as u16, 0)), list);
    let foot = match &picker.message {
        Some(message) => Span::styled(message.clone(), Style::default().fg(theme.warn)),
        None => Span::styled("↑↓ select · enter open · ctrl+d delete · esc cancel", muted),
    };
    frame.render_widget(
        Paragraph::new(Line::from(foot)),
        Rect::new(inner.x, inner.bottom() - 1, inner.width, 1),
    );
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::{ChatMessage, ClaudeSession};
    use crate::config::TaskSettings;
    use crate::sessions::tests::{task, temp};
    use crate::tasks::State;

    fn app(name: &str) -> (App, PathBuf) {
        let dir = temp(name);
        let mut app = App::new();
        app.cwd = dir.clone();
        app.start_session(dir.join("sessions"), dir.join("run"));
        (app, dir)
    }

    fn say(app: &mut App, text: &str) {
        let mut message: ChatMessage = intro_messages().remove(0);
        message.role = Role::User;
        message.text = text.to_string();
        app.messages.push(message);
    }

    fn add_task(app: &mut App, title: &str) {
        let mut state = app.board.to_state();
        state.tasks.push(task(title, State::Done));
        app.board.apply_state(state);
    }

    fn id(app: &App) -> String {
        app.session.as_ref().unwrap().id.clone()
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::from(code));
    }

    fn ctrl_d(app: &mut App) {
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL));
    }

    #[test]
    fn an_untouched_session_is_not_written() {
        let (mut app, dir) = app("untouched");
        app.autosave();
        assert!(sessions::list(&dir.join("sessions")).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn switching_carries_each_chat_and_board_and_shares_nothing() {
        for provider in ProviderId::ALL {
            let (mut app, dir) = app(&format!("switch-{}", provider.slug()));
            app.select_model(catalog::default_model(provider), false);
            say(&mut app, "first prompt");
            add_task(&mut app, "first task");
            let first = id(&app);

            app.open_sessions();
            press(&mut app, KeyCode::Enter); // + New session
            assert!(app.sessions.is_none());
            assert_ne!(id(&app), first);
            assert!(app.board.tasks.is_empty());
            assert!(app.messages.iter().all(|message| message.role != Role::User));
            say(&mut app, "second prompt");
            add_task(&mut app, "second task");
            let second = id(&app);

            app.switch_session(Some(&first)).unwrap();
            assert_eq!(app.provider, provider);
            assert_eq!(app.board.tasks.len(), 1);
            assert_eq!(app.board.tasks[0].title, "first task");
            assert!(app.messages.iter().any(|message| message.text == "first prompt"));
            assert!(app.messages.iter().all(|message| message.text != "second prompt"));

            let saved = sessions::load(&dir.join("sessions"), &second).unwrap();
            assert_eq!(saved.title, "second prompt");
            assert_eq!(saved.board.tasks.len(), 1);
            assert_eq!(saved.board.tasks[0].title, "second task");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn task_settings_survive_switching_to_new_and_saved_sessions() {
        let (mut app, dir) = app("settings");
        let settings = TaskSettings {
            default_coder: Some("claude/claude-opus-5-6".into()),
            auto_squash_merge: true,
            auto_clean_worktree: true,
            ..TaskSettings::default()
        };
        app.board.set_settings(settings.clone());
        say(&mut app, "first prompt");
        let first = id(&app);
        for target in [None, Some(first.as_str())] {
            app.switch_session(target).unwrap();
            assert_eq!(app.board.settings, settings, "{target:?}");
            assert_eq!(app.main_context().tasks, settings, "{target:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn connecting_to_an_outdated_runner_warns() {
        let (mut app, dir) = app("outdated");
        let runtime = app.session.as_ref().unwrap().runtime();
        std::fs::create_dir_all(&runtime).unwrap();
        // A busy runner of another build, which must be kept.
        runner::tests::scripted_runner(&runtime, |_| runner::Reply {
            id: 1,
            kind: runner::ReplyKind::Hello {
                protocol: runner::PROTOCOL_VERSION,
                build: "other".into(),
                active: 1,
                busy: true,
            },
        });
        let (mut child, exe) = runner::tests::fake_runner(&runtime);
        std::fs::remove_file(exe).unwrap();
        let warnings =
            |app: &App| app.messages.iter().filter(|m| m.text == OUTDATED_RUNNER).count();

        app.connect_session();
        assert_eq!(warnings(&app), 1);
        app.disconnect_runner();
        app.start_runner().unwrap();
        assert_eq!(warnings(&app), 2);

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_runner_that_does_not_answer_keeps_its_tasks() {
        let (mut app, dir) = app("silent");
        // Were a task started here by mistake, it must reach no provider.
        app.chat.backend = std::sync::Arc::new(|_request, _tx, _cancel| {});
        app.runner_enabled = true;
        app.board.ready = |_| true;
        app.load_agents();
        let tasks = vec![crate::tools::TaskSpec {
            title: "queued".into(),
            prompt: "do it".into(),
            steps: vec!["general".into()],
            after: None,
        }];
        app.board.handle(&crate::tools::ToolCall::CreateTasks { tasks }, &app.chat);
        say(&mut app, "a prompt");
        let state = app.board.to_state();
        let (base, id) = (dir.join("sessions"), id(&app));
        app.save_session();
        sessions::update(&base, &id, None, |session| session.board = state).unwrap();
        let saved = || {
            let board = sessions::load(&base, &id).unwrap().board;
            serde_json::to_string(&board).unwrap()
        };
        let before = saved();

        let runtime = app.session.as_ref().unwrap().runtime();
        std::fs::create_dir_all(&runtime).unwrap();
        // It listens and never answers.
        let _listener =
            std::os::unix::net::UnixListener::bind(runner::socket_path(&runtime)).unwrap();
        app.connect_session();
        app.poll_tasks();
        // The copy here differs from the runner's by now, and must not be saved.
        app.board.tasks[0].title = "stale".into();
        app.save_session();
        assert!(app.start_runner().is_err());
        app.poll_tasks();
        app.save_session();
        assert_eq!(app.board.tasks[0].state, crate::tasks::State::Queued);
        assert_eq!(saved(), before);
        let _ = std::fs::remove_file(runner::socket_path(&runtime));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn claude_session_survives_switching_sessions() {
        let (mut app, dir) = app("claude-session");
        app.select_model(catalog::default_model(ProviderId::Claude), false);
        let saved = ClaudeSession {
            id: "11111111-2222-4333-8444-555555555555".to_string(),
            started: true,
            synced: 7,
            cost_usd: 1.5,
        };
        app.claude_session = Some(saved.clone());
        say(&mut app, "first prompt");
        let first = id(&app);
        app.save_session();

        app.open_sessions();
        press(&mut app, KeyCode::Enter); // + New session
        assert!(app.claude_session.is_none());

        app.switch_session(Some(&first)).unwrap();
        let restored = app.claude_session.as_ref().unwrap();
        assert_eq!(restored.id, saved.id);
        assert_eq!(restored.started, saved.started);
        assert_eq!(restored.synced, saved.synced);
        assert_eq!(restored.cost_usd, saved.cost_usd);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn switching_follows_the_folder_and_refuses_what_it_cannot_open() {
        let (mut app, dir) = app("refuse");
        let base = dir.join("sessions");
        let other = dir.join("other");
        std::fs::create_dir_all(&other).unwrap();
        sessions::tests::save(&base, "0a", other.to_str().unwrap(), "elsewhere");
        sessions::tests::save(&base, "0b", "/nonexistent/dani", "gone");
        assert!(app.switch_session(Some("0b")).unwrap_err().contains("no longer exists"));
        let held = sessions::hold(&dir.join("run/0a")).unwrap();
        assert!(app.switch_session(Some("0a")).unwrap_err().contains("another dani"));
        drop(held);
        app.streaming = true;
        assert!(app.switch_session(Some("0a")).is_err());
        app.streaming = false;
        app.switch_session(Some("0a")).unwrap();
        assert_eq!(app.cwd, Path::new(&other));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_popup_navigates_cancels_and_deletes_after_a_second_ctrl_d() {
        let (mut app, dir) = app("popup");
        let base = dir.join("sessions");
        sessions::tests::save(&base, "0a", dir.to_str().unwrap(), "older");
        app.input.set("/sessions");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.sessions.as_ref().unwrap().entries.len(), 1);
        press(&mut app, KeyCode::Up);
        assert_eq!(app.sessions.as_ref().unwrap().selected, 1);

        let mut terminal = Terminal::new(TestBackend::new(90, 24)).unwrap();
        terminal.draw(|frame| crate::ui::draw(frame, &mut app)).unwrap();
        let text: String =
            terminal.backend().buffer().content().iter().map(|cell| cell.symbol()).collect();
        for part in ["+ New session", "older", "1 done", "ctrl+d delete"] {
            assert!(text.contains(part), "{part}: {text}");
        }

        ctrl_d(&mut app);
        assert!(sessions::load(&base, "0a").is_some());
        // Another key takes the confirmation back.
        press(&mut app, KeyCode::Char('x'));
        ctrl_d(&mut app);
        assert!(sessions::load(&base, "0a").is_some());
        ctrl_d(&mut app);
        assert!(sessions::load(&base, "0a").is_none());
        assert!(app.sessions.as_ref().unwrap().entries.is_empty());
        press(&mut app, KeyCode::Esc);
        assert!(app.sessions.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_current_session_cannot_be_deleted() {
        let (mut app, dir) = app("current");
        say(&mut app, "keep me");
        app.open_sessions();
        press(&mut app, KeyCode::Down);
        ctrl_d(&mut app);
        ctrl_d(&mut app);
        assert!(sessions::load(&dir.join("sessions"), &id(&app)).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
