//! The `/compact` command and its popup: which model summarizes the history,
//! and what the summary should keep.

use std::cell::Cell;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;

use crate::app::App;
use crate::auth::{AuthError, AuthStatus};
use crate::catalog::{self, ModelInfo, ProviderId};
use crate::input_box::Input;

#[derive(Default)]
pub struct CompactPopup {
    pub query: Input,
    /// Row in `models`.
    pub selected: usize,
    pub instructions: Input,
    /// The instructions have the focus rather than the model list.
    pub editing_instructions: bool,
    pub error: Option<String>,
    /// Where the last frame drew the list and the instructions, for clicks.
    pub list_area: Cell<Rect>,
    pub input_area: Cell<Rect>,
    /// First model row on screen.
    pub offset: Cell<usize>,
}

impl CompactPopup {
    pub fn models(&self) -> Vec<&'static ModelInfo> {
        catalog::search_all_models(self.query.as_str())
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.models().len() as isize;
        if len > 0 {
            self.selected = (self.selected as isize + delta).rem_euclid(len) as usize;
        }
    }

    fn field(&mut self) -> &mut Input {
        if self.editing_instructions { &mut self.instructions } else { &mut self.query }
    }

    /// A new search starts from its first match.
    fn edited(&mut self) {
        if !self.editing_instructions {
            self.selected = 0;
        }
        self.error = None;
    }
}

impl App {
    /// `/compact [@model] [instructions]`; without arguments, opens the popup.
    pub fn command_compact(&mut self, argument: &str) {
        if let Err(err) = self.can_compact() {
            self.system(err);
            return;
        }
        if argument.is_empty() {
            self.open_compact();
            return;
        }
        let request = match argument.strip_prefix('@') {
            Some(target) => {
                let (name, instructions) =
                    target.split_once(char::is_whitespace).unwrap_or((target, ""));
                if name.is_empty() {
                    Err("Usage: /compact [@model] [instructions]".to_string())
                } else {
                    catalog::resolve(name, self.provider).map(|model| (model, instructions))
                }
            }
            None => catalog::find_model(self.provider, self.model)
                .map(|model| (model, argument))
                .ok_or_else(|| format!("unknown model '{}'.", self.model)),
        };
        if let Err(err) =
            request.and_then(|(model, instructions)| self.begin_compaction(model, instructions))
        {
            self.system(err);
        }
    }

    fn can_compact(&self) -> Result<(), String> {
        if self.awaiting() {
            return Err("Cannot compact while a reply, tool or compaction is running. \
                        Finish or interrupt it (Esc) first."
                .to_string());
        }
        if !self.has_history() {
            return Err("There is no conversation to compact yet.".to_string());
        }
        Ok(())
    }

    fn open_compact(&mut self) {
        let ready = self.board.ready;
        self.auth_status = ProviderId::ALL.map(|provider| {
            if ready(provider) { AuthStatus::Ready } else { AuthStatus::Missing }
        });
        let mut popup = CompactPopup::default();
        popup.selected = popup
            .models()
            .iter()
            .position(|model| model.provider == self.provider && model.id == self.model)
            .unwrap_or(0);
        self.picker = None;
        self.commands = None;
        self.compact = Some(popup);
    }

    /// Starts compacting if it still can: a task notice may have started a
    /// turn while the popup was open.
    fn begin_compaction(
        &mut self,
        model: &'static ModelInfo,
        instructions: &str,
    ) -> Result<(), String> {
        self.can_compact()?;
        if !(self.board.ready)(model.provider) {
            return Err(AuthError::new(model.provider).to_string());
        }
        self.chat.start_compaction(model, instructions);
        Ok(())
    }

    pub fn handle_compact_key(&mut self, key: KeyEvent) {
        let Some(popup) = &mut self.compact else {
            return;
        };
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Esc => self.compact = None,
            KeyCode::Tab | KeyCode::BackTab => {
                popup.editing_instructions = !popup.editing_instructions;
            }
            KeyCode::Up => popup.move_selection(-1),
            KeyCode::Down => popup.move_selection(1),
            // The mouse wheel arrives as these.
            KeyCode::Char('w') if alt => popup.move_selection(-1),
            KeyCode::Char('s') if alt => popup.move_selection(1),
            KeyCode::Enter => self.accept_compact(),
            KeyCode::Left => popup.field().left(),
            KeyCode::Right => popup.field().right(),
            KeyCode::Home => popup.field().home(),
            KeyCode::End => popup.field().end(),
            KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if popup.field().delete_word_backward() {
                    popup.edited();
                }
            }
            KeyCode::Backspace
                if key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if popup.field().delete_word_backward() {
                    popup.edited();
                }
            }
            KeyCode::Backspace => {
                if popup.field().backspace() {
                    popup.edited();
                }
            }
            KeyCode::Delete => {
                if popup.field().delete() {
                    popup.edited();
                }
            }
            KeyCode::Char(c) if !alt && !key.modifiers.contains(KeyModifiers::CONTROL) => {
                popup.field().insert_char(c);
                popup.edited();
            }
            _ => {}
        }
    }

    fn accept_compact(&mut self) {
        let Some(popup) = &self.compact else {
            return;
        };
        let instructions = popup.instructions.as_str().to_string();
        let result = match popup.models().get(popup.selected) {
            Some(model) => self.begin_compaction(model, &instructions),
            None => Err("No model matches the search.".to_string()),
        };
        match result {
            Ok(()) => self.compact = None,
            Err(err) => {
                if let Some(popup) = &mut self.compact {
                    popup.error = Some(err);
                }
            }
        }
    }

    pub fn paste_into_compact(&mut self, raw: &str) {
        if let Some(popup) = &mut self.compact {
            let line = raw.replace("\r\n", " ").replace(['\r', '\n'], " ");
            popup.field().insert_str(&line);
            popup.edited();
        }
    }

    /// A click picks a model or focuses the instructions. False elsewhere.
    pub fn click_compact(&mut self, at: (u16, u16)) -> bool {
        let Some(popup) = &mut self.compact else {
            return false;
        };
        let list = popup.list_area.get();
        if list.contains(at.into()) {
            let row = popup.offset.get() + (at.1 - list.y) as usize;
            if row < popup.models().len() {
                popup.selected = row;
                popup.editing_instructions = false;
            }
            true
        } else if popup.input_area.get().contains(at.into()) {
            popup.editing_instructions = true;
            true
        } else {
            false
        }
    }

    /// Takes in the running summary and saves the session once it is in place.
    pub fn poll_compaction(&mut self) {
        match self.chat.poll_compaction() {
            Some(Ok(())) => {
                self.selection = None;
                // Saved here: a queued prompt may start before `autosave`,
                // which would then see the same message count as before.
                self.save_session();
            }
            Some(Err(err)) => self.system(format!(
                "Compaction failed, so the conversation is unchanged: {err}"
            )),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::Sender;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::{ClaudeSession, Role, Screen};
    use crate::input::{InputEvent, MouseInput, MouseKind};
    use crate::llm::{ChatRequest, LlmEvent, UsageUpdate};
    use crate::sessions::{self, tests::temp};

    type Log = Arc<Mutex<Vec<ChatRequest>>>;

    /// A chat with one exchange whose model answers every request with
    /// `events`; an empty script never answers.
    fn chat(events: Vec<LlmEvent>) -> (App, Log) {
        let mut app = App::new();
        app.screen = Screen::Chat;
        app.board.ready = |_| true;
        app.chat.reset_model(ProviderId::OpencodeGo, "glm-5.3");
        app.messages.clear();
        let log: Log = Arc::default();
        let requests = log.clone();
        let held: Mutex<Vec<Sender<LlmEvent>>> = Mutex::default();
        app.chat.backend = Arc::new(move |request, tx, _| {
            requests.lock().unwrap().push(request);
            for event in &events {
                let _ = tx.send(match event {
                    LlmEvent::Delta(text) => LlmEvent::Delta(text.clone()),
                    LlmEvent::Error(text) => LlmEvent::Error(text.clone()),
                    LlmEvent::FinishReason(text) => LlmEvent::FinishReason(text.clone()),
                    LlmEvent::Usage(usage) => LlmEvent::Usage(usage.clone()),
                    _ => LlmEvent::Done,
                });
            }
            if events.is_empty() {
                held.lock().unwrap().push(tx);
            }
        });
        app.chat.send_prompt("fix the bug".into(), Vec::new(), "now".into());
        app.chat.interrupt();
        wait(&log, 1);
        log.lock().unwrap().clear();
        (app, log)
    }

    fn summary() -> Vec<LlmEvent> {
        vec![LlmEvent::Delta("we fixed it".into()), LlmEvent::Done]
    }

    fn wait(log: &Log, count: usize) {
        for _ in 0..1000 {
            if log.lock().unwrap().len() >= count {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("no request");
    }

    fn settle(app: &mut App) {
        for _ in 0..1000 {
            app.poll_compaction();
            if app.compacting.is_none() {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("still compacting");
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::from(code));
    }

    fn enter(app: &mut App, text: &str) {
        app.input.set(text);
        press(app, KeyCode::Enter);
    }

    fn texts(app: &App) -> Vec<String> {
        app.messages.iter().map(|message| message.text.clone()).collect()
    }

    fn last(app: &App) -> &str {
        &app.messages.last().unwrap().text
    }

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| crate::ui::draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        let cells: Vec<&str> = buffer.content.iter().map(|cell| cell.symbol()).collect();
        cells.chunks(width as usize).map(|row| row.concat() + "\n").collect()
    }

    #[test]
    fn summary_replaces_the_history_and_every_provider_session() {
        let dir = temp("compact-reset");
        let (mut app, log) = chat(vec![
            LlmEvent::Delta("we fixed it".into()),
            LlmEvent::Usage(UsageUpdate {
                cost_usd: Some(0.5),
                context_tokens: Some(9),
                ..Default::default()
            }),
            LlmEvent::Done,
        ]);
        app.cwd = dir.clone();
        app.start_session(dir.join("sessions"), dir.join("run"));
        app.save_session();
        app.claude_session =
            Some(ClaudeSession { id: "old".into(), started: true, synced: 2, cost_usd: 1.0 });
        app.session_cost_usd = 1.0;
        app.context_tokens = Some(5000);
        app.context_used_pct = Some(50.0);

        enter(&mut app, "/compact");
        press(&mut app, KeyCode::Enter);
        assert!(app.compacting.is_some() && app.busy());
        settle(&mut app);

        assert_eq!(
            texts(&app),
            vec![
                "Conversation compacted with GLM 5.3 (OpenCode Go).".to_string(),
                "Summary of the conversation so far:\n\nwe fixed it".to_string(),
            ]
        );
        assert!(app.claude_session.is_none() && app.agy_session.is_none());
        assert_eq!((app.context_tokens, app.context_used_pct), (None, None));
        assert_eq!(app.session_cost_usd, 1.5);
        assert!(!app.busy() && !app.has_history());

        let saved = sessions::load(&dir.join("sessions"), &app.session.as_ref().unwrap().id);
        let saved = saved.unwrap().chat.unwrap();
        assert_eq!(saved.chat_messages().len(), 2);
        assert!(saved.claude_session.is_none());

        let compaction = log.lock().unwrap().remove(0);
        assert_eq!(compaction.tools, Some(Vec::new()));
        assert!(compaction.messages[0].text.contains("fix the bug"));

        app.chat.send_prompt("next".into(), Vec::new(), "later".into());
        wait(&log, 1);
        let next = log.lock().unwrap().remove(0);
        assert_ne!(next.session, compaction.session);
        assert!(next.messages[0].text.contains("we fixed it"));
        assert!(!next.messages.iter().any(|turn| turn.text.contains("fix the bug")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn another_provider_compacts_without_becoming_the_chat_model() {
        for target in [ProviderId::Claude, ProviderId::Antigravity] {
            let (mut app, log) = chat(summary());
            enter(&mut app, &format!("/compact @{} keep the\ntests", target.slug()));
            settle(&mut app);
            assert_eq!((app.provider, app.model), (ProviderId::OpencodeGo, "glm-5.3"));
            let request = log.lock().unwrap().remove(0);
            assert_eq!(request.provider, target);
            assert!(request.messages[0].text.ends_with("summary:\nkeep the\ntests"));
            // A session of its own, so nothing of the chat's is resumed.
            assert_eq!(request.claude.is_some(), target == ProviderId::Claude);
            assert_eq!(request.antigravity.is_some(), target == ProviderId::Antigravity);
            assert!(request.claude.is_none_or(|claude| !claude.resume));
        }
    }

    #[test]
    fn inline_text_is_the_instructions_for_the_current_model() {
        let (mut app, log) = chat(summary());
        enter(&mut app, "/compact focus on the API");
        settle(&mut app);
        let request = log.lock().unwrap().remove(0);
        assert_eq!(request.model, "glm-5.3");
        assert!(request.messages[0].text.ends_with("focus on the API"));
    }

    #[test]
    fn shell_commands_not_yet_sent_reach_the_summary() {
        let (mut app, log) = chat(summary());
        app.chat.run_shell("echo trailing-output");
        for _ in 0..1000 {
            app.poll_shell();
            if app.shell.is_none() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        enter(&mut app, "/compact keep it");
        settle(&mut app);
        assert!(log.lock().unwrap()[0].messages[0].text.contains("trailing-output"));
    }

    #[test]
    fn bad_requests_are_reported_and_start_nothing() {
        let (mut app, log) = chat(summary());
        for (input, error) in [
            ("/compact @nope", "nope"),
            ("/compact @", "Usage"),
        ] {
            enter(&mut app, input);
            assert!(last(&app).contains(error), "{}", last(&app));
        }
        app.board.ready = |provider| provider != ProviderId::Claude;
        enter(&mut app, "/compact @claude");
        assert!(last(&app).contains("Claude OAuth token"));
        app.chat.streaming = true;
        enter(&mut app, "/compact");
        assert!(last(&app).starts_with("Cannot compact"));
        app.chat.streaming = false;
        app.messages.clear();
        enter(&mut app, "/compact");
        assert!(last(&app).starts_with("There is no conversation"));
        assert!(app.compact.is_none() && app.compacting.is_none());
        assert!(log.lock().unwrap().is_empty());
    }

    #[test]
    fn failures_and_cancelling_keep_the_history() {
        let cases = [
            vec![LlmEvent::Error("boom".into()), LlmEvent::Done],
            vec![LlmEvent::Done],
            vec![
                LlmEvent::Delta("half".into()),
                LlmEvent::FinishReason("length".into()),
                LlmEvent::Done,
            ],
        ];
        for events in cases {
            let (mut app, _) = chat(events);
            let before = texts(&app);
            enter(&mut app, "/compact now");
            settle(&mut app);
            assert_eq!(texts(&app)[..before.len()], before[..]);
            assert!(last(&app).starts_with("Compaction failed"));
        }

        for cancel in [
            KeyEvent::from(KeyCode::Esc),
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        ] {
            let (mut app, _) = chat(Vec::new());
            let before = texts(&app);
            app.claude_session =
                Some(ClaudeSession { id: "kept".into(), started: true, synced: 1, cost_usd: 0.0 });
            enter(&mut app, "/compact now");
            app.handle_key(cancel);
            assert!(app.compacting.is_none() && !app.busy());
            assert_eq!(texts(&app)[..before.len()], before[..]);
            assert!(last(&app).starts_with("Compaction cancelled"));
            assert!(app.claude_session.is_some());
        }
    }

    #[test]
    fn popup_starts_on_the_current_model_and_takes_keys_paste_and_clicks() {
        let (mut app, log) = chat(summary());
        enter(&mut app, "/compact");
        let popup = app.compact.as_ref().unwrap();
        assert_eq!(popup.models()[popup.selected].id, "glm-5.3");

        for c in "claude haiku".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        press(&mut app, KeyCode::Tab);
        for c in "jk".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        app.handle_input(InputEvent::Paste(" keep\nit".into()));
        press(&mut app, KeyCode::BackTab);
        let popup = app.compact.as_ref().unwrap();
        assert!(!popup.editing_instructions);
        assert_eq!(popup.instructions.as_str(), "jk keep it");
        assert!(app.input.is_empty());

        press(&mut app, KeyCode::Enter);
        assert!(app.compact.is_none());
        settle(&mut app);
        let request = log.lock().unwrap().remove(0);
        assert_eq!(request.model, "claude-haiku-5-5");
        assert!(request.messages[0].text.ends_with("jk keep it"));

        let (mut app, _) = chat(summary());
        enter(&mut app, "/compact");
        screen(&mut app, 80, 30);
        let popup = app.compact.as_ref().unwrap();
        let (list, field, offset) =
            (popup.list_area.get(), popup.input_area.get(), popup.offset.get());
        let mut click = |x, y| {
            app.handle_input(InputEvent::Mouse(MouseInput { kind: MouseKind::Down, x, y }));
        };
        click(list.x, list.y + 1);
        click(field.x, field.y);
        let popup = app.compact.as_ref().unwrap();
        assert_eq!(popup.selected, offset + 1);
        assert!(popup.editing_instructions);
        press(&mut app, KeyCode::Esc);
        assert!(app.compact.is_none() && app.compacting.is_none());
    }

    #[test]
    fn wheel_over_the_popup_moves_its_selection_and_not_the_chat() {
        for provider in ProviderId::ALL {
            let (mut app, _) = chat(summary());
            app.provider = provider;
            app.chat.reset_model(provider, catalog::default_model(provider).id);
            enter(&mut app, "/compact");
            screen(&mut app, 80, 30);
            let overlay = app.overlay.get();
            assert!(!overlay.is_empty(), "{provider:?}");
            let before = app.compact.as_ref().unwrap().selected;
            let count = app.compact.as_ref().unwrap().models().len();
            app.scroll = 5;
            let wheel = |app: &mut App, kind, (x, y): (u16, u16)| {
                app.handle_input(InputEvent::Mouse(MouseInput { kind, x, y }));
            };
            let inside = (overlay.x + 1, overlay.y + 1);
            wheel(&mut app, MouseKind::WheelDown, inside);
            assert_eq!(
                app.compact.as_ref().unwrap().selected,
                (before + 1) % count,
                "{provider:?}"
            );
            assert_eq!(app.scroll, 5, "{provider:?}");
            wheel(&mut app, MouseKind::WheelUp, inside);
            assert_eq!(app.compact.as_ref().unwrap().selected, before, "{provider:?}");
            // Outside the popup the wheel does not reach the chat behind it.
            let area = app.screen_area;
            let outside = (area.x, area.y);
            if !overlay.contains(outside.into()) {
                wheel(&mut app, MouseKind::WheelUp, outside);
                assert_eq!(app.scroll, 5, "{provider:?}");
            }
        }
    }

    #[test]
    fn popup_and_progress_show_in_every_layout() {
        for provider in ProviderId::ALL {
            let (mut app, _) = chat(Vec::new());
            app.chat.reset_model(provider, catalog::default_model(provider).id);
            enter(&mut app, "/compact");
            let shown = screen(&mut app, 80, 30);
            for wanted in ["Compact conversation", "Additional instructions", provider.label()] {
                assert!(shown.contains(wanted), "{wanted}: {shown}");
            }
            // Tiny terminals must not panic.
            for (width, height) in [(20, 6), (1, 1)] {
                screen(&mut app, width, height);
            }
            press(&mut app, KeyCode::Enter);
            let shown = screen(&mut app, 100, 30);
            assert!(shown.contains("Compacting with"), "{shown}");
            app.chat.interrupt();
            assert!(!screen(&mut app, 100, 30).contains("Compacting with"));
        }
    }

    #[test]
    fn the_popup_hides_the_slash_list_of_an_unfinished_draft() {
        for provider in ProviderId::ALL {
            let (mut app, _) = chat(Vec::new());
            app.chat.reset_model(provider, catalog::default_model(provider).id);
            app.input.set("/co");
            assert!(screen(&mut app, 100, 40).contains("Open the command palette"));
            app.command_compact("");
            let shown = screen(&mut app, 100, 40);
            assert!(!shown.contains("Open the command palette"), "{shown}");
        }
    }

    #[test]
    fn quoted_calls_in_a_summary_stay_text() {
        let (mut app, _) = chat(vec![
            LlmEvent::Delta("<tool_call>\n{\"name\":\"bash\",\"arguments\":{\"command\":\"ls\"}}\n</tool_call>".into()),
            LlmEvent::Done,
        ]);
        enter(&mut app, "/compact now");
        settle(&mut app);
        assert_eq!(app.messages.last().unwrap().role, Role::Assistant);
        assert!(app.messages.last().unwrap().parsed().is_none());
    }
}
