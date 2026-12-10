use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use jiff::ZonedDateTime;
use ratatui::layout::Rect;

use crate::auth::{self, AuthStatus};
use crate::catalog::{self, ModelInfo, ProviderId};
use crate::config::{self, Config};
use crate::llm::{
    self, ChatRequest, ChatTurn, ClaudeResume, LlmEvent, NativeCall, NativeReply, TurnRole,
};
use crate::theme;
use crate::tools::{self, ToolCall};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Splash,
    Chat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    User,
    Assistant,
    System,
    Tool,
}

pub struct ChatMessage {
    pub role: Role,
    pub text: String,
    /// Internal-only: when the human typed this message, or when an assistant
    /// reply finished generating. Never shown in the transcript.
    pub at: Option<String>,
    /// Internal-only: provider/model that authored an assistant turn. Never
    /// shown in the transcript.
    pub by: Option<String>,
}

/// A prompt typed before the current turn finished, with the time it was typed.
pub struct QueuedPrompt {
    pub text: String,
    pub at: String,
}

/// The local date/time with its UTC offset, used for internal message tags.
pub fn timestamp() -> String {
    ZonedDateTime::now()
        .strftime("%Y-%m-%d %H:%M:%S %:z")
        .to_string()
}

pub struct Picker {
    pub selected: usize,
    pub query: String,
}

pub struct CommandPalette {
    pub selected: usize,
}

pub struct ThemePicker {
    pub selected: usize,
}

pub const COMMANDS: [(&str, &str); 7] = [
    ("Model picker", "Choose a model for the current provider"),
    (
        "Switch provider",
        "Cycle OpenCode Go, Claude and Antigravity",
    ),
    ("Cycle mode", "Change the provider agent mode"),
    ("Cycle effort", "low, medium, high, xhigh"),
    ("Theme", "Choose the text style that looks best with your terminal"),
    ("Help", "Show commands and shortcuts"),
    ("Quit", "Exit dani"),
];

pub struct SlashCommand {
    pub name: &'static str,
    pub arg: Option<&'static str>,
    pub description: &'static str,
}

pub const SLASH_COMMANDS: [SlashCommand; 9] = [
    SlashCommand { name: "/model", arg: Some("[name]"), description: "Choose a model for the current provider" },
    SlashCommand { name: "/mode", arg: None, description: "Change the provider agent mode" },
    SlashCommand { name: "/effort", arg: Some("[level]"), description: "low, medium, high, xhigh" },
    SlashCommand { name: "/theme", arg: None, description: "Choose the text style" },
    SlashCommand { name: "/clear", arg: None, description: "Clear the messages in this session" },
    SlashCommand { name: "/commands", arg: None, description: "Open the command palette" },
    SlashCommand { name: "/help", arg: None, description: "Show commands and shortcuts" },
    SlashCommand { name: "/quit", arg: None, description: "Exit dani" },
    SlashCommand { name: "/exit", arg: None, description: "Exit dani" },
];

/// Commands matching a typed `/query`: prefix matches first, then substring matches.
pub fn filter_slash(input: &str) -> Vec<&'static SlashCommand> {
    let Some(query) = input.strip_prefix('/') else {
        return Vec::new();
    };
    if query.contains(char::is_whitespace) {
        return Vec::new();
    }
    let query = query.to_lowercase();
    let name = |command: &SlashCommand| command.name[1..].to_string();
    let prefix = SLASH_COMMANDS.iter().filter(|c| name(c).starts_with(&query));
    let inner = SLASH_COMMANDS
        .iter()
        .filter(|c| !name(c).starts_with(&query) && name(c).contains(&query));
    prefix.chain(inner).collect()
}

/// The Claude Code session backing this chat, kept across provider switches.
#[derive(Debug, Clone)]
pub struct ClaudeSession {
    pub id: String,
    /// True once a call succeeded, so later calls use `--resume`.
    pub started: bool,
    /// Number of `chat_history` turns the session already holds.
    pub synced: usize,
}

const EFFORTS: [&str; 4] = ["low", "medium", "high", "xhigh"];

pub struct App {
    pub screen: Screen,
    pub should_quit: bool,
    pub input: String,
    /// Prompts waiting for the current turn to finish, oldest first.
    pub queue: VecDeque<QueuedPrompt>,
    pub input_area: Rect,
    pub slash_selected: usize,
    pub messages: Vec<ChatMessage>,
    pub provider: ProviderId,
    pub model: &'static str,
    pub path: String,
    pub effort: &'static str,
    pub mode_index: [usize; 3],
    pub last_models: [&'static str; 3],
    pub agents: u8,
    pub picker: Option<Picker>,
    pub commands: Option<CommandPalette>,
    pub theme_picker: Option<ThemePicker>,
    pub theme_choice: usize,
    pub auth_status: [AuthStatus; 3],
    pub streaming: bool,
    pub stream_rx: Option<Receiver<LlmEvent>>,
    pub stream_cancel: Option<Arc<AtomicBool>>,
    pub pending_tool: Option<ToolCall>,
    /// Calls from the current reply still waiting their turn, in order.
    tool_queue: VecDeque<tools::Block>,
    pub running_tool: Option<ToolCall>,
    pub tool_rx: Option<Receiver<String>>,
    pub tool_round: u32,
    pub scroll: u16,
    pub tick: u64,
    pub last_key_tick: u64,
    pub context_used_pct: Option<f32>,
    pub context_tokens: Option<u64>,
    /// USD spent in this session, accumulated across turns.
    pub session_cost_usd: f64,
    pub five_hour_used_pct: Option<f32>,
    pub five_hour_resets_at: Option<u64>,
    pub seven_day_used_pct: Option<f32>,
    pub claude_session: Option<ClaudeSession>,
    /// Sent to OpenCode Go with every request of this chat.
    opencode_session: String,
    claude_inflight: bool,
    claude_failed: bool,
}

impl App {
    pub fn new() -> Self {
        let saved = config::load();
        let saved_provider = saved.provider.as_deref().and_then(ProviderId::from_slug);
        let provider = saved_provider.unwrap_or(ProviderId::OpencodeGo);
        let model = saved
            .model
            .as_deref()
            .and_then(|id| catalog::find_model(provider, id))
            .map(|model| model.id)
            .unwrap_or_else(|| catalog::default_model(provider).id);

        let mut last_models = ProviderId::ALL.map(|provider| catalog::default_model(provider).id);
        last_models[provider.index()] = model;

        let theme_choice = saved
            .theme
            .as_deref()
            .and_then(|slug| theme::CLAUDE_THEMES.iter().position(|(id, _)| *id == slug))
            .unwrap_or(1);

        let mut messages = vec![
            ChatMessage {
                role: Role::System,
                text: "Chat is live. Streaming responses come from the selected provider.".into(),
                at: None,
                by: None,
            },
            ChatMessage {
                role: Role::Assistant,
                text: "Type a message. /model chooses a model, Ctrl+O switches provider, Shift+Tab changes mode, Ctrl+P opens commands."
                    .into(),
                at: None,
                by: None,
            },
        ];

        if saved.provider.is_some() && saved_provider.is_none() {
            messages.push(ChatMessage {
                role: Role::System,
                text: "Ignoring unknown provider in config.toml.".into(),
                at: None,
                by: None,
            });
        }

        if saved.model.is_some()
            && catalog::find_model(provider, saved.model.as_deref().unwrap()).is_none()
        {
            messages.push(ChatMessage {
                role: Role::System,
                text: "Ignoring unknown model in config.toml.".into(),
                at: None,
                by: None,
            });
        }

        Self {
            screen: Screen::Splash,
            should_quit: false,
            input: String::new(),
            queue: VecDeque::new(),
            input_area: Rect::default(),
            slash_selected: 0,
            messages,
            provider,
            model,
            path: "~/".to_string(),
            effort: "medium",
            mode_index: [0; 3],
            last_models,
            agents: 0,
            picker: None,
            commands: None,
            theme_picker: None,
            theme_choice,
            auth_status: ProviderId::ALL.map(auth::status),
            streaming: false,
            stream_rx: None,
            stream_cancel: None,
            pending_tool: None,
            tool_queue: VecDeque::new(),
            running_tool: None,
            tool_rx: None,
            tool_round: 0,
            scroll: 0,
            tick: 0,
            last_key_tick: 0,
            context_used_pct: None,
            context_tokens: None,
            session_cost_usd: 0.0,
            five_hour_used_pct: None,
            five_hour_resets_at: None,
            seven_day_used_pct: None,
            claude_session: None,
            opencode_session: new_opencode_session(),
            claude_inflight: false,
            claude_failed: false,
        }
    }

    pub fn apply_cli(&mut self, provider: Option<&str>, model: Option<&str>) -> Result<(), String> {
        let provider = match provider {
            Some(slug) => Some(ProviderId::from_slug(slug).ok_or_else(|| {
                format!("unknown provider '{slug}'. Use one of: opencode-go, claude, antigravity.")
            })?),
            None => None,
        };

        let selected = match (provider, model) {
            (None, None) => return Ok(()),
            (Some(provider), None) => catalog::default_model(provider),
            (Some(provider), Some(id)) => catalog::find_model(provider, id).ok_or_else(|| {
                format!("unknown model '{id}' for provider '{}'.", provider.slug())
            })?,
            (None, Some(id)) => {
                let matches: Vec<_> = catalog::models_matching(id).collect();
                match matches.as_slice() {
                    [] => {
                        return Err(format!("unknown model '{id}'. Use `dani --list-models`."));
                    }
                    [only] => *only,
                    _ => {
                        let providers = matches
                            .iter()
                            .map(|model| model.provider.slug())
                            .collect::<Vec<_>>()
                            .join(", ");
                        return Err(format!(
                            "model '{id}' exists in multiple providers ({providers}); pass --provider."
                        ));
                    }
                }
            }
        };

        self.select_model(selected, false);
        Ok(())
    }

    pub fn spinner(&self) -> &'static str {
        const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        FRAMES[(self.tick as usize / 2) % FRAMES.len()]
    }

    pub fn cursor_visible(&self) -> bool {
        let idle = self.tick.saturating_sub(self.last_key_tick);
        idle < 5 || (self.tick / 5) % 2 == 0
    }

    pub fn mode(&self) -> &'static str {
        let modes = self.provider.modes();
        modes[self.mode_index[self.provider.index()] % modes.len()]
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        self.last_key_tick = self.tick;

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if self.busy() {
                self.interrupt();
            }
            return;
        }

        if self.pending_tool.is_some() {
            self.handle_tool_confirm_key(key);
            return;
        }

        if self.theme_picker.is_some() {
            self.handle_theme_key(key);
            return;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('o') {
            self.switch_provider();
            return;
        }

        if is_provider_switch(&key) {
            self.switch_provider();
            return;
        }

        if self.commands.is_some() {
            self.handle_command_key(key);
            return;
        }

        if self.picker.is_some() {
            self.handle_picker_key(key);
            return;
        }

        if self.screen == Screen::Chat
            && key.code == KeyCode::Char('p')
            && key.modifiers.contains(KeyModifiers::CONTROL)
        {
            self.commands = Some(CommandPalette { selected: 0 });
            return;
        }

        if self.screen == Screen::Chat && is_mode_switch(&key) {
            self.cycle_mode();
            return;
        }

        if self.screen == Screen::Chat && self.handle_slash_key(&key) {
            return;
        }

        match self.screen {
            Screen::Splash => {
                self.screen = Screen::Chat;
            }
            Screen::Chat => match key.code {
                KeyCode::Esc => {
                    if self.busy() {
                        self.interrupt();
                    } else {
                        self.input.clear();
                    }
                }
                KeyCode::Enter if key.modifiers.contains(KeyModifiers::SHIFT) => {
                    self.input.push('\n');
                }
                KeyCode::Char('j') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.input.push('\n');
                }
                KeyCode::Enter => self.submit(),
                KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::ALT) => {
                    self.scroll_up(3)
                }
                KeyCode::Char('s') if key.modifiers.contains(KeyModifiers::ALT) => {
                    self.scroll_down(3)
                }
                KeyCode::PageUp => self.scroll_up(10),
                KeyCode::PageDown => self.scroll_down(10),
                KeyCode::Up => self.scroll_up(1),
                KeyCode::Down => self.scroll_down(1),
                KeyCode::Home => self.scroll = u16::MAX,
                KeyCode::End => self.scroll = 0,
                KeyCode::Backspace => {
                    self.input.pop();
                    self.slash_selected = 0;
                }
                KeyCode::Char(c)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    self.input.push(c);
                    self.slash_selected = 0;
                }
                _ => {}
            },
        }
    }

    /// Slash commands currently suggested for the input, if the popup is open.
    pub fn slash_matches(&self) -> Vec<&'static SlashCommand> {
        if self.screen != Screen::Chat {
            return Vec::new();
        }
        filter_slash(&self.input)
    }

    /// Handles keys while the slash popup is open. Returns true if consumed.
    fn handle_slash_key(&mut self, key: &KeyEvent) -> bool {
        let matches = self.slash_matches();
        if matches.is_empty() || key.modifiers.contains(KeyModifiers::CONTROL) {
            return false;
        }
        let selected = self.slash_selected.min(matches.len() - 1);
        let len = matches.len() as isize;
        match key.code {
            KeyCode::Up => {
                self.slash_selected = (selected as isize - 1).rem_euclid(len) as usize;
            }
            KeyCode::Down => {
                self.slash_selected = (selected as isize + 1).rem_euclid(len) as usize;
            }
            KeyCode::Tab => {
                let command = matches[selected];
                self.input = if command.arg.is_some() {
                    format!("{} ", command.name)
                } else {
                    command.name.to_string()
                };
                self.slash_selected = 0;
            }
            KeyCode::Enter if !key.modifiers.intersects(KeyModifiers::SHIFT | KeyModifiers::ALT) => {
                self.input = matches[selected].name.to_string();
                self.slash_selected = 0;
                self.submit();
            }
            _ => return false,
        }
        true
    }

    fn handle_command_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.commands = None,
            KeyCode::Up | KeyCode::Char('k') => self.move_commands(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_commands(1),
            KeyCode::Enter => self.execute_command(),
            _ => {}
        }
    }

    fn move_commands(&mut self, delta: isize) {
        let Some(commands) = &mut self.commands else {
            return;
        };

        let len = COMMANDS.len() as isize;
        commands.selected = (commands.selected as isize + delta).rem_euclid(len) as usize;
    }

    fn execute_command(&mut self) {
        let Some(commands) = self.commands.take() else {
            return;
        };

        match commands.selected {
            0 => self.open_picker(),
            1 => self.switch_provider(),
            2 => self.cycle_mode(),
            3 => self.cycle_effort(1),
            4 => self.open_theme_picker(),
            5 => self.show_help(),
            6 => self.should_quit = true,
            _ => {}
        }
    }

    fn handle_picker_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.picker = None,
            KeyCode::Up => self.move_picker(-1),
            KeyCode::Down => self.move_picker(1),
            KeyCode::Left => self.cycle_effort(-1),
            KeyCode::Right => self.cycle_effort(1),
            KeyCode::Enter => self.accept_picker(false),
            KeyCode::Backspace => self.picker_backspace(),
            KeyCode::Char('s')
                if self.provider != ProviderId::Antigravity && self.picker_query().is_empty() =>
            {
                self.accept_picker(true);
            }
            KeyCode::Char('k')
                if self.provider != ProviderId::Antigravity && self.picker_query().is_empty() =>
            {
                self.move_picker(-1);
            }
            KeyCode::Char('j')
                if self.provider != ProviderId::Antigravity && self.picker_query().is_empty() =>
            {
                self.move_picker(1);
            }
            KeyCode::Char(c)
                if self.provider != ProviderId::Claude
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.picker_push(c);
            }
            KeyCode::Char(c) if c.is_ascii_digit() => {
                let index = c.to_digit(10).unwrap_or(1) as usize;
                if index > 0 {
                    let models = self.picker_models();
                    if index <= models.len() {
                        if let Some(picker) = &mut self.picker {
                            picker.selected = index - 1;
                        }
                        self.accept_picker(false);
                    }
                }
            }
            _ => {}
        }
    }

    fn picker_query(&self) -> &str {
        self.picker
            .as_ref()
            .map(|picker| picker.query.as_str())
            .unwrap_or("")
    }

    fn picker_models(&self) -> Vec<&'static ModelInfo> {
        catalog::search_models(self.provider, self.picker_query())
    }

    fn picker_push(&mut self, c: char) {
        if let Some(picker) = &mut self.picker {
            picker.query.push(c);
            picker.selected = 0;
        }
    }

    fn picker_backspace(&mut self) {
        if let Some(picker) = &mut self.picker {
            picker.query.pop();
            picker.selected = 0;
        }
    }

    fn move_picker(&mut self, delta: isize) {
        let len = self.picker_models().len();
        if len == 0 {
            return;
        }

        let Some(picker) = &mut self.picker else {
            return;
        };

        picker.selected = (picker.selected as isize + delta).rem_euclid(len as isize) as usize;
    }

    fn open_picker(&mut self) {
        let selected = catalog::models_for(self.provider)
            .position(|model| model.id == self.model)
            .unwrap_or(0);

        self.auth_status = ProviderId::ALL.map(auth::status);
        self.commands = None;
        self.picker = Some(Picker {
            selected,
            query: String::new(),
        });
    }

    fn open_theme_picker(&mut self) {
        self.picker = None;
        self.commands = None;
        self.theme_picker = Some(ThemePicker {
            selected: self.theme_choice,
        });
    }

    fn handle_theme_key(&mut self, key: KeyEvent) {
        let len = theme::CLAUDE_THEMES.len();

        match key.code {
            KeyCode::Esc => self.theme_picker = None,
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(picker) = &mut self.theme_picker {
                    picker.selected = (picker.selected + len - 1) % len;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(picker) = &mut self.theme_picker {
                    picker.selected = (picker.selected + 1) % len;
                }
            }
            KeyCode::Enter => {
                if let Some(picker) = self.theme_picker.take() {
                    self.theme_choice = picker.selected.min(len - 1);
                    self.save_preferences();
                }
            }
            _ => {}
        }
    }

    pub fn theme_slug(&self) -> &'static str {
        theme::CLAUDE_THEMES[self.theme_choice.min(theme::CLAUDE_THEMES.len() - 1)].0
    }

    fn save_preferences(&self) {
        let config = Config {
            provider: Some(self.provider.slug().to_string()),
            model: Some(self.model.to_string()),
            theme: Some(self.theme_slug().to_string()),
        };

        let _ = config::save(&config);
    }

    fn accept_picker(&mut self, session_only: bool) {
        let Some(picker) = self.picker.take() else {
            return;
        };

        let models = catalog::search_models(self.provider, &picker.query);
        if let Some(model) = models.get(picker.selected).copied() {
            self.select_model(model, !session_only);
        }
    }

    fn select_model(&mut self, model: &'static ModelInfo, persist: bool) {
        self.provider = model.provider;
        self.model = model.id;
        self.last_models[model.provider.index()] = model.id;

        if persist {
            let config = Config {
                provider: Some(model.provider.slug().to_string()),
                model: Some(model.id.to_string()),
                theme: Some(self.theme_slug().to_string()),
            };

            let _ = config::save(&config);
        }
    }

    fn switch_provider(&mut self) {
        let next = ProviderId::ALL[(self.provider.index() + 1) % ProviderId::ALL.len()];
        let model_id = self.last_models[next.index()];
        let model =
            catalog::find_model(next, model_id).unwrap_or_else(|| catalog::default_model(next));

        self.picker = None;
        self.commands = None;
        self.select_model(model, true);
    }

    fn cycle_mode(&mut self) {
        let index = self.provider.index();
        let len = self.provider.modes().len();
        self.mode_index[index] = (self.mode_index[index] + 1) % len;
    }

    fn cycle_effort(&mut self, delta: isize) {
        let index = EFFORTS
            .iter()
            .position(|effort| *effort == self.effort)
            .unwrap_or(1) as isize;
        self.effort = EFFORTS[(index + delta).rem_euclid(EFFORTS.len() as isize) as usize];
    }

    fn scroll_up(&mut self, lines: u16) {
        self.scroll = self.scroll.saturating_add(lines);
    }

    fn scroll_down(&mut self, lines: u16) {
        self.scroll = self.scroll.saturating_sub(lines);
    }

    fn submit(&mut self) {
        let text = self.input.trim().to_string();
        if text.is_empty() {
            return;
        }

        self.input.clear();
        self.scroll = 0;

        if text.starts_with('/') {
            self.run_command(&text);
            return;
        }

        if self.busy() || !self.queue.is_empty() {
            self.queue.push_back(QueuedPrompt {
                text,
                at: timestamp(),
            });
            return;
        }

        self.send_prompt(text, timestamp());
    }

    /// Sends the oldest queued prompt once the current turn is over.
    pub fn poll_queue(&mut self) {
        if self.busy() || self.pending_tool.is_some() {
            return;
        }
        if let Some(prompt) = self.queue.pop_front() {
            self.scroll = 0;
            self.send_prompt(prompt.text, prompt.at);
        }
    }

    fn send_prompt(&mut self, text: String, at: String) {
        self.messages.push(ChatMessage {
            role: Role::User,
            text,
            at: Some(at),
            by: None,
        });

        self.tool_round = 0;
        self.pending_tool = None;
        self.tool_queue.clear();
        self.send_request();
    }

    fn send_request(&mut self) {
        let messages = self.chat_history();
        let claude = if self.provider == ProviderId::Claude {
            let session = self.claude_session.get_or_insert_with(|| ClaudeSession {
                id: llm::new_session_id(),
                started: false,
                synced: 0,
            });
            self.claude_inflight = true;
            self.claude_failed = false;
            Some(ClaudeResume {
                id: session.id.clone(),
                resume: session.started,
                skip: session.synced.min(messages.len()),
            })
        } else {
            None
        };
        let request = ChatRequest {
            provider: self.provider,
            model: self.model.to_string(),
            effort: self.effort.to_string(),
            system: self.system_prompt(),
            messages,
            session: self.opencode_session.clone(),
            claude,
        };

        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        self.stream_rx = Some(rx);
        self.stream_cancel = Some(cancel);
        self.streaming = true;
        self.messages.push(ChatMessage {
            role: Role::Assistant,
            text: String::new(),
            at: None,
            by: Some(format!("{} ({})", self.provider.label(), self.model)),
        });

        thread::spawn(move || llm::run(request, tx, worker_cancel));
    }

    /// True while a response is streaming or a tool is executing.
    pub fn busy(&self) -> bool {
        self.streaming || self.running_tool.is_some()
    }

    fn interrupt(&mut self) {
        if self.running_tool.take().is_some() {
            // The worker thread finishes on its own; its result is dropped.
            self.tool_rx = None;
            self.tool_queue.clear();
            self.push_tool_result("Interrupted.".to_string());
            return;
        }

        if let Some(cancel) = self.stream_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.stream_rx = None;
        self.streaming = false;
        if std::mem::take(&mut self.claude_inflight) {
            self.claude_session = None;
        }

        if let Some(message) = self
            .messages
            .iter_mut()
            .rev()
            .find(|message| message.role == Role::Assistant)
        {
            if message.text.is_empty() {
                message.text = "Interrupted.".to_string();
            } else {
                message.text.push_str("\n\nInterrupted.");
            }
            message.at.get_or_insert_with(timestamp);
        }
    }

    fn handle_tool_confirm_key(&mut self, key: KeyEvent) {
        match key.code {
            // Modified Enter means "newline" or "queue", never "approve".
            KeyCode::Enter if !key.modifiers.is_empty() => {}
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                if let Some(call) = self.pending_tool.take() {
                    self.run_tool(call);
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                if let Some(call) = self.pending_tool.take() {
                    self.push_tool_result(format!("User denied {}.", call.name()));
                    self.advance_tools();
                }
            }
            _ => {}
        }
    }

    fn run_tool(&mut self, call: ToolCall) {
        let (tx, rx) = channel();
        let worker_call = call.clone();
        self.running_tool = Some(call);
        self.tool_rx = Some(rx);
        self.scroll = 0;

        thread::spawn(move || {
            let _ = tx.send(tools::execute(&worker_call));
        });
    }

    pub fn poll_tool(&mut self) {
        let Some(rx) = &self.tool_rx else {
            return;
        };

        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => "Tool stopped unexpectedly.".to_string(),
        };

        self.tool_rx = None;
        self.running_tool = None;
        self.push_tool_result(result);
        self.advance_tools();
    }

    fn push_tool_result(&mut self, text: String) {
        self.messages.push(ChatMessage {
            role: Role::Tool,
            text,
            at: Some(timestamp()),
            by: None,
        });
    }

    fn continue_after_tool(&mut self) {
        if self.tool_round >= 24 {
            self.system("Stopped after too many tool steps.".to_string());
            return;
        }

        self.tool_round += 1;
        self.scroll = 0;
        self.send_request();
    }

    fn finish_response(&mut self) {
        self.finish_assistant();

        let Some(index) = self
            .messages
            .iter()
            .rposition(|message| message.role == Role::Assistant)
        else {
            return;
        };

        let text = self.messages[index].text.clone();
        let Some(parsed) = tools::parse(&text) else {
            if tools::call_marker(&text).is_some() {
                self.push_tool_result(
                    "Could not read that tool call (bad name or arguments). Try again.".to_string(),
                );
                self.continue_after_tool();
            }
            return;
        };

        self.tool_queue = parsed.calls.into();
        self.advance_tools();
    }

    /// Works through the queued calls until one has to run or be approved;
    /// once none are left, the results go back to the model together.
    fn advance_tools(&mut self) {
        while let Some(block) = self.tool_queue.pop_front() {
            let Some(call) = block.call else {
                self.push_tool_result(
                    "Could not read that tool call (bad name or arguments). Try again.".to_string(),
                );
                continue;
            };
            match tools::decision(self.mode(), &call) {
                tools::ToolDecision::Allow => return self.run_tool(call),
                tools::ToolDecision::Confirm => {
                    self.pending_tool = Some(call);
                    return;
                }
                tools::ToolDecision::Block => {
                    let name = call.name();
                    self.push_tool_result(format!("Tool {name} blocked by {} mode.", self.mode()));
                }
            }
        }
        self.continue_after_tool();
    }

    pub fn poll_llm(&mut self) {
        let Some(rx) = self.stream_rx.take() else {
            return;
        };

        let mut keep = true;
        loop {
            match rx.try_recv() {
                Ok(LlmEvent::Delta(text)) => self.append_assistant(&text),
                Ok(LlmEvent::ToolCall { name, arguments }) => {
                    let args = serde_json::from_str(&arguments)
                        .unwrap_or_else(|_| serde_json::json!({}));
                    let block = tools::canonical_block(&name, &args);
                    self.append_assistant(&format!("\n{block}"));
                }
                Ok(LlmEvent::Usage(usage)) => {
                    if let Some(value) = usage.context_used_pct {
                        self.context_used_pct = Some(value);
                    }
                    if let Some(value) = usage.context_tokens {
                        self.context_tokens = Some(value);
                    }
                    if let Some(value) = usage.cost_usd {
                        self.session_cost_usd += value;
                    }
                    if let Some(value) = usage.five_hour_used_pct {
                        self.five_hour_used_pct = Some(value);
                    }
                    if let Some(value) = usage.five_hour_resets_at {
                        self.five_hour_resets_at = Some(value);
                    }
                    if let Some(value) = usage.seven_day_used_pct {
                        self.seven_day_used_pct = Some(value);
                    }
                }
                Ok(LlmEvent::Error(err)) => {
                    self.claude_failed = true;
                    self.set_assistant_error(&err);
                }
                Ok(LlmEvent::Done) => {
                    keep = false;
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    keep = false;
                    break;
                }
            }
        }

        if keep {
            self.stream_rx = Some(rx);
        } else {
            self.streaming = false;
            self.stream_cancel = None;
            self.settle_claude_session();
            self.finish_response();
        }
    }

    /// Records what the Claude session now holds after a Claude request ends.
    /// A failed call may leave the session half-written, so it is dropped and
    /// the next Claude call starts a fresh one from the full history.
    fn settle_claude_session(&mut self) {
        if !std::mem::take(&mut self.claude_inflight) {
            return;
        }
        if self.claude_failed {
            self.claude_session = None;
            return;
        }
        let synced = self.chat_history().len();
        if let Some(session) = &mut self.claude_session {
            session.started = true;
            session.synced = synced;
        }
    }

    fn chat_history(&self) -> Vec<ChatTurn> {
        let mut turns = Vec::new();
        // Calls of the latest reply that have no result yet, with the model
        // that made each call.
        let mut open: VecDeque<(String, Option<String>)> = VecDeque::new();

        for (index, message) in self.messages.iter().enumerate() {
            match message.role {
                Role::User => {
                    close_calls(&mut turns, &mut open);
                    turns.push(ChatTurn {
                        role: TurnRole::User,
                        text: message.text.clone(),
                        native: None,
                        tool_call_id: None,
                        at: message.at.clone(),
                        by: None,
                    });
                }
                Role::Assistant if !message.text.is_empty() => {
                    close_calls(&mut turns, &mut open);
                    let native = tools::parse(&message.text).map(|parsed| NativeReply {
                        prose: parsed.text,
                        calls: parsed
                            .calls
                            .into_iter()
                            .enumerate()
                            .map(|(nth, block)| NativeCall {
                                id: format!("call_{index}_{nth}"),
                                name: block.name,
                                arguments: block.args.to_string(),
                            })
                            .collect(),
                    });
                    if let Some(reply) = &native {
                        open.extend(
                            reply
                                .calls
                                .iter()
                                .map(|call| (call.id.clone(), message.by.clone())),
                        );
                    }
                    turns.push(ChatTurn {
                        role: TurnRole::Assistant,
                        text: message.text.clone(),
                        native,
                        tool_call_id: None,
                        at: message.at.clone(),
                        by: message.by.clone(),
                    });
                }
                Role::Tool => {
                    let (id, by) = open
                        .pop_front()
                        .map_or((None, None), |(id, by)| (Some(id), by));
                    turns.push(tool_turn(
                        &message.text,
                        id,
                        by,
                        message.at.clone(),
                    ));
                }
                _ => {}
            }
        }

        turns
    }

    fn system_prompt(&self) -> String {
        let intro = format!(
            "You are dani, a concise coding assistant running in a terminal.\n\
             Working directory: {}\n\
             Provider: {} ({})\n\
             You can use tools to inspect and modify this computer.\n",
            self.path,
            self.provider.label(),
            self.model,
        );
        let context = format!(
            "This is a multi-provider harness: the conversation can mix replies from \
             different models and providers (OpenCode Go, Claude, Antigravity), and you \
             may be answering a conversation another model started or continued.\n\
             Every message sent to you carries an internal tag in square brackets. User \
             turns are tagged with the local time the human typed them; assistant turns \
             with the provider/model that generated them and the time its reply finished; \
             tool results with the model that requested the call and when it returned. \
             Use these tags for provenance and timing, but never repeat or mention them \
             to the user unless the user explicitly asks.\n\
             Current local time: {}.\n",
            timestamp()
        );
        let outro = format!(
            "Stay strictly within the user's request: do exactly what was asked and \
             nothing more. Do not run builds, tests or commands, or reformat code, \
             unless asked to.\n\
             Current permission mode is {}. Respect it and keep answers brief.",
            self.mode()
        );

        // OpenCode Go gets native function calling (see llm::opencode_go), so
        // the model needs no home-made protocol. The CLI providers do.
        if self.provider == ProviderId::OpencodeGo {
            return format!(
                "{intro}{context}Call independent tools together, such as several file reads. \
                 Wait for the result when a call depends on it.\n{outro}"
            );
        }

        format!(
            "{intro}{context}\
             To call tools, end your reply with one block per call and nothing after them. \
             Put independent calls together, such as several file reads, and wait for \
             the results when a call depends on them. Each block looks like this:\n\
             <tool_call>\n\
             {{\"name\": \"bash\", \"arguments\": {{\"command\": \"ls -la\"}}}}\n\
             </tool_call>\n\
             Available tools:\n\
             - bash: {{\"command\": string}} run a shell command\n\
             - read_file: {{\"path\": string}} read a file\n\
             - write_file: {{\"path\": string, \"content\": string}} write a file\n\
             - edit_file: {{\"path\": string, \"old_string\": string, \"new_string\": string, \"replace_all\": bool}} replace text in a file (old_string must be unique unless replace_all is true)\n\
             - search_web: {{\"query\": string, \"num_results\": number}} search the web with Exa (works without a key)\n\
             - fetch_web: {{\"url\": string}} fetch a web page and return it as markdown\n\
             - glob: {{\"pattern\": string, \"path\": string?}} list files matching a glob like **/*.rs, newest first (respects .gitignore)\n\
             - grep: {{\"pattern\": string, \"path\": string?, \"glob\": string?, \"ignore_case\": bool?}} regex search of file contents, returns path:line: text (respects .gitignore)\n\
             After your tools run you receive one \"Tool result:\" message per call, \
             in order, and should continue.\n{outro}"
        )
    }

    fn append_assistant(&mut self, text: &str) {
        if let Some(message) = self
            .messages
            .iter_mut()
            .rev()
            .find(|message| message.role == Role::Assistant)
        {
            message.text.push_str(text);
        }
    }

    fn set_assistant_error(&mut self, error: &str) {
        if let Some(message) = self
            .messages
            .iter_mut()
            .rev()
            .find(|message| message.role == Role::Assistant)
        {
            if message.text.is_empty() {
                message.text = format!("Error: {error}");
            } else {
                message.text.push_str(&format!("\n\nError: {error}"));
            }
        }
    }

    fn finish_assistant(&mut self) {
        if let Some(message) = self
            .messages
            .iter_mut()
            .rev()
            .find(|message| message.role == Role::Assistant)
        {
            message.at.get_or_insert_with(timestamp);
            if message.text.is_empty() {
                message.text = "No response text was returned.".to_string();
            }
        }
    }

    fn run_command(&mut self, text: &str) {
        let mut parts = text.split_whitespace();
        let command = parts.next().unwrap_or("");
        let argument = parts.next();

        match command {
            "/model" | "/models" => self.command_model(argument),
            "/mode" => self.cycle_mode(),
            "/effort" => self.command_effort(argument),
            "/theme" | "/themes" => self.open_theme_picker(),
            "/clear" => self.clear_session(),
            "/commands" => self.commands = Some(CommandPalette { selected: 0 }),
            "/help" => self.show_help(),
            "/quit" | "/exit" => self.should_quit = true,
            other => self.system(format!("Unknown command {other}. Try /help.")),
        }
    }

    fn command_model(&mut self, argument: Option<&str>) {
        let Some(target) = argument else {
            self.open_picker();
            return;
        };

        let result = if let Some((provider, model)) = target.split_once('/') {
            match ProviderId::from_slug(provider) {
                Some(provider) => catalog::find_model(provider, model).ok_or_else(|| {
                    format!(
                        "unknown model '{model}' for provider '{}'.",
                        provider.slug()
                    )
                }),
                None => Err(format!("unknown provider '{provider}'.")),
            }
        } else {
            let matches: Vec<_> = catalog::models_matching(target).collect();
            match matches.as_slice() {
                [only] => Ok(*only),
                [] => Err(format!("unknown model '{target}'.")),
                _ => Err(format!(
                    "model '{target}' exists in multiple providers; use provider/model."
                )),
            }
        };

        match result {
            Ok(model) => self.select_model(model, true),
            Err(err) => self.system(err),
        }
    }

    fn command_effort(&mut self, argument: Option<&str>) {
        let Some(value) = argument else {
            self.cycle_effort(1);
            self.system(format!("Effort set to {}.", self.effort));
            return;
        };

        if let Some(effort) = EFFORTS.iter().find(|effort| **effort == value) {
            self.effort = *effort;
            self.system(format!("Effort set to {}.", self.effort));
        } else {
            self.system(format!(
                "Unknown effort '{value}'. Use low, medium, high or xhigh."
            ));
        }
    }

    /// Drops every message in the current session, stopping any work in flight.
    fn clear_session(&mut self) {
        if let Some(cancel) = self.stream_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.stream_rx = None;
        self.streaming = false;
        self.tool_rx = None;
        self.running_tool = None;
        self.pending_tool = None;
        self.tool_queue.clear();
        self.tool_round = 0;
        self.claude_inflight = false;
        self.claude_session = None;
        self.opencode_session = new_opencode_session();
        self.messages.clear();
        self.queue.clear();
        self.scroll = 0;
        self.context_used_pct = None;
        self.context_tokens = None;
        self.session_cost_usd = 0.0;
    }

    fn show_help(&mut self) {
        self.system(
            "Commands: /model, /mode, /effort, /theme, /clear, /commands, /help, /quit, /exit. Keys: Alt+Enter queue, Shift+Enter newline, Ctrl+O provider, Shift+Tab mode, Ctrl+P commands."
                .to_string(),
        );
    }

    fn system(&mut self, text: String) {
        self.messages.push(ChatMessage {
            role: Role::System,
            text,
            at: None,
            by: None,
        });
    }
}

fn tool_turn(
    result: &str,
    id: Option<String>,
    by: Option<String>,
    at: Option<String>,
) -> ChatTurn {
    ChatTurn {
        role: TurnRole::User,
        text: format!("Tool result:\n{result}"),
        native: None,
        tool_call_id: id,
        at,
        by,
    }
}

/// Native function calling rejects a history with unanswered calls, which an
/// interrupted reply or batch leaves behind.
fn close_calls(
    turns: &mut Vec<ChatTurn>,
    open: &mut VecDeque<(String, Option<String>)>,
) {
    while let Some((id, by)) = open.pop_front() {
        turns.push(tool_turn("Not run.", Some(id), by, None));
    }
}

fn new_opencode_session() -> String {
    format!("dani-{}", llm::new_session_id())
}

fn is_provider_switch(key: &KeyEvent) -> bool {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    ctrl && matches!(key.code, KeyCode::BackTab | KeyCode::Tab)
}

fn is_mode_switch(key: &KeyEvent) -> bool {
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        return false;
    }

    key.code == KeyCode::BackTab
        || (key.code == KeyCode::Tab && key.modifiers.contains(KeyModifiers::SHIFT))
}

#[cfg(test)]
mod slash_tests {
    use super::filter_slash;

    fn names(input: &str) -> Vec<&'static str> {
        filter_slash(input).iter().map(|c| c.name).collect()
    }

    #[test]
    fn slash_alone_lists_everything() {
        assert_eq!(names("/").len(), 9);
    }

    #[test]
    fn filters_by_prefix_then_substring() {
        assert_eq!(names("/mo"), vec!["/model", "/mode"]);
        assert_eq!(names("/e")[0], "/effort");
        assert_eq!(names("/lp"), vec!["/help"]);
    }

    #[test]
    fn closes_with_argument_or_plain_text() {
        assert!(names("/model gpt").is_empty());
        assert!(names("hello").is_empty());
        assert!(names("/zzz").is_empty());
    }
}

#[cfg(test)]
mod tool_batch_tests {
    use super::*;

    fn app_with_reply(text: &str) -> App {
        let mut app = App::new();
        app.messages.clear();
        app.provider = ProviderId::Claude;
        let manual = app.provider.modes().iter().position(|mode| *mode == "manual");
        app.mode_index[app.provider.index()] = manual.unwrap();
        app.messages.push(ChatMessage {
            role: Role::Assistant,
            text: text.to_string(),
            at: None,
            by: Some("Claude (claude-sonnet-5-5)".to_string()),
        });
        app
    }

    fn two_commands() -> String {
        ["one", "two"]
            .map(|command| tools::canonical_block("bash", &serde_json::json!({"command": command})))
            .join("\n")
    }

    #[test]
    fn each_call_in_a_reply_is_approved_in_turn() {
        let mut app = app_with_reply(&two_commands());
        app.finish_response();
        assert_eq!(app.pending_tool.as_ref().unwrap().summary(), "bash: one");

        app.handle_tool_confirm_key(KeyEvent::from(KeyCode::Char('n')));
        assert_eq!(app.pending_tool.as_ref().unwrap().summary(), "bash: two");
        // Nothing goes back to the model until the whole batch is done.
        assert!(!app.streaming);
    }

    #[test]
    fn history_answers_every_call_even_after_an_interrupt() {
        let mut app = app_with_reply(&two_commands());
        app.push_tool_result("first".to_string());
        app.messages.push(ChatMessage {
            role: Role::User,
            text: "stop".to_string(),
            at: Some(timestamp()),
            by: None,
        });

        let turns = app.chat_history();
        let calls = &turns[0].native.as_ref().unwrap().calls;
        assert_eq!(turns[1].tool_call_id.as_ref(), Some(&calls[0].id));
        assert_eq!(turns[2].tool_call_id.as_ref(), Some(&calls[1].id));
        assert!(turns[2].text.ends_with("Not run."));
        assert_eq!(turns[3].text, "stop");
    }
}
