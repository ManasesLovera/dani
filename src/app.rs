use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use jiff::ZonedDateTime;
use ratatui::layout::Rect;

use crate::auth::{self, AuthStatus};
use crate::catalog::{self, ModelInfo, ProviderId};
use crate::config::{self, Config};
use crate::images::{self, ClipboardContent, ImageAttachment};
use crate::input::{InputEvent, MouseInput, MouseKind};
use crate::llm::{
    self, ChatRequest, ChatTurn, ClaudeResume, LlmEvent, NativeCall, NativeReply, TurnRole,
};
use crate::question::{self, Outcome};
use crate::selection::{self, Pos, Region, Selection, Unit};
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
    /// Images attached to this user message.
    pub images: Vec<ImageAttachment>,
    /// Streamed reasoning/thinking text from models that expose it.
    pub reasoning: String,
    /// Tool calls that arrived through native function calling, kept apart
    /// from `text` so prose that mentions a call block cannot hide them.
    pub calls: Vec<tools::Block>,
    /// The provider has native function calling.
    pub native: bool,
    /// Why the provider stopped the reply, when it reports a reason.
    pub finish_reason: Option<String>,
    /// Internal-only: when the human typed this message, or when an assistant
    /// reply finished generating. Never shown in the transcript.
    pub at: Option<String>,
    /// Internal-only: provider/model that authored an assistant turn. Never
    /// shown in the transcript.
    pub by: Option<String>,
}

impl ChatMessage {
    /// The reply split into prose and tool calls, or None without any call.
    pub fn parsed(&self) -> Option<tools::ParsedReply> {
        if self.calls.is_empty() {
            return tools::parse(&self.text);
        }
        Some(tools::ParsedReply {
            text: self.text.clone(),
            calls: self.calls.clone(),
        })
    }

    /// Where an unfinished or malformed call block starts. With native calling
    /// a bare `<tool_call>` is just prose; only leaked DSML markup counts.
    pub fn broken_call(&self) -> Option<usize> {
        if self.native && !tools::has_dsml_marker(&self.text) {
            return None;
        }
        tools::call_marker(&self.text)
    }
}

/// A prompt typed before the current turn finished, with the time it was typed.
pub struct QueuedPrompt {
    pub text: String,
    pub images: Vec<ImageAttachment>,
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

pub const SLASH_COMMANDS: [SlashCommand; 10] = [
    SlashCommand { name: "/attach", arg: Some("<path>"), description: "Attach an image file to the next message" },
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
    /// USD the CLI last reported for the whole session.
    pub cost_usd: f64,
}

/// Opening messages; the Claude view shows its own header instead.
pub const INTRO_STATUS: &str =
    "Chat is live. Streaming responses come from the selected provider.";
pub const INTRO_HELP: &str = "Type a message. Ctrl+V or drop an image to attach, /model chooses a model, Ctrl+O switches provider, Shift+Tab changes mode, Ctrl+P opens commands.";

const EFFORTS: [&str; 4] = ["low", "medium", "high", "xhigh"];

pub struct App {
    pub screen: Screen,
    pub should_quit: bool,
    pub input: String,
    /// Images staged on the current draft prompt.
    pub attachments: Vec<ImageAttachment>,
    next_image_id: usize,
    /// Brief transient notice shown above the input (e.g. clipboard feedback).
    notice: Option<(String, Instant)>,
    /// Text being selected with the mouse, or still highlighted after a copy.
    pub selection: Option<Selection>,
    /// Selected text the last draw read, ready for the clipboard.
    pub copied: Option<String>,
    copy_notice: Option<(String, Instant)>,
    /// Screen row for the copy notice.
    pub notice_row: u16,
    /// Time, cell and count of the last click, to spot double clicks.
    last_click: Option<(Instant, (u16, u16), u8)>,
    pub transcript_area: Rect,
    /// Transcript row on the first line of `transcript_area`.
    pub transcript_top: usize,
    pub screen_area: Rect,
    /// The popup or sheet drawn over the chat; empty without one.
    pub overlay: Cell<Rect>,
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
    /// The Claude approval sheet has "No" highlighted instead of "Yes".
    pub deny_selected: bool,
    /// Questions from the model that the user is answering.
    pub question: Option<question::Prompt>,
    /// When the current turn's prompt was sent.
    pub turn_started: Option<Instant>,
    /// Tokens generated this turn, as reported by the provider.
    turn_tokens: u64,
    /// The provider already reported the tokens of the current reply.
    reply_counted: bool,
    /// Calls from the current reply still waiting their turn, in order.
    tool_queue: VecDeque<tools::Block>,
    pub running_tool: Option<ToolCall>,
    pub tool_rx: Option<Receiver<String>>,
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
    usage_rx: Option<Receiver<llm::UsageUpdate>>,
    next_usage_refresh: Option<Instant>,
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
                text: INTRO_STATUS.into(),
                images: Vec::new(),
                reasoning: String::new(),
                calls: Vec::new(),
                native: false,
                finish_reason: None,
                at: None,
                by: None,
            },
            ChatMessage {
                role: Role::Assistant,
                text: INTRO_HELP.into(),
                images: Vec::new(),
                reasoning: String::new(),
                calls: Vec::new(),
                native: false,
                finish_reason: None,
                at: None,
                by: None,
            },
        ];

        if saved.provider.is_some() && saved_provider.is_none() {
            messages.push(ChatMessage {
                role: Role::System,
                text: "Ignoring unknown provider in config.toml.".into(),
                images: Vec::new(),
                reasoning: String::new(),
                calls: Vec::new(),
                native: false,
                finish_reason: None,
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
                images: Vec::new(),
                reasoning: String::new(),
                calls: Vec::new(),
                native: false,
                finish_reason: None,
                at: None,
                by: None,
            });
        }

        Self {
            screen: Screen::Splash,
            should_quit: false,
            input: String::new(),
            attachments: Vec::new(),
            next_image_id: 1,
            notice: None,
            selection: None,
            copied: None,
            copy_notice: None,
            notice_row: 0,
            last_click: None,
            transcript_area: Rect::default(),
            transcript_top: 0,
            screen_area: Rect::default(),
            overlay: Cell::default(),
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
            deny_selected: false,
            question: None,
            turn_started: None,
            turn_tokens: 0,
            reply_counted: false,
            tool_queue: VecDeque::new(),
            running_tool: None,
            tool_rx: None,
            scroll: 0,
            tick: 0,
            last_key_tick: 0,
            context_used_pct: None,
            context_tokens: None,
            session_cost_usd: 0.0,
            five_hour_used_pct: None,
            five_hour_resets_at: None,
            seven_day_used_pct: None,
            usage_rx: None,
            next_usage_refresh: None,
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

    /// Tokens generated this turn; the reply still streaming is estimated.
    pub fn output_tokens(&self) -> u64 {
        let live = self
            .messages
            .last()
            .filter(|_| self.streaming && !self.reply_counted)
            .map_or(0, |message| message.text.len() as u64 / 4);
        self.turn_tokens + live
    }

    pub fn cursor_visible(&self) -> bool {
        let idle = self.tick.saturating_sub(self.last_key_tick);
        idle < 5 || (self.tick / 5) % 2 == 0
    }

    pub fn mode(&self) -> &'static str {
        let modes = self.provider.modes();
        modes[self.mode_index[self.provider.index()] % modes.len()]
    }

    pub fn active_notice(&self) -> Option<&str> {
        let (text, expires) = self.notice.as_ref()?;
        (Instant::now() < *expires).then_some(text.as_str())
    }

    fn set_notice(&mut self, text: String) {
        self.notice = Some((text, Instant::now() + Duration::from_secs(4)));
    }

    pub fn handle_input(&mut self, event: InputEvent) {
        match event {
            InputEvent::Key(key) => {
                if !is_scroll(&key) {
                    self.selection = None;
                }
                self.handle_key(key);
            }
            InputEvent::Paste(text) => {
                self.selection = None;
                self.handle_paste(text);
            }
            InputEvent::Mouse(mouse) => self.handle_mouse(mouse),
        }
    }

    fn handle_mouse(&mut self, mouse: MouseInput) {
        if self.screen == Screen::Splash {
            return;
        }
        let at = (mouse.x, mouse.y);
        match mouse.kind {
            MouseKind::Down => {
                let now = Instant::now();
                let count = match self.last_click {
                    Some((when, cell, count))
                        if cell == at && now - when < Duration::from_millis(500) =>
                    {
                        (count + 1).min(3)
                    }
                    _ => 1,
                };
                self.last_click = Some((now, at, count));
                // OpenCode only selects by dragging.
                let unit = match count {
                    _ if self.provider == ProviderId::OpencodeGo => Unit::Char,
                    1 => Unit::Char,
                    2 => Unit::Word,
                    _ => Unit::Line,
                };
                let region = self.region_at(at);
                let pos = self.position(region, at);
                self.selection =
                    Some(Selection::new(region, pos, unit, at, self.transcript_area.width));
            }
            MouseKind::Drag | MouseKind::Up => {
                let Some((region, dragging)) =
                    self.selection.as_ref().map(|held| (held.region, held.dragging))
                else {
                    return;
                };
                if !dragging {
                    return;
                }
                let focus = self.position(region, at);
                if let Some(held) = &mut self.selection {
                    held.pointer = at;
                    held.focus = focus;
                    if mouse.kind == MouseKind::Up {
                        held.dragging = false;
                        held.copy = held.visible();
                    }
                }
                self.selection = self.selection.take().filter(|held| held.dragging || held.copy);
            }
        }
    }

    /// The part of the screen a selection starting at this cell stays in.
    fn region_at(&self, (x, y): (u16, u16)) -> Region {
        let over = |area: Rect| area.contains((x, y).into());
        let overlay = self.overlay.get();
        let below = self.transcript_area.bottom();
        if over(overlay) {
            Region::Screen(overlay)
        } else if over(self.transcript_area) {
            Region::Transcript
        } else if self.question.is_none() && over(self.input_area) {
            Region::Screen(self.input_area)
        } else {
            let screen = self.screen_area;
            Region::Screen(Rect::new(
                screen.x,
                below,
                screen.width,
                screen.bottom().saturating_sub(below),
            ))
        }
    }

    /// The nearest position to a screen cell within `region`.
    pub fn position(&self, region: Region, (x, y): (u16, u16)) -> Pos {
        let area = match region {
            Region::Transcript => self.transcript_area,
            Region::Screen(area) => area,
        };
        let col = x.clamp(area.x, area.right().saturating_sub(1).max(area.x)) - area.x;
        let row = y.clamp(area.y, area.bottom().saturating_sub(1).max(area.y));
        let row = match region {
            Region::Transcript => self.transcript_top + (row - area.y) as usize,
            Region::Screen(_) => row as usize,
        };
        Pos { row, col }
    }

    /// Scrolls while a drag is held at the edge of the transcript.
    pub fn drag_scroll(&mut self) {
        let Some(held) = &self.selection else {
            return;
        };
        if !held.dragging || held.region != Region::Transcript || held.anchor.row == held.focus.row {
            return;
        }
        let y = held.pointer.1;
        if y <= self.transcript_area.y {
            self.scroll_up(1);
        } else if y >= self.transcript_area.bottom() {
            self.scroll_down(1);
        }
    }

    /// Copies what the last draw read. Returns true if there was anything.
    pub fn copy_selection(&mut self) -> bool {
        let Some(text) = self.copied.take() else {
            return false;
        };
        let confirmed = selection::copy_to_clipboard(&text);
        self.copy_done(&text, confirmed);
        true
    }

    /// Reports a copy the way each harness does.
    pub fn copy_done(&mut self, text: &str, confirmed: bool) {
        let count = text.chars().count();
        let plural = if count == 1 { "" } else { "s" };
        let opencode = self.provider == ProviderId::OpencodeGo;
        let notice = match (opencode, confirmed) {
            (true, true) => "Copied to clipboard".to_string(),
            (true, false) => "Sent to the terminal's clipboard".to_string(),
            (false, true) => format!("copied {count} char{plural} to clipboard"),
            (false, false) => format!("sent {count} char{plural} to the terminal's clipboard"),
        };
        self.copy_notice = Some((notice, Instant::now() + Duration::from_secs(5)));
        // OpenCode drops the highlight; Claude Code keeps it until a key press.
        if opencode {
            self.selection = None;
        }
    }

    pub fn active_copy_notice(&self) -> Option<&str> {
        let (text, expires) = self.copy_notice.as_ref()?;
        (Instant::now() < *expires).then_some(text.as_str())
    }

    pub fn handle_paste(&mut self, raw: String) {
        self.last_key_tick = self.tick;

        if let Some(prompt) = &mut self.question {
            prompt.paste(&raw, self.provider);
            return;
        }

        if self.pending_tool.is_some()
            || self.theme_picker.is_some()
            || self.commands.is_some()
        {
            return;
        }

        if let Some(picker) = &mut self.picker {
            if self.provider != ProviderId::Claude {
                let cleaned = raw.replace(['\r', '\n'], " ");
                picker.query.push_str(cleaned.trim());
                picker.selected = 0;
            }
            return;
        }

        if self.screen == Screen::Splash {
            self.screen = Screen::Chat;
        }

        if raw.is_empty() {
            // Some terminals emit an empty bracketed paste when the clipboard
            // holds only an image; fall back to reading the system clipboard.
            self.paste_from_clipboard();
            return;
        }

        if let Some(paths) = images::parse_pasted_image_paths(&raw) {
            self.attach_paths(&paths);
            return;
        }

        let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
        self.input.push_str(&normalized);
        self.slash_selected = 0;
    }

    fn paste_from_clipboard(&mut self) {
        match images::read_clipboard(&mut self.next_image_id) {
            Ok(ClipboardContent::Images(imgs)) => {
                let count = imgs.len();
                let first_badge = imgs.first().map(ImageAttachment::badge);
                self.attachments.extend(imgs);
                if count == 1
                    && let Some(badge) = first_badge
                {
                    self.set_notice(format!("Attached {badge}"));
                } else {
                    self.set_notice(format!("Attached {count} images"));
                }
            }
            Ok(ClipboardContent::Text(text)) => {
                let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
                self.input.push_str(&normalized);
                self.slash_selected = 0;
            }
            Ok(ClipboardContent::Empty) => {
                self.set_notice("Clipboard has no image or text.".to_string());
            }
            Err(err) => {
                self.set_notice(format!("Paste failed: {err}"));
            }
        }
    }

    fn attach_paths(&mut self, paths: &[std::path::PathBuf]) {
        match images::load_many(paths, &mut self.next_image_id) {
            Ok(imgs) => {
                let count = imgs.len();
                let first_badge = imgs.first().map(ImageAttachment::badge);
                self.attachments.extend(imgs);
                if count == 1
                    && let Some(badge) = first_badge
                {
                    self.set_notice(format!("Attached {badge}"));
                } else {
                    self.set_notice(format!("Attached {count} images"));
                }
            }
            Err(err) => {
                self.set_notice(format!("Could not attach image: {err}"));
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        self.last_key_tick = self.tick;

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if self.busy() {
                self.interrupt();
            } else if self.question.is_some() {
                self.close_question(Outcome::Cancel);
            }
            return;
        }

        if self.question.is_some() {
            self.handle_question_key(key);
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
                        for img in self.attachments.drain(..) {
                            img.cleanup();
                        }
                        self.notice = None;
                    }
                }
                KeyCode::Char('v' | 'V')
                    if key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    self.paste_from_clipboard();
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
                    if self.input.pop().is_none()
                        && let Some(removed) = self.attachments.pop()
                    {
                        let badge = removed.badge();
                        removed.cleanup();
                        self.set_notice(format!("Removed {badge}"));
                    }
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
        if model.provider == ProviderId::Claude {
            self.next_usage_refresh = None;
        }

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
        if let Some(prompt) = &mut self.question {
            prompt.restyle(self.provider);
        }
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
        if text.is_empty() && self.attachments.is_empty() {
            return;
        }

        self.input.clear();
        self.scroll = 0;

        if text.starts_with('/') {
            self.run_command(&text);
            return;
        }

        let images = std::mem::take(&mut self.attachments);
        self.notice = None;

        if self.busy() || !self.queue.is_empty() {
            self.queue.push_back(QueuedPrompt {
                text,
                images,
                at: timestamp(),
            });
            return;
        }

        self.send_prompt(text, images, timestamp());
    }

    /// Sends the oldest queued prompt once the current turn is over.
    pub fn poll_queue(&mut self) {
        if self.awaiting() {
            return;
        }
        if let Some(prompt) = self.queue.pop_front() {
            self.scroll = 0;
            self.send_prompt(prompt.text, prompt.images, prompt.at);
        }
    }

    fn send_prompt(&mut self, text: String, images: Vec<ImageAttachment>, at: String) {
        self.messages.push(ChatMessage {
            role: Role::User,
            text,
            images,
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: Some(at),
            by: Some(self.model_tag()),
        });

        self.pending_tool = None;
        self.question = None;
        self.tool_queue.clear();
        self.turn_started = Some(Instant::now());
        self.turn_tokens = 0;
        self.send_request();
    }

    fn send_request(&mut self) {
        let messages = self.chat_history();
        let claude = if self.provider == ProviderId::Claude {
            let session = self.claude_session.get_or_insert_with(|| ClaudeSession {
                id: llm::new_session_id(),
                started: false,
                synced: 0,
                cost_usd: 0.0,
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
        self.reply_counted = false;
        self.messages.push(ChatMessage {
            role: Role::Assistant,
            text: String::new(),
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: self.provider == ProviderId::OpencodeGo,
            finish_reason: None,
            at: None,
            by: Some(self.model_tag()),
        });

        thread::spawn(move || llm::run(request, tx, worker_cancel));
    }

    /// True while a response is streaming or a tool is executing.
    pub fn busy(&self) -> bool {
        self.streaming || self.running_tool.is_some()
    }

    /// The current turn is still going, or waits for the user.
    pub fn awaiting(&self) -> bool {
        self.busy() || self.pending_tool.is_some() || self.question.is_some()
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
        // Only the Claude sheet draws numbered options with a highlight.
        let numbered = self.provider == ProviderId::Claude;
        let code = match key.code {
            // Modified Enter means "newline" or "queue", never "approve".
            KeyCode::Enter if !key.modifiers.is_empty() => return,
            KeyCode::Up | KeyCode::Down if numbered => {
                self.deny_selected = !self.deny_selected;
                return;
            }
            KeyCode::Enter if numbered && self.deny_selected => KeyCode::Char('n'),
            KeyCode::Char('1') if numbered => KeyCode::Char('y'),
            KeyCode::Char('2') if numbered => KeyCode::Char('n'),
            code => code,
        };

        match code {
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

    fn handle_question_key(&mut self, key: KeyEvent) {
        let ctrl_o =
            key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('o');
        if ctrl_o || is_provider_switch(&key) {
            self.switch_provider();
            return;
        }
        match key.code {
            KeyCode::PageUp => self.scroll_up(10),
            KeyCode::PageDown => self.scroll_down(10),
            _ => {
                if let Some(prompt) = &mut self.question {
                    let outcome = prompt.handle_key(key, self.provider);
                    self.close_question(outcome);
                }
            }
        }
    }

    /// Sends the answers back, or ends the turn when the user declined.
    fn close_question(&mut self, outcome: Outcome) {
        if outcome == Outcome::Open {
            return;
        }
        let Some(prompt) = self.question.take() else {
            return;
        };
        self.scroll = 0;
        if outcome == Outcome::Submit {
            self.push_tool_result(prompt.result(self.provider));
            self.advance_tools();
        } else {
            self.push_tool_result(question::DECLINED.to_string());
            self.tool_queue.clear();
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
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: Some(timestamp()),
            by: None,
        });
    }

    fn continue_after_tool(&mut self) {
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

        let message = &self.messages[index];
        let Some(parsed) = message.parsed() else {
            if message.broken_call().is_some() {
                self.push_tool_result(tools::UNREADABLE_CALL.to_string());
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
            let call = match block.call {
                Ok(call) => call,
                Err(problem) => {
                    self.push_tool_result(problem);
                    continue;
                }
            };
            if let ToolCall::AskUser { questions } = call {
                self.question = Some(question::Prompt::new(questions));
                self.scroll = 0;
                return;
            }
            match tools::decision(self.mode(), &call) {
                tools::ToolDecision::Allow => return self.run_tool(call),
                tools::ToolDecision::Confirm => {
                    self.deny_selected = false;
                    self.pending_tool = Some(call);
                    return;
                }
                tools::ToolDecision::Block => {
                    let name = call.name();
                    self.push_tool_result(format!(
                        "Tool {name} is blocked in {} mode. Do not retry it; answer without it.",
                        self.mode()
                    ));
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
                Ok(LlmEvent::Reasoning(text)) => self.append_reasoning(&text),
                Ok(LlmEvent::FinishReason(reason)) => self.set_finish_reason(&reason),
                Ok(LlmEvent::ToolCall { name, arguments }) => {
                    self.append_call(&name, &arguments);
                }
                Ok(LlmEvent::Usage(usage)) => self.apply_usage_update(usage),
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

    fn apply_usage_update(&mut self, usage: llm::UsageUpdate) {
        if let Some(value) = usage.context_used_pct {
            self.context_used_pct = Some(value);
        }
        if let Some(value) = usage.context_tokens {
            self.context_tokens = Some(value);
        }
        if let Some(value) = usage.output_tokens {
            self.turn_tokens += value;
            self.reply_counted = true;
        }
        if let Some(value) = usage.cost_usd {
            self.session_cost_usd += value;
        }
        if let Some(total) = usage.claude_total_usd {
            let before = self
                .claude_session
                .as_mut()
                .map_or(0.0, |session| std::mem::replace(&mut session.cost_usd, total));
            self.session_cost_usd += (total - before).max(0.0);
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

    /// Polls the background fetch of Claude subscription usage and starts a
    /// new one when the cached values are old enough.
    pub fn poll_usage(&mut self) {
        if let Some(rx) = &self.usage_rx {
            match rx.try_recv() {
                Ok(usage) => {
                    self.apply_usage_update(usage);
                    self.usage_rx = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => self.usage_rx = None,
            }
        }

        if self.provider != ProviderId::Claude || self.usage_rx.is_some() {
            return;
        }

        let due = self
            .next_usage_refresh
            .is_none_or(|at| Instant::now() >= at);
        if !due {
            return;
        }

        self.next_usage_refresh = Some(Instant::now() + Duration::from_secs(300));
        let (tx, rx) = channel();
        self.usage_rx = Some(rx);
        thread::spawn(move || {
            if let Ok(usage) = llm::fetch_claude_usage() {
                let _ = tx.send(usage);
            }
        });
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
                        images: message.images.clone(),
                        reasoning: String::new(),
                        native: None,
                        tool_call_id: None,
                        at: message.at.clone(),
                        by: message.by.clone(),
                    });
                }
                Role::Assistant if !message.text.is_empty() || !message.calls.is_empty() => {
                    close_calls(&mut turns, &mut open);
                    let native = message.parsed().map(|parsed| NativeReply {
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
                    // The CLI providers read calls from the text itself.
                    let mut text = message.text.clone();
                    for block in &message.calls {
                        text.push('\n');
                        text.push_str(&tools::canonical_block(&block.name, &block.args));
                    }
                    turns.push(ChatTurn {
                        role: TurnRole::Assistant,
                        text,
                        images: Vec::new(),
                        reasoning: message.reasoning.clone(),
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

    /// The provider and model that tag messages, e.g. "Claude (claude-sonnet-5-6)".
    fn model_tag(&self) -> String {
        format!("{} ({})", self.provider.label(), self.model)
    }

    fn system_prompt(&self) -> String {
        let intro = format!(
            "You are dani, a concise coding assistant running in a terminal.\n\
             Working directory: {}\n\
             The latest message was sent to you, model {} via {}. If asked what model \
             you are, answer with that.\n\
             You can use tools to inspect and modify this computer.\n",
            self.path,
            self.model,
            self.provider.label(),
        );
        // Keep this prompt identical between requests: anything that changes, such
        // as a clock, stops providers from reusing their prompt cache.
        let context = "Harness: the user can switch provider (Ctrl+O: OpenCode Go, Claude, \
             Antigravity), model (/model), permission mode (Shift+Tab) and effort (/effort) \
             at any time, attach images (Ctrl+V, drag-and-drop, /attach), queue messages \
             while you work, interrupt (Esc) and /clear. You have no subagents, MCP \
             servers or memory across sessions.\n\
             Messages carry internal [tags]: user turns name the model they were sent to \
             and when; assistant turns the model that wrote them; tool results the model \
             that called. Trust them to say which model handled each message. Do not \
             mention tags unless asked. The newest tag is about the current time.\n";
        let outro = format!(
            "Stay strictly within the user's request: do exactly what was asked and \
             nothing more. Reading, listing and searching are always fine, including \
             read-only shell commands. Do not run builds, tests or commands that change \
             anything, or reformat code, unless asked to.\n\
             When asked for a change, gather only the context it needs and then make it \
             with edit_file or write_file. Do not re-read what you already have or \
             reopen decisions you already made. If a small detail is unclear, pick the \
             sensible option and mention it at the end. Use ask_user only when a decision \
             is the user's to make and you cannot go on without it.\n\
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
             - read_file: {{\"path\": string, \"offset\": number?, \"limit\": number?}} read a file; long files come in pages, offset is the first line\n\
             - write_file: {{\"path\": string, \"content\": string}} write a file\n\
             - edit_file: {{\"path\": string, \"old_string\": string, \"new_string\": string, \"replace_all\": bool}} replace text in a file (old_string must be unique unless replace_all is true)\n\
             - search_web: {{\"query\": string, \"num_results\": number}} search the web with Exa (works without a key)\n\
             - fetch_web: {{\"url\": string}} fetch a web page and return it as markdown\n\
             - glob: {{\"pattern\": string, \"path\": string?}} list files matching a glob like **/*.rs, newest first (respects .gitignore)\n\
             - grep: {{\"pattern\": string, \"path\": string?, \"glob\": string?, \"ignore_case\": bool?}} regex search of file contents, returns path:line: text (respects .gitignore)\n\
             - ask_user: {{\"questions\": [{{\"header\": string, \"question\": string, \"multi_select\": bool?, \"options\": [{{\"label\": string, \"description\": string}}]}}]}} ask the user 1 to 4 multiple-choice questions with 2 to 4 options each and wait for the answers; header is a tab label of 12 characters at most, a free-text choice is always added, a recommended option goes first with (Recommended) after its label\n\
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

    fn append_call(&mut self, name: &str, arguments: &str) {
        if let Some(message) = self
            .messages
            .iter_mut()
            .rev()
            .find(|message| message.role == Role::Assistant)
        {
            // The finish reason always arrives before the calls.
            let cut_off = message.finish_reason.as_deref() == Some("length");
            message
                .calls
                .push(tools::Block::native(name, arguments, cut_off));
        }
    }

    fn append_reasoning(&mut self, text: &str) {
        if let Some(message) = self
            .messages
            .iter_mut()
            .rev()
            .find(|message| message.role == Role::Assistant)
        {
            message.reasoning.push_str(text);
        }
    }

    fn set_finish_reason(&mut self, reason: &str) {
        if let Some(message) = self
            .messages
            .iter_mut()
            .rev()
            .find(|message| message.role == Role::Assistant)
        {
            message.finish_reason = Some(reason.to_string());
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
            if message.text.is_empty() && message.calls.is_empty() {
                let thought = !message.reasoning.trim().is_empty();
                message.text = match (message.finish_reason.as_deref(), thought) {
                    (Some("length"), true) => {
                        "The model hit the output token limit while reasoning and did not produce an answer."
                            .to_string()
                    }
                    (Some("length"), false) => {
                        "The model hit the output token limit and did not produce an answer."
                            .to_string()
                    }
                    (Some(reason), true) => format!(
                        "The model stopped after reasoning without producing an answer (finish_reason: {reason})."
                    ),
                    (Some(reason), false) => {
                        format!("No response text was returned (finish_reason: {reason}).")
                    }
                    (None, true) => {
                        "The model returned reasoning but no response text.".to_string()
                    }
                    (None, false) => "No response text was returned.".to_string(),
                };
            }
        }
    }

    fn run_command(&mut self, text: &str) {
        let (command, rest) = match text.split_once(char::is_whitespace) {
            Some((cmd, rest)) => (cmd, rest.trim()),
            None => (text, ""),
        };
        let argument = rest.split_whitespace().next();

        match command {
            "/attach" => self.command_attach(rest),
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

    fn command_attach(&mut self, raw: &str) {
        if raw.is_empty() {
            self.set_notice("Usage: /attach <path-to-image> (or press Ctrl+V / drag and drop)".to_string());
            return;
        }
        if let Some(paths) = images::parse_pasted_image_paths(raw) {
            self.attach_paths(&paths);
            return;
        }
        match images::parse_single_path(raw) {
            Some(path) => self.attach_paths(&[path]),
            None => self.set_notice("Usage: /attach <path-to-image>".to_string()),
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
        self.question = None;
        self.tool_queue.clear();
        self.claude_inflight = false;
        self.claude_session = None;
        self.opencode_session = new_opencode_session();
        self.cleanup_temp_images();
        self.attachments.clear();
        self.next_image_id = 1;
        self.notice = None;
        self.messages.clear();
        self.queue.clear();
        self.scroll = 0;
        self.context_used_pct = None;
        self.context_tokens = None;
        self.session_cost_usd = 0.0;
    }

    fn cleanup_temp_images(&self) {
        for img in &self.attachments {
            img.cleanup();
        }
        for prompt in &self.queue {
            for img in &prompt.images {
                img.cleanup();
            }
        }
        for message in &self.messages {
            for img in &message.images {
                img.cleanup();
            }
        }
    }

    fn show_help(&mut self) {
        self.system(
            "Commands: /attach <path>, /model, /mode, /effort, /theme, /clear, /commands, /help, /quit, /exit. Keys: Ctrl+V/Alt+V paste image (or drag-and-drop), Alt+Enter queue, Shift+Enter newline, Ctrl+O provider, Shift+Tab mode, Ctrl+P commands."
                .to_string(),
        );
    }

    fn system(&mut self, text: String) {
        self.messages.push(ChatMessage {
            role: Role::System,
            text,
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: None,
            by: None,
        });
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.cleanup_temp_images();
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
        images: Vec::new(),
        reasoning: String::new(),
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

/// Keys that move the view and leave the text as it is. The wheel arrives as
/// Alt+W and Alt+S.
fn is_scroll(key: &KeyEvent) -> bool {
    match key.code {
        KeyCode::Char('w' | 's') => key.modifiers.contains(KeyModifiers::ALT),
        KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown => true,
        KeyCode::Home | KeyCode::End => true,
        _ => false,
    }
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
        assert_eq!(names("/").len(), 10);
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
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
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

    /// A question, then a command that needs approval.
    fn question_and_command() -> App {
        let args = serde_json::json!({"questions": [
            {"header": "Color", "question": "Which color?", "options": ["Red", "Blue"]},
        ]});
        let ask = tools::canonical_block("ask_user", &args);
        let bash = tools::canonical_block("bash", &serde_json::json!({"command": "one"}));
        let mut app = app_with_reply(&format!("{ask}\n{bash}"));
        app.finish_response();
        app
    }

    #[test]
    fn answering_a_question_continues_the_batch() {
        let mut app = question_and_command();
        assert!(app.question.is_some() && app.pending_tool.is_none());

        app.handle_key(KeyEvent::from(KeyCode::Down));
        app.handle_key(KeyEvent::from(KeyCode::Enter));
        assert!(app.question.is_none());
        assert_eq!(
            app.messages.last().unwrap().text,
            "User answered your questions:\n· Which color? → Blue"
        );
        assert_eq!(app.pending_tool.as_ref().unwrap().summary(), "bash: one");
    }

    #[test]
    fn declining_a_question_ends_the_turn() {
        let mut app = question_and_command();
        app.handle_key(KeyEvent::from(KeyCode::Esc));
        assert_eq!(app.messages.last().unwrap().text, question::DECLINED);
        assert!(!app.awaiting() && app.tool_queue.is_empty());
    }

    #[test]
    fn pasted_text_goes_into_the_question() {
        let mut app = question_and_command();
        app.handle_key(KeyEvent::from(KeyCode::Up));
        app.handle_paste("light\ngreen".to_string());
        assert_eq!(app.question.as_ref().unwrap().answers[0].custom, "light green");
        assert!(app.input.is_empty());
    }

    #[test]
    fn enter_follows_the_highlighted_approval_option() {
        let mut app = app_with_reply(&two_commands());
        app.finish_response();
        app.handle_tool_confirm_key(KeyEvent::from(KeyCode::Down));
        app.handle_tool_confirm_key(KeyEvent::from(KeyCode::Enter));

        assert_eq!(app.messages.last().unwrap().text, "User denied bash.");
        assert_eq!(app.pending_tool.as_ref().unwrap().summary(), "bash: two");
        // The next question starts on "Yes" again.
        assert!(!app.deny_selected);
    }

    #[test]
    fn claude_cost_adds_only_what_the_session_spent_since() {
        let mut app = app_with_reply("");
        app.claude_session = Some(ClaudeSession {
            id: String::new(),
            started: true,
            synced: 0,
            cost_usd: 0.0,
        });
        for total in [0.5, 0.75] {
            app.apply_usage_update(llm::UsageUpdate {
                claude_total_usd: Some(total),
                ..Default::default()
            });
        }
        assert_eq!(app.session_cost_usd, 0.75);
    }

    #[test]
    fn history_answers_every_call_even_after_an_interrupt() {
        let mut app = app_with_reply(&two_commands());
        app.push_tool_result("first".to_string());
        app.messages.push(ChatMessage {
            role: Role::User,
            text: "stop".to_string(),
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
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

#[cfg(test)]
mod native_call_tests {
    use super::*;

    fn native_app(text: &str) -> App {
        let mut app = App::new();
        app.messages.clear();
        app.provider = ProviderId::OpencodeGo;
        app.messages.push(ChatMessage {
            role: Role::Assistant,
            text: text.to_string(),
            images: Vec::new(),
            reasoning: "plan: read it, then edit".to_string(),
            calls: Vec::new(),
            native: true,
            finish_reason: None,
            at: None,
            by: None,
        });
        app
    }

    #[test]
    fn prose_mentioning_a_call_block_does_not_hide_the_real_call() {
        let mut app = native_app("I'll change how `<tool_call>` is parsed.");
        app.append_call("read_file", r#"{"path":"src/tools.rs"}"#);

        let parsed = app.messages[0].parsed().unwrap();
        assert_eq!(parsed.calls.len(), 1);
        assert!(parsed.calls[0].call.is_ok());
        assert!(parsed.text.contains("`<tool_call>`"));
    }

    #[test]
    fn prose_mentioning_a_call_block_ends_the_turn() {
        let mut app = native_app("The `<tool_call>` tag is parsed in tools.rs.");
        app.finish_response();
        assert_eq!(app.messages.len(), 1);
        assert!(!app.busy());
    }

    #[test]
    fn user_turns_keep_the_model_they_were_sent_to() {
        let mut app = native_app("");
        app.messages.clear();
        app.messages.push(ChatMessage {
            role: Role::User,
            text: "hi".to_string(),
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: None,
            by: Some("Claude (claude-sonnet-5-6)".to_string()),
        });

        let turns = app.chat_history();
        assert_eq!(turns[0].by.as_deref(), Some("Claude (claude-sonnet-5-6)"));
    }

    #[test]
    fn system_prompt_has_no_clock() {
        let prompt = native_app("").system_prompt();
        let today = &timestamp()[..10];
        assert!(!prompt.contains(today));
    }

    #[test]
    fn history_keeps_reasoning_and_calls_without_prose() {
        let mut app = native_app("");
        app.append_call("read_file", r#"{"path":"a"}"#);
        app.finish_assistant();
        app.push_tool_result("contents".to_string());

        let turns = app.chat_history();
        assert_eq!(turns[0].reasoning, "plan: read it, then edit");
        assert_eq!(turns[0].native.as_ref().unwrap().prose, "");
        assert!(turns[0].text.contains("<tool_call>"));
        assert!(turns[1].tool_call_id.is_some());
    }
}

#[cfg(test)]
mod reasoning_tests {
    use super::*;

    fn app_with_assistant(reasoning: &str, finish: Option<&str>) -> App {
        let mut app = App::new();
        app.messages.clear();
        app.messages.push(ChatMessage {
            role: Role::Assistant,
            text: String::new(),
            images: Vec::new(),
            reasoning: reasoning.to_string(),
            calls: Vec::new(),
            native: false,
            finish_reason: finish.map(str::to_string),
            at: None,
            by: None,
        });
        app
    }

    #[test]
    fn length_stop_during_reasoning_explains_the_truncation() {
        let mut app = app_with_assistant("thinking hard", Some("length"));
        app.finish_assistant();
        assert!(app.messages[0].text.contains("output token limit"));
    }

    #[test]
    fn reasoning_only_reply_is_not_reported_as_blank() {
        let mut app = app_with_assistant("some thoughts", None);
        app.finish_assistant();
        assert!(app.messages[0].text.contains("reasoning"));
    }
}

#[cfg(test)]
mod image_attachment_tests {
    use super::*;

    #[test]
    fn drag_and_drop_paste_attaches_image_and_backspace_removes_it() {
        let mut app = App::new();
        app.screen = Screen::Chat;

        app.handle_paste("'assets/logo-pixel.png'\n".to_string());
        assert!(app.input.is_empty());
        assert_eq!(app.attachments.len(), 1);
        assert_eq!(app.attachments[0].id, 1);
        assert_eq!(app.attachments[0].mime, "image/png");

        // Backspace on empty input removes the last staged image.
        app.handle_key(KeyEvent::from(KeyCode::Backspace));
        assert!(app.attachments.is_empty());
    }

    #[test]
    fn plain_multiline_paste_inserts_text_without_submitting() {
        let mut app = App::new();
        app.screen = Screen::Chat;
        let initial_messages = app.messages.len();

        app.handle_paste("line one\r\nline two".to_string());
        assert_eq!(app.input, "line one\nline two");
        assert!(app.attachments.is_empty());
        assert_eq!(app.messages.len(), initial_messages);
    }

    #[test]
    fn slash_attach_stages_image_and_queue_preserves_it() {
        let mut app = App::new();
        app.screen = Screen::Chat;
        app.streaming = true;

        app.input = "/attach assets/logo-pixel.png".to_string();
        app.submit();
        assert_eq!(app.attachments.len(), 1);
        assert!(app.queue.is_empty());

        // Submitting while busy queues the prompt along with its image.
        app.input = "what is this?".to_string();
        app.submit();
        assert!(app.attachments.is_empty());
        assert_eq!(app.queue.len(), 1);
        assert_eq!(app.queue[0].images.len(), 1);
        assert_eq!(app.queue[0].text, "what is this?");
    }
}
