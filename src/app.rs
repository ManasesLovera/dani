use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use jiff::ZonedDateTime;
use ratatui::layout::Rect;

use crate::agents::{self, PermissionMode};
use crate::auth::{self, AuthStatus, KeySource};
use crate::catalog::{self, ModelInfo, ProviderId};
use crate::compact::CompactPopup;
use crate::config::{self, Config};
use crate::conversation::Conversation;
use crate::herdr;
use crate::images::{self, ClipboardContent, ImageAttachment};
use crate::input::{InputEvent, MouseInput, MouseKind};
use crate::input_box::Input;
use crate::llm;
use crate::question::{self, Outcome};
use crate::selection::{self, Pos, Region, Selection, Unit};
use crate::session_picker::{ActiveSession, SessionsPicker};
use crate::sidebar::Sidebar;
use crate::runlog::RunLog;
use crate::runner::{self, BoardCall, MainContext, ReplyKind, Request, RunnerClient};
use crate::tasks::{Board, Task};
use crate::theme;
use crate::voice::Voice;
use crate::tools;
use crate::usage::{Slot, UsagePopup};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Role {
    User,
    Assistant,
    System,
    Tool,
    /// dani telling the model how a task ended.
    Notice,
    /// A `!` command the user ran: the command is in `calls`, its result in
    /// `text`, which is empty while it runs.
    Shell,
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
    /// Internal-only: the framing nonce for a cyber tool result (see
    /// `untrusted.rs`). `text` keeps the raw output; `history` adds the
    /// delimiter lines. Never shown in the transcript.
    pub untrusted_nonce: Option<String>,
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

    /// The command of a `Role::Shell` message.
    pub fn shell_command(&self) -> &str {
        self.calls
            .first()
            .and_then(|block| block.args["command"].as_str())
            .unwrap_or_default()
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

/// The working directory; it follows the session.
pub fn cwd() -> PathBuf {
    std::env::current_dir().unwrap_or_default()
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

/// A group of settings in the `/settings` popup, listed in its sidebar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsSection {
    Tasks,
    OpenRouter,
    Interface,
}

impl SettingsSection {
    pub const ALL: [SettingsSection; 3] =
        [SettingsSection::Tasks, SettingsSection::OpenRouter, SettingsSection::Interface];

    pub fn title(self) -> &'static str {
        match self {
            SettingsSection::Tasks => "Task settings",
            SettingsSection::OpenRouter => "OpenRouter API key",
            SettingsSection::Interface => "Interface",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            SettingsSection::Tasks => "Defaults for background tasks",
            SettingsSection::OpenRouter => "Key used for voice and OpenRouter",
            SettingsSection::Interface => "How providers are shown",
        }
    }
}

/// Which part of the settings popup takes the keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsFocus {
    Sidebar,
    Pane,
}

/// A control of the Task settings section, in screen order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskControl {
    GeneralModel,
    CoderModel,
    ReviewerModel,
    AutoSquashMerge,
    AutoCleanWorktree,
    Save,
}

impl TaskControl {
    pub const ALL: [TaskControl; 6] = [
        TaskControl::GeneralModel,
        TaskControl::CoderModel,
        TaskControl::ReviewerModel,
        TaskControl::AutoSquashMerge,
        TaskControl::AutoCleanWorktree,
        TaskControl::Save,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TaskControl::GeneralModel => "Default model for general",
            TaskControl::CoderModel => "Default model for coder",
            TaskControl::ReviewerModel => "Default model for reviewer",
            TaskControl::AutoSquashMerge => "Auto squash merge after reviewer approval",
            TaskControl::AutoCleanWorktree => "Auto clean worktree after PR is merged",
            TaskControl::Save => "Save",
        }
    }

    pub fn role(self) -> Option<&'static str> {
        match self {
            TaskControl::GeneralModel => Some("general"),
            TaskControl::CoderModel => Some("coder"),
            TaskControl::ReviewerModel => Some("reviewer"),
            _ => None,
        }
    }
}

/// Task settings being edited before they are saved to `config.toml`.
#[derive(Clone, Default)]
pub struct TaskSettingsDraft {
    pub general: Option<&'static ModelInfo>,
    pub coder: Option<&'static ModelInfo>,
    pub reviewer: Option<&'static ModelInfo>,
    pub auto_squash_merge: bool,
    pub auto_clean_worktree: bool,
}

impl TaskSettingsDraft {
    pub fn from_settings(settings: &config::TaskSettings) -> Self {
        Self {
            general: settings.resolve_role_model("general"),
            coder: settings.resolve_role_model("coder"),
            reviewer: settings.resolve_role_model("reviewer"),
            auto_squash_merge: settings.auto_squash_merge,
            auto_clean_worktree: settings.auto_clean_worktree,
        }
    }

    pub fn to_settings(&self) -> config::TaskSettings {
        let key = |model: Option<&'static ModelInfo>| model.map(config::TaskSettings::model_key);
        config::TaskSettings {
            default_general: key(self.general),
            default_coder: key(self.coder),
            default_reviewer: key(self.reviewer),
            auto_squash_merge: self.auto_squash_merge,
            auto_clean_worktree: self.auto_clean_worktree,
        }
    }

    pub fn model(&self, control: TaskControl) -> Option<&'static ModelInfo> {
        match control {
            TaskControl::GeneralModel => self.general,
            TaskControl::CoderModel => self.coder,
            TaskControl::ReviewerModel => self.reviewer,
            _ => None,
        }
    }

    pub fn set_model(&mut self, control: TaskControl, model: Option<&'static ModelInfo>) {
        match control {
            TaskControl::GeneralModel => self.general = model,
            TaskControl::CoderModel => self.coder = model,
            TaskControl::ReviewerModel => self.reviewer = model,
            _ => {}
        }
    }

    pub fn toggle(&mut self, control: TaskControl) {
        match control {
            TaskControl::AutoSquashMerge => self.auto_squash_merge = !self.auto_squash_merge,
            TaskControl::AutoCleanWorktree => {
                self.auto_clean_worktree = !self.auto_clean_worktree;
            }
            _ => {}
        }
    }

    /// How a control's current value reads in the popup.
    pub fn value(&self, control: TaskControl) -> String {
        match control {
            TaskControl::GeneralModel | TaskControl::CoderModel | TaskControl::ReviewerModel => {
                self.model(control).map_or_else(
                    || "default (provider default)".to_string(),
                    config::TaskSettings::model_key,
                )
            }
            TaskControl::AutoSquashMerge => (if self.auto_squash_merge { "On" } else { "Off" }).to_string(),
            TaskControl::AutoCleanWorktree => {
                (if self.auto_clean_worktree { "On" } else { "Off" }).to_string()
            }
            TaskControl::Save => String::new(),
        }
    }
}

/// The cross-provider model picker of a Task settings model control.
pub struct TaskModelPicker {
    pub control: TaskControl,
    pub query: String,
    pub selected: usize,
}

impl TaskModelPicker {
    /// The `default` entry (`None`) when it matches, then every matching model.
    pub fn entries(&self) -> Vec<Option<&'static ModelInfo>> {
        let query = self.query.trim().to_lowercase();
        let mut entries = Vec::new();
        if query.is_empty() || "default (provider default)".contains(&query) {
            entries.push(None);
        }
        entries.extend(catalog::search_all_models(&query).into_iter().map(Some));
        entries
    }
}

/// The `/settings` popup. No `Debug`: it holds raw keys.
pub struct Settings {
    /// The sidebar group on display.
    pub section: SettingsSection,
    /// Whether keys go to the sidebar or to the controls on the right.
    pub focus: SettingsFocus,
    /// Index into `TaskControl::ALL`.
    pub task_control: usize,
    pub tasks: TaskSettingsDraft,
    pub task_picker: Option<TaskModelPicker>,
    /// The draft of unified provider mode.
    pub unified: bool,
    /// Whether the Save button of the Interface section is highlighted.
    pub interface_save: bool,
    /// Where task settings are saved; `None` without a config directory.
    pub config_path: Option<PathBuf>,
    /// Screen cells of the sidebar rows drawn by the popup.
    pub section_areas: [Cell<Rect>; 3],
    /// The draft of the key saved in the credentials file.
    pub input: Input,
    /// True until the draft is edited; a paste then replaces the saved key.
    untouched: bool,
    pub path: Option<PathBuf>,
    env_key: Option<String>,
    /// Which key is in use, masked.
    pub source: String,
    /// Outcome of the last test or failed save.
    pub result: Option<String>,
    test: Option<Receiver<String>>,
    /// Screen cells of the Save button drawn by the popup.
    pub save_area: Cell<Rect>,
}

impl Settings {
    pub fn new(path: Option<PathBuf>, env_key: Option<String>) -> Self {
        let saved = config::load();
        Self::with_config(path, env_key, config::config_path(), saved.tasks)
    }

    pub fn with_config(
        path: Option<PathBuf>,
        env_key: Option<String>,
        config_path: Option<PathBuf>,
        tasks: config::TaskSettings,
    ) -> Self {
        let saved = path.as_deref().and_then(config::load_openrouter_key);
        let source = match auth::resolve_openrouter_key(env_key.clone(), path.as_deref()) {
            Some((key, KeySource::Env)) => format!("env ({})", auth::mask_key(&key)),
            Some((key, KeySource::File)) => format!("file ({})", auth::mask_key(&key)),
            None => "not set".to_string(),
        };
        Self {
            section: SettingsSection::Tasks,
            focus: SettingsFocus::Sidebar,
            task_control: 0,
            tasks: TaskSettingsDraft::from_settings(&tasks),
            task_picker: None,
            unified: false,
            interface_save: false,
            config_path,
            section_areas: std::array::from_fn(|_| Cell::new(Rect::default())),
            input: saved.unwrap_or_default().into(),
            untouched: true,
            path,
            env_key,
            source,
            result: None,
            test: None,
            save_area: Cell::new(Rect::default()),
        }
    }

    pub fn select_section(&mut self, section: SettingsSection) {
        if self.section != section {
            self.section = section;
            self.result = None;
        }
        // A sidebar click always leaves any open model picker.
        self.task_picker = None;
    }

    fn move_section(&mut self, delta: isize) {
        let len = SettingsSection::ALL.len() as isize;
        let at = SettingsSection::ALL
            .iter()
            .position(|section| *section == self.section)
            .unwrap_or(0) as isize;
        let next = (at + delta).rem_euclid(len) as usize;
        self.select_section(SettingsSection::ALL[next]);
    }

    fn move_task_control(&mut self, delta: isize) {
        let len = TaskControl::ALL.len() as isize;
        self.task_control =
            (self.task_control as isize + delta).rem_euclid(len) as usize;
    }

    pub fn current_task_control(&self) -> TaskControl {
        TaskControl::ALL
            .get(self.task_control)
            .copied()
            .unwrap_or(TaskControl::GeneralModel)
    }

    /// Opens the cross-provider picker on a model control.
    pub fn open_task_picker(&mut self, control: TaskControl) {
        let picker = TaskModelPicker { control, query: String::new(), selected: 0 };
        let entries = picker.entries();
        let current = self.tasks.model(control);
        let selected = entries
            .iter()
            .position(|entry| match (entry, current) {
                (None, None) => true,
                (Some(model), Some(current)) => {
                    model.provider == current.provider && model.id == current.id
                }
                _ => false,
            })
            .unwrap_or(0);
        self.task_picker = Some(TaskModelPicker { selected, ..picker });
    }

    fn move_task_picker(&mut self, delta: isize) {
        let Some(picker) = &mut self.task_picker else { return };
        let len = picker.entries().len();
        if len == 0 {
            return;
        }
        picker.selected = (picker.selected as isize + delta).rem_euclid(len as isize) as usize;
    }

    fn task_picker_push(&mut self, c: char) {
        if let Some(picker) = &mut self.task_picker {
            picker.query.push(c);
            picker.selected = 0;
        }
    }

    fn task_picker_backspace(&mut self) {
        if let Some(picker) = &mut self.task_picker {
            picker.query.pop();
            picker.selected = 0;
        }
    }

    fn accept_task_picker(&mut self) {
        let Some(picker) = self.task_picker.take() else { return };
        let entries = picker.entries();
        match entries.get(picker.selected).copied() {
            Some(entry) => self.tasks.set_model(picker.control, entry),
            None => self.task_picker = Some(picker),
        }
    }

    /// Forgets what was said about the previous draft.
    fn edited(&mut self) {
        self.untouched = false;
        self.result = None;
        self.test = None;
    }

    /// Inserts text: a key for the OpenRouter section, or a search term for an
    /// open model picker. It leaves out whitespace that copying may add.
    fn paste(&mut self, raw: &str) {
        if let Some(picker) = &mut self.task_picker {
            let text: String = raw.chars().filter(|c| !c.is_control()).collect();
            let text = text.trim();
            if !text.is_empty() {
                picker.query.push_str(text);
                picker.selected = 0;
            }
            return;
        }
        if self.section != SettingsSection::OpenRouter {
            return;
        }
        let key: String = raw.chars().filter(|c| !c.is_whitespace() && !c.is_control()).collect();
        if key.is_empty() {
            return;
        }
        if self.untouched {
            self.input.clear();
        }
        self.input.insert_str(&key);
        self.edited();
    }
}

pub const COMMANDS: [(&str, &str); 10] = [
    ("Model picker", "Choose a model for the current provider"),
    (
        "Switch provider",
        "Cycle OpenCode Go, Claude and Antigravity",
    ),
    ("Cycle mode", "Change the provider agent mode"),
    ("Cycle effort", "low, medium, high, xhigh"),
    ("Theme", "Choose the text style that looks best with your terminal"),
    ("Tasks", "Show what agents are working on"),
    ("Compact", "Summarize the conversation to free up context"),
    ("Help", "Show commands and shortcuts"),
    ("Usage", "Show provider subscription usage"),
    ("Quit", "Exit dani"),
];

#[derive(Clone, Copy)]
pub struct SlashCommand {
    pub name: &'static str,
    pub arg: Option<&'static str>,
    pub description: &'static str,
}

pub const SLASH_COMMANDS: [SlashCommand; 18] = [
    SlashCommand { name: "/model", arg: Some("[name]"), description: "Choose a model for the current provider" },
    SlashCommand { name: "/mode", arg: None, description: "Change the provider agent mode" },
    SlashCommand { name: "/effort", arg: Some("[level]"), description: "low, medium, high, xhigh" },
    SlashCommand { name: "/sessions", arg: None, description: "Switch to or delete a session" },
    SlashCommand { name: "/agents", arg: None, description: "Show agents and their tasks" },
    SlashCommand { name: "/theme", arg: None, description: "Choose the text style" },
    SlashCommand { name: "/settings", arg: None, description: "Task settings and the OpenRouter API key" },
    SlashCommand { name: "/usage", arg: None, description: "Show provider subscription usage" },
    SlashCommand { name: "/compact", arg: Some("[@model] [instructions]"), description: "Summarize the conversation to free up context" },
    SlashCommand { name: "/review", arg: Some("[base]"), description: "Security review of this branch's changes" },
    SlashCommand { name: "/guard", arg: Some("[on|off]"), description: "Show or switch the security guardrails" },
    SlashCommand { name: "/clear", arg: None, description: "Clear the messages in this session" },
    SlashCommand { name: "/stop", arg: None, description: "Engage the cyber kill switch (stops cyber tools and workers)" },
    SlashCommand { name: "/resume", arg: None, description: "Release the cyber kill switch" },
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
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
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
pub const INTRO_HELP: &str = "Type a message. Ctrl+V or drop an image to attach, /model chooses a model, Ctrl+O switches provider, Shift+Tab changes mode, Ctrl+P opens commands, Alt+G or clicking Jump to bottom jumps to bottom.";

const EFFORTS: [&str; 4] = ["low", "medium", "high", "xhigh"];

/// How long the runner has to answer; deleting worktrees gets ten times it.
const RUNNER_TIMEOUT: Duration = Duration::from_secs(60);

/// A request the runner has not answered yet.
struct PendingCall {
    id: u64,
    name: &'static str,
    since: Instant,
}

pub struct App {
    /// The chat the user talks to. `App` dereferences to it.
    pub chat: Conversation,
    pub should_quit: bool,
    pub input: Input,
    /// Images staged on the current draft prompt.
    pub attachments: Vec<ImageAttachment>,
    pub next_image_id: usize,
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
    /// Whether an OpenRouter key is configured; the mic is muted without one.
    pub voice_ready: bool,
    /// The mic beside the prompt; empty when it is not on screen.
    pub mic_area: Rect,
    /// The jump-to-bottom pill; empty when it is not on screen.
    pub jump_area: Cell<Rect>,
    /// Set while listening.
    pub voice: Option<Voice>,
    /// First row of the prompt with its rule or panel; the slash list ends above it.
    pub prompt_top: u16,
    pub slash_selected: usize,
    pub last_models: [&'static str; 3],
    /// One interface and one model list for every provider.
    pub unified: bool,
    /// Agents and what they work on.
    pub board: Board,
    /// Reports dani's state to Herdr when it runs inside Herdr.
    pub herdr: herdr::Reporter,
    /// The panel that shows them.
    pub sidebar: Sidebar,
    /// The task whose tool approval or question is on screen.
    pub agent_prompt: Option<usize>,
    /// Connection to the detached task runner (enabled by `main`).
    pub runner: Option<RunnerClient>,
    pub runner_enabled: bool,
    remote_pending: Option<PendingCall>,
    /// Requests of the user's own that are not answered yet.
    user_requests: Vec<PendingCall>,
    runner_timeout: Duration,
    /// What the connected runner speaks, and whether it is another build.
    pub(crate) runner_protocol: u32,
    pub(crate) runner_outdated: bool,
    /// The connection dropped but the runner lives on, so its board is not ours
    /// to run or save.
    pub(crate) runner_lost: bool,
    /// Why the last runner start failed.
    runner_error: Option<String>,
    /// When the unanswered snapshot was sent, and whether that was reported.
    snapshot_since: Instant,
    silent_reported: bool,
    /// The session's `runner.log`.
    pub(crate) log: RunLog,
    snapshot_pending: Option<u64>,
    next_snapshot: u64,
    /// Notices from the runner waiting for the main chat to be free.
    pub(crate) pending_notices: Vec<String>,
    pub picker: Option<Picker>,
    pub commands: Option<CommandPalette>,
    pub theme_picker: Option<ThemePicker>,
    pub settings: Option<Settings>,
    pub sessions: Option<SessionsPicker>,
    /// The `/compact` popup.
    pub compact: Option<CompactPopup>,
    /// The `/usage` popup.
    pub usage: Option<UsagePopup>,
    /// Latest usage report per [`crate::usage::TABS`] entry.
    pub usage_slots: [Slot; 2],
    /// Where the chat and tasks are saved.
    pub session: Option<ActiveSession>,
    /// Set once the kill switch was noticed, so tasks are stopped once.
    kill_switch_noticed: bool,
    pub theme_choice: usize,
    pub auth_status: [AuthStatus; 3],
    pub tick: u64,
    pub last_key_tick: u64,
    usage_rx: Option<Receiver<llm::UsageUpdate>>,
    next_usage_refresh: Option<Instant>,
    /// Last rendered transcript, reused while nothing on screen changed.
    pub transcript_cache: RefCell<Option<crate::ui::TranscriptCache>>,
    /// Wrapped row count of rendered lines, keyed by width and content hash.
    pub line_rows: RefCell<std::collections::HashMap<(u16, u64), usize>>,
}

/// The messages a new chat opens with.
pub fn intro_messages() -> Vec<ChatMessage> {
    let message = |role, text: &str| ChatMessage {
        role,
        text: text.into(),
        images: Vec::new(),
        reasoning: String::new(),
        calls: Vec::new(),
        native: false,
        finish_reason: None,
        at: None,
        by: None,
        untrusted_nonce: None,
    };
    vec![message(Role::System, INTRO_STATUS), message(Role::Assistant, INTRO_HELP)]
}

pub struct ParsedEntry {
    len: usize,
    calls: usize,
    native: bool,
    head: [u8; 8],
    tail: [u8; 8],
    pub parsed: Option<Rc<tools::ParsedReply>>,
    pub broken: Option<usize>,
}

impl std::ops::Deref for App {
    type Target = Conversation;

    fn deref(&self) -> &Conversation {
        &self.chat
    }
}

impl std::ops::DerefMut for App {
    fn deref_mut(&mut self) -> &mut Conversation {
        &mut self.chat
    }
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
            .and_then(|slug| theme::THEMES.iter().position(|(id, _)| *id == slug))
            .unwrap_or(1);

        let mut messages = intro_messages();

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
                untrusted_nonce: None,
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
                untrusted_nonce: None,
            });
        }

        let mut chat = Conversation::new(provider, model, "medium");
        chat.messages = messages;

        Self {
            chat,
            should_quit: false,
            input: Input::new(),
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
            voice_ready: false,
            mic_area: Rect::default(),
            jump_area: Cell::new(Rect::default()),
            voice: None,
            prompt_top: 0,
            slash_selected: 0,
            last_models,
            unified: saved.unified_providers,
            board: {
                let mut board = Board::new(Vec::new(), saved.worktree_home());
                board.settings = saved.tasks.clone();
                board
            },
            sidebar: Sidebar::default(),
            herdr: herdr::Reporter::default(),
            agent_prompt: None,
            runner: None,
            runner_enabled: false,
            remote_pending: None,
            user_requests: Vec::new(),
            runner_timeout: RUNNER_TIMEOUT,
            runner_protocol: runner::PROTOCOL_VERSION,
            runner_outdated: false,
            runner_lost: false,
            runner_error: None,
            snapshot_since: Instant::now(),
            silent_reported: false,
            log: RunLog::default(),
            snapshot_pending: None,
            next_snapshot: 0,
            pending_notices: Vec::new(),
            picker: None,
            commands: None,
            theme_picker: None,
            settings: None,
            sessions: None,
            compact: None,
            usage: None,
            usage_slots: [Slot::default(), Slot::default()],
            session: None,
            kill_switch_noticed: false,
            theme_choice,
            auth_status: ProviderId::ALL.map(auth::status),
            tick: 0,
            last_key_tick: 0,
            usage_rx: None,
            next_usage_refresh: None,
            transcript_cache: RefCell::new(None),
            line_rows: RefCell::new(std::collections::HashMap::new()),
        }
    }

    /// Reads the agent definitions, once the working folder is known.
    pub fn load_agents(&mut self) {
        let (defs, problems) = agents::load(&self.cwd, self.provider);
        self.board.layers = crate::layers::Layers::load(&self.cwd);
        self.board.defs = defs;
        self.chat.agent_catalog = self.board.catalog();
        for problem in problems {
            self.system(problem);
        }
    }

    /// Starts a session with an empty board, whose tasks a detached runner
    /// carries out.
    pub fn attach_sessions(&mut self) {
        self.runner_enabled = true;
        self.start_session(crate::sessions::base_dir(), crate::runner::state_root());
    }

    pub fn set_runner(&mut self, client: RunnerClient) {
        self.runner = Some(client);
        self.runner_protocol = runner::PROTOCOL_VERSION;
        self.runner_outdated = false;
        self.runner_lost = false;
        self.silent_reported = false;
        self.user_requests.clear();
        self.snapshot_pending = None;
        self.next_snapshot = 0;
    }

    /// Lets go of the runner and of everything still expected from it.
    pub fn disconnect_runner(&mut self) {
        self.runner = None;
        self.runner_lost = false;
        self.remote_pending = None;
        self.user_requests.clear();
        self.snapshot_pending = None;
        self.pending_notices.clear();
        self.log = RunLog::default();
    }

    fn ensure_runner(&mut self) -> bool {
        // An idle runner of another build is replaced, unless it still owes a reply.
        let replace = self.runner_outdated
            && self.board.active() == 0
            && self.remote_pending.is_none()
            && self.user_requests.is_empty();
        if self.runner.is_some() && !(replace && self.runner_enabled) {
            return true;
        }
        if !self.runner_enabled {
            return false;
        }
        self.runner = None;
        self.snapshot_pending = None;
        match self.start_runner() {
            Ok(()) => true,
            Err(err) => {
                self.system(format!("Could not start the task runner: {err}"));
                self.runner_error = Some(err.to_string());
                false
            }
        }
    }

    pub(crate) fn main_context(&self) -> MainContext {
        MainContext {
            provider: self.chat.provider.slug().to_string(),
            model: self.chat.model.to_string(),
            effort: self.chat.effort.to_string(),
            mode_index: self.chat.mode_index,
            cwd: self.chat.cwd.clone(),
            path: self.chat.path.clone(),
            tasks: self.board.settings.clone(),
            guardrails: self.chat.guard.switch,
        }
    }

    /// The main chat is still busy while the runner works out its board call.
    pub fn awaiting(&self) -> bool {
        self.chat.awaiting() || self.remote_pending.is_some()
    }

    /// What Herdr should show for dani right now.
    pub fn herdr_status(&self) -> herdr::Status {
        if self.chat.question.is_some() || self.board.tasks.iter().any(|task| task.needs_answer())
        {
            return (herdr::State::Blocked, Some("Waiting for your answer"));
        }
        if self.chat.pending_tool.is_some()
            || self.board.tasks.iter().any(|task| task.needs_approval())
        {
            return (herdr::State::Blocked, Some("Waiting for tool approval"));
        }
        if self.awaiting() || !self.queue.is_empty() || self.board.working() {
            return (herdr::State::Working, None);
        }
        (herdr::State::Idle, None)
    }

    /// Reports dani's current state to Herdr, if it runs inside a Herdr pane.
    pub fn report_herdr(&mut self) {
        let status = self.herdr_status();
        self.herdr.report(status);
    }

    fn poll_runner(&mut self) {
        let mut replies = Vec::new();
        let mut disconnected = false;
        let due = self.snapshot_pending.is_none() && self.tick >= self.next_snapshot;
        let context = if due { Some(self.main_context()) } else { None };
        let interval = if self.board.active() > 0 { 2 } else { 4 };
        if let Some(client) = self.runner.as_mut() {
            while let Some(reply) = client.try_recv() {
                replies.push(reply);
            }
            disconnected = client.is_disconnected();
            if let Some(context) = context {
                let id = client.send(Request::Snapshot { context: Some(context) });
                self.snapshot_pending = Some(id);
                self.snapshot_since = Instant::now();
                self.next_snapshot = self.tick.saturating_add(interval);
            }
        }
        for reply in replies {
            match reply.kind {
                ReplyKind::Snapshot { state, notices, .. } => {
                    if self.snapshot_pending == Some(reply.id) {
                        self.snapshot_pending = None;
                        self.silent_reported = false;
                    }
                    self.board.apply_state(state);
                    self.prune_sidebar_tasks();
                    self.pending_notices.extend(notices);
                }
                ReplyKind::Result { result } => {
                    if let Some(call) =
                        self.remote_pending.as_ref().filter(|call| call.id == reply.id)
                    {
                        let result = result.map_err(|err| self.explain(call.name, err));
                        self.finish_remote(result);
                    } else {
                        let asked = self.user_requests.iter().position(|call| call.id == reply.id);
                        let name = asked.map_or("that", |at| self.user_requests.remove(at).name);
                        let result = result.map_err(|err| self.explain(name, err));
                        self.show_result(result);
                    }
                }
                ReplyKind::Hello { .. } => {}
            }
        }
        if disconnected {
            let why = self
                .runner
                .as_ref()
                .and_then(RunnerClient::disconnect_reason)
                .unwrap_or_else(|| "the connection was lost".to_string());
            self.runner = None;
            self.snapshot_pending = None;
            // A runner that answered is alive, and its tasks are still its own.
            self.runner_lost = why.starts_with(runner::UNREADABLE_REPLY);
            let what = if self.runner_lost {
                "Lost the connection to the task runner; its tasks keep running"
            } else {
                self.board.mark_interrupted();
                "The task runner stopped; unfinished tasks were stopped"
            };
            self.log.event("disconnected", &[("reason", &why)]);
            let log = self
                .log
                .path()
                .map(|path| format!(" See {}.", path.display()))
                .unwrap_or_default();
            self.system(format!("{what}. Reason: {why}.{log}"));
            for call in std::mem::take(&mut self.user_requests) {
                self.system(format!("No reply to {}: {why}. Check before retrying.", call.name));
            }
            self.finish_remote(Err(format!(
                "{why}; the call may or may not have been carried out, so check list_tasks \
                 before retrying"
            )));
        } else {
            self.expire_requests();
        }
    }

    /// Gives the waiting board call its result, if one is waiting.
    fn finish_remote(&mut self, result: Result<String, String>) {
        if self.remote_pending.take().is_none() {
            return;
        }
        let text = result.unwrap_or_else(|err| format!("Error: {err}"));
        self.chat.push_tool_result(text);
        self.chat.advance_tools();
    }

    /// Shows the reply to a request of the user's.
    fn show_result(&mut self, result: Result<String, String>) {
        match result {
            Ok(text) if !text.is_empty() => self.set_notice(text),
            Err(err) => self.set_error(format!("Could not do that: {err}")),
            _ => {}
        }
    }

    /// Puts an old runner's parse error in words the user can act on.
    fn explain(&self, name: &str, err: String) -> String {
        // The runner's parse message can quote prompt text, so it is not logged.
        let logged = if err.starts_with("bad request") { "bad request" } else { &err };
        self.log.event("request_failed", &[("call", name), ("error", logged)]);
        let other_build =
            self.runner_outdated || self.runner_protocol < runner::PROTOCOL_VERSION;
        if other_build && err.starts_with("bad request") {
            return format!(
                "the task runner runs a different dani build and does not support `{name}`; it \
                 is replaced when its tasks finish"
            );
        }
        err
    }

    /// Gives up on requests the runner has not answered in time.
    fn expire_requests(&mut self) {
        let limit = |name: &str| {
            self.runner_timeout * if name == "delete_task" { 10 } else { 1 }
        };
        let late = |call: &PendingCall| call.since.elapsed() >= limit(call.name);
        let remote = self.remote_pending.as_ref().filter(|call| late(call)).map(|call| call.name);
        let asked: Vec<&str> =
            self.user_requests.iter().filter(|call| late(call)).map(|call| call.name).collect();
        let silent = self.snapshot_pending.is_some()
            && !self.silent_reported
            && self.snapshot_since.elapsed() >= self.runner_timeout;
        let limit = self.runner_timeout;
        self.user_requests
            .retain(|call| call.since.elapsed() < limit || call.name == "delete_task");
        let told = |name: &str| {
            format!(
                "the task runner did not answer {name} in time; it may still be carried out, so \
                 check list_tasks before retrying"
            )
        };
        for name in asked {
            self.log.event("timeout", &[("call", name)]);
            self.set_error(told(name));
        }
        if let Some(name) = remote {
            self.log.event("timeout", &[("call", name)]);
            self.finish_remote(Err(told(name)));
        }
        if silent {
            self.silent_reported = true;
            self.log.event("timeout", &[("call", "snapshot")]);
            self.system("The task runner is not responding.".to_string());
        }
    }

    /// Sends a request of the user's to the runner and waits for its reply.
    fn ask_runner(&mut self, name: &'static str, request: Request) -> bool {
        if !self.ensure_runner() {
            return false;
        }
        let Some(client) = self.runner.as_mut() else { return false };
        let id = client.send(request);
        self.user_requests.push(PendingCall { id, name, since: Instant::now() });
        true
    }

    /// Restarts a task from a step, through the runner or locally in tests.
    pub fn request_restart(&mut self, task: usize, step: Option<usize>, model: Option<String>) {
        if !self.runner_enabled {
            let result = self.board.restart(task, step, model.as_deref(), &self.chat);
            return self.show_result(result);
        }
        self.request_step("restart", Request::Restart { task, step, model });
    }

    /// Stops a task if it is still at `step`.
    pub fn request_stop_step(&mut self, task: usize, step: usize) {
        if !self.runner_enabled {
            let result = self.board.stop_step(task, step);
            return self.show_result(result);
        }
        self.request_step("stop_step", Request::StopStep { task, step });
    }

    fn request_step(&mut self, name: &'static str, request: Request) {
        if !self.ensure_runner() {
            return self.set_error("Could not reach the task runner.".to_string());
        }
        if self.runner_protocol < runner::PROTOCOL_VERSION {
            return self.set_error(format!(
                "The task runner runs an older dani build without {name}; it is replaced when \
                 its tasks finish."
            ));
        }
        if self.ask_runner(name, request) {
            self.set_notice("Sent to the task runner.".to_string());
        }
    }

    /// Moves agents along and passes on what they need or report.
    pub fn poll_tasks(&mut self) {
        let root = self.chat.cyber_state_root.clone();
        let cwd = self.chat.cwd.clone();
        let cyber_active = self.chat.is_cyber_profile()
            || self.board.tasks.iter().any(|task| {
                !matches!(
                    task.state,
                    crate::tasks::State::Done
                        | crate::tasks::State::Stopped
                        | crate::tasks::State::Failed
                ) && task.steps.iter().any(|step| {
                    step.worker
                        .split(['#', '@'])
                        .next()
                        .is_some_and(|name| name == "cyber" || name.starts_with("cyber-"))
                        || step.chat.as_ref().is_some_and(|chat| chat.is_cyber_profile())
                })
            });
        let stopped = cyber_active
            && (crate::governor::global_stop_active(&root)
                || crate::governor::engagement_stop_active(&root, &cwd));
        if stopped && !self.kill_switch_noticed {
            self.kill_switch_noticed = true;
            if self.chat.is_cyber_profile() && self.busy() {
                self.interrupt();
            }
            // Local board polls and the detached runner observe the flag and
            // stop cyber workers themselves; non-cyber work is untouched.
            self.system(format!(
                "Kill switch is active ({}); cyber tools and workers are stopped. \
                 Resume with `/resume` or `dani cyber resume`.",
                crate::governor::global_stop_path(&root).display()
            ));
        } else if !stopped {
            self.kill_switch_noticed = false;
        }
        if let Some(call) = self.chat.board_call.take() {
            let mut handled = false;
            if self.runner_enabled {
                if self.ensure_runner() {
                    match BoardCall::from_tool(&call) {
                        Some(board_call) => {
                            let context = self.main_context();
                            if let Some(client) = self.runner.as_mut() {
                                let id = client.send(Request::Handle { call: board_call, context });
                                let since = Instant::now();
                                self.remote_pending =
                                    Some(PendingCall { id, name: call.name(), since });
                                handled = true;
                            }
                        }
                        None => {
                            let name = call.name();
                            self.chat.push_tool_result(format!(
                                "Error: {name} cannot be carried out by the task runner."
                            ));
                            self.chat.advance_tools();
                            handled = true;
                        }
                    }
                } else {
                    let why = self.runner_error.take().unwrap_or_default();
                    self.chat.push_tool_result(format!(
                        "Error: {} was not run: could not start the task runner: {why}",
                        call.name()
                    ));
                    self.chat.advance_tools();
                    handled = true;
                }
            } else if let tools::ToolCall::DeleteTask { tasks } = &call {
                let job = self.delete_tasks(tasks);
                self.chat.run_job(call.clone(), move |_| job());
                handled = true;
            }
            if !handled {
                let result = self.board.handle(&call, &self.chat);
                self.chat.push_tool_result(result);
                self.chat.advance_tools();
            }
        }
        if self.runner_enabled && self.runner.is_some() {
            self.poll_runner();
        } else if !self.runner_lost {
            self.board.poll(&self.chat);
        }
        if self.agent_prompt.is_some_and(|id| !self.board.task(id).is_some_and(Task::needs_user)) {
            self.agent_prompt = None;
        }
        // An approval or question that pops up mid-sentence would take the next
        // key as its answer, so it waits until the user is not typing.
        let quiet = self.input.is_empty()
            // Its Enter must not answer an approval that pops up meanwhile.
            && self.sidebar.confirm.is_none()
            && self.tick.saturating_sub(self.last_key_tick) >= 10
            && self.pending_tool.is_none()
            && self.question.is_none()
            && self.picker.is_none()
            && self.commands.is_none()
            && self.theme_picker.is_none()
            && self.settings.is_none()
            && self.sessions.is_none()
            && self.compact.is_none();
        if self.agent_prompt.is_none() && quiet {
            self.agent_prompt = self.board.needs_user();
        }

        if let Some(review) = self.chat.poll_review() {
            self.system(review.clone());
            self.pending_notices.push(review);
        }

        // What the user queued goes first.
        if !self.awaiting() && self.queue.is_empty() {
            let mut notices = std::mem::take(&mut self.pending_notices);
            notices.append(&mut self.board.notices);
            if !notices.is_empty() {
                self.chat.send_notices(notices);
            }
        }
    }

    /// Sends a message to a task through the runner, or locally in tests.
    pub fn send_task_message(&mut self, id: usize, agent: Option<&str>, text: &str) -> Result<String, String> {
        if self.runner_enabled {
            let request = Request::Message {
                task: id,
                agent: agent.map(str::to_string),
                message: text.to_string(),
            };
            if !self.ask_runner("message", request) {
                return Err("the task runner is not available".to_string());
            }
            return Ok("Message sent to the agent.".to_string());
        }
        self.board.message(id, agent, text)
    }

    /// Stops a task through the runner, or locally in tests.
    pub fn request_stop_task(&mut self, id: usize) -> String {
        if self.runner_enabled {
            if self.ask_runner("stop", Request::Stop { task: id }) {
                return format!("Stopping task {id}.");
            }
            return "Could not reach the task runner.".to_string();
        }
        self.board.stop(id).unwrap_or_else(|err| format!("Could not stop it: {err}"))
    }

    /// The chat that may ask the user something now, and the agent's name when
    /// it is not the main one.
    fn prompting(&self) -> Option<(&Conversation, Option<String>)> {
        let Some(id) = self.agent_prompt else {
            return Some((&self.chat, None));
        };
        let task = self.board.task(id)?;
        let who = format!("{} · task {}: {}", task.step().worker, task.id, task.title);
        Some((task.step().chat.as_ref()?, Some(who)))
    }

    fn prompting_mut(&mut self) -> Option<&mut Conversation> {
        match self.agent_prompt {
            Some(id) => self.board.chat_mut(id),
            None => Some(&mut self.chat),
        }
    }

    /// The chat whose tool call is up for approval.
    pub fn approval(&self) -> Option<(&Conversation, Option<String>)> {
        self.prompting().filter(|(chat, _)| chat.pending_tool.is_some())
    }

    /// The question on screen, from the main chat or an agent.
    pub fn open_question(&self) -> Option<(&question::Prompt, Option<String>)> {
        let (chat, who) = self.prompting()?;
        Some((chat.question.as_ref()?, who))
    }

    fn open_question_mut(&mut self) -> Option<&mut question::Prompt> {
        self.prompting_mut()?.question.as_mut()
    }

    fn show_tasks(&mut self) {
        if self.board.tasks.is_empty() {
            let text = format!(
                "No tasks yet. Ask for one, such as \"use a planner, a coder and a \
                 reviewer for these fixes\". Agents: {}. Any of them can use any model.",
                self.board.defs.iter().map(|def| def.name.as_str()).collect::<Vec<_>>().join(", ")
            );
            // Pressing the key again should not repeat it.
            if self.messages.last().is_none_or(|message| message.text != text) {
                self.system(text);
            }
            return;
        }
        self.toggle_sidebar();
    }

    /// Leaves the TUI. Background tasks keep running in the detached runner;
    /// `/stop-tasks` stops them explicitly.
    fn quit(&mut self) {
        self.should_quit = true;
    }

    /// Engages the global cyber kill switch: writes the host-side STOP flag,
    /// interrupts the active turn and stops every task/worker.
    pub fn engage_kill_switch(&mut self) {
        let root = self.chat.cyber_state_root.clone();
        match crate::governor::set_global_stop(&root) {
            Ok(path) => {
                self.kill_switch_noticed = true;
                if self.busy() {
                    self.interrupt();
                }
                // Local board polls and the detached runner observe the STOP
                // flag and stop cyber workers; non-cyber work is untouched.
                self.system(format!(
                    "Kill switch engaged ({}). Cyber tools and workers are stopped until \
                     `/resume` or `dani cyber resume`.",
                    path.display()
                ));
            }
            Err(err) => self.system(format!("Could not engage kill switch: {err}")),
        }
    }

    /// Releases the global kill switch and this project's engagement flag.
    pub fn release_kill_switch(&mut self) {
        let root = self.chat.cyber_state_root.clone();
        let cwd = self.chat.cwd.clone();
        match crate::governor::clear_global_stop(&root)
            .and_then(|()| crate::governor::clear_engagement_stop(&root, &cwd))
        {
            Ok(()) => {
                self.kill_switch_noticed = false;
                self.system("Kill switch released.".to_string());
            }
            Err(err) => self.system(format!("Could not release kill switch: {err}")),
        }
    }

    fn stop_all_tasks(&mut self) {
        if self.runner_enabled {
            if self.ask_runner("shutdown", Request::Shutdown) {
                self.system("Stopped all tasks and the task runner.".to_string());
            } else {
                self.system("Could not reach the task runner.".to_string());
            }
        } else {
            self.board.stop_all();
            self.system("Stopped all tasks.".to_string());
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

    /// The provider whose interface is on screen. It decides looks and keys
    /// only; requests, modes and effort follow `provider`.
    pub fn style(&self) -> ProviderId {
        if self.unified { ProviderId::Claude } else { self.provider }
    }

    /// The command palette rows, each with its index in `COMMANDS`. Unified
    /// mode has no providers to switch between.
    pub fn palette(&self) -> Vec<(usize, &'static str, &'static str)> {
        COMMANDS
            .iter()
            .enumerate()
            .filter(|(index, _)| !(self.unified && *index == 1))
            .map(|(index, &(name, description))| match index {
                0 if self.unified => (index, name, "Choose a model from any provider"),
                _ => (index, name, description),
            })
            .collect()
    }

    pub fn spinner(&self) -> &'static str {
        const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        FRAMES[(self.tick as usize / 2) % FRAMES.len()]
    }

    /// Parsed tool calls (or the unreadable-call offset) for one message,
    /// cached until the message content changes.
    pub fn parsed_reply(
        &self,
        index: usize,
        message: &ChatMessage,
    ) -> (Option<Rc<tools::ParsedReply>>, Option<usize>) {
        let bytes = message.text.as_bytes();
        // First and last 8 bytes, zero-padded.
        let mut head = [0u8; 8];
        let mut tail = [0u8; 8];
        let len = bytes.len().min(8);
        head[..len].copy_from_slice(&bytes[..len]);
        tail[8 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
        let mut cache = self.parsed_cache.borrow_mut();
        if cache.len() != self.messages.len() {
            cache.resize_with(self.messages.len(), || None);
        }
        let fresh = cache[index].as_ref().is_some_and(|entry| {
            entry.len == message.text.len()
                && entry.calls == message.calls.len()
                && entry.native == message.native
                && entry.head == head
                && entry.tail == tail
        });
        if !fresh {
            let parsed = if message.calls.is_empty() {
                tools::parse(&message.text).map(Rc::new)
            } else {
                Some(Rc::new(tools::ParsedReply {
                    text: message.text.clone(),
                    calls: message.calls.clone(),
                }))
            };
            let broken = if parsed.is_none() {
                message.broken_call()
            } else {
                None
            };
            cache[index] = Some(ParsedEntry {
                len: message.text.len(),
                calls: message.calls.len(),
                native: message.native,
                head,
                tail,
                parsed,
                broken,
            });
        }
        let entry = cache[index].as_ref().expect("filled above");
        (entry.parsed.clone(), entry.broken)
    }

    /// True while the draft is a `!` shell command: the leading `!` is the
    /// shell-mode marker, drawn by the prompt instead of the input text.
    /// While the panel takes the prompt for an agent, `!` is plain text.
    pub fn shell_mode(&self) -> bool {
        self.input.starts_with('!') && self.message_target().is_none()
    }

    /// In shell mode the leading `!` is the prompt marker, not editable text,
    /// so the cursor never sits in front of it.
    fn keep_cursor_after_shell_marker(&mut self) {
        if self.shell_mode() && self.input.cursor() == 0 {
            self.input.right();
        }
    }

    /// Deletes the word before the cursor in the chat input.
    fn delete_word(&mut self) {
        self.keep_cursor_after_shell_marker();
        self.input.delete_word_backward();
        self.keep_cursor_after_shell_marker();
        self.slash_selected = 0;
    }

    pub fn cursor_visible(&self) -> bool {
        let idle = self.tick.saturating_sub(self.last_key_tick);
        idle < 5 || (self.tick / 5) % 2 == 0
    }

    pub fn active_notice(&self) -> Option<&str> {
        let (text, expires) = self.notice.as_ref()?;
        (Instant::now() < *expires).then_some(text.as_str())
    }

    /// A notice that stays long enough to be read.
    pub fn set_error(&mut self, text: String) {
        self.notice = Some((text, Instant::now() + Duration::from_secs(10)));
    }

    pub fn set_notice(&mut self, text: String) {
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
        let at = (mouse.x, mouse.y);
        match mouse.kind {
            MouseKind::WheelUp => self.handle_wheel(1, at),
            MouseKind::WheelDown => self.handle_wheel(-1, at),
            MouseKind::Down => {
                if !self.overlay.get().contains(at.into())
                    && self.jump_area.get().contains(at.into())
                {
                    self.scroll = 0;
                    self.selection = None;
                    self.last_click = None;
                    return;
                }
                if !self.overlay.get().contains(at.into()) && self.mic_area.contains(at.into()) {
                    self.selection = None;
                    self.toggle_voice();
                    return;
                }
                let settings_hidden = self.open_question().is_some() || self.approval().is_some();
                if !settings_hidden
                    && self.settings.as_ref().is_some_and(|settings| {
                        settings.save_area.get().contains(at.into())
                    })
                {
                    self.selection = None;
                    self.save_current_settings();
                    return;
                }
                let section = if settings_hidden {
                    None
                } else {
                    self.settings.as_ref().and_then(|settings| {
                        settings
                            .section_areas
                            .iter()
                            .position(|area| area.get().contains(at.into()))
                    })
                };
                if let Some(index) = section {
                    self.selection = None;
                    if let Some(settings) = &mut self.settings {
                        settings.select_section(SettingsSection::ALL[index]);
                        settings.focus = SettingsFocus::Sidebar;
                    }
                    return;
                }
                if self.open_question().is_none()
                    && self.approval().is_none()
                    && self.click_compact(at)
                {
                    self.selection = None;
                    return;
                }
                if self.click_usage(at) {
                    self.selection = None;
                    return;
                }
                if !self.overlay.get().contains(at.into()) && self.click_sidebar(at) {
                    return;
                }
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
                    _ if self.style() == ProviderId::OpencodeGo => Unit::Char,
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

    /// Routes the wheel to what is under the pointer: `direction` is +1 for
    /// up and -1 for down. Popups and sheets take it instead of what they
    /// cover, and the keyboard focus never changes.
    fn handle_wheel(&mut self, direction: i32, at: (u16, u16)) {
        let overlay = self.overlay.get();
        let on_overlay = !overlay.is_empty() && overlay.contains(at.into());
        if self.usage.is_some() {
            if on_overlay {
                self.wheel_usage(direction);
            }
            return;
        }
        // The `/compact` model list keeps its wheel behaviour while the
        // pointer is on it.
        if self.compact.is_some()
            && self.open_question().is_none()
            && self.approval().is_none()
            && self.settings.is_none()
            && self.sessions.is_none()
            && self.theme_picker.is_none()
            && self.commands.is_none()
            && self.picker.is_none()
            && on_overlay
        {
            let code = if direction > 0 { 'w' } else { 's' };
            self.handle_compact_key(KeyEvent::new(KeyCode::Char(code), KeyModifiers::ALT));
            return;
        }
        // Never scroll what a popup or sheet covers.
        let modal = self.open_question().is_some()
            || self.approval().is_some()
            || self.settings.is_some()
            || self.theme_picker.is_some()
            || self.sessions.is_some()
            || self.compact.is_some()
            || self.commands.is_some()
            || self.picker.is_some()
            || self.usage.is_some();
        if modal || on_overlay {
            return;
        }
        if self.sidebar.area.contains(at.into()) {
            self.wheel_sidebar(direction);
        } else if self.transcript_area.contains(at.into()) {
            if direction > 0 {
                self.scroll_up(3);
            } else {
                self.scroll_down(3);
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
        } else if over(self.sidebar.area) {
            Region::Screen(self.sidebar.area)
        } else if over(self.transcript_area) {
            Region::Transcript
        } else if self.open_question().is_none() && over(self.input_area) {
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
        let opencode = self.style() == ProviderId::OpencodeGo;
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
        self.sidebar.confirm = None;
        self.last_key_tick = self.tick;
        self.cancel_voice_send();

        let style = self.style();
        if let Some(prompt) = self.open_question_mut() {
            prompt.paste(&raw, style);
            return;
        }

        if self.pending_tool.is_some() {
            return;
        }

        if let Some(settings) = &mut self.settings {
            settings.paste(&raw);
            return;
        }

        if self.compact.is_some() {
            self.paste_into_compact(&raw);
            return;
        }

        if self.theme_picker.is_some()
            || self.sessions.is_some()
            || self.commands.is_some()
            || self.usage.is_some()
        {
            return;
        }

        let filters = self.unified || self.provider != ProviderId::Claude;
        if let Some(picker) = &mut self.picker {
            if filters {
                let cleaned = raw.replace(['\r', '\n'], " ");
                picker.query.push_str(cleaned.trim());
                picker.selected = 0;
            }
            return;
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
        self.input.insert_str(&normalized);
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
                self.input.insert_str(&normalized);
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

    /// Stops waiting for the runner and ends the main chat's turn.
    fn abandon_remote(&mut self) {
        if self.remote_pending.take().is_none() {
            return;
        }
        // Not `finish_remote`: that would go on to the next call of the reply.
        self.chat.tool_queue.clear();
        self.chat.push_tool_result(
            "Error: the user stopped waiting for the task runner; the call may still be \
             carried out"
                .to_string(),
        );
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        self.last_key_tick = self.tick;
        // Any key calls off a spoken send; Esc does nothing more then.
        if self.cancel_voice_send() && key.code == KeyCode::Esc {
            return;
        }

        // A pending restart or stop takes its keys before anything can pop up
        // over it.
        if self.handle_confirm_key(&key) {
            return;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if self.busy() {
                self.interrupt();
            } else if self.remote_pending.is_some() {
                self.abandon_remote();
            } else if self.open_question().is_some() {
                self.close_question(Outcome::Cancel);
            }
            return;
        }

        // Global shortcuts: jump to the bottom from the chat and its popups.
        if (key.code == KeyCode::Enter && key.modifiers.contains(KeyModifiers::CONTROL))
            || (key.code == KeyCode::Char('g') && key.modifiers.contains(KeyModifiers::ALT))
        {
            self.scroll = 0;
            return;
        }

        if self.open_question().is_some() {
            self.handle_question_key(key);
            return;
        }

        if self.approval().is_some() {
            self.handle_tool_confirm_key(key);
            return;
        }

        if self.settings.is_some() {
            self.handle_settings_key(key);
            return;
        }

        if self.theme_picker.is_some() {
            self.handle_theme_key(key);
            return;
        }

        if self.sessions.is_some() {
            self.handle_sessions_key(key);
            return;
        }

        if self.compact.is_some() {
            self.handle_compact_key(key);
            return;
        }

        if self.usage.is_some() {
            self.handle_usage_key(&key);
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

        if key.code == KeyCode::Char('p') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.commands = Some(CommandPalette { selected: 0 });
            return;
        }

        if key.code == KeyCode::Char('t') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.show_tasks();
            return;
        }

        if key.code == KeyCode::Char('k') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.engage_kill_switch();
            return;
        }

        if is_mode_switch(&key) {
            self.cycle_mode();
            return;
        }

        if self.handle_sidebar_key(&key) {
            return;
        }

        if self.handle_slash_key(&key) {
            return;
        }

        match key.code {
            KeyCode::Esc => {
                if self.shell_mode() {
                    self.input.clear();
                    self.notice = None;
                } else if self.busy() {
                    self.interrupt();
                } else if self.remote_pending.is_some() {
                    self.abandon_remote();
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
                self.input.insert_char('\n');
            }
            KeyCode::Char('j') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.input.insert_char('\n');
            }
            KeyCode::Enter => self.submit(),
            KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.delete_word();
            }
            KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::ALT) => {
                self.scroll_up(3)
            }
            KeyCode::Char('s') if key.modifiers.contains(KeyModifiers::ALT) => {
                self.scroll_down(3)
            }
            KeyCode::PageUp => self.scroll_up(10),
            KeyCode::PageDown => self.scroll_down(10),
            KeyCode::Up if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.scroll_up(1)
            }
            KeyCode::Down if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.scroll_down(1)
            }
            KeyCode::Up => {
                self.input.up();
                self.keep_cursor_after_shell_marker();
            }
            KeyCode::Down => {
                self.input.down();
                self.keep_cursor_after_shell_marker();
            }
            KeyCode::Left => {
                self.input.left();
                self.keep_cursor_after_shell_marker();
            }
            KeyCode::Right => self.input.right(),
            KeyCode::Home if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.scroll = u16::MAX;
            }
            KeyCode::End if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.scroll = 0;
            }
            KeyCode::Home => {
                self.input.home();
                self.keep_cursor_after_shell_marker();
            }
            KeyCode::End => self.input.end(),
            KeyCode::Delete => {
                self.keep_cursor_after_shell_marker();
                self.input.delete();
                self.slash_selected = 0;
            }
            KeyCode::Backspace
                if key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.delete_word();
            }
            KeyCode::Backspace => {
                self.keep_cursor_after_shell_marker();
                if !self.input.backspace()
                    && self.input.is_empty()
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
                self.keep_cursor_after_shell_marker();
                self.input.insert_char(c);
                self.slash_selected = 0;
            }
            _ => {}
        }
    }

    /// Slash commands currently suggested for the input, if the popup is open.
    pub fn slash_matches(&self) -> Vec<&'static SlashCommand> {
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
                self.input.set(if command.arg.is_some() {
                    format!("{} ", command.name)
                } else {
                    command.name.to_string()
                });
                self.slash_selected = 0;
            }
            KeyCode::Enter
                if !key
                    .modifiers
                    .intersects(KeyModifiers::SHIFT | KeyModifiers::ALT | KeyModifiers::CONTROL) =>
            {
                self.input.set(matches[selected].name);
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
        let len = self.palette().len() as isize;
        let Some(commands) = &mut self.commands else {
            return;
        };

        commands.selected = (commands.selected as isize + delta).rem_euclid(len) as usize;
    }

    fn execute_command(&mut self) {
        let Some(commands) = self.commands.take() else {
            return;
        };

        let Some(&(command, ..)) = self.palette().get(commands.selected) else {
            return;
        };
        match command {
            0 => self.open_picker(),
            1 => self.switch_provider(),
            2 => self.cycle_mode(),
            3 => self.cycle_effort(1),
            4 => self.open_theme_picker(),
            5 => self.show_tasks(),
            6 => self.command_compact(""),
            7 => self.show_help(),
            8 => self.open_usage(),
            9 => self.quit(),
            _ => {}
        }
    }

    /// The unified list takes every character as filter text, so Tab, not `s`,
    /// picks for this session only.
    fn handle_unified_picker_key(&mut self, key: KeyEvent) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => self.picker = None,
            KeyCode::Up => self.move_picker(-1),
            KeyCode::Down => self.move_picker(1),
            KeyCode::Left => self.cycle_effort(-1),
            KeyCode::Right => self.cycle_effort(1),
            KeyCode::Enter => self.accept_picker(false),
            KeyCode::Tab => self.accept_picker(true),
            KeyCode::Backspace => self.picker_backspace(),
            KeyCode::Char('u') if control => {
                if let Some(picker) = &mut self.picker {
                    picker.query.clear();
                    picker.selected = 0;
                }
            }
            KeyCode::Char(c) if !control && !key.modifiers.contains(KeyModifiers::ALT) => {
                self.picker_push(c);
            }
            _ => {}
        }
    }

    fn handle_picker_key(&mut self, key: KeyEvent) {
        if self.unified {
            return self.handle_unified_picker_key(key);
        }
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

    /// The rows of the model picker for what has been typed.
    pub fn picker_models(&self) -> Vec<&'static ModelInfo> {
        if self.unified {
            catalog::rank_models(self.picker_query())
        } else {
            catalog::search_models(self.provider, self.picker_query())
        }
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
        let listed = if self.unified {
            catalog::rank_models("")
        } else {
            catalog::models_for(self.provider).collect()
        };
        let selected = listed
            .iter()
            .position(|model| model.provider == self.provider && model.id == self.model)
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
        let len = theme::THEMES.len();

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

    fn open_settings(&mut self) {
        self.picker = None;
        self.commands = None;
        let mut settings = Settings::new(config::credentials_path(), auth::openrouter_env_key());
        settings.unified = self.unified;
        self.settings = Some(settings);
    }

    fn handle_settings_key(&mut self, key: KeyEvent) {
        let mut save = false;
        let mut test = false;
        let mut close = false;
        {
            let Some(settings) = &mut self.settings else {
                return;
            };
            let control = key.modifiers.contains(KeyModifiers::CONTROL);
            let alt = key.modifiers.contains(KeyModifiers::ALT);

            // The model picker takes every key while it is open.
            if settings.task_picker.is_some() {
                match key.code {
                    KeyCode::Esc => settings.task_picker = None,
                    KeyCode::Up => settings.move_task_picker(-1),
                    KeyCode::Down => settings.move_task_picker(1),
                    KeyCode::Enter => settings.accept_task_picker(),
                    KeyCode::Backspace => settings.task_picker_backspace(),
                    KeyCode::Char('u') if control => {
                        if let Some(picker) = &mut settings.task_picker {
                            picker.query.clear();
                            picker.selected = 0;
                        }
                    }
                    KeyCode::Char(c) if !control && !alt && !c.is_control() => {
                        settings.task_picker_push(c);
                    }
                    _ => {}
                }
                return;
            }

            // In the lists h, j, k and l stand in for the arrows. The OpenRouter
            // field and the model search take them as text.
            let list_code = match key.code {
                KeyCode::Char('h') if !control && !alt => KeyCode::Left,
                KeyCode::Char('j') if !control && !alt => KeyCode::Down,
                KeyCode::Char('k') if !control && !alt => KeyCode::Up,
                KeyCode::Char('l') if !control && !alt => KeyCode::Right,
                code => code,
            };

            if control && key.code == KeyCode::Char('s') {
                save = true;
            } else {
                match key.code {
                    KeyCode::Esc => close = true,
                    KeyCode::Tab => {
                        settings.focus = match settings.focus {
                            SettingsFocus::Sidebar => SettingsFocus::Pane,
                            SettingsFocus::Pane => SettingsFocus::Sidebar,
                        };
                    }
                    _ => match settings.focus {
                        SettingsFocus::Sidebar => match list_code {
                            KeyCode::Up => settings.move_section(-1),
                            KeyCode::Down => settings.move_section(1),
                            KeyCode::Right | KeyCode::Enter => {
                                settings.focus = SettingsFocus::Pane;
                            }
                            _ => {}
                        },
                        SettingsFocus::Pane => match settings.section {
                            SettingsSection::Interface => match list_code {
                                KeyCode::Left => settings.focus = SettingsFocus::Sidebar,
                                KeyCode::Up | KeyCode::Down => {
                                    settings.interface_save = !settings.interface_save;
                                }
                                KeyCode::Enter | KeyCode::Char(' ') if settings.interface_save => {
                                    save = true;
                                }
                                KeyCode::Enter | KeyCode::Char(' ') => {
                                    settings.unified = !settings.unified;
                                }
                                _ => {}
                            },
                            SettingsSection::Tasks => match list_code {
                                KeyCode::Left => settings.focus = SettingsFocus::Sidebar,
                                KeyCode::Up => settings.move_task_control(-1),
                                KeyCode::Down => settings.move_task_control(1),
                                KeyCode::Enter | KeyCode::Char(' ') => {
                                    let current = settings.current_task_control();
                                    if current.role().is_some() {
                                        settings.open_task_picker(current);
                                    } else if current == TaskControl::Save {
                                        save = true;
                                    } else {
                                        settings.tasks.toggle(current);
                                    }
                                }
                                _ => {}
                            },
                            SettingsSection::OpenRouter => match key.code {
                                KeyCode::Enter => save = true,
                                KeyCode::Char('t') if control => test = true,
                                KeyCode::Char('u') if control => {
                                    settings.input.clear();
                                    settings.edited();
                                }
                                KeyCode::Char('w') if control => {
                                    settings.input.delete_word_backward();
                                    settings.edited();
                                }
                                KeyCode::Backspace if control || alt => {
                                    settings.input.delete_word_backward();
                                    settings.edited();
                                }
                                KeyCode::Char(c)
                                    if !key
                                        .modifiers
                                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                                        && !c.is_whitespace() =>
                                {
                                    settings.input.insert_char(c);
                                    settings.edited();
                                }
                                KeyCode::Backspace => {
                                    settings.input.backspace();
                                    settings.edited();
                                }
                                KeyCode::Delete => {
                                    settings.input.delete();
                                    settings.edited();
                                }
                                KeyCode::Left if settings.input.cursor() == 0 => {
                                    settings.focus = SettingsFocus::Sidebar;
                                }
                                KeyCode::Left => {
                                    settings.input.left();
                                    settings.untouched = false;
                                }
                                KeyCode::Right => {
                                    settings.input.right();
                                    settings.untouched = false;
                                }
                                KeyCode::Home => {
                                    settings.input.home();
                                    settings.untouched = false;
                                }
                                KeyCode::End => {
                                    settings.input.end();
                                    settings.untouched = false;
                                }
                                _ => {}
                            },
                        },
                    },
                }
            }
        }
        if close {
            self.settings = None;
        } else if save {
            self.save_current_settings();
        } else if test {
            self.test_settings_key();
        }
    }

    fn save_current_settings(&mut self) {
        match self.settings.as_ref().map(|settings| settings.section) {
            Some(SettingsSection::Tasks) => self.save_task_settings(),
            Some(SettingsSection::OpenRouter) => self.save_settings(),
            Some(SettingsSection::Interface) => self.save_interface_settings(),
            None => {}
        }
    }

    /// Writes the task defaults and closes the popup; a failure keeps it open.
    fn save_task_settings(&mut self) {
        let Some(settings) = &mut self.settings else {
            return;
        };
        let tasks = settings.tasks.to_settings();
        let saved = match &settings.config_path {
            Some(path) => config::save_tasks(path, &tasks).map_err(|err| err.to_string()),
            None => Err("no config directory".to_string()),
        };
        if let Err(err) = saved {
            let message = format!("Could not save task settings: {err}");
            settings.result = Some(message.clone());
            self.set_notice(message);
            return;
        }

        self.board.set_settings(tasks);
        // Send the new defaults to the task runner on the next poll.
        self.next_snapshot = 0;
        self.settings = None;
        self.set_notice("Task settings saved".to_string());
    }

    /// Writes and applies unified provider mode; a failure keeps the popup open.
    fn save_interface_settings(&mut self) {
        let Some(settings) = &mut self.settings else {
            return;
        };
        let unified = settings.unified;
        let saved = match &settings.config_path {
            Some(path) => {
                config::save_unified_providers(path, unified).map_err(|err| err.to_string())
            }
            None => Err("no config directory".to_string()),
        };
        if let Err(err) = saved {
            let message = format!("Could not save interface settings: {err}");
            settings.result = Some(message.clone());
            self.set_notice(message);
            return;
        }

        self.unified = unified;
        self.settings = None;
        let state = if unified { "on" } else { "off" };
        self.set_notice(format!("Unified provider mode {state}"));
    }

    /// Writes the draft and closes the popup; a failure keeps it open.
    fn save_settings(&mut self) {
        let Some(settings) = &mut self.settings else {
            return;
        };
        let saved = match &settings.path {
            Some(path) => config::save_openrouter_key(path, &settings.input)
                .map_err(|err| err.to_string()),
            None => Err("no config directory".to_string()),
        };
        if let Err(err) = saved {
            let message = format!("Could not save the OpenRouter key: {err}");
            settings.result = Some(message.clone());
            self.set_notice(message);
            return;
        }

        let mut notice = if settings.input.is_empty() {
            "OpenRouter key cleared from credentials.toml".to_string()
        } else {
            format!("OpenRouter key saved: {}", auth::mask_key(&settings.input))
        };
        if settings.source.starts_with("env") {
            notice.push_str(" (env still overrides)");
        }
        self.voice_ready = !settings.input.is_empty()
            || settings.env_key.as_deref().is_some_and(|key| !key.trim().is_empty());
        self.settings = None;
        self.set_notice(notice);
    }

    /// Tests the draft, or the environment key without one, off the UI thread.
    fn test_settings_key(&mut self) {
        let Some(settings) = &mut self.settings else {
            return;
        };
        let draft = Some(settings.input.to_string()).filter(|key| !key.is_empty());
        let env = settings.env_key.as_deref().map(str::trim).filter(|key| !key.is_empty());
        let Some(key) = draft.or_else(|| env.map(str::to_string)) else {
            settings.result = Some("No key to test.".to_string());
            return;
        };
        let (tx, rx) = channel();
        settings.test = Some(rx);
        settings.result = Some("Testing…".to_string());
        thread::spawn(move || {
            let _ = tx.send(llm::test_openrouter_key(&key));
            llm::wake();
        });
    }

    pub fn poll_settings(&mut self) {
        if let Some(settings) = &mut self.settings
            && let Some(rx) = &settings.test
        {
            match rx.try_recv() {
                Ok(result) => settings.result = Some(result),
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => settings.result = None,
            }
            settings.test = None;
        }
    }

    pub fn theme_slug(&self) -> &'static str {
        theme::THEMES[self.theme_choice.min(theme::THEMES.len() - 1)].0
    }

    /// The theme choice currently on screen: the highlighted picker row while
    /// the theme picker is open, else the committed choice.
    pub fn active_theme_choice(&self) -> usize {
        self.theme_picker
            .as_ref()
            .map_or(self.theme_choice, |picker| picker.selected)
    }

    fn save_preferences(&self) {
        // Keep the settings that are only edited by hand.
        let config = Config {
            provider: Some(self.provider.slug().to_string()),
            model: Some(self.model.to_string()),
            theme: Some(self.theme_slug().to_string()),
            ..config::load()
        };

        let _ = config::save(&config);
    }

    fn accept_picker(&mut self, session_only: bool) {
        let models = self.picker_models();
        let Some(picker) = self.picker.take() else {
            return;
        };

        if let Some(model) = models.get(picker.selected).copied() {
            self.select_model(model, !session_only);
        }
    }

    pub fn select_model(&mut self, model: &'static ModelInfo, persist: bool) {
        let changed = self.provider != model.provider || self.model != model.id;
        if self.unified && self.provider != model.provider {
            self.carry_mode(model.provider);
        }
        self.provider = model.provider;
        self.model = model.id;
        self.last_models[model.provider.index()] = model.id;
        if changed {
            self.chat.forget_antigravity();
        }
        if model.provider == ProviderId::Claude {
            self.next_usage_refresh = None;
        }

        if persist {
            self.save_preferences();
        }
    }

    /// Keeps the permission level when a model brings another provider, so
    /// that picking one never leaves plan mode behind.
    fn carry_mode(&mut self, next: ProviderId) {
        let modes = self.provider.modes();
        let permission = match modes[self.mode_index[self.provider.index()] % modes.len()] {
            "build" | "agent" => PermissionMode::Auto,
            "ask" => PermissionMode::Manual,
            // Anything unknown narrows to plan.
            mode => PermissionMode::parse(mode).unwrap_or(PermissionMode::Plan),
        };
        let wanted = permission.provider_mode(next);
        if let Some(index) = next.modes().iter().position(|mode| *mode == wanted) {
            self.mode_index[next.index()] = index;
        }
    }

    fn switch_provider(&mut self) {
        // In unified mode the provider comes with the model.
        if self.unified {
            if self.picker.is_none() && self.open_question().is_none() {
                self.open_picker();
            }
            return;
        }

        let next = ProviderId::ALL[(self.provider.index() + 1) % ProviderId::ALL.len()];
        let model_id = self.last_models[next.index()];
        let model =
            catalog::find_model(next, model_id).unwrap_or_else(|| catalog::default_model(next));

        self.picker = None;
        self.commands = None;
        self.select_model(model, true);
        let provider = self.provider;
        // The main chat may have a question waiting behind an agent's.
        if let Some(prompt) = &mut self.question {
            prompt.restyle(provider);
        }
        if let Some(prompt) = self.open_question_mut() {
            prompt.restyle(provider);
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
        let next = EFFORTS[(index + delta).rem_euclid(EFFORTS.len() as isize) as usize];
        if next != self.effort {
            self.effort = next;
            self.chat.forget_antigravity();
        }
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

        if text == "!" {
            self.set_notice("Usage: !<shell command>".to_string());
            return;
        }

        // A command takes no images; they stay for the next message.
        let images = if text.starts_with('!') {
            Vec::new()
        } else {
            std::mem::take(&mut self.attachments)
        };
        self.notice = None;

        if self.awaiting() || !self.queue.is_empty() {
            self.queue.push_back(QueuedPrompt {
                text,
                images,
                at: timestamp(),
            });
            return;
        }

        self.dispatch(QueuedPrompt { text, images, at: timestamp() });
    }

    /// Runs a `!` command here, or sends anything else to the model.
    fn dispatch(&mut self, prompt: QueuedPrompt) {
        match prompt.text.strip_prefix('!') {
            Some(command) => self.run_shell(command.trim()),
            None => self.send_prompt(prompt.text, prompt.images, prompt.at),
        }
    }

    /// Sends the oldest queued prompt once the current turn is over.
    pub fn poll_queue(&mut self) {
        if self.awaiting() {
            return;
        }
        if let Some(prompt) = self.queue.pop_front() {
            self.scroll = 0;
            self.dispatch(prompt);
        }
    }

    fn handle_tool_confirm_key(&mut self, key: KeyEvent) {
        // Only the Claude sheet draws numbered options with a highlight.
        let numbered = self.style() == ProviderId::Claude;
        let chat = match self.agent_prompt {
            Some(id) => match self.board.chat_mut(id) {
                Some(chat) => chat,
                None => return,
            },
            None => &mut self.chat,
        };
        let code = match key.code {
            // Modified Enter means "newline" or "queue", never "approve".
            KeyCode::Enter if !key.modifiers.is_empty() => return,
            KeyCode::Up | KeyCode::Down if numbered => {
                chat.deny_selected = !chat.deny_selected;
                return;
            }
            KeyCode::Enter if numbered && chat.deny_selected => KeyCode::Char('n'),
            KeyCode::Char('1') if numbered => KeyCode::Char('y'),
            KeyCode::Char('2') if numbered => KeyCode::Char('n'),
            code => code,
        };

        if self.runner_enabled && self.agent_prompt.is_some() {
            let approve = matches!(code, KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter);
            let deny = matches!(code, KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc);
            if approve || deny {
                if let Some(id) = self.agent_prompt {
                    // The prompt stays until there is a runner to tell.
                    if !self.ask_runner("approve", Request::Approve { task: id, approve }) {
                        return self.set_error("Could not reach the task runner.".to_string());
                    }
                    if let Some(chat) = self.board.chat_mut(id) {
                        chat.pending_tool = None;
                        chat.deny_selected = false;
                    }
                }
                self.agent_prompt = None;
            }
            return;
        }

        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                if let Some(call) = chat.pending_tool.take() {
                    chat.approve_tool(call);
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                if let Some(call) = chat.pending_tool.take() {
                    chat.record_user_denial(&call);
                    chat.push_tool_result(format!("User denied {}.", call.name()));
                    chat.advance_tools();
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
                let style = self.style();
                if let Some(prompt) = self.open_question_mut() {
                    let outcome = prompt.handle_key(key, style);
                    self.close_question(outcome);
                }
            }
        }
    }

    /// Sends the answers back. Declining ends the turn of the main chat; an
    /// agent goes on, as its task would otherwise pass for finished.
    fn close_question(&mut self, outcome: Outcome) {
        if outcome == Outcome::Open {
            return;
        }
        let provider = self.style();
        if self.runner_enabled
            && let Some(id) = self.agent_prompt
        {
            let result = if outcome == Outcome::Submit {
                self.board
                    .chat_mut(id)
                    .and_then(|chat| chat.question.as_ref().map(|prompt| prompt.result(provider)))
            } else {
                None
            };
            if !self.ask_runner("answer", Request::Answer { task: id, result }) {
                return self.set_error("Could not reach the task runner.".to_string());
            }
            if let Some(chat) = self.board.chat_mut(id) {
                chat.question = None;
                chat.scroll = 0;
            }
            self.agent_prompt = None;
            return;
        }
        let from_agent = self.agent_prompt.is_some();
        let Some(chat) = self.prompting_mut() else {
            return;
        };
        let Some(prompt) = chat.question.take() else {
            return;
        };
        chat.scroll = 0;
        if chat.sandbox_prompt.is_some() {
            if outcome == Outcome::Submit {
                let result = prompt.result(provider);
                chat.answer_sandbox_prompt(Some(&result));
            } else {
                chat.answer_sandbox_prompt(None);
            }
            self.agent_prompt = None;
            return;
        }
        if outcome == Outcome::Submit {
            let result = prompt.result(provider);
            chat.finish_question_ticket(&result);
            chat.push_tool_result(result);
            chat.advance_tools();
        } else if from_agent {
            let declined = format!(
                "{} Do nothing that needed their consent; otherwise take the sensible option \
                 and say so in your report.",
                question::DECLINED
            );
            chat.finish_question_ticket(&declined);
            chat.push_tool_result(declined);
            chat.advance_tools();
        } else {
            let declined = question::DECLINED.to_string();
            chat.finish_question_ticket(&declined);
            chat.push_tool_result(declined);
            chat.tool_queue.clear();
        }
        self.agent_prompt = None;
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

    fn run_command(&mut self, text: &str) {
        let (command, rest) = match text.split_once(char::is_whitespace) {
            Some((cmd, rest)) => (cmd, rest.trim()),
            None => (text, ""),
        };
        let argument = rest.split_whitespace().next();

        match command {
            "/model" | "/models" => self.command_model(argument),
            "/mode" => self.cycle_mode(),
            "/effort" => self.command_effort(argument),
            "/agents" | "/tasks" => self.show_tasks(),
            "/theme" | "/themes" => self.open_theme_picker(),
            "/settings" => self.open_settings(),
            "/usage" => self.open_usage(),
            "/sessions" => self.open_sessions(),
            "/compact" => self.command_compact(rest),
            "/review" => self.command_security_review(argument),
            "/guard" => self.command_guardrails(argument),
            "/clear" => self.clear_session(),
            "/commands" => self.commands = Some(CommandPalette { selected: 0 }),
            "/help" => self.show_help(),
            "/quit" | "/exit" => self.quit(),
            "/stop" => self.engage_kill_switch(),
            "/resume" => self.release_kill_switch(),
            "/stop-tasks" => self.stop_all_tasks(),
            other => self.system(format!("Unknown command {other}. Try /help.")),
        }
    }

    fn command_security_review(&mut self, base: Option<&str>) {
        match self.chat.review_on_demand(base) {
            Ok(()) => self.system("Security review started.".to_string()),
            Err(err) => self.system(err),
        }
    }

    /// `/guard [on|off]`: the session's switch, then what is in effect.
    fn command_guardrails(&mut self, argument: Option<&str>) {
        match argument {
            Some("on") => self.chat.guard.switch = Some(true),
            Some("off") => {
                self.chat.guard.switch = Some(false);
                self.chat.guard.cancel();
            }
            Some(_) => return self.system("Usage: /guard [on|off]".to_string()),
            None => {}
        }
        let text = crate::guardrails::Policy::load(&self.cwd, self.chat.guard.switch).describe();
        self.system(text);
    }

    fn command_model(&mut self, argument: Option<&str>) {
        let Some(target) = argument else {
            self.open_picker();
            return;
        };

        let labelled = self
            .unified
            .then(|| catalog::rank_models(""))
            .and_then(|models| {
                models
                    .into_iter()
                    .find(|model| catalog::unified_label(model).eq_ignore_ascii_case(target))
            });
        let result = if let Some(model) = labelled {
            Ok(model)
        } else if let Some((provider, model)) = target.split_once('/') {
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
            self.chat.system(format!("Effort set to {}.", self.chat.effort));
            return;
        };

        if let Some(effort) = EFFORTS.iter().find(|effort| **effort == value) {
            if self.effort != *effort {
                self.effort = *effort;
                self.chat.forget_antigravity();
            }
            self.chat.system(format!("Effort set to {}.", self.chat.effort));
        } else {
            self.system(format!(
                "Unknown effort '{value}'. Use low, medium, high or xhigh."
            ));
        }
    }

    /// Drops every message in the current session, stopping any work in flight.
    fn clear_session(&mut self) {
        self.cleanup_temp_images();
        self.chat.reset();
        self.board.forget_finished();
        self.attachments.clear();
        self.next_image_id = 1;
        self.notice = None;
        self.queue.clear();
    }

    pub fn cleanup_temp_images(&self) {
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
        if let Some(label) = self.session_label() {
            self.system(format!("Session: {label}"));
        }
        let switch = if self.unified { "Ctrl+O model list" } else { "Ctrl+O provider" };
        self.system(
            "Commands: /model, /mode, /effort, /sessions, /agents, /theme, /settings, /usage, /compact [@model] [instructions], /clear, /stop, /resume, /commands, /help, /quit, /exit. /settings holds task defaults and the OpenRouter API key. !<command> runs a shell command. Keys: Ctrl+V/Alt+V paste image (or drag-and-drop), Alt+Enter queue, Shift+Enter newline, Alt+G or clicking Jump to bottom jumps to bottom (Ctrl+Enter/Ctrl+End also jump to bottom), Ctrl+Home jump to top, Ctrl+O provider, Shift+Tab mode, Ctrl+T tasks, Ctrl+P commands, Ctrl+K cyber kill switch."
                .replace("Ctrl+O provider", switch),
        );
    }

}

impl Drop for App {
    fn drop(&mut self) {
        self.cleanup_temp_images();
    }
}

/// Keys that move the view and leave the text as it is. The mouse wheel has
/// its own event; keyboard Alt+W and Alt+S still scroll.
fn is_scroll(key: &KeyEvent) -> bool {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Char('w' | 's') => key.modifiers.contains(KeyModifiers::ALT),
        KeyCode::Up | KeyCode::Down => ctrl,
        KeyCode::PageUp | KeyCode::PageDown => true,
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
        assert_eq!(names("/").len(), 18);
        assert_eq!(names("/comp"), vec!["/compact"]);
        assert_eq!(names("/set"), vec!["/settings"]);
        assert_eq!(names("/sess"), vec!["/sessions"]);
        assert_eq!(names("/se"), vec!["/sessions", "/settings"]);
    }

    #[test]
    fn filters_by_prefix_then_substring() {
        assert_eq!(names("/mo"), vec!["/model", "/mode"]);
        assert_eq!(names("/e")[0], "/effort");
        assert_eq!(names("/lp"), vec!["/help"]);
        assert!(!names("/").contains(&"/attach"));
        assert!(names("/at").is_empty());
        assert!(!names("/a").contains(&"/attach"));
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
        let index = app.provider.index();
        app.mode_index[index] = manual.unwrap();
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
            untrusted_nonce: None,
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
    fn chats_of_equal_length_do_not_share_parsed_replies() {
        let reply = |command: &str| {
            tools::canonical_block("bash", &serde_json::json!({"command": command}))
        };
        let mut app = app_with_reply(&reply("cat a.txt"));
        let mut agent = app_with_reply(&reply("cat b.txt"));
        let shown = |app: &App| {
            let (parsed, _) = app.parsed_reply(0, &app.messages[0]);
            parsed.unwrap().calls[0].call.as_ref().unwrap().summary()
        };
        assert_eq!(shown(&app), "bash: cat a.txt");
        // The task panel swaps an agent's chat in to draw it.
        std::mem::swap(&mut app.chat, &mut agent.chat);
        assert_eq!(shown(&app), "bash: cat b.txt");
        std::mem::swap(&mut app.chat, &mut agent.chat);
        assert_eq!(shown(&app), "bash: cat a.txt");
    }

    #[test]
    fn counted_turns_match_the_history() {
        let mut app = app_with_reply(&two_commands());
        assert_eq!(app.chat_turn_count(), app.chat_history().len());
        app.push_tool_result("exit 0".into());
        assert_eq!(app.chat_turn_count(), app.chat_history().len());
        // A notice closes the call that never got a result.
        app.messages.push(ChatMessage {
            role: Role::Notice,
            text: "Task 1 \"x\" finished".into(),
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: None,
            by: None,
            untrusted_nonce: None,
        });
        assert_eq!(app.chat_history().len(), 4);
        assert_eq!(app.chat_turn_count(), 4);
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
            untrusted_nonce: None,
        });

        let turns = app.chat_history();
        let calls = &turns[0].native.as_ref().unwrap().calls;
        assert_eq!(turns[1].tool_call_id.as_ref(), Some(&calls[0].id));
        assert_eq!(turns[2].tool_call_id.as_ref(), Some(&calls[1].id));
        assert!(turns[2].text.ends_with("check first."));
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
            untrusted_nonce: None,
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
            untrusted_nonce: None,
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
            untrusted_nonce: None,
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
        let initial_messages = app.messages.len();

        app.handle_paste("line one\r\nline two".to_string());
        assert_eq!(app.input, "line one\nline two");
        assert!(app.attachments.is_empty());
        assert_eq!(app.messages.len(), initial_messages);
    }

    #[test]
    fn slash_attach_is_an_unknown_command_and_does_not_attach_or_run_shell() {
        let mut app = App::new();
        app.streaming = true;
        let initial_messages = app.messages.len();

        app.input = "/attach assets/logo-pixel.png".into();
        app.submit();
        assert!(app.attachments.is_empty());
        assert!(app.queue.is_empty());
        assert_eq!(app.messages.len(), initial_messages + 1);
        assert_eq!(
            app.messages.last().unwrap().text,
            "Unknown command /attach. Try /help."
        );
        assert!(app.input.is_empty());
    }

    #[test]
    fn help_text_does_not_list_attach() {
        let mut app = App::new();
        app.run_command("/help");
        let help = &app.messages.last().unwrap().text;
        assert!(!help.contains("/attach"));
        assert!(help.contains("Ctrl+V/Alt+V paste image"));
    }
}


#[cfg(test)]
mod input_cursor_tests {
    use super::*;

    fn chat() -> App {
        let app = App::new();
        app
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::from(code));
    }

    fn press_with(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
        app.handle_key(KeyEvent::new(code, modifiers));
    }

    #[test]
    fn arrow_keys_edit_the_input_and_leave_the_scroll_alone() {
        let mut app = chat();
        app.input = "abc\ndef".into();
        app.scroll = 4;

        press(&mut app, KeyCode::Up);
        assert_eq!((app.input.cursor(), app.scroll), (3, 4));
        press(&mut app, KeyCode::Down);
        assert_eq!((app.input.cursor(), app.scroll), (7, 4));
        press(&mut app, KeyCode::Home);
        assert_eq!((app.input.cursor(), app.scroll), (4, 4));
        press(&mut app, KeyCode::End);
        assert_eq!((app.input.cursor(), app.scroll), (7, 4));
        press(&mut app, KeyCode::Left);
        press(&mut app, KeyCode::Left);
        assert_eq!(app.input.cursor(), 5);
        press(&mut app, KeyCode::Right);
        assert_eq!(app.input.cursor(), 6);
        assert_eq!(app.scroll, 4);
    }

    #[test]
    fn typing_backspace_and_delete_work_at_the_cursor() {
        let mut app = chat();
        app.input = "abc".into();
        app.slash_selected = 2;

        press(&mut app, KeyCode::Left);
        press(&mut app, KeyCode::Char('X'));
        assert_eq!(app.input, "abXc");
        assert_eq!(app.input.cursor(), 3);
        assert_eq!(app.slash_selected, 0);

        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.input, "abc");
        assert_eq!(app.input.cursor(), 2);

        press(&mut app, KeyCode::Delete);
        assert_eq!(app.input, "ab");
        assert_eq!(app.input.cursor(), 2);
    }

    #[test]
    fn ctrl_w_alt_backspace_and_ctrl_backspace_delete_the_word_before_the_cursor() {
        let mut app = chat();
        app.input = "one two three".into();
        app.slash_selected = 2;
        press_with(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(app.input, "one two ");
        assert_eq!(app.input.cursor(), 8);
        assert_eq!(app.slash_selected, 0);

        app.slash_selected = 1;
        press_with(&mut app, KeyCode::Backspace, KeyModifiers::ALT);
        assert_eq!(app.input, "one ");
        assert_eq!(app.input.cursor(), 4);
        assert_eq!(app.slash_selected, 0);

        app.slash_selected = 1;
        press_with(&mut app, KeyCode::Backspace, KeyModifiers::CONTROL);
        assert_eq!(app.input, "");
        assert_eq!(app.input.cursor(), 0);
        assert_eq!(app.slash_selected, 0);

        // Alt+W still scrolls the transcript and leaves the draft alone.
        app.input = "keep me".into();
        press_with(&mut app, KeyCode::Char('w'), KeyModifiers::ALT);
        assert_eq!(app.input, "keep me");
        assert_eq!(app.input.cursor(), 7);
    }

    #[test]
    fn word_delete_works_in_slash_commands_and_keeps_the_shell_marker() {
        let mut app = chat();
        app.input = "/model claude".into();
        press_with(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(app.input, "/model ");
        assert_eq!(app.input.cursor(), 7);
        press_with(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(app.input, "");
        assert_eq!(app.input.cursor(), 0);

        app.input.set("!echo hello world");
        press_with(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(app.input, "!echo hello ");
        press_with(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(app.input, "!echo ");
        assert!(app.shell_mode());
        assert_eq!(app.input.cursor(), 6);
    }

    #[test]
    fn shift_enter_and_ctrl_j_insert_a_newline_at_the_cursor() {
        let mut app = chat();
        app.input = "ab".into();
        press(&mut app, KeyCode::Left);
        press_with(&mut app, KeyCode::Enter, KeyModifiers::SHIFT);
        assert_eq!(app.input, "a\nb");
        assert_eq!(app.input.cursor(), 2);
        press_with(&mut app, KeyCode::Char('j'), KeyModifiers::CONTROL);
        assert_eq!(app.input, "a\n\nb");
        assert_eq!(app.input.cursor(), 3);
    }

    #[test]
    fn backspace_at_the_start_keeps_attachments_while_text_remains() {
        let mut app = chat();
        app.handle_paste("'assets/logo-pixel.png'\n".to_string());
        assert_eq!(app.attachments.len(), 1);
        app.input = "hi".into();
        press(&mut app, KeyCode::Home);
        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.input, "hi");
        assert_eq!(app.attachments.len(), 1);
    }

    #[test]
    fn ctrl_up_and_ctrl_down_scroll_the_transcript() {
        let mut app = chat();
        app.input = "hello".into();
        app.scroll = 2;

        press_with(&mut app, KeyCode::Up, KeyModifiers::CONTROL);
        assert_eq!(app.scroll, 3);
        assert_eq!(app.input.cursor(), 5);
        press_with(&mut app, KeyCode::Down, KeyModifiers::CONTROL);
        assert_eq!(app.scroll, 2);
        assert_eq!(app.input.cursor(), 5);
    }

    #[test]
    fn only_ctrl_arrows_and_paging_count_as_scrolling() {
        assert!(is_scroll(&KeyEvent::new(KeyCode::Up, KeyModifiers::CONTROL)));
        assert!(is_scroll(&KeyEvent::new(KeyCode::Down, KeyModifiers::CONTROL)));
        assert!(!is_scroll(&KeyEvent::from(KeyCode::Up)));
        assert!(!is_scroll(&KeyEvent::from(KeyCode::Down)));
        assert!(!is_scroll(&KeyEvent::from(KeyCode::Home)));
        assert!(!is_scroll(&KeyEvent::from(KeyCode::End)));
        assert!(is_scroll(&KeyEvent::from(KeyCode::PageUp)));
        assert!(is_scroll(&KeyEvent::from(KeyCode::PageDown)));
        assert!(is_scroll(&KeyEvent::new(KeyCode::Char('w'), KeyModifiers::ALT)));
        assert!(is_scroll(&KeyEvent::new(KeyCode::Char('s'), KeyModifiers::ALT)));
        assert!(!is_scroll(&KeyEvent::new(KeyCode::Char('g'), KeyModifiers::ALT)));
    }
}

#[cfg(test)]
mod shell_tests {
    use super::*;
    use crate::llm::{ChatTurn, LlmEvent};
    use std::sync::{Arc, Mutex};

    /// A chat whose model answers "ok" and records the history it was sent.
    fn chat() -> (App, Arc<Mutex<Vec<Vec<ChatTurn>>>>) {
        let mut app = App::new();
        app.messages.clear();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        app.chat.backend = Arc::new(move |request, tx, _| {
            log.lock().unwrap().push(request.messages);
            let _ = tx.send(LlmEvent::Delta("ok".into()));
            let _ = tx.send(LlmEvent::Done);
        });
        (app, requests)
    }

    fn enter(app: &mut App, text: &str) {
        app.input.set(text);
        app.handle_key(KeyEvent::from(KeyCode::Enter));
    }

    fn settle(app: &mut App) {
        for _ in 0..2000 {
            app.poll_llm();
            app.poll_tool();
            app.poll_shell();
            app.poll_queue();
            if !app.awaiting() && app.queue.is_empty() {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("still busy");
    }

    #[test]
    fn command_runs_in_the_chat_folder_without_the_model() {
        let (mut app, requests) = chat();
        let dir = std::env::temp_dir().canonicalize().unwrap();
        app.chat.cwd = dir.clone();
        enter(&mut app, "!pwd; echo oops >&2; exit 3");
        assert!(app.busy() && !app.streaming && app.pending_tool.is_none());
        settle(&mut app);

        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.messages[0].role, Role::Shell);
        assert_eq!(app.messages[0].shell_command(), "pwd; echo oops >&2; exit 3");
        assert_eq!(app.messages[0].text, format!("exit 3\n{}\n\noops\n", dir.display()));
        assert!(requests.lock().unwrap().is_empty());
    }

    #[test]
    fn next_message_carries_every_command_once_and_in_order() {
        for provider in ProviderId::ALL {
            let (mut app, requests) = chat();
            enter(&mut app, "hi");
            settle(&mut app);
            enter(&mut app, "!echo first");
            // Typed while the first one runs, so both wait their turn.
            enter(&mut app, "!echo second");
            enter(&mut app, "what now?");
            app.provider = provider;
            settle(&mut app);
            enter(&mut app, "and then?");
            settle(&mut app);

            let requests = requests.lock().unwrap();
            assert_eq!(requests.len(), 3);
            let text = &requests[1][2].text;
            let at = |part: &str| text.find(part).unwrap_or_else(|| panic!("{part}: {text}"));
            assert!(at("$ echo first\nexit 0\nfirst") < at("$ echo second\nexit 0\nsecond"));
            assert!(text.ends_with("\n\nwhat now?"));

            let last = &requests[2];
            assert_eq!(last.len(), 5);
            assert!(last.windows(2).all(|pair| pair[0].role != pair[1].role));
            let all: String = last.iter().map(|turn| turn.text.as_str()).collect();
            assert_eq!(all.matches("$ echo first").count(), 1);
            assert_eq!(last[4].text, "and then?");
            assert_eq!(app.chat_turn_count(), app.chat_history().len());
        }
    }

    #[test]
    fn command_typed_during_a_turn_waits_for_it() {
        let (mut app, requests) = chat();
        enter(&mut app, "hi");
        enter(&mut app, "!echo later");
        assert!(app.shell.is_none());
        assert_eq!(app.queue.len(), 1);
        settle(&mut app);
        let roles: Vec<Role> = app.messages.iter().map(|message| message.role).collect();
        assert_eq!(roles, [Role::User, Role::Assistant, Role::Shell]);
        assert_eq!(app.messages[1].text, "ok");
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn escape_stops_a_command_and_keeps_its_output() {
        let (mut app, requests) = chat();
        enter(&mut app, "!echo started; sleep 30");
        thread::sleep(Duration::from_millis(500));
        let started = Instant::now();
        app.handle_key(KeyEvent::from(KeyCode::Esc));
        settle(&mut app);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(app.messages[0].text, "exit signal\nstarted\nInterrupted.");
        assert!(requests.lock().unwrap().is_empty());
    }

    #[test]
    fn bare_bang_does_nothing() {
        let (mut app, requests) = chat();
        enter(&mut app, " ! ");
        assert!(!app.awaiting() && app.messages.is_empty() && app.queue.is_empty());
        assert!(requests.lock().unwrap().is_empty());
    }

    #[test]
    fn typing_bang_enters_shell_mode_and_esc_or_backspace_exits_it() {
        let (mut app, requests) = chat();
        assert!(!app.shell_mode());

        for ch in "!ls".chars() {
            app.handle_key(KeyEvent::from(KeyCode::Char(ch)));
        }
        assert!(app.shell_mode());
        assert_eq!(app.input, "!ls");

        app.handle_key(KeyEvent::from(KeyCode::Esc));
        assert!(!app.shell_mode());
        assert!(app.input.is_empty() && app.messages.is_empty());
        assert!(requests.lock().unwrap().is_empty());

        app.handle_key(KeyEvent::from(KeyCode::Char('!')));
        assert!(app.shell_mode());
        app.handle_key(KeyEvent::from(KeyCode::Backspace));
        assert!(!app.shell_mode());
        assert!(app.input.is_empty());

        // A `!` anywhere but the first character is plain chat text.
        for ch in "hi!".chars() {
            app.handle_key(KeyEvent::from(KeyCode::Char(ch)));
        }
        assert!(!app.shell_mode());
    }

    #[test]
    fn enter_in_shell_mode_runs_the_command_and_leaves_shell_mode() {
        let (mut app, requests) = chat();
        for ch in "!echo shell".chars() {
            app.handle_key(KeyEvent::from(KeyCode::Char(ch)));
        }
        assert!(app.shell_mode());
        app.handle_key(KeyEvent::from(KeyCode::Enter));
        assert!(!app.shell_mode());
        assert!(app.input.is_empty());
        assert!(app.busy() && !app.streaming);
        settle(&mut app);

        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.messages[0].role, Role::Shell);
        assert_eq!(app.messages[0].shell_command(), "echo shell");
        assert!(app.messages[0].text.contains("exit 0\nshell"), "{}", app.messages[0].text);
        assert!(requests.lock().unwrap().is_empty());
    }

    #[test]
    fn navigation_keeps_the_cursor_after_the_shell_marker() {
        let (mut app, _) = chat();
        for ch in "!ls".chars() {
            app.handle_key(KeyEvent::from(KeyCode::Char(ch)));
        }

        app.handle_key(KeyEvent::from(KeyCode::Home));
        assert_eq!(app.input.cursor(), 1);
        app.handle_key(KeyEvent::from(KeyCode::Char('x')));
        assert_eq!(app.input, "!xls");
        assert!(app.shell_mode());

        // Delete removes the first command character, never the marker.
        app.input.set("!ls");
        app.handle_key(KeyEvent::from(KeyCode::Home));
        app.handle_key(KeyEvent::from(KeyCode::Delete));
        assert_eq!(app.input, "!s");
        assert!(app.shell_mode());

        app.input.set("!ls");
        for _ in 0..5 {
            app.handle_key(KeyEvent::from(KeyCode::Left));
        }
        assert_eq!((app.input.cursor(), app.input.as_str()), (1, "!ls"));
        app.handle_key(KeyEvent::from(KeyCode::Char('x')));
        assert_eq!(app.input, "!xls");
        assert!(app.shell_mode());

        // Up from the second line cannot land in front of the marker either.
        app.input.set("!a\nb");
        app.handle_key(KeyEvent::from(KeyCode::Home));
        app.handle_key(KeyEvent::from(KeyCode::Up));
        assert_eq!(app.input.cursor(), 1);
        app.handle_key(KeyEvent::from(KeyCode::Char('z')));
        assert_eq!(app.input, "!za\nb");
        assert!(app.shell_mode());

        // Backspace at byte 1 still removes the marker and leaves shell mode.
        app.input.set("!ls");
        app.handle_key(KeyEvent::from(KeyCode::Home));
        app.handle_key(KeyEvent::from(KeyCode::Backspace));
        assert_eq!(app.input, "ls");
        assert!(!app.shell_mode());
    }

    #[test]
    fn clear_drops_finished_running_and_queued_commands() {
        let (mut app, requests) = chat();
        enter(&mut app, "!echo old");
        settle(&mut app);
        enter(&mut app, "!sleep 30");
        enter(&mut app, "!echo queued");
        let cancel = app.shell.as_ref().unwrap().1.clone();
        app.run_command("/clear");
        assert!(cancel.load(std::sync::atomic::Ordering::Relaxed));
        assert!(!app.awaiting() && app.messages.is_empty() && app.queue.is_empty());

        enter(&mut app, "fresh");
        settle(&mut app);
        let requests = requests.lock().unwrap();
        assert_eq!(requests[0].len(), 1);
        assert_eq!(requests[0][0].text, "fresh");
    }

    #[test]
    fn commands_that_kill_dani_are_refused_in_the_transcript() {
        let (mut app, requests) = chat();
        enter(&mut app, "!kill -9 $PPID");
        settle(&mut app);
        assert_eq!(app.messages.len(), 1);
        assert_eq!(app.messages[0].role, Role::Shell);
        assert!(app.messages[0].text.contains("Refused"), "{}", app.messages[0].text);
        assert!(app.messages[0].text.contains("supervisor"));
        assert!(requests.lock().unwrap().is_empty());
    }
}


#[cfg(test)]
mod runner_client_tests {
    use super::*;
    use crate::runner::{Reply, ReplyKind, RequestEnvelope, RunnerClient};
    use crate::tasks::{BoardState, State, StepState, TaskState};
    use crate::tools::ToolCall;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn remote_boards_round_trip_without_a_tui() {
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let server = thread::spawn(move || {
            let mut reader = BufReader::new(server_stream.try_clone().unwrap());
            let mut writer = server_stream;
            // 1. The board call.
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let envelope: RequestEnvelope = serde_json::from_str(&line).unwrap();
            assert!(matches!(envelope.request, Request::Handle { .. }));
            let reply = Reply {
                id: envelope.id,
                kind: ReplyKind::Result { result: Ok("Started in the background.".into()) },
            };
            writeln!(writer, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
            writer.flush().unwrap();
            // 2. The progress snapshot.
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let envelope: RequestEnvelope = serde_json::from_str(&line).unwrap();
            assert!(matches!(envelope.request, Request::Snapshot { .. }));
            let state = BoardState {
                tasks: vec![TaskState {
                    id: 7,
                    title: "remote task".into(),
                    prompt: "do it".into(),
                    steps: vec![StepState {
                        worker: "general".into(),
                        def_name: "general".into(),
                        model_provider: None,
                        model_id: None,
                        origin_provider: None,
                        origin_model: None,
                        failed: Vec::new(),
                        retries: 0,
                        chat: None,
                        report: Some("all done".into()),
                        review: None,
                        inbox: Vec::new(),
                        last_error: None,
                    }],
                    current: 0,
                    state: State::Done,
                    rounds: 0,
                    after: None,
                    workspace: None,
                    changes: Default::default(),
                    pr: None,
                    note: String::new(),
                    urgent: false,
                    outbox: None,
                    asked_verdict: false,
                    review_approved: false,
                    elapsed_ms: None,
                    ended: true,
                    worker: None,
                    awaiting_workers: false,
                }],
                next_id: 8,
            };
            let reply = Reply {
                id: envelope.id,
                kind: ReplyKind::Snapshot {
                    state,
                    notices: vec!["Task 7 \"remote task\" finished".into()],
                    active: 0,
                },
            };
            writeln!(writer, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
            writer.flush().unwrap();
        });

        let mut app = App::new();
        app.messages.clear();
        app.runner_enabled = true;
        app.chat.backend = std::sync::Arc::new(|_request, _tx, _cancel| {});
        app.runner = Some(RunnerClient::from_stream(client_stream));
        app.chat.board_call = Some(ToolCall::ListTasks);
        for _ in 0..200 {
            app.poll_tasks();
            if app.board.task(7).is_some() && app.remote_pending.is_none() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        server.join().unwrap();
        assert!(app.remote_pending.is_none());
        assert!(app.messages.iter().any(|message| message.text == "Started in the background."));
        let task = app.board.task(7).unwrap();
        assert_eq!(task.state, State::Done);
        assert_eq!(task.title, "remote task");
        assert_eq!(task.steps[0].report.as_deref(), Some("all done"));
        assert!(app.pending_notices.iter().any(|notice| notice.contains("finished")));
    }


    /// An app whose board call is waiting on a runner, and the runner's end.
    fn waiting() -> (App, UnixStream, u64) {
        let (client, server) = UnixStream::pair().unwrap();
        let mut app = App::new();
        app.messages.clear();
        app.runner_enabled = true;
        app.chat.backend = std::sync::Arc::new(|_request, _tx, _cancel| {});
        app.runner = Some(RunnerClient::from_stream(client));
        app.chat.board_call = Some(ToolCall::ListTasks);
        app.poll_tasks();
        let mut line = String::new();
        BufReader::new(server.try_clone().unwrap()).read_line(&mut line).unwrap();
        let envelope: RequestEnvelope = serde_json::from_str(&line).unwrap();
        assert!(app.remote_pending.is_some());
        (app, server, envelope.id)
    }

    /// Polls until the call is over and returns its single result.
    fn only_result(app: &mut App) -> String {
        for _ in 0..400 {
            app.poll_tasks();
            if app.remote_pending.is_none() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(app.remote_pending.is_none());
        app.poll_tasks();
        let results: Vec<&str> = app
            .messages
            .iter()
            .map(|message| message.text.as_str())
            .filter(|text| text.starts_with("Error: "))
            .collect();
        assert_eq!(results.len(), 1, "{results:?}");
        results[0].to_string()
    }

    #[test]
    fn a_bad_request_gives_a_visible_error_and_no_pending_call() {
        let (mut app, mut server, _) = waiting();
        app.runner_protocol = 0;
        let old = r#"{"id":0,"kind":{"kind":"result","result":{"Err":"bad request: x"}}}"#;
        writeln!(server, "{old}").unwrap();
        let result = only_result(&mut app);
        assert!(result.contains("does not support `list_tasks`"), "{result}");
    }

    #[test]
    fn a_lost_runner_answers_the_waiting_call() {
        let (mut app, server, _) = waiting();
        drop(server);
        assert!(only_result(&mut app).contains("closed the connection"));
        assert!(!app.runner_lost);

        let (mut app, mut server, _) = waiting();
        writeln!(server, "nonsense").unwrap();
        assert!(only_result(&mut app).contains("cannot read"));
        assert!(app.runner_lost);
    }

    #[test]
    fn a_silent_runner_times_out() {
        let (mut app, _server, _) = waiting();
        app.runner_timeout = Duration::from_millis(30);
        assert!(only_result(&mut app).contains("did not answer list_tasks"));
    }

    #[test]
    fn esc_stops_waiting_for_the_runner() {
        let (mut app, _server, _) = waiting();
        app.handle_key(KeyEvent::from(KeyCode::Esc));
        assert!(only_result(&mut app).contains("stopped waiting"));
    }

    #[test]
    fn esc_drops_the_calls_queued_behind_the_waiting_one() {
        let (mut app, server, _) = waiting();
        let second = crate::tools::Block::from_named_args("list_tasks", serde_json::json!({}));
        app.chat.tool_queue.push_back(second);
        app.handle_key(KeyEvent::from(KeyCode::Esc));
        assert!(only_result(&mut app).contains("stopped waiting"));
        assert!(app.chat.tool_queue.is_empty() && app.chat.board_call.is_none());
        server.set_nonblocking(true).unwrap();
        let mut reader = BufReader::new(server);
        for _ in 0..40 {
            app.poll_tasks();
            thread::sleep(Duration::from_millis(5));
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() {
                assert!(!line.contains("\"op\":\"handle\""), "{line}");
            }
        }
    }

    #[test]
    fn a_bad_request_is_logged_without_the_quoted_text() {
        let dir = std::env::temp_dir().join(format!("dani-app-badlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (mut app, mut server, id) = waiting();
        app.log = RunLog::client(&dir);
        let reply = Reply {
            id,
            kind: ReplyKind::Result { result: Err("bad request: near `hushhush`".into()) },
        };
        writeln!(server, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
        only_result(&mut app);
        let text = std::fs::read_to_string(dir.join(crate::runlog::LOG_FILE)).unwrap();
        assert!(text.contains("request_failed") && !text.contains("hushhush"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_delete_is_sent_to_the_supervisor() {
        use crate::runner::BoardCall;
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let server = thread::spawn(move || {
            let mut reader = BufReader::new(server_stream.try_clone().unwrap());
            let mut writer = server_stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let envelope: RequestEnvelope = serde_json::from_str(&line).unwrap();
            match envelope.request {
                Request::Handle { call: BoardCall::DeleteTask { tasks }, .. } => {
                    assert_eq!(tasks, vec![1]);
                }
                other => panic!("expected a delete_task call, got {other:?}"),
            }
            let reply = Reply {
                id: envelope.id,
                kind: ReplyKind::Result { result: Ok("Task 1 deleted.".into()) },
            };
            writeln!(writer, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
            writer.flush().unwrap();
        });

        let mut app = App::new();
        app.messages.clear();
        app.runner_enabled = true;
        app.chat.backend = std::sync::Arc::new(|_request, _tx, _cancel| {});
        app.runner = Some(RunnerClient::from_stream(client_stream));
        app.next_snapshot = u64::MAX;
        let state = BoardState {
            tasks: vec![TaskState {
                id: 1,
                title: "old task".into(),
                prompt: "do it".into(),
                steps: vec![StepState {
                    worker: "general".into(),
                    def_name: "general".into(),
                    model_provider: None,
                    model_id: None,
                    origin_provider: None,
                    origin_model: None,
                    failed: Vec::new(),
                    retries: 0,
                    chat: None,
                    report: Some("done".into()),
                    review: None,
                    inbox: Vec::new(),
                    last_error: None,
                }],
                current: 0,
                state: State::Done,
                rounds: 0,
                after: None,
                workspace: None,
                changes: Default::default(),
                pr: None,
                note: String::new(),
                urgent: false,
                outbox: None,
                asked_verdict: false,
                    review_approved: false,
                elapsed_ms: None,
                ended: true,
                worker: None,
                awaiting_workers: false,
            }],
            next_id: 2,
        };
        app.board.apply_state(state);
        app.chat.board_call = Some(ToolCall::DeleteTask { tasks: vec![1] });
        for _ in 0..200 {
            app.poll_tasks();
            if app.remote_pending.is_none() && app.messages.iter().any(|m| m.text == "Task 1 deleted.") {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        server.join().unwrap();
        assert_eq!(app.board.task(1).unwrap().title, "old task");
        assert!(app.messages.iter().any(|message| message.text == "Task 1 deleted."));
    }
}

#[cfg(test)]
mod unified_mode_tests {
    use super::*;

    fn press(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
        app.handle_key(KeyEvent::new(code, modifiers));
    }

    fn enter(app: &mut App, text: &str) {
        app.input.set(text);
        press(app, KeyCode::Enter, KeyModifiers::NONE);
    }

    fn chat() -> App {
        let mut app = App::new();
        app.unified = true;
        app
    }

    #[test]
    fn picking_a_model_picks_its_provider() {
        let mut app = chat();
        press(&mut app, KeyCode::Char('o'), KeyModifiers::CONTROL);
        assert!(app.picker.is_some());
        assert_eq!(app.provider, ProviderId::OpencodeGo);
        // `s`, `j` and `k` are filter text here, not commands.
        for c in "sonnet 5.5".chars() {
            press(&mut app, KeyCode::Char(c), KeyModifiers::NONE);
        }
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!((app.provider, app.model), (ProviderId::Antigravity, "claude-sonnet-5-5"));
        assert_eq!(config::load().model.as_deref(), Some("claude-sonnet-5-5"));

        enter(&mut app, "/model anthropic/opus-5.6");
        assert_eq!((app.provider, app.model), (ProviderId::Claude, "claude-opus-5-6"));
        enter(&mut app, "/model gemini/carbon");
        assert_eq!((app.provider, app.model), (ProviderId::Antigravity, "gemini-4-carbon"));
    }

    #[test]
    fn tab_picks_for_this_session_only() {
        let mut app = chat();
        enter(&mut app, "/model");
        for c in "opus".chars() {
            press(&mut app, KeyCode::Char(c), KeyModifiers::NONE);
        }
        press(&mut app, KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.model, "claude-opus-5-6");
        assert_eq!(config::load().model, None);
    }

    #[test]
    fn changing_provider_keeps_the_permission_level() {
        let mut app = chat();
        enter(&mut app, "/model anthropic/opus-5.6");
        for (mode, opencode) in [("plan", "plan"), ("manual", "ask"), ("acceptEdits", "ask"), ("auto", "build")] {
            let index = ProviderId::Claude.modes().iter().position(|m| *m == mode).unwrap();
            app.mode_index[ProviderId::Claude.index()] = index;
            enter(&mut app, "/model opencode-go/glm-5.4");
            assert_eq!(app.mode(), opencode, "{mode}");
            enter(&mut app, "/model anthropic/opus-5.6");
        }
    }

    #[test]
    fn settings_switch_unified_mode_on_and_off() {
        let mut app = App::new();
        assert!(!app.unified);
        for wanted in [true, false] {
            enter(&mut app, "/settings");
            for code in [KeyCode::Down, KeyCode::Down, KeyCode::Right, KeyCode::Enter] {
                press(&mut app, code, KeyModifiers::NONE);
            }
            // Nothing changes until it is saved.
            assert_eq!(app.unified, !wanted);
            press(&mut app, KeyCode::Down, KeyModifiers::NONE);
            press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
            assert!(app.settings.is_none());
            assert_eq!(app.unified, wanted);
            assert_eq!(App::new().unified, wanted);
        }
    }

    #[test]
    fn the_palette_drops_provider_switching() {
        let mut app = chat();
        assert!(app.palette().iter().all(|(_, name, _)| *name != "Switch provider"));
        app.commands = Some(CommandPalette { selected: 1 });
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!((app.provider, app.mode()), (ProviderId::OpencodeGo, "ask"));
        app.unified = false;
        assert_eq!(app.palette().len(), COMMANDS.len());
    }
}

#[cfg(test)]
mod theme_picker_tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::from(code)
    }

    #[test]
    fn highlighted_theme_previews_across_providers_and_esc_restores() {
        for provider in ProviderId::ALL {
            let mut app = App::new();
            app.provider = provider;
            app.theme_choice = 1;
            app.open_theme_picker();
            assert_eq!(app.theme_picker.as_ref().unwrap().selected, 1);

            app.handle_key(key(KeyCode::Down));
            assert_eq!(app.active_theme_choice(), 2, "{provider:?}");
            assert_eq!(app.theme_choice, 1, "{provider:?}: preview committed early");

            app.handle_key(key(KeyCode::Char('j')));
            assert_eq!(app.active_theme_choice(), 3, "{provider:?}");
            app.handle_key(key(KeyCode::Up));
            assert_eq!(app.active_theme_choice(), 2, "{provider:?}");

            app.handle_key(key(KeyCode::Esc));
            assert!(app.theme_picker.is_none(), "{provider:?}");
            assert_eq!(app.theme_choice, 1, "{provider:?}");
            assert_eq!(app.active_theme_choice(), 1, "{provider:?}");
            assert_eq!(
                theme::active(provider, app.active_theme_choice()),
                theme::active(provider, 1),
                "{provider:?}"
            );
        }
    }
}

#[cfg(test)]
mod jump_to_bottom_tests {
    use super::*;

    fn ctrl_key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::CONTROL)
    }

    fn alt_g() -> KeyEvent {
        KeyEvent::new(KeyCode::Char('g'), KeyModifiers::ALT)
    }

    fn scrolled_app() -> App {
        let mut app = App::new();
        app.input = "still typing".into();
        app.scroll = 5;
        app
    }

    #[test]
    fn ctrl_enter_jumps_to_bottom_without_submitting_or_editing() {
        for provider in ProviderId::ALL {
            let mut app = scrolled_app();
            app.provider = provider;
            let messages = app.messages.len();

            app.handle_key(ctrl_key(KeyCode::Enter));

            assert_eq!(app.scroll, 0, "{provider:?}");
            assert_eq!(app.input, "still typing", "{provider:?}");
            assert_eq!(app.messages.len(), messages, "{provider:?}");
            assert!(app.queue.is_empty(), "{provider:?}");
            assert!(!app.streaming, "{provider:?}");
        }
    }

    #[test]
    fn ctrl_enter_does_not_insert_a_newline_like_shift_enter() {
        let mut app = scrolled_app();
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::SHIFT));
        assert_eq!(app.input, "still typing\n");

        let mut app = scrolled_app();
        app.handle_key(ctrl_key(KeyCode::Enter));
        assert_eq!(app.input, "still typing");
    }

    #[test]
    fn ctrl_end_jumps_to_bottom_and_ctrl_home_to_top() {
        let mut app = scrolled_app();
        app.handle_key(ctrl_key(KeyCode::End));
        assert_eq!(app.scroll, 0);

        let mut app = scrolled_app();
        app.handle_key(ctrl_key(KeyCode::Home));
        assert_eq!(app.scroll, u16::MAX);
    }

    #[test]
    fn plain_home_and_end_still_move_the_input_cursor() {
        let mut app = scrolled_app();
        app.input = "abc".into();
        app.scroll = 5;

        app.handle_key(KeyEvent::from(KeyCode::Home));
        assert_eq!((app.input.cursor(), app.scroll), (0, 5));
        app.handle_key(KeyEvent::from(KeyCode::End));
        assert_eq!((app.input.cursor(), app.scroll), (3, 5));
    }

    #[test]
    fn alt_g_jumps_to_bottom_without_submitting_or_editing() {
        for provider in ProviderId::ALL {
            let mut app = scrolled_app();
            app.provider = provider;
            let messages = app.messages.len();
            let cursor = app.input.cursor();

            app.handle_key(alt_g());

            assert_eq!(app.scroll, 0, "{provider:?}");
            assert_eq!(app.input, "still typing", "{provider:?}");
            assert_eq!(app.input.cursor(), cursor, "{provider:?}");
            assert_eq!(app.messages.len(), messages, "{provider:?}");
            assert!(app.queue.is_empty(), "{provider:?}");
            assert!(!app.streaming, "{provider:?}");
        }
    }

    #[test]
    fn alt_g_leaves_a_streaming_reply_alone() {
        for provider in ProviderId::ALL {
            let mut app = scrolled_app();
            app.provider = provider;
            app.streaming = true;

            app.handle_key(alt_g());

            assert_eq!(app.scroll, 0, "{provider:?}");
            assert!(app.streaming, "{provider:?}");
            assert_eq!(app.input, "still typing", "{provider:?}");
        }
    }

    #[test]
    fn alt_g_with_open_slash_popup_jumps_without_running_it() {
        let mut app = scrolled_app();
        app.input = "/mod".into();
        app.handle_key(alt_g());
        assert_eq!(app.scroll, 0);
        assert_eq!(app.input, "/mod");
        assert!(app.picker.is_none());
    }

    #[test]
    fn alt_g_jumps_from_open_popups_without_triggering_them() {
        let mut app = scrolled_app();
        app.picker = Some(Picker { selected: 0, query: "mode".into() });
        app.handle_key(alt_g());
        assert_eq!(app.scroll, 0);
        assert_eq!(app.picker.as_ref().map(|picker| picker.query.as_str()), Some("mode"));

        let mut app = scrolled_app();
        app.commands = Some(CommandPalette { selected: 0 });
        app.handle_key(alt_g());
        assert_eq!(app.scroll, 0);
        assert!(app.commands.is_some());

        let mut app = scrolled_app();
        app.theme_picker = Some(ThemePicker { selected: 0 });
        app.handle_key(alt_g());
        assert_eq!(app.scroll, 0);
        assert!(app.theme_picker.is_some());

        let mut app = scrolled_app();
        app.compact = Some(crate::compact::CompactPopup::default());
        app.handle_key(alt_g());
        assert_eq!(app.scroll, 0);
        assert!(app.compact.is_some());

        let mut app = scrolled_app();
        app.settings = Some(Settings::new(None, None));
        app.handle_key(alt_g());
        assert_eq!(app.scroll, 0);
        let settings = app.settings.as_ref().unwrap();
        assert!(settings.input.is_empty());
        assert!(settings.result.is_none());
        assert_eq!(app.input, "still typing");
    }

    #[test]
    fn ctrl_enter_with_open_slash_popup_jumps_without_running_it() {
        let mut app = scrolled_app();
        app.input = "/mod".into();
        app.handle_key(ctrl_key(KeyCode::Enter));
        assert_eq!(app.scroll, 0);
        assert_eq!(app.input, "/mod");
        assert!(app.picker.is_none());
    }

    #[test]
    fn ctrl_enter_jumps_from_open_popups_without_accepting_them() {
        let mut app = scrolled_app();
        app.picker = Some(Picker { selected: 0, query: String::new() });
        app.handle_key(ctrl_key(KeyCode::Enter));
        assert_eq!(app.scroll, 0);
        assert!(app.picker.is_some());

        let mut app = scrolled_app();
        app.commands = Some(CommandPalette { selected: 0 });
        app.handle_key(ctrl_key(KeyCode::Enter));
        assert_eq!(app.scroll, 0);
        assert!(app.commands.is_some());

        let mut app = scrolled_app();
        app.theme_picker = Some(ThemePicker { selected: 0 });
        app.handle_key(ctrl_key(KeyCode::Enter));
        assert_eq!(app.scroll, 0);
        assert!(app.theme_picker.is_some());
    }
}

#[cfg(test)]
mod settings_tests {
    use super::*;

    /// An app with the popup over a temporary credentials file.
    fn app(name: &str, saved: &str) -> (App, PathBuf) {
        let dir = std::env::temp_dir().join(format!("dani-settings-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("credentials.toml");
        config::save_openrouter_key(&path, saved).unwrap();
        let mut app = App::new();
        app.settings = Some(Settings::new(Some(path.clone()), None));
        // The popup opens on Task settings; move to the OpenRouter key.
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        press(&mut app, KeyCode::Right, KeyModifiers::NONE);
        (app, path)
    }

    fn press(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
        app.handle_input(InputEvent::Key(KeyEvent::new(code, modifiers)));
    }

    fn draft(app: &App) -> &str {
        app.settings.as_ref().unwrap().input.as_str()
    }

    #[test]
    fn opened_settings_save_to_the_test_directory() {
        let path = config::credentials_path().unwrap();
        // Checked before writing, so a broken isolation cannot cost a real key.
        assert!(path.starts_with(std::env::temp_dir()), "{path:?}");
        assert!(config::user_config_dir().is_none_or(|real| !path.starts_with(real)));
        config::save_openrouter_key(&path, "sk-or-v1-testold").unwrap();

        let mut app = App::new();
        app.open_settings();
        // The popup opens on Task settings; move to the OpenRouter key.
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        press(&mut app, KeyCode::Right, KeyModifiers::NONE);
        app.handle_input(InputEvent::Paste("sk-or-v1-testnew".into()));
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);

        assert!(app.settings.is_none());
        assert_eq!(config::load_openrouter_key(&path).as_deref(), Some("sk-or-v1-testnew"));
    }

    #[test]
    fn a_paste_replaces_the_saved_key_and_enter_saves_it() {
        let (mut app, path) = app("paste", "sk-or-v1-testold");
        app.handle_input(InputEvent::Paste(" sk-or-v1-testnew000000wxyz\n".into()));
        assert_eq!(draft(&app), "sk-or-v1-testnew000000wxyz");
        assert!(app.input.is_empty());
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.settings.is_none());
        assert_eq!(app.active_notice(), Some("OpenRouter key saved: sk-or-v1-…wxyz"));
        assert_eq!(
            config::load_openrouter_key(&path).as_deref(),
            Some("sk-or-v1-testnew000000wxyz")
        );
    }

    #[test]
    fn ctrl_w_and_alt_backspace_delete_words_in_the_settings_key() {
        let (mut app, _path) = app("word", "sk-or-v1-test");
        press(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(draft(&app), "");
        press(&mut app, KeyCode::Char('a'), KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('b'), KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('c'), KeyModifiers::NONE);
        press(&mut app, KeyCode::Backspace, KeyModifiers::ALT);
        assert_eq!(draft(&app), "");
    }

    #[test]
    fn editing_clearing_and_escape_leave_the_file_alone() {
        let (mut app, path) = app("esc", "sk-or-v1-test");
        press(&mut app, KeyCode::Left, KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('x'), KeyModifiers::NONE);
        press(&mut app, KeyCode::Backspace, KeyModifiers::NONE);
        app.handle_input(InputEvent::Paste("-".into()));
        assert_eq!(draft(&app), "sk-or-v1-tes-t");
        press(&mut app, KeyCode::Char('u'), KeyModifiers::CONTROL);
        assert_eq!(draft(&app), "");
        press(&mut app, KeyCode::Char('t'), KeyModifiers::CONTROL);
        assert_eq!(app.settings.as_ref().unwrap().result.as_deref(), Some("No key to test."));
        press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        assert!(app.settings.is_none() && app.input.is_empty());
        assert_eq!(config::load_openrouter_key(&path).as_deref(), Some("sk-or-v1-test"));
    }

    #[test]
    fn a_failed_save_keeps_the_popup_and_hides_the_key() {
        let (mut app, path) = app("fail", "sk-or-v1-test");
        std::fs::write(&path, "[broken").unwrap();
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        let notice = app.active_notice().unwrap();
        assert!(notice.starts_with("Could not save") && !notice.contains("sk-or"));
        assert_eq!(draft(&app), "sk-or-v1-test");
    }

    fn render(app: &mut App) -> Vec<String> {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| crate::ui::draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..24)
            .map(|y| (0..80).map(|x| buffer[(x, y)].symbol()).collect())
            .collect()
    }

    fn click(app: &mut App, x: u16, y: u16) {
        for kind in [MouseKind::Down, MouseKind::Up] {
            app.handle_input(InputEvent::Mouse(MouseInput { kind, x, y }));
        }
    }

    #[test]
    fn clicking_save_applies_the_key_at_once_for_every_provider() {
        let key = "sk-or-v1-testsecret000000wxyz";
        for provider in ProviderId::ALL {
            let (mut app, path) = app(&format!("click-{}", provider.slug()), "sk-or-v1-testold");
            app.provider = provider;
            let messages = app.messages.len();
            assert!(app.settings.is_some(), "{provider:?}");
            assert!(app.input.is_empty(), "{provider:?}");

            app.handle_input(InputEvent::Paste(key.into()));
            assert_eq!(draft(&app), key, "{provider:?}");
            let rows = render(&mut app).join("\n");
            assert!(rows.contains("[ Save ]"), "{provider:?}: {rows}");
            assert!(!rows.contains("testsecret"), "{provider:?}: {rows}");
            let save = app.settings.as_ref().unwrap().save_area.get();
            assert!(save.width > 0 && save.height > 0, "{provider:?}");

            click(&mut app, save.x + 1, save.y);
            assert!(app.settings.is_none(), "{provider:?}");
            assert_eq!(
                app.active_notice(),
                Some("OpenRouter key saved: sk-or-v1-…wxyz"),
                "{provider:?}"
            );
            assert_eq!(
                config::load_openrouter_key(&path).as_deref(),
                Some(key),
                "{provider:?}"
            );
            assert!(app.input.is_empty(), "{provider:?}");
            assert_eq!(app.messages.len(), messages, "{provider:?}");
            assert!(app.queue.is_empty(), "{provider:?}");
            let rows = render(&mut app).join("\n");
            assert!(!rows.contains("testsecret"), "{provider:?}: {rows}");
            assert!(rows.contains("OpenRouter key saved: sk-or-v1-…wxyz"), "{provider:?}: {rows}");
        }
    }

    #[test]
    fn keyboard_save_still_applies_the_key_for_every_provider() {
        let key = "sk-or-v1-keyboardsecret00wxyz";
        for provider in ProviderId::ALL {
            let (mut app, path) = app(&format!("key-{}", provider.slug()), "sk-or-v1-testold");
            app.provider = provider;
            let messages = app.messages.len();
            app.handle_input(InputEvent::Paste(key.into()));
            press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
            assert!(app.settings.is_none(), "{provider:?}");
            assert_eq!(
                app.active_notice(),
                Some("OpenRouter key saved: sk-or-v1-…wxyz"),
                "{provider:?}"
            );
            assert_eq!(
                config::load_openrouter_key(&path).as_deref(),
                Some(key),
                "{provider:?}"
            );
            assert!(app.input.is_empty(), "{provider:?}");
            assert_eq!(app.messages.len(), messages, "{provider:?}");
        }
    }

    #[test]
    fn saving_and_clearing_the_key_unmutes_and_mutes_the_mic() {
        let slashed = |app: &mut App| {
            let mut terminal =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 24)).unwrap();
            terminal.draw(|frame| crate::ui::draw(frame, app)).unwrap();
            assert!(!app.mic_area.is_empty());
            let buffer = terminal.backend().buffer();
            let red = ratatui::style::Color::Rgb(255, 75, 62);
            app.mic_area.positions().any(|at| buffer[at].fg == red || buffer[at].bg == red)
        };
        for provider in ProviderId::ALL {
            let (mut app, path) = app(&format!("mic-{}", provider.slug()), "");
            app.provider = provider;
            // The larger popup covers the mic, so close it before looking at the icon.
            press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
            assert!(slashed(&mut app), "{provider:?}");
            app.settings = Some(Settings::new(Some(path.clone()), None));
            press(&mut app, KeyCode::Down, KeyModifiers::NONE);
            press(&mut app, KeyCode::Right, KeyModifiers::NONE);
            app.handle_input(InputEvent::Paste("sk-or-v1-testnew000000wxyz".into()));
            press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
            assert!(!slashed(&mut app), "{provider:?}");
            // Not `open_settings`, which would edit the user's own credentials.
            app.settings = Some(Settings::new(Some(path.clone()), None));
            press(&mut app, KeyCode::Down, KeyModifiers::NONE);
            press(&mut app, KeyCode::Right, KeyModifiers::NONE);
            app.settings.as_mut().unwrap().input = String::new().into();
            press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
            assert!(slashed(&mut app), "{provider:?}");
        }
    }

    #[test]
    fn clicking_outside_the_save_button_keeps_the_draft_and_popup() {
        let (mut app, path) = app("click-outside", "sk-or-v1-testold");
        app.handle_input(InputEvent::Paste("sk-or-v1-testnew000000wxyz".into()));
        render(&mut app);
        let save = app.settings.as_ref().unwrap().save_area.get();
        click(&mut app, save.x + save.width + 4, save.y);
        assert!(app.settings.is_some());
        assert_eq!(draft(&app), "sk-or-v1-testnew000000wxyz");
        assert_eq!(config::load_openrouter_key(&path).as_deref(), Some("sk-or-v1-testold"));
    }

    #[test]
    fn clicking_save_clears_a_selection_in_the_popup() {
        for provider in ProviderId::ALL {
            let (mut app, _) = app(&format!("select-{}", provider.slug()), "sk-or-v1-testold");
            app.provider = provider;
            app.handle_input(InputEvent::Paste("sk-or-v1-testnew000000wxyz".into()));
            render(&mut app);
            let save = app.settings.as_ref().unwrap().save_area.get();
            app.handle_input(InputEvent::Mouse(MouseInput {
                kind: MouseKind::Down,
                x: save.x,
                y: save.y.saturating_sub(3),
            }));
            assert!(app.selection.is_some(), "{provider:?}");
            click(&mut app, save.x, save.y);
            assert!(app.selection.is_none(), "{provider:?}");
            assert!(app.settings.is_none(), "{provider:?}");
        }
    }

    #[test]
    fn hidden_settings_save_button_does_not_save_behind_question_or_approval() {
        for provider in ProviderId::ALL {
            for behind_question in [false, true] {
                let name = format!("hidden-{}-{behind_question}", provider.slug());
                let (mut app, path) = app(&name, "sk-or-v1-testold");
                app.provider = provider;
                app.handle_input(InputEvent::Paste("sk-or-v1-testnew000000wxyz".into()));
                render(&mut app);
                let save = app.settings.as_ref().unwrap().save_area.get();
                assert!(save.width > 0, "{provider:?}");

                if behind_question {
                    app.chat.question = Some(question::Prompt::new(vec![question::Question {
                        header: "Q".into(),
                        text: "Which?".into(),
                        multi: false,
                        options: vec![question::Choice {
                            label: "A".into(),
                            description: String::new(),
                        }],
                    }]));
                } else {
                    app.chat.pending_tool =
                        Some(tools::ToolCall::Bash { command: "echo hi".into() });
                }
                render(&mut app);
                assert_eq!(
                    app.settings.as_ref().unwrap().save_area.get(),
                    Rect::default(),
                    "{provider:?}"
                );
                click(&mut app, save.x, save.y);
                assert!(app.settings.is_some(), "{provider:?}");
                assert_eq!(
                    config::load_openrouter_key(&path).as_deref(),
                    Some("sk-or-v1-testold"),
                    "{provider:?}"
                );

                // A stale area from before the next draw is ignored too.
                app.settings.as_ref().unwrap().save_area.set(save);
                click(&mut app, save.x, save.y);
                assert!(app.settings.is_some(), "{provider:?}");
                assert_eq!(
                    config::load_openrouter_key(&path).as_deref(),
                    Some("sk-or-v1-testold"),
                    "{provider:?}"
                );
            }
        }
    }

    #[test]
    fn the_saved_key_never_reaches_session_files() {
        let dir = std::env::temp_dir().join(format!("dani-settings-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = "sk-or-v1-sessionsecret000wxyz";
        let base = dir.join("sessions");
        let (mut app, _) = app("session-leak", "sk-or-v1-testold");
        app.start_session(base.clone(), dir.join("runtime"));
        app.messages.push(ChatMessage {
            role: Role::User,
            text: "hello".into(),
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: None,
            by: None,
            untrusted_nonce: None,
        });
        app.handle_input(InputEvent::Paste(key.into()));
        render(&mut app);
        let save = app.settings.as_ref().unwrap().save_area.get();
        click(&mut app, save.x, save.y);
        app.save_session();

        let mut seen = 0;
        for folder in std::fs::read_dir(&base).unwrap() {
            let folder = folder.unwrap().path();
            if !folder.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|ext| ext == "json") {
                    seen += 1;
                    let text = std::fs::read_to_string(path).unwrap();
                    assert!(!text.contains("sessionsecret"), "{text}");
                }
            }
        }
        assert!(seen > 0);
    }
    /// An app with the settings popup open on a temporary config and
    /// credentials file.
    fn tasks_app(name: &str, config_text: &str) -> (App, PathBuf, PathBuf) {
        let dir = std::env::temp_dir()
            .join(format!("dani-settings-tasks-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, config_text).unwrap();
        let credentials = dir.join("credentials.toml");
        config::save_openrouter_key(&credentials, "sk-or-v1-testold").unwrap();
        let saved: Config = toml::from_str(config_text).unwrap_or_default();
        let mut app = App::new();
        app.provider = ProviderId::Claude;
        app.settings = Some(Settings::with_config(
            Some(credentials.clone()),
            None,
            Some(config_path.clone()),
            saved.tasks,
        ));
        (app, config_path, credentials)
    }

    #[test]
    fn settings_lists_accept_hjkl() {
        let (mut app, _, _) = tasks_app("hjkl-lists", "provider = \"claude\"\n");
        let section = |app: &App| app.settings.as_ref().unwrap().section;
        let focus = |app: &App| app.settings.as_ref().unwrap().focus;
        let control = |app: &App| app.settings.as_ref().unwrap().current_task_control();
        let none = KeyModifiers::NONE;

        press(&mut app, KeyCode::Char('j'), none);
        assert_eq!(section(&app), SettingsSection::OpenRouter);
        press(&mut app, KeyCode::Char('j'), none);
        assert_eq!(section(&app), SettingsSection::Interface);
        press(&mut app, KeyCode::Char('j'), none);
        assert_eq!(section(&app), SettingsSection::Tasks);
        press(&mut app, KeyCode::Char('k'), none);
        assert_eq!(section(&app), SettingsSection::Interface);
        press(&mut app, KeyCode::Char('k'), none);
        assert_eq!(section(&app), SettingsSection::OpenRouter);
        press(&mut app, KeyCode::Char('k'), none);
        press(&mut app, KeyCode::Char('h'), none);
        assert_eq!(
            (section(&app), focus(&app)),
            (SettingsSection::Tasks, SettingsFocus::Sidebar)
        );
        press(&mut app, KeyCode::Char('l'), none);
        assert_eq!(focus(&app), SettingsFocus::Pane);

        let first = control(&app);
        press(&mut app, KeyCode::Char('j'), none);
        let second = control(&app);
        assert_ne!(first, second);
        press(&mut app, KeyCode::Char('k'), none);
        assert_eq!(control(&app), first);
        press(&mut app, KeyCode::Char('k'), none);
        assert_eq!(control(&app), TaskControl::Save);
        press(&mut app, KeyCode::Char('j'), none);
        press(&mut app, KeyCode::Char('l'), none);
        assert_eq!((control(&app), focus(&app)), (first, SettingsFocus::Pane));

        // Modified letters are not navigation.
        for modifiers in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            for c in ['h', 'j', 'k', 'l'] {
                press(&mut app, KeyCode::Char(c), modifiers);
                assert_eq!((control(&app), focus(&app)), (first, SettingsFocus::Pane));
            }
        }
        press(&mut app, KeyCode::Char('h'), none);
        assert_eq!(focus(&app), SettingsFocus::Sidebar);
        for modifiers in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            for c in ['h', 'j', 'k', 'l'] {
                press(&mut app, KeyCode::Char(c), modifiers);
                assert_eq!(
                    (section(&app), focus(&app)),
                    (SettingsSection::Tasks, SettingsFocus::Sidebar)
                );
            }
        }

        // The model search takes the letters as text.
        press(&mut app, KeyCode::Char('l'), none);
        press(&mut app, KeyCode::Enter, none);
        for c in ['h', 'j', 'k', 'l'] {
            press(&mut app, KeyCode::Char(c), none);
        }
        let picker = app.settings.as_ref().unwrap().task_picker.as_ref().unwrap();
        assert_eq!(picker.query, "hjkl");
    }

    #[test]
    fn settings_openrouter_field_types_hjkl() {
        let (mut app, _, _) = tasks_app("hjkl-input", "provider = \"claude\"\n");
        press(&mut app, KeyCode::Char('j'), KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('l'), KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('u'), KeyModifiers::CONTROL);
        for c in ['h', 'j', 'k', 'l'] {
            press(&mut app, KeyCode::Char(c), KeyModifiers::NONE);
        }
        assert_eq!(draft(&app), "hjkl");
        press(&mut app, KeyCode::Left, KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('x'), KeyModifiers::NONE);
        assert_eq!(draft(&app), "hjkxl");
        assert_eq!(app.settings.as_ref().unwrap().focus, SettingsFocus::Pane);
    }

    #[test]
    fn settings_open_on_task_settings_and_navigation_moves_between_sidebar_and_pane() {
        let (mut app, _, _) = tasks_app("nav", "provider = \"claude\"\n");
        let settings = app.settings.as_ref().unwrap();
        assert_eq!(settings.section, SettingsSection::Tasks);
        assert_eq!(settings.focus, SettingsFocus::Sidebar);
        assert!(settings.config_path.is_some());

        let rows = render(&mut app).join("\n");
        assert!(rows.contains("Task settings"), "{rows}");
        assert!(rows.contains("OpenRouter API key"), "{rows}");
        assert!(rows.contains("Default model for general"), "{rows}");
        assert!(rows.contains("Default model for coder"), "{rows}");
        assert!(rows.contains("Default model for reviewer"), "{rows}");
        assert!(rows.contains("default (provider default)"), "{rows}");
        assert!(rows.contains("Auto squash merge after reviewer approval"), "{rows}");
        assert!(rows.contains("Off"), "{rows}");
        assert!(rows.contains("[ Save ]"), "{rows}");
        assert!(!rows.contains("On"));

        // Up/Down wrap between the sidebar sections.
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().section, SettingsSection::OpenRouter);
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().section, SettingsSection::Interface);
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().section, SettingsSection::Tasks);
        press(&mut app, KeyCode::Up, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().section, SettingsSection::Interface);
        press(&mut app, KeyCode::Up, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().section, SettingsSection::OpenRouter);
        press(&mut app, KeyCode::Up, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().section, SettingsSection::Tasks);

        // Right/Enter enter the pane; Left/Tab go back to the sidebar.
        press(&mut app, KeyCode::Right, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().focus, SettingsFocus::Pane);
        press(&mut app, KeyCode::Left, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().focus, SettingsFocus::Sidebar);
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().focus, SettingsFocus::Pane);
        press(&mut app, KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().focus, SettingsFocus::Sidebar);
        press(&mut app, KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().focus, SettingsFocus::Pane);

        // Clicking a sidebar section selects it.
        render(&mut app);
        let openrouter = app.settings.as_ref().unwrap().section_areas[1].get();
        assert!(openrouter.width > 0 && openrouter.height > 0);
        click(&mut app, openrouter.x + 1, openrouter.y);
        assert_eq!(app.settings.as_ref().unwrap().section, SettingsSection::OpenRouter);
        assert_eq!(app.settings.as_ref().unwrap().focus, SettingsFocus::Sidebar);
        let rows = render(&mut app).join("\n");
        assert!(rows.contains("In use: file ("), "{rows}");
        assert!(rows.contains("[ Save ]"), "{rows}");

        let tasks = app.settings.as_ref().unwrap().section_areas[0].get();
        click(&mut app, tasks.x + 1, tasks.y);
        assert_eq!(app.settings.as_ref().unwrap().section, SettingsSection::Tasks);
        // Esc closes without saving anything.
        click(&mut app, openrouter.x + 1, openrouter.y);
        press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        assert!(app.settings.is_none());
    }

    #[test]
    fn task_settings_toggles_and_models_save_and_preserve_other_config() {
        let config_text = "provider = \"claude\"\nmodel = \"claude-sonnet-5-6\"\ntheme = \"midnight\"\nworktrees = \"~/trees\"\n\n[hand]\nvalue = 3\n";
        let (mut app, config_path, credentials) = tasks_app("task-save", config_text);
        let credentials_before = std::fs::read_to_string(&credentials).unwrap();

        press(&mut app, KeyCode::Right, KeyModifiers::NONE);
        for _ in 0..3 {
            press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        }
        assert_eq!(app.settings.as_ref().unwrap().current_task_control(), TaskControl::AutoSquashMerge);
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.settings.as_ref().unwrap().tasks.auto_squash_merge);
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.settings.as_ref().unwrap().tasks.auto_clean_worktree);

        // General model: cross-provider picker with search.
        for _ in 0..4 {
            press(&mut app, KeyCode::Up, KeyModifiers::NONE);
        }
        assert_eq!(app.settings.as_ref().unwrap().current_task_control(), TaskControl::GeneralModel);
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.settings.as_ref().unwrap().task_picker.is_some());
        for ch in "gemini-helium".chars() {
            press(&mut app, KeyCode::Char(ch), KeyModifiers::NONE);
        }
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        let picker = app.settings.as_ref().unwrap().task_picker.as_ref();
        assert!(picker.is_none());
        let general = app.settings.as_ref().unwrap().tasks.general.unwrap();
        assert_eq!((general.provider, general.id), (ProviderId::Antigravity, "gemini-helium"));

        // Coder model, from another provider than the main chat.
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        for ch in "deepseek-v4.1-flash".chars() {
            press(&mut app, KeyCode::Char(ch), KeyModifiers::NONE);
        }
        // Backspace edits the search query before Enter picks.
        press(&mut app, KeyCode::Backspace, KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('h'), KeyModifiers::NONE);
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        let coder = app.settings.as_ref().unwrap().tasks.coder.unwrap();
        assert_eq!((coder.provider, coder.id), (ProviderId::OpencodeGo, "deepseek-v4.1-flash"));

        // Esc closes the picker without touching the popup.
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.settings.as_ref().unwrap().task_picker.is_some());
        press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        assert!(app.settings.as_ref().unwrap().task_picker.is_none());
        assert!(app.settings.is_some());

        // Reviewer stays at the explicit default.
        for _ in 0..4 {
            press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        }
        assert_eq!(app.settings.as_ref().unwrap().current_task_control(), TaskControl::Save);
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.settings.is_none());
        assert_eq!(app.active_notice(), Some("Task settings saved"));

        let text = std::fs::read_to_string(&config_path).unwrap();
        let table: toml::Table = text.parse().unwrap();
        assert_eq!(table["provider"].as_str(), Some("claude"), "{text}");
        assert_eq!(table["model"].as_str(), Some("claude-sonnet-5-6"), "{text}");
        assert_eq!(table["theme"].as_str(), Some("midnight"), "{text}");
        assert_eq!(table["worktrees"].as_str(), Some("~/trees"), "{text}");
        assert_eq!(table["hand"]["value"].as_integer(), Some(3), "{text}");
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(
            parsed.tasks.default_general.as_deref(),
            Some("antigravity/gemini-helium")
        );
        assert_eq!(
            parsed.tasks.default_coder.as_deref(),
            Some("opencode-go/deepseek-v4.1-flash")
        );
        assert_eq!(parsed.tasks.default_reviewer, None);
        assert!(parsed.tasks.auto_squash_merge && parsed.tasks.auto_clean_worktree);
        assert_eq!(app.board.settings, parsed.tasks);
        assert_eq!(app.main_context().tasks, parsed.tasks);
        assert_eq!(app.next_snapshot, 0);
        assert_eq!(std::fs::read_to_string(&credentials).unwrap(), credentials_before);

        // Reopening and pressing Esc discards unsaved edits.
        app.settings = Some(Settings::with_config(
            Some(credentials.clone()),
            None,
            Some(config_path.clone()),
            parsed.tasks.clone(),
        ));
        press(&mut app, KeyCode::Right, KeyModifiers::NONE);
        for _ in 0..3 {
            press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        }
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(!app.settings.as_ref().unwrap().tasks.auto_squash_merge);
        press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        assert!(app.settings.is_none());
        assert_eq!(app.board.settings, parsed.tasks);
        let after: Config = toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(after.tasks, parsed.tasks);
    }

    #[test]
    fn model_can_be_set_back_to_provider_default_and_ctrl_s_saves() {
        let config_text = "provider = \"claude\"\n[tasks]\ndefault_general = \"claude/claude-opus-5-6\"\nauto_squash_merge = true\n";
        let (mut app, config_path, _) = tasks_app("default-model", config_text);
        assert_eq!(
            app.settings.as_ref().unwrap().tasks.general.map(|model| model.id),
            Some("claude-opus-5-6")
        );
        press(&mut app, KeyCode::Right, KeyModifiers::NONE);
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        let picker = app.settings.as_ref().unwrap().task_picker.as_ref().unwrap();
        let entries = picker.entries();
        // The picker starts on the currently set model.
        assert_eq!(entries[picker.selected].map(|model| model.id), Some("claude-opus-5-6"));
        for ch in "default".chars() {
            press(&mut app, KeyCode::Char(ch), KeyModifiers::NONE);
        }
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.settings.as_ref().unwrap().tasks.general.is_none());
        assert_eq!(
            app.settings.as_ref().unwrap().tasks.value(TaskControl::GeneralModel),
            "default (provider default)"
        );
        press(&mut app, KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert!(app.settings.is_none());
        let parsed: Config = toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(parsed.tasks.default_general, None);
        assert!(parsed.tasks.auto_squash_merge);
    }

    #[test]
    fn clicking_save_in_task_settings_persists_toggles() {
        let (mut app, config_path, _) = tasks_app("click-task-save", "provider = \"claude\"\n");
        press(&mut app, KeyCode::Right, KeyModifiers::NONE);
        for _ in 0..4 {
            press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        }
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.settings.as_ref().unwrap().tasks.auto_clean_worktree);
        render(&mut app);
        let save = app.settings.as_ref().unwrap().save_area.get();
        assert!(save.width > 0 && save.height > 0);
        click(&mut app, save.x + 1, save.y);
        assert!(app.settings.is_none());
        assert_eq!(app.active_notice(), Some("Task settings saved"));
        let parsed: Config = toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
        assert!(parsed.tasks.auto_clean_worktree);
        assert!(!parsed.tasks.auto_squash_merge);
    }

    #[test]
    fn a_failed_task_settings_save_keeps_the_popup_open() {
        let dir = std::env::temp_dir()
            .join(format!("dani-settings-tasks-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, "[broken").unwrap();
        let mut app = App::new();
        app.settings = Some(Settings::with_config(
            None,
            None,
            Some(config_path.clone()),
            config::TaskSettings::default(),
        ));
        press(&mut app, KeyCode::Right, KeyModifiers::NONE);
        for _ in 0..3 {
            press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        }
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert!(app.settings.is_some());
        let result = app.settings.as_ref().unwrap().result.clone().unwrap();
        assert!(result.starts_with("Could not save task settings"), "{result}");
        assert!(app.active_notice().is_some_and(|notice| notice.starts_with("Could not save task settings")));
        assert_eq!(app.board.settings, config::TaskSettings::default());
        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), "[broken");
    }

    #[test]
    fn clicking_the_selected_sidebar_section_closes_the_model_picker() {
        let (mut app, _, _) = tasks_app("picker-click", "provider = \"claude\"\n");
        press(&mut app, KeyCode::Right, KeyModifiers::NONE);
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.settings.as_ref().unwrap().task_picker.is_some());
        render(&mut app);
        let tasks = app.settings.as_ref().unwrap().section_areas[0].get();
        click(&mut app, tasks.x + 1, tasks.y);
        let settings = app.settings.as_ref().unwrap();
        assert!(settings.task_picker.is_none());
        assert_eq!(settings.focus, SettingsFocus::Sidebar);
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        assert_eq!(app.settings.as_ref().unwrap().section, SettingsSection::OpenRouter);
    }

}

#[cfg(test)]
mod herdr_tests {
    use super::*;
    use crate::herdr::State as HerdrState;
    use crate::tools::TaskSpec;

    fn app() -> App {
        let mut app = App::new();
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        app.mode_index = [0; 3];
        app.messages.clear();
        app.cwd = std::env::temp_dir();
        app.board = Board::new(crate::agents::load(&app.cwd, ProviderId::Claude).0, app.cwd.clone());
        app.board.ready = |_| true;
        app
    }

    fn create(app: &mut App, tasks: &[(&str, &[&str], Option<&str>)]) {
        let tasks = tasks
            .iter()
            .map(|(title, steps, after)| TaskSpec {
                title: title.to_string(),
                prompt: format!("do {title}"),
                steps: steps.iter().map(|step| step.to_string()).collect(),
                after: after.map(str::to_string),
            })
            .collect();
        let result = app.board.handle(&tools::ToolCall::CreateTasks { tasks }, &app.chat);
        assert!(result.starts_with("Started"), "{result}");
    }

    fn question() -> question::Prompt {
        question::Prompt::new(vec![question::Question {
            header: "Q".into(),
            text: "Which?".into(),
            multi: false,
            options: vec![question::Choice {
                label: "A".into(),
                description: String::new(),
            }],
        }])
    }

    #[test]
    fn idle_when_nothing_is_happening() {
        let mut app = app();
        assert_eq!(app.herdr_status(), (HerdrState::Idle, None));
        // Reporting outside Herdr is a no-op.
        app.report_herdr();
    }

    #[test]
    fn working_while_streaming_running_a_tool_or_queued() {
        let mut app = app();
        app.chat.streaming = true;
        assert_eq!(app.herdr_status(), (HerdrState::Working, None));
        app.chat.streaming = false;

        app.chat.running_tool = Some(tools::ToolCall::Bash { command: "true".into() });
        assert_eq!(app.herdr_status(), (HerdrState::Working, None));
        app.chat.running_tool = None;

        app.queue.push_back(QueuedPrompt {
            text: "next".into(),
            images: Vec::new(),
            at: String::new(),
        });
        assert_eq!(app.herdr_status(), (HerdrState::Working, None));
        app.queue.clear();

        assert_eq!(app.herdr_status(), (HerdrState::Idle, None));
    }

    #[test]
    fn blocked_when_waiting_for_an_answer_or_approval() {
        let mut app = app();
        app.chat.pending_tool = Some(tools::ToolCall::Bash { command: "echo hi".into() });
        assert_eq!(
            app.herdr_status(),
            (HerdrState::Blocked, Some("Waiting for tool approval"))
        );
        app.chat.question = Some(question());
        assert_eq!(
            app.herdr_status(),
            (HerdrState::Blocked, Some("Waiting for your answer"))
        );
        app.chat.pending_tool = None;
        app.chat.question = None;
        assert_eq!(app.herdr_status(), (HerdrState::Idle, None));
    }

    #[test]
    fn background_tasks_drive_the_reported_state() {
        let mut app = app();
        create(&mut app, &[("one", &["general"], None)]);
        // A queued task with nothing to wait for is work in progress.
        assert_eq!(app.herdr_status(), (HerdrState::Working, None));

        app.board.tasks[0].state = crate::tasks::State::Stopped;
        assert_eq!(app.herdr_status(), (HerdrState::Idle, None));

        app.board.tasks[0].state = crate::tasks::State::Running;
        assert_eq!(app.herdr_status(), (HerdrState::Working, None));

        let mut chat = Conversation::new(app.provider, app.model, "medium");
        chat.question = Some(question());
        app.board.tasks[0].steps[0].chat = Some(chat);
        assert_eq!(
            app.herdr_status(),
            (HerdrState::Blocked, Some("Waiting for your answer"))
        );

        let mut chat = Conversation::new(app.provider, app.model, "medium");
        chat.pending_tool = Some(tools::ToolCall::Bash { command: "echo hi".into() });
        app.board.tasks[0].steps[0].chat = Some(chat);
        assert_eq!(
            app.herdr_status(),
            (HerdrState::Blocked, Some("Waiting for tool approval"))
        );

        app.board.tasks[0].steps[0].chat = None;
        assert_eq!(app.herdr_status(), (HerdrState::Working, None));
        app.board.tasks[0].state = crate::tasks::State::NeedsYou;
        assert_eq!(app.herdr_status(), (HerdrState::Idle, None));
    }
}

#[cfg(test)]
mod governor_ui_tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[test]
    fn slash_stop_and_ctrl_k_engage_and_resume_the_kill_switch() {
        let root = std::env::temp_dir().join(format!("dani-app-kill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut app = App::new();
        app.chat.cyber_state_root = root.clone();
        app.chat.agent = Some(crate::agents::AgentRole {
            name: "cyber".into(),
            prompt: "Audit.".into(),
            tools: Vec::new(),
            profile: Some("cyber".into()),
            sandbox: None,
            permission: None,
        });

        app.run_command("/stop");
        assert!(crate::governor::global_stop_active(&root));
        assert!(
            app.messages.last().unwrap().text.contains("Kill switch engaged"),
            "{:?}",
            app.messages.last().unwrap().text
        );
        assert!(
            crate::ui::cyber_status(&app).unwrap().contains("KILL SWITCH ON"),
            "{:?}",
            crate::ui::cyber_status(&app)
        );

        app.run_command("/resume");
        assert!(!crate::governor::global_stop_active(&root));
        assert!(app.messages.last().unwrap().text.contains("Kill switch released"));
        assert!(!crate::ui::cyber_status(&app).unwrap_or_default().contains("KILL SWITCH ON"));

        app.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL));
        assert!(crate::governor::global_stop_active(&root));
        assert!(app.messages.last().unwrap().text.contains("Kill switch engaged"));
        let _ = crate::governor::clear_global_stop(&root);
        let _ = std::fs::remove_dir_all(&root);
    }
}
