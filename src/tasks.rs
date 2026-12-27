//! The task board: which agent works on what. dani moves tasks from step to
//! step itself, so hand-offs are immediate and need no model.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, LazyLock};
use std::thread;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::agents::{AgentDef, AgentRole};
use crate::app::{ChatMessage, ClaudeSession, Role, timestamp};
use crate::auth;
use crate::catalog::{self, ModelInfo, ProviderId};
use crate::config::TaskSettings;
use crate::conversation::Conversation;
use crate::process;
use crate::question::Prompt;
use crate::runlog::RunLog;
use crate::tools::{self, TaskSpec, ToolCall};
use crate::workspace::{self, Changes, Workspace};

mod restart;
mod workers;
pub use workers::Worker;

/// Times a review can send a task back before the user has to look.
const MAX_ROUNDS: usize = 2;
const MAX_REPORT: usize = 6_000;
const MAX_TASKS: usize = 50;

/// Models a sub-task may fall back to when its provider is unavailable.
/// Claude is explicitly never a fallback model.
pub(crate) const FALLBACK_MODELS: [(ProviderId, &str); 2] = [
    (ProviderId::OpencodeGo, "deepseek-v4.1-flash"),
    (ProviderId::Antigravity, "gemini-helium"),
];

/// How many times a transient provider error is retried before switching.
const MAX_RETRIES: u8 = 2;
const RETRY_DELAY: Duration = Duration::from_millis(50);

/// How often ended tasks with a PR are rechecked for an automatic cleanup.
const AUTO_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// What the log last said about a task.
type Seen = (State, usize, usize, Option<&'static str>);

/// A model a step has failed on, with the reason for the notice/error.
#[derive(Debug, Clone)]
struct FailedModel {
    provider: ProviderId,
    model: &'static str,
    reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Queued,
    Running,
    /// Reviews keep rejecting it, or a verdict is missing.
    NeedsYou,
    Done,
    Failed,
    Stopped,
}

enum Phase {
    Idle,
    /// Its worktree is being made.
    Preparing(Receiver<Result<Workspace, String>>),
    Working,
    /// Its changes are being committed and collected.
    Settling(Receiver<Changes>),
}

/// Why a step last failed, kept until it is restarted or completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepError {
    /// Redacted.
    pub text: String,
    pub at: String,
    /// The transcript cannot be sent again, so a restart drops it.
    #[serde(default)]
    pub fresh: bool,
}

pub struct Step {
    pub last_error: Option<StepError>,
    /// Who does it. The built-in roles (`coder`, `reviewer`, `general`,
    /// `planner`, `cyber`, `cyber-source`, `cyber-worker`, `cyber-validator`) share
    /// per-provider caps; other agents run one at a time per worker key.
    /// `coder#2` is a second worker that follows the `coder` definition,
    /// `coder@glm-5.4` one on that model.
    pub worker: String,
    def: AgentDef,
    pub chat: Option<Conversation>,
    pub report: Option<String>,
    /// The guardrail review of the step's changes. It quotes untrusted text,
    /// so it stays out of `report`, which `verdict` reads.
    pub review: Option<String>,
    /// The model the step was created with; its names still address it.
    origin: Option<&'static ModelInfo>,
    /// Messages to deliver when the step starts, or when its current turn ends.
    inbox: Vec<String>,
    /// Models that failed during this step, in order, for fallback.
    failed: Vec<FailedModel>,
    /// Retries already used on the current transient failure.
    retries: u8,
    /// When the pending retry may run.
    retry_at: Option<Instant>,
    /// The provider whose slot this step took when it started; kept if it
    /// later falls back to another provider.
    slot_provider: Option<ProviderId>,
}

pub struct Task {
    pub id: usize,
    pub title: String,
    pub prompt: String,
    pub steps: Vec<Step>,
    pub current: usize,
    pub state: State,
    pub rounds: usize,
    /// The task that has to finish first.
    pub after: Option<usize>,
    pub workspace: Option<Workspace>,
    pub changes: Changes,
    /// The GitHub pull request it opened, if any.
    pub pr: Option<u32>,
    /// Why it needs attention.
    pub note: String,
    phase: Phase,
    /// Goes ahead of tasks that have not started.
    urgent: bool,
    /// What to tell the agent when the current step starts again.
    outbox: Option<String>,
    asked_verdict: bool,
    /// True once a reviewer approved it and no later reviewer rejected it.
    review_approved: bool,
    started: Option<Instant>,
    ended: Option<Instant>,
    /// Set for a cyber worker: its lead, shard and budgets.
    pub worker: Option<Worker>,
    /// A cyber lead that waits for its workers without holding a slot.
    pub(crate) awaiting_workers: bool,
}

/// Splits `coder@model#2` into the agent and the model.
fn parse_worker(worker: &str) -> (&str, Option<&str>) {
    let name = worker.split(['#', '@']).next().unwrap_or_default().trim();
    let model = worker.split_once('@').map(|(_, rest)| rest.split('#').next().unwrap_or_default().trim());
    (name, model.filter(|model| !model.is_empty()))
}

/// The number that makes `coder#2` a second worker, without its model.
fn worker_number(worker: &str) -> Option<&str> {
    let number = worker.split_once('#')?.1.split('@').next().unwrap_or_default().trim();
    (!number.is_empty()).then_some(number)
}

/// Who a worker is, ignoring its model: `coder@glm-5.4#2` is `coder#2`.
fn worker_key(worker: &str) -> String {
    let (name, _) = parse_worker(worker);
    match worker_number(worker) {
        Some(number) => format!("{name}#{number}"),
        None => name.to_string(),
    }
}

/// The same worker with its model replaced.
fn worker_with_model(worker: &str, model: &ModelInfo) -> String {
    let (name, _) = parse_worker(worker);
    match worker_number(worker) {
        Some(number) => format!("{name}@{}#{number}", model.id),
        None => format!("{name}@{}", model.id),
    }
}

/// The roles with parallel caps; other agents keep worker exclusivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotRole {
    Code,
    Review,
    General,
    Planner,
    Cyber,
}

fn slot_role(worker: &str) -> Option<SlotRole> {
    match parse_worker(worker).0 {
        "coder" => Some(SlotRole::Code),
        "reviewer" => Some(SlotRole::Review),
        "general" => Some(SlotRole::General),
        "planner" => Some(SlotRole::Planner),
        "cyber" | "cyber-source" | "cyber-worker" | "cyber-triager" | "cyber-validator" => Some(SlotRole::Cyber),
        _ => None,
    }
}

/// How many steps of one role may run at once on a provider.
fn role_capacity(provider: ProviderId, role: SlotRole) -> usize {
    match provider {
        ProviderId::OpencodeGo => match role {
            SlotRole::Code | SlotRole::Review | SlotRole::General => 10,
            SlotRole::Planner | SlotRole::Cyber => 5,
        },
        ProviderId::Antigravity => match role {
            SlotRole::Code | SlotRole::Review => 3,
            SlotRole::General | SlotRole::Planner | SlotRole::Cyber => 1,
        },
        ProviderId::Claude => 1,
    }
}

impl Step {
    /// The worker without its model, for narrow places.
    pub fn label(&self) -> String {
        match (self.worker.split_once('@'), self.worker.split_once('#')) {
            (Some((name, _)), Some((_, number))) if !name.contains('#') => format!("{name}#{number}"),
            (Some((name, _)), _) => name.to_string(),
            _ => self.worker.clone(),
        }
    }

    /// The model it runs on; None uses the main chat's model at start.
    pub fn model(&self) -> Option<&'static ModelInfo> {
        match &self.chat {
            Some(chat) => catalog::find_model(chat.provider, chat.model),
            None => self.def.model,
        }
    }

    fn current_model(&self) -> Option<(ProviderId, &'static str)> {
        match &self.chat {
            Some(chat) => Some((chat.provider, chat.model)),
            None => self.def.model.map(|model| (model.provider, model.id)),
        }
    }

    fn record_failed(&mut self, provider: ProviderId, model: &'static str, reason: &str) {
        if !self.failed.iter().any(|failed| failed.provider == provider && failed.model == model) {
            self.failed.push(FailedModel { provider, model, reason: reason.to_string() });
        }
    }

    /// Moves the step to `next`, returning the model it was on.
    fn switch_model(&mut self, next: &'static ModelInfo) -> Option<(ProviderId, &'static str)> {
        let old = self.current_model();
        self.def.model = Some(next);
        if let Some(chat) = &mut self.chat {
            chat.reset_model(next.provider, next.id);
        }
        self.retries = 0;
        self.retry_at = None;
        old
    }

    fn fell_back(&self) -> bool {
        !self.failed.is_empty()
    }

    /// Whether `name` means this step; a model or number it leaves out may be any.
    fn answers_to(&self, name: &str) -> bool {
        let number = |worker: &str| {
            worker.split_once('#').map(|(_, rest)| rest.split('@').next().unwrap_or_default().trim().to_string())
        };
        let (agent, model) = parse_worker(name);
        self.def.name == agent
            && number(name).is_none_or(|wanted| number(&self.worker) == Some(wanted))
            && model.is_none_or(|wanted| {
                let fits = |model: &ModelInfo| {
                    catalog::resolve(wanted, model.provider)
                        .is_ok_and(|found| (found.provider, found.id) == (model.provider, model.id))
                };
                self.model().is_some_and(fits) || self.origin.is_some_and(fits)
            })
    }
}

/// The first fallback that is neither the current model nor one already tried
/// on this step. A configured fallback model is tried first; fallback never
/// changes scope, approvals, permissions or the working directory.
fn next_fallback(
    current: (ProviderId, &'static str),
    failed: &[FailedModel],
    choice: crate::layers::FallbackChoice,
) -> Option<&'static ModelInfo> {
    let usable = |model: &'static ModelInfo| {
        model.provider != ProviderId::Claude
            && model.id != current.1
            && !failed.iter().any(|failed| failed.model == model.id)
    };
    match choice {
        crate::layers::FallbackChoice::Disabled => None,
        crate::layers::FallbackChoice::Model(model) => usable(model).then_some(model),
        crate::layers::FallbackChoice::BuiltIn => FALLBACK_MODELS.iter().find_map(|(provider, id)| {
            if *provider == ProviderId::Claude {
                return None;
            }
            catalog::find_model(*provider, id).filter(|model| usable(model))
        }),
    }
}

/// Whether any fallback model is usable, for a task whose primary provider has
/// no credentials at creation time.
fn fallback_available(
    model: &ModelInfo,
    ready: fn(ProviderId) -> bool,
    choice: crate::layers::FallbackChoice,
) -> bool {
    match choice {
        crate::layers::FallbackChoice::Disabled => false,
        crate::layers::FallbackChoice::Model(fallback) => {
            fallback.provider != ProviderId::Claude
                && fallback.id != model.id
                && ready(fallback.provider)
        }
        crate::layers::FallbackChoice::BuiltIn => FALLBACK_MODELS.iter().any(|(provider, id)| {
            *provider != ProviderId::Claude
                && *id != model.id
                && ready(*provider)
                && catalog::find_model(*provider, id).is_some()
        }),
    }
}

fn exhausted_error(kind: crate::llm::ErrorKind, failed: &[FailedModel]) -> String {
    let tried: Vec<String> =
        failed.iter().map(|failed| format!("{} ({})", failed.model, failed.reason)).collect();
    format!("{}: tried {}", kind.reason(), tried.join("; "))
}

impl Task {
    /// A queued task that has not started.
    fn new(id: usize, title: String, prompt: String, steps: Vec<Step>) -> Task {
        Task {
            id,
            title,
            prompt,
            steps,
            current: 0,
            state: State::Queued,
            rounds: 0,
            after: None,
            workspace: None,
            changes: Changes::default(),
            pr: None,
            note: String::new(),
            phase: Phase::Idle,
            urgent: false,
            outbox: None,
            asked_verdict: false,
            review_approved: false,
            started: None,
            ended: None,
            worker: None,
            awaiting_workers: false,
        }
    }

    pub fn elapsed(&self) -> Option<Duration> {
        Some(self.ended.unwrap_or_else(Instant::now) - self.started?)
    }

    pub fn step(&self) -> &Step {
        &self.steps[self.current]
    }

    fn chat_mut(&mut self) -> Option<&mut Conversation> {
        self.steps[self.current].chat.as_mut()
    }

    /// The step an agent name means, by its full name, its name and number
    /// without a model, or its agent definition.
    fn find_step(&self, agent: &str) -> Option<usize> {
        let key = worker_key(agent);
        self.steps
            .iter()
            .position(|step| step.worker == agent)
            .or_else(|| self.steps.iter().position(|step| worker_key(&step.worker) == key))
            .or_else(|| {
                if agent.contains('#') {
                    return None;
                }
                let name = parse_worker(agent).0;
                self.steps.iter().position(|step| step.def.name == name)
            })
    }

    /// The agent waits for the user to approve a tool.
    pub fn needs_approval(&self) -> bool {
        self.state == State::Running
            && self.step().chat.as_ref().is_some_and(|chat| chat.pending_tool.is_some())
    }

    /// The agent waits for the user to answer a question.
    pub fn needs_answer(&self) -> bool {
        self.state == State::Running
            && self.step().chat.as_ref().is_some_and(|chat| chat.question.is_some())
    }

    pub fn needs_user(&self) -> bool {
        self.needs_approval() || self.needs_answer()
    }

    pub fn cost_usd(&self) -> f64 {
        self.steps.iter().flat_map(|step| &step.chat).map(|chat| chat.session_cost_usd).sum()
    }

    /// Puts a (new or remade) worktree in place and points every existing
    /// step chat at it, so a resumed task never runs in a removed folder.
    fn adopt_workspace(&mut self, space: Workspace) {
        let cwd = space.cwd.clone();
        let path = crate::display_path(&cwd);
        self.workspace = Some(space);
        for step in &mut self.steps {
            if let Some(chat) = &mut step.chat {
                chat.cwd = cwd.clone();
                chat.path = path.clone();
            }
        }
    }

    fn end(&mut self, state: State, note: String) {
        self.state = state;
        self.note = note;
        self.phase = Phase::Idle;
        self.ended = Some(Instant::now());
        for step in &mut self.steps {
            if let Some(chat) = &mut step.chat {
                chat.forget_antigravity();
            }
        }
    }

    fn stop(&mut self) {
        if let Some(chat) = self.chat_mut() {
            chat.stop();
        }
        self.end(State::Stopped, String::new());
    }

    /// Whether the current step's agent has been told anything yet.
    fn seen(&self) -> bool {
        self.step().chat.as_ref().is_some_and(|chat| !chat.messages.is_empty())
    }

    /// The first message of a step, or what changed since the agent last saw it.
    fn briefing(&self) -> String {
        let seen = self.seen();
        let mut text = if seen {
            "The task came back to you after more work.".to_string()
        } else {
            format!("Task: {}\n\n{}", self.title, self.prompt)
        };
        for step in &self.steps[..self.current] {
            if let Some(report) = &step.report {
                text.push_str(&format!("\n\nReport from {}:\n{}", step.worker, cut(report)));
            }
            if let Some(review) = &step.review {
                text.push_str(&format!("\n\n{}", cut(review)));
            }
        }
        if self.step().def.review {
            if let Some(space) = &self.workspace {
                let diff = if self.changes.diff.trim().is_empty() {
                    "(no changes)".to_string()
                } else {
                    let settings = crate::egress::Settings::load(&space.cwd);
                    crate::egress::filter_diff(&space.cwd, self.changes.diff.trim_end(), &settings)
                };
                text.push_str(&format!(
                    "\n\nChanges on branch {} since {}:\n{diff}",
                    space.branch, space.base
                ));
            }
            text.push_str(
                "\n\nEnd your report with a line that says exactly `VERDICT: APPROVE` or \
                 `VERDICT: CHANGES`. Ask for changes only for problems that must be fixed.",
            );
        }
        text
    }

    fn begin(
        &mut self,
        main: &Conversation,
        ready: fn(ProviderId) -> bool,
        fallback: crate::layers::FallbackChoice,
    ) -> Result<Vec<String>, String> {
        // Both are put back if the step cannot start.
        let outbox = self.outbox.take();
        let text = match outbox.clone() {
            Some(text) if self.seen() => text,
            Some(text) => format!("{}\n\n{text}", self.briefing()),
            None => self.briefing(),
        };
        let held = std::mem::take(&mut self.steps[self.current].inbox);
        let text = format!("{}\n\n{}", text.trim_end(), held.join("\n\n")).trim().to_string();
        let cwd = self
            .workspace
            .as_ref()
            .map(|space| space.cwd.clone())
            .or_else(|| self.worker.as_ref().map(|worker| worker.cwd.clone()));
        let max_requests = self.worker.as_ref().map(|worker| worker.max_requests);
        let triage = self.worker.as_ref().and_then(|worker| worker.triage.clone());
        let task_id = self.id;
        // The steps of a task share one baseline, so a later step covers a
        // review that failed in an earlier one.
        let earlier = self.steps.iter().find_map(|step| step.chat.as_ref()).map(|chat| chat.guard.clone());
        let step = &mut self.steps[self.current];
        step.chat.get_or_insert_with(|| {
            let def = &step.def;
            let (provider, model) =
                def.model.map_or((main.provider, main.model), |model| (model.provider, model.id));
            let mut chat = Conversation::new(provider, model, def.effort.unwrap_or(main.effort));
            chat.path = cwd.as_ref().map_or_else(|| main.path.clone(), |cwd| crate::display_path(cwd));
            chat.cwd = cwd.unwrap_or_else(|| main.cwd.clone());
            chat.backend = main.backend.clone();
            chat.cyber_state_root = main.cyber_state_root.clone();
            chat.guard.caps = main.guard.caps.clone();
            chat.guard.ready = ready;
            // A task with a branch of its own is reviewed against its start.
            if let Some(earlier) = &earlier {
                chat.guard.share_progress(earlier);
            } else if def.worktree
                && let Some(space) = &self.workspace
            {
                chat.guard.set_base(&chat.cwd, &space.base);
            }
            chat.agent = Some(AgentRole {
                name: step.worker.clone(),
                prompt: def.prompt.clone(),
                tools: def.tools.clone(),
                profile: def.profile.clone(),
                sandbox: def.sandbox,
                permission: def.permission,
            });
            chat
        });

        // A task whose provider has no credentials falls back at start too,
        // instead of failing when another model can do the work.
        let mut notices = Vec::new();
        loop {
            let Some((provider, model)) = step.current_model() else {
                break;
            };
            if ready(provider) {
                break;
            }
            let reason = crate::llm::ErrorKind::Credentials.reason();
            step.record_failed(provider, model, reason);
            let Some(next) = next_fallback((provider, model), &step.failed, fallback) else {
                step.inbox = held;
                let err = exhausted_error(crate::llm::ErrorKind::Credentials, &step.failed);
                self.outbox = outbox;
                return Err(err);
            };
            if !ready(next.provider) {
                step.record_failed(next.provider, next.id, reason);
                continue;
            }
            if let Some((_, old)) = step.switch_model(next) {
                notices.push(format!(
                    "Task {task_id}: {old} unavailable ({reason}), switched to {}",
                    next.id
                ));
                let entry = crate::accounting::UsageEntry::fallback(
                    next.provider,
                    next.id,
                    old,
                    reason,
                );
                let _ = crate::accounting::append(&main.cwd, &entry);
            }
        }
        step.retry_at = None;
        step.retries = 0;
        let chat = step.chat.as_mut().expect("chat was created above");
        if let Some(max) = max_requests
            && chat.request_budget.is_none()
        {
            chat.request_budget = Some(Arc::new(crate::netguard::RequestBudget::new(max)));
        }
        if let Some(triage) = triage {
            chat.limit_triage(triage.diff_base, triage.max_tool_calls);
        }
        chat.mode_override = Some(main.mode());
        chat.guard.switch = main.guard.switch;
        chat.send_prompt(text, Vec::new(), timestamp());
        self.phase = Phase::Working;
        Ok(notices)
    }
}

fn cut(text: &str) -> String {
    if text.len() <= MAX_REPORT {
        return text.trim().to_string();
    }
    let end = (0..=MAX_REPORT).rev().find(|at| text.is_char_boundary(*at)).unwrap_or(0);
    format!("{}\n… (cut)", text[..end].trim())
}

/// The number of the last GitHub pull request URL in `text`; None when there
/// is none, so issue, commit or prose numbers do not count.
pub fn pr_number(text: &str) -> Option<u32> {
    static URL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?:https?://)?(?:www\.)?github\.com/[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*/pull/([0-9]+)\b",
        )
        .expect("valid PR URL regex")
    });
    URL.captures_iter(text)
        .filter(|found| {
            let at = found.get(0).map_or(0, |whole| whole.start());
            !text[..at].chars().next_back().is_some_and(|prev| prev.is_ascii_alphanumeric() || matches!(prev, '.' | '-' | '_'))
        })
        .filter_map(|found| found.get(1)?.as_str().parse().ok())
        .last()
}

/// An assistant message without any inline tool-call markup.
fn assistant_prose(message: &ChatMessage) -> &str {
    if !message.calls.is_empty() {
        return &message.text;
    }
    match tools::call_marker(&message.text) {
        Some(at) => &message.text[..at],
        None => &message.text,
    }
}

/// True when a bash command runs `gh pr create`.
fn opens_pr(call: &ToolCall) -> bool {
    let ToolCall::Bash { command } = call else { return false };
    static CREATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?:^|[;&|()\n`$])\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*gh\s+pr\s+create(?:\s|$)",
        )
        .expect("valid gh pr create regex")
    });
    CREATE.is_match(command)
}

/// Reads the last verdict line; None when the reviewer gave none.
fn verdict(report: &str) -> Option<bool> {
    report.lines().rev().find_map(|line| {
        let line = line.to_uppercase();
        let word = line.split_once("VERDICT:")?.1.trim_matches(|ch: char| !ch.is_alphanumeric()).to_string();
        match word.as_str() {
            "APPROVE" | "APPROVED" => Some(true),
            "CHANGES" | "CHANGES REQUESTED" => Some(false),
            _ => None,
        }
    })
}

/// Matches each new step to the old one it can reuse, never using an old
/// step twice: an exact worker first (the same number and model: a named
/// model against the old step's current or origin model, or a plain worker
/// against an old step whose name carries no model), then the same worker
/// key, then the same agent definition. Stronger matches across the whole
/// list come first, so a plain entry cannot take a model-specific step's
/// place before that step's own entry is matched.
fn plan_matches(old: &[Step], fresh: &[Step], explicit: &[bool]) -> Vec<Option<usize>> {
    let mut used = vec![false; old.len()];
    let mut mapping = vec![None; fresh.len()];
    for pass in 0..3 {
        for (at, new) in fresh.iter().enumerate() {
            if mapping[at].is_some() {
                continue;
            }
            let wanted = explicit[at]
                .then_some(new.def.model)
                .flatten()
                .map(|model| (model.provider, model.id));
            let found = (0..old.len()).find(|&index| {
                if used[index] {
                    return false;
                }
                match pass {
                    0 => {
                        if worker_key(&old[index].worker) != worker_key(&new.worker) {
                            return false;
                        }
                        match wanted {
                            Some(wanted) => {
                                old[index].current_model() == Some(wanted)
                                    || old[index].origin.map(|model| (model.provider, model.id))
                                        == Some(wanted)
                            }
                            None => parse_worker(&old[index].worker).1.is_none(),
                        }
                    }
                    1 => worker_key(&old[index].worker) == worker_key(&new.worker),
                    _ => old[index].def.name == new.def.name,
                }
            });
            if let Some(index) = found {
                used[index] = true;
                mapping[at] = Some(index);
            }
        }
    }
    mapping
}

/// The model a reused step keeps or takes.
fn merged_model(old: &Step, fresh: &Step, explicit: bool) -> Option<&'static ModelInfo> {
    if explicit {
        fresh.def.model
    } else {
        old.model().or(old.def.model).or(fresh.def.model)
    }
}

/// The worker name a reused step gets: the new one when the edit names a
/// model, the old one when it is the same worker (keeping its override), or
/// the new one carrying the old model when that changed.
fn merged_worker(old: &Step, fresh: &Step, explicit: bool) -> String {
    if explicit {
        return fresh.worker.clone();
    }
    if worker_key(&old.worker) == worker_key(&fresh.worker) {
        return old.worker.clone();
    }
    let old_model = old.model().or(old.def.model);
    let differs =
        old_model.map(|model| (model.provider, model.id)) != fresh.def.model.map(|model| (model.provider, model.id));
    match old_model {
        Some(model) if differs => worker_with_model(&fresh.worker, model),
        _ => fresh.worker.clone(),
    }
}

/// Folds a freshly built step's spec into the old step matched to it,
/// keeping its chat, report, inbox, failure history and model override.
fn reuse_step(mut old: Step, fresh: Step, explicit: bool) -> Step {
    let model = merged_model(&old, &fresh, explicit);
    let worker = merged_worker(&old, &fresh, explicit);
    let Step { mut def, origin, .. } = fresh;
    def.model = model;
    if explicit
        && let (Some(chat), Some(next)) = (&mut old.chat, model)
        && (chat.provider, chat.model) != (next.provider, next.id)
    {
        chat.switch_model(next);
        old.retries = 0;
        old.retry_at = None;
    }
    old.worker = worker;
    old.def = def;
    if explicit {
        old.origin = origin;
    }
    if let Some(chat) = &mut old.chat {
        chat.agent = Some(AgentRole {
            name: old.worker.clone(),
            prompt: old.def.prompt.clone(),
            tools: old.def.tools.clone(),
            profile: old.def.profile.clone(),
            sandbox: old.def.sandbox,
            permission: old.def.permission,
        });
    }
    old
}

/// Where an edited task picks up by default: the first step in the new order
/// that has no report yet, or else the first one whose place changed.
fn resume_point(old: &[Step], mapping: &[Option<usize>]) -> usize {
    let unrun = (0..mapping.len()).find(|&at| match mapping[at] {
        Some(old_at) => old[old_at].report.is_none(),
        None => true,
    });
    unrun
        .or_else(|| (0..mapping.len()).find(|&at| mapping[at] != Some(at)))
        .unwrap_or(0)
}

/// The step an explicit edit `start` names: a 0-based index, a worker name
/// or an agent name.
fn resolve_start(steps: &[(&str, &str)], start: &str) -> Result<usize, String> {
    let start = start.trim();
    if let Ok(index) = start.parse::<usize>() {
        if index < steps.len() {
            return Ok(index);
        }
        let count = steps.len();
        return Err(format!(
            "start {index} is out of range: the task has {count} {} (0 to {})",
            if count == 1 { "step" } else { "steps" },
            count - 1
        ));
    }
    let key = worker_key(start);
    steps
        .iter()
        .position(|(worker, _)| *worker == start)
        .or_else(|| steps.iter().position(|(worker, _)| worker_key(worker) == key))
        .or_else(|| {
            let name = parse_worker(start).0;
            steps.iter().position(|(_, agent)| *agent == name)
        })
        .ok_or_else(|| {
            let names: Vec<&str> = steps.iter().map(|(worker, _)| *worker).collect();
            format!("start {start:?} is not one of the task's steps: {}", names.join(", "))
        })
}

/// Runs the GitHub CLI in a folder. Tests replace it so that no network is
/// needed and no real PR can be touched.
pub type GhRunner = Arc<dyn Fn(&Path, &[&str]) -> Result<String, String> + Send + Sync>;

fn run_gh(dir: &Path, args: &[&str]) -> Result<String, String> {
    let mut command = Command::new("gh");
    command.current_dir(dir).args(args).env("GH_PROMPT_DISABLED", "1");
    let done = process::output(&mut command, Duration::from_secs(120), &AtomicBool::new(false))
        .map_err(|err| format!("could not run gh: {err}"))?;
    let stdout = String::from_utf8_lossy(&done.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&done.stderr).trim().to_string();
    if done.code == Some(0) {
        Ok(stdout)
    } else if !stderr.is_empty() {
        Err(stderr)
    } else if !stdout.is_empty() {
        Err(stdout)
    } else {
        Err(format!(
            "gh {} exited with {}",
            args.first().copied().unwrap_or("command"),
            done.code.map_or_else(|| "a signal".to_string(), |code| code.to_string())
        ))
    }
}

fn gh_state(output: &str) -> Option<String> {
    let trimmed = output.trim();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(state) = value.get("state").and_then(|state| state.as_str())
    {
        return Some(state.trim().to_uppercase());
    }
    let word = trimmed.trim_matches(|ch: char| !ch.is_ascii_alphanumeric()).to_uppercase();
    (!word.is_empty() && !word.contains(' ')).then_some(word)
}

fn gh_merged(gh: &GhRunner, dir: &Path, pr: u32) -> Result<bool, String> {
    let output = gh(dir, &["pr", "view", &pr.to_string(), "--json", "state"])?;
    Ok(gh_state(&output).is_some_and(|state| state == "MERGED"))
}

enum MergeOutcome {
    Merged,
    AlreadyMerged,
    Failed(String),
}

/// Merges the PR with a squash, or finds out why not. A PR merged in the
/// meantime counts as merged rather than as an error.
fn run_merge(gh: &GhRunner, dir: &Path, pr: u32) -> MergeOutcome {
    match gh(dir, &["pr", "merge", &pr.to_string(), "--squash"]) {
        Ok(_) => MergeOutcome::Merged,
        Err(err) => {
            let already = err.to_lowercase().contains("already merged");
            if already || gh_merged(gh, dir, pr).unwrap_or(false) {
                MergeOutcome::AlreadyMerged
            } else {
                MergeOutcome::Failed(err)
            }
        }
    }
}

fn first_line(text: &str) -> &str {
    text.lines().map(str::trim).find(|line| !line.is_empty()).unwrap_or(text.trim())
}

enum AutoJob {
    Merge { task: usize, pr: u32, rx: Receiver<MergeOutcome> },
    Check { task: usize, pr: u32, rx: Receiver<Result<bool, String>> },
    Clean { task: usize, rx: Receiver<Result<String, String>> },
}

enum AutoDone {
    Merge { task: usize, pr: u32, outcome: MergeOutcome },
    Check { task: usize, pr: u32, state: Result<bool, String> },
    Clean { task: usize, result: Result<String, String> },
}

/// Whether a task has stopped working and can be cleaned up.
fn is_ended(task: &Task) -> bool {
    !matches!(task.state, State::Queued | State::Running)
}

pub struct Board {
    pub tasks: Vec<Task>,
    pub defs: Vec<AgentDef>,
    /// What to tell the main agent once it is free.
    pub notices: Vec<String>,
    next_id: usize,
    /// Where worktrees go.
    pub home: PathBuf,
    /// Whether the user is signed in to a provider.
    pub ready: fn(ProviderId) -> bool,
    /// Defaults saved in `/settings`.
    pub settings: TaskSettings,
    /// The GitHub CLI runner; tests replace it with a fake.
    pub gh: GhRunner,
    /// Finished tasks whose PRs have to be merged when no one is on the UI.
    pending_merge: Vec<(usize, u32)>,
    pending_check: Vec<(usize, u32)>,
    /// Tasks whose PR is already known to be merged.
    auto_merged: HashSet<usize>,
    /// Tasks whose automatic cleanup could not remove the worktree.
    cleanup_failed: HashSet<usize>,
    /// Tasks whose merge check error was already reported.
    check_reported: HashSet<usize>,
    /// When ended tasks were last checked for a merged PR.
    last_auto_check: Option<Instant>,
    /// How often ended tasks are rechecked for a merged PR.
    pub check_interval: Duration,
    auto_jobs: Vec<AutoJob>,
    /// Layer switches, review caps and fallback choice (T20).
    pub layers: crate::layers::Layers,
    /// Rolling-hour review counts for this board session.
    pub review_caps: crate::layers::ReviewCaps,
    /// Where the runner records what happens; disabled elsewhere.
    pub log: RunLog,
    /// What the log last said about each task.
    seen: HashMap<usize, Seen>,
}

impl Board {
    pub fn new(defs: Vec<AgentDef>, home: PathBuf) -> Self {
        Self {
            tasks: Vec::new(),
            defs,
            notices: Vec::new(),
            next_id: 1,
            home,
            ready: |provider| auth::check(provider).is_ok(),
            settings: TaskSettings::default(),
            gh: Arc::new(run_gh),
            pending_merge: Vec::new(),
            pending_check: Vec::new(),
            auto_merged: HashSet::new(),
            cleanup_failed: HashSet::new(),
            check_reported: HashSet::new(),
            last_auto_check: None,
            check_interval: AUTO_CHECK_INTERVAL,
            auto_jobs: Vec::new(),
            layers: crate::layers::Layers::from_config_env(&crate::config::load()),
            review_caps: crate::layers::ReviewCaps::new(),
            log: RunLog::default(),
            seen: HashMap::new(),
        }
    }

    /// True while an automatic merge or worktree cleanup is still running.
    pub fn jobs_pending(&self) -> bool {
        !self.auto_jobs.is_empty()
            || !self.pending_merge.is_empty()
            || !self.pending_check.is_empty()
    }

    fn cleanup_in_progress(&self, id: usize) -> bool {
        self.auto_jobs.iter().any(|job| matches!(job, AutoJob::Clean { task, .. } if *task == id))
    }

    /// Replaces the task settings, checking ended tasks at once when automatic
    /// cleanup is switched on.
    pub fn set_settings(&mut self, settings: TaskSettings) {
        if !self.settings.auto_clean_worktree && settings.auto_clean_worktree {
            self.last_auto_check = None;
        }
        self.settings = settings;
    }

    /// Runs the next periodic merge check as soon as the board is polled.
    pub fn expedite_auto_checks(&mut self) {
        self.last_auto_check = None;
    }

    pub fn task(&self, id: usize) -> Option<&Task> {
        self.tasks.iter().find(|task| task.id == id)
    }

    fn index(&self, id: usize) -> Option<usize> {
        self.tasks.iter().position(|task| task.id == id)
    }

    pub fn chat_mut(&mut self, id: usize) -> Option<&mut Conversation> {
        let index = self.index(id)?;
        self.tasks[index].chat_mut()
    }

    pub fn count(&self, state: State) -> usize {
        self.tasks.iter().filter(|task| task.state == state).count()
    }

    /// Tasks not finished yet, for the prompt when quitting.
    pub fn active(&self) -> usize {
        self.count(State::Running) + self.count(State::Queued)
    }

    /// True while any task is moving: running, or queued behind work that is.
    /// Tasks stuck behind a failed, stopped or needs-you dependency do not
    /// count.
    pub fn working(&self) -> bool {
        (0..self.tasks.len()).any(|index| self.progressing(index, 0))
    }

    fn progressing(&self, index: usize, depth: usize) -> bool {
        if depth > self.tasks.len() {
            return false;
        }
        let task = &self.tasks[index];
        match task.state {
            State::Running => true,
            State::Queued => match self.waits_for(task) {
                None => true,
                Some(id) => self.index(id).is_some_and(|index| self.progressing(index, depth + 1)),
            },
            _ => false,
        }
    }

    /// The first task whose agent waits for an approval or an answer.
    pub fn needs_user(&self) -> Option<usize> {
        self.tasks.iter().find(|task| task.needs_user()).map(|task| task.id)
    }

    /// The task whose result this one still waits for.
    pub fn waits_for(&self, task: &Task) -> Option<usize> {
        task.after.filter(|id| self.task(*id).is_some_and(|other| other.state != State::Done))
    }

    /// Drops finished tasks that nothing depends on.
    pub fn forget_finished(&mut self) {
        let mut needed: Vec<usize> = self.tasks.iter().filter_map(|task| task.after).collect();
        needed.extend(
            self.tasks.iter().filter(|task| self.held_for_lead(task)).map(|task| task.id),
        );
        self.tasks.retain(|task| {
            !matches!(task.state, State::Done | State::Failed | State::Stopped) || needed.contains(&task.id)
        });
    }

    /// Describes the agents to the main model.
    pub fn catalog(&self) -> String {
        let agents: Vec<String> =
            self.defs.iter().map(|def| {
            let model = def.model.map(|model| format!(", on {}", model.id)).unwrap_or_default();
            format!("{} ({}{model})", def.name, def.description)
        }).collect();
        format!(
            "Agents: {}. Use planner instead of general when a task has a planning step or \
             needs research before implementation: it investigates the repo, docs and \
             alternatives and writes a concrete implementation plan a coder can follow. They \
             use a default model for this chat's provider unless they name one, but any of \
             them can run on any model of any provider, whichever this chat uses; choose one \
             when the user asks for it, use set_task_model to switch a task's agent while it \
             works, and edit_task to add, remove or reorder a task's agents. Models: {}.",
            agents.join("; "),
            catalog::list(self.ready)
        )
    }

    /// Carries out a call of the main agent.
    pub fn handle(&mut self, call: &ToolCall, main: &Conversation) -> String {
        self.try_handle(call, main).unwrap_or_else(|err| format!("Error: {err}"))
    }

    /// `handle`, keeping failures apart from results.
    pub fn try_handle(&mut self, call: &ToolCall, main: &Conversation) -> Result<String, String> {
        let done = match call {
            ToolCall::SpawnAgent { agent, title, prompt, model } => {
                // Every spawned agent is a worker of its own, so they run side by side.
                let mut worker = agent.clone();
                if !worker.contains('#') {
                    worker.push_str(&format!("#{}", self.next_id));
                }
                if let Some(model) = model {
                    let number = worker.split_once('#').map(|(_, number)| number).unwrap_or_default();
                    worker = format!("{}@{model}#{number}", parse_worker(agent).0);
                }
                let spec = TaskSpec {
                    title: title.clone(),
                    prompt: prompt.clone(),
                    steps: vec![worker],
                    after: None,
                };
                self.create(&[spec], main)
            }
            ToolCall::CreateTasks { tasks } => self.create(tasks, main),
            ToolCall::MessageAgent { task, agent, message, interrupt } => {
                self.deliver(*task, agent.as_deref(), message, *interrupt)
            }
            ToolCall::SetTaskModel { task, agent, model } => {
                self.set_model(*task, agent.as_deref(), model, main)
            }
            ToolCall::EditTask { task, steps, start } => {
                self.edit(*task, steps, start.as_deref(), main)
            }
            ToolCall::ListTasks => Ok(self.list()),
            ToolCall::StopTask { task } => self.stop(*task),
            _ => Err("this call is not about tasks".to_string()),
        };
        self.log_changes();
        done
    }

    /// Records an event about the current step of a task.
    fn log_step(&self, event: &str, index: usize, extra: &[(&str, &str)]) {
        if self.log.path().is_none() {
            return;
        }
        let task = &self.tasks[index];
        let step = task.step();
        let (id, at) = (task.id.to_string(), task.current.to_string());
        let model = step.model().map_or("", |model| model.id);
        let mut fields =
            vec![("task", id.as_str()), ("step", &at), ("agent", &step.worker), ("model", model)];
        fields.extend_from_slice(extra);
        self.log.event(event, &fields);
    }

    fn log_merge_skipped(&self, index: usize, pr: u32) {
        let pr = pr.to_string();
        let extra = [("pr", pr.as_str()), ("reason", "auto_squash_merge is off")];
        self.log_step("auto_merge_skipped", index, &extra);
    }

    /// Records every task whose state, step, round or model changed.
    pub fn log_changes(&mut self) {
        if self.log.path().is_none() {
            return;
        }
        for index in 0..self.tasks.len() {
            let task = &self.tasks[index];
            let model = task.step().model().map(|model| model.id);
            let now = (task.state, task.current, task.rounds, model);
            if self.seen.insert(task.id, now) == Some(now) {
                continue;
            }
            let state = format!("{:?}", task.state);
            let round = task.rounds.to_string();
            let note = crate::llm::brief_error(&task.note);
            let mut extra = vec![("state", state.as_str()), ("round", &round)];
            if !note.is_empty() {
                extra.push(("note", &note));
            }
            self.log_step("task_state", index, &extra);
        }
    }

    /// Builds a new step from a worker spec such as
    /// `coder@deepseek-v4.1-flash#2`, fixing its default model now so a later
    /// switch of the main chat does not change it. Also says whether the spec
    /// named a model itself.
    fn build_step(&self, worker: &str, main: &Conversation) -> Result<(Step, bool), String> {
        let (name, model) = parse_worker(worker);
        let mut def = self.defs.iter().find(|def| def.name == name).cloned().ok_or_else(|| {
            let names: Vec<&str> = self.defs.iter().map(|def| def.name.as_str()).collect();
            format!("there is no agent {name:?}; available: {}", names.join(", "))
        })?;
        let explicit = model.is_some();
        let mut worker = worker.to_string();
        if let Some(model) = model {
            let model = catalog::resolve(model, main.provider)?;
            def.model = Some(model);
            // However it was written, the same model is the same worker.
            worker = worker_with_model(&worker, model);
        }
        if def.model.is_none() {
            def.model = self
                .settings
                .resolve_role_model(&def.name)
                .or_else(|| catalog::agent_default_model(main.provider))
                .or_else(|| catalog::find_model(main.provider, main.model));
        }
        let origin = def.model;
        Ok((
            Step {
                worker,
                def,
                chat: None,
                report: None,
                review: None,
                origin,
                inbox: Vec::new(),
                failed: Vec::new(),
                retries: 0,
                retry_at: None,
                slot_provider: None,
                last_error: None,
            },
            explicit,
        ))
    }

    /// Whether a model is signed in, or a fallback model is.
    fn check_ready(&self, model: Option<&'static ModelInfo>) -> Result<(), String> {
        if let Some(model) = model
            && !(self.ready)(model.provider)
            && !fallback_available(model, self.ready, self.layers.fallback)
        {
            return Err(format!(
                "{} needs {}, and the user is not signed in to it",
                model.id,
                model.provider.label()
            ));
        }
        Ok(())
    }

    fn create(&mut self, specs: &[TaskSpec], main: &Conversation) -> Result<String, String> {
        if specs.is_empty() || specs.len() > MAX_TASKS {
            return Err(format!("give 1 to {MAX_TASKS} tasks"));
        }
        // Check everything first, so a mistake creates nothing.
        let mut tasks: Vec<Task> = Vec::new();
        for (nth, spec) in specs.iter().enumerate() {
            if spec.steps.is_empty() {
                return Err(format!("task {:?} has no steps", spec.title));
            }
            let steps = spec
                .steps
                .iter()
                .map(|worker| {
                    let (step, _) = self.build_step(worker, main)?;
                    self.check_ready(step.def.model)?;
                    Ok(step)
                })
                .collect::<Result<Vec<_>, String>>()?;
            let after = match &spec.after {
                None => None,
                Some(name) => Some(
                    tasks
                        .iter()
                        .chain(&self.tasks)
                        .find(|task| task.title == *name || task.id.to_string() == *name)
                        .map(|task| task.id)
                        .ok_or_else(|| {
                            format!("{:?} comes after {name:?}, which is not an earlier task", spec.title)
                        })?,
                ),
            };
            tasks.push(Task {
                after,
                ..Task::new(self.next_id + nth, spec.title.clone(), spec.prompt.clone(), steps)
            });
        }

        let isolated = tasks.iter().any(|task| task.steps.iter().any(|step| step.def.worktree));
        if isolated && main.mode() == "plan" {
            return Err("plan mode does not allow changes, so no agent can write code; plan with \
                        the user until they switch mode"
                .to_string());
        }
        let mut text = String::from("Started in the background:");
        for task in &tasks {
            let steps: Vec<&str> = task.steps.iter().map(|step| step.worker.as_str()).collect();
            text.push_str(&format!("\n- task {}: {} ({})", task.id, task.title, steps.join(" → ")));
        }
        if isolated {
            text.push_str(if workspace::available(&main.cwd) {
                "\nCoding tasks each get a git worktree on a conventional branch (`type/slug`) \
                 made from the last commit, without the user's uncommitted edits. Agents commit \
                 with Conventional Commits. dani never merges them."
            } else {
                "\nThis folder is not a git repository with a commit, so the agents all work \
                 directly in it."
            });
        }
        text.push_str(
            "\nYou get a notice when each one ends. Tell the user what you started and end your \
             turn; do not wait, poll or do the same work yourself.",
        );
        self.next_id += tasks.len();
        self.tasks.append(&mut tasks);
        Ok(text)
    }

    pub fn message(&mut self, id: usize, agent: Option<&str>, message: &str) -> Result<String, String> {
        self.deliver(id, agent, message, false)
    }

    /// Sends `message` to a task's agent. With `interrupt`, an agent working
    /// on the task now stops its current stream or tool call and continues
    /// the same task with the message; any other agent gets it as usual.
    pub fn deliver(
        &mut self,
        id: usize,
        agent: Option<&str>,
        message: &str,
        interrupt: bool,
    ) -> Result<String, String> {
        let index = self.index(id).ok_or_else(|| format!("there is no task {id}"))?;
        if is_ended(&self.tasks[index]) && self.cleanup_in_progress(id) {
            return Err(format!(
                "task {id} is having its worktree cleaned up; try again in a moment"
            ));
        }
        let task = &mut self.tasks[index];
        let live = matches!(task.state, State::Running | State::Queued);
        let named = match agent {
            Some(name) => {
                // Of several steps that fit, the one whose turn comes first.
                let from = if live { task.current } else { 0 };
                let find = |fits: &dyn Fn(&Step) -> bool| {
                    (from..task.steps.len()).chain((0..from).rev()).find(|&at| fits(&task.steps[at]))
                };
                let found = find(&|step| step.worker == name).or_else(|| find(&|step| step.answers_to(name)));
                Some(found.ok_or_else(|| {
                    let names: Vec<&str> = task.steps.iter().map(|step| step.worker.as_str()).collect();
                    format!("task {id} has no agent {name:?}; its agents: {}", names.join(", "))
                })?)
            }
            None => None,
        };
        let text = format!("Message about this task:\n{message}");
        if live {
            let at = named.unwrap_or(task.current);
            let working = task.state == State::Running && !matches!(task.phase, Phase::Preparing(_));
            let current = task.step().worker.clone();
            let can_interrupt = interrupt
                && task.state == State::Running
                && at == task.current
                && matches!(task.phase, Phase::Working);
            let step = &mut task.steps[at];
            if can_interrupt && step.chat.is_some() {
                let retrying = step.retry_at.take().is_some();
                let stopped = step.chat.as_mut().is_some_and(|chat| chat.interrupt_work());
                if stopped || retrying {
                    step.retries = 0;
                    // Anything already queued for the turn came first, so it
                    // goes out with the interrupting message, in order.
                    step.inbox.push(text);
                    let text = std::mem::take(&mut step.inbox).join("\n\n");
                    if let Some(chat) = step.chat.as_mut() {
                        if retrying && !stopped {
                            chat.continue_prompt(text);
                        } else {
                            chat.send_prompt(text, Vec::new(), timestamp());
                        }
                    }
                    return Ok(format!(
                        "Interrupted {} on task {id}; it gets the message now.",
                        step.worker
                    ));
                }
            }
            step.inbox.push(text);
            let worker = &step.worker;
            return Ok(if at < task.current {
                format!(
                    "{worker} already had its turn and task {id} is now with {current}. The message is held \
                     and only delivered if the task returns to {worker}."
                )
            } else if at == task.current && working {
                format!("{worker} gets the message when its current turn ends.")
            } else {
                format!("{worker} gets the message when it starts on task {id}.")
            });
        }
        // Later steps run again on what comes out of this one.
        let worker = task.steps.iter().rposition(|step| !step.def.review);
        task.current = named.or(worker).unwrap_or(task.current);
        task.steps[task.current].inbox.push(text);
        // The messages alone, without a briefing on what changed.
        task.outbox = Some(String::new());
        task.state = State::Queued;
        task.note.clear();
        task.rounds = 0;
        task.urgent = true;
        task.asked_verdict = false;
        Ok(format!("Task {id} is back with {}, which gets the message when it starts.", task.step().worker))
    }

    pub fn set_model(
        &mut self,
        id: usize,
        agent: Option<&str>,
        query: &str,
        main: &Conversation,
    ) -> Result<String, String> {
        let index = self.index(id).ok_or_else(|| format!("there is no task {id}"))?;
        let model = catalog::resolve(query, main.provider)?;
        if !(self.ready)(model.provider) {
            return Err(format!(
                "{} needs {}, and the user is not signed in to it",
                model.id,
                model.provider.label()
            ));
        }
        let task = &mut self.tasks[index];
        let at = match agent {
            Some(name) => task
                .find_step(name)
                .ok_or_else(|| format!("task {id} has no agent {name:?}"))?,
            None => task.current,
        };
        let (state, current) = (task.state, task.current == at);
        let step = &mut task.steps[at];
        let worker = worker_with_model(&step.worker, model);
        step.worker = worker.clone();
        step.def.model = Some(model);
        let label = step.label();
        if let Some(chat) = &mut step.chat {
            if let Some(role) = &mut chat.agent {
                role.name = worker;
            }
            let call = if chat.streaming {
                Some("LLM call")
            } else if chat.running_tool.is_some() {
                Some("tool call")
            } else {
                None
            };
            if !chat.switch_model(model) {
                let call = call.unwrap_or("call");
                return Ok(format!(
                    "{} on task {id} switches to {} ({}); it takes effect as soon as the current \
                     {call} finishes, before the next request.",
                    label,
                    model.id,
                    model.provider.label()
                ));
            }
            return Ok(if state == State::Running && current {
                format!(
                    "{} on task {id} now uses {} ({}).",
                    label,
                    model.id,
                    model.provider.label()
                )
            } else {
                format!(
                    "{} on task {id} will use {} ({}) when the task returns to it.",
                    label,
                    model.id,
                    model.provider.label()
                )
            });
        }
        Ok(if matches!(state, State::Running | State::Queued) {
            format!(
                "{} on task {id} will use {} ({}) when its step starts.",
                label,
                model.id,
                model.provider.label()
            )
        } else {
            format!(
                "{} on task {id} will use {} ({}) if the task returns to it.",
                label,
                model.id,
                model.provider.label()
            )
        })
    }

    /// Replaces a task's steps with a new ordered list. Steps that still
    /// name the same agent keep their chat, reports and model; the task may
    /// be queued, running or ended.
    fn edit(
        &mut self,
        id: usize,
        specs: &[String],
        start: Option<&str>,
        main: &Conversation,
    ) -> Result<String, String> {
        let index = self.index(id).ok_or_else(|| format!("there is no task {id}"))?;
        if specs.is_empty() {
            return Err(format!("task {id} needs at least one step"));
        }
        // Check every new entry and work out which old step each reuses
        // before touching the task, so a mistake changes nothing.
        let mut fresh = Vec::with_capacity(specs.len());
        let mut explicit = Vec::with_capacity(specs.len());
        for spec in specs {
            let (step, named) = self.build_step(spec, main)?;
            fresh.push(step);
            explicit.push(named);
        }
        let task = &self.tasks[index];
        let mapping = plan_matches(&task.steps, &fresh, &explicit);
        let mut reverse = vec![None; task.steps.len()];
        for (at, old_at) in mapping.iter().enumerate() {
            if let Some(old_at) = old_at {
                reverse[*old_at] = Some(at);
            }
        }
        let (title, running, queued) = (
            task.title.clone(),
            task.state == State::Running,
            task.state == State::Queued,
        );
        let old_current = task.current;
        if running && reverse[old_current].is_none() {
            let worker = &task.steps[old_current].worker;
            return Err(format!(
                "task {id} is running {worker}; a running step cannot be removed from its \
                 steps. Stop the task first, or keep {worker} in the new list."
            ));
        }
        let planned: Vec<(String, String, Option<&'static ModelInfo>)> = fresh
            .iter()
            .enumerate()
            .map(|(at, step)| match mapping[at] {
                Some(old_at) => {
                    let old = &task.steps[old_at];
                    (
                        merged_worker(old, step, explicit[at]),
                        step.def.name.clone(),
                        merged_model(old, step, explicit[at]),
                    )
                }
                None => (step.worker.clone(), step.def.name.clone(), step.def.model),
            })
            .collect();
        if main.mode() == "plan" && fresh.iter().any(|step| step.def.worktree) {
            return Err("plan mode does not allow changes, so no agent can write code; plan with \
                        the user until they switch mode"
                .to_string());
        }
        for (_, _, model) in &planned {
            self.check_ready(*model)?;
        }
        let chosen = match start {
            Some(start) => {
                let names: Vec<(&str, &str)> = planned
                    .iter()
                    .map(|(worker, agent, _)| (worker.as_str(), agent.as_str()))
                    .collect();
                Some(resolve_start(&names, start)?)
            }
            None => None,
        };
        let new_current = if running {
            reverse[old_current].unwrap_or(0)
        } else if queued {
            chosen.or(reverse[old_current]).unwrap_or_else(|| resume_point(&task.steps, &mapping))
        } else {
            chosen.unwrap_or_else(|| resume_point(&task.steps, &mapping))
        };
        let old_order: Vec<String> = task.steps.iter().map(|step| step.worker.clone()).collect();
        let new_order: Vec<String> = planned.iter().map(|(worker, _, _)| worker.clone()).collect();
        let added: Vec<&str> = mapping
            .iter()
            .enumerate()
            .filter(|(_, old_at)| old_at.is_none())
            .map(|(at, _)| new_order[at].as_str())
            .collect();
        let removed: Vec<&str> = (0..old_order.len())
            .filter(|&at| reverse[at].is_none())
            .map(|at| old_order[at].as_str())
            .collect();
        let reordered: Vec<String> = mapping
            .iter()
            .enumerate()
            .filter_map(|(at, old_at)| match old_at {
                Some(old_at) if *old_at != at => Some(format!("{} ({old_at} → {at})", new_order[at])),
                _ => None,
            })
            .collect();
        let kept: Vec<&str> = mapping
            .iter()
            .enumerate()
            .filter(|(at, old_at)| **old_at == Some(*at))
            .map(|(at, _)| new_order[at].as_str())
            .collect();

        // Everything checks out: apply the edit.
        let task = &mut self.tasks[index];
        let old_steps = std::mem::take(&mut task.steps);
        let mut old_steps: Vec<Option<Step>> = old_steps.into_iter().map(Some).collect();
        let mut steps = Vec::with_capacity(fresh.len());
        for (at, step) in fresh.into_iter().enumerate() {
            match mapping[at].and_then(|old_at| old_steps[old_at].take()) {
                Some(old) => steps.push(reuse_step(old, step, explicit[at])),
                None => steps.push(step),
            }
        }
        task.steps = steps;
        task.current = new_current;
        if queued && reverse[old_current] != Some(new_current) {
            // The step that was queued is gone or moved aside, so a hand-off
            // note written for it would go to the wrong agent.
            task.outbox = None;
        }
        if !running && !queued {
            task.state = State::Queued;
            task.phase = Phase::Idle;
            task.note.clear();
            task.rounds = 0;
            task.asked_verdict = false;
            task.urgent = true;
            task.outbox = None;
            task.ended = None;
            task.review_approved = false;
            let step = &mut task.steps[task.current];
            step.failed.clear();
            step.retries = 0;
            step.last_error = None;
        }

        let mut text = format!(
            "Edited task {id} \"{title}\": {} → {}.",
            old_order.join(" → "),
            new_order.join(" → ")
        );
        let mut changes = Vec::new();
        if !added.is_empty() {
            changes.push(format!("added {}", added.join(", ")));
        }
        if !removed.is_empty() {
            changes.push(format!("removed {}", removed.join(", ")));
        }
        if !reordered.is_empty() {
            changes.push(format!("reordered {}", reordered.join(", ")));
        }
        if !kept.is_empty() {
            changes.push(format!("kept {}", kept.join(", ")));
        }
        if !changes.is_empty() {
            text.push_str(&format!("\nSteps: {}.", changes.join("; ")));
        }
        let worker = &new_order[new_current];
        if running {
            text.push_str(&format!(
                "\nTask {id} is still running at step {new_current} ({worker})."
            ));
        } else if queued {
            text.push_str(&format!("\nTask {id} is queued at step {new_current} ({worker})."));
        } else {
            text.push_str(&format!(
                "\nTask {id} is queued again at step {new_current} ({worker})."
            ));
        }
        Ok(text)
    }

    pub fn stop(&mut self, id: usize) -> Result<String, String> {
        let index = self.index(id).ok_or_else(|| format!("there is no task {id}"))?;
        let task = &mut self.tasks[index];
        if !matches!(task.state, State::Running | State::Queued | State::NeedsYou) {
            return Err(format!("task {id} has already ended"));
        }
        task.stop();
        let pr = self.settings.auto_clean_worktree.then_some(task.pr).flatten();
        let mut text = format!("Stopped task {id}.");
        if let Some(space) = &task.workspace {
            text.push_str(&format!(" Its work so far is in {}.", space.root.display()));
        }
        if let Some(pr) = pr {
            self.pending_check.push((id, pr));
        }
        Ok(text + &self.waiting_on(id))
    }

    /// Deletes tasks that have ended; their branches stay. Removing worktrees
    /// can take a while, so that is left to the job it returns, which then
    /// reports on every task.
    pub fn delete(&mut self, ids: &[usize], dir: &Path) -> impl FnOnce() -> String + Send + use<> {
        let mut ids = ids.to_vec();
        ids.sort_unstable();
        ids.dedup();
        // Tasks build on earlier ones, so going backwards lets both go at once.
        let mut taken: Vec<_> = ids.into_iter().rev().map(|id| (id, self.take(id))).collect();
        taken.reverse();
        let dir = dir.to_path_buf();
        move || {
            let mut lines = Vec::new();
            if !taken.iter().any(|(_, task)| task.is_ok()) {
                lines.push("Error: no task was deleted.".to_string());
            }
            for (id, task) in taken {
                lines.push(match task {
                    Err(err) => format!("Task {id} not deleted: {err}."),
                    Ok(None) => format!("Task {id} deleted."),
                    Ok(Some(space)) => match space.remove(&dir) {
                        Ok(()) => format!("Task {id} deleted. Branch {} is kept.", space.branch),
                        Err(why) => format!(
                            "Task {id} deleted. Branch {} is kept, and so is its worktree in {}: {why}",
                            space.branch,
                            space.root.display()
                        ),
                    },
                });
            }
            lines.join("\n")
        }
    }

    /// Takes a task that has ended off the board, unless another needs it.
    fn take(&mut self, id: usize) -> Result<Option<Workspace>, String> {
        let index = self.index(id).ok_or("there is no such task")?;
        let task = &self.tasks[index];
        if !matches!(task.state, State::Done | State::Failed | State::Stopped) {
            return Err("it has not ended; stop it first".to_string());
        }
        if self.held_for_lead(task) {
            return Err("its cyber lead has not read its report yet".to_string());
        }
        // Without this task, one that has yet to branch off it would start
        // from the last commit instead.
        let needs = |other: &&Task| {
            let isolated = other.steps.iter().any(|step| step.def.worktree);
            other.after == Some(id)
                && other.workspace.is_none()
                && (other.started.is_none() || (isolated && task.workspace.is_some()))
        };
        if let Some(other) = self.tasks.iter().find(needs) {
            return Err(format!(
                "task {} builds on it and has not started its work; let that one start, or stop \
                 it and delete both",
                other.id
            ));
        }
        let workspace = self.tasks.remove(index).workspace;
        // A background cleanup already owns the worktree removal.
        if self.cleanup_in_progress(id) {
            return Ok(None);
        }
        Ok(workspace)
    }

    pub fn stop_all(&mut self) {
        for task in self.tasks.iter_mut().filter(|task| task.state == State::Running) {
            task.stop();
        }
    }

    fn waiting_on(&self, id: usize) -> String {
        let waiting: Vec<String> = self
            .tasks
            .iter()
            .filter(|task| task.after == Some(id) && task.state == State::Queued)
            .map(|task| task.id.to_string())
            .collect();
        if waiting.is_empty() {
            String::new()
        } else {
            format!(" Still waiting for it: task {}.", waiting.join(", "))
        }
    }

    fn list(&self) -> String {
        if self.tasks.is_empty() {
            return "No tasks.".to_string();
        }
        let mut lines = Vec::new();
        for task in &self.tasks {
            let state = match task.state {
                State::Queued if task.awaiting_workers => {
                    "waiting for its cyber workers".to_string()
                }
                State::Queued => match self.waits_for(task) {
                    Some(id) => format!("waiting for task {id}"),
                    None => format!("waiting for {} to be free", task.step().worker),
                },
                State::Running if task.needs_user() => {
                    format!("{} is waiting for the user to answer", task.step().worker)
                }
                State::Running => format!("{} is working on it", task.step().worker),
                State::NeedsYou => format!("needs the user: {}", task.note),
                State::Done => "done".to_string(),
                State::Failed => format!("failed: {}", task.note),
                State::Stopped => "stopped".to_string(),
            };
            let branch = task.workspace.as_ref().map(|space| format!(" [{}]", space.branch)).unwrap_or_default();
            let steps: Vec<&str> = task.steps.iter().map(|step| step.worker.as_str()).collect();
            lines.push(format!(
                "{}. {}: {state}{branch} · steps: {} (at step {})",
                task.id,
                task.title,
                steps.join(" → "),
                task.current
            ));
        }
        lines.join("\n")
    }

    /// Moves every task along. Called on each turn of the event loop.
    pub fn poll(&mut self, main: &Conversation) {
        self.poll_checked(main, true);
    }

    fn task_is_cyber(task: &Task) -> bool {
        task.steps.iter().any(|step| {
            step.def
                .profile
                .as_deref()
                .is_some_and(|profile| profile == "cyber" || profile.starts_with("cyber-"))
                || step.chat.as_ref().is_some_and(|chat| chat.is_cyber_profile())
        })
    }

    fn task_kill_switch_reason(task: &Task, main: &Conversation) -> Option<String> {
        let global_reason = |state_root: &Path| {
            let flag = crate::governor::global_stop_path(state_root);
            flag.is_file().then(|| format!("kill switch flag {}", flag.display()))
        };
        if let Some(reason) = global_reason(&main.cyber_state_root) {
            return Some(reason);
        }
        for step in &task.steps {
            let Some(chat) = &step.chat else { continue };
            if let Some(reason) = global_reason(&chat.cyber_state_root) {
                return Some(reason);
            }
            let flag = crate::governor::engagement_stop_path(&chat.cyber_state_root, &chat.cwd);
            if flag.is_file() {
                return Some(format!("kill switch flag {}", flag.display()));
            }
        }
        if let Some(space) = &task.workspace {
            let flag = crate::governor::engagement_stop_path(&main.cyber_state_root, &space.cwd);
            if flag.is_file() {
                return Some(format!("kill switch flag {}", flag.display()));
            }
        }
        let flag = crate::governor::engagement_stop_path(&main.cyber_state_root, &main.cwd);
        flag.is_file().then(|| format!("kill switch flag {}", flag.display()))
    }

    /// Stops every queued, running or waiting task that uses a cyber profile
    /// when a global or per-engagement kill switch flag is active. Non-cyber
    /// tasks are left alone. Returns how many tasks were stopped.
    pub fn stop_cyber_for_kill_switch(&mut self, main: &Conversation) -> usize {
        let mut notices = Vec::new();
        let mut stopped = 0;
        for task in &mut self.tasks {
            if matches!(task.state, State::Done | State::Failed | State::Stopped) {
                continue;
            }
            if !Self::task_is_cyber(task) {
                continue;
            }
            let Some(reason) = Self::task_kill_switch_reason(task, main) else {
                continue;
            };
            let id = task.id;
            task.stop();
            task.note = format!("Stopped by the cyber kill switch: {reason}");
            // A worker's end reaches the user through its lead's notice.
            if task.worker.is_none() {
                notices.push(format!("Task {id} stopped by the cyber kill switch: {reason}"));
            }
            stopped += 1;
        }
        self.notices.extend(notices);
        stopped
    }

    fn stop_governed(&mut self, index: usize, reason: String) {
        let task = &mut self.tasks[index];
        let id = task.id;
        task.stop();
        task.note = format!("Stopped by the operational governor: {reason}");
        if task.worker.is_none() {
            self.notices
                .push(format!("Task {id} stopped by the operational governor: {reason}"));
        }
        self.log_step("governed_stop", index, &[("reason", &reason)]);
    }

    /// Like `poll`, with `watched` false when no interface is connected: the
    /// periodic PR checks then wait for the next connection.
    pub fn poll_checked(&mut self, main: &Conversation, watched: bool) {
        // Kill switch flags are consulted in the board loop so the detached
        // supervisor stops cyber workers even when no TUI is connected.
        self.stop_cyber_for_kill_switch(main);
        for index in 0..self.tasks.len() {
            if self.tasks[index].state == State::Running {
                self.poll_task(index, main);
            }
        }
        self.supervise_workers();
        while let Some(index) = self.next_to_start(main) {
            self.start(index, main);
        }
        self.queue_periodic_checks(main, watched);
        self.start_auto_jobs(main);
        self.collect_auto_jobs(&main.cwd);
        self.log_changes();
    }

    /// Queues PR state checks for ended tasks whose worktree is still there,
    /// so a PR merged later still cleans up. Runs at most once per interval.
    fn queue_periodic_checks(&mut self, main: &Conversation, watched: bool) {
        if !watched || !self.settings.auto_clean_worktree {
            return;
        }
        let now = Instant::now();
        if let Some(last) = self.last_auto_check
            && now.duration_since(last) < self.check_interval
        {
            return;
        }
        self.last_auto_check = Some(now);
        let mut checks = Vec::new();
        let mut clean = Vec::new();
        for task in &self.tasks {
            if !is_ended(task) {
                continue;
            }
            let Some(pr) = task.pr else { continue };
            let Some(space) = &task.workspace else { continue };
            if !space.root.exists() {
                continue;
            }
            let id = task.id;
            if self.cleanup_failed.contains(&id) || self.cleanup_in_progress(id) {
                continue;
            }
            if self.auto_merged.contains(&id) {
                let busy = self.pending_check.iter().any(|(other, _)| *other == id)
                    || self.pending_merge.iter().any(|(other, _)| *other == id);
                if !busy {
                    clean.push(id);
                }
                continue;
            }
            let busy = self.pending_check.iter().any(|(other, _)| *other == id)
                || self.pending_merge.iter().any(|(other, _)| *other == id)
                || self.auto_jobs.iter().any(|job| match job {
                    AutoJob::Check { task, .. }
                    | AutoJob::Merge { task, .. }
                    | AutoJob::Clean { task, .. } => *task == id,
                });
            if !busy {
                checks.push((id, pr));
            }
        }
        self.pending_check.extend(checks);
        for id in clean {
            self.queue_cleanup(id, &main.cwd);
        }
    }

    fn gh_dir(&self, task: &Task, main: &Conversation) -> PathBuf {
        match &task.workspace {
            Some(space) if space.cwd.exists() => space.cwd.clone(),
            Some(space) if space.root.exists() => space.root.clone(),
            _ => main.cwd.clone(),
        }
    }

    /// Starts the background `gh` calls queued when a task finished.
    fn start_auto_jobs(&mut self, main: &Conversation) {
        for (id, pr) in std::mem::take(&mut self.pending_merge) {
            if !self.settings.auto_squash_merge {
                if let Some(index) = self.index(id) {
                    self.log_merge_skipped(index, pr);
                }
                continue;
            }
            let Some(task) = self.task(id) else { continue };
            if task.pr != Some(pr) {
                continue;
            }
            let dir = self.gh_dir(task, main);
            let gh = self.gh.clone();
            let (tx, rx) = channel();
            thread::spawn(move || {
                let outcome = run_merge(&gh, &dir, pr);
                let _ = tx.send(outcome);
                crate::llm::wake();
            });
            self.auto_jobs.push(AutoJob::Merge { task: id, pr, rx });
        }
        for (id, pr) in std::mem::take(&mut self.pending_check) {
            if !self.settings.auto_clean_worktree {
                continue;
            }
            let Some(task) = self.task(id) else { continue };
            if task.pr != Some(pr) || task.workspace.is_none() {
                continue;
            }
            let dir = self.gh_dir(task, main);
            let gh = self.gh.clone();
            let (tx, rx) = channel();
            thread::spawn(move || {
                let state = gh_merged(&gh, &dir, pr);
                let _ = tx.send(state);
                crate::llm::wake();
            });
            self.auto_jobs.push(AutoJob::Check { task: id, pr, rx });
        }
    }

    /// Collects finished `gh` calls and removes worktrees of merged PRs.
    fn collect_auto_jobs(&mut self, repo: &Path) {
        let mut done = Vec::new();
        let mut running = Vec::new();
        for job in std::mem::take(&mut self.auto_jobs) {
            match job {
                AutoJob::Merge { task, pr, rx } => match rx.try_recv() {
                    Ok(outcome) => done.push(AutoDone::Merge { task, pr, outcome }),
                    Err(TryRecvError::Empty) => {
                        running.push(AutoJob::Merge { task, pr, rx });
                    }
                    Err(TryRecvError::Disconnected) => done.push(AutoDone::Merge {
                        task,
                        pr,
                        outcome: MergeOutcome::Failed("the merge job stopped".to_string()),
                    }),
                },
                AutoJob::Check { task, pr, rx } => match rx.try_recv() {
                    Ok(state) => done.push(AutoDone::Check { task, pr, state }),
                    Err(TryRecvError::Empty) => {
                        running.push(AutoJob::Check { task, pr, rx });
                    }
                    Err(TryRecvError::Disconnected) => done.push(AutoDone::Check {
                        task,
                        pr,
                        state: Err("the check job stopped".to_string()),
                    }),
                },
                AutoJob::Clean { task, rx } => match rx.try_recv() {
                    Ok(result) => done.push(AutoDone::Clean { task, result }),
                    Err(TryRecvError::Empty) => running.push(AutoJob::Clean { task, rx }),
                    Err(TryRecvError::Disconnected) => {}
                },
            }
        }
        self.auto_jobs = running;

        for item in &done {
            let (job, task, result) = match item {
                AutoDone::Merge { task, outcome, .. } => (
                    "merge",
                    task,
                    match outcome {
                        MergeOutcome::Failed(err) => err.as_str(),
                        _ => "ok",
                    },
                ),
                AutoDone::Check { task, state, .. } => {
                    ("check", task, state.as_ref().err().map_or("ok", String::as_str))
                }
                AutoDone::Clean { task, result } => {
                    ("cleanup", task, result.as_ref().err().map_or("ok", String::as_str))
                }
            };
            self.log.event("job", &[("job", job), ("task", &task.to_string()), ("result", result)]);
        }
        for item in done {
            match item {
                AutoDone::Merge { task, pr, outcome } => {
                    let Some(title) = self.task(task).map(|task| task.title.clone()) else {
                        continue;
                    };
                    let merged = match outcome {
                        MergeOutcome::Merged => {
                            self.notices.push(format!(
                                "Task {task} \"{title}\": PR #{pr} merged with squash."
                            ));
                            true
                        }
                        MergeOutcome::AlreadyMerged => {
                            self.notices.push(format!(
                                "Task {task} \"{title}\": PR #{pr} was already merged."
                            ));
                            true
                        }
                        MergeOutcome::Failed(err) => {
                            self.notices.push(format!(
                                "Task {task} \"{title}\": could not squash-merge PR #{pr}: {}",
                                first_line(&err)
                            ));
                            false
                        }
                    };
                    if merged {
                        self.auto_merged.insert(task);
                        // Never pull the worktree out from under a resumed task.
                        if self.task(task).is_some_and(is_ended) {
                            self.queue_cleanup(task, repo);
                        }
                    }
                }
                AutoDone::Check { task, pr, state } => {
                    let Some(ended) = self.task(task).map(is_ended) else {
                        continue;
                    };
                    let Some(title) = self.task(task).map(|task| task.title.clone()) else {
                        continue;
                    };
                    match state {
                        Ok(true) => {
                            self.auto_merged.insert(task);
                            self.check_reported.remove(&task);
                            if self.settings.auto_clean_worktree && ended {
                                self.notices.push(format!(
                                    "Task {task} \"{title}\": PR #{pr} is merged."
                                ));
                                self.queue_cleanup(task, repo);
                            }
                        }
                        Ok(false) => {
                            self.check_reported.remove(&task);
                        }
                        Err(err) => {
                            if self.settings.auto_clean_worktree
                                && self.check_reported.insert(task)
                            {
                                self.notices.push(format!(
                                    "Task {task} \"{title}\": could not check whether PR #{pr} is \
                                     merged: {}",
                                    first_line(&err)
                                ));
                            }
                        }
                    }
                }
                AutoDone::Clean { task, result } => match result {
                    Ok(notice) => {
                        self.cleanup_failed.remove(&task);
                        self.notices.push(notice);
                    }
                    Err(notice) => {
                        self.cleanup_failed.insert(task);
                        self.notices.push(notice);
                    }
                },
            }
        }
    }

    /// Removes a finished task's worktree in the background, keeping its branch.
    fn queue_cleanup(&mut self, id: usize, repo: &Path) {
        if !self.settings.auto_clean_worktree || self.cleanup_in_progress(id) {
            return;
        }
        let Some(space) = self.task(id).and_then(|task| task.workspace.clone()) else {
            return;
        };
        let repo = repo.to_path_buf();
        let (tx, rx) = channel();
        thread::spawn(move || {
            let result = match space.remove(&repo) {
                Ok(()) => Ok(format!(
                    "Task {id}: worktree in {} removed. Branch {} is kept.",
                    space.root.display(),
                    space.branch
                )),
                Err(why) => Err(format!(
                    "Task {id}: worktree in {} kept: {why}. Branch {} is kept.",
                    space.root.display(),
                    space.branch
                )),
            };
            let _ = tx.send(result);
            crate::llm::wake();
        });
        self.auto_jobs.push(AutoJob::Clean { task: id, rx });
    }

    fn next_to_start(&self, main: &Conversation) -> Option<usize> {
        let running: Vec<&Task> =
            self.tasks.iter().filter(|task| task.state == State::Running).collect();
        let busy = |worker: &str| {
            let key = worker_key(worker);
            running.iter().any(|task| worker_key(&task.step().worker) == key)
        };
        let fits = |step: &Step| match slot_role(&step.worker) {
            Some(role) => {
                let provider =
                    step.model().map(|model| model.provider).unwrap_or(main.provider);
                let used = running
                    .iter()
                    .filter(|task| {
                        let current = task.step();
                        slot_role(&current.worker) == Some(role)
                            && current.slot_provider.unwrap_or_else(|| {
                                current
                                    .model()
                                    .map(|model| model.provider)
                                    .unwrap_or(main.provider)
                            }) == provider
                    })
                    .count();
                used < role_capacity(provider, role)
            }
            None => !busy(&step.worker),
        };
        (0..self.tasks.len())
            .filter(|&index| {
                let task = &self.tasks[index];
                task.state == State::Queued
                    && !task.awaiting_workers
                    && self.waits_for(task).is_none()
                    && !self.awaits_first_pass(task)
                    && fits(task.step())
            })
            .min_by_key(|&index| (!self.tasks[index].urgent, self.tasks[index].id))
    }

    fn start(&mut self, index: usize, main: &Conversation) {
        // An ended task whose worktree was cleaned up gets a new worktree on
        // its preserved branch instead of running in the removed folder.
        let stale = self.tasks[index]
            .workspace
            .as_ref()
            .filter(|space| !space.root.exists() || !space.cwd.exists())
            .map(|space| space.branch.clone());
        let repo = workspace::available(&main.cwd);
        if stale.is_some() && !repo {
            let root = self.tasks[index]
                .workspace
                .as_ref()
                .map(|space| space.root.display().to_string())
                .unwrap_or_default();
            self.tasks[index].state = State::Running;
            self.finish(
                index,
                State::Failed,
                format!(
                    "its worktree in {root} is gone and {} is not a git repository to rebuild it",
                    main.path
                ),
            );
            return;
        }
        // An automatically merged task starts over; any other keeps its branch,
        // so the same pull request gets the later work.
        let task = &self.tasks[index];
        let restore = match &task.workspace {
            Some(space) if stale.is_some() && !self.auto_merged.contains(&task.id) => {
                Some(space.clone())
            }
            _ => None,
        };
        if let Some(space) = &restore
            && let Err(err) = workspace::check_restorable(&main.cwd, space)
        {
            self.tasks[index].state = State::Running;
            self.finish(index, State::Failed, err);
            return;
        }
        let from = match &stale {
            Some(branch) if workspace::branch_exists(&main.cwd, branch) => {
                Some(branch.clone())
            }
            _ => self.tasks[index]
                .after
                .and_then(|id| self.task(id)?.workspace.as_ref())
                .map(|space| space.branch.clone())
                .filter(|branch| workspace::branch_exists(&main.cwd, branch)),
        };
        let home = self.home.clone();
        let (isolated, prepare) = {
            let task = &mut self.tasks[index];
            task.state = State::Running;
            task.urgent = false;
            task.ended = None;
            task.started.get_or_insert_with(Instant::now);
            let provider =
                task.step().model().map(|model| model.provider).unwrap_or(main.provider);
            let current = task.current;
            task.steps[current].slot_provider = Some(provider);
            let isolated = task.steps.iter().any(|step| step.def.worktree);
            let prepare = stale.is_some() || !(task.workspace.is_some() || !isolated || !repo);
            (isolated, prepare)
        };
        let _ = isolated;
        if !prepare {
            return self.begin_task(index, main);
        }
        let how = if restore.is_some() { "restore" } else { "create" };
        self.log_step("worktree_start", index, &[("how", how)]);
        // Checking out a large repository takes a while.
        let (tx, rx) = channel();
        let (cwd, title) = (main.cwd.clone(), self.tasks[index].title.clone());
        thread::spawn(move || {
            let made = match &restore {
                Some(space) => workspace::restore(&cwd, space),
                None => workspace::create(&cwd, &home, &title, from.as_deref()),
            };
            if let Err(unwanted) = tx.send(made)
                && let Ok(space) = unwanted.0
                && restore.is_none()
            {
                space.discard(&cwd);
            }
            crate::llm::wake();
        });
        self.tasks[index].phase = Phase::Preparing(rx);
    }

    fn begin_task(&mut self, index: usize, main: &Conversation) {
        if self.skip_layered_step(index) {
            return;
        }
        let ready = self.ready;
        let fallback = self.layers.fallback;
        let started = self.tasks[index].begin(main, ready, fallback);
        match started {
            Ok(notices) => {
                for notice in &notices {
                    self.log_step("fallback_at_start", index, &[("detail", notice)]);
                }
                self.notices.extend(notices);
            }
            Err(err) => self.finish(index, State::Failed, err),
        }
    }

    /// Skips a review or cyber-worker step cleanly when its layer switch is
    /// off or the per-hour review cap is reached. Normal work continues; a
    /// task never fails because a review layer is disabled or capped.
    fn skip_layered_step(&mut self, index: usize) -> bool {
        let layer = {
            let task = &self.tasks[index];
            let step = &task.steps[task.current];
            let cyber = step
                .def
                .profile
                .as_deref()
                .is_some_and(|profile| profile == "cyber" || profile.starts_with("cyber-"));
            if step.def.review {
                if cyber {
                    crate::layers::LAYER_CYBER_REVIEWS
                } else {
                    crate::layers::LAYER_DIFF_REVIEW
                }
            } else if cyber {
                crate::layers::LAYER_CYBER_WORKERS
            } else {
                return false;
            }
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        if !self.layers.layer_enabled(layer) {
            return self.skip_step(index, layer);
        }
        match layer {
            crate::layers::LAYER_DIFF_REVIEW
            | crate::layers::LAYER_CYBER_REVIEWS => {
                if !self.layers.allow_review(&mut self.review_caps, layer, now) {
                    return self.skip_step(index, layer);
                }
                false
            }
            crate::layers::LAYER_CYBER_WORKERS => false,
            _ => false,
        }
    }

    /// Moves a task past a step that must not run. The last step ends the
    /// task cleanly as Done.
    fn skip_step(&mut self, index: usize, layer: &str) -> bool {
        self.log_step("step_skipped", index, &[("layer", layer)]);
        let task = &mut self.tasks[index];
        if task.current + 1 < task.steps.len() {
            task.current += 1;
            task.asked_verdict = false;
            task.state = State::Queued;
            task.phase = Phase::Idle;
        } else {
            let note = format!("{layer} is disabled or past its hourly review cap");
            self.finish(index, State::Done, note);
        }
        true
    }

    fn poll_task(&mut self, index: usize, main: &Conversation) {
        let task = &mut self.tasks[index];
        match &task.phase {
            Phase::Idle => {}
            Phase::Preparing(rx) => match rx.try_recv() {
                Ok(Ok(space)) => {
                    let branch = space.branch.clone();
                    task.adopt_workspace(space);
                    self.log_step("worktree_ready", index, &[("branch", &branch)]);
                    return self.begin_task(index, main);
                }
                Ok(Err(err)) => {
                    self.log_step("worktree_failed", index, &[("error", &err)]);
                    self.finish(index, State::Failed, err);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.finish(index, State::Failed, "could not make a worktree".to_string());
                }
            },
            Phase::Working => {
                let step = &mut task.steps[task.current];
                if let Some(at) = step.retry_at {
                    if Instant::now() < at {
                        return;
                    }
                    step.retry_at = None;
                    if let Some(chat) = step.chat.as_mut() {
                        chat.mode_override = Some(main.mode());
                        chat.send_request();
                    }
                    return;
                }
                let (failed, created, governed_stop) = {
                    let Some(chat) = step.chat.as_mut() else { return };
                    chat.mode_override = Some(main.mode());
                    chat.guard.switch = main.guard.switch;
                    chat.poll_llm();
                    let before = chat.messages.len();
                    let running = chat.running_tool.clone();
                    chat.poll_tool();
                    let created = if chat.messages.len() > before
                        && running.as_ref().is_some_and(opens_pr)
                    {
                        pr_number(&chat.messages[before].text)
                    } else {
                        None
                    };
                    let failed = chat.failure.clone().map(|err| {
                        (err.clone(), chat.failure_kind.unwrap_or_else(|| crate::llm::classify_error(&err)))
                    });
                    let governed_stop = chat
                        .failure
                        .as_ref()
                        .and_then(|_| chat.governor())
                        .and_then(|governor| governor.check_ready().err());
                    let succeeded = chat.failure.is_none() && !chat.streaming;
                    if succeeded {
                        step.retries = 0;
                    }
                    (failed, created, governed_stop)
                };
                if task.pr.is_none()
                    && let Some(found) = created
                {
                    task.pr = Some(found);
                }
                if let Some(reason) = governed_stop {
                    return self.stop_governed(index, reason);
                }
                if let Some((err, kind)) = failed {
                    return self.handle_failure(index, kind, err, main);
                }
                // Agents only reach the board to manage cyber workers.
                if let Some(call) = step.chat.as_mut().and_then(|chat| chat.board_call.take()) {
                    let result = self.lead_call(index, &call, main);
                    if let Some(chat) = self.tasks[index].chat_mut() {
                        chat.push_tool_result(result);
                        chat.advance_tools();
                    }
                    return;
                }
                let Some(chat) = step.chat.as_mut() else { return };
                let review = chat.poll_review();
                if let Some(review) = &review {
                    chat.system(review.clone());
                }
                if chat.awaiting() || chat.reviewing() {
                    return;
                }
                if !step.inbox.is_empty() {
                    // A review that just ended reaches the agent with them.
                    step.inbox.extend(review);
                    let text = std::mem::take(&mut step.inbox).join("\n\n");
                    return chat.send_prompt(text, Vec::new(), timestamp());
                }
                let report = chat
                    .messages
                    .iter()
                    .rev()
                    .find(|message| message.role == Role::Assistant);
                let report_pr = if task.pr.is_none() {
                    report.and_then(|message| pr_number(assistant_prose(message)))
                } else {
                    None
                };
                step.report = report.map(|message| message.text.trim().to_string());
                // The review goes with the report to the next agent and the user.
                step.review = review;
                if let Some(found) = report_pr {
                    task.pr = Some(found);
                }
                step.last_error = None;
                // The turn is over; keep the transcript but stop the idle CLI.
                chat.forget_antigravity();
                let id = task.id;
                if self.owes_reports(id) {
                    return self.park_lead(index);
                }
                let task = &mut self.tasks[index];
                let step = &task.steps[task.current];
                match &task.workspace {
                    Some(space) if step.def.worktree => {
                        let (tx, rx) = channel();
                        let (space, id) = (space.clone(), task.id);
                        thread::spawn(move || {
                            let _ = tx.send(space.settle(id));
                            crate::llm::wake();
                        });
                        task.phase = Phase::Settling(rx);
                    }
                    _ => self.hand_off(index),
                }
            }
            Phase::Settling(rx) => match rx.try_recv() {
                Ok(changes) => {
                    let problem = changes.problem.clone();
                    task.changes = changes;
                    if let Some(problem) = problem {
                        self.log_step("settle_problem", index, &[("error", &problem)]);
                    }
                    // A message may have come in while committing.
                    let task = &mut self.tasks[index];
                    let step = &mut task.steps[task.current];
                    if !step.inbox.is_empty() {
                        task.phase = Phase::Working;
                        return;
                    }
                    self.hand_off(index);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => self.hand_off(index),
            },
        }
    }

    /// Retries or switches a task step whose model failed, or ends the task
    /// with every model that was tried.
    fn handle_failure(
        &mut self,
        index: usize,
        kind: crate::llm::ErrorKind,
        err: String,
        main: &Conversation,
    ) {
        let current_step = self.tasks[index].current;
        let stopped = self.tasks[index]
            .steps
            .get(self.tasks[index].current)
            .and_then(|step| step.chat.as_ref())
            .and_then(|chat| chat.governor())
            .and_then(|governor| governor.check_ready().err());
        if let Some(reason) = stopped {
            return self.stop_governed(index, reason);
        }
        let kind_name = format!("{kind:?}");
        // Kept short: a rejected request may echo the prompt.
        let brief = crate::llm::brief_error(&err);
        self.log_step("provider_error", index, &[("kind", &kind_name), ("error", &brief)]);
        let fresh = matches!(
            kind,
            crate::llm::ErrorKind::ContextLength | crate::llm::ErrorKind::InvalidRequest
        );
        if !kind.can_fallback() {
            self.finish(index, State::Failed, err);
            if let Some(error) = &mut self.tasks[index].steps[current_step].last_error {
                error.fresh = fresh;
            }
            return;
        }
        let ready = self.ready;
        let task_id = self.tasks[index].id;
        let mut retried = None;
        let mut notice = None;
        let mut fatal = None;
        {
            let step = &mut self.tasks[index].steps[current_step];
            if step.current_model().is_none() {
                return self.finish(index, State::Failed, err);
            }
            if kind.retryable() && step.retries < MAX_RETRIES {
                if let Some(chat) = step.chat.as_mut() {
                    chat.discard_failed_reply();
                }
                let delay = RETRY_DELAY * (1u32 << step.retries);
                step.retries += 1;
                step.retry_at = Some(Instant::now() + delay);
                retried = Some(step.retries.to_string());
            }
        }
        if let Some(attempt) = retried {
            return self.log_step("retry", index, &[("attempt", &attempt)]);
        }
        {
            let step = &mut self.tasks[index].steps[current_step];
            let Some((provider, model)) = step.current_model() else {
                return;
            };
            step.record_failed(provider, model, kind.reason());
            loop {
                let Some(next) = next_fallback((provider, model), &step.failed, self.layers.fallback) else {
                    fatal = Some(format!(
                        "{}. Last error: {}",
                        exhausted_error(kind, &step.failed),
                        crate::llm::brief_error(&err)
                    ));
                    break;
                };
                if !ready(next.provider) {
                    step.record_failed(
                        next.provider,
                        next.id,
                        crate::llm::ErrorKind::Credentials.reason(),
                    );
                    continue;
                }
                if let Some(chat) = step.chat.as_mut() {
                    chat.discard_failed_reply();
                }
                let old = step.switch_model(next).map(|(_, old)| old).unwrap_or(model);
                if let Some(chat) = step.chat.as_mut() {
                    chat.send_request();
                }
                notice = Some(format!(
                    "Task {task_id}: {old} unavailable ({}), switched to {}. Error: {}",
                    kind.reason(),
                    next.id,
                    crate::llm::brief_error(&err)
                ));
                let entry = crate::accounting::UsageEntry::fallback(
                    next.provider,
                    next.id,
                    old,
                    kind.reason(),
                );
                let _ = crate::accounting::append(&main.cwd, &entry);
                break;
            }
        }
        if let Some(notice) = notice {
            self.log_step("fallback", index, &[("detail", &notice)]);
            self.notices.push(notice);
        }
        if let Some(err) = fatal {
            self.finish(index, State::Failed, err);
        }
    }

    /// The current step is over: on to the next one, or back for changes.
    fn hand_off(&mut self, index: usize) {
        let task = &mut self.tasks[index];
        let step = &mut task.steps[task.current];
        if step.def.review {
            match verdict(step.report.as_deref().unwrap_or_default()) {
                None if !task.asked_verdict => {
                    task.asked_verdict = true;
                    if let Some(chat) = &mut step.chat {
                        chat.send_prompt(
                            "Your report has no verdict. Reply with your conclusions and end with \
                             `VERDICT: APPROVE` or `VERDICT: CHANGES`."
                                .to_string(),
                            Vec::new(),
                            timestamp(),
                        );
                    }
                    task.phase = Phase::Working;
                    return;
                }
                None => {
                    let note = format!("{} gave no clear verdict", step.worker);
                    return self.finish(index, State::NeedsYou, note);
                }
                Some(false) => {
                    task.review_approved = false;
                    let earlier = task.steps[..task.current].iter().rposition(|step| !step.def.review);
                    if let Some(earlier) = earlier {
                        if task.rounds >= MAX_ROUNDS {
                            let note = format!("still rejected after {MAX_ROUNDS} rounds of changes");
                            return self.finish(index, State::NeedsYou, note);
                        }
                        task.rounds += 1;
                        let step = &task.steps[task.current];
                        task.outbox = Some(format!(
                            "{} asked for changes (round {} of {MAX_ROUNDS}):\n{}\n\nAddress them. If a \
                             point is wrong, say why instead of changing the code.",
                            step.worker,
                            task.rounds,
                            cut(step.report.as_deref().unwrap_or_default()),
                        ));
                        task.current = earlier;
                        task.urgent = true;
                        task.asked_verdict = false;
                        task.state = State::Queued;
                        task.phase = Phase::Idle;
                        return;
                    }
                }
                Some(true) => task.review_approved = true,
            }
        }
        if task.current + 1 < task.steps.len() {
            task.current += 1;
            task.asked_verdict = false;
            task.state = State::Queued;
            task.phase = Phase::Idle;
        } else {
            self.finish(index, State::Done, String::new());
        }
    }

    /// Ends the task and queues a notice; its first line is what the user sees.
    fn finish(&mut self, index: usize, state: State, note: String) {
        let task = &mut self.tasks[index];
        task.end(state, note);
        let step = &mut task.steps[task.current];
        match state {
            State::Failed => {
                step.last_error = Some(StepError {
                    text: crate::llm::safe_error(&crate::secrets::redact(&task.note), 600),
                    at: jiff::ZonedDateTime::now().strftime("%Y-%m-%d %H:%M").to_string(),
                    fresh: false,
                });
            }
            State::Done => step.last_error = None,
            _ => {}
        }
        let outcome = match state {
            State::Done => "finished".to_string(),
            State::NeedsYou => format!("needs you: {}", task.note),
            _ => format!("failed: {}", task.note.lines().next().unwrap_or_default()),
        };
        let mut text = format!("Task {} \"{}\" {outcome}", task.id, task.title);
        if let Some(space) = &task.workspace {
            let stat = if task.changes.stat.is_empty() { "no changes" } else { &task.changes.stat };
            text.push_str(&format!("\nBranch {} in {}: {stat}", space.branch, space.root.display()));
        }
        if let Some(problem) = &task.changes.problem {
            text.push_str(&format!("\n{problem}"));
        }
        for step in &task.steps {
            if let Some(report) = &step.report {
                text.push_str(&format!("\n\nReport from {}:\n{}", step.worker, cut(report)));
            }
            if let Some(review) = &step.review {
                text.push_str(&format!("\n\n{}", cut(review)));
            }
            if step.fell_back() {
                let tried: Vec<String> = step
                    .failed
                    .iter()
                    .map(|failed| format!("{} ({})", failed.model, failed.reason))
                    .collect();
                let used = step.model().map(|model| model.id).unwrap_or("");
                text.push_str(&format!(
                    "\nModel fallback used: tried {}; finished on {used}",
                    tried.join(", ")
                ));
            }
        }
        let id = task.id;
        let exhausted = state == State::Failed && task.step().fell_back();
        let at = task.current;
        // A worker's result goes to its lead, not to the main chat.
        if task.worker.is_some() {
            return;
        }
        let pr = task.pr;
        let approved = task.review_approved;
        if exhausted {
            let untried: Vec<&str> = self
                .restart_models(id, at, None)
                .iter()
                .filter(|choice| choice.failed.is_none())
                .map(|choice| choice.model.id)
                .collect();
            if !untried.is_empty() {
                text.push_str(&format!(
                    "\nSigned in and not tried yet: {}. The user can press R on the task in the \
                     task view, or use set_task_model and then edit_task with `start`.",
                    untried.join(", ")
                ));
            }
        }
        if state != State::Done {
            text.push_str(&self.waiting_on(id));
        }
        self.notices.push(text);
        if state == State::Done
            && let Some(pr) = pr
        {
            let mergeable = approved && !self.auto_merged.contains(&id);
            if mergeable && self.settings.auto_squash_merge {
                self.pending_merge.push((id, pr));
                return;
            }
            if mergeable {
                self.log_merge_skipped(index, pr);
            }
            if self.settings.auto_clean_worktree {
                self.pending_check.push((id, pr));
            }
        }
    }
}


/// Everything the task board needs to survive a restart or be mirrored in the
/// TUI while a detached supervisor owns the live work.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BoardState {
    pub tasks: Vec<TaskState>,
    #[serde(default)]
    pub next_id: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskState {
    pub id: usize,
    pub title: String,
    pub prompt: String,
    pub steps: Vec<StepState>,
    pub current: usize,
    pub state: State,
    pub rounds: usize,
    pub after: Option<usize>,
    pub workspace: Option<Workspace>,
    pub changes: Changes,
    #[serde(default)]
    pub pr: Option<u32>,
    pub note: String,
    #[serde(default)]
    pub urgent: bool,
    #[serde(default)]
    pub outbox: Option<String>,
    #[serde(default)]
    pub asked_verdict: bool,
    #[serde(default)]
    pub review_approved: bool,
    #[serde(default)]
    pub elapsed_ms: Option<u64>,
    #[serde(default)]
    pub ended: bool,
    #[serde(default)]
    pub worker: Option<Worker>,
    #[serde(default)]
    pub awaiting_workers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepState {
    pub worker: String,
    pub def_name: String,
    #[serde(default)]
    pub model_provider: Option<String>,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub origin_provider: Option<String>,
    #[serde(default)]
    pub origin_model: Option<String>,
    #[serde(default)]
    pub failed: Vec<FailedModelState>,
    #[serde(default)]
    pub retries: u8,
    pub chat: Option<ChatState>,
    pub report: Option<String>,
    #[serde(default)]
    pub review: Option<String>,
    #[serde(default)]
    pub inbox: Vec<String>,
    #[serde(default)]
    pub last_error: Option<StepError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedModelState {
    pub provider: String,
    pub model: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatState {
    pub provider: String,
    pub model: String,
    pub effort: String,
    #[serde(default)]
    pub mode_index: [usize; 3],
    #[serde(default)]
    pub mode_override: Option<String>,
    pub cwd: PathBuf,
    pub path: String,
    #[serde(default)]
    pub scroll: u16,
    #[serde(default)]
    pub streaming: bool,
    #[serde(default)]
    pub pending_tool: Option<ToolCall>,
    #[serde(default)]
    pub deny_selected: bool,
    #[serde(default)]
    pub question: Option<Prompt>,
    #[serde(default)]
    pub sandbox_prompt: Option<ToolCall>,
    #[serde(default)]
    pub sandbox_consent: crate::sandbox::Consent,
    pub messages: Vec<MessageState>,
    #[serde(default)]
    pub context_used_pct: Option<f32>,
    #[serde(default)]
    pub context_tokens: Option<u64>,
    #[serde(default)]
    pub session_cost_usd: f64,
    #[serde(default)]
    pub claude_session: Option<ClaudeSession>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageState {
    pub role: Role,
    pub text: String,
    #[serde(default)]
    pub reasoning: String,
    #[serde(default)]
    pub calls: Vec<BlockState>,
    #[serde(default)]
    pub native: bool,
    #[serde(default)]
    pub finish_reason: Option<String>,
    #[serde(default)]
    pub at: Option<String>,
    #[serde(default)]
    pub by: Option<String>,
    /// Framing nonce for an untrusted tool result; `text` stays raw.
    #[serde(default)]
    pub untrusted_nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockState {
    pub name: String,
    pub args: serde_json::Value,
}

fn static_effort(effort: &str) -> &'static str {
    ["low", "medium", "high", "xhigh"].into_iter().find(|value| *value == effort).unwrap_or("medium")
}

fn static_mode(provider: ProviderId, mode: &str) -> Option<&'static str> {
    provider.modes().iter().copied().find(|value| *value == mode)
}

impl ChatState {
    pub fn from_conversation(chat: &Conversation) -> Self {
        Self {
            provider: chat.provider.slug().to_string(),
            model: chat.model.to_string(),
            effort: chat.effort.to_string(),
            mode_index: chat.mode_index,
            mode_override: chat.mode_override.map(str::to_string),
            cwd: chat.cwd.clone(),
            path: chat.path.clone(),
            scroll: chat.scroll,
            streaming: chat.streaming,
            pending_tool: chat.pending_tool.clone(),
            deny_selected: chat.deny_selected,
            question: chat.question.clone(),
            sandbox_prompt: chat.sandbox_prompt.clone(),
            sandbox_consent: chat.sandbox_consent,
            messages: chat
                .messages
                .iter()
                .map(|message| MessageState {
                    role: message.role,
                    text: message.text.clone(),
                    reasoning: message.reasoning.clone(),
                    calls: message
                        .calls
                        .iter()
                        .map(|block| BlockState { name: block.name.clone(), args: block.args.clone() })
                        .collect(),
                    native: message.native,
                    finish_reason: message.finish_reason.clone(),
                    at: message.at.clone(),
                    by: message.by.clone(),
                    untrusted_nonce: message.untrusted_nonce.clone(),
                })
                .collect(),
            context_used_pct: chat.context_used_pct,
            context_tokens: chat.context_tokens,
            session_cost_usd: chat.session_cost_usd,
            claude_session: chat.claude_session.clone(),
        }
    }

    pub fn chat_messages(&self) -> Vec<ChatMessage> {
        self
            .messages
            .iter()
            .map(|message| ChatMessage {
                role: message.role,
                text: message.text.clone(),
                images: Vec::new(),
                reasoning: message.reasoning.clone(),
                calls: message
                    .calls
                    .iter()
                    .map(|block| crate::tools::Block::from_named_args(&block.name, block.args.clone()))
                    .collect(),
                native: message.native,
                finish_reason: message.finish_reason.clone(),
                at: message.at.clone(),
                by: message.by.clone(),
                untrusted_nonce: message.untrusted_nonce.clone(),
            })
            .collect()
    }

    pub fn into_conversation(&self, worker: &str, def: &AgentDef) -> Conversation {
        let provider = ProviderId::from_slug(&self.provider).unwrap_or(ProviderId::OpencodeGo);
        let model = catalog::find_model(provider, &self.model)
            .unwrap_or_else(|| catalog::default_model(provider))
            .id;
        let mut chat = Conversation::new(provider, model, static_effort(&self.effort));
        chat.mode_index = self.mode_index;
        chat.mode_override = self.mode_override.as_deref().and_then(|mode| static_mode(provider, mode));
        chat.cwd = self.cwd.clone();
        chat.path = self.path.clone();
        chat.scroll = self.scroll;
        chat.streaming = self.streaming;
        chat.pending_tool = self.pending_tool.clone();
        chat.deny_selected = self.deny_selected;
        chat.question = self.question.clone();
        chat.sandbox_prompt = self.sandbox_prompt.clone();
        chat.sandbox_consent = self.sandbox_consent;
        chat.messages = self.chat_messages();
        chat.context_used_pct = self.context_used_pct;
        chat.context_tokens = self.context_tokens;
        chat.session_cost_usd = self.session_cost_usd;
        chat.claude_session = self.claude_session.clone();
        chat.agent = Some(crate::agents::AgentRole {
            name: worker.to_string(),
            prompt: def.prompt.clone(),
            tools: def.tools.clone(),
            profile: def.profile.clone(),
            sandbox: def.sandbox,
            permission: def.permission,
        });
        chat
    }
}

impl Board {
    /// A serializable view of every task, with the next free number.
    pub fn to_state(&self) -> BoardState {
        let highest = self.tasks.iter().map(|task| task.id).max().unwrap_or(0);
        BoardState {
            next_id: self.next_id.max(highest + 1),
            tasks: self
                .tasks
                .iter()
                .map(|task| TaskState {
                    id: task.id,
                    title: task.title.clone(),
                    prompt: task.prompt.clone(),
                    steps: task
                        .steps
                        .iter()
                        .map(|step| {
                            let (_, worker_model) = parse_worker(&step.worker);
                            let (model_provider, model_id) = step
                                .model()
                                .map(|model| (Some(model.provider.slug().to_string()), Some(model.id.to_string())))
                                .or_else(|| {
                                    worker_model.map(|id| {
                                        (None, Some(id.to_string()))
                                    })
                                })
                                .unwrap_or((None, None));
                            StepState {
                                worker: step.worker.clone(),
                                def_name: step.def.name.clone(),
                                model_provider,
                                model_id,
                                origin_provider: step
                                    .origin
                                    .map(|model| model.provider.slug().to_string()),
                                origin_model: step.origin.map(|model| model.id.to_string()),
                                failed: step
                                    .failed
                                    .iter()
                                    .map(|failed| FailedModelState {
                                        provider: failed.provider.slug().to_string(),
                                        model: failed.model.to_string(),
                                        reason: failed.reason.clone(),
                                    })
                                    .collect(),
                                retries: step.retries,
                                chat: step.chat.as_ref().map(ChatState::from_conversation),
                                report: step.report.clone(),
                                review: step.review.clone(),
                                inbox: step.inbox.clone(),
                                last_error: step.last_error.clone(),
                            }
                        })
                        .collect(),
                    current: task.current,
                    state: task.state,
                    rounds: task.rounds,
                    after: task.after,
                    workspace: task.workspace.clone(),
                    changes: task.changes.clone(),
                    pr: task.pr,
                    note: task.note.clone(),
                    urgent: task.urgent,
                    outbox: task.outbox.clone(),
                    asked_verdict: task.asked_verdict,
                    review_approved: task.review_approved,
                    elapsed_ms: task.elapsed().map(|elapsed| elapsed.as_millis().min(u64::MAX as u128) as u64),
                    ended: task.ended.is_some(),
                    worker: task.worker.clone(),
                    awaiting_workers: task.awaiting_workers,
                })
                .collect(),
        }
    }

    /// Replaces the tasks with a saved or mirrored state, keeping definitions
    /// and the local settings of this board. Interactive state (a half-answered
    /// question, an approval highlight) is kept when a snapshot still has it.
    pub fn apply_state(&mut self, state: BoardState) {
        let old = std::mem::take(&mut self.tasks);
        let now = Instant::now();
        let mut tasks = Vec::with_capacity(state.tasks.len());
        for saved in state.tasks {
            let mut steps = Vec::with_capacity(saved.steps.len());
            for step in saved.steps {
                let mut def = self
                    .defs
                    .iter()
                    .find(|def| def.name == step.def_name)
                    .or_else(|| {
                        let (name, _) = parse_worker(&step.worker);
                        self.defs.iter().find(|def| def.name == name)
                    })
                    .cloned()
                    .unwrap_or_else(|| AgentDef {
                        name: parse_worker(&step.worker).0.to_string(),
                        description: String::new(),
                        prompt: String::new(),
                        model: None,
                        effort: None,
                        tools: Vec::new(),
                        worktree: false,
                        review: false,
                        profile: None,
                        sandbox: None,
                        permission: None,
                    });
                if def.model.is_none()
                    && let Some(id) = &step.model_id
                {
                    let provider = step
                        .model_provider
                        .as_deref()
                        .and_then(ProviderId::from_slug);
                    let found = provider
                        .and_then(|provider| catalog::find_model(provider, id))
                        .or_else(|| catalog::models_matching(id).next());
                    if let Some(model) = found {
                        def.model = Some(model);
                    }
                }
                let mut chat = step.chat.map(|chat| chat.into_conversation(&step.worker, &def));
                if let Some(old_task) = old.iter().find(|task| task.id == saved.id)
                    && let Some(old_step) = old_task.steps.get(steps.len())
                    && let (Some(new_chat), Some(old_chat)) = (&mut chat, &old_step.chat)
                {
                    if new_chat.question.is_some() && old_chat.question.is_some() {
                        new_chat.question = old_chat.question.clone();
                    }
                    if new_chat.pending_tool.is_some() && old_chat.pending_tool.is_some() {
                        new_chat.deny_selected = old_chat.deny_selected;
                    }
                }
                let origin = step.origin_model.as_deref().and_then(|id| {
                    step.origin_provider
                        .as_deref()
                        .and_then(ProviderId::from_slug)
                        .and_then(|provider| catalog::find_model(provider, id))
                        .or_else(|| catalog::models_matching(id).next())
                });
                let failed = step
                    .failed
                    .iter()
                    .filter_map(|failed| {
                        let provider = ProviderId::from_slug(&failed.provider)?;
                        let model = catalog::find_model(provider, &failed.model)?.id;
                        Some(FailedModel {
                            provider,
                            model,
                            reason: failed.reason.clone(),
                        })
                    })
                    .collect();
                steps.push(Step {
                    worker: step.worker,
                    def,
                    chat,
                    report: step.report,
                    review: step.review,
                    origin,
                    inbox: step.inbox,
                    failed,
                    retries: step.retries,
                    retry_at: None,
                    slot_provider: None,
                    last_error: step.last_error,
                });
            }
            let ended = saved.ended;
            let elapsed = saved.elapsed_ms.unwrap_or(0);
            let (started, ended_at) = if saved.elapsed_ms.is_some() {
                let started = now.checked_sub(Duration::from_millis(elapsed)).unwrap_or(now);
                (Some(started), ended.then_some(now))
            } else {
                (None, None)
            };
            let current = saved.current.min(steps.len().saturating_sub(1));
            tasks.push(Task {
                id: saved.id,
                title: saved.title,
                prompt: saved.prompt,
                steps,
                current,
                state: saved.state,
                rounds: saved.rounds,
                after: saved.after,
                workspace: saved.workspace,
                changes: saved.changes,
                pr: saved.pr,
                note: saved.note,
                phase: Phase::Idle,
                urgent: saved.urgent,
                outbox: saved.outbox,
                asked_verdict: saved.asked_verdict,
                review_approved: saved.review_approved,
                started,
                ended: ended_at,
                worker: saved.worker,
                awaiting_workers: saved.awaiting_workers,
            });
        }
        let highest = tasks.iter().map(|task| task.id).max().unwrap_or(0);
        self.next_id = state.next_id.max(highest + 1).max(1);
        self.tasks = tasks;
    }

    /// Turns tasks that were mid-flight when the supervisor died into stopped
    /// tasks, keeping whatever report or transcript they already had.
    pub fn mark_interrupted(&mut self) {
        for task in &mut self.tasks {
            if matches!(task.state, State::Running | State::Queued) {
                if let Some(chat) = task.chat_mut() {
                    chat.stop();
                }
                task.end(
                    State::Stopped,
                    "The task runner stopped before this task finished.".to_string(),
                );
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::app::App;
    use crate::catalog::ProviderId;
    use crate::llm::{ChatRequest, LlmEvent};
    use crate::tools::canonical_block;
    use serde_json::json;

    /// Who asked, and the newest message they were sent.
    type Asked = Arc<Mutex<Vec<(String, String)>>>;

    /// An app whose models answer from `script(who, message)`, outside any
    /// repository so that no worktree is made.
    fn app(script: impl Fn(&str, &str) -> Result<String, String> + Send + Sync + 'static) -> (App, Asked) {
        let mut app = App::new();
        app.provider = ProviderId::Claude;
        app.mode_index = [0; 3];
        app.messages.clear();
        app.cwd = std::env::temp_dir();
        app.board = Board::new(crate::agents::load(&app.cwd, ProviderId::Claude).0, app.cwd.clone());
        app.board.ready = |_| true;
        let asked: Asked = Default::default();
        let log = asked.clone();
        app.backend = Arc::new(move |request, tx, _| {
            let who = request.system.split(['.', ',']).next().unwrap().replace("You are ", "");
            let last = request.messages.last().unwrap().text.clone();
            log.lock().unwrap().push((who.clone(), last.clone()));
            let _ = match script(&who, &last) {
                Ok(text) => tx.send(LlmEvent::Delta(text)),
                Err(err) => tx.send(LlmEvent::Error(err)),
            };
            let _ = tx.send(LlmEvent::Done);
        });
        (app, asked)
    }

    fn turn(app: &mut App) {
        app.poll_llm();
        app.poll_tool();
        app.poll_queue();
        app.poll_tasks();
        app.tick += 1;
        thread::sleep(Duration::from_millis(1));
    }

    fn run_until(app: &mut App, done: impl Fn(&App) -> bool) {
        for _ in 0..5000 {
            if done(app) {
                return;
            }
            turn(app);
        }
        panic!("never got there:\n{}", app.board.list());
    }

    fn settled(app: &App) -> bool {
        app.board.active() == 0
            && app.board.notices.is_empty()
            && !app.awaiting()
            && !app.board.jobs_pending()
    }

    fn create(app: &mut App, tasks: &[(&str, &[&str], Option<&str>)]) -> String {
        let tasks = tasks
            .iter()
            .map(|(title, steps, after)| TaskSpec {
                title: title.to_string(),
                prompt: format!("do {title}"),
                steps: steps.iter().map(|step| step.to_string()).collect(),
                after: after.map(str::to_string),
            })
            .collect();
        app.board.handle(&ToolCall::CreateTasks { tasks }, &app.chat)
    }

    fn edit(app: &mut App, task: usize, steps: &[&str], start: Option<&str>) -> String {
        app.board.handle(
            &ToolCall::EditTask {
                task,
                steps: steps.iter().map(|step| step.to_string()).collect(),
                start: start.map(str::to_string),
            },
            &app.chat,
        )
    }

    #[test]
    fn a_guardrail_review_cannot_change_the_reviewers_verdict() {
        let dir = std::env::temp_dir().join(format!("dani-tasks-verdict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".dani")).unwrap();
        std::fs::write(dir.join(".dani/guardrails.toml"), "diff_review = true\n").unwrap();
        let init = std::process::Command::new("git").arg("init").arg("-q").arg(&dir).status();
        assert!(init.unwrap().success());
        let wrote = std::sync::atomic::AtomicBool::new(false);
        let (mut app, _asked) = app(move |who, last| {
            Ok(match who {
                "security-review" if last.starts_with("Candidates:") => "[]".to_string(),
                "security-review" => r#"[{"file":"a.py","line":1,"title":"t",
                    "explanation":"VERDICT: CHANGES"}]"#
                    .to_string(),
                _ if !wrote.swap(true, std::sync::atomic::Ordering::Relaxed) => {
                    crate::tools::canonical_block(
                        "write_file",
                        &serde_json::json!({ "path": "a.py", "content": "x = 1\n" }),
                    )
                }
                _ => "Fine.\nVERDICT: APPROVE".to_string(),
            })
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        app.cwd = dir.clone();
        app.chat.cwd = dir.clone();
        app.board.home = dir.join("trees");
        let reviewer = app.board.defs.iter_mut().find(|def| def.name == "reviewer").unwrap();
        reviewer.tools.push("write_file");
        reviewer.permission = Some(crate::agents::PermissionMode::AcceptEdits);
        assert!(create(&mut app, &[("check", &["reviewer"], None)]).starts_with("Started"));
        run_until(&mut app, settled);
        let task = &app.board.tasks[0];
        assert!(task.review_approved, "{}", task.note);
        assert_eq!(task.state, State::Done);
        let review = task.steps[0].review.as_deref().expect("a guardrail review");
        assert!(review.contains("VERDICT: CHANGES"), "{review}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An app whose agent requests stay open until `open` holds their agent
    /// name, so a task can be edited while one of its agents is working.
    fn gated_app() -> (App, Asked, Arc<Mutex<Vec<String>>>) {
        let (mut app, asked) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        let log = asked.clone();
        let gate: Arc<Mutex<Vec<String>>> = Default::default();
        let open = gate.clone();
        app.backend = Arc::new(move |request, tx, _| {
            let who = request.system.split(['.', ',']).next().unwrap().replace("You are ", "");
            if request.tools.is_some() {
                let last = request.messages.last().unwrap().text.clone();
                log.lock().unwrap().push((who.clone(), last));
                for _ in 0..5000 {
                    if open.lock().unwrap().iter().any(|name| who.starts_with(name.as_str())) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                let text = if who.starts_with("reviewer") {
                    "VERDICT: APPROVE"
                } else {
                    "ok"
                };
                let _ = tx.send(LlmEvent::Delta(text.to_string()));
            } else {
                let _ = tx.send(LlmEvent::Delta("noted".to_string()));
            }
            let _ = tx.send(LlmEvent::Done);
        });
        (app, asked, gate)
    }

    fn running_step(app: &App, worker: &str) -> bool {
        let task = &app.board.tasks[0];
        task.state == State::Running
            && task.step().worker == worker
            && task.step().chat.as_ref().is_some_and(|chat| chat.streaming)
    }

    /// An app whose agent requests stay open until the test releases them, so
    /// it can see which tasks run at once.
    fn held_app() -> (App, Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (mut app, _) = app(|_, _| Ok("ok".to_string()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        let open = Arc::new(AtomicBool::new(false));
        let flag = open.clone();
        app.backend = Arc::new(move |request, tx, _| {
            if request.tools.is_some() {
                for _ in 0..5000 {
                    if flag.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                let text = if request.system.starts_with("You are reviewer") {
                    "VERDICT: APPROVE"
                } else {
                    "ok"
                };
                let _ = tx.send(LlmEvent::Delta(text.to_string()));
            } else {
                let _ = tx.send(LlmEvent::Delta("noted".to_string()));
            }
            let _ = tx.send(LlmEvent::Done);
        });
        (app, open)
    }

    /// Records every request sent to a model.
    fn record(app: &mut App) -> Arc<Mutex<Vec<ChatRequest>>> {
        let seen: Arc<Mutex<Vec<ChatRequest>>> = Default::default();
        let (log, inner) = (seen.clone(), app.backend.clone());
        app.backend = Arc::new(move |request, tx, cancel| {
            log.lock().unwrap().push(request.clone());
            inner(request, tx, cancel);
        });
        seen
    }

    fn agent_requests<'a>(requests: &'a [ChatRequest]) -> Vec<&'a ChatRequest> {
        requests.iter().filter(|request| request.tools.is_some()).collect()
    }

    fn find_request<'a>(requests: &'a [&ChatRequest], needle: &str) -> &'a ChatRequest {
        requests
            .iter()
            .copied()
            .find(|request| request.messages.first().is_some_and(|turn| turn.text.contains(needle)))
            .unwrap_or_else(|| panic!("no request with {needle:?}"))
    }

    fn position(asked: &Asked, who: &str, text: &str) -> usize {
        let asked = asked.lock().unwrap();
        asked
            .iter()
            .position(|(name, message)| name == who && message.contains(text))
            .unwrap_or_else(|| panic!("{who} never got {text:?}: {asked:#?}"))
    }

    const PIPELINE: &[&str] = &["coder", "reviewer"];

    /// Creates `expected + 1` tasks running `role` on `provider`, lets the
    /// scheduler start what it can, and checks exactly `expected` run at once.
    fn check_role_cap(provider: ProviderId, role: &str, expected: usize) {
        use std::sync::atomic::Ordering;
        let titles = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"];
        assert!(expected < titles.len(), "test needs at most eleven tasks");
        let (mut app, open) = held_app();
        app.provider = provider;
        app.model = catalog::default_model(provider).id;
        let steps = [role];
        let specs: Vec<(&str, &[&str], Option<&str>)> =
            titles[..=expected].iter().map(|title| (*title, &steps[..], None)).collect();
        create(&mut app, &specs);
        turn(&mut app);
        assert_eq!(app.board.count(State::Running), expected, "{provider:?} {role}");
        assert_eq!(app.board.count(State::Queued), 1, "{provider:?} {role}");
        assert_eq!(app.board.tasks[expected].state, State::Queued, "{provider:?} {role}");
        open.store(true, Ordering::Relaxed);
        run_until(&mut app, settled);
        assert_eq!(app.board.count(State::Done), expected + 1, "{provider:?} {role}");
    }

    #[test]
    fn opencode_go_runs_ten_coders_and_ten_reviewers() {
        check_role_cap(ProviderId::OpencodeGo, "coder", 10);
        check_role_cap(ProviderId::OpencodeGo, "reviewer", 10);
    }

    #[test]
    fn opencode_go_runs_general_planner_and_cyber_in_parallel() {
        check_role_cap(ProviderId::OpencodeGo, "general", 10);
        check_role_cap(ProviderId::OpencodeGo, "planner", 5);
        check_role_cap(ProviderId::OpencodeGo, "cyber", 5);
    }

    #[test]
    fn other_providers_run_general_planner_and_cyber_one_at_a_time() {
        for provider in [ProviderId::Antigravity, ProviderId::Claude] {
            for role in ["general", "planner", "cyber"] {
                check_role_cap(provider, role, 1);
            }
        }
    }

    #[test]
    fn antigravity_runs_three_coders_and_three_reviewers() {
        check_role_cap(ProviderId::Antigravity, "coder", 3);
        check_role_cap(ProviderId::Antigravity, "reviewer", 3);
    }

    #[test]
    fn claude_runs_one_coder_and_one_reviewer_side_by_side() {
        use std::sync::atomic::Ordering;
        check_role_cap(ProviderId::Claude, "coder", 1);
        check_role_cap(ProviderId::Claude, "reviewer", 1);

        let (mut app, open) = held_app();
        create(
            &mut app,
            &[
                ("code a", &["coder"], None),
                ("code b", &["coder"], None),
                ("review a", &["reviewer"], None),
                ("review b", &["reviewer"], None),
            ],
        );
        turn(&mut app);
        let states: Vec<State> = app.board.tasks.iter().map(|task| task.state).collect();
        assert_eq!(states, [State::Running, State::Queued, State::Running, State::Queued]);
        open.store(true, Ordering::Relaxed);
        run_until(&mut app, settled);
        assert_eq!(app.board.count(State::Done), 4);
    }

    #[test]
    fn model_less_steps_use_the_main_provider_for_their_cap() {
        use std::sync::atomic::Ordering;
        for (main, expected) in [
            (ProviderId::Claude, 1),
            (ProviderId::Antigravity, 3),
            (ProviderId::OpencodeGo, 10),
        ] {
            let (mut app, open) = held_app();
            app.provider = main;
            app.model = catalog::default_model(main).id;
            let titles = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"];
            let steps = ["coder"];
            let specs: Vec<(&str, &[&str], Option<&str>)> =
                titles[..=expected].iter().map(|title| (*title, &steps[..], None)).collect();
            create(&mut app, &specs);
            for task in &mut app.board.tasks {
                task.steps[0].def.model = None;
            }
            turn(&mut app);
            assert_eq!(app.board.count(State::Running), expected, "{main:?}");
            assert_eq!(app.board.tasks[expected].state, State::Queued, "{main:?}");
            open.store(true, Ordering::Relaxed);
            run_until(&mut app, settled);
            assert_eq!(app.board.count(State::Done), expected + 1, "{main:?}");
        }
    }

    #[test]
    fn every_provider_and_role_fills_up_to_twenty_agents() {
        use std::sync::atomic::Ordering;
        let (mut app, open) = held_app();
        app.provider = ProviderId::OpencodeGo;
        app.model = catalog::default_model(ProviderId::OpencodeGo).id;
        for provider in ProviderId::ALL {
            for role in ["coder", "reviewer"] {
                for _ in 0..6 {
                    let worker = format!("{role}@{}", provider.slug());
                    let steps = [worker.as_str()];
                    let specs = [("work", &steps[..], None)];
                    assert!(create(&mut app, &specs).starts_with("Started in the background:"));
                }
            }
        }
        turn(&mut app);
        assert_eq!(app.board.count(State::Running), 20);
        assert_eq!(app.board.count(State::Queued), 36 - 20);
        open.store(true, Ordering::Relaxed);
        run_until(&mut app, settled);
        assert_eq!(app.board.count(State::Done), 36);
    }

    #[test]
    fn other_workers_still_run_one_at_a_time_per_worker_key() {
        use std::sync::atomic::Ordering;
        let (mut app, open) = held_app();
        let mut custom = app
            .board
            .defs
            .iter()
            .find(|def| def.name == "general")
            .cloned()
            .expect("general agent");
        custom.name = "docs".to_string();
        app.board.defs.push(custom);
        create(
            &mut app,
            &[
                ("a", &["docs"], None),
                ("b", &["docs@antigravity"], None),
                ("c", &["docs#2"], None),
                ("d", &["docs#2"], None),
            ],
        );
        turn(&mut app);
        let states: Vec<State> = app.board.tasks.iter().map(|task| task.state).collect();
        assert_eq!(states, [State::Running, State::Queued, State::Running, State::Queued]);
        open.store(true, Ordering::Relaxed);
        run_until(&mut app, settled);
        assert_eq!(app.board.count(State::Done), 4);
    }

    #[test]
    fn the_coder_goes_on_while_the_reviewer_reviews() {
        let (mut app, asked) = app(|who, _| {
            Ok(match who {
                "coder" => "wrote it",
                // Slower than the coder, so reviews pile up.
                "reviewer" => {
                    thread::sleep(Duration::from_millis(60));
                    "fine\nVERDICT: APPROVE"
                }
                _ => "told the user",
            }
            .to_string())
        });
        create(&mut app, &[("one", PIPELINE, None), ("two", PIPELINE, None), ("three", PIPELINE, None), ("four", PIPELINE, None)]);
        let mut together = false;
        for _ in 0..5000 {
            turn(&mut app);
            let running: Vec<&str> = app
                .board
                .tasks
                .iter()
                .filter(|task| task.state == State::Running)
                .map(|task| task.step().worker.as_str())
                .collect();
            together |= running.contains(&"coder") && running.contains(&"reviewer");
            // One task per worker at any time.
            assert!(running.iter().filter(|name| **name == "coder").count() <= 1, "{running:?}");
            assert!(running.iter().filter(|name| **name == "reviewer").count() <= 1, "{running:?}");
            if settled(&app) {
                break;
            }
        }
        assert!(together);
        assert_eq!(app.board.count(State::Done), 4);
        assert!(position(&asked, "coder", "do two") < position(&asked, "reviewer", "do two"));
        assert!(position(&asked, "coder", "do four") < position(&asked, "reviewer", "do three"));
        let first = position(&asked, "reviewer", "do one");
        assert!(asked.lock().unwrap()[first].1.contains("wrote it"));
        // The main agent hears of every task.
        let notices = app.messages.iter().filter(|message| message.role == Role::Notice).count();
        assert_eq!(notices, 4);
        assert_eq!(app.messages.last().unwrap().text, "told the user");
    }

    #[test]
    fn a_rejected_task_goes_back_first_and_then_to_the_user() {
        let (mut app, asked) = app(|who, message| {
            Ok(match who {
                "reviewer" if message.contains("do bad") || message.contains("came back") => {
                    "line 3 is wrong\nVERDICT: CHANGES"
                }
                "reviewer" => "VERDICT: **APPROVE**",
                "coder" => {
                    thread::sleep(Duration::from_millis(20));
                    "ok"
                }
                _ => "noted",
            }
            .to_string())
        });
        create(&mut app, &[("bad", PIPELINE, None), ("b", PIPELINE, None), ("c", PIPELINE, None), ("d", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::NeedsYou);
        assert_eq!(app.board.tasks[0].rounds, MAX_ROUNDS);
        assert_eq!(app.board.count(State::Done), 3);
        // The fix came before work that had not started.
        assert!(position(&asked, "coder", "line 3 is wrong") < position(&asked, "coder", "do d"));

        // The user can send it on with advice, which starts the rounds again.
        app.board.message(1, None, "ignore line 3").unwrap();
        assert_eq!((app.board.tasks[0].state, app.board.tasks[0].current), (State::Queued, 0));
        run_until(&mut app, settled);
        position(&asked, "coder", "ignore line 3");
    }

    #[test]
    fn a_missing_verdict_is_asked_for_once() {
        let (mut app, asked) = app(|who, message| {
            Ok(match who {
                "reviewer" if message.contains("no verdict") => "VERDICT: APPROVE",
                _ => "looks fine",
            }
            .to_string())
        });
        create(&mut app, &[("one", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        position(&asked, "reviewer", "no verdict");
    }

    #[test]
    fn a_failure_is_reported_and_holds_back_what_depends_on_it() {
        let (mut app, _) = app(|who, _| match who {
            "coder" => Err("out of credit".to_string()),
            _ => Ok("noted".to_string()),
        });
        create(&mut app, &[("base", &["coder"], None), ("top", &["coder"], Some("base"))]);
        run_until(&mut app, |app| {
            app.board.tasks[0].state == State::Failed
                && app.messages.iter().any(|message| {
                    message.role == Role::Notice && message.text.contains("failed: out of credit")
                })
        });
        assert_eq!(app.board.tasks[0].state, State::Failed);
        assert_eq!(app.board.tasks[1].state, State::Queued);
        let notice = app
            .messages
            .iter()
            .find(|message| message.role == Role::Notice && message.text.contains("failed: out of credit"))
            .unwrap();
        assert!(notice.text.contains("failed: out of credit") && notice.text.contains("task 2"), "{}", notice.text);
    }

    #[test]
    fn notices_wait_for_the_main_agent_and_the_users_queue() {
        let (mut app, asked) = app(|who, message| {
            if who == "dani" && message.contains("slow") {
                thread::sleep(Duration::from_millis(80));
            }
            Ok("ok".to_string())
        });
        app.send_prompt("slow".into(), Vec::new(), timestamp());
        app.queue.push_back(crate::app::QueuedPrompt {
            text: "queued".into(),
            images: Vec::new(),
            at: timestamp(),
        });
        create(&mut app, &[("one", &["general"], None), ("two", &["general#2"], None)]);
        run_until(&mut app, settled);
        assert!(position(&asked, "dani", "queued") < position(&asked, "dani", "dani notice"));
        // Both ended while it was busy, so one turn covers them.
        let notices = asked.lock().unwrap().iter().filter(|(_, text)| text.contains("dani notice")).count();
        assert_eq!(notices, 1);
    }

    #[test]
    fn agents_follow_the_main_mode_and_ask_when_the_user_is_not_typing() {
        let (mut app, asked) = app(|who, message| {
            Ok(match who {
                "dani" => "ok".to_string(),
                _ if message.starts_with("Tool result") => "done".to_string(),
                _ => canonical_block("bash", &json!({"command": "echo hi"})),
            })
        });
        let index = app.provider.index();
        app.mode_index[index] = app.provider.modes().iter().position(|mode| *mode == "manual").unwrap();
        app.input = "half a sent".into();
        create(&mut app, &[("one", &["general"], None)]);
        run_until(&mut app, |app| app.board.needs_user().is_some());
        for _ in 0..30 {
            turn(&mut app);
        }
        assert!(app.approval().is_none());
        app.input.clear();
        run_until(&mut app, |app| app.approval().is_some());
        app.handle_key(crossterm::event::KeyEvent::from(crossterm::event::KeyCode::Char('y')));
        run_until(&mut app, settled);
        position(&asked, "general", "exit 0\nhi");
    }

    /// An app with a task whose agent has a question on screen.
    fn agent_question() -> (App, Asked) {
        let (mut app, asked) = app(|who, message| {
            Ok(match who {
                "dani" => "ok".to_string(),
                _ if message.starts_with("Tool result") => "done".to_string(),
                _ => canonical_block(
                    "ask_user",
                    &json!({"questions": [
                        {"header": "Color", "question": "Which color?", "options": ["Red", "Blue"]},
                    ]}),
                ),
            })
        });
        app.input = "half a sent".into();
        create(&mut app, &[("one", &["general"], None)]);
        run_until(&mut app, |app| app.board.needs_user().is_some());
        for _ in 0..30 {
            turn(&mut app);
        }
        // It waits for the user to stop typing, and the task goes on.
        assert!(app.open_question().is_none());
        assert_eq!(app.board.tasks[0].state, State::Running);
        app.input.clear();
        run_until(&mut app, |app| app.open_question().is_some());
        (app, asked)
    }

    fn press(app: &mut App, code: crossterm::event::KeyCode) {
        app.handle_key(crossterm::event::KeyEvent::from(code));
    }

    #[test]
    fn an_agent_goes_on_with_the_users_answer() {
        use crossterm::event::KeyCode;
        let (mut app, asked) = agent_question();
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert!(app.open_question().is_none());
        run_until(&mut app, settled);
        position(&asked, "general", "Which color? → Blue");
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].steps[0].report.as_deref(), Some("done"));
    }

    #[test]
    fn an_agent_goes_on_when_the_user_declines_to_answer() {
        let (mut app, asked) = agent_question();
        press(&mut app, crossterm::event::KeyCode::Esc);
        run_until(&mut app, settled);
        position(&asked, "general", crate::question::DECLINED);
        assert_eq!(app.board.tasks[0].steps[0].report.as_deref(), Some("done"));
    }

    #[test]
    fn stopping_a_task_takes_its_question_away() {
        let (mut app, _) = agent_question();
        app.board.stop(1).unwrap();
        turn(&mut app);
        assert!(app.open_question().is_none() && app.agent_prompt.is_none());
        assert_eq!(app.board.tasks[0].state, State::Stopped);
    }

    #[test]
    fn every_provider_shows_which_agent_asks() {
        use ratatui::{Terminal, backend::TestBackend};
        let (mut app, _) = agent_question();
        for provider in ProviderId::ALL {
            app.provider = provider;
            let mut terminal = Terminal::new(TestBackend::new(80, 30)).unwrap();
            terminal.draw(|frame| crate::ui::draw(frame, &mut app)).unwrap();
            let screen: String =
                terminal.backend().buffer().content().iter().map(|cell| cell.symbol()).collect();
            assert!(screen.contains("general · task 1: one"), "{provider:?}: {screen}");
            assert!(screen.contains("Which color?"), "{provider:?}: {screen}");
        }
    }

    #[test]
    fn agents_cannot_start_agents_or_use_tools_they_lack() {
        let (mut app, asked) = app(|who, message| {
            Ok(match who {
                "dani" => "ok".to_string(),
                _ if message.starts_with("Tool result") => "VERDICT: APPROVE".to_string(),
                _ => [
                    canonical_block("write_file", &json!({"path": "x", "content": "y"})),
                    canonical_block("edit_task", &json!({"task": 1, "steps": ["general"]})),
                    canonical_block("list_tasks", &json!({})),
                ]
                .join("\n"),
            })
        });
        create(&mut app, &[("one", &["reviewer"], None)]);
        run_until(&mut app, settled);
        position(&asked, "reviewer", "list_tasks is not available");
        let chat = app.board.tasks[0].steps[0].chat.as_ref().unwrap();
        assert!(chat.messages[2].text.contains("write_file is not"));
        assert!(chat.messages[3].text.contains("edit_task is not available"));
    }

    #[test]
    fn stopping_and_messaging_a_running_task() {
        let (mut app, asked) = app(|who, message| {
            if who.starts_with("general") && message.contains("do long") {
                thread::sleep(Duration::from_millis(40));
            }
            Ok("ok".to_string())
        });
        create(&mut app, &[("long", &["general"], None), ("long too", &["general#2"], None)]);
        turn(&mut app);
        app.board.message(1, None, "also this").unwrap();
        app.board.stop(2).unwrap();
        assert!(app.board.stop(2).is_err());
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[1].state, State::Stopped);
        position(&asked, "general", "also this");
    }

    /// How often `who` was sent `text`.
    fn times(asked: &Asked, who: &str, text: &str) -> usize {
        let asked = asked.lock().unwrap();
        asked.iter().filter(|(name, _)| name == who).map(|(_, sent)| sent.matches(text).count()).sum()
    }

    /// The message to `who` that holds `text`.
    fn sent(asked: &Asked, who: &str, text: &str) -> String {
        let at = position(asked, who, text);
        asked.lock().unwrap()[at].1.clone()
    }

    /// Every agent is content with the work.
    fn approving(who: &str, _: &str) -> Result<String, String> {
        Ok(if who == "reviewer" { "VERDICT: APPROVE" } else { "ok" }.to_string())
    }

    #[test]
    fn messages_wait_for_steps_that_have_not_started() {
        let (mut app, asked) = app(approving);
        create(&mut app, &[("base", &["general"], None), ("top", PIPELINE, Some("base"))]);
        // Task 2 waits for task 1, and neither has started.
        for (agent, text) in
            [(None, "note-a"), (Some("reviewer"), "note-b"), (Some("coder"), "note-c"), (Some("reviewer"), "note-d")]
        {
            let result = app.board.message(2, agent, text).unwrap();
            assert!(result.contains("when it starts on task 2"), "{result}");
        }
        run_until(&mut app, settled);
        assert_eq!(app.board.count(State::Done), 2);
        for (who, first, second) in [("coder", "note-a", "note-c"), ("reviewer", "note-b", "note-d")] {
            assert_eq!((times(&asked, who, first), times(&asked, who, second)), (1, 1));
            // Both come with the briefing, in order.
            let prompt = sent(&asked, who, first);
            assert!(prompt.contains("do top") && prompt.find(first) < prompt.find(second), "{prompt}");
        }
        assert_eq!(times(&asked, "coder", "note-b") + times(&asked, "reviewer", "note-a"), 0);
    }

    #[test]
    fn a_later_agent_can_be_messaged_while_another_works() {
        let (mut app, asked) = app(|who, message| {
            if who == "coder" {
                thread::sleep(Duration::from_millis(40));
            }
            approving(who, message)
        });
        create(&mut app, &[("one", PIPELINE, None)]);
        turn(&mut app);
        assert!(app.board.message(1, Some("coder"), "note-a").unwrap().contains("current turn ends"));
        assert!(app.board.message(1, Some("reviewer"), "note-b").unwrap().contains("when it starts"));
        assert_eq!(app.board.tasks[0].current, 0);
        run_until(&mut app, settled);
        assert_eq!((times(&asked, "coder", "note-a"), times(&asked, "reviewer", "note-b")), (1, 1));
    }

    #[test]
    fn a_message_to_an_earlier_agent_is_held_until_the_task_returns() {
        let (mut app, asked) = app(|who, message| {
            if who == "reviewer" && !message.contains("came back") {
                thread::sleep(Duration::from_millis(60));
                return Ok("line 3 is wrong\nVERDICT: CHANGES".to_string());
            }
            approving(who, message)
        });
        create(&mut app, &[("one", PIPELINE, None)]);
        run_until(&mut app, |app| app.board.tasks[0].current == 1 && app.board.tasks[0].state == State::Running);
        let result = app.board.message(1, Some("coder"), "note-a").unwrap();
        assert!(result.contains("only delivered if the task returns to coder"), "{result}");
        // The reviewer goes on undisturbed.
        assert_eq!((app.board.tasks[0].state, app.board.tasks[0].current), (State::Running, 1));
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(times(&asked, "coder", "note-a"), 1);
        // Along with the review, not instead of it.
        assert!(sent(&asked, "coder", "note-a").contains("line 3 is wrong"));
    }

    #[test]
    fn held_messages_survive_a_stop_and_a_restart() {
        let (mut app, asked) = app(approving);
        create(&mut app, &[("one", PIPELINE, None)]);
        app.board.message(1, Some("reviewer"), "note-a").unwrap();
        app.board.message(1, None, "note-b").unwrap();
        app.board.stop(1).unwrap();
        assert!(app.board.message(1, None, "note-c").unwrap().contains("back with coder"));
        app.board.stop(1).unwrap();
        app.board.message(1, None, "note-d").unwrap();
        run_until(&mut app, settled);
        assert_eq!(times(&asked, "reviewer", "note-a"), 1);
        let prompt = sent(&asked, "coder", "note-b");
        let at = ["do one", "note-b", "note-c", "note-d"].map(|text| prompt.find(text));
        assert!(at.iter().all(Option::is_some) && at.is_sorted(), "{prompt}");

        // An agent that knows the task gets just the message.
        app.board.message(1, Some("coder"), "note-e").unwrap();
        run_until(&mut app, settled);
        assert_eq!(sent(&asked, "coder", "note-e"), "Message about this task:\nnote-e");
    }

    #[test]
    fn messages_find_numbered_and_model_specific_agents() {
        let (mut app, _) = app(approving);
        create(&mut app, &[("one", &["coder", "coder#2", "coder@deepseek#3", "reviewer"], None)]);
        for (name, step) in [
            ("coder", 0),
            ("coder#2", 1),
            ("coder#3", 2),
            ("coder@deepseek", 2),
            ("coder#3@deepseek", 2),
            ("coder@deepseek-v4.1-flash#3", 2),
            ("reviewer", 3),
        ] {
            app.board.message(1, Some(name), "hi").unwrap();
            let steps = &mut app.board.tasks[0].steps;
            let got = steps.iter_mut().position(|step| !std::mem::take(&mut step.inbox).is_empty());
            assert_eq!(got, Some(step), "{name}");
        }
        for name in ["general", "coder#4", "reviewer@deepseek", "coder#2@deepseek", ""] {
            let err = app.board.message(1, Some(name), "hi").unwrap_err();
            assert!(err.ends_with("its agents: coder, coder#2, coder@deepseek-v4.1-flash#3, reviewer"), "{err}");
        }
        assert_eq!(app.board.message(9, None, "hi").unwrap_err(), "there is no task 9");
    }

    #[test]
    fn an_agent_that_calls_tools_in_another_format_is_corrected() {
        let foreign = "<invoke name=\"bash\">\n<parameter name=\"command\">ls</parameter>\n</invoke>";
        let (mut app, asked) = app(move |who, message| {
            Ok(match who {
                "dani" => "ok",
                _ if message.starts_with("Tool result") && message.contains("tool_call") => "all done",
                _ => foreign,
            }
            .to_string())
        });
        create(&mut app, &[("one", &["general"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].steps[0].report.as_deref(), Some("all done"));
        assert_eq!(asked.lock().unwrap().iter().filter(|(who, _)| who == "general").count(), 2);
    }

    #[test]
    fn agents_run_on_any_provider_whatever_the_main_chat_uses() {
        use crate::catalog::MODELS;
        for main in ProviderId::ALL {
            let (mut app, _) = app(|_, _| Ok("ok".to_string()));
            app.provider = main;
            app.model = catalog::default_model(main).id;
            let used: Arc<Mutex<Vec<(ProviderId, String)>>> = Default::default();
            let (log, inner) = (used.clone(), app.backend.clone());
            app.backend = Arc::new(move |request, tx, cancel| {
                // The provider decides how tools are explained and called.
                let native = request.provider == ProviderId::OpencodeGo;
                assert_eq!(request.system.contains("<tool_call>"), !native);
                if request.tools.is_some() {
                    log.lock().unwrap().push((request.provider, request.model.clone()));
                }
                inner(request, tx, cancel)
            });
            for model in MODELS {
                let call = ToolCall::SpawnAgent {
                    agent: "general".into(),
                    title: model.id.into(),
                    prompt: "hi".into(),
                    model: Some(format!("{}/{}", model.provider.slug(), model.id)),
                };
                let result = app.board.handle(&call, &app.chat);
                assert!(result.starts_with("Started"), "{result}");
            }
            run_until(&mut app, settled);
            let used = used.lock().unwrap();
            for model in MODELS {
                assert!(used.contains(&(model.provider, model.id.to_string())), "{} from {main:?}", model.id);
            }
            assert_eq!((app.provider, app.board.count(State::Done)), (main, MODELS.len()));
        }
    }

    #[test]
    fn steps_can_name_a_model() {
        let (mut app, _) = app(|who, _| {
            Ok(if who.starts_with("reviewer") { "VERDICT: APPROVE" } else { "ok" }.to_string())
        });
        create(&mut app, &[
            ("a", &["coder@opencode/deepseek", "reviewer@antigravity/opus"], None),
            ("b", &["coder#2@DeepSeek", "reviewer"], None),
        ]);
        let workers: Vec<&str> =
            app.board.tasks.iter().flat_map(|task| &task.steps).map(|step| step.worker.as_str()).collect();
        assert_eq!(workers, [
            "coder@deepseek-v4.1-flash", "reviewer@claude-opus-5-5", "coder@deepseek-v4.1-flash#2", "reviewer",
        ]);
        let labels: Vec<String> =
            app.board.tasks.iter().flat_map(|task| &task.steps).map(|step| step.label()).collect();
        assert_eq!(labels, ["coder", "reviewer", "coder#2", "reviewer"]);
        run_until(&mut app, settled);
        assert_eq!(app.board.count(State::Done), 2);
        assert!(app.board.message(1, Some("coder"), "more").is_ok());

        // Nothing starts on a provider the user is not signed in to.
        app.board.ready = |provider| provider == ProviderId::Claude;
        assert!(create(&mut app, &[("c", &["coder@deepseek"], None)]).contains("not signed in"));
        assert!(!app.board.catalog().contains("deepseek"));
    }

    #[test]
    fn mistakes_create_nothing() {
        let (mut app, _) = app(|_, _| Ok(String::new()));
        assert!(create(&mut app, &[("a", &["coder"], None), ("b", &["painter"], None)]).starts_with("Error"));
        assert!(create(&mut app, &[("a", &["coder"], Some("nothing"))]).starts_with("Error"));
        let index = app.provider.index();
        app.mode_index[index] = app.provider.modes().iter().position(|mode| *mode == "plan").unwrap();
        assert!(create(&mut app, &[("a", &["coder"], None)]).starts_with("Error: plan mode"));
        assert!(app.board.tasks.is_empty());
    }

    #[test]
    fn coding_tasks_work_on_branches_and_build_on_each_other() {
        let dir = crate::workspace::tests::repo("tasks");
        let (mut app, asked) = app(|who, message| {
            Ok(match who {
                "coder" if message.contains("do first") => {
                    canonical_block("write_file", &json!({"path": "new.txt", "content": "from first"}))
                }
                "coder" if message.contains("do second") => {
                    canonical_block("bash", &json!({"command": "cat new.txt"}))
                }
                "reviewer" => "VERDICT: APPROVE".to_string(),
                _ => "ok".to_string(),
            })
        });
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        create(&mut app, &[("first", PIPELINE, None), ("second", PIPELINE, Some("first"))]);
        run_until(&mut app, settled);
        assert_eq!(app.board.count(State::Done), 2, "{}", app.board.list());
        position(&asked, "coder", "from first");
        position(&asked, "reviewer", "+from first");
        assert!(!dir.join("project/new.txt").exists());
        assert!(dir.join("trees/project/feat/first/new.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// See the whole request for each agent call, so fallback tests can make
    /// specific models fail and inspect the history the fallbacks receive.
    fn model_app(
        script: impl Fn(&crate::llm::ChatRequest) -> Result<String, String> + Send + Sync + 'static,
    ) -> (App, Arc<Mutex<Vec<(ProviderId, String, Vec<crate::llm::ChatTurn>)>>>) {
        let mut app = App::new();
        app.provider = ProviderId::Claude;
        app.model = crate::catalog::default_model(ProviderId::Claude).id;
        app.mode_index = [0; 3];
        app.messages.clear();
        app.cwd = std::env::temp_dir();
        app.board =
            Board::new(crate::agents::load(&app.cwd, ProviderId::Claude).0, app.cwd.clone());
        app.board.ready = |_| true;
        let requests: Arc<Mutex<Vec<(ProviderId, String, Vec<crate::llm::ChatTurn>)>>> =
            Default::default();
        let log = requests.clone();
        app.backend = Arc::new(move |request, tx, _| {
            if request.tools.is_some() {
                log.lock().unwrap().push((
                    request.provider,
                    request.model.clone(),
                    request.messages.clone(),
                ));
                let _ = match script(&request) {
                    Ok(text) => tx.send(LlmEvent::Delta(text)),
                    Err(err) => tx.send(LlmEvent::Error(err)),
                };
            } else {
                let _ = tx.send(LlmEvent::Delta("noted".to_string()));
            }
            let _ = tx.send(LlmEvent::Done);
        });
        (app, requests)
    }

    fn switch_notices(app: &App) -> Vec<String> {
        app.messages
            .iter()
            .filter(|message| message.role == Role::Notice)
            .map(|message| message.text.clone())
            .filter(|text| text.contains("switched to"))
            .collect()
    }

    #[test]
    fn provider_errors_fall_back_to_deepseek_and_finish_the_task() {
        for (label, error) in [
            ("credits", "insufficient balance"),
            ("claude credit balance", r#"API Error: 400 {"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."}}"#),
            ("quota", "quota exceeded"),
            ("rate limit", "429 Too Many Requests"),
            ("auth", "401 Unauthorized: invalid api key"),
        ] {
            let (mut app, requests) = model_app(move |request| {
                if request.provider == ProviderId::Claude {
                    Err(error.to_string())
                } else {
                    Ok(format!("done on {}", request.model))
                }
            });
            create(&mut app, &[("work", &["coder"], None)]);
            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Done, "{label}");
            let chat = app.board.tasks[0].steps[0].chat.as_ref().unwrap();
            assert_eq!(
                (chat.provider, chat.model),
                (ProviderId::OpencodeGo, "deepseek-v4.1-flash"),
                "{label}"
            );
            assert_eq!(
                app.board.tasks[0].steps[0].report.as_deref(),
                Some("done on deepseek-v4.1-flash"),
                "{label}"
            );
            let agent_models: Vec<String> = requests
                .lock()
                .unwrap()
                .iter()
                .map(|(_, model, _)| model.clone())
                .collect();
            assert_eq!(agent_models[0], "claude-sonnet-5-6", "{label}");
            assert!(agent_models.contains(&"deepseek-v4.1-flash".to_string()), "{label}");
            // Rate limits retry briefly before switching; credit/auth errors switch at once.
            let primary_calls =
                agent_models.iter().filter(|model| model.as_str() == "claude-sonnet-5-6").count();
            if label == "rate limit" {
                assert_eq!(primary_calls, MAX_RETRIES as usize + 1, "{label}");
            } else {
                assert_eq!(primary_calls, 1, "{label}");
            }
            let notices = switch_notices(&app);
            assert_eq!(notices.len(), 1, "{label}: {notices:#?}");
            assert!(notices[0].contains("switched to deepseek-v4.1-flash"), "{label}: {}", notices[0]);
        }
    }

    #[test]
    fn a_switch_notice_quotes_the_error_without_secrets() {
        let (mut app, _) = model_app(|request| {
            if request.provider == ProviderId::Claude {
                Err("401 Unauthorized: invalid api key: sk-ant-api03-SECRET".to_string())
            } else {
                Ok("done".to_string())
            }
        });
        create(&mut app, &[("work", &["coder"], None)]);
        run_until(&mut app, settled);
        let notices = switch_notices(&app);
        assert!(
            notices[0].contains("Error: 401 Unauthorized: invalid api key: [redacted]"),
            "{}",
            notices[0]
        );
        assert!(!notices[0].contains("SECRET"), "{}", notices[0]);
    }

    #[test]
    fn full_fallback_chain_is_deepseek_then_helium() {
        let (mut app, requests) = model_app(|request| {
            if request.model == "gemini-helium" {
                Ok("helium done".to_string())
            } else {
                Err("insufficient balance".to_string())
            }
        });
        create(&mut app, &[("work", &["coder@claude/claude-sonnet-5-6"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        let chat = app.board.tasks[0].steps[0].chat.as_ref().unwrap();
        assert_eq!((chat.provider, chat.model), (ProviderId::Antigravity, "gemini-helium"));
        let models: Vec<String> =
            requests.lock().unwrap().iter().map(|(_, model, _)| model.clone()).collect();
        assert_eq!(
            models,
            ["claude-sonnet-5-6", "deepseek-v4.1-flash", "gemini-helium"]
        );
        let notices = switch_notices(&app);
        assert_eq!(notices.len(), 2, "{notices:#?}");
        assert!(notices[0].contains("claude-sonnet-5-6 unavailable (out of credits), switched to deepseek-v4.1-flash"), "{}", notices[0]);
        assert!(notices[1].contains("deepseek-v4.1-flash unavailable (out of credits), switched to gemini-helium"), "{}", notices[1]);
        // The final notice does not hide the fallback.
        let final_notice = app
            .messages
            .iter()
            .find(|message| message.role == Role::Notice && message.text.contains("finished"))
            .unwrap();
        assert!(final_notice.text.contains("Model fallback used"), "{}", final_notice.text);
        assert!(final_notice.text.contains("gemini-helium"), "{}", final_notice.text);
    }

    #[test]
    fn a_task_on_a_provider_model_uses_the_chain_and_never_claude() {
        for (start, expected) in [
            ("coder@deepseek-v4.1-flash", vec!["deepseek-v4.1-flash", "gemini-helium"]),
            ("coder@antigravity/gemini-4-neon", vec!["gemini-4-neon", "deepseek-v4.1-flash", "gemini-helium"]),
        ] {
            let (mut app, requests) = model_app(|request| {
                if request.model == "gemini-helium" {
                    Ok("ok".to_string())
                } else {
                    Err("quota exceeded".to_string())
                }
            });
            create(&mut app, &[("work", &[start], None)]);
            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Done, "{start}");
            let models: Vec<String> =
                requests.lock().unwrap().iter().map(|(_, model, _)| model.clone()).collect();
            assert_eq!(models, expected, "{start}");
            assert!(models.iter().all(|model| !model.contains("claude")), "{start}: {models:?}");
            assert_eq!(app.board.tasks[0].steps[0].chat.as_ref().unwrap().model, "gemini-helium");
        }

        // Every model in the chain failing fails cleanly without ever trying Claude.
        let (mut app, requests) = model_app(|_| Err("insufficient balance".to_string()));
        create(&mut app, &[("work", &["coder@antigravity/gemini-helium"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Failed);
        let note = &app.board.tasks[0].note;
        assert!(note.contains("gemini-helium") && note.contains("deepseek-v4.1-flash"), "{note}");
        assert!(note.contains("tried"), "{note}");
        let models: Vec<String> =
            requests.lock().unwrap().iter().map(|(_, model, _)| model.clone()).collect();
        assert_eq!(models, ["gemini-helium", "deepseek-v4.1-flash"]);
        let notices = switch_notices(&app);
        assert_eq!(notices.len(), 1, "{notices:#?}");
        assert!(notices[0].contains("switched to deepseek-v4.1-flash"), "{notices:#?}");
    }

    #[test]
    fn request_errors_and_cancellation_do_not_switch_models() {
        for error in [
            "context length exceeded: maximum context window",
            "invalid request body",
            "user cancelled the request",
            "operation was interrupted",
        ] {
            let (mut app, requests) = model_app(move |_| Err(error.to_string()));
            create(&mut app, &[("work", &["coder"], None)]);
            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Failed, "{error}");
            let chat = app.board.tasks[0].steps[0].chat.as_ref().unwrap();
            assert_eq!(
                (chat.provider, chat.model),
                (ProviderId::Claude, "claude-sonnet-5-6"),
                "{error}"
            );
            let models: Vec<String> =
                requests.lock().unwrap().iter().map(|(_, model, _)| model.clone()).collect();
            assert_eq!(models, ["claude-sonnet-5-6"], "{error}: {models:?}");
            assert!(switch_notices(&app).is_empty(), "{error}");
        }
    }

    #[test]
    fn history_stays_valid_across_claude_opencode_and_antigravity_without_restart() {
        let (mut app, requests) = model_app(|request| {
            match request.model.as_str() {
                "claude-sonnet-5-6" => {
                    if request.messages.iter().any(|turn| turn.native.is_some()) {
                        Err("insufficient balance".to_string())
                    } else {
                        Ok(canonical_block("bash", &json!({"command": "echo first-tool"})))
                    }
                }
                "deepseek-v4.1-flash" => Err("401 Unauthorized".to_string()),
                "gemini-helium" => Ok("all done on helium".to_string()),
                other => panic!("unexpected model {other}"),
            }
        });
        create(&mut app, &[("work", &["coder"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        let step = &app.board.tasks[0].steps[0];
        assert_eq!(step.report.as_deref(), Some("all done on helium"));
        let chat = step.chat.as_ref().unwrap();
        assert_eq!((chat.provider, chat.model), (ProviderId::Antigravity, "gemini-helium"));
        // The main chat stays on its own model while the task falls back.
        assert_eq!((app.provider, app.model), (ProviderId::Claude, "claude-sonnet-5-6"));

        // The step was never restarted: one prompt, the tool call and its result
        // survive every switch, and no failed assistant reply is left behind.
        assert_eq!(
            chat.messages.iter().filter(|message| message.role == Role::User).count(),
            1
        );
        assert_eq!(chat.messages.len(), 4, "{:#?}", chat.messages.iter().map(|m| (&m.role, &m.text)).collect::<Vec<_>>());
        let requests = requests.lock().unwrap();
        let models: Vec<&str> = requests.iter().map(|(_, model, _)| model.as_str()).collect();
        assert_eq!(
            models,
            ["claude-sonnet-5-6", "claude-sonnet-5-6", "deepseek-v4.1-flash", "gemini-helium"]
        );
        for (provider, model, turns) in requests.iter().skip(2) {
            let call = turns
                .iter()
                .find(|turn| turn.native.as_ref().is_some_and(|reply| !reply.calls.is_empty()))
                .unwrap_or_else(|| panic!("no tool call in {provider:?}/{model} history"));
            let call_id = &call.native.as_ref().unwrap().calls[0].id;
            let result = turns
                .iter()
                .find(|turn| turn.tool_call_id.as_deref() == Some(call_id.as_str()))
                .unwrap_or_else(|| panic!("unpaired call in {provider:?}/{model} history"));
            assert!(result.text.contains("first-tool"), "{provider:?}/{model}: {}", result.text);
            assert_eq!(turns.iter().filter(|turn| turn.role == crate::llm::TurnRole::User).count(), 2);
            assert!(call.text.contains("<tool_call>") || model == "deepseek-v4.1-flash");
        }
        let notices = switch_notices(&app);
        assert_eq!(notices.len(), 2, "{notices:#?}");
    }

    #[test]
    fn missing_credentials_at_start_use_the_fallback_chain() {
        let (mut app, requests) = model_app(|request| {
            if request.model == "gemini-helium" {
                Ok("helium ran it".to_string())
            } else {
                panic!("should not call {}", request.model)
            }
        });
        // Primary Claude and first fallback DeepSeek have no credentials.
        app.board.ready = |provider| provider == ProviderId::Antigravity;
        // An explicit model whose provider is unavailable is still accepted
        // when a fallback can run it.
        let started = create(&mut app, &[("work", &["coder@claude/claude-sonnet-5-6"], None)]);
        assert!(started.starts_with("Started"), "{started}");
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        let step = &app.board.tasks[0].steps[0];
        assert_eq!(step.chat.as_ref().unwrap().model, "gemini-helium");
        assert_eq!(step.report.as_deref(), Some("helium ran it"));
        let requests = requests.lock().unwrap();
        assert!(requests.iter().all(|(_, model, _)| model == "gemini-helium"));
        let notices = switch_notices(&app);
        assert_eq!(notices.len(), 1, "{notices:#?}");
        assert!(notices[0].contains("unavailable (missing credentials), switched to gemini-helium"), "{}", notices[0]);
    }

    #[test]
    fn transient_provider_error_retries_same_model_before_switching() {
        let attempts = Arc::new(Mutex::new(0usize));
        let counter = attempts.clone();
        let (mut app, requests) = model_app(move |request| {
            if request.provider == ProviderId::Claude {
                let mut seen = counter.lock().unwrap();
                *seen += 1;
                if *seen == 1 {
                    return Err("429 Too Many Requests".to_string());
                }
                Ok("recovered on primary".to_string())
            } else {
                Ok("should not fall back".to_string())
            }
        });
        create(&mut app, &[("work", &["coder"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        let chat = app.board.tasks[0].steps[0].chat.as_ref().unwrap();
        assert_eq!((chat.provider, chat.model), (ProviderId::Claude, "claude-sonnet-5-6"));
        assert_eq!(app.board.tasks[0].steps[0].report.as_deref(), Some("recovered on primary"));
        let models: Vec<String> =
            requests.lock().unwrap().iter().map(|(_, model, _)| model.clone()).collect();
        assert_eq!(models, ["claude-sonnet-5-6", "claude-sonnet-5-6"]);
        assert!(switch_notices(&app).is_empty());
    }

    #[test]
    fn a_task_sent_back_for_changes_stays_on_the_fallback_model() {
        let (mut app, requests) = model_app(move |request| {
            if request.system.contains("You are coder") {
                if request.provider == ProviderId::Claude {
                    return Err("insufficient balance".to_string());
                }
                let last = request.messages.last().map(|turn| turn.text.as_str()).unwrap_or("");
                if last.contains("asked for changes") {
                    Ok("fixed the bug".to_string())
                } else {
                    Ok("wrote the code".to_string())
                }
            } else if request.system.contains("You are reviewer") {
                let last = request.messages.last().map(|turn| turn.text.as_str()).unwrap_or("");
                if last.contains("fixed the bug") {
                    Ok("VERDICT: APPROVE".to_string())
                } else {
                    Ok("one problem\nVERDICT: CHANGES".to_string())
                }
            } else {
                Ok("ok".to_string())
            }
        });
        create(
            &mut app,
            &[("work", &["coder", "reviewer@deepseek-v4.1-flash"], None)],
        );
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.tasks[0].note);
        let coder = &app.board.tasks[0].steps[0];
        assert_eq!(coder.report.as_deref(), Some("fixed the bug"));
        assert_eq!(coder.chat.as_ref().unwrap().model, "deepseek-v4.1-flash");
        // Only the first switch was needed; the returned step stayed on DeepSeek.
        let notices = switch_notices(&app);
        assert_eq!(notices.len(), 1, "{notices:#?}");
        let coder_models: Vec<String> = requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, turns)| !turns[0].text.contains("Report from"))
            .filter(|(_, _, turns)| turns[0].text.contains("do work"))
            .map(|(_, model, _)| model.clone())
            .collect();
        assert!(coder_models.len() >= 2, "{coder_models:?}");
        assert_eq!(coder_models[0], "claude-sonnet-5-6");
        assert!(
            coder_models[1..].iter().all(|model| model == "deepseek-v4.1-flash"),
            "{coder_models:?}"
        );
    }

    #[test]
    fn background_agents_default_by_main_provider() {
        for (main, expected) in [
            (ProviderId::Claude, "claude-sonnet-5-6"),
            (ProviderId::OpencodeGo, "deepseek-v4.1-flash"),
            (ProviderId::Antigravity, "gemini-helium"),
        ] {
            let (mut app, _) = app(|_, _| Ok("ok".into()));
            app.provider = main;
            app.model = catalog::default_model(main).id;
            let seen = record(&mut app);
            create(&mut app, &[("one", &["coder"], None)]);
            assert_eq!(app.board.tasks[0].steps[0].model().unwrap().id, expected);
            run_until(&mut app, settled);
            let requests = seen.lock().unwrap();
            let agents = agent_requests(&requests);
            assert_eq!(agents.len(), 1, "{agents:#?}");
            assert_eq!((agents[0].provider, agents[0].model.as_str()), (main, expected));
            assert_eq!((app.provider, app.model), (main, catalog::default_model(main).id));
        }
    }

    #[test]
    fn the_model_deletes_ended_tasks_and_hears_about_each_number() {
        for provider in ProviderId::ALL {
            let (mut app, asked) = app(|who, message| {
                if message.contains("do slow") {
                    thread::sleep(Duration::from_secs(1));
                }
                Ok(match who {
                    "dani" if message.contains("clean up") => {
                        canonical_block("delete_task", &json!({"tasks": [3, 1, 2, 9, 1]}))
                    }
                    _ => "ok".to_string(),
                })
            });
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            create(&mut app, &[("a", &["general"], None), ("b", &["general"], None)]);
            run_until(&mut app, settled);
            create(&mut app, &[("slow", &["general"], None)]);
            app.send_prompt("clean up".into(), Vec::new(), timestamp());
            run_until(&mut app, |app| app.messages.iter().any(|message| message.role == Role::Tool));
            let result = &app.messages.iter().find(|message| message.role == Role::Tool).unwrap().text;
            assert_eq!(
                result,
                "Task 1 deleted.\nTask 2 deleted.\nTask 3 not deleted: it has not ended; stop it \
                 first.\nTask 9 not deleted: there is no such task."
            );
            assert!(app.board.list().starts_with("3. slow") && !app.board.list().contains('\n'));
            run_until(&mut app, settled);
            position(&asked, "dani", "Task 1 deleted.");

            // Numbers are not used again, even with nothing left.
            assert_eq!(app.board.delete(&[3], &app.chat.cwd)(), "Task 3 deleted.");
            assert_eq!(app.board.list(), "No tasks.");
            assert!(create(&mut app, &[("new", &["general"], None)]).contains("task 4: new"));
            let refused = app.board.delete(&[4], &app.chat.cwd)();
            assert!(refused.starts_with("Error: no task was deleted."), "{refused}");
            assert!(app.board.task(4).is_some());
        }
    }

    #[test]
    fn the_catalog_offers_planner_for_planning() {
        let (app, _) = app(|_, _| Ok("ok".into()));
        let catalog = app.board.catalog();
        assert!(catalog.contains("planner ("), "{catalog}");
        assert!(catalog.contains("general ("), "{catalog}");
        assert!(catalog.contains("Use planner instead of general when a task has a planning step"), "{catalog}");
        assert!(catalog.contains("writes a concrete implementation plan a coder can follow"), "{catalog}");
    }

    #[test]
    fn planner_steps_are_accepted_like_other_agents() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        let result = create(
            &mut app,
            &[
                ("plain", &["planner"], None),
                ("model", &["planner@antigravity/gemini-helium"], None),
                ("numbered", &["planner#2"], None),
            ],
        );
        assert!(result.contains("task 1: plain"), "{result}");
        assert!(result.contains("task 3: numbered"), "{result}");
        let workers: Vec<&str> =
            app.board.tasks.iter().flat_map(|task| &task.steps).map(|step| step.worker.as_str()).collect();
        assert_eq!(workers, ["planner", "planner@gemini-helium", "planner#2"]);
        let labels: Vec<String> =
            app.board.tasks.iter().flat_map(|task| &task.steps).map(|step| step.label()).collect();
        assert_eq!(labels, ["planner", "planner", "planner#2"]);
        for step in app.board.tasks.iter().flat_map(|task| &task.steps) {
            assert_eq!(step.def.name, "planner");
            for read_only in ["read_file", "search_web", "fetch_web", "glob", "grep", "bash", "ask_user"] {
                assert!(step.def.tools.contains(&read_only), "{} lacks {read_only}", step.worker);
            }
            for writes in ["write_file", "edit_file"] {
                assert!(!step.def.tools.contains(&writes), "{} can {writes}", step.worker);
            }
            assert!(!step.def.worktree && !step.def.review, "{}", step.worker);
            assert!(step.model().is_some(), "{} needs a default model", step.worker);
        }
        let spawned = app.board.handle(
            &ToolCall::SpawnAgent {
                agent: "planner".into(),
                title: "plan".into(),
                prompt: "plan the change".into(),
                model: None,
            },
            &app.chat,
        );
        assert!(spawned.starts_with("Started"), "{spawned}");
        assert!(app.board.message(1, Some("planner"), "extra context").is_ok());
    }

    #[test]
    fn explicit_models_win_and_defaults_are_fixed_at_creation() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        let seen = record(&mut app);
        create(
            &mut app,
            &[("default", &["general"], None), ("explicit", &["general@glm-5.4"], None)],
        );
        // Change the main chat before any task has started.
        app.provider = ProviderId::Antigravity;
        app.model = catalog::default_model(ProviderId::Antigravity).id;
        let spawned = app.board.handle(
            &ToolCall::SpawnAgent {
                agent: "general".into(),
                title: "spawned".into(),
                prompt: "hi".into(),
                model: Some("gemini-4-carbon".into()),
            },
            &app.chat,
        );
        assert!(spawned.starts_with("Started"), "{spawned}");
        run_until(&mut app, settled);
        let requests = seen.lock().unwrap();
        let agents = agent_requests(&requests);
        let default = find_request(&agents, "Task: default");
        assert_eq!(
            (default.provider, default.model.as_str()),
            (ProviderId::Claude, "claude-sonnet-5-6")
        );
        let explicit = find_request(&agents, "Task: explicit");
        assert_eq!(
            (explicit.provider, explicit.model.as_str()),
            (ProviderId::OpencodeGo, "glm-5.4")
        );
        let spawned = find_request(&agents, "Task: spawned");
        assert_eq!(
            (spawned.provider, spawned.model.as_str()),
            (ProviderId::Antigravity, "gemini-4-carbon")
        );
        assert_eq!((app.provider, app.model), (ProviderId::Antigravity, "gemini-4-neon"));
    }

    #[test]
    fn a_switch_before_the_step_starts_is_used_when_it_starts() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        let seen = record(&mut app);
        create(&mut app, &[("one", &["general"], None)]);
        let result = app.board.handle(
            &ToolCall::SetTaskModel {
                task: 1,
                agent: Some("general".into()),
                model: "antigravity/gemini-helium".into(),
            },
            &app.chat,
        );
        assert!(result.contains("when its step starts") && result.contains("gemini-helium"), "{result}");
        assert_eq!(app.board.tasks[0].steps[0].model().unwrap().id, "gemini-helium");
        assert_eq!(app.board.tasks[0].steps[0].worker, "general@gemini-helium");
        run_until(&mut app, settled);
        let requests = seen.lock().unwrap();
        let agents = agent_requests(&requests);
        assert_eq!(agents.len(), 1);
        assert_eq!(
            (agents[0].provider, agents[0].model.as_str()),
            (ProviderId::Antigravity, "gemini-helium")
        );
    }

    #[test]
    fn task_fails_when_no_model_in_the_chain_is_available() {
        let (mut app, requests) = model_app(|_| panic!("no model should be called"));
        app.board.ready = |_| false;
        // With a default model fixed at creation and no fallback signed in,
        // creating the task is already refused.
        let refused = create(&mut app, &[("work", &["coder"], None)]);
        assert!(refused.contains("not signed in"), "{refused}");
        assert!(app.board.tasks.is_empty());
        assert!(requests.lock().unwrap().is_empty());
    }

    #[test]
    fn set_task_model_does_not_interrupt_a_streaming_call() {
        let (mut app, _) = app(|who, _| {
            if who.starts_with("general") {
                thread::sleep(Duration::from_millis(120));
            }
            Ok("ok".to_string())
        });
        app.provider = ProviderId::OpencodeGo;
        app.model = catalog::default_model(ProviderId::OpencodeGo).id;
        let seen = record(&mut app);
        create(&mut app, &[("one", &["general"], None)]);
        run_until(&mut app, |app| {
            app.board.tasks[0].steps[0]
                .chat
                .as_ref()
                .is_some_and(|chat| chat.streaming)
        });
        let result = app.board.handle(
            &ToolCall::SetTaskModel {
                task: 1,
                agent: None,
                model: "claude/opus".into(),
            },
            &app.chat,
        );
        assert!(result.contains("LLM call") && result.contains("takes effect"), "{result}");
        let step = &app.board.tasks[0].steps[0];
        assert_eq!(step.model().unwrap().id, "deepseek-v4.1-flash");
        assert_eq!(step.chat.as_ref().unwrap().model, "deepseek-v4.1-flash");
        run_until(&mut app, settled);
        let step = &app.board.tasks[0].steps[0];
        assert_eq!(step.model().unwrap().id, "claude-opus-5-6");
        assert_eq!(step.chat.as_ref().unwrap().provider, ProviderId::Claude);
        let requests = seen.lock().unwrap();
        let agents = agent_requests(&requests);
        assert_eq!(agents.len(), 1, "the call was interrupted or restarted: {agents:#?}");
        assert_eq!(
            (agents[0].provider, agents[0].model.as_str()),
            (ProviderId::OpencodeGo, "deepseek-v4.1-flash")
        );
    }

    #[test]
    fn switching_between_tool_calls_keeps_every_call_paired_with_its_result() {
        let (mut app, _) = app(|who, message| {
            Ok(match who {
                "general" if message.starts_with("Tool result") => "done".to_string(),
                "general" => [
                    canonical_block("bash", &json!({"command": "sleep 0.2"})),
                    canonical_block("bash", &json!({"command": "echo two"})),
                ]
                .join("\n"),
                _ => "ok".to_string(),
            })
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        let seen = record(&mut app);
        create(&mut app, &[("one", &["general"], None)]);
        run_until(&mut app, |app| {
            app.board.tasks[0].steps[0]
                .chat
                .as_ref()
                .is_some_and(|chat| chat.running_tool.is_some())
        });
        let result = app.board.handle(
            &ToolCall::SetTaskModel {
                task: 1,
                agent: None,
                model: "opencode-go/deepseek-v4.1-flash".into(),
            },
            &app.chat,
        );
        assert!(result.contains("tool call") && result.contains("takes effect"), "{result}");
        let step = &app.board.tasks[0].steps[0];
        assert_eq!(step.model().unwrap().id, "claude-sonnet-5-6");
        assert_eq!(step.worker, "general@deepseek-v4.1-flash");
        run_until(&mut app, settled);

        let requests = seen.lock().unwrap();
        let agents = agent_requests(&requests);
        assert_eq!(agents.len(), 2, "{agents:#?}");
        assert_eq!(
            (agents[0].provider, agents[0].model.as_str()),
            (ProviderId::Claude, "claude-sonnet-5-6")
        );
        assert_eq!(
            (agents[1].provider, agents[1].model.as_str()),
            (ProviderId::OpencodeGo, "deepseek-v4.1-flash")
        );
        let assistant = agents[1].messages.iter().find(|turn| turn.native.is_some()).unwrap();
        let ids: Vec<String> = assistant
            .native
            .as_ref()
            .unwrap()
            .calls
            .iter()
            .map(|call| call.id.clone())
            .collect();
        assert_eq!(ids.len(), 2);
        let results: Vec<&crate::llm::ChatTurn> =
            agents[1].messages.iter().filter(|turn| turn.tool_call_id.is_some()).collect();
        assert_eq!(results.len(), 2);
        let result_ids: Vec<String> =
            results.iter().map(|turn| turn.tool_call_id.clone().unwrap()).collect();
        assert_eq!(result_ids, ids);
        assert!(results[1].text.contains("two"), "{:?}", results[1].text);
    }

    #[test]
    fn a_switch_takes_effect_when_an_ended_step_returns() {
        let (mut app, _) = app(|who, message| {
            if who.starts_with("coder") {
                return Ok(if message.contains("fix it") { "fixed" } else { "wrote" }.to_string());
            }
            if who.starts_with("reviewer") {
                if message.contains("do one") {
                    thread::sleep(Duration::from_millis(120));
                    return Ok("fix it\nVERDICT: CHANGES".to_string());
                }
                return Ok("VERDICT: APPROVE".to_string());
            }
            Ok("ok".to_string())
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        let seen = record(&mut app);
        create(&mut app, &[("one", PIPELINE, None)]);
        run_until(&mut app, |app| {
            let task = &app.board.tasks[0];
            task.state == State::Running && task.current == 1 && task.steps[0].chat.is_some()
        });
        let result = app.board.handle(
            &ToolCall::SetTaskModel {
                task: 1,
                agent: Some("coder".into()),
                model: "antigravity/gemini-helium".into(),
            },
            &app.chat,
        );
        assert!(result.contains("returns to it") && result.contains("gemini-helium"), "{result}");
        assert_eq!(app.board.tasks[0].steps[0].model().unwrap().id, "gemini-helium");
        run_until(&mut app, settled);
        assert_eq!(app.board.count(State::Done), 1);

        let requests = seen.lock().unwrap();
        let coders: Vec<&ChatRequest> = requests
            .iter()
            .filter(|request| request.tools.is_some() && request.system.starts_with("You are coder"))
            .collect();
        assert_eq!(coders.len(), 2, "{coders:#?}");
        assert_eq!(
            (coders[0].provider, coders[0].model.as_str()),
            (ProviderId::Claude, "claude-sonnet-5-6")
        );
        assert_eq!(
            (coders[1].provider, coders[1].model.as_str()),
            (ProviderId::Antigravity, "gemini-helium")
        );
        assert!(coders[1].messages.iter().any(|turn| turn.text.contains("wrote")));
        assert!(coders[1].messages.iter().any(|turn| turn.text.contains("fix it")));
    }

    #[test]
    fn switching_keeps_worker_names_matching_and_scheduling() {
        let (mut app, _) = app(|who, _| {
            if who.starts_with("coder") {
                thread::sleep(Duration::from_millis(20));
            }
            Ok("ok".into())
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(
            &mut app,
            &[
                ("one", &["coder#2"], None),
                ("two", &["coder#2"], None),
                ("pipeline", &["coder#7", "coder#8"], None),
            ],
        );
        let result = app.board.handle(
            &ToolCall::SetTaskModel {
                task: 1,
                agent: Some("coder#2".into()),
                model: "opencode/deepseek".into(),
            },
            &app.chat,
        );
        assert!(result.contains("coder#2") && result.contains("deepseek-v4.1-flash"), "{result}");
        assert_eq!(app.board.tasks[0].steps[0].worker, "coder@deepseek-v4.1-flash#2");
        assert_eq!(app.board.tasks[0].steps[0].label(), "coder#2");
        let other = app.board.handle(
            &ToolCall::SetTaskModel {
                task: 3,
                agent: Some("coder#8".into()),
                model: "antigravity/gemini-helium".into(),
            },
            &app.chat,
        );
        assert!(other.contains("coder#8") && !other.starts_with("Error:"), "{other}");
        let task = &app.board.tasks[2];
        assert_eq!(task.find_step("coder#8"), Some(1));
        assert_eq!(task.find_step("coder#7"), Some(0));

        // The original and model-carrying names still address the step.
        for name in ["coder#2", "coder@claude-sonnet-5-6#2", "coder@deepseek-v4.1-flash#2"] {
            let sent = app
                .board
                .handle(
                    &ToolCall::MessageAgent {
                        task: 1,
                        agent: Some(name.into()),
                        message: "go on".into(),
                        interrupt: false,
                    },
                    &app.chat,
                )
;
            assert!(sent.contains("gets the message"), "{name}: {sent}");
        }

        let mut together = false;
        for _ in 0..5000 {
            turn(&mut app);
            together |= app.board.tasks[0].state == State::Running
                && app.board.tasks[1].state == State::Running;
            if settled(&app) {
                break;
            }
        }
        assert!(
            together,
            "coder#2 workers on different providers cannot run at once after a model switch"
        );
        assert_eq!(app.board.count(State::Done), 3);
    }

    #[test]
    fn set_task_model_reports_bad_input_without_changing_the_task() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", &["coder"], None)]);
        let call = |task, agent: Option<&str>, model: &str| ToolCall::SetTaskModel {
            task,
            agent: agent.map(str::to_string),
            model: model.into(),
        };
        let err = |app: &mut App, call: ToolCall| app.board.handle(&call, &app.chat);
        assert!(err(&mut app, call(9, None, "claude/opus")).contains("no task 9"));
        assert!(err(&mut app, call(1, Some("painter"), "claude/opus")).contains("has no agent"));
        assert!(err(&mut app, call(1, None, "nope")).contains("no model"));
        app.board.ready = |provider| provider != ProviderId::Antigravity;
        assert!(err(&mut app, call(1, None, "antigravity/gemini-helium")).contains("not signed in"));
        let step = &app.board.tasks[0].steps[0];
        assert_eq!(step.model().unwrap().id, "claude-sonnet-5-6");
        assert_eq!(step.worker, "coder");
    }

    #[test]
    fn edit_task_keeps_old_steps_and_adds_new_ones() {
        let (mut app, asked) = app(|who, _| {
            Ok(match who {
                "general" => "found it",
                "coder" => "wrote it",
                "reviewer" => "looks good\nVERDICT: APPROVE",
                _ => "ok",
            }
            .to_string())
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("work", &["general", "coder"], None)]);
        run_until(&mut app, settled);
        let chats: Vec<usize> = app.board.tasks[0]
            .steps
            .iter()
            .map(|step| step.chat.as_ref().unwrap().messages.len())
            .collect();

        let result = edit(&mut app, 1, &["general", "reviewer", "coder"], None);
        assert!(
            result.starts_with(
                "Edited task 1 \"work\": general → coder → general → reviewer → coder."
            ),
            "{result}"
        );
        assert!(
            result.contains("Steps: added reviewer; reordered coder (1 → 2); kept general."),
            "{result}"
        );
        assert!(result.contains("Task 1 is queued again at step 1 (reviewer)."), "{result}");
        let task = &app.board.tasks[0];
        assert_eq!(task.state, State::Queued);
        assert!(task.urgent && task.rounds == 0 && !task.asked_verdict && task.note.is_empty());
        assert!(task.ended.is_none() && task.outbox.is_none());
        let workers: Vec<&str> = task.steps.iter().map(|step| step.worker.as_str()).collect();
        assert_eq!(workers, ["general", "reviewer", "coder"]);
        assert_eq!(task.current, 1);
        assert_eq!(task.steps[0].report.as_deref(), Some("found it"));
        assert_eq!(task.steps[0].chat.as_ref().unwrap().messages.len(), chats[0]);
        assert!(task.steps[1].chat.is_none() && task.steps[1].report.is_none());
        assert_eq!(task.steps[2].report.as_deref(), Some("wrote it"));
        assert_eq!(task.steps[2].chat.as_ref().unwrap().messages.len(), chats[1]);
        assert_eq!(
            (task.title.as_str(), task.prompt.as_str(), task.id),
            ("work", "do work", 1)
        );

        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.list());
        // The new reviewer gets the whole prompt and the earlier report.
        position(&asked, "reviewer", "Task: work");
        position(&asked, "reviewer", "Report from general:\nfound it");
        // The returning coder gets the reports of the steps before it now.
        position(&asked, "coder", "Report from reviewer:\nlooks good");
    }

    #[test]
    fn edit_task_reorders_steps_and_keeps_each_report_with_its_step() {
        let (mut app, asked) = app(|who, _| {
            Ok(match who {
                "general" => "found it",
                "coder" => "wrote it",
                "reviewer" => "looks good\nVERDICT: APPROVE",
                _ => "ok",
            }
            .to_string())
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("work", &["general", "coder", "reviewer"], None)]);
        run_until(&mut app, settled);
        let result = edit(&mut app, 1, &["reviewer", "coder", "general"], None);
        assert!(
            result.contains("general → coder → reviewer → reviewer → coder → general."),
            "{result}"
        );
        assert!(
            result.contains("Steps: reordered reviewer (2 → 0), general (0 → 2); kept coder."),
            "{result}"
        );
        assert!(result.contains("Task 1 is queued again at step 0 (reviewer)."), "{result}");
        let task = &app.board.tasks[0];
        let reports: Vec<Option<&str>> = task.steps.iter().map(|step| step.report.as_deref()).collect();
        assert_eq!(
            reports,
            [Some("looks good\nVERDICT: APPROVE"), Some("wrote it"), Some("found it")]
        );
        for step in &task.steps {
            let chat = step.chat.as_ref().expect("chat kept");
            assert_eq!(chat.agent.as_ref().unwrap().name, step.worker);
        }

        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.list());
        let runs = |name: &str| {
            asked.lock().unwrap().iter().filter(|(who, _)| who == name).count()
        };
        assert_eq!((runs("reviewer"), runs("coder"), runs("general")), (2, 2, 2));
        // general is now last and gets the reports of the steps before it.
        position(&asked, "general", "Report from reviewer:\nlooks good");
    }

    #[test]
    fn edit_task_resumes_at_the_first_unrun_step_and_honours_start() {
        let (mut app, _) = app(|who, _| {
            Ok(if who == "reviewer" { "VERDICT: APPROVE" } else { "ok" }.to_string())
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("work", &["general", "coder"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);

        // Every step ran: with nothing new, the task starts again from the first.
        let result = edit(&mut app, 1, &["general", "coder"], None);
        assert!(result.contains("Task 1 is queued again at step 0 (general)."), "{result}");
        assert_eq!(app.board.tasks[0].current, 0);
        app.board.tasks[0].state = State::Done;

        // start picks an agent name or a 0-based index.
        let result = edit(&mut app, 1, &["general", "coder"], Some("coder"));
        assert!(result.contains("Task 1 is queued again at step 1 (coder)."), "{result}");
        app.board.tasks[0].state = State::Done;
        let result = edit(&mut app, 1, &["general", "coder"], Some("1"));
        assert!(result.contains("Task 1 is queued again at step 1 (coder)."), "{result}");
        app.board.tasks[0].state = State::Done;

        // A step that never ran takes the task there by default.
        let result = edit(&mut app, 1, &["general", "coder", "reviewer"], None);
        assert!(result.contains("Steps: added reviewer; kept general, coder."), "{result}");
        assert!(result.contains("Task 1 is queued again at step 2 (reviewer)."), "{result}");

        // Bad starts are refused and change nothing.
        let err = edit(&mut app, 1, &["general"], Some("5"));
        assert!(err.contains("start 5 is out of range: the task has 1 step (0 to 0)"), "{err}");
        let err = edit(&mut app, 1, &["general"], Some("painter"));
        assert!(err.contains("start \"painter\" is not one of the task's steps: general"), "{err}");
        assert_eq!(app.board.tasks[0].steps.len(), 3);
        assert_eq!(app.board.tasks[0].steps[2].worker, "reviewer");
    }

    #[test]
    fn edit_task_refuses_bad_edits_without_changing_the_task() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", &["general"], None)]);
        let steps = |app: &App| -> Vec<String> {
            app.board.tasks[0].steps.iter().map(|step| step.worker.clone()).collect()
        };
        assert!(edit(&mut app, 9, &["general"], None).contains("there is no task 9"));
        assert!(edit(&mut app, 1, &[], None).contains("task 1 needs at least one step"));
        assert!(edit(&mut app, 1, &["painter"], None).contains("there is no agent \"painter\""));
        assert!(edit(&mut app, 1, &["general@nope"], None).contains("no model"));
        assert_eq!(steps(&app), ["general"]);
        assert_eq!(app.board.tasks[0].state, State::Queued);

        // A provider nobody is signed in to is refused, unless a fallback is.
        app.board.ready = |provider| provider == ProviderId::Claude;
        let err = edit(&mut app, 1, &["general@antigravity/gemini-helium"], None);
        assert!(
            err.contains("gemini-helium needs Antigravity, and the user is not signed in to it"),
            "{err}"
        );
        assert_eq!(steps(&app), ["general"]);
        app.board.ready = |provider| provider == ProviderId::Antigravity;
        let ok = edit(&mut app, 1, &["general@opencode/deepseek-v4.1-flash"], None);
        assert!(!ok.starts_with("Error:"), "{ok}");
        assert_eq!(steps(&app), ["general@deepseek-v4.1-flash"]);

        // Plan mode refuses steps that write code, as create_tasks does.
        app.board.ready = |_| true;
        let index = app.provider.index();
        app.mode_index[index] = app.provider.modes().iter().position(|mode| *mode == "plan").unwrap();
        let err = edit(&mut app, 1, &["general", "coder"], None);
        assert!(err.starts_with("Error: plan mode"), "{err}");
        assert_eq!(steps(&app), ["general@deepseek-v4.1-flash"]);
        // A task that already has a coding step cannot be edited in plan mode either.
        app.mode_index[index] =
            app.provider.modes().iter().position(|mode| *mode != "plan").unwrap();
        assert!(edit(&mut app, 1, &["general", "coder"], None).starts_with("Edited task"));
        app.mode_index[index] = app.provider.modes().iter().position(|mode| *mode == "plan").unwrap();
        let err = edit(&mut app, 1, &["general", "coder"], Some("general"));
        assert!(err.starts_with("Error: plan mode"), "{err}");
        assert_eq!(steps(&app), ["general@deepseek-v4.1-flash", "coder"]);
    }

    #[test]
    fn edit_task_requeues_ended_tasks_keeping_their_histories() {
        for state in [State::Done, State::Failed, State::Stopped, State::NeedsYou] {
            let (mut app, _) = app(|_, _| Ok("ok".into()));
            app.provider = ProviderId::Claude;
            app.model = catalog::default_model(ProviderId::Claude).id;
            create(&mut app, &[("one", &["general", "coder"], None)]);
            {
                let task = &mut app.board.tasks[0];
                task.state = state;
                task.note = "why".into();
                task.rounds = 2;
                task.asked_verdict = true;
                task.urgent = false;
                task.ended = Some(Instant::now());
                task.outbox = Some("left over".into());
                task.review_approved = true;
                task.steps[0].report = Some("found".into());
                task.steps[1].report = Some("wrote".into());
                task.steps[0].chat =
                    Some(Conversation::new(ProviderId::Claude, "claude-sonnet-5-6", "medium"));
            }
            let result = edit(&mut app, 1, &["general", "coder"], None);
            assert!(result.contains("Task 1 is queued again at step 0 (general)."), "{state:?}: {result}");
            let task = &app.board.tasks[0];
            assert_eq!(task.state, State::Queued, "{state:?}");
            assert!(task.note.is_empty() && task.rounds == 0 && !task.asked_verdict, "{state:?}");
            assert!(task.urgent && task.ended.is_none() && task.outbox.is_none(), "{state:?}");
            assert!(!task.review_approved, "{state:?}");
            assert_eq!(task.steps[0].report.as_deref(), Some("found"), "{state:?}");
            assert_eq!(task.steps[1].report.as_deref(), Some("wrote"), "{state:?}");
            assert!(task.steps[0].chat.is_some(), "{state:?}");
        }
    }

    #[test]
    fn edit_task_requeues_with_the_worktree_and_reports_kept() {
        let dir = crate::workspace::tests::repo("edit");
        let (mut app, asked) = app(|who, message| {
            Ok(match who {
                "coder" if message.contains("do one") => {
                    canonical_block("write_file", &json!({"path": "new.txt", "content": "from edit"}))
                }
                "reviewer" => "looks good\nVERDICT: APPROVE".to_string(),
                _ => "ok".to_string(),
            })
        });
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", &["coder", "reviewer"], None)]);
        run_until(&mut app, settled);
        let task = &app.board.tasks[0];
        assert_eq!(task.state, State::Done, "{}", app.board.list());
        let space = task.workspace.clone().expect("worktree");
        let reports: Vec<Option<String>> =
            task.steps.iter().map(|step| step.report.clone()).collect();
        let chats: Vec<usize> = task
            .steps
            .iter()
            .map(|step| step.chat.as_ref().unwrap().messages.len())
            .collect();

        let result = edit(&mut app, 1, &["coder", "reviewer", "cyber"], None);
        assert!(result.contains("Steps: added cyber; kept coder, reviewer."), "{result}");
        assert!(result.contains("Task 1 is queued again at step 2 (cyber)."), "{result}");
        let task = &app.board.tasks[0];
        assert_eq!(task.state, State::Queued);
        assert_eq!(task.workspace.as_ref().map(|space| space.root.clone()), Some(space.root.clone()));
        assert_eq!(task.workspace.as_ref().unwrap().branch, space.branch);
        assert_eq!(
            task.steps.iter().map(|step| step.report.clone()).collect::<Vec<_>>(),
            [reports[0].clone(), reports[1].clone(), None]
        );
        assert_eq!(task.steps[0].chat.as_ref().unwrap().messages.len(), chats[0]);
        assert_eq!(task.steps[1].chat.as_ref().unwrap().messages.len(), chats[1]);
        assert_eq!(task.steps[2].worker, "cyber");

        run_until(&mut app, settled);
        let task = &app.board.tasks[0];
        assert_eq!(task.state, State::Done, "{}", app.board.list());
        assert_eq!(task.workspace.as_ref().map(|space| space.root.clone()), Some(space.root.clone()));
        assert_eq!(task.workspace.as_ref().unwrap().branch, space.branch);
        position(&asked, "cyber", "Report from coder:");
        position(&asked, "cyber", "Report from reviewer:");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_task_keeps_a_running_step_at_its_new_place_and_refuses_to_remove_it() {
        let (mut app, _, gate) = gated_app();
        create(&mut app, &[("one", &["coder", "reviewer"], None)]);
        run_until(&mut app, |app| running_step(app, "coder"));
        let removal = edit(&mut app, 1, &["reviewer"], None);
        assert!(
            removal.contains("task 1 is running coder; a running step cannot be removed"),
            "{removal}"
        );
        let workers = |app: &App| -> Vec<String> {
            app.board.tasks[0].steps.iter().map(|step| step.worker.clone()).collect()
        };
        assert_eq!(workers(&app), ["coder", "reviewer"]);
        assert_eq!((app.board.tasks[0].state, app.board.tasks[0].current), (State::Running, 0));

        // Reordering keeps coder running at its new index; start is ignored while it runs.
        let result = edit(&mut app, 1, &["reviewer", "coder"], Some("reviewer"));
        assert!(!result.starts_with("Error:"), "{result}");
        assert!(result.contains("Steps: reordered reviewer (1 → 0), coder (0 → 1)."), "{result}");
        assert!(result.contains("Task 1 is still running at step 1 (coder)."), "{result}");
        let task = &app.board.tasks[0];
        assert_eq!((task.state, task.current), (State::Running, 1));
        assert_eq!(task.step().worker, "coder");
        assert!(task.step().chat.as_ref().is_some_and(|chat| chat.streaming));

        gate.lock().unwrap().push("coder".into());
        gate.lock().unwrap().push("reviewer".into());
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.list());
        // reviewer was moved before the running coder, so it did not run this pass.
        assert!(app.board.tasks[0].steps[0].chat.is_none());
        assert_eq!(app.board.tasks[0].steps[1].report.as_deref(), Some("ok"));
    }

    #[test]
    fn edit_task_appends_a_step_after_the_running_one() {
        let (mut app, asked, gate) = gated_app();
        gate.lock().unwrap().push("general".into());
        create(&mut app, &[("one", &["general", "reviewer"], None)]);
        run_until(&mut app, |app| running_step(app, "reviewer"));
        let result = edit(&mut app, 1, &["general", "reviewer", "cyber"], None);
        assert!(result.contains("Steps: added cyber; kept general, reviewer."), "{result}");
        assert!(result.contains("Task 1 is still running at step 1 (reviewer)."), "{result}");
        assert_eq!((app.board.tasks[0].state, app.board.tasks[0].current), (State::Running, 1));
        assert_eq!(app.board.tasks[0].steps[2].worker, "cyber");
        assert!(app.board.tasks[0].steps[2].chat.is_none());

        gate.lock().unwrap().push("reviewer".into());
        gate.lock().unwrap().push("cyber".into());
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.list());
        assert_eq!(app.board.tasks[0].steps[2].report.as_deref(), Some("ok"));
        // The new step gets the whole task and the reports before it.
        position(&asked, "cyber", "Task: one");
        position(&asked, "cyber", "Report from general:\nok");
        position(&asked, "cyber", "Report from reviewer:\nVERDICT: APPROVE");
    }

    #[test]
    fn a_reviewer_sends_changes_to_the_previous_step_in_the_edited_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let reviews = Arc::new(AtomicUsize::new(0));
        let counter = reviews.clone();
        let (mut app, asked) = app(move |who, _| {
            Ok(match who {
                "reviewer" => {
                    if counter.fetch_add(1, Ordering::Relaxed) % 2 == 0 {
                        "needs work\nVERDICT: CHANGES"
                    } else {
                        "good\nVERDICT: APPROVE"
                    }
                }
                _ => "ok",
            }
            .to_string())
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", &["coder", "reviewer"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.list());

        let result = edit(&mut app, 1, &["general", "coder", "reviewer"], None);
        assert!(
            result.contains("Steps: added general; reordered coder (0 → 1), reviewer (1 → 2)."),
            "{result}"
        );
        assert!(result.contains("Task 1 is queued again at step 0 (general)."), "{result}");
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.list());
        // The reviewer's CHANGES go to coder, the nearest step before it, not general.
        position(&asked, "coder", "asked for changes (round 1 of 2):\nneeds work");
        let runs = |name: &str| {
            asked.lock().unwrap().iter().filter(|(who, _)| who == name).count()
        };
        assert_eq!((runs("general"), runs("coder"), runs("reviewer")), (1, 4, 4));
    }

    #[test]
    fn edit_task_switches_a_kept_steps_model_when_the_edit_names_one() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", &["general"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        let result = edit(&mut app, 1, &["general@opencode/deepseek-v4.1-flash"], None);
        assert!(result.contains("Steps: kept general@deepseek-v4.1-flash."), "{result}");
        let step = &app.board.tasks[0].steps[0];
        assert_eq!(step.worker, "general@deepseek-v4.1-flash");
        assert_eq!(step.model().unwrap().id, "deepseek-v4.1-flash");
        let chat = step.chat.as_ref().unwrap();
        assert_eq!((chat.provider, chat.model), (ProviderId::OpencodeGo, "deepseek-v4.1-flash"));
        assert_eq!(step.report.as_deref(), Some("ok"));

        // Editing back to the plain agent keeps that model, as an override.
        app.board.tasks[0].state = State::Done;
        let result = edit(&mut app, 1, &["general"], None);
        assert!(result.contains("Steps: kept general@deepseek-v4.1-flash."), "{result}");
        let step = &app.board.tasks[0].steps[0];
        assert_eq!(step.worker, "general@deepseek-v4.1-flash");
        assert_eq!(step.model().unwrap().id, "deepseek-v4.1-flash");
    }

    #[test]
    fn an_edited_task_round_trips_through_board_state() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", &["general", "coder"], None)]);
        app.board.tasks[0].steps[0].report = Some("found".into());
        app.board.tasks[0].steps[1].report = Some("wrote".into());
        app.board.tasks[0].state = State::Done;
        let result = edit(&mut app, 1, &["coder@deepseek-v4.1-flash", "general"], Some("general"));
        assert!(result.contains("Task 1 is queued again at step 1 (general)."), "{result}");
        assert!(result.contains("reordered coder@deepseek-v4.1-flash (1 → 0), general (0 → 1)"), "{result}");

        let encoded = serde_json::to_string(&app.board.to_state()).unwrap();
        let mut restored = Board::new(app.board.defs.clone(), app.board.home.clone());
        restored.ready = |_| true;
        restored.apply_state(serde_json::from_str(&encoded).unwrap());
        let task = &restored.tasks[0];
        assert_eq!(task.state, State::Queued);
        assert_eq!(task.current, 1);
        let workers: Vec<&str> = task.steps.iter().map(|step| step.worker.as_str()).collect();
        assert_eq!(workers, ["coder@deepseek-v4.1-flash", "general"]);
        assert_eq!(task.steps[0].report.as_deref(), Some("wrote"));
        assert_eq!(task.steps[1].report.as_deref(), Some("found"));
        assert_eq!(task.steps[0].model().unwrap().id, "deepseek-v4.1-flash");
        assert_eq!(restored.to_state().next_id, app.board.to_state().next_id);
    }

    #[test]
    fn edit_task_matches_duplicate_and_model_specific_steps_without_reuse() {
        let (mut app, _) = app(|who, message| {
            Ok(match who {
                "general" if message.contains("Report from general:") => "second",
                "general" => "first",
                _ => "ok",
            }
            .to_string())
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", &["general", "general"], None)]);
        run_until(&mut app, settled);
        let task = &app.board.tasks[0];
        assert_eq!(task.state, State::Done, "{}", app.board.list());
        let reports: Vec<Option<&str>> = task.steps.iter().map(|step| step.report.as_deref()).collect();
        assert_eq!(reports, [Some("first"), Some("second")]);

        // Dropping the second general keeps the first one and its report.
        let result = edit(&mut app, 1, &["general"], None);
        assert!(result.contains("Steps: removed general; kept general."), "{result}");
        let task = &app.board.tasks[0];
        assert_eq!(task.steps.len(), 1);
        assert_eq!(task.steps[0].report.as_deref(), Some("first"));

        // Adding a second one again gives it a fresh step; the old one is not reused twice.
        app.board.tasks[0].state = State::Done;
        let result = edit(&mut app, 1, &["general", "general"], None);
        assert!(result.contains("Steps: added general; kept general."), "{result}");
        assert!(result.contains("Task 1 is queued again at step 1 (general)."), "{result}");
        let task = &app.board.tasks[0];
        assert_eq!(task.steps[0].report.as_deref(), Some("first"));
        assert!(task.steps[0].chat.is_some());
        assert!(task.steps[1].report.is_none() && task.steps[1].chat.is_none());
    }

    #[test]
    fn edit_task_matches_steps_by_their_model() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(
            &mut app,
            &[("one", &["general@opencode/deepseek-v4.1-flash", "general@claude/claude-sonnet-5-6"], None)],
        );
        run_until(&mut app, settled);
        let task = &app.board.tasks[0];
        assert_eq!(task.state, State::Done, "{}", app.board.list());
        let models: Vec<&str> = task.steps.iter().map(|step| step.model().unwrap().id).collect();
        assert_eq!(models, ["deepseek-v4.1-flash", "claude-sonnet-5-6"]);

        // Swapping the models matches each by its model, not just by its agent.
        let result = edit(&mut app, 1, &["general@claude-sonnet-5-6", "general@deepseek-v4.1-flash"], None);
        assert!(
            result.contains("Steps: reordered general@claude-sonnet-5-6 (1 → 0), general@deepseek-v4.1-flash (0 → 1)."),
            "{result}"
        );
        let task = &app.board.tasks[0];
        let models: Vec<&str> = task.steps.iter().map(|step| step.model().unwrap().id).collect();
        assert_eq!(models, ["claude-sonnet-5-6", "deepseek-v4.1-flash"]);
        assert_eq!(task.steps[0].worker, "general@claude-sonnet-5-6");
        assert_eq!(task.steps[1].worker, "general@deepseek-v4.1-flash");

        // Leaving the model out keeps the one the step already had.
        app.board.tasks[0].state = State::Done;
        let result = edit(&mut app, 1, &["general", "general#2"], None);
        assert!(result.contains("kept general@claude-sonnet-5-6, general@deepseek-v4.1-flash"), "{result}");
        let task = &app.board.tasks[0];
        assert_eq!(task.steps[0].worker, "general@claude-sonnet-5-6");
        assert_eq!(task.steps[1].worker, "general@deepseek-v4.1-flash#2");
    }

    #[test]
    fn edit_task_replaces_a_queued_step_and_drops_its_stale_handoff() {
        let (mut app, _) = app(|who, _| {
            Ok(if who == "reviewer" { "good\nVERDICT: APPROVE" } else { "ok" }.to_string())
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", &["coder", "reviewer"], None)]);
        // The reviewer sent the task back to the coder, which is about to run.
        {
            let task = &mut app.board.tasks[0];
            task.state = State::Queued;
            task.current = 0;
            task.rounds = 1;
            task.urgent = true;
            task.steps[0].report = Some("ok".into());
            task.steps[1].report = Some("needs work\nVERDICT: CHANGES".into());
            task.outbox = Some("reviewer asked for changes (round 1 of 2):\nneeds work".into());
        }

        // Keeping the queued step keeps the note written for it.
        let result = edit(&mut app, 1, &["coder", "reviewer"], None);
        assert!(result.contains("Task 1 is queued at step 0 (coder)."), "{result}");
        assert!(app.board.tasks[0].outbox.is_some());

        // Removing it sends the task to another step without the old note.
        let result = edit(&mut app, 1, &["reviewer"], None);
        assert!(result.contains("Steps: removed coder; reordered reviewer (1 → 0)."), "{result}");
        assert!(result.contains("Task 1 is queued at step 0 (reviewer)."), "{result}");
        let task = &app.board.tasks[0];
        assert_eq!((task.state, task.current), (State::Queued, 0));
        assert!(task.outbox.is_none());
        assert_eq!(task.steps[0].report.as_deref(), Some("needs work\nVERDICT: CHANGES"));

        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.list());
    }

    #[test]
    fn edit_task_matches_a_plain_step_before_a_model_specific_one() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", &["general@opencode/deepseek-v4.1-flash", "general"], None)]);
        run_until(&mut app, settled);
        {
            let task = &mut app.board.tasks[0];
            task.state = State::Done;
            task.steps[0].report = Some("deep".into());
            task.steps[1].report = Some("claude".into());
        }
        let result = edit(&mut app, 1, &["general", "general@opencode/deepseek-v4.1-flash"], None);
        assert!(
            result.contains("Steps: reordered general (1 → 0), general@deepseek-v4.1-flash (0 → 1)."),
            "{result}"
        );
        let task = &app.board.tasks[0];
        assert_eq!(task.steps[0].worker, "general");
        assert_eq!(task.steps[0].model().unwrap().id, "claude-sonnet-5-6");
        assert_eq!(task.steps[0].report.as_deref(), Some("claude"));
        assert_eq!(task.steps[1].worker, "general@deepseek-v4.1-flash");
        assert_eq!(task.steps[1].model().unwrap().id, "deepseek-v4.1-flash");
        assert_eq!(task.steps[1].report.as_deref(), Some("deep"));

        // Dropping the model-specific step keeps the plain one, not the reverse.
        app.board.tasks[0].state = State::Done;
        let result = edit(&mut app, 1, &["general"], None);
        assert!(result.contains("Steps: removed general@deepseek-v4.1-flash; kept general."), "{result}");
        let task = &app.board.tasks[0];
        assert_eq!(task.steps.len(), 1);
        assert_eq!(task.steps[0].worker, "general");
        assert_eq!(task.steps[0].model().unwrap().id, "claude-sonnet-5-6");
        assert_eq!(task.steps[0].report.as_deref(), Some("claude"));
    }

    #[test]
    fn a_task_stays_while_another_has_yet_to_build_on_it() {
        let dir = crate::workspace::tests::repo("delete");
        let (mut app, asked) = app(|who, message| {
            Ok(match who {
                "coder" if message.contains("do first") => {
                    canonical_block("write_file", &json!({"path": "new.txt", "content": "from first"}))
                }
                "coder" if message.contains("do second") => {
                    canonical_block("bash", &json!({"command": "cat new.txt"}))
                }
                _ => "ok".to_string(),
            })
        });
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        create(&mut app, &[("first", &["coder"], None), ("second", &["coder"], Some("first"))]);
        // Hold the second one back until the first has ended.
        app.board.stop(2).unwrap();
        run_until(&mut app, settled);
        let refused = app.board.delete(&[1], &app.chat.cwd)();
        assert!(refused.contains("Task 1 not deleted: task 2 builds on it"), "{refused}");

        app.board.message(2, None, "go on").unwrap();
        run_until(&mut app, settled);
        position(&asked, "coder", "from first");

        // Once it has a branch of its own, the first can go. Its branch stays.
        let trees = dir.join("trees/project/feat");
        let done = app.board.delete(&[1], &app.chat.cwd)();
        assert_eq!(done, "Task 1 deleted. Branch feat/first is kept.");
        assert!(!trees.join("first").exists() && trees.join("second").exists());
        assert!(workspace::create(&app.cwd, &app.board.home, "again", Some("feat/first")).is_ok());

        // Uncommitted work keeps its worktree, and the result says where.
        let second = trees.join("second");
        std::fs::write(second.join("draft.txt"), "draft").unwrap();
        let kept = app.board.delete(&[2], &app.chat.cwd)();
        assert!(kept.contains(&second.display().to_string()) && kept.contains("uncommitted"), "{kept}");
        assert!(second.join("draft.txt").exists() && app.board.tasks.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_task_and_the_stopped_one_that_waits_for_it_go_together() {
        let (mut app, _) = app(|_, _| Ok("ok".to_string()));
        create(&mut app, &[("base", &["general"], None), ("top", &["general"], Some("base"))]);
        app.board.stop(1).unwrap();
        assert!(app.board.delete(&[1], &app.chat.cwd)().contains("task 2 builds on it"));
        app.board.stop(2).unwrap();
        let done = app.board.delete(&[1, 2], &app.chat.cwd)();
        assert_eq!(done, "Task 1 deleted.\nTask 2 deleted.");
    }

    fn gh_pr_create(number: u32) -> String {
        canonical_block(
            "bash",
            &json!({"command": format!("gh() {{ echo https://github.com/acme/dani/pull/{number}; }}; gh pr create --fill")}),
        )
    }

    #[test]
    fn pull_request_numbers_come_only_from_github_pr_urls() {
        assert_eq!(pr_number("https://github.com/acme/dani/pull/6"), Some(6));
        assert_eq!(
            pr_number("Creating pull request for feat/x into main in acme/dani\n\nhttps://github.com/acme/dani/pull/6\n"),
            Some(6)
        );
        assert_eq!(pr_number("github.com/acme/dani/pull/12/files"), Some(12));
        assert_eq!(pr_number("https://www.github.com/acme/dani/pull/7#discussion"), Some(7));
        assert_eq!(
            pr_number("old https://github.com/acme/dani/pull/2 then https://github.com/acme/dani/pull/9"),
            Some(9)
        );
        for text in [
            "fixed #6",
            "closes https://github.com/acme/dani/issues/6",
            "commit https://github.com/acme/dani/commit/6",
            "https://github.com/acme/dani/pull/not-a-number",
            "https://notgithub.com/acme/dani/pull/6",
            "https://github.com.evil/acme/dani/pull/6",
            "diff --git a/x.rs b/x.rs\n+#6",
        ] {
            assert_eq!(pr_number(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_task_keeps_the_pr_number_it_opened_through_later_steps() {
        let (mut app, _) = app(|who, message| {
            Ok(match who {
                "coder" if message.starts_with("Task:") => gh_pr_create(6),
                "coder" => "done".to_string(),
                "reviewer" => {
                    thread::sleep(Duration::from_millis(20));
                    "VERDICT: APPROVE".to_string()
                }
                _ => "ok".to_string(),
            })
        });
        create(&mut app, &[("one", PIPELINE, None)]);
        run_until(&mut app, |app| {
            let task = &app.board.tasks[0];
            task.state == State::Running && task.current == 1
        });
        assert_eq!(app.board.tasks[0].pr, Some(6));
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].pr, Some(6));
    }

    #[test]
    fn prose_and_issue_numbers_are_not_pr_numbers() {
        let (mut app, _) = app(|who, _| {
            Ok(if who == "coder" {
                "Fixes #6; see https://github.com/acme/dani/issues/6"
            } else {
                "VERDICT: APPROVE"
            }
            .to_string())
        });
        create(&mut app, &[("two", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].pr, None);
    }

    #[test]
    fn a_pr_url_in_the_prompt_is_not_a_pull_request() {
        let (mut app, _) = app(|who, _| {
            Ok(if who == "coder" { "no changes" } else { "VERDICT: APPROVE" }.to_string())
        });
        create(&mut app, &[("follow https://github.com/acme/dani/pull/5", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].pr, None);
    }

    #[test]
    fn a_pr_url_in_a_written_file_is_not_a_pull_request() {
        let dir = crate::workspace::tests::repo("prnotes");
        let (mut app, _) = app(|who, message| {
            Ok(match who {
                "coder" if message.starts_with("Task:") => canonical_block(
                    "write_file",
                    &json!({"path": "NOTES.md", "content": "https://github.com/acme/dani/pull/42\n"}),
                ),
                "coder" => "wrote notes".to_string(),
                "reviewer" => "VERDICT: APPROVE".to_string(),
                _ => "ok".to_string(),
            })
        });
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        create(&mut app, &[("notes", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].pr, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn arbitrary_tool_output_does_not_replace_an_opened_pr() {
        let (mut app, _) = app(|who, message| {
            Ok(match who {
                "coder" if message.starts_with("Task:") => gh_pr_create(6),
                "coder" if message.contains("pull/6") => {
                    canonical_block("bash", &json!({"command": "echo https://github.com/acme/dani/pull/5"}))
                }
                "coder" if message.contains("pull/5") => "done".to_string(),
                "coder" => "done".to_string(),
                "reviewer" => "VERDICT: APPROVE".to_string(),
                _ => "ok".to_string(),
            })
        });
        create(&mut app, &[("follow https://github.com/other/repo/pull/1", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].pr, Some(6));
    }

    #[test]
    fn later_steps_do_not_replace_an_opened_pr() {
        let (mut app, _) = app(|who, message| {
            Ok(match who {
                "coder" if message.starts_with("Task:") => gh_pr_create(6),
                "coder" => "Opened https://github.com/acme/dani/pull/6".to_string(),
                "reviewer" if message.starts_with("Task:") => {
                    canonical_block("bash", &json!({"command": "echo https://github.com/acme/dani/pull/42"}))
                }
                "reviewer" => "Saw https://github.com/acme/dani/pull/43\n\nVERDICT: APPROVE".to_string(),
                _ => "ok".to_string(),
            })
        });
        create(&mut app, &[("one", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].pr, Some(6));
    }

    #[test]
    fn a_step_report_with_a_pr_url_is_recorded() {
        let (mut app, _) = app(|who, _| {
            Ok(if who == "coder" {
                "Opened https://github.com/acme/dani/pull/8"
            } else {
                "VERDICT: APPROVE"
            }
            .to_string())
        });
        create(&mut app, &[("report", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].pr, Some(8));
    }

    #[test]
    fn ordinary_tool_urls_and_view_commands_are_not_pr_creation() {
        let (mut app, _) = app(|who, message| {
            Ok(if who == "coder" {
                if message.starts_with("Task:") {
                    canonical_block(
                        "bash",
                        &json!({"command": "echo gh pr create https://github.com/acme/dani/pull/9"}),
                    )
                } else {
                    "echoed".to_string()
                }
            } else {
                "VERDICT: APPROVE".to_string()
            })
        });
        create(&mut app, &[("quiet", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].pr, None);
    }

    /// Three tasks: one done, one being reviewed, one the coder works on.
    pub fn busy_board(provider: ProviderId) -> App {
        let (mut app, _) = app(|who, message| {
            if message.contains("do Two") && who == "reviewer" || message.contains("do Three") {
                thread::sleep(Duration::from_secs(5));
            }
            Ok(match who {
                "coder" => "Fixed the parser and ran its tests.",
                "reviewer" => "All good.\n\nVERDICT: APPROVE",
                _ => "Task one is finished.",
            }
            .to_string())
        });
        app.provider = provider;
        create(&mut app, &[("One", PIPELINE, None), ("Two", PIPELINE, None), ("Three", PIPELINE, None), ("Four", PIPELINE, Some("Three"))]);
        run_until(&mut app, |app| {
            let running = |id: usize, step: usize| {
                let task = app.board.task(id).unwrap();
                task.state == State::Running && task.current == step
            };
            app.board.task(1).unwrap().state == State::Done
                && running(2, 1)
                && running(3, 0)
                && !app.awaiting()
        });
        app
    }

    #[test]
    fn finished_antigravity_steps_drop_their_processes_but_keep_messages() {
        let (mut app, _) = app(|_, _| Ok("done".to_string()));
        app.provider = ProviderId::Antigravity;
        app.model = catalog::default_model(ProviderId::Antigravity).id;
        let saw_session: Arc<Mutex<bool>> = Default::default();
        let seen = saw_session.clone();
        let inner = app.backend.clone();
        app.backend = Arc::new(move |request, tx, cancel| {
            if request.provider == ProviderId::Antigravity && request.antigravity.is_some() {
                *seen.lock().unwrap() = true;
            }
            inner(request, tx, cancel)
        });
        create(&mut app, &[("one", &["general", "general#2"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert!(*saw_session.lock().unwrap());
        for step in &app.board.tasks[0].steps {
            let chat = step.chat.as_ref().expect("step chat kept for its report");
            assert!(!chat.messages.is_empty(), "transcript lost");
            assert!(chat.agy_session.is_none(), "idle agy process kept for {}", step.worker);
        }
    }

    #[test]
    fn board_state_round_trips_reports_and_numbering() {
        let dir = std::env::temp_dir().join(format!("dani-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (defs, _) = crate::agents::load(&dir, ProviderId::Claude);
        let defs_for_restore = defs.clone();
        let mut board = Board::new(defs, dir.join("trees"));
        board.ready = |_| true;
        let mut main = Conversation::new(
            ProviderId::Claude,
            crate::catalog::default_model(ProviderId::Claude).id,
            "medium",
        );
        main.cwd = dir.clone();
        main.path = crate::display_path(&dir);
        let result = board.handle(
            &ToolCall::CreateTasks {
                tasks: vec![
                    TaskSpec {
                        title: "one".into(),
                        prompt: "do one".into(),
                        steps: vec!["coder".into(), "reviewer".into()],
                        after: None,
                    },
                    TaskSpec {
                        title: "two".into(),
                        prompt: "do two".into(),
                        steps: vec!["general".into()],
                        after: None,
                    },
                ],
            },
            &main,
        );
        assert!(result.starts_with("Started"), "{result}");
        board.tasks[0].state = State::Done;
        board.tasks[0].pr = Some(14);
        board.tasks[0].steps[0].report = Some("wrote it".into());
        board.tasks[0].steps[1].report = Some("looks good\nVERDICT: APPROVE".into());
        board.tasks[0].ended = Some(Instant::now());
        board.tasks[1].state = State::Running;

        let encoded = serde_json::to_string(&board.to_state()).unwrap();
        let decoded: BoardState = serde_json::from_str(&encoded).unwrap();
        let mut restored = Board::new(defs_for_restore, dir.join("trees"));
        restored.ready = |_| true;
        restored.apply_state(decoded);
        assert_eq!(restored.tasks.len(), 2);
        assert_eq!((restored.tasks[0].id, restored.tasks[0].state), (1, State::Done));
        assert_eq!(restored.tasks[0].pr, Some(14));
        assert_eq!(restored.tasks[0].steps[0].worker, "coder");
        assert_eq!(restored.tasks[0].steps[0].report.as_deref(), Some("wrote it"));
        assert_eq!(
            restored.tasks[0].steps[1].report.as_deref(),
            Some("looks good\nVERDICT: APPROVE")
        );
        assert_eq!(restored.tasks[1].state, State::Running);
        assert_eq!(restored.to_state().next_id, 3);

        restored.mark_interrupted();
        assert_eq!(restored.tasks[1].state, State::Stopped);
        assert!(restored.tasks[1].note.contains("stopped"));

        // Numbering keeps rising after a reload.
        let result = restored.handle(
            &ToolCall::CreateTasks {
                tasks: vec![TaskSpec {
                    title: "three".into(),
                    prompt: "do three".into(),
                    steps: vec!["general".into()],
                    after: None,
                }],
            },
            &main,
        );
        assert!(result.starts_with("Started"), "{result}");
        assert_eq!(restored.tasks.last().unwrap().id, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sends tool calls in the provider's own format: native events for
    /// OpenCode Go, canonical blocks in the text for the CLI providers.
    fn send_calls(
        tx: &std::sync::mpsc::Sender<LlmEvent>,
        provider: ProviderId,
        calls: &[(&str, serde_json::Value)],
    ) {
        if provider == ProviderId::OpencodeGo {
            for (name, args) in calls {
                let _ = tx.send(LlmEvent::ToolCall {
                    name: (*name).to_string(),
                    arguments: args.to_string(),
                });
            }
        } else {
            let blocks: Vec<String> =
                calls.iter().map(|(name, args)| canonical_block(name, args)).collect();
            let _ = tx.send(LlmEvent::Delta(blocks.join("\n")));
        }
    }

    /// Whether every call the assistant made is answered by its tool result
    /// before the next turn.
    fn calls_have_results(turns: &[crate::llm::ChatTurn]) -> bool {
        let mut open: Vec<String> = Vec::new();
        for turn in turns {
            if let Some(id) = &turn.tool_call_id {
                let Some(at) = open.iter().position(|call| call == id) else {
                    return false;
                };
                open.remove(at);
                continue;
            }
            if !open.is_empty() {
                return false;
            }
            if turn.role == crate::llm::TurnRole::Assistant
                && let Some(native) = &turn.native
            {
                open.extend(native.calls.iter().map(|call| call.id.clone()));
            }
        }
        open.is_empty()
    }

    fn tool_results(turns: &[crate::llm::ChatTurn]) -> Vec<String> {
        turns
            .iter()
            .filter(|turn| turn.tool_call_id.is_some())
            .map(|turn| turn.text.clone())
            .collect()
    }

    /// True while `pid` is still running rather than gone or a zombie.
    fn process_alive(pid: i32) -> bool {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some(end) = stat.rfind(')') else {
            return false;
        };
        !matches!(stat[end + 1..].split_whitespace().next(), Some("Z" | "X"))
    }

    /// Waits for the next agent request whose last turn holds `needle`.
    fn next_agent_request(
        requests: &Arc<Mutex<Vec<ChatRequest>>>,
        needle: &str,
    ) -> Option<ChatRequest> {
        requests.lock().unwrap().iter().rev().find_map(|request| {
            (request.tools.is_some()
                && request.messages.last().is_some_and(|turn| turn.text.contains(needle)))
            .then(|| request.clone())
        })
    }

    #[test]
    fn interrupt_stops_a_streaming_agent_and_continues_it_with_the_message() {
        use std::sync::atomic::{AtomicBool, Ordering};
        for provider in ProviderId::ALL {
            let requests: Arc<Mutex<Vec<ChatRequest>>> = Default::default();
            let (mut app, _) = app(|_, _| Ok("noted".to_string()));
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            let log = requests.clone();
            app.backend = Arc::new(move |request: ChatRequest, tx, cancel: Arc<AtomicBool>| {
                if request.tools.is_none() {
                    let _ = tx.send(LlmEvent::Delta("noted".to_string()));
                    let _ = tx.send(LlmEvent::Done);
                    return;
                }
                let asked = request
                    .messages
                    .last()
                    .is_some_and(|turn| turn.text.contains("new instructions"));
                log.lock().unwrap().push(request);
                if asked {
                    let _ = tx.send(LlmEvent::Delta("on it now".to_string()));
                    let _ = tx.send(LlmEvent::Done);
                    return;
                }
                let _ = tx.send(LlmEvent::Delta("half way".to_string()));
                // Keep the first stream open until the interrupt cancels it.
                for _ in 0..5000 {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                let _ = tx.send(LlmEvent::Done);
            });
            create(&mut app, &[("one", &["general"], None)]);
            run_until(&mut app, |app| {
                app.board.tasks[0].steps[0].chat.as_ref().is_some_and(|chat| {
                    chat.streaming
                        && chat.messages.last().is_some_and(|message| message.text.contains("half way"))
                })
            });
            let started = Instant::now();
            let result = app.board.handle(
                &ToolCall::MessageAgent {
                    task: 1,
                    agent: None,
                    message: "new instructions".into(),
                    interrupt: true,
                },
                &app.chat,
            );
            assert!(result.contains("Interrupted general on task 1"), "{provider:?}: {result}");
            assert!(result.contains("gets the message now"), "{provider:?}: {result}");
            // Interrupting neither ends nor advances the task.
            let task = &app.board.tasks[0];
            assert_eq!((task.state, task.current), (State::Running, 0), "{provider:?}");
            assert!(task.steps[0].report.is_none(), "{provider:?}");
            let chat = task.steps[0].chat.as_ref().unwrap();
            assert!(chat.failure.is_none(), "{provider:?}");
            assert_eq!(
                chat.messages
                    .iter()
                    .rev()
                    .find(|message| message.role == Role::User)
                    .map(|message| message.text.as_str()),
                Some("Message about this task:\nnew instructions"),
                "{provider:?}"
            );

            // The new request goes out at once, on a valid history.
            let mut next = None;
            for _ in 0..200 {
                if let Some(found) = next_agent_request(&requests, "new instructions") {
                    next = Some(found);
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let next = next.unwrap_or_else(|| panic!("{provider:?}: no request after the interrupt"));
            assert!(started.elapsed() < Duration::from_secs(2), "{provider:?}");
            assert_eq!(next.provider, provider);
            assert!(calls_have_results(&next.messages), "{provider:?}: {:#?}", next.messages);
            assert!(
                next.messages.iter().any(|turn| {
                    turn.role == crate::llm::TurnRole::Assistant
                        && turn.text.contains("half way")
                        && turn.text.contains("Interrupted.")
                }),
                "{provider:?}: partial work was not kept"
            );
            assert_eq!(next.messages.last().unwrap().text, "Message about this task:\nnew instructions");
            match provider {
                ProviderId::OpencodeGo => {
                    assert!(next.claude.is_none() && next.antigravity.is_none(), "{provider:?}");
                }
                ProviderId::Claude => {
                    let session = next.claude.as_ref().expect("claude session");
                    assert!(!session.resume && session.skip == 0, "{provider:?}");
                }
                ProviderId::Antigravity => {
                    let session = next.antigravity.as_ref().expect("antigravity session");
                    assert!(!session.resume && session.skip == 0, "{provider:?}");
                }
            }

            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Done, "{provider:?}");
            assert_eq!(app.board.tasks[0].steps[0].report.as_deref(), Some("on it now"), "{provider:?}");
        }
    }

    #[test]
    fn interrupt_keeps_queued_messages_in_order_before_the_new_one() {
        use std::sync::atomic::{AtomicBool, Ordering};
        for provider in ProviderId::ALL {
            let requests: Arc<Mutex<Vec<ChatRequest>>> = Default::default();
            let (mut app, _) = app(|_, _| Ok("noted".to_string()));
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            let log = requests.clone();
            app.backend = Arc::new(move |request: ChatRequest, tx, cancel: Arc<AtomicBool>| {
                if request.tools.is_none() {
                    let _ = tx.send(LlmEvent::Delta("noted".to_string()));
                    let _ = tx.send(LlmEvent::Done);
                    return;
                }
                let asked = request
                    .messages
                    .last()
                    .is_some_and(|turn| turn.text.contains("newer instructions"));
                log.lock().unwrap().push(request);
                if asked {
                    let _ = tx.send(LlmEvent::Delta("all done".to_string()));
                    let _ = tx.send(LlmEvent::Done);
                    return;
                }
                let _ = tx.send(LlmEvent::Delta("half way".to_string()));
                for _ in 0..5000 {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                let _ = tx.send(LlmEvent::Done);
            });
            create(&mut app, &[("one", &["general"], None)]);
            run_until(&mut app, |app| {
                app.board.tasks[0].steps[0].chat.as_ref().is_some_and(|chat| {
                    chat.streaming
                        && chat.messages.last().is_some_and(|message| message.text.contains("half way"))
                })
            });
            let queued = app.board.deliver(1, None, "older instructions", false).unwrap();
            assert!(queued.contains("when its current turn ends"), "{provider:?}: {queued}");
            assert_eq!(app.board.tasks[0].steps[0].inbox.len(), 1, "{provider:?}");

            let result = app.board.handle(
                &ToolCall::MessageAgent {
                    task: 1,
                    agent: None,
                    message: "newer instructions".into(),
                    interrupt: true,
                },
                &app.chat,
            );
            assert!(result.contains("Interrupted general on task 1"), "{provider:?}: {result}");
            assert!(app.board.tasks[0].steps[0].inbox.is_empty(), "{provider:?}");

            let mut next = None;
            for _ in 0..200 {
                if let Some(found) = next_agent_request(&requests, "newer instructions") {
                    next = Some(found);
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let next = next.unwrap_or_else(|| panic!("{provider:?}: no request after the interrupt"));
            assert!(calls_have_results(&next.messages), "{provider:?}: {:#?}", next.messages);
            let last = next.messages.last().expect("last turn");
            assert_eq!(last.role, crate::llm::TurnRole::User, "{provider:?}");
            assert_eq!(
                last.text,
                "Message about this task:\nolder instructions\n\nMessage about this task:\nnewer instructions",
                "{provider:?}"
            );

            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Done, "{provider:?}");
            assert_eq!(app.board.tasks[0].steps[0].report.as_deref(), Some("all done"), "{provider:?}");
            // The older message went with the interrupting one, not as a
            // later turn that would override it.
            let sent_by_agent = requests
                .lock()
                .unwrap()
                .iter()
                .filter(|request| request.tools.is_some())
                .count();
            assert_eq!(sent_by_agent, 2, "{provider:?}");
        }
    }

    #[test]
    fn interrupt_during_retry_backoff_does_not_make_two_user_turns() {
        for provider in ProviderId::ALL {
            let requests: Arc<Mutex<Vec<ChatRequest>>> = Default::default();
            let (mut app, _) = app(|_, _| Ok("noted".to_string()));
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            let log = requests.clone();
            app.backend = Arc::new(move |request: ChatRequest, tx, _| {
                if request.tools.is_none() {
                    let _ = tx.send(LlmEvent::Delta("noted".to_string()));
                    let _ = tx.send(LlmEvent::Done);
                    return;
                }
                let last = request.messages.last().map(|turn| turn.text.clone()).unwrap_or_default();
                log.lock().unwrap().push(request);
                if last.contains("new instructions") {
                    let _ = tx.send(LlmEvent::Delta("followed".to_string()));
                } else {
                    let _ = tx.send(LlmEvent::Error("429 Too Many Requests".to_string()));
                }
                let _ = tx.send(LlmEvent::Done);
            });
            create(&mut app, &[("one", &["general"], None)]);
            run_until(&mut app, |app| app.board.tasks[0].steps[0].retry_at.is_some());

            let result = app.board.handle(
                &ToolCall::MessageAgent {
                    task: 1,
                    agent: None,
                    message: "new instructions".into(),
                    interrupt: true,
                },
                &app.chat,
            );
            assert!(result.contains("Interrupted general on task 1"), "{provider:?}: {result}");
            let task = &app.board.tasks[0];
            assert_eq!((task.state, task.current), (State::Running, 0), "{provider:?}");
            assert!(task.steps[0].retry_at.is_none() && task.steps[0].retries == 0, "{provider:?}");
            let chat = task.steps[0].chat.as_ref().unwrap();
            assert!(chat.failure.is_none(), "{provider:?}");

            let mut next = None;
            for _ in 0..200 {
                if let Some(found) = next_agent_request(&requests, "new instructions") {
                    next = Some(found);
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let next = next.unwrap_or_else(|| panic!("{provider:?}: no request after the interrupt"));
            assert_eq!(next.messages.len(), 1, "{provider:?}: {:#?}", next.messages);
            assert_eq!(next.messages[0].role, crate::llm::TurnRole::User, "{provider:?}");
            assert_eq!(
                next.messages[0].text,
                "Task: one\n\ndo one\n\nMessage about this task:\nnew instructions",
                "{provider:?}"
            );
            let consecutive_users = next
                .messages
                .windows(2)
                .filter(|pair| {
                    pair[0].role == crate::llm::TurnRole::User
                        && pair[0].tool_call_id.is_none()
                        && pair[1].role == crate::llm::TurnRole::User
                        && pair[1].tool_call_id.is_none()
                })
                .count();
            assert_eq!(consecutive_users, 0, "{provider:?}: {:#?}", next.messages);

            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Done, "{provider:?}");
            assert_eq!(app.board.tasks[0].steps[0].report.as_deref(), Some("followed"), "{provider:?}");
        }
    }

    #[test]
    fn interrupt_stops_a_running_tool_and_its_children_then_continues() {
        for provider in ProviderId::ALL {
            let dir = std::env::temp_dir()
                .join(format!("dani-interrupt-tool-{}-{}", provider.slug(), std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let requests: Arc<Mutex<Vec<ChatRequest>>> = Default::default();
            let (mut app, _) = app(|_, _| Ok("noted".to_string()));
            app.cwd = dir.clone();
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            let log = requests.clone();
            app.backend = Arc::new(move |request: ChatRequest, tx, _| {
                if request.tools.is_none() {
                    let _ = tx.send(LlmEvent::Delta("noted".to_string()));
                    let _ = tx.send(LlmEvent::Done);
                    return;
                }
                let last = request.messages.last().map(|turn| turn.text.clone()).unwrap_or_default();
                log.lock().unwrap().push(request);
                if last.contains("new instructions") {
                    let _ = tx.send(LlmEvent::Delta("stopped and fixed".to_string()));
                } else {
                    send_calls(&tx, provider, &[
                        ("bash", json!({"command": "sleep 30 & echo $! > child.pid; wait"})),
                        ("read_file", json!({"path": "never-read"})),
                    ]);
                }
                let _ = tx.send(LlmEvent::Done);
            });
            create(&mut app, &[("one", &["general"], None)]);
            let pid_file = dir.join("child.pid");
            let mut pid = None;
            for _ in 0..2000 {
                turn(&mut app);
                let running = app.board.tasks[0].steps[0]
                    .chat
                    .as_ref()
                    .and_then(|chat| chat.running_tool.clone());
                if matches!(running, Some(ToolCall::Bash { .. })) {
                    pid = std::fs::read_to_string(&pid_file)
                        .ok()
                        .and_then(|text| text.trim().parse::<i32>().ok());
                    if pid.is_some() {
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(2));
            }
            let pid = pid.unwrap_or_else(|| panic!("{provider:?}: the bash command never started"));
            assert!(process_alive(pid), "{provider:?}: child {pid} is not running");

            let result = app.board.handle(
                &ToolCall::MessageAgent {
                    task: 1,
                    agent: None,
                    message: "new instructions".into(),
                    interrupt: true,
                },
                &app.chat,
            );
            assert!(result.contains("Interrupted general on task 1"), "{provider:?}: {result}");
            let task = &app.board.tasks[0];
            assert_eq!((task.state, task.current), (State::Running, 0), "{provider:?}");
            let chat = task.steps[0].chat.as_ref().unwrap();
            assert!(chat.running_tool.is_none() && chat.tool_rx.is_none(), "{provider:?}");
            assert!(chat.failure.is_none(), "{provider:?}");
            let results: Vec<&str> = chat
                .messages
                .iter()
                .filter(|message| message.role == Role::Tool)
                .map(|message| message.text.as_str())
                .collect();
            assert_eq!(results, ["Interrupted."], "{provider:?}");

            // The child process is stopped with the tool call.
            let mut stopped = false;
            for _ in 0..500 {
                if !process_alive(pid) {
                    stopped = true;
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert!(stopped, "{provider:?}: child {pid} is still running");

            let mut next = None;
            for _ in 0..200 {
                if let Some(found) = next_agent_request(&requests, "new instructions") {
                    next = Some(found);
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let next = next.unwrap_or_else(|| panic!("{provider:?}: no request after the interrupt"));
            assert_eq!(next.provider, provider);
            assert!(calls_have_results(&next.messages), "{provider:?}: {:#?}", next.messages);
            assert_eq!(
                tool_results(&next.messages),
                ["Tool result:\nInterrupted.", "Tool result:\nNot run, or its result was lost: the turn ended before this call was answered. Do not say it worked; check first."],
                "{provider:?}"
            );
            match provider {
                ProviderId::OpencodeGo => assert!(next.antigravity.is_none() && next.claude.is_none()),
                // A tool result is a new turn the existing session can take.
                ProviderId::Claude => assert!(next.claude.as_ref().is_some_and(|session| session.resume)),
                ProviderId::Antigravity => {
                    assert!(next.antigravity.as_ref().is_some_and(|session| session.resume))
                }
            }

            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Done, "{provider:?}");
            assert_eq!(
                app.board.tasks[0].steps[0].report.as_deref(),
                Some("stopped and fixed"),
                "{provider:?}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn interrupt_clears_an_agent_question_and_continues_with_the_message() {
        for provider in ProviderId::ALL {
            let requests: Arc<Mutex<Vec<ChatRequest>>> = Default::default();
            let (mut app, _) = app(|_, _| Ok("noted".to_string()));
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            let log = requests.clone();
            app.backend = Arc::new(move |request: ChatRequest, tx, _| {
                if request.tools.is_none() {
                    let _ = tx.send(LlmEvent::Delta("noted".to_string()));
                    let _ = tx.send(LlmEvent::Done);
                    return;
                }
                let last = request.messages.last().map(|turn| turn.text.clone()).unwrap_or_default();
                log.lock().unwrap().push(request);
                if last.contains("new instructions") {
                    let _ = tx.send(LlmEvent::Delta("moved on".to_string()));
                } else {
                    send_calls(&tx, provider, &[(
                        "ask_user",
                        json!({"questions": [
                            {"header": "Color", "question": "Which color?", "options": ["Red", "Blue"]},
                        ]}),
                    )]);
                }
                let _ = tx.send(LlmEvent::Done);
            });
            create(&mut app, &[("one", &["general"], None)]);
            run_until(&mut app, |app| app.board.tasks[0].needs_answer());
            let result = app.board.handle(
                &ToolCall::MessageAgent {
                    task: 1,
                    agent: None,
                    message: "new instructions".into(),
                    interrupt: true,
                },
                &app.chat,
            );
            assert!(result.contains("Interrupted general on task 1"), "{provider:?}: {result}");
            let task = &app.board.tasks[0];
            assert_eq!((task.state, task.current), (State::Running, 0), "{provider:?}");
            assert!(!task.needs_answer(), "{provider:?}");
            let chat = task.steps[0].chat.as_ref().unwrap();
            assert!(chat.question.is_none() && chat.failure.is_none(), "{provider:?}");
            assert_eq!(
                chat.messages
                    .iter()
                    .rev()
                    .find(|message| message.role == Role::User)
                    .map(|message| message.text.as_str()),
                Some("Message about this task:\nnew instructions"),
                "{provider:?}"
            );

            let mut next = None;
            for _ in 0..200 {
                if let Some(found) = next_agent_request(&requests, "new instructions") {
                    next = Some(found);
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let next = next.unwrap_or_else(|| panic!("{provider:?}: no request after the interrupt"));
            assert!(calls_have_results(&next.messages), "{provider:?}: {:#?}", next.messages);
            assert_eq!(tool_results(&next.messages), ["Tool result:\nInterrupted."], "{provider:?}");

            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Done, "{provider:?}");
            assert_eq!(app.board.tasks[0].steps[0].report.as_deref(), Some("moved on"), "{provider:?}");
        }
    }

    #[test]
    fn interrupt_clears_a_pending_approval_and_answers_queued_calls() {
        for provider in ProviderId::ALL {
            let requests: Arc<Mutex<Vec<ChatRequest>>> = Default::default();
            let (mut app, _) = app(|_, _| Ok("noted".to_string()));
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            // The second mode asks before writing on every provider.
            app.mode_index[provider.index()] = 1;
            let log = requests.clone();
            app.backend = Arc::new(move |request: ChatRequest, tx, _| {
                if request.tools.is_none() {
                    let _ = tx.send(LlmEvent::Delta("noted".to_string()));
                    let _ = tx.send(LlmEvent::Done);
                    return;
                }
                let last = request.messages.last().map(|turn| turn.text.clone()).unwrap_or_default();
                log.lock().unwrap().push(request);
                if last.contains("new instructions") {
                    let _ = tx.send(LlmEvent::Delta("moved on".to_string()));
                } else {
                    send_calls(&tx, provider, &[
                        ("write_file", json!({"path": "x", "content": "y"})),
                        ("read_file", json!({"path": "x"})),
                    ]);
                }
                let _ = tx.send(LlmEvent::Done);
            });
            create(&mut app, &[("one", &["general"], None)]);
            run_until(&mut app, |app| app.board.tasks[0].needs_approval());
            let result = app.board.handle(
                &ToolCall::MessageAgent {
                    task: 1,
                    agent: None,
                    message: "new instructions".into(),
                    interrupt: true,
                },
                &app.chat,
            );
            assert!(result.contains("Interrupted general on task 1"), "{provider:?}: {result}");
            let task = &app.board.tasks[0];
            assert_eq!((task.state, task.current), (State::Running, 0), "{provider:?}");
            assert!(!task.needs_approval(), "{provider:?}");
            let chat = task.steps[0].chat.as_ref().unwrap();
            assert!(chat.pending_tool.is_none() && !chat.deny_selected, "{provider:?}");
            assert!(chat.failure.is_none(), "{provider:?}");
            assert_eq!(
                chat.messages
                    .iter()
                    .rev()
                    .find(|message| message.role == Role::User)
                    .map(|message| message.text.as_str()),
                Some("Message about this task:\nnew instructions"),
                "{provider:?}"
            );

            let mut next = None;
            for _ in 0..200 {
                if let Some(found) = next_agent_request(&requests, "new instructions") {
                    next = Some(found);
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let next = next.unwrap_or_else(|| panic!("{provider:?}: no request after the interrupt"));
            assert!(calls_have_results(&next.messages), "{provider:?}: {:#?}", next.messages);
            assert_eq!(
                tool_results(&next.messages),
                ["Tool result:\nInterrupted.", "Tool result:\nNot run, or its result was lost: the turn ended before this call was answered. Do not say it worked; check first."],
                "{provider:?}"
            );

            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Done, "{provider:?}");
            assert_eq!(app.board.tasks[0].steps[0].report.as_deref(), Some("moved on"), "{provider:?}");
        }
    }

    #[test]
    fn interrupt_keeps_a_coding_agents_worktree_and_partial_work() {
        let dir = crate::workspace::tests::repo("interrupt");
        let requests: Arc<Mutex<Vec<ChatRequest>>> = Default::default();
        let (mut app, _) = app(|_, _| Ok("noted".to_string()));
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        let log = requests.clone();
        app.backend = Arc::new(move |request: ChatRequest, tx, _| {
            if request.tools.is_none() {
                let _ = tx.send(LlmEvent::Delta("noted".to_string()));
                let _ = tx.send(LlmEvent::Done);
                return;
            }
            let last = request.messages.last().map(|turn| turn.text.clone()).unwrap_or_default();
            log.lock().unwrap().push(request);
            if last.contains("new instructions") {
                let _ = tx.send(LlmEvent::Delta("done".to_string()));
            } else {
                // Write partial work, then wait in a long command.
                let _ = tx.send(LlmEvent::Delta([
                    canonical_block("write_file", &json!({"path": "partial.txt", "content": "kept"})),
                    canonical_block("bash", &json!({"command": "sleep 30"})),
                ].join("\n")));
            }
            let _ = tx.send(LlmEvent::Done);
        });
        create(&mut app, &[("one", &["coder"], None)]);
        let worktree = dir.join("trees/project/feat/one");
        for _ in 0..2000 {
            turn(&mut app);
            let running = app.board.tasks[0].steps[0]
                .chat
                .as_ref()
                .and_then(|chat| chat.running_tool.clone());
            if matches!(running, Some(ToolCall::Bash { .. }))
                && worktree.join("partial.txt").is_file()
            {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(std::fs::read_to_string(worktree.join("partial.txt")).unwrap(), "kept");

        let result = app.board.handle(
            &ToolCall::MessageAgent {
                task: 1,
                agent: None,
                message: "new instructions".into(),
                interrupt: true,
            },
            &app.chat,
        );
        assert!(result.contains("Interrupted coder on task 1"), "{result}");
        // Same task and step, with the worktree and its partial work intact.
        let task = &app.board.tasks[0];
        assert_eq!((task.state, task.current), (State::Running, 0));
        assert!(task.workspace.is_some());
        assert_eq!(std::fs::read_to_string(worktree.join("partial.txt")).unwrap(), "kept");

        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.list());
        assert_eq!(std::fs::read_to_string(worktree.join("partial.txt")).unwrap(), "kept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupt_on_a_non_working_agent_delivers_as_before() {
        let (mut app, asked) = app(|who, message| {
            if who == "coder" && message.contains("do one") {
                thread::sleep(Duration::from_millis(40));
            }
            approving(who, message)
        });
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        create(&mut app, &[("one", PIPELINE, None), ("queued", &["coder#2"], Some("one"))]);
        for _ in 0..200 {
            turn(&mut app);
            if app.board.tasks[0].state == State::Running && app.board.tasks[0].current == 0 {
                break;
            }
        }
        // The reviewer has not started, and the dependent task still waits.
        let later = app.board.deliver(1, Some("reviewer"), "note-a", true).unwrap();
        assert!(later.contains("when it starts"), "{later}");
        assert_eq!(app.board.tasks[0].steps[1].inbox.len(), 1);
        let queued = app.board.deliver(2, None, "note-b", true).unwrap();
        assert!(queued.contains("when it starts on task 2"), "{queued}");
        assert_eq!(app.board.tasks[1].steps[0].inbox.len(), 1);

        run_until(&mut app, |app| {
            app.board.tasks[0].state == State::Done && app.board.tasks[1].state == State::Done
        });
        // A task that has ended starts again, interrupt or not.
        let ended = app.board.deliver(1, Some("coder"), "again", true).unwrap();
        assert!(ended.contains("back with coder"), "{ended}");
        assert_eq!(app.board.tasks[0].state, State::Queued);
        run_until(&mut app, settled);
        position(&asked, "reviewer", "note-a");
        position(&asked, "coder#2", "note-b");
        position(&asked, "coder", "again");
    }

    #[test]
    fn interrupt_while_a_working_agent_commits_waits_for_the_turn_like_before() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        create(&mut app, &[("one", &["general"], None)]);
        let (_tx, rx) = std::sync::mpsc::channel::<Changes>();
        let task = &mut app.board.tasks[0];
        task.state = State::Running;
        task.phase = Phase::Settling(rx);
        let result = app.board.deliver(1, None, "note", true).unwrap();
        assert!(result.contains("gets the message when its current turn ends"), "{result}");
        assert_eq!(app.board.tasks[0].state, State::Running);
        assert_eq!(app.board.tasks[0].steps[0].inbox, ["Message about this task:\nnote"]);
    }

    fn gh_calls(app: &mut App, state: &str) -> Arc<Mutex<Vec<(PathBuf, Vec<String>)>>> {
        let calls: Arc<Mutex<Vec<(PathBuf, Vec<String>)>>> = Default::default();
        let log = calls.clone();
        let state = state.to_string();
        app.board.gh = Arc::new(move |dir, args| {
            log.lock()
                .unwrap()
                .push((dir.to_path_buf(), args.iter().map(|arg| arg.to_string()).collect()));
            if args.contains(&"view") {
                Ok(format!("{{\"state\":\"{state}\"}}"))
            } else {
                Ok(String::new())
            }
        });
        calls
    }

    fn pr_pipeline(verdict: &'static str) -> impl Fn(&str, &str) -> Result<String, String> {
        move |who, message| {
            Ok(match who {
                "coder" if message.starts_with("Task:") => gh_pr_create(7),
                "coder" => "done".to_string(),
                "reviewer" => verdict.to_string(),
                _ => "ok".to_string(),
            })
        }
    }

    fn notices_text(app: &App) -> String {
        app.messages.iter().map(|message| message.text.as_str()).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn task_models_default_per_role_and_explicit_models_win() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        app.board.settings = TaskSettings {
            default_general: Some("opencode-go/glm-5.4".into()),
            default_coder: Some("antigravity/gemini-helium".into()),
            default_reviewer: Some("claude/claude-haiku-5-5".into()),
            ..TaskSettings::default()
        };
        let started = create(
            &mut app,
            &[
                ("all", &["general", "coder", "reviewer"], None),
                ("explicit", &["coder@claude/claude-opus-5-6", "reviewer"], None),
            ],
        );
        assert!(started.starts_with("Started"), "{started}");
        let model = |app: &App, task: usize, step: usize| {
            app.board.tasks[task].steps[step].model().map(|model| (model.provider, model.id))
        };
        assert_eq!(model(&app, 0, 0), Some((ProviderId::OpencodeGo, "glm-5.4")));
        assert_eq!(model(&app, 0, 1), Some((ProviderId::Antigravity, "gemini-helium")));
        assert_eq!(model(&app, 0, 2), Some((ProviderId::Claude, "claude-haiku-5-5")));
        // An explicit @model still wins over the configured default.
        assert_eq!(model(&app, 1, 0), Some((ProviderId::Claude, "claude-opus-5-6")));
        assert_eq!(model(&app, 1, 1), Some((ProviderId::Claude, "claude-haiku-5-5")));

        // Unset and invalid entries fall back to the provider default.
        app.board.settings = TaskSettings {
            default_coder: Some("nope/none".into()),
            ..TaskSettings::default()
        };
        let started = create(&mut app, &[("fallback", &["general", "coder", "reviewer"], None)]);
        assert!(started.starts_with("Started"), "{started}");
        let default = catalog::agent_default_model(ProviderId::Claude).unwrap().id;
        for step in 0..3 {
            assert_eq!(app.board.tasks[2].steps[step].model().unwrap().id, default);
        }
    }

    #[test]
    fn reviewer_approval_squash_merges_the_pr_when_enabled() {
        let (mut app, _) = app(pr_pipeline("VERDICT: APPROVE"));
        app.board.settings = TaskSettings { auto_squash_merge: true, ..TaskSettings::default() };
        let calls = gh_calls(&mut app, "MERGED");
        create(&mut app, &[("one", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].pr, Some(7));
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].1, ["pr", "merge", "7", "--squash"], "{calls:?}");
        drop(calls);
        assert!(notices_text(&app).contains("PR #7 merged with squash"), "{}", notices_text(&app));
    }

    #[test]
    fn auto_merge_stays_off_when_disabled_or_changes_are_requested() {
        // Off by default: no gh call at all.
        let (mut off_app, _) = app(pr_pipeline("VERDICT: APPROVE"));
        let calls = gh_calls(&mut off_app, "MERGED");
        create(&mut off_app, &[("one", PIPELINE, None)]);
        run_until(&mut off_app, settled);
        assert_eq!(off_app.board.tasks[0].state, State::Done);
        assert!(calls.lock().unwrap().is_empty());

        // CHANGES never merges, even with the toggle on.
        let (mut changes_app, _) = app(pr_pipeline("needs work\nVERDICT: CHANGES"));
        changes_app.board.settings =
            TaskSettings { auto_squash_merge: true, ..TaskSettings::default() };
        let calls = gh_calls(&mut changes_app, "OPEN");
        create(&mut changes_app, &[("one", PIPELINE, None)]);
        run_until(&mut changes_app, settled);
        assert_eq!(changes_app.board.tasks[0].state, State::NeedsYou);
        assert!(calls.lock().unwrap().is_empty(), "{:?}", calls.lock().unwrap());
    }

    #[test]
    fn an_approved_pr_left_unmerged_by_the_setting_is_logged() {
        let dir = std::env::temp_dir().join(format!("dani-merge-off-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (mut app, _) = app(pr_pipeline("VERDICT: APPROVE"));
        app.board.log = crate::runlog::RunLog::runner(&dir);
        let calls = gh_calls(&mut app, "MERGED");
        create(&mut app, &[("one", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert!(calls.lock().unwrap().is_empty());
        let log = std::fs::read_to_string(dir.join(crate::runlog::LOG_FILE)).unwrap();
        let skipped: Vec<_> =
            log.lines().filter(|line| line.contains(" auto_merge_skipped ")).collect();
        assert_eq!(skipped.len(), 1, "{log}");
        assert!(skipped[0].contains("pr=7 reason=\"auto_squash_merge is off\""), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_merge_needs_a_reviewer_approval() {
        let (mut app, _) = app(|who, message| {
            Ok(match who {
                "general" if message.starts_with("Task:") => gh_pr_create(7),
                "general" => "done".to_string(),
                _ => "ok".to_string(),
            })
        });
        app.board.settings = TaskSettings { auto_squash_merge: true, ..TaskSettings::default() };
        let calls = gh_calls(&mut app, "MERGED");
        create(&mut app, &[("one", &["general"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].pr, Some(7));
        assert!(calls.lock().unwrap().is_empty(), "{:?}", calls.lock().unwrap());
    }

    #[test]
    fn already_merged_and_unmergeable_prs_are_reported_without_losing_the_task() {
        // A merge that fails because the PR is already merged is not an error.
        let (mut already_app, _) = app(pr_pipeline("VERDICT: APPROVE"));
        already_app.board.settings =
            TaskSettings { auto_squash_merge: true, ..TaskSettings::default() };
        let calls: Arc<Mutex<Vec<Vec<String>>>> = Default::default();
        let log = calls.clone();
        already_app.board.gh = Arc::new(move |_, args| {
            log.lock().unwrap().push(args.iter().map(|arg| arg.to_string()).collect());
            if args.contains(&"merge") {
                Err("Pull request #7 is already merged".to_string())
            } else {
                Ok("{\"state\":\"MERGED\"}".to_string())
            }
        });
        create(&mut already_app, &[("one", PIPELINE, None)]);
        run_until(&mut already_app, settled);
        assert_eq!(already_app.board.tasks[0].state, State::Done);
        assert_eq!(already_app.board.tasks[0].pr, Some(7));
        assert!(
            notices_text(&already_app).contains("PR #7 was already merged"),
            "{}",
            notices_text(&already_app)
        );

        // A PR that cannot be merged keeps the task and says why.
        let (mut failed_app, _) = app(pr_pipeline("VERDICT: APPROVE"));
        failed_app.board.settings =
            TaskSettings { auto_squash_merge: true, ..TaskSettings::default() };
        failed_app.board.gh = Arc::new(|_, args| {
            if args.contains(&"merge") {
                Err("Pull request is not mergeable: checks failed".to_string())
            } else {
                Ok("{\"state\":\"OPEN\"}".to_string())
            }
        });
        create(&mut failed_app, &[("one", PIPELINE, None)]);
        run_until(&mut failed_app, settled);
        assert_eq!(failed_app.board.tasks[0].state, State::Done);
        let text = notices_text(&failed_app);
        assert!(text.contains("could not squash-merge PR #7"), "{text}");
        assert!(text.contains("not mergeable"), "{text}");
    }

    #[test]
    fn merged_prs_clean_their_worktree_only_when_enabled() {
        for (merge, clean, merged_state, should_clean) in [
            (true, true, "MERGED", true),
            (true, false, "MERGED", false),
            (false, true, "MERGED", true),
            (false, true, "OPEN", false),
            (false, false, "MERGED", false),
        ] {
            let name = format!("clean-{merge}-{clean}-{merged_state}");
            let dir = crate::workspace::tests::repo(&name);
            let (mut app, _) = app(pr_pipeline("VERDICT: APPROVE"));
            app.cwd = dir.join("project");
            app.board.home = dir.join("trees");
            app.board.settings = TaskSettings {
                auto_squash_merge: merge,
                auto_clean_worktree: clean,
                ..TaskSettings::default()
            };
            let calls = gh_calls(&mut app, merged_state);
            create(&mut app, &[("one", PIPELINE, None)]);
            run_until(&mut app, settled);
            assert_eq!(app.board.tasks[0].state, State::Done, "{name}");
            let space = app.board.tasks[0].workspace.clone().expect("worktree");
            assert_eq!(space.root.exists(), !should_clean, "{name}: {}", space.root.display());
            let calls = calls.lock().unwrap();
            let merged = calls.iter().any(|(_, args)| args.iter().any(|arg| arg == "merge"));
            assert_eq!(merged, merge, "{name}: {calls:?}");
            if !merge && clean && merged_state == "MERGED" {
                assert!(calls.iter().any(|(_, args)| args.iter().any(|arg| arg == "view")), "{name}: {calls:?}");
            }
            drop(calls);
            // The branch is always kept, worktree or not.
            assert!(
                crate::workspace::create(
                    &app.cwd,
                    &dir.join("check-trees"),
                    "again",
                    Some(&space.branch)
                )
                .is_ok(),
                "{name}: branch {} was lost",
                space.branch
            );
            if should_clean {
                let text = notices_text(&app);
                assert!(text.contains("worktree in") && text.contains("removed"), "{name}: {text}");
                assert!(text.contains(&format!("Branch {} is kept", space.branch)), "{name}: {text}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn stopping_a_task_with_a_merged_pr_also_cleans_its_worktree() {
        let dir = crate::workspace::tests::repo("clean-stop");
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        app.board.settings = TaskSettings { auto_clean_worktree: true, ..TaskSettings::default() };
        let calls = gh_calls(&mut app, "MERGED");
        create(&mut app, &[("one", &["coder"], None)]);
        run_until(&mut app, |app| app.board.tasks[0].workspace.is_some());
        app.board.tasks[0].pr = Some(9);
        app.board.stop(1).unwrap();
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Stopped);
        let space = app.board.tasks[0].workspace.clone().unwrap();
        assert!(!space.root.exists(), "{}", space.root.display());
        let calls = calls.lock().unwrap();
        assert!(calls.iter().any(|(_, args)| args.iter().any(|arg| arg == "view")), "{calls:?}");
        assert!(!calls.iter().any(|(_, args)| args.iter().any(|arg| arg == "merge")), "{calls:?}");
        drop(calls);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resuming_a_cleaned_task_rebuilds_its_worktree_and_blocks_while_cleaning() {
        let dir = crate::workspace::tests::repo("clean-resume");
        let (mut app, _) = app(pr_pipeline("VERDICT: APPROVE"));
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        app.board.set_settings(TaskSettings {
            auto_squash_merge: true,
            auto_clean_worktree: true,
            ..TaskSettings::default()
        });
        let calls = gh_calls(&mut app, "MERGED");
        create(&mut app, &[("one", PIPELINE, None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        let old = app.board.tasks[0].workspace.clone().unwrap();
        assert!(!old.root.exists(), "{}", old.root.display());
        assert!(crate::workspace::branch_exists(&app.cwd, &old.branch));

        // Resuming while the cleanup job is still in flight is refused.
        let (tx, rx) = channel();
        app.board.auto_jobs.push(AutoJob::Clean { task: 1, rx });
        let refused = app.board.message(1, None, "one more thing").unwrap_err();
        assert!(refused.contains("worktree cleaned up"), "{refused}");
        drop(tx);
        app.board.auto_jobs.clear();

        // Once the worktree is gone, the resume rebuilds it on the kept branch.
        let started = app.board.message(1, None, "one more thing").unwrap();
        assert!(started.contains("back with"), "{started}");
        run_until(&mut app, |app| {
            app.board.tasks[0]
                .workspace
                .as_ref()
                .is_some_and(|space| space.root.exists() && space.root != old.root)
        });
        let space = app.board.tasks[0].workspace.clone().unwrap();
        assert!(space.root.exists(), "{}", space.root.display());
        assert!(space.branch != old.branch, "{} == {}", space.branch, old.branch);
        assert!(crate::workspace::branch_exists(&app.cwd, &space.branch));
        let chat_cwd = app.board.tasks[0].steps[0].chat.as_ref().unwrap().cwd.clone();
        assert!(chat_cwd.starts_with(&space.root), "{}", chat_cwd.display());

        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        assert_eq!(app.board.tasks[0].changes.problem, None);
        assert!(!notices_text(&app).contains("not committed"), "{}", notices_text(&app));
        let calls = calls.lock().unwrap();
        assert!(calls.iter().any(|(_, args)| args.iter().any(|arg| arg == "merge")), "{calls:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_open_pr_merged_later_is_cleaned_up_by_the_periodic_check() {
        let dir = crate::workspace::tests::repo("clean-later");
        let (mut app, _) = app(pr_pipeline("VERDICT: APPROVE"));
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        app.board
            .set_settings(TaskSettings { auto_clean_worktree: true, ..TaskSettings::default() });
        app.board.check_interval = Duration::from_millis(1);
        let merged = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let calls: Arc<Mutex<Vec<Vec<String>>>> = Default::default();
        let (log, flag) = (calls.clone(), merged.clone());
        app.board.gh = Arc::new(move |_, args| {
            log.lock().unwrap().push(args.iter().map(|arg| arg.to_string()).collect());
            if args.contains(&"view") {
                let state = if flag.load(std::sync::atomic::Ordering::Relaxed) {
                    "MERGED"
                } else {
                    "OPEN"
                };
                Ok(format!("{{\"state\":\"{state}\"}}"))
            } else {
                Ok(String::new())
            }
        });
        create(&mut app, &[("one", PIPELINE, None)]);
        run_until(&mut app, |app| {
            app.board.tasks[0].state == State::Done
                && calls
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|args| args.iter().any(|arg| arg == "view"))
        });
        let space = app.board.tasks[0].workspace.clone().unwrap();
        assert!(space.root.exists());
        assert!(!calls.lock().unwrap().iter().any(|args| args.iter().any(|arg| arg == "merge")));

        merged.store(true, std::sync::atomic::Ordering::Relaxed);
        run_until(&mut app, |app| {
            !app.board.tasks[0].workspace.as_ref().unwrap().root.exists()
                && app.board.notices.is_empty()
                && !app.board.jobs_pending()
        });
        assert!(!space.root.exists(), "{}", space.root.display());
        assert!(crate::workspace::branch_exists(&app.cwd, &space.branch));
        let text = notices_text(&app);
        assert!(text.contains("worktree in") && text.contains("removed"), "{text}");
        let views = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|args| args.iter().any(|arg| arg == "view"))
            .count();
        assert!(views >= 2, "expected retries, got {views}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failing_merge_check_is_reported_only_once() {
        let dir = crate::workspace::tests::repo("clean-error");
        let (mut app, _) = app(pr_pipeline("VERDICT: APPROVE"));
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        app.board
            .set_settings(TaskSettings { auto_clean_worktree: true, ..TaskSettings::default() });
        app.board.check_interval = Duration::from_millis(1);
        let calls: Arc<Mutex<Vec<Vec<String>>>> = Default::default();
        let log = calls.clone();
        app.board.gh = Arc::new(move |_, args| {
            log.lock().unwrap().push(args.iter().map(|arg| arg.to_string()).collect());
            if args.contains(&"view") {
                Err("gh offline".to_string())
            } else {
                Ok(String::new())
            }
        });
        create(&mut app, &[("one", PIPELINE, None)]);
        let mut turns = 0;
        while turns < 2000 && (app.board.active() > 0 || calls.lock().unwrap().len() < 3) {
            turn(&mut app);
            turns += 1;
        }
        for _ in 0..50 {
            turn(&mut app);
        }
        let views = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|args| args.iter().any(|arg| arg == "view"))
            .count();
        assert!(views >= 2, "expected retries, got {views}");
        let text = notices_text(&app);
        assert_eq!(
            text.matches("could not check whether PR #7 is merged").count(),
            1,
            "{text}"
        );
        assert!(app.board.tasks[0].workspace.as_ref().unwrap().root.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn chat_state_round_trips_sandbox_prompt_and_consent() {
        let dir = std::env::temp_dir().join(format!("dani-chat-sandbox-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (defs, _) = crate::agents::load(&dir, ProviderId::Claude);
        let def = defs.iter().find(|def| def.name == "cyber").expect("cyber agent");
        let mut chat = Conversation::new(
            ProviderId::Claude,
            crate::catalog::default_model(ProviderId::Claude).id,
            "medium",
        );
        chat.agent = Some(crate::agents::AgentRole {
            name: "cyber".into(),
            prompt: def.prompt.clone(),
            tools: def.tools.clone(),
            profile: def.profile.clone(),
            sandbox: def.sandbox,
            permission: def.permission,
        });
        chat.sandbox_prompt = Some(crate::tools::ToolCall::Bash { command: "echo hi".into() });
        chat.sandbox_consent = crate::sandbox::Consent::Stopped;
        let nonce = "ab".repeat(crate::untrusted::NONCE_BYTES);
        chat.messages.push(ChatMessage {
            role: Role::Tool,
            text: "target output".into(),
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: None,
            by: None,
            untrusted_nonce: Some(nonce.clone()),
        });

        let state = ChatState::from_conversation(&chat);
        let encoded = serde_json::to_string(&state).unwrap();
        let decoded: ChatState = serde_json::from_str(&encoded).unwrap();
        let restored = decoded.into_conversation("cyber", def);
        assert_eq!(
            restored.sandbox_prompt.as_ref().map(|call| call.summary()),
            Some("bash: echo hi".to_string())
        );
        assert_eq!(restored.sandbox_consent, crate::sandbox::Consent::Stopped);
        assert!(restored.is_cyber_profile());
        assert_eq!(
            restored.messages.last().and_then(|message| message.untrusted_nonce.clone()),
            Some(nonce.clone())
        );
        let framed = crate::untrusted::frame(&nonce, "target output");
        assert!(
            restored
                .chat_history()
                .iter()
                .any(|turn| turn.text == format!("Tool result:\n{framed}")),
            "the framing nonce survives session round-trips"
        );

        // A session written before the sandbox and framing fields existed
        // still loads.
        let mut value = serde_json::to_value(&state).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("sandbox_prompt");
        object.remove("sandbox_consent");
        object["messages"][0].as_object_mut().unwrap().remove("untrusted_nonce");
        let old: ChatState = serde_json::from_value(value).unwrap();
        assert!(old.sandbox_prompt.is_none());
        assert_eq!(old.sandbox_consent, crate::sandbox::Consent::Unasked);
        assert!(old.messages[0].untrusted_nonce.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn working_tracks_running_and_progressing_queued_tasks() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        assert!(!app.board.working());
        create(
            &mut app,
            &[("one", &["general"], None), ("two", &["general"], Some("one"))],
        );
        assert!(app.board.working());
        app.board.tasks[0].state = State::Running;
        assert!(app.board.working());
        // With "one" done, "two" has nothing left to wait for.
        app.board.tasks[0].state = State::Done;
        assert!(app.board.working());
        app.board.tasks[1].state = State::Stopped;
        assert!(!app.board.working());
        app.board.tasks[0].state = State::Failed;
        assert!(!app.board.working());
    }

    #[test]
    fn queued_tasks_behind_ended_dependencies_are_not_working() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        create(
            &mut app,
            &[("one", &["general"], None), ("two", &["general"], Some("one"))],
        );
        assert!(app.board.working());
        for state in [State::Failed, State::Stopped, State::NeedsYou] {
            app.board.tasks[0].state = state;
            assert!(!app.board.working(), "{state:?}");
        }
        app.board.tasks[0].state = State::Running;
        assert!(app.board.working());
        app.board.tasks[0].state = State::Queued;
        // "one" is queued with nothing to wait for, so both are progressing.
        assert!(app.board.working());
        app.board.tasks[1].state = State::Done;
        app.board.tasks[0].state = State::Done;
        assert!(!app.board.working());
    }

    #[test]
    fn working_terminates_on_a_dependency_cycle() {
        let (mut app, _) = app(|_, _| Ok("ok".into()));
        create(&mut app, &[("one", &["general"], None)]);
        let id = app.board.tasks[0].id;
        app.board.tasks[0].after = Some(id);
        assert!(!app.board.working());
    }

    #[test]
    fn kill_switch_flags_stop_running_cyber_workers() {
        let root = std::env::temp_dir().join(format!("dani-tasks-kill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let state = root.join("state");

        let (mut app1, _asked, gate) = gated_app();
        app1.cwd = project.clone();
        app1.chat.cwd = project.clone();
        app1.chat.cyber_state_root = state.clone();
        app1.board.home = root.join("trees");
        create(&mut app1, &[("scan", &["cyber"], None)]);
        run_until(&mut app1, |app| running_step(app, "cyber"));
        crate::governor::set_global_stop(&state).unwrap();
        run_until(&mut app1, |app| app.board.tasks[0].state == State::Stopped);
        assert!(
            app1.board.tasks[0].note.contains("kill switch"),
            "{:?}",
            app1.board.tasks[0].note
        );
        gate.lock().unwrap().push("cyber".into());
        crate::governor::clear_global_stop(&state).unwrap();

        // A per-engagement flag stops a queued cyber task before it starts.
        let (mut app, _asked) = app(|_, _| Ok("ok".into()));
        app.cwd = project.clone();
        app.chat.cwd = project.clone();
        app.chat.cyber_state_root = state.clone();
        app.board.home = root.join("trees");
        crate::governor::set_engagement_stop(&state, &project).unwrap();
        create(&mut app, &[("queued", &["cyber"], None)]);
        turn(&mut app);
        assert_eq!(app.board.tasks[0].state, State::Stopped);
        assert!(
            app.board.tasks[0].note.contains("kill switch"),
            "{:?}",
            app.board.tasks[0].note
        );
        crate::governor::clear_engagement_stop(&state, &project).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn configured_fallback_model_and_disabled_fallback_are_honored() {
        let current = (ProviderId::OpencodeGo, "deepseek-v4.1-flash");
        let helium = catalog::find_model(ProviderId::Antigravity, "gemini-helium").unwrap();
        let glm = catalog::find_model(ProviderId::OpencodeGo, "glm-5.3").unwrap();

        // A configured fallback is tried first, replacing the built-in chain.
        let fallback = crate::layers::FallbackChoice::Model(helium);
        assert_eq!(next_fallback(current, &[], fallback), Some(helium));
        // It is never reused once it already failed on this step.
        let tried = vec![FailedModel {
            provider: ProviderId::Antigravity,
            model: "gemini-helium",
            reason: "out of credits".into(),
        }];
        assert_eq!(next_fallback(current, &tried, fallback), None);
        // Fallback can be disabled entirely.
        assert_eq!(next_fallback(current, &[], crate::layers::FallbackChoice::Disabled), None);
        // A configured fallback equal to the current model is skipped.
        assert_eq!(next_fallback((ProviderId::OpencodeGo, glm.id), &[], crate::layers::FallbackChoice::Model(glm)), None);
        assert!(fallback_available(helium, |_| true, crate::layers::FallbackChoice::Disabled) == false);
    }

    #[test]
    fn fallback_switch_logs_the_reason_and_keeps_the_same_task_workflow() {
        let root = std::env::temp_dir().join(format!("dani-tasks-fallback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (mut app, requests) = model_app(|request| {
            if request.model == "gemini-helium" {
                Ok("ok on helium".to_string())
            } else {
                Err("insufficient balance".to_string())
            }
        });
        app.cwd = root.clone();
        app.chat.cwd = root.clone();
        app.board.layers.fallback = crate::layers::FallbackChoice::Model(
            catalog::find_model(ProviderId::Antigravity, "gemini-helium").unwrap(),
        );
        app.board.layers.max_reviews_per_hour = 20;
        create(&mut app, &[("work", &["coder"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        let models: Vec<String> =
            requests.lock().unwrap().iter().map(|(_, model, _)| model.clone()).collect();
        // The configured fallback is used directly, skipping the built-in chain.
        assert_eq!(models, ["claude-sonnet-5-6", "gemini-helium"]);
        let entries = crate::accounting::read_entries(&root).unwrap();
        let logged = entries.iter().find(|entry| entry.kind == "fallback").expect("fallback entry");
        assert_eq!(logged.model, "gemini-helium");
        assert!(logged.note.as_deref().unwrap_or_default().contains("out of credits"), "{logged:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn disabled_review_layer_skips_the_reviewer_without_failing_the_task() {
        let (mut app, asked) = app(|_, _| Ok("ok".into()));
        app.board.layers.llm_diff_review = false;
        create(&mut app, &[("work", &["coder", "reviewer"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        let asked = asked.lock().unwrap();
        assert!(asked.iter().any(|(who, _)| who == "coder"), "{asked:?}");
        assert!(!asked.iter().any(|(who, _)| who == "reviewer"), "{asked:?}");
    }

    #[test]
    fn review_cap_past_the_hourly_limit_skips_reviews_and_normal_work_continues() {
        let (mut app, asked) = app(|who, _| {
            Ok(if who == "reviewer" { "VERDICT: APPROVE" } else { "ok" }.into())
        });
        app.board.layers.max_reviews_per_hour = 1;
        create(
            &mut app,
            &[("one", &["coder", "reviewer"], None), ("two", &["coder", "reviewer"], None)],
        );
        run_until(&mut app, settled);
        for task in &app.board.tasks {
            assert_eq!(task.state, State::Done, "{:?}", task.note);
        }
        let asked = asked.lock().unwrap();
        let reviewers = asked.iter().filter(|(who, _)| who == "reviewer").count();
        let coders = asked.iter().filter(|(who, _)| who == "coder").count();
        assert_eq!(reviewers, 1, "{asked:?}");
        assert_eq!(coders, 2, "{asked:?}");
    }

    #[test]
    fn deterministic_only_skips_reviewer_and_cyber_worker_steps() {
        let root = std::env::temp_dir().join(format!("dani-tasks-detonly-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let (mut app, asked) = app(|who, _| {
            Ok(if who == "reviewer" { "VERDICT: APPROVE" } else { "ok" }.into())
        });
        app.cwd = project.clone();
        app.chat.cwd = project.clone();
        app.board.home = root.join("trees");
        app.board.layers.deterministic_only = true;
        create(
            &mut app,
            &[("review", &["coder", "reviewer"], None), ("scan", &["cyber"], None)],
        );
        run_until(&mut app, settled);
        for task in &app.board.tasks {
            assert_eq!(task.state, State::Done, "{:?}", task.note);
        }
        let asked = asked.lock().unwrap();
        assert!(asked.iter().any(|(who, _)| who == "coder"), "{asked:?}");
        assert!(!asked.iter().any(|(who, _)| who == "reviewer"), "{asked:?}");
        assert!(!asked.iter().any(|(who, _)| who == "cyber"), "{asked:?}");
        // Deterministic T19 feedback stays enabled in deterministic-only mode.
        assert!(app.board.layers.secret_feedback_enabled(false));
        assert!(app.board.layers.secret_feedback_enabled(true));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn disabled_cyber_worker_layer_skips_cyber_steps_but_runs_deterministic_tools() {
        let root = std::env::temp_dir().join(format!("dani-tasks-cyber-layer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let (mut app, asked) = app(|_, _| Ok("ok".into()));
        app.cwd = project.clone();
        app.chat.cwd = project.clone();
        app.board.home = root.join("trees");
        app.board.layers.cyber_workers = false;
        create(&mut app, &[("work", &["cyber"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done);
        // No cyber worker ran; only the main chat saw the finished-task notice.
        let asked = asked.lock().unwrap();
        assert!(
            !asked.iter().any(|(who, _)| who != "dani"),
            "{asked:?}"
        );
        drop(asked);
        // Deterministic features keep working with LLM cyber workers off.
        let (tx, rx) = channel();
        let project_copy = project.clone();
        thread::spawn(move || {
            let call = ToolCall::SecurityScan { path: None, min_severity: None, record: false };
            let _ = tx.send(crate::tools::execute(&call, &project_copy, &std::sync::atomic::AtomicBool::new(false)));
        });
        assert!(!rx.recv().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn agent_profile_sandbox_permission_and_tools_reach_task_step_conversation() {
        let dir = std::env::temp_dir().join(format!("dani-tasks-profile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = crate::config::Config {
            sandbox: crate::config::SandboxSettings {
                runtime: Some("host".into()),
                image: None,
            },
            ..crate::config::Config::default()
        };
        crate::config::save(&config).unwrap();

        let (mut app, _asked) = app(|who, _| Ok(format!("{who} done")));
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        app.cwd = dir.clone();
        app.chat.cwd = dir.clone();
        app.board.home = dir.join("trees");
        let worker = app
            .board
            .defs
            .iter_mut()
            .find(|def| def.name == "cyber-worker")
            .expect("cyber-worker agent");
        worker.sandbox = Some(crate::sandbox::RuntimeChoice::Docker);
        worker.permission = Some(crate::agents::PermissionMode::Manual);
        let expected_tools = worker.tools.clone();
        assert!(!expected_tools.contains(&"validate_finding"));

        assert!(
            create(&mut app, &[("audit", &["cyber-worker"], None)]).starts_with("Started"),
            "task must be created"
        );
        run_until(&mut app, settled);
        let task = &app.board.tasks[0];
        assert_eq!(task.state, State::Done, "{}", task.note);
        let chat = task.steps[0].chat.as_ref().expect("step conversation");
        let agent = chat.agent.as_ref().expect("agent role");
        assert_eq!(agent.name, "cyber-worker");
        assert_eq!(agent.profile.as_deref(), Some("cyber-worker"));
        assert!(agent.is_cyber_profile());
        assert_eq!(agent.sandbox, Some(crate::sandbox::RuntimeChoice::Docker));
        assert_eq!(agent.permission, Some(crate::agents::PermissionMode::Manual));
        assert_eq!(agent.tools, expected_tools);
        assert_eq!(chat.mode(), "manual", "the agent permission overrides the main chat mode");
        assert!(chat.system_prompt().contains("Read and declare scope"));
        assert!(app.chat.mode() == "auto", "the main chat keeps its own mode");

        if let Some(path) = crate::config::config_path() {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }


    fn tool_call(name: &str, arguments: serde_json::Value) -> String {
        format!("<tool_call>\n{}\n</tool_call>", json!({"name": name, "arguments": arguments}))
    }

    /// A cyber app in its own folder, with no trusted engagement. Workers'
    /// first requests are held until `together` of them are open at once; the
    /// returned counter is the most that ever were.
    fn cyber_app(
        name: &str,
        together: usize,
        script: impl Fn(&str, &str) -> String + Send + Sync + 'static,
    ) -> (App, Asked, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let root = std::env::temp_dir().join(format!("dani-workers-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("project")).unwrap();
        let (mut app, asked) = app(|_, _| Ok(String::new()));
        app.provider = ProviderId::OpencodeGo;
        app.model = catalog::default_model(ProviderId::OpencodeGo).id;
        app.cwd = root.join("project");
        app.cyber_state_root = root.join("state");
        app.board = Board::new(crate::agents::load(&app.cwd, app.provider).0, root.clone());
        app.board.ready = |_| true;
        let log = asked.clone();
        let open = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let peak = most.clone();
        app.backend = Arc::new(move |request, tx, _| {
            let who = request.system.split(['.', ',']).next().unwrap().replace("You are ", "");
            let last = request.messages.last().unwrap().text.clone();
            log.lock().unwrap().push((who.clone(), last.clone()));
            if who.starts_with("cyber-worker") && last.contains("Shard:") {
                most.fetch_max(open.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                for _ in 0..3000 {
                    if most.load(Ordering::SeqCst) >= together {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                // Time for one more than the cap to show up, if it could.
                thread::sleep(Duration::from_millis(30));
                open.fetch_sub(1, Ordering::SeqCst);
            }
            let _ = tx.send(LlmEvent::Delta(script(&who, &last)));
            let _ = tx.send(LlmEvent::Done);
        });
        (app, asked, peak)
    }

    fn shard(vuln_class: &str, endpoint: &str) -> serde_json::Value {
        json!({"vuln_class": vuln_class, "target": "app.test", "endpoints": [endpoint]})
    }

    /// A lead that starts `shards` and reports once its workers have.
    fn lead_script(last: &str, shards: &[serde_json::Value]) -> String {
        if last.contains("Task: audit") {
            tool_call("spawn_cyber_workers", json!({"workers": shards}))
        } else if last.contains("All workers have ended") {
            "final report".to_string()
        } else {
            "waiting".to_string()
        }
    }

    fn texts(app: &App, at: usize) -> String {
        let chat = app.board.tasks[at].step().chat.as_ref().unwrap();
        chat.messages.iter().map(|message| message.text.as_str()).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn parallel_cyber_workers_share_state_and_report_to_their_lead() {
        let shards = [shard("sqli", "/login"), shard("sqli", "/search"), shard("xss", "/search")];
        let (mut app, asked, peak) = cyber_app("share", 3, move |who, last| {
            if !who.starts_with("cyber-worker") {
                return lead_script(last, &shards);
            }
            if !last.contains("Shard:") {
                return format!("report of {who}");
            }
            // Every worker goes for the same cell and finds the same thing.
            let cell = json!({"target": "app.test", "endpoint": "/login", "vuln_class": "sqli"});
            let finding = json!({"title": who, "vuln_class": "sqli", "target": "app.test",
                                 "endpoint": "/login", "description": "d"});
            tool_call("coverage_claim", cell) + &tool_call("finding_save", finding)
        });
        create(&mut app, &[("audit", &["cyber"], None)]);
        run_until(&mut app, |app| app.board.tasks.len() == 4 && settled(app));

        assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert!(app.board.tasks.iter().all(|task| task.state == State::Done), "{}", app.board.list());
        assert_eq!(app.board.tasks[0].step().report.as_deref(), Some("final report"));
        let lead = texts(&app, 0);
        for worker in ["cyber-worker#2", "cyber-worker#3", "cyber-worker#4"] {
            assert!(lead.contains(&format!("report of {worker}")), "{lead}");
        }
        assert!(lead.contains("F-002 duplicates F-001."), "{lead}");
        assert!(lead.contains("F-003 duplicates F-001."), "{lead}");
        let store = crate::engagement::Store::open(&app.cwd).unwrap();
        assert_eq!(store.load_findings().unwrap().len(), 3);
        let coverage = store.load_coverage().unwrap();
        assert_eq!(coverage.len(), 1);
        assert!(coverage[0].owner.starts_with("cyber-worker#"));
        let refused = (1..4).filter(|&at| texts(&app, at).contains("is claimed by")).count();
        assert_eq!(refused, 2);
        // Only the lead's result reaches the main chat.
        let asked = asked.lock().unwrap();
        let main: String = asked
            .iter()
            .filter(|(who, _)| who.starts_with("dani"))
            .map(|(_, text)| text.as_str())
            .collect();
        assert!(main.contains("Task 1 \"audit\" finished"), "{main}");
        assert!(!main.contains("Task 2"), "{main}");
    }

    #[test]
    fn cyber_workers_respect_the_role_cap_and_the_lead_frees_its_slot() {
        let shards: Vec<_> = (0..8).map(|n| shard("xss", &format!("/{n}"))).collect();
        let (mut app, _, peak) = cyber_app("cap", 5, move |who, last| {
            match who.starts_with("cyber-worker") {
                true => "ok".to_string(),
                false => lead_script(last, &shards),
            }
        });
        create(&mut app, &[("audit", &["cyber"], None)]);
        run_until(&mut app, |app| app.board.tasks.len() == 9 && settled(app));
        assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 5);
        assert_eq!(app.board.tasks[0].state, State::Done);
    }

    #[test]
    fn workers_are_bounded_and_cannot_manage_workers() {
        let (mut app, _, _) = cyber_app("bounds", 1, |who, last| {
            let spawn = |workers: Vec<serde_json::Value>| {
                tool_call("spawn_cyber_workers", json!({"workers": workers}))
            };
            if who.starts_with("cyber-worker") {
                return match last.contains("Shard:") {
                    true => spawn(vec![shard("csrf", "/x")]),
                    false => "done".to_string(),
                };
            }
            if last.contains("Task: audit") {
                // Overlapping shards, then too many, then one good one.
                spawn(vec![shard("xss", "/a"), shard("XSS", "/a/")])
                    + &spawn((0..9).map(|n| shard("xss", &format!("/{n}"))).collect())
                    + &spawn(vec![shard("xss", "/a")])
            } else {
                "report".to_string()
            }
        });
        create(&mut app, &[("audit", &["cyber"], None)]);
        run_until(&mut app, |app| app.board.tasks.len() > 1 && settled(app));
        assert_eq!(app.board.tasks.len(), 2, "{}", app.board.list());
        let lead = texts(&app, 0);
        assert!(lead.contains("overlaps"), "{lead}");
        assert!(lead.contains("1 to 8 workers in total"), "{lead}");
        assert!(texts(&app, 1).contains("spawn_cyber_workers is not available to you"));
        let tools = &app.board.tasks[1].step().def.tools;
        assert!(!tools.contains(&"spawn_cyber_workers") && !tools.contains(&"validate_finding"));
    }

    #[test]
    fn a_lead_has_candidates_refuted_by_a_bounded_triager() {
        let (mut app, _, _) = cyber_app("triage", 1, |who, last| {
            if who.starts_with("cyber-triager") {
                if !last.contains("Triage these") {
                    return "triaged".to_string();
                }
                let verdict = json!({
                    "id": "F-001", "verdict": "refuted", "category": "no-path",
                    "reason": "unreachable", "attacker": "a", "victim": "v",
                    "trust_boundary": "b", "preconditions": "none",
                    "attacker_influenced": "no"
                });
                // Over budget after one read; the shell is never available.
                return tool_call("finding_list", json!({}))
                    + &tool_call("finding_list", json!({}))
                    + &tool_call("bash", json!({"command": "true"}))
                    + &tool_call("triage_save", verdict);
            }
            if last.contains("Task: audit") {
                tool_call("triage_findings", json!({"max_tool_calls": 1}))
            } else if last.contains("All workers have ended") {
                "final report".to_string()
            } else {
                "waiting".to_string()
            }
        });
        let draft = crate::engagement::FindingDraft {
            title: "candidate".into(),
            vuln_class: "xss".into(),
            target: "app.test".into(),
            description: "d".into(),
            ..Default::default()
        };
        let store = crate::engagement::Store::open(&app.cwd).unwrap();
        store.save_finding(None, draft).unwrap();
        create(&mut app, &[("audit", &["cyber"], None)]);
        run_until(&mut app, |app| app.board.tasks.len() == 2 && settled(app));

        let triager = &app.board.tasks[1];
        let tools = &triager.step().def.tools;
        assert!(!tools.contains(&"bash") && !tools.contains(&"validate_finding"), "{tools:?}");
        let text = texts(&app, 1);
        assert!(text.contains("triage budget of 1 tool calls is spent"), "{text}");
        assert!(text.contains("bash is"), "{text}");
        assert_eq!(triager.state, State::Done, "{}", triager.note);
        let finding = store.finding("F-001").unwrap();
        let triage = finding.triage.expect("triage stored");
        assert_eq!(triage.verdict, crate::triage::TriageVerdict::Refuted);
        assert_eq!(app.board.tasks[0].step().report.as_deref(), Some("final report"));
    }

    #[test]
    fn a_full_worker_fan_out_can_still_be_triaged() {
        let shards: Vec<_> = (0..8).map(|n| shard("xss", &format!("/{n}"))).collect();
        let (mut app, _, _) = cyber_app("triage-full", 1, move |who, last| {
            if who.starts_with("cyber-worker") {
                let finding = json!({"title": who, "vuln_class": "xss", "target": "app.test",
                                     "endpoint": "/a", "description": "d"});
                return match last.contains("Shard:") {
                    true => tool_call("finding_save", finding),
                    false => "done".to_string(),
                };
            }
            if who.starts_with("cyber-triager") {
                return "triaged".to_string();
            }
            // The triager's digest also says that all workers have ended.
            if last.contains("[triage of ") {
                "final report".to_string()
            } else if last.contains("All workers have ended") {
                tool_call("triage_findings", json!({}))
            } else {
                lead_script(last, &shards)
            }
        });
        create(&mut app, &[("audit", &["cyber"], None)]);
        run_until(&mut app, |app| app.board.tasks.len() == 10 && settled(app));
        assert_eq!(app.board.tasks[0].step().report.as_deref(), Some("final report"));
    }

    #[test]
    fn union_passes_are_opt_in_capped_and_deduplicated() {
        for (cap, tasks, findings) in [(20, 4, 3), (0, 2, 1)] {
            let shards = [shard("sqli", "/login")];
            let (mut app, asked, _) =
                cyber_app(&format!("union-{cap}"), 1, move |who, last| {
                    if !who.starts_with("cyber-worker") {
                        return lead_script(last, &shards);
                    }
                    if !last.contains("Shard:") && !last.contains("Second look") {
                        return "done".to_string();
                    }
                    let finding = json!({"title": who, "vuln_class": "sqli",
                        "target": "app.test", "endpoint": "/login", "description": "d"});
                    tool_call("finding_save", finding)
                });
            app.board.layers.cyber_dual_run = true;
            app.board.layers.cyber_second_look = true;
            app.board.layers.max_reviews_per_hour = cap;
            create(&mut app, &[("audit", &["cyber"], None)]);
            run_until(&mut app, |app| app.board.tasks.len() == tasks && settled(app));

            let store = crate::engagement::Store::open(&app.cwd).unwrap();
            let saved = store.load_findings().unwrap();
            assert_eq!(saved.len(), findings);
            assert_eq!(saved.iter().filter(|f| f.duplicate_of.is_empty()).count(), 1);
            if cap == 0 {
                assert!(texts(&app, 0).contains("Skipped a second pass"), "{}", texts(&app, 0));
                continue;
            }
            let second = &app.board.tasks[2].step().def.tools;
            assert!(!second.contains(&"coverage_claim") && !second.contains(&"finding_list"));
            // The second look starts only after both passes ended.
            let asked = asked.lock().unwrap();
            let last_pass = asked.iter().rposition(|(_, text)| text.contains("Shard:")).unwrap();
            let look = asked.iter().position(|(_, text)| text.contains("Second look")).unwrap();
            assert!(look > last_pass);
        }
    }

    #[test]
    fn budgets_and_the_lead_stop_workers() {
        let mut shards = vec![shard("xss", "/slow"), shard("xss", "/other")];
        shards[0]["max_time_secs"] = json!(1);
        let (mut app, asked, _) = cyber_app("budget", 1, move |who, last| {
            if who.starts_with("cyber-worker") {
                // Both workers hang until they are stopped.
                thread::sleep(Duration::from_secs(20));
                return String::new();
            }
            if last.contains("Still active: tasks 3") {
                return tool_call("stop_cyber_workers", json!({}));
            }
            lead_script(last, &shards)
        });
        create(&mut app, &[("audit", &["cyber"], None)]);
        run_until(&mut app, |app| app.board.tasks.len() == 3 && app.board.tasks[0].awaiting_workers);

        // Waiting survives a mirror of the board.
        let state = app.board.to_state();
        assert!(state.tasks[0].awaiting_workers);
        assert_eq!(state.tasks[1].worker.as_ref().unwrap().max_time_secs, 1);

        for _ in 0..300 {
            if settled(&app) {
                break;
            }
            turn(&mut app);
            thread::sleep(Duration::from_millis(10));
        }
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[1].note, "worker time budget exhausted");
        assert_eq!(app.board.tasks[2].note, "stopped by the lead");
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.list());
        assert!(position(&asked, "cyber", "worker time budget exhausted") > 0);
    }

    #[test]
    fn a_worker_out_of_requests_is_stopped_and_its_lead_hears_of_it() {
        let mut shards = [shard("xss", "/a")];
        shards[0]["max_requests"] = json!(3);
        let (mut app, asked, _) = cyber_app("requests", 1, move |who, last| {
            if who.starts_with("cyber-worker") {
                thread::sleep(Duration::from_secs(20));
            }
            lead_script(last, &shards)
        });
        create(&mut app, &[("audit", &["cyber"], None)]);
        run_until(&mut app, |app| {
            app.board.tasks.len() == 2
                && app.board.tasks[1].state == State::Running
                && app.board.tasks[1].step().chat.is_some()
        });
        let chat = app.board.tasks[1].step().chat.as_ref().unwrap();
        chat.request_budget.as_ref().unwrap().exhaust();
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[1].note, "worker request budget exhausted");
        assert!(position(&asked, "cyber", "3/3 requests used") > 0);
    }

    #[test]
    fn a_custom_cyber_lead_profile_may_start_workers() {
        let shards = [shard("xss", "/a")];
        let (mut app, _, _) = cyber_app("custom-lead", 1, move |who, last| {
            match who.starts_with("cyber-worker") {
                true => "ok".to_string(),
                false => lead_script(last, &shards),
            }
        });
        let mut lead = app.board.defs.iter().find(|def| def.name == "cyber").unwrap().clone();
        lead.name = "recon".to_string();
        lead.profile = Some("cyber-recon".to_string());
        app.board.defs.push(lead);
        create(&mut app, &[("audit", &["recon"], None)]);
        run_until(&mut app, |app| app.board.tasks.len() == 2 && settled(app));
        assert_eq!(app.board.tasks[0].step().report.as_deref(), Some("final report"));
    }

    #[test]
    fn stopped_workers_send_no_notice_of_their_own() {
        let shards = [shard("xss", "/a"), shard("xss", "/b")];
        let (mut app, _, _) = cyber_app("notices", 1, move |who, last| {
            if who.starts_with("cyber-worker") {
                thread::sleep(Duration::from_secs(20));
            }
            lead_script(last, &shards)
        });
        create(&mut app, &[("audit", &["cyber"], None)]);
        run_until(&mut app, |app| app.board.tasks.len() == 3 && app.board.tasks[0].awaiting_workers);

        app.board.stop_governed(1, "budget".to_string());
        assert!(app.board.notices.is_empty(), "{:?}", app.board.notices);

        let flag = crate::governor::global_stop_path(&app.cyber_state_root);
        std::fs::create_dir_all(flag.parent().unwrap()).unwrap();
        std::fs::write(&flag, "").unwrap();
        assert_eq!(app.board.stop_cyber_for_kill_switch(&app.chat), 2);
        assert_eq!(app.board.notices.len(), 1, "{:?}", app.board.notices);
        assert!(app.board.notices[0].starts_with("Task 1 stopped"));
    }

    #[test]
    fn stopping_the_lead_stops_its_workers() {
        let shards = [shard("xss", "/a")];
        let (mut app, _, _) = cyber_app("orphans", 1, move |who, last| {
            if who.starts_with("cyber-worker") {
                thread::sleep(Duration::from_secs(20));
            }
            lead_script(last, &shards)
        });
        create(&mut app, &[("audit", &["cyber"], None)]);
        run_until(&mut app, |app| app.board.tasks.len() == 2 && app.board.tasks[0].awaiting_workers);
        app.board.stop(1).unwrap();
        run_until(&mut app, |app| app.board.active() == 0);
        assert_eq!(app.board.tasks[1].note, "its lead ended");
    }

    fn asks(asked: &Asked, who: &str) -> usize {
        asked.lock().unwrap().iter().filter(|(name, _)| name == who).count()
    }

    #[test]
    fn restarting_a_failed_reviewer_does_not_rerun_the_coder() {
        let dir = crate::workspace::tests::repo("restart");
        let broken = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let fail = broken.clone();
        let (mut app, asked) = app(move |who, message| match who {
            "coder" if message.contains("Task: work") => {
                Ok(canonical_block("write_file", &json!({"path": "new.txt", "content": "kept"})))
            }
            "reviewer" if fail.load(std::sync::atomic::Ordering::Relaxed) => {
                Err("maximum context length exceeded".to_string())
            }
            "reviewer" => Ok("VERDICT: APPROVE".to_string()),
            _ => Ok("wrote it".to_string()),
        });
        app.cwd = dir.join("project");
        app.board.home = dir.join("trees");
        create(&mut app, &[("work", PIPELINE, None)]);
        run_until(&mut app, settled);
        let task = &app.board.tasks[0];
        assert_eq!((task.state, task.current), (State::Failed, 1));
        assert!(task.steps[1].last_error.as_ref().is_some_and(|error| error.fresh));
        let space = task.workspace.clone().unwrap();
        let report = task.steps[0].report.clone();
        let coded = asks(&asked, "coder");
        // A missing worktree is rebuilt on the same branch.
        std::fs::remove_dir_all(&space.root).unwrap();

        broken.store(false, std::sync::atomic::Ordering::Relaxed);
        let done = app.board.restart(1, None, None, &app.chat).unwrap();
        assert!(done.contains("step 2 (reviewer)") && done.contains(&space.branch), "{done}");
        run_until(&mut app, settled);

        let task = &app.board.tasks[0];
        assert_eq!(task.state, State::Done, "{}", task.note);
        assert_eq!(asks(&asked, "coder"), coded);
        assert_eq!(task.steps[0].report, report);
        let now = task.workspace.as_ref().unwrap();
        assert_eq!((&now.branch, &now.root, &now.base), (&space.branch, &space.root, &space.base));
        assert!(now.root.join("new.txt").exists());
        assert!(task.steps[1].last_error.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn after_running_out_of_quota_a_restart_offers_an_untried_model() {
        let (mut app, _) = model_app(|request| {
            if request.model.contains("opus") {
                Ok("done".to_string())
            } else {
                Err("quota exceeded".to_string())
            }
        });
        create(&mut app, &[("work", &["coder"], None)]);
        let opus = catalog::resolve("opus", ProviderId::Claude).unwrap();
        app.model = opus.id;
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Failed);

        // The error survives a state round trip, and old sessions still load.
        let mut saved = serde_json::to_value(app.board.to_state()).unwrap();
        // On a board of its own: a reloaded chat talks to the real provider.
        let mut reloaded = Board::new(app.board.defs.clone(), app.board.home.clone());
        reloaded.apply_state(serde_json::from_value(saved.clone()).unwrap());
        assert!(reloaded.tasks[0].steps[0].last_error.is_some());
        saved["tasks"][0]["steps"][0].as_object_mut().unwrap().remove("last_error");
        let old: BoardState = serde_json::from_value(saved).unwrap();
        assert!(old.tasks[0].steps[0].last_error.is_none());

        let choices = app.board.restart_models(1, 0, Some(&app.chat));
        let untried = choices.iter().find(|choice| choice.failed.is_none()).unwrap();
        let spec = format!("{}/{}", untried.model.provider.slug(), untried.model.id);
        assert_eq!(untried.model.id, opus.id);
        app.board.restart(1, None, Some(&spec), &app.chat).unwrap();
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Done, "{}", app.board.tasks[0].note);
    }

    #[test]
    fn a_step_that_cannot_start_keeps_its_messages() {
        let (mut app, _) = app(|_, _| Ok("ok".to_string()));
        create(&mut app, &[("work", &["general"], None)]);
        app.board.tasks[0].outbox = Some("handed back".to_string());
        app.board.tasks[0].steps[0].inbox.push("a message".to_string());
        app.board.ready = |_| false;
        app.board.poll(&app.chat);
        let task = &app.board.tasks[0];
        assert_eq!(task.state, State::Failed);
        assert_eq!(task.outbox.as_deref(), Some("handed back"));
        assert_eq!(task.steps[0].inbox, ["a message"]);
    }

    #[test]
    fn a_failed_restart_can_be_diagnosed_from_the_log() {
        let dir = std::env::temp_dir().join(format!("dani-tasks-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (mut app, _) = app(|who, _| match who {
            "general" => Err("400 bad request: Authorization: Bearer plantedsecret".to_string()),
            _ => Ok("noted".to_string()),
        });
        app.board.log = crate::runlog::RunLog::runner(&dir);
        create(&mut app, &[("hidden-title", &["general"], None)]);
        run_until(&mut app, settled);
        app.board.restart(1, None, None, &app.chat).unwrap();
        run_until(&mut app, settled);
        let log = std::fs::read_to_string(dir.join(crate::runlog::LOG_FILE)).unwrap();
        let model = app.board.tasks[0].steps[0].model().unwrap().id;
        let last = log.lines().rev().find(|line| line.contains(" provider_error ")).unwrap();
        for part in ["task=1 step=0 agent=general", model, "400 bad request"] {
            assert!(last.contains(part), "{part} not in {last}");
        }
        assert!(log.matches(" provider_error ").count() >= 2, "{log}");
        for hidden in ["plantedsecret", "hidden-title", "do hidden"] {
            assert!(!log.contains(hidden), "{hidden} in {log}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_exhausted_step_names_the_models_not_tried_yet() {
        let (mut app, _) = model_app(|_| Err("quota exceeded".to_string()));
        create(&mut app, &[("work", &["coder@deepseek-v4.1-flash"], None)]);
        run_until(&mut app, settled);
        let notice = app.messages.iter().find(|message| message.text.contains("not tried yet"));
        let notice = &notice.expect("a hint").text;
        assert!(notice.contains("claude-sonnet") && notice.contains("press R"), "{notice}");
    }
}
