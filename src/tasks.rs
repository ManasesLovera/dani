//! The task board: which agent works on what. dani moves tasks from step to
//! step itself, so hand-offs are immediate and need no model.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use crate::agents::{AgentDef, AgentRole};
use crate::app::{Role, timestamp};
use crate::auth;
use crate::catalog::{self, ModelInfo, ProviderId};
use crate::conversation::Conversation;
use crate::tools::{TaskSpec, ToolCall};
use crate::workspace::{self, Changes, Workspace};

/// Times a review can send a task back before the user has to look.
const MAX_ROUNDS: usize = 2;
const MAX_REPORT: usize = 6_000;
const MAX_TASKS: usize = 50;

/// Models a sub-task may fall back to when its provider is unavailable.
/// Claude is explicitly never a fallback model.
const FALLBACK_MODELS: [(ProviderId, &str); 2] = [
    (ProviderId::OpencodeGo, "deepseek-v4.1-flash"),
    (ProviderId::Antigravity, "gemini-helium"),
];

/// How many times a transient provider error is retried before switching.
const MAX_RETRIES: u8 = 2;
const RETRY_DELAY: Duration = Duration::from_millis(50);

/// A model a step has failed on, with the reason for the notice/error.
#[derive(Debug, Clone)]
struct FailedModel {
    provider: ProviderId,
    model: &'static str,
    reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

pub struct Step {
    /// Who does it. Steps of the same worker run one at a time; `coder#2` is a
    /// second worker that follows the `coder` definition, `coder@glm-5.4` one
    /// on that model.
    pub worker: String,
    def: AgentDef,
    pub chat: Option<Conversation>,
    pub report: Option<String>,
    /// Messages to deliver when the current turn ends.
    inbox: Vec<String>,
    /// Models that failed during this step, in order, for fallback.
    failed: Vec<FailedModel>,
    /// Retries already used on the current transient failure.
    retries: u8,
    /// When the pending retry may run.
    retry_at: Option<Instant>,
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
    /// Why it needs attention.
    pub note: String,
    phase: Phase,
    /// Goes ahead of tasks that have not started.
    urgent: bool,
    /// What to tell the agent when the current step starts again.
    outbox: Option<String>,
    asked_verdict: bool,
    started: Option<Instant>,
    ended: Option<Instant>,
}

/// Splits `coder@model#2` into the agent and the model.
fn parse_worker(worker: &str) -> (&str, Option<&str>) {
    let name = worker.split(['#', '@']).next().unwrap_or_default().trim();
    let model = worker.split_once('@').map(|(_, rest)| rest.split('#').next().unwrap_or_default().trim());
    (name, model.filter(|model| !model.is_empty()))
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

    /// The model it runs on; None follows the main chat once it starts.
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
            chat.switch_model(next.provider, next.id);
        }
        self.retries = 0;
        self.retry_at = None;
        old
    }

    fn fell_back(&self) -> bool {
        !self.failed.is_empty()
    }
}

/// The first fallback in the chain that is neither the current model nor one
/// already tried on this step.
fn next_fallback(
    current: (ProviderId, &'static str),
    failed: &[FailedModel],
) -> Option<&'static ModelInfo> {
    FALLBACK_MODELS.iter().find_map(|(provider, id)| {
        if *provider == ProviderId::Claude {
            return None;
        }
        let model = catalog::find_model(*provider, id)?;
        if model.id == current.1 || failed.iter().any(|failed| failed.model == model.id) {
            return None;
        }
        Some(model)
    })
}

/// Whether any fallback model is usable, for a task whose primary provider has
/// no credentials at creation time.
fn fallback_available(model: &ModelInfo, ready: fn(ProviderId) -> bool) -> bool {
    FALLBACK_MODELS.iter().any(|(provider, id)| {
        *provider != ProviderId::Claude
            && *id != model.id
            && ready(*provider)
            && catalog::find_model(*provider, id).is_some()
    })
}

fn exhausted_error(kind: crate::llm::ErrorKind, failed: &[FailedModel]) -> String {
    let tried: Vec<String> =
        failed.iter().map(|failed| format!("{} ({})", failed.model, failed.reason)).collect();
    format!("{}: tried {}", kind.reason(), tried.join("; "))
}

impl Task {
    pub fn elapsed(&self) -> Option<Duration> {
        Some(self.ended.unwrap_or_else(Instant::now) - self.started?)
    }

    pub fn step(&self) -> &Step {
        &self.steps[self.current]
    }

    fn chat_mut(&mut self) -> Option<&mut Conversation> {
        self.steps[self.current].chat.as_mut()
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

    fn end(&mut self, state: State, note: String) {
        self.state = state;
        self.note = note;
        self.phase = Phase::Idle;
        self.ended = Some(Instant::now());
    }

    fn stop(&mut self) {
        if let Some(chat) = self.chat_mut() {
            chat.stop();
        }
        self.end(State::Stopped, String::new());
    }

    /// The first message of a step, or what changed since the agent last saw it.
    fn briefing(&self) -> String {
        let seen = self.step().chat.is_some();
        let mut text = if seen {
            "The task came back to you after more work.".to_string()
        } else {
            format!("Task: {}\n\n{}", self.title, self.prompt)
        };
        for step in &self.steps[..self.current] {
            if let Some(report) = &step.report {
                text.push_str(&format!("\n\nReport from {}:\n{}", step.worker, cut(report)));
            }
        }
        if self.step().def.review {
            if let Some(space) = &self.workspace {
                let diff = if self.changes.diff.trim().is_empty() {
                    "(no changes)"
                } else {
                    self.changes.diff.trim_end()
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
    ) -> Result<Vec<String>, String> {
        let text = match self.outbox.take() {
            Some(text) if self.step().chat.is_some() => text,
            Some(text) => format!("{}\n\n{text}", self.briefing()),
            None => self.briefing(),
        };
        let cwd = self.workspace.as_ref().map(|space| space.cwd.clone());
        let task_id = self.id;
        let step = &mut self.steps[self.current];
        step.chat.get_or_insert_with(|| {
            let def = &step.def;
            let (provider, model) =
                def.model.map_or((main.provider, main.model), |model| (model.provider, model.id));
            let mut chat = Conversation::new(provider, model, def.effort.unwrap_or(main.effort));
            chat.path = cwd.as_ref().map_or_else(|| main.path.clone(), |cwd| crate::display_path(cwd));
            chat.cwd = cwd.unwrap_or_else(|| main.cwd.clone());
            chat.backend = main.backend.clone();
            chat.agent = Some(AgentRole {
                name: step.worker.clone(),
                prompt: def.prompt.clone(),
                tools: def.tools.clone(),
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
            let Some(next) = next_fallback((provider, model), &step.failed) else {
                return Err(exhausted_error(crate::llm::ErrorKind::Credentials, &step.failed));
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
            }
        }
        step.retry_at = None;
        step.retries = 0;
        let chat = step.chat.as_mut().expect("chat was created above");
        chat.mode_override = Some(main.mode());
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

pub struct Board {
    pub tasks: Vec<Task>,
    pub defs: Vec<AgentDef>,
    /// What to tell the main agent once it is free.
    pub notices: Vec<String>,
    next_id: usize,
    /// Most agents working at once.
    pub limit: usize,
    /// Where worktrees go.
    pub home: PathBuf,
    /// Whether the user is signed in to a provider.
    pub ready: fn(ProviderId) -> bool,
}

impl Board {
    pub fn new(defs: Vec<AgentDef>, limit: usize, home: PathBuf) -> Self {
        Self { tasks: Vec::new(), defs, notices: Vec::new(), next_id: 1, limit: limit.max(1), home, ready: |provider| auth::check(provider).is_ok() }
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
        let needed: Vec<usize> = self.tasks.iter().filter_map(|task| task.after).collect();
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
            "Agents: {}. They use this chat's model by default, but any of them can run on any \
             model of any provider, whichever this chat uses; choose one when the user asks for \
             it. Models: {}.",
            agents.join("; "),
            catalog::list(self.ready)
        )
    }

    /// Carries out a call of the main agent.
    pub fn handle(&mut self, call: &ToolCall, main: &Conversation) -> String {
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
            ToolCall::MessageAgent { task, agent, message } => self.message(*task, agent.as_deref(), message),
            ToolCall::ListTasks => Ok(self.list()),
            ToolCall::StopTask { task } => self.stop(*task),
            _ => Err("this call is not about tasks".to_string()),
        };
        done.unwrap_or_else(|err| format!("Error: {err}"))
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
                    let (name, model) = parse_worker(worker);
                    let mut def =
                        self.defs.iter().find(|def| def.name == name).cloned().ok_or_else(|| {
                            let names: Vec<&str> = self.defs.iter().map(|def| def.name.as_str()).collect();
                            format!("there is no agent {name:?}; available: {}", names.join(", "))
                        })?;
                    let mut worker = worker.clone();
                    if let Some(model) = model {
                        let model = catalog::resolve(model, main.provider)?;
                        def.model = Some(model);
                        // However it was written, the same model is the same worker.
                        let number = worker.split_once('#').map(|(_, rest)| rest.split('@').next().unwrap_or(rest));
                        let number = number.map(|number| format!("#{number}")).unwrap_or_default();
                        worker = format!("{name}@{}{number}", model.id);
                    }
                    if let Some(model) = def.model
                        && !(self.ready)(model.provider)
                        && !fallback_available(model, self.ready)
                    {
                        return Err(format!(
                            "{} needs {}, and the user is not signed in to it",
                            model.id,
                            model.provider.label()
                        ));
                    }
                    Ok(Step {
                        worker,
                        def,
                        chat: None,
                        report: None,
                        inbox: Vec::new(),
                        failed: Vec::new(),
                        retries: 0,
                        retry_at: None,
                    })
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
                id: self.next_id + nth,
                title: spec.title.clone(),
                prompt: spec.prompt.clone(),
                steps,
                current: 0,
                state: State::Queued,
                rounds: 0,
                after,
                workspace: None,
                changes: Changes::default(),
                note: String::new(),
                phase: Phase::Idle,
                urgent: false,
                outbox: None,
                asked_verdict: false,
                started: None,
                ended: None,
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
        let index = self.index(id).ok_or_else(|| format!("there is no task {id}"))?;
        let task = &mut self.tasks[index];
        let named = match agent {
            Some(name) => Some(
                task.steps
                    .iter()
                    .position(|step| step.worker == name)
                    .or_else(|| task.steps.iter().position(|step| step.def.name == parse_worker(name).0))
                    .ok_or_else(|| format!("task {id} has no agent {name:?}"))?,
            ),
            None => None,
        };
        let text = format!("Message about this task:\n{message}");
        match task.state {
            State::Running if named.is_none_or(|step| step == task.current) => {
                let step = &mut task.steps[task.current];
                step.inbox.push(text);
                return Ok(format!("{} gets the message when its current turn ends.", step.worker));
            }
            State::Running => {
                return Err(format!("task {id} is with {} right now; message that agent or wait", task.step().worker));
            }
            State::Queued => {
                // A step that has not started adds its own briefing.
                let earlier = task.outbox.take().unwrap_or_else(|| match task.step().chat {
                    Some(_) => task.briefing(),
                    None => String::new(),
                });
                task.outbox = Some(format!("{earlier}\n\n{text}").trim().to_string());
                return Ok(format!("{} gets the message when it starts on task {id}.", task.step().worker));
            }
            _ => {}
        }
        // Later steps run again on what comes out of this one.
        let worker = task.steps.iter().rposition(|step| !step.def.review);
        task.current = named.or(worker).unwrap_or(task.current);
        task.outbox = Some(text);
        task.state = State::Queued;
        task.note.clear();
        task.rounds = 0;
        task.urgent = true;
        task.asked_verdict = false;
        Ok(format!("Task {id} is back with {}.", task.step().worker))
    }

    pub fn stop(&mut self, id: usize) -> Result<String, String> {
        let index = self.index(id).ok_or_else(|| format!("there is no task {id}"))?;
        let task = &mut self.tasks[index];
        if !matches!(task.state, State::Running | State::Queued | State::NeedsYou) {
            return Err(format!("task {id} has already ended"));
        }
        task.stop();
        let mut text = format!("Stopped task {id}.");
        if let Some(space) = &task.workspace {
            text.push_str(&format!(" Its work so far is in {}.", space.root.display()));
        }
        Ok(text + &self.waiting_on(id))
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
            lines.push(format!("{}. {}: {state}{branch}", task.id, task.title));
        }
        lines.join("\n")
    }

    /// Moves every task along. Called on each turn of the event loop.
    pub fn poll(&mut self, main: &Conversation) {
        for index in 0..self.tasks.len() {
            if self.tasks[index].state == State::Running {
                self.poll_task(index, main);
            }
        }
        while let Some(index) = self.next_to_start() {
            self.start(index, main);
        }
    }

    fn next_to_start(&self) -> Option<usize> {
        if self.count(State::Running) >= self.limit {
            return None;
        }
        let busy = |worker: &str| {
            self.tasks.iter().any(|task| task.state == State::Running && task.step().worker == worker)
        };
        (0..self.tasks.len())
            .filter(|&index| {
                let task = &self.tasks[index];
                task.state == State::Queued && self.waits_for(task).is_none() && !busy(&task.step().worker)
            })
            .min_by_key(|&index| (!self.tasks[index].urgent, self.tasks[index].id))
    }

    fn start(&mut self, index: usize, main: &Conversation) {
        let from = self.tasks[index]
            .after
            .and_then(|id| self.task(id)?.workspace.as_ref())
            .map(|space| space.branch.clone());
        let home = self.home.clone();
        let (isolated, prepare) = {
            let task = &mut self.tasks[index];
            task.state = State::Running;
            task.urgent = false;
            task.ended = None;
            task.started.get_or_insert_with(Instant::now);
            let isolated = task.steps.iter().any(|step| step.def.worktree);
            let prepare = !(task.workspace.is_some()
                || !isolated
                || !workspace::available(&main.cwd));
            (isolated, prepare)
        };
        let _ = isolated;
        if !prepare {
            return self.begin_task(index, main);
        }
        // Checking out a large repository takes a while.
        let (tx, rx) = channel();
        let (cwd, title) = (main.cwd.clone(), self.tasks[index].title.clone());
        thread::spawn(move || {
            let made = workspace::create(&cwd, &home, &title, from.as_deref());
            if let Err(unwanted) = tx.send(made)
                && let Ok(space) = unwanted.0
            {
                space.discard(&cwd);
            }
        });
        self.tasks[index].phase = Phase::Preparing(rx);
    }

    fn begin_task(&mut self, index: usize, main: &Conversation) {
        let ready = self.ready;
        let started = self.tasks[index].begin(main, ready);
        match started {
            Ok(notices) => self.notices.extend(notices),
            Err(err) => self.finish(index, State::Failed, err),
        }
    }

    fn poll_task(&mut self, index: usize, main: &Conversation) {
        let task = &mut self.tasks[index];
        match &task.phase {
            Phase::Idle => {}
            Phase::Preparing(rx) => match rx.try_recv() {
                Ok(Ok(space)) => {
                    task.workspace = Some(space);
                    return self.begin_task(index, main);
                }
                Ok(Err(err)) => self.finish(index, State::Failed, err),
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
                let failed = {
                    let Some(chat) = step.chat.as_mut() else { return };
                    chat.mode_override = Some(main.mode());
                    chat.poll_llm();
                    chat.poll_tool();
                    let failed = chat.failure.clone().map(|err| {
                        (err.clone(), chat.failure_kind.unwrap_or_else(|| crate::llm::classify_error(&err)))
                    });
                    let succeeded = chat.failure.is_none() && !chat.streaming;
                    if succeeded {
                        step.retries = 0;
                    }
                    failed
                };
                if let Some((err, kind)) = failed {
                    return self.handle_failure(index, kind, err);
                }
                let Some(chat) = step.chat.as_mut() else { return };
                if chat.awaiting() {
                    return;
                }
                if !step.inbox.is_empty() {
                    let text = std::mem::take(&mut step.inbox).join("\n\n");
                    return chat.send_prompt(text, Vec::new(), timestamp());
                }
                step.report = chat
                    .messages
                    .iter()
                    .rev()
                    .find(|message| message.role == Role::Assistant)
                    .map(|message| message.text.trim().to_string());
                match &task.workspace {
                    Some(space) if step.def.worktree => {
                        let (tx, rx) = channel();
                        let (space, id) = (space.clone(), task.id);
                        thread::spawn(move || {
                            let _ = tx.send(space.settle(id));
                        });
                        task.phase = Phase::Settling(rx);
                    }
                    _ => self.hand_off(index),
                }
            }
            Phase::Settling(rx) => match rx.try_recv() {
                Ok(changes) => {
                    task.changes = changes;
                    // A message may have come in while committing.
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
    fn handle_failure(&mut self, index: usize, kind: crate::llm::ErrorKind, err: String) {
        if !kind.can_fallback() {
            return self.finish(index, State::Failed, err);
        }
        let ready = self.ready;
        let task_id = self.tasks[index].id;
        let mut notice = None;
        let mut fatal = None;
        {
            let current = self.tasks[index].current;
            let step = &mut self.tasks[index].steps[current];
            let Some((provider, model)) = step.current_model() else {
                return self.finish(index, State::Failed, err);
            };
            if kind.retryable() && step.retries < MAX_RETRIES {
                if let Some(chat) = step.chat.as_mut() {
                    chat.discard_failed_reply();
                }
                let delay = RETRY_DELAY * (1u32 << step.retries);
                step.retries += 1;
                step.retry_at = Some(Instant::now() + delay);
                return;
            }
            step.record_failed(provider, model, kind.reason());
            loop {
                let Some(next) = next_fallback((provider, model), &step.failed) else {
                    fatal = Some(exhausted_error(kind, &step.failed));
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
                    "Task {task_id}: {old} unavailable ({}), switched to {}",
                    kind.reason(),
                    next.id
                ));
                break;
            }
        }
        if let Some(notice) = notice {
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
                Some(true) => {}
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
        if state != State::Done {
            text.push_str(&self.waiting_on(id));
        }
        self.notices.push(text);
    }
}

#[cfg(test)]
pub mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::app::{App, Screen};
    use crate::catalog::ProviderId;
    use crate::llm::LlmEvent;
    use crate::tools::canonical_block;
    use serde_json::json;

    /// Who asked, and the newest message they were sent.
    type Asked = Arc<Mutex<Vec<(String, String)>>>;

    /// An app whose models answer from `script(who, message)`, outside any
    /// repository so that no worktree is made.
    fn app(script: impl Fn(&str, &str) -> Result<String, String> + Send + Sync + 'static) -> (App, Asked) {
        let mut app = App::new();
        app.screen = Screen::Chat;
        app.provider = ProviderId::Claude;
        app.mode_index = [0; 3];
        app.messages.clear();
        app.cwd = std::env::temp_dir();
        app.board = Board::new(crate::agents::load(&app.cwd, ProviderId::Claude).0, 4, app.cwd.clone());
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
        app.board.active() == 0 && app.board.notices.is_empty() && !app.awaiting()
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

    fn position(asked: &Asked, who: &str, text: &str) -> usize {
        let asked = asked.lock().unwrap();
        asked
            .iter()
            .position(|(name, message)| name == who && message.contains(text))
            .unwrap_or_else(|| panic!("{who} never got {text:?}: {asked:#?}"))
    }

    const PIPELINE: &[&str] = &["coder", "reviewer"];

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
                    canonical_block("list_tasks", &json!({})),
                ]
                .join("\n"),
            })
        });
        create(&mut app, &[("one", &["reviewer"], None)]);
        run_until(&mut app, settled);
        position(&asked, "reviewer", "list_tasks is not available");
        assert!(app.board.tasks[0].steps[0].chat.as_ref().unwrap().messages[2].text.contains("write_file is not"));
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
            app.board.limit = MODELS.len();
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
        app.screen = Screen::Chat;
        app.provider = ProviderId::Claude;
        app.model = crate::catalog::default_model(ProviderId::Claude).id;
        app.mode_index = [0; 3];
        app.messages.clear();
        app.cwd = std::env::temp_dir();
        app.board =
            Board::new(crate::agents::load(&app.cwd, ProviderId::Claude).0, 4, app.cwd.clone());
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
    fn task_fails_when_no_model_in_the_chain_is_available() {
        let (mut app, requests) = model_app(|_| panic!("no model should be called"));
        app.board.ready = |_| false;
        create(&mut app, &[("work", &["coder"], None)]);
        run_until(&mut app, settled);
        assert_eq!(app.board.tasks[0].state, State::Failed);
        let note = &app.board.tasks[0].note;
        assert!(
            note.contains("claude-sonnet-5-6") && note.contains("deepseek-v4.1-flash")
                && note.contains("gemini-helium"),
            "{note}"
        );
        assert!(requests.lock().unwrap().is_empty());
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
            running(2, 1) && running(3, 0) && !app.awaiting()
        });
        app
    }
}
