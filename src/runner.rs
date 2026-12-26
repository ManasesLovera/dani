//! The detached task runner: it owns background tasks so they keep working
//! after the TUI exits. Each session has its own: the TUI talks to it over a
//! Unix socket in a per-session folder, and either side can outlive the other.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::agents;
use crate::catalog::{self, ProviderId};
use crate::config;
use crate::conversation::Conversation;
use crate::question;
use crate::sessions;
use crate::tasks::{Board, BoardState};
use crate::tools::{TaskSpec, ToolCall};

pub const SOCKET_FILE: &str = "runner.sock";
pub const LOCK_FILE: &str = "runner.lock";
pub const PID_FILE: &str = "runner.pid";
const DEFAULT_IDLE_SECS: u64 = 30;

/// Where the runner of a session keeps its socket, lock and log:
/// `$XDG_STATE_HOME/dani/sessions/<id>`, or under `~/.local/state`.
pub fn state_root() -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("state"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("dani-state"));
    base.join("dani").join("sessions")
}

pub fn path_hash(text: &str) -> u64 {
    // FNV-1a keeps two projects or state folders with similar names apart.
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// The Unix socket path. A state directory can be long enough that placing
/// the socket inside it exceeds `sun_path`, so long paths fall back to a short
/// per-user name in the temp directory.
pub fn socket_path(state_dir: &Path) -> PathBuf {
    let inside = state_dir.join(SOCKET_FILE);
    const MAX_SOCKET_PATH: usize = 100;
    if inside.as_os_str().len() < MAX_SOCKET_PATH {
        return inside;
    }
    let uid = unsafe { libc::getuid() };
    let dir = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let key = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    dir.join(format!("dani-{uid}-{:016x}.sock", path_hash(&key.to_string_lossy())))
}

/// Removes a socket file left behind by a runner that is no longer listening.
pub fn clean_stale_socket(state_dir: &Path) -> bool {
    let path = socket_path(state_dir);
    if UnixStream::connect(&path).is_ok() {
        return false;
    }
    fs::remove_file(&path).is_ok()
}

/// Writes the board into its session. A session that was deleted stays so.
fn save_board(base: &Path, id: &str, board: &Board) {
    let state = board.to_state();
    if let Err(err) = sessions::update(base, id, None, |session| session.board = state) {
        eprintln!("dani task runner: could not save the session: {err}");
    }
}

/// A call the main chat makes about the task board, in serializable form.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "call", rename_all = "snake_case")]
pub enum BoardCall {
    SpawnAgent { agent: String, title: String, prompt: String, model: Option<String> },
    CreateTasks { tasks: Vec<TaskSpec> },
    MessageAgent {
        task: usize,
        agent: Option<String>,
        message: String,
        #[serde(default)]
        interrupt: bool,
    },
    SetTaskModel { task: usize, agent: Option<String>, model: String },
    EditTask { task: usize, steps: Vec<String>, start: Option<String> },
    ListTasks,
    StopTask { task: usize },
    DeleteTask { tasks: Vec<usize> },
}

impl BoardCall {
    pub fn from_tool(call: &ToolCall) -> Option<Self> {
        Some(match call {
            ToolCall::SpawnAgent { agent, title, prompt, model } => BoardCall::SpawnAgent {
                agent: agent.clone(),
                title: title.clone(),
                prompt: prompt.clone(),
                model: model.clone(),
            },
            ToolCall::CreateTasks { tasks } => BoardCall::CreateTasks { tasks: tasks.clone() },
            ToolCall::MessageAgent { task, agent, message, interrupt } => BoardCall::MessageAgent {
                task: *task,
                agent: agent.clone(),
                message: message.clone(),
                interrupt: *interrupt,
            },
            ToolCall::SetTaskModel { task, agent, model } => BoardCall::SetTaskModel {
                task: *task,
                agent: agent.clone(),
                model: model.clone(),
            },
            ToolCall::EditTask { task, steps, start } => BoardCall::EditTask {
                task: *task,
                steps: steps.clone(),
                start: start.clone(),
            },
            ToolCall::ListTasks => BoardCall::ListTasks,
            ToolCall::StopTask { task } => BoardCall::StopTask { task: *task },
            ToolCall::DeleteTask { tasks } => BoardCall::DeleteTask { tasks: tasks.clone() },
            _ => return None,
        })
    }

    pub fn into_tool(self) -> ToolCall {
        match self {
            BoardCall::SpawnAgent { agent, title, prompt, model } => {
                ToolCall::SpawnAgent { agent, title, prompt, model }
            }
            BoardCall::CreateTasks { tasks } => ToolCall::CreateTasks { tasks },
            BoardCall::MessageAgent { task, agent, message, interrupt } => {
                ToolCall::MessageAgent { task, agent, message, interrupt }
            }
            BoardCall::SetTaskModel { task, agent, model } => {
                ToolCall::SetTaskModel { task, agent, model }
            }
            BoardCall::EditTask { task, steps, start } => ToolCall::EditTask { task, steps, start },
            BoardCall::ListTasks => ToolCall::ListTasks,
            BoardCall::StopTask { task } => ToolCall::StopTask { task },
            BoardCall::DeleteTask { tasks } => ToolCall::DeleteTask { tasks },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MainContext {
    pub provider: String,
    pub model: String,
    pub effort: String,
    pub mode_index: [usize; 3],
    pub cwd: PathBuf,
    pub path: String,
    /// Settings saved in `/settings`, applied to the runner's board.
    #[serde(default)]
    pub tasks: config::TaskSettings,
    /// The `/guard` switch of the session.
    #[serde(default)]
    pub guardrails: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Snapshot {
        #[serde(default)]
        context: Option<MainContext>,
    },
    Handle { call: BoardCall, context: MainContext },
    Message { task: usize, agent: Option<String>, message: String },
    Stop { task: usize },
    StopAll,
    Shutdown,
    Approve { task: usize, approve: bool },
    /// `None` declines; `Some(text)` is the tool result carrying the answers.
    Answer { task: usize, result: Option<String> },
    SetModel { task: usize, agent: Option<String>, model: Option<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub id: u64,
    pub request: Request,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reply {
    pub id: u64,
    pub kind: ReplyKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReplyKind {
    Snapshot { state: BoardState, notices: Vec<String>, active: usize },
    Result { result: Result<String, String> },
}

/// The TUI's non-blocking connection to the runner: sends go to a worker
/// thread, and replies are read with `try_recv`.
pub struct RunnerClient {
    requests: Sender<(u64, Request)>,
    replies: Receiver<Reply>,
    disconnected: Arc<AtomicBool>,
    next_id: u64,
}

impl RunnerClient {
    pub fn connect(state_dir: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(socket_path(state_dir))?;
        Ok(Self::from_stream(stream))
    }

    pub fn from_stream(stream: UnixStream) -> Self {
        let (requests, request_rx) = mpsc::channel::<(u64, Request)>();
        let (reply_tx, replies) = mpsc::channel::<Reply>();
        let disconnected = Arc::new(AtomicBool::new(false));
        let flag = disconnected.clone();
        thread::spawn(move || {
            let Ok(mut reader_stream) = stream.try_clone() else {
                flag.store(true, Ordering::Relaxed);
                return;
            };
            let mut writer = BufWriter::new(stream);
            let mut reader = BufReader::new(&mut reader_stream);
            for (id, request) in request_rx {
                let Ok(line) = serde_json::to_string(&RequestEnvelope { id, request }) else {
                    continue;
                };
                if writeln!(writer, "{line}").is_err() || writer.flush().is_err() {
                    break;
                }
                let mut answer = String::new();
                match reader.read_line(&mut answer) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let Ok(reply) = serde_json::from_str::<Reply>(&answer) else {
                    break;
                };
                if reply_tx.send(reply).is_err() {
                    break;
                }
            }
            flag.store(true, Ordering::Relaxed);
        });
        Self { requests, replies, disconnected, next_id: 1 }
    }

    pub fn send(&mut self, request: Request) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let _ = self.requests.send((id, request));
        id
    }

    pub fn try_recv(&mut self) -> Option<Reply> {
        match self.replies.try_recv() {
            Ok(reply) => Some(reply),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.disconnected.store(true, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Relaxed)
    }
}

/// Makes sure a runner for the session folder `dir` is listening, starting a
/// detached one that works in `cwd` when needed.
pub fn ensure_supervisor(cwd: &Path, dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    if UnixStream::connect(socket_path(dir)).is_ok() {
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("runner.log"))?;
    let log_err = log.try_clone()?;
    let mut command = Command::new(exe);
    command
        .arg("--task-runner")
        .arg(dir)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    unsafe {
        command.pre_exec(|| {
            // A new session detaches from the terminal, so closing it or
            // sending SIGHUP does not reach the runner.
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    // Reap on exit without blocking the TUI or leaving a zombie behind.
    thread::spawn(move || {
        let _ = child.wait();
    });
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) {
        if UnixStream::connect(socket_path(dir)).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "the task runner did not start",
    ))
}

/// Whether the runner of `state_dir` still runs a dani binary that has since
/// been replaced, so it lacks whatever the new one fixes. Linux only: it reads
/// `/proc`, and answers no where that is missing.
pub fn runs_replaced_binary(state_dir: &Path) -> bool {
    let Ok(pid) = fs::read_to_string(state_dir.join(PID_FILE)) else {
        return false;
    };
    let Ok(pid) = pid.trim().parse::<u32>() else {
        return false;
    };
    fs::read_link(format!("/proc/{pid}/exe"))
        .is_ok_and(|exe| exe.to_string_lossy().ends_with(" (deleted)"))
}

/// Runs the detached runner for a state directory, named after its session. The current directory is
/// the project folder.
pub fn run_supervisor(state_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(state_dir.join(LOCK_FILE))?;
    let locked = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if locked != 0 {
        // Another runner already owns this session.
        return Ok(());
    }

    let cwd = std::env::current_dir()?;
    let saved_config = config::load();
    let provider = saved_config
        .provider
        .as_deref()
        .and_then(ProviderId::from_slug)
        .unwrap_or(ProviderId::OpencodeGo);
    let model = saved_config
        .model
        .as_deref()
        .and_then(|id| catalog::find_model(provider, id))
        .map(|model| model.id)
        .unwrap_or_else(|| catalog::default_model(provider).id);
    let mut main = Conversation::new(provider, model, "medium");
    main.cwd = cwd.clone();
    main.path = crate::display_path(&cwd);

    let (defs, _problems) = agents::load(&cwd, provider);
    let mut board = Board::new(defs, saved_config.worktree_home());
    board.settings = saved_config.tasks.clone();
    let sessions_dir = sessions::base_dir();
    let id = state_dir.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    if let Some(session) = sessions::load(&sessions_dir, id) {
        board.apply_state(session.board);
    }
    board.mark_interrupted();

    // The socket belongs to this lock holder; any file here is stale.
    let sock = socket_path(state_dir);
    if !clean_stale_socket(state_dir) {
        let _ = fs::remove_file(&sock);
    }
    let listener = UnixListener::bind(&sock)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sock, fs::Permissions::from_mode(0o600));
    }
    let _ = fs::write(state_dir.join(PID_FILE), std::process::id().to_string());

    let (requests_tx, requests_rx) = mpsc::channel::<(RequestEnvelope, Sender<ReplyKind>)>();
    let clients = Arc::new(AtomicUsize::new(0));

    {
        let requests_tx = requests_tx.clone();
        let clients = clients.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let requests_tx = requests_tx.clone();
                let clients = clients.clone();
                clients.fetch_add(1, Ordering::SeqCst);
                thread::spawn(move || {
                    serve_connection(stream, &requests_tx);
                    clients.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
    }

    let idle = std::env::var("DANI_RUNNER_IDLE_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_IDLE_SECS));
    let mut idle_since: Option<Instant> = None;
    let mut last_persist = Instant::now();
    let mut inner = Inner { board, main };
    let mut dirty = true;
    let mut shutdown = false;
    let mut was_active = false;
    let mut had_client = false;
    loop {
        while let Ok((envelope, reply)) = requests_rx.try_recv() {
            process_request(&mut inner, envelope.request, &mut dirty, &mut shutdown, reply);
        }
        if shutdown {
            break;
        }
        let active;
        {
            let connected = clients.load(Ordering::SeqCst) > 0;
            if connected && !had_client {
                inner.board.expedite_auto_checks();
            }
            had_client = connected;
            let main = inner.main.clone_settings();
            inner.board.poll_checked(&main, connected);
            active = inner.board.active();
            if active > 0 || inner.board.jobs_pending() || connected {
                idle_since = None;
            } else {
                let since = *idle_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= idle {
                    break;
                }
            }
        }
        // Progress while tasks run; otherwise only when something changed.
        if was_active && active == 0 {
            dirty = true;
        }
        was_active = active > 0;
        if dirty || (active > 0 && last_persist.elapsed() >= Duration::from_millis(500)) {
            save_board(&sessions_dir, id, &inner.board);
            dirty = false;
            last_persist = Instant::now();
        }
        thread::sleep(Duration::from_millis(25));
    }

    // Save one last time and clean up the socket and pid file.
    save_board(&sessions_dir, id, &inner.board);
    let _ = fs::remove_file(&sock);
    if fs::read_to_string(state_dir.join(PID_FILE))
        .ok()
        .is_some_and(|pid| pid.trim() == std::process::id().to_string())
    {
        let _ = fs::remove_file(state_dir.join(PID_FILE));
    }
    // Stop any tool process still running in this runner process.
    crate::process::kill_all();
    // Give the connection thread a moment to flush the last reply.
    thread::sleep(Duration::from_millis(20));
    drop(lock);
    Ok(())
}

/// A second conversation with the same settings, used as the board's point of
/// view while polling; the main chat itself lives in the TUI.
trait SettingsClone {
    fn clone_settings(&self) -> Conversation;
}

impl SettingsClone for Conversation {
    fn clone_settings(&self) -> Conversation {
        let mut copy = Conversation::new(self.provider, self.model, self.effort);
        copy.cwd = self.cwd.clone();
        copy.path = self.path.clone();
        copy.mode_index = self.mode_index;
        copy.mode_override = self.mode_override;
        copy.agent_catalog = self.agent_catalog.clone();
        copy
    }
}

struct Inner {
    board: Board,
    main: Conversation,
}

fn process_request(
    inner: &mut Inner,
    request: Request,
    dirty: &mut bool,
    shutdown: &mut bool,
    reply: Sender<ReplyKind>,
) {
    let kind = match request {
        Request::Snapshot { context } => {
            if let Some(context) = &context {
                apply_context(&mut inner.board, &mut inner.main, context);
            }
            let state = inner.board.to_state();
            let notices = std::mem::take(&mut inner.board.notices);
            let active = inner.board.active();
            ReplyKind::Snapshot { state, notices, active }
        }
        Request::Handle { call, context } => {
            apply_context(&mut inner.board, &mut inner.main, &context);
            *dirty = true;
            if let BoardCall::DeleteTask { tasks } = call {
                let dir = inner.main.cwd.clone();
                let job = inner.board.delete(&tasks, &dir);
                thread::spawn(move || {
                    let result = Ok(job());
                    let _ = reply.send(ReplyKind::Result { result });
                });
                return;
            }
            let call = call.into_tool();
            let result = Ok(inner.board.handle(&call, &inner.main));
            ReplyKind::Result { result }
        }
        Request::Message { task, agent, message } => {
            let result = inner.board.message(task, agent.as_deref(), &message);
            *dirty = true;
            ReplyKind::Result { result }
        }
        Request::Stop { task } => {
            let result = inner.board.stop(task);
            *dirty = true;
            ReplyKind::Result { result }
        }
        Request::StopAll => {
            inner.board.stop_all();
            *dirty = true;
            *shutdown = true;
            ReplyKind::Result { result: Ok("Stopped all tasks.".to_string()) }
        }
        Request::Shutdown => {
            inner.board.stop_all();
            *dirty = true;
            *shutdown = true;
            ReplyKind::Result { result: Ok("Stopped all tasks and the task runner.".to_string()) }
        }
        Request::Approve { task, approve } => {
            let result = approve_task(&mut inner.board, task, approve);
            *dirty = true;
            ReplyKind::Result { result }
        }
        Request::Answer { task, result } => {
            let done = answer_task(&mut inner.board, task, result);
            *dirty = true;
            ReplyKind::Result { result: done }
        }
        Request::SetModel { task, agent, model } => {
            let result = match model.as_deref() {
                Some(model) => inner.board.set_model(task, agent.as_deref(), model, &inner.main),
                None => Err("no model given".to_string()),
            };
            *dirty = true;
            ReplyKind::Result { result }
        }
    };
    let _ = reply.send(kind);
}

fn apply_context(board: &mut Board, main: &mut Conversation, context: &MainContext) {
    board.set_settings(context.tasks.clone());
    let provider = ProviderId::from_slug(&context.provider).unwrap_or(main.provider);
    main.provider = provider;
    main.model = catalog::find_model(provider, &context.model)
        .unwrap_or_else(|| catalog::default_model(provider))
        .id;
    main.effort = ["low", "medium", "high", "xhigh"]
        .into_iter()
        .find(|value| *value == context.effort)
        .unwrap_or("medium");
    main.mode_index = context.mode_index;
    main.guard.switch = context.guardrails;
    if !context.cwd.as_os_str().is_empty() {
        main.cwd = context.cwd.clone();
    }
    if !context.path.is_empty() {
        main.path = context.path.clone();
    }
}

fn approve_task(board: &mut Board, task: usize, approve: bool) -> Result<String, String> {
    let Some(chat) = board.chat_mut(task) else {
        return Err(format!("task {task} has no active agent"));
    };
    let Some(call) = chat.pending_tool.take() else {
        return Err(format!("task {task} is not waiting for approval"));
    };
    let name = call.name();
    if approve {
        chat.approve_tool(call);
        Ok(format!("Approved {name}."))
    } else {
        chat.record_user_denial(&call);
        chat.push_tool_result(format!("User denied {name}."));
        chat.advance_tools();
        Ok(format!("Denied {name}."))
    }
}

fn answer_task(board: &mut Board, task: usize, result: Option<String>) -> Result<String, String> {
    let Some(chat) = board.chat_mut(task) else {
        return Err(format!("task {task} has no active agent"));
    };
    if chat.question.take().is_none() {
        return Err(format!("task {task} is not waiting for an answer"));
    }
    chat.scroll = 0;
    if chat.sandbox_prompt.is_some() {
        chat.answer_sandbox_prompt(result.as_deref());
        return Ok("Answer sent.".to_string());
    }
    match result {
        Some(text) => {
            chat.finish_question_ticket(&text);
            chat.push_tool_result(text);
            chat.advance_tools();
        }
        None => {
            let declined = format!(
                "{} Do nothing that needed their consent; otherwise take the sensible option \
                 and say so in your report.",
                question::DECLINED
            );
            chat.finish_question_ticket(&declined);
            chat.push_tool_result(declined);
            chat.advance_tools();
        }
    }
    Ok("Answer sent.".to_string())
}

fn serve_connection(stream: UnixStream, requests: &Sender<(RequestEnvelope, Sender<ReplyKind>)>) {
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_stream);
    let mut writer = BufWriter::new(stream);
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let envelope = match serde_json::from_str::<RequestEnvelope>(&line) {
            Ok(envelope) => envelope,
            Err(err) => {
                let reply = Reply {
                    id: 0,
                    kind: ReplyKind::Result { result: Err(format!("bad request: {err}")) },
                };
                let Ok(line) = serde_json::to_string(&reply) else { break };
                if writeln!(writer, "{line}").is_err() || writer.flush().is_err() {
                    break;
                }
                continue;
            }
        };
        let id = envelope.id;
        let (reply_tx, reply_rx) = mpsc::channel();
        if requests.send((envelope, reply_tx)).is_err() {
            break;
        }
        let Ok(kind) = reply_rx.recv() else { break };
        let reply = Reply { id, kind };
        let Ok(line) = serde_json::to_string(&reply) else { break };
        if writeln!(writer, "{line}").is_err() || writer.flush().is_err() {
            break;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::catalog::ProviderId;
    use crate::tools::TaskSpec;
    use std::os::unix::net::UnixListener;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dani-runner-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A process registered as the runner of `dir`, and the binary it runs.
    pub(crate) fn fake_runner(dir: &Path) -> (std::process::Child, PathBuf) {
        // `cp` writes the copy, so no other test's fork can hold it open.
        let exe = dir.join("sleep");
        assert!(Command::new("cp").arg("/bin/sleep").arg(&exe).status().unwrap().success());
        let child = Command::new(&exe).arg("30").spawn().unwrap();
        fs::write(dir.join(PID_FILE), child.id().to_string()).unwrap();
        (child, exe)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_runner_whose_binary_was_replaced_is_reported() {
        let dir = temp_dir("replaced");
        assert!(!runs_replaced_binary(&dir));
        let (mut child, exe) = fake_runner(&dir);
        assert!(!runs_replaced_binary(&dir));
        // An update unlinks the old binary and writes a new one.
        fs::remove_file(&exe).unwrap();
        assert!(runs_replaced_binary(&dir));
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_dir_all(&dir);
    }

    fn main_chat(dir: &Path) -> Conversation {
        let mut chat = Conversation::new(ProviderId::Claude, catalog::default_model(ProviderId::Claude).id, "medium");
        chat.cwd = dir.to_path_buf();
        chat.path = crate::display_path(dir);
        chat
    }

    fn board_for(dir: &Path) -> Board {
        let (defs, _) = agents::load(dir, ProviderId::Claude);
        let mut board = Board::new(defs, dir.join("trees"));
        board.ready = |_| true;
        board
    }

    fn task_spec(title: &str) -> TaskSpec {
        TaskSpec {
            title: title.to_string(),
            prompt: format!("do {title}"),
            steps: vec!["general".to_string()],
            after: None,
        }
    }

    #[test]
    fn the_board_survives_a_restart_in_its_session_and_numbers_keep_rising() {
        let dir = temp_dir("state");
        let base = dir.join("sessions");
        let project = dir.join("project");
        fs::create_dir_all(&project).unwrap();
        let main = main_chat(&project);
        let mut board = board_for(&project);
        let result = board.handle(
            &ToolCall::CreateTasks { tasks: vec![task_spec("one"), task_spec("two")] },
            &main,
        );
        assert!(result.starts_with("Started"), "{result}");
        assert_eq!(board.to_state().next_id, 3);
        // The runner never makes a session, so a deleted one stays deleted.
        save_board(&base, "0a", &board);
        assert!(sessions::load(&base, "0a").is_none());
        sessions::update(&base, "0a", Some(&project), |_| {}).unwrap();
        save_board(&base, "0a", &board);

        let loaded = sessions::load(&base, "0a").expect("session reloads").board;
        let mut restored = board_for(&project);
        restored.apply_state(loaded);
        assert_eq!(restored.tasks.len(), 2);
        assert_eq!(restored.tasks[0].title, "one");
        assert_eq!(restored.tasks[1].id, 2);
        assert_eq!(restored.to_state().next_id, 3);

        let result = restored.handle(&ToolCall::CreateTasks { tasks: vec![task_spec("three")] }, &main);
        assert!(result.starts_with("Started"), "{result}");
        assert_eq!(restored.tasks.last().unwrap().id, 3);
        assert_eq!(restored.to_state().next_id, 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_sockets_are_cleaned_up() {
        let dir = temp_dir("stale");
        let state = dir.join("state");
        fs::create_dir_all(&state).unwrap();
        let sock = socket_path(&state);
        {
            let listener = UnixListener::bind(&sock).unwrap();
            drop(listener);
        }
        assert!(sock.exists());
        assert!(clean_stale_socket(&state));
        assert!(!sock.exists());
        // Calling it again is harmless.
        assert!(!clean_stale_socket(&state));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_and_server_exchange_requests() {
        let dir = temp_dir("ipc");
        let sock = dir.join("runner.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = BufWriter::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let envelope: RequestEnvelope = serde_json::from_str(&line).unwrap();
            assert!(matches!(envelope.request, Request::Snapshot { .. }));
            let reply = Reply {
                id: envelope.id,
                kind: ReplyKind::Result { result: Ok("round trip".to_string()) },
            };
            writeln!(writer, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
            writer.flush().unwrap();
        });
        let stream = UnixStream::connect(&sock).unwrap();
        let mut client = RunnerClient::from_stream(stream);
        client.send(Request::Snapshot { context: None });
        let reply = loop {
            if let Some(reply) = client.try_recv() {
                break reply;
            }
            thread::sleep(Duration::from_millis(5));
        };
        server.join().unwrap();
        assert_eq!(reply.id, 1);
        match reply.kind {
            ReplyKind::Result { result } => assert_eq!(result.unwrap(), "round trip"),
            _ => panic!("wrong reply"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn long_state_paths_still_fit_a_unix_socket() {
        let dir = temp_dir("longsocket");
        let long = dir.join("a".repeat(140));
        let sock = socket_path(&long);
        assert!(sock.as_os_str().len() < 108, "{} bytes: {}", sock.as_os_str().len(), sock.display());
        fs::create_dir_all(&long).unwrap();
        let listener = UnixListener::bind(&sock).unwrap();
        drop(listener);
        let _ = fs::remove_file(&sock);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn message_interrupt_round_trips_through_board_calls() {
        for interrupt in [false, true] {
            let call = ToolCall::MessageAgent {
                task: 3,
                agent: Some("coder".into()),
                message: "stop".into(),
                interrupt,
            };
            let board = BoardCall::from_tool(&call).expect("board call");
            let encoded = serde_json::to_string(&board).unwrap();
            let decoded: BoardCall = serde_json::from_str(&encoded).unwrap();
            match decoded.into_tool() {
                ToolCall::MessageAgent { task: 3, agent: Some(agent), message, interrupt: back } => {
                    assert_eq!((agent.as_str(), message.as_str(), back), ("coder", "stop", interrupt));
                }
                other => panic!("expected message_agent, got {other:?}"),
            }
        }
    }

    #[test]
    fn edit_task_round_trips_through_board_calls_and_the_supervisor() {
        let call = ToolCall::EditTask {
            task: 2,
            steps: vec!["general".into(), "coder#2".into()],
            start: Some("coder#2".into()),
        };
        let board_call = BoardCall::from_tool(&call).expect("board call");
        let encoded = serde_json::to_string(&board_call).unwrap();
        assert!(encoded.contains("\"call\":\"edit_task\""), "{encoded}");
        let decoded: BoardCall = serde_json::from_str(&encoded).unwrap();
        match decoded.into_tool() {
            ToolCall::EditTask { task: 2, steps, start } => {
                assert_eq!(steps, ["general", "coder#2"]);
                assert_eq!(start.as_deref(), Some("coder#2"));
            }
            other => panic!("expected edit_task, got {other:?}"),
        }

        let dir = temp_dir("edit");
        let project = dir.join("project");
        fs::create_dir_all(&project).unwrap();
        let main = main_chat(&project);
        let mut board = board_for(&project);
        board.handle(&ToolCall::CreateTasks { tasks: vec![task_spec("one")] }, &main);
        let mut inner = Inner { board, main };
        let (mut dirty, mut shutdown) = (false, false);
        let (reply, replies) = mpsc::channel();
        process_request(
            &mut inner,
            Request::Handle {
                call: BoardCall::EditTask {
                    task: 1,
                    steps: vec!["general".into(), "reviewer".into()],
                    start: Some("reviewer".into()),
                },
                context: MainContext::default(),
            },
            &mut dirty,
            &mut shutdown,
            reply,
        );
        match replies.recv().unwrap() {
            ReplyKind::Result { result } => {
                let result = result.unwrap();
                assert!(result.contains("queued at step 1 (reviewer)"), "{result}");
            }
            _ => panic!("expected a result"),
        }
        assert!(dirty);
        let task = inner.board.task(1).unwrap();
        assert_eq!(
            task.steps.iter().map(|step| step.worker.as_str()).collect::<Vec<_>>(),
            ["general", "reviewer"]
        );
        assert_eq!(task.current, 1);
        // The snapshot mirrors the edit back to the TUI.
        let state = inner.board.to_state();
        assert_eq!(state.tasks[0].current, 1);
        assert_eq!(state.tasks[0].steps[1].worker, "reviewer");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn supervisor_deletes_and_switches_models_through_requests() {
        let dir = temp_dir("requests");
        let project = dir.join("project");
        fs::create_dir_all(&project).unwrap();
        let main = main_chat(&project);
        let mut board = board_for(&project);
        board.handle(
            &ToolCall::CreateTasks { tasks: vec![task_spec("one"), task_spec("two")] },
            &main,
        );
        board.tasks[0].state = crate::tasks::State::Done;
        let mut inner = Inner { board, main };
        let mut dirty = false;
        let mut shutdown = false;

        // Switching a model goes through Board::set_model with main's provider.
        let (reply, replies) = mpsc::channel();
        process_request(
            &mut inner,
            Request::Handle {
                call: BoardCall::SetTaskModel {
                    task: 2,
                    agent: None,
                    model: "deepseek-v4.1-flash".into(),
                },
                context: MainContext {
                    provider: "opencode-go".into(),
                    model: "deepseek-v4.1-flash".into(),
                    effort: "medium".into(),
                    mode_index: [0; 3],
                    cwd: project.clone(),
                    path: crate::display_path(&project),
                    tasks: config::TaskSettings::default(),
                    guardrails: None,
                },
            },
            &mut dirty,
            &mut shutdown,
            reply,
        );
        match replies.recv().unwrap() {
            ReplyKind::Result { result } => {
                assert!(result.unwrap().contains("deepseek-v4.1-flash"));
            }
            _ => panic!("expected a result"),
        }
        assert!(inner.board.tasks[1].steps[0].worker.contains("deepseek-v4.1-flash"));

        // Deleting ends the task on the board and reports what the job did.
        let (reply, replies) = mpsc::channel();
        process_request(
            &mut inner,
            Request::Handle {
                call: BoardCall::DeleteTask { tasks: vec![1] },
                context: MainContext::default(),
            },
            &mut dirty,
            &mut shutdown,
            reply,
        );
        assert!(inner.board.task(1).is_none());
        match replies.recv_timeout(Duration::from_secs(5)).unwrap() {
            ReplyKind::Result { result } => assert_eq!(result.unwrap(), "Task 1 deleted."),
            _ => panic!("expected a result"),
        }
        assert!(inner.board.task(2).is_some());
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn task_settings_from_the_tui_reach_the_runner_board() {
        let dir = temp_dir("settings-sync");
        let project = dir.join("project");
        fs::create_dir_all(&project).unwrap();
        let main = main_chat(&project);
        let board = board_for(&project);
        let mut inner = Inner { board, main };
        let mut dirty = false;
        let mut shutdown = false;
        // A task created before the settings change keeps its own model.
        let before = inner.board.handle(
            &ToolCall::CreateTasks {
                tasks: vec![TaskSpec {
                    title: "before".into(),
                    prompt: "do it".into(),
                    steps: vec!["coder".into()],
                    after: None,
                }],
            },
            &inner.main,
        );
        assert!(before.starts_with("Started"), "{before}");
        let old_model = inner.board.tasks[0].steps[0].model().unwrap().id;
        assert_eq!(old_model, "claude-sonnet-5-6");
        let tasks = config::TaskSettings {
            default_general: Some("opencode-go/glm-5.4".into()),
            default_coder: Some("antigravity/gemini-helium".into()),
            auto_squash_merge: true,
            ..config::TaskSettings::default()
        };

        let (reply, replies) = mpsc::channel();
        process_request(
            &mut inner,
            Request::Snapshot {
                context: Some(MainContext {
                    provider: "claude".into(),
                    model: "claude-sonnet-5-6".into(),
                    effort: "medium".into(),
                    mode_index: [0; 3],
                    cwd: project.clone(),
                    path: crate::display_path(&project),
                    tasks: tasks.clone(),
                    guardrails: None,
                }),
            },
            &mut dirty,
            &mut shutdown,
            reply,
        );
        assert!(matches!(replies.recv().unwrap(), ReplyKind::Snapshot { .. }));
        assert_eq!(inner.board.settings, tasks);

        // A task created afterwards defaults each role to the saved model.
        let result = inner.board.handle(
            &ToolCall::CreateTasks {
                tasks: vec![TaskSpec {
                    title: "configured".into(),
                    prompt: "do it".into(),
                    steps: vec!["general".into(), "coder".into(), "reviewer".into()],
                    after: None,
                }],
            },
            &inner.main,
        );
        assert!(result.starts_with("Started"), "{result}");
        assert_eq!(inner.board.tasks[0].steps[0].model().unwrap().id, old_model);
        let step_model = |step: usize| {
            let model = inner.board.tasks[1].steps[step].model().unwrap();
            (model.provider, model.id)
        };
        assert_eq!(step_model(0), (ProviderId::OpencodeGo, "glm-5.4"));
        assert_eq!(step_model(1), (ProviderId::Antigravity, "gemini-helium"));
        assert_eq!(step_model(2), (ProviderId::Claude, "claude-sonnet-5-6"));
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn supervisor_poll_honors_kill_switch_for_cyber_tasks_only() {
        let dir = temp_dir("kill-switch");
        let project = dir.join("project");
        fs::create_dir_all(&project).unwrap();
        let state = dir.join("state");
        let mut main = main_chat(&project);
        main.cyber_state_root = state.clone();
        let cyber = TaskSpec {
            title: "scan".into(),
            prompt: "scan".into(),
            steps: vec!["cyber".into()],
            after: None,
        };
        let coder = TaskSpec {
            title: "code".into(),
            prompt: "code".into(),
            steps: vec!["coder".into()],
            after: None,
        };
        let mut board = board_for(&project);
        board.handle(
            &ToolCall::CreateTasks { tasks: vec![cyber.clone(), coder] },
            &main,
        );
        crate::governor::set_global_stop(&state).unwrap();
        let stopped = board.stop_cyber_for_kill_switch(&main);
        assert_eq!(stopped, 1);
        assert_eq!(board.tasks[0].state, crate::tasks::State::Stopped);
        assert_eq!(board.tasks[1].state, crate::tasks::State::Queued);
        assert!(
            board.notices.iter().any(|notice| notice.contains("kill switch")),
            "{:?}",
            board.notices
        );
        crate::governor::clear_global_stop(&state).unwrap();

        // The same observation runs at the start of poll_checked, the loop
        // the detached supervisor calls every tick.
        let mut board = board_for(&project);
        board.handle(&ToolCall::CreateTasks { tasks: vec![cyber] }, &main);
        crate::governor::set_global_stop(&state).unwrap();
        board.poll_checked(&main, false);
        assert_eq!(board.tasks[0].state, crate::tasks::State::Stopped);
        crate::governor::clear_global_stop(&state).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
