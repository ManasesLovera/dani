//! The detached task runner: it owns background tasks so they keep working
//! after the TUI exits. Each session has its own: the TUI talks to it over a
//! Unix socket in a per-session folder, and either side can outlive the other.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::agents;
use crate::catalog::{self, ProviderId};
use crate::config;
use crate::conversation::Conversation;
use crate::question;
use crate::runlog::{LOG_FILE, RunLog};
use crate::sessions;
use crate::tasks::{Board, BoardState};
use crate::tools::{TaskSpec, ToolCall};

pub const SOCKET_FILE: &str = "runner.sock";
pub const LOCK_FILE: &str = "runner.lock";
pub const PID_FILE: &str = "runner.pid";
const DEFAULT_IDLE_SECS: u64 = 30;
/// Bumped when requests or replies change. A runner that does not know
/// `Hello` speaks protocol 0.
pub const PROTOCOL_VERSION: u32 = 1;
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// How `disconnect_reason` starts when the runner is alive but its reply could
/// not be read.
pub const UNREADABLE_REPLY: &str = "the task runner sent a reply this dani cannot read";

/// Tells one build of dani from another: the version, and the modification
/// time and size of the running executable.
pub fn build_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        // `/proc/self/exe` still names this binary after it was replaced.
        let meta = fs::metadata("/proc/self/exe")
            .or_else(|_| std::env::current_exe().and_then(fs::metadata));
        let stamp = meta.ok().map_or_else(String::new, |meta| {
            let modified = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |since| since.as_nanos());
            format!("-{modified}-{}", meta.len())
        });
        format!("{}{stamp}", env!("CARGO_PKG_VERSION"))
    })
}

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
fn save_board(base: &Path, id: &str, board: &Board) -> Result<(), String> {
    let state = board.to_state();
    sessions::update(base, id, None, |session| session.board = state).map_err(|err| err.to_string())
}

/// `save_board`, logging each distinct failure once.
fn persist(base: &Path, id: &str, board: &Board, last_error: &mut Option<String>) {
    let error = save_board(base, id, board).err();
    if error != *last_error
        && let Some(error) = &error
    {
        eprintln!("dani task runner: could not save the session: {error}");
        board.log.event("save_failed", &[("error", error)]);
    }
    *last_error = error;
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
    /// The TUI's copy of the task settings. Only runners of older builds apply
    /// it; this one reads `config.toml` itself.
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
    Hello { protocol: u32, build: String },
    /// `model` is `provider/id`; none keeps the step's model.
    Restart { task: usize, step: Option<usize>, model: Option<String> },
    /// Stops the task only while it is still at `step`.
    StopStep { task: usize, step: usize },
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
    Hello { protocol: u32, build: String, active: usize, busy: bool },
}

/// The TUI's non-blocking connection to the runner: sends go to a worker
/// thread, and replies are read with `try_recv`.
pub struct RunnerClient {
    requests: Sender<(u64, Request)>,
    replies: Receiver<Reply>,
    disconnected: Arc<AtomicBool>,
    reason: Arc<Mutex<Option<String>>>,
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
        let reason = Arc::new(Mutex::new(None));
        let why = reason.clone();
        thread::spawn(move || {
            let lost = |text: String| {
                if let Ok(mut why) = why.lock() {
                    *why = Some(text);
                }
                flag.store(true, Ordering::Relaxed);
            };
            let Ok(mut reader_stream) = stream.try_clone() else {
                return lost("the connection could not be set up".to_string());
            };
            let mut writer = BufWriter::new(stream);
            let mut reader = BufReader::new(&mut reader_stream);
            for (id, request) in request_rx {
                let Ok(line) = serde_json::to_string(&RequestEnvelope { id, request }) else {
                    continue;
                };
                if let Err(err) = writeln!(writer, "{line}").and_then(|()| writer.flush()) {
                    return lost(format!("could not write to the task runner: {err}"));
                }
                let mut answer = String::new();
                match reader.read_line(&mut answer) {
                    Ok(0) => return lost("the task runner closed the connection".to_string()),
                    Err(err) => return lost(format!("could not read from the task runner: {err}")),
                    Ok(_) => {}
                }
                let mut reply = match serde_json::from_str::<Reply>(&answer) {
                    Ok(reply) => reply,
                    Err(err) => {
                        return lost(format!(
                            "{UNREADABLE_REPLY} ({:?} at column {})",
                            err.classify(),
                            err.column()
                        ));
                    }
                };
                // Requests are answered in turn, so an error with no id is
                // about the one just sent; older runners send those.
                if reply.id == 0 && matches!(reply.kind, ReplyKind::Result { result: Err(_) }) {
                    reply.id = id;
                }
                if reply_tx.send(reply).is_err() {
                    break;
                }
            }
            flag.store(true, Ordering::Relaxed);
        });
        Self { requests, replies, disconnected, reason, next_id: 1 }
    }

    /// Why the connection was lost, when it is known.
    pub fn disconnect_reason(&self) -> Option<String> {
        self.reason.lock().ok().and_then(|reason| reason.clone())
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

/// What `ensure_supervisor` found or started.
#[derive(Debug, Default)]
pub struct Connection {
    /// The runner is another build, kept because it is busy.
    pub outdated: bool,
    pub protocol: u32,
    /// Notices taken from an old runner while asking about its tasks.
    pub notices: Vec<String>,
    /// An idle runner of another build was replaced.
    pub restarted: bool,
}

struct Probe {
    protocol: u32,
    build: String,
    busy: bool,
    notices: Vec<String>,
    stream: UnixStream,
}

impl Probe {
    fn outdated(&self) -> bool {
        self.protocol != PROTOCOL_VERSION || self.build != build_id()
    }
}

/// Sends one request and reads its reply; none when the runner hung up.
fn ask(stream: &mut UnixStream, id: u64, request: Request) -> io::Result<Option<ReplyKind>> {
    let line = serde_json::to_string(&RequestEnvelope { id, request })?;
    writeln!(stream, "{line}")?;
    let mut answer = String::new();
    // One reply per request, so the buffer never holds part of the next.
    if BufReader::new(stream).read_line(&mut answer)? == 0 {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str::<Reply>(&answer)?.kind))
}

/// Asks a listening runner what it is; none when there is none.
fn probe(dir: &Path) -> io::Result<Option<Probe>> {
    let Ok(mut stream) = UnixStream::connect(socket_path(dir)) else {
        return Ok(None);
    };
    stream.set_read_timeout(Some(PROBE_TIMEOUT))?;
    stream.set_write_timeout(Some(PROBE_TIMEOUT))?;
    let silent = |err: io::Error| {
        let pid = fs::read_to_string(dir.join(PID_FILE)).unwrap_or_default();
        io::Error::new(
            err.kind(),
            format!(
                "the task runner (pid {}) is not responding: {err}; see {}",
                pid.trim(),
                dir.join(LOG_FILE).display()
            ),
        )
    };
    let hello = Request::Hello { protocol: PROTOCOL_VERSION, build: build_id().to_string() };
    let (protocol, build, busy, notices) = match ask(&mut stream, 1, hello).map_err(silent)? {
        None => return Ok(None),
        Some(ReplyKind::Hello { protocol, build, busy, .. }) => (protocol, build, busy, Vec::new()),
        // It does not know `Hello`.
        Some(_) => {
            match ask(&mut stream, 2, Request::Snapshot { context: None }).map_err(silent)? {
                Some(ReplyKind::Snapshot { active, notices, .. }) => {
                    (0, String::new(), active > 0, notices)
                }
                _ => (0, String::new(), true, Vec::new()),
            }
        }
    };
    Ok(Some(Probe { protocol, build, busy, notices, stream }))
}

/// Whether a runner still owns the session folder `dir`, even one too busy to
/// answer: something listens, or the lock is held.
pub fn is_alive(dir: &Path) -> bool {
    if UnixStream::connect(socket_path(dir)).is_ok() {
        return true;
    }
    // Closing the file gives the lock up again.
    OpenOptions::new().write(true).open(dir.join(LOCK_FILE)).is_ok_and(|lock| {
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) != 0 }
    })
}

/// Says what the runner listening for `dir` is, without starting or replacing
/// one; none when there is none.
pub fn inspect(dir: &Path) -> io::Result<Option<Connection>> {
    Ok(probe(dir)?.map(|found| Connection {
        outdated: found.outdated(),
        protocol: found.protocol,
        notices: found.notices,
        restarted: false,
    }))
}

/// Waits for a runner that is shutting down to let go of its lock; a new one
/// started before that would exit at once.
fn wait_unlocked(dir: &Path) -> io::Result<()> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK_FILE))?;
    let started = Instant::now();
    // Closing the file gives the lock up again.
    while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        if started.elapsed() >= Duration::from_secs(5) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the old task runner did not stop"));
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// Makes sure a runner for the session folder `dir` is listening, starting a
/// detached one that works in `cwd` when needed. An idle runner of another
/// build is replaced.
pub fn ensure_supervisor(cwd: &Path, dir: &Path) -> io::Result<Connection> {
    fs::create_dir_all(dir)?;
    let mut connection = Connection::default();
    if let Some(mut found) = probe(dir)? {
        connection.notices = std::mem::take(&mut found.notices);
        if !found.outdated() || found.busy {
            connection.outdated = found.outdated();
            connection.protocol = found.protocol;
            return Ok(connection);
        }
        ask(&mut found.stream, 3, Request::Shutdown)?;
        wait_unlocked(dir)?;
        connection.restarted = true;
    }
    spawn_supervisor(cwd, dir)?;
    connection.protocol = PROTOCOL_VERSION;
    Ok(connection)
}

fn spawn_supervisor(cwd: &Path, dir: &Path) -> io::Result<()> {
    let mut exe = std::env::current_exe()?;
    // After a rebuild the path reads `… (deleted)`, but this still runs.
    if !exe.exists() && cfg!(target_os = "linux") {
        exe = PathBuf::from("/proc/self/exe");
    }
    let path = dir.join(LOG_FILE);
    let failed = |kind, why: String| {
        io::Error::new(kind, format!("{why}; see {}", path.display()))
    };
    let log = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new().create(true).append(true).mode(0o600).open(&path)?
    };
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
    let mut child = command
        .spawn()
        .map_err(|err| failed(err.kind(), format!("could not start the task runner: {err}")))?;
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
    Err(failed(io::ErrorKind::TimedOut, "the task runner did not start".to_string()))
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
/// the project folder. Setting `terminate` stops it as a signal would.
pub fn run_supervisor(state_dir: &Path, terminate: &AtomicBool) -> io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let log = RunLog::runner(state_dir);
    let lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(state_dir.join(LOCK_FILE))?;
    let locked = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if locked != 0 {
        // Another runner already owns this session.
        log.event("lock_held", &[]);
        return Ok(());
    }
    let panics = log.clone();
    // Only the location: a panic message can quote a prompt, and the default
    // hook would write it to stderr, which is `runner.log` too.
    std::panic::set_hook(Box::new(move |info| {
        let at = info.location().map(ToString::to_string).unwrap_or_default();
        panics.event("panic", &[("at", &at)]);
    }));
    if state_dir.join(PID_FILE).exists() {
        log.event("previous_runner_did_not_stop_cleanly", &[]);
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

    let (defs, problems) = agents::load(&cwd, provider);
    for problem in &problems {
        log.event("agent_definition", &[("error", problem)]);
    }
    let mut board = Board::new(defs, saved_config.worktree_home());
    board.log = log.clone();
    let sessions_dir = sessions::base_dir();
    let id = state_dir.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    match sessions::load(&sessions_dir, id) {
        Some(session) => board.apply_state(session.board),
        None => log.event("session_not_read", &[("session", id)]),
    }
    let interrupted = board.active();
    if interrupted > 0 {
        log.event("tasks_interrupted", &[("count", &interrupted.to_string())]);
    }
    board.mark_interrupted();
    board.log_changes();
    log.event(
        "runner_start",
        &[
            ("build", build_id()),
            ("protocol", &PROTOCOL_VERSION.to_string()),
            ("tasks", &board.tasks.len().to_string()),
        ],
    );

    let mut settings = SettingsWatch::new(config::config_path());
    settings.refresh(&mut board);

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
        let log = log.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let requests_tx = requests_tx.clone();
                let clients = clients.clone();
                let log = log.clone();
                clients.fetch_add(1, Ordering::SeqCst);
                thread::spawn(move || {
                    serve_connection(stream, &requests_tx, &log);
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
    let mut save_error = None;
    let reason = loop {
        if terminate.load(Ordering::Relaxed) {
            break "signal";
        }
        let pass = Instant::now();
        while let Ok((envelope, reply)) = requests_rx.try_recv() {
            // A client that just saved them may be asking for a task.
            settings.refresh(&mut inner.board);
            process_request(&mut inner, envelope.request, &mut dirty, &mut shutdown, reply);
        }
        if shutdown {
            break "request";
        }
        let active;
        {
            let connected = clients.load(Ordering::SeqCst) > 0;
            if connected && !had_client {
                inner.board.expedite_auto_checks();
            }
            had_client = connected;
            settings.refresh(&mut inner.board);
            let main = inner.main.clone_settings();
            inner.board.poll_checked(&main, connected);
            active = inner.board.active();
            if active > 0 || inner.board.jobs_pending() || connected {
                idle_since = None;
            } else {
                let since = *idle_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= idle {
                    break "idle";
                }
            }
        }
        // Progress while tasks run; otherwise only when something changed.
        if was_active && active == 0 {
            dirty = true;
        }
        was_active = active > 0;
        if dirty || (active > 0 && last_persist.elapsed() >= Duration::from_millis(500)) {
            persist(&sessions_dir, id, &inner.board, &mut save_error);
            dirty = false;
            last_persist = Instant::now();
        }
        if pass.elapsed() > Duration::from_secs(2) {
            log.event("slow_loop", &[("ms", &pass.elapsed().as_millis().to_string())]);
        }
        thread::sleep(Duration::from_millis(25));
    };

    // Save one last time and clean up the socket and pid file.
    persist(&sessions_dir, id, &inner.board, &mut save_error);
    if !inner.board.notices.is_empty() {
        let count = inner.board.notices.len().to_string();
        log.event("notices_dropped", &[("count", &count)]);
    }
    log.event("runner_stop", &[("reason", reason)]);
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

/// Keeps the board's task settings in step with `config.toml`, their only
/// source: clients may hold stale copies.
struct SettingsWatch {
    path: Option<PathBuf>,
    /// The file as last looked at; none before the first look.
    seen: Option<Option<FileStamp>>,
}

/// Inode, size and change time: any write or replacement moves one of them.
type FileStamp = (u64, u64, i64, i64);

impl SettingsWatch {
    fn new(path: Option<PathBuf>) -> Self {
        Self { path, seen: None }
    }

    /// Reloads the settings if the file changed. A file that is missing or
    /// cannot be read or parsed leaves the last good ones in place.
    fn refresh(&mut self, board: &mut Board) {
        let Some(path) = &self.path else { return };
        let stamp = fs::metadata(path)
            .ok()
            .map(|meta| (meta.ino(), meta.len(), meta.ctime(), meta.ctime_nsec()));
        if self.seen == Some(stamp) {
            return;
        }
        let first = self.seen.replace(stamp).is_none();
        match config::load_tasks(path) {
            Ok(settings) if first || settings != board.settings => {
                board.set_settings(settings);
                log_settings(board);
            }
            Ok(_) => {}
            Err(err) => {
                // No file at start just means the defaults.
                if !(first && err.kind() == io::ErrorKind::NotFound) {
                    board.log.event("settings_reload_failed", &[("error", &err.to_string())]);
                }
                if first {
                    log_settings(board);
                }
            }
        }
    }
}

fn log_settings(board: &Board) {
    let settings = &board.settings;
    let flag = |on: bool| if on { "true" } else { "false" };
    let model = |role| settings.role_default(role).unwrap_or("default");
    board.log.event(
        "task_settings",
        &[
            ("auto_squash_merge", flag(settings.auto_squash_merge)),
            ("auto_clean_worktree", flag(settings.auto_clean_worktree)),
            ("default_general", model("general")),
            ("default_coder", model("coder")),
            ("default_reviewer", model("reviewer")),
        ],
    );
}

struct Inner {
    board: Board,
    main: Conversation,
}

/// The name, call and tasks of a request worth logging.
fn describe(request: &Request) -> Option<(&'static str, &'static str, String)> {
    let one = |task: &usize| task.to_string();
    Some(match request {
        Request::Snapshot { .. } | Request::Hello { .. } => return None,
        Request::Handle { call, .. } => {
            let (name, tasks) = match call {
                BoardCall::SpawnAgent { .. } => ("spawn_agent", String::new()),
                BoardCall::CreateTasks { .. } => ("create_tasks", String::new()),
                BoardCall::MessageAgent { task, .. } => ("message_agent", one(task)),
                BoardCall::SetTaskModel { task, .. } => ("set_task_model", one(task)),
                BoardCall::EditTask { task, .. } => ("edit_task", one(task)),
                BoardCall::ListTasks => ("list_tasks", String::new()),
                BoardCall::StopTask { task } => ("stop_task", one(task)),
                BoardCall::DeleteTask { tasks } => (
                    "delete_task",
                    tasks.iter().map(ToString::to_string).collect::<Vec<_>>().join(","),
                ),
            };
            ("handle", name, tasks)
        }
        Request::Message { task, .. } => ("message", "", one(task)),
        Request::Stop { task } => ("stop", "", one(task)),
        Request::StopAll => ("stop_all", "", String::new()),
        Request::Shutdown => ("shutdown", "", String::new()),
        Request::Approve { task, .. } => ("approve", "", one(task)),
        Request::Answer { task, .. } => ("answer", "", one(task)),
        Request::SetModel { task, .. } => ("set_model", "", one(task)),
        Request::Restart { task, .. } => ("restart", "", one(task)),
        Request::StopStep { task, .. } => ("stop_step", "", one(task)),
    })
}

fn log_result(
    log: &RunLog,
    (op, call, tasks): &(&str, &str, String),
    result: &Result<String, String>,
) {
    let mut fields = vec![("op", *op)];
    if !call.is_empty() {
        fields.push(("call", call));
    }
    if !tasks.is_empty() {
        fields.push(("task", tasks));
    }
    match result {
        Ok(_) => fields.push(("result", "ok")),
        Err(err) => fields.extend([("result", "error"), ("error", err)]),
    }
    log.event("request", &fields);
}

fn process_request(
    inner: &mut Inner,
    request: Request,
    dirty: &mut bool,
    shutdown: &mut bool,
    reply: Sender<ReplyKind>,
) {
    let described = describe(&request);
    let kind = match request {
        Request::Hello { .. } => ReplyKind::Hello {
            protocol: PROTOCOL_VERSION,
            build: build_id().to_string(),
            active: inner.board.active(),
            busy: inner.board.active() > 0 || inner.board.jobs_pending(),
        },
        Request::Restart { task, step, model } => {
            let result = inner.board.restart(task, step, model.as_deref(), &inner.main);
            *dirty = true;
            ReplyKind::Result { result }
        }
        Request::StopStep { task, step } => {
            let result = inner.board.stop_step(task, step);
            *dirty = true;
            ReplyKind::Result { result }
        }
        Request::Snapshot { context } => {
            if let Some(context) = &context {
                apply_context(&mut inner.main, context);
            }
            let state = inner.board.to_state();
            let notices = std::mem::take(&mut inner.board.notices);
            let active = inner.board.active();
            ReplyKind::Snapshot { state, notices, active }
        }
        Request::Handle { call, context } => {
            apply_context(&mut inner.main, &context);
            *dirty = true;
            if let BoardCall::DeleteTask { tasks } = call {
                let dir = inner.main.cwd.clone();
                let job = inner.board.delete(&tasks, &dir);
                let log = inner.board.log.clone();
                thread::spawn(move || {
                    let text = job();
                    let result = match text.strip_prefix("Error: ") {
                        Some(err) => Err(err.to_string()),
                        None => Ok(text),
                    };
                    if let Some(described) = &described {
                        log_result(&log, described, &result);
                    }
                    let _ = reply.send(ReplyKind::Result { result });
                });
                return;
            }
            let call = call.into_tool();
            let result = inner.board.try_handle(&call, &inner.main);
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
    if let (Some(described), ReplyKind::Result { result }) = (&described, &kind) {
        log_result(&inner.board.log, described, result);
    }
    inner.board.log_changes();
    let _ = reply.send(kind);
}

fn apply_context(main: &mut Conversation, context: &MainContext) {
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

/// The reply to a line that is not a request this runner knows, under the
/// line's own id so its sender can match it.
fn bad_request(line: &str, err: &serde_json::Error, log: &RunLog) -> Reply {
    let value: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
    let id = value["id"].as_u64().unwrap_or(0);
    // Only names: serde's message can quote prompt text.
    let name = |value: &serde_json::Value| {
        value
            .as_str()
            .filter(|name| {
                (1..=40).contains(&name.len())
                    && name.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            })
            .unwrap_or("")
            .to_string()
    };
    let request = &value["request"];
    let (op, call) = (name(&request["op"]), name(&request["call"]["call"]));
    log.event(
        "bad_request",
        &[
            ("id", &id.to_string()),
            ("op", &op),
            ("call", &call),
            ("kind", &format!("{:?}", err.classify())),
            ("line", &err.line().to_string()),
            ("column", &err.column().to_string()),
        ],
    );
    Reply { id, kind: ReplyKind::Result { result: Err(format!("bad request: {err}")) } }
}

fn serve_connection(
    stream: UnixStream,
    requests: &Sender<(RequestEnvelope, Sender<ReplyKind>)>,
    log: &RunLog,
) {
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
                let reply = bad_request(&line, &err, log);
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
    use crate::tasks::BoardState;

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
        save_board(&base, "0a", &board).ok();
        assert!(sessions::load(&base, "0a").is_none());
        sessions::update(&base, "0a", Some(&project), |_| {}).unwrap();
        save_board(&base, "0a", &board).ok();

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
    fn task_settings_come_from_config_toml_not_from_the_client() {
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
            auto_clean_worktree: true,
            ..config::TaskSettings::default()
        };
        let path = dir.join("config.toml");
        config::save_tasks(&path, &tasks).unwrap();
        inner.board.log = RunLog::runner(&dir);
        let mut watch = SettingsWatch::new(Some(path.clone()));
        watch.refresh(&mut inner.board);
        assert_eq!(inner.board.settings, tasks);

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
                    // A client that lost or never reloaded the settings.
                    tasks: config::TaskSettings::default(),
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

        // A file that cannot be used leaves the last good values in place.
        fs::write(&path, "[tasks\nsecret-looking text").unwrap();
        watch.refresh(&mut inner.board);
        assert_eq!(inner.board.settings, tasks);
        fs::remove_file(&path).unwrap();
        watch.refresh(&mut inner.board);
        watch.refresh(&mut inner.board);
        assert_eq!(inner.board.settings, tasks);
        // A good one takes over, also when it switches everything off.
        config::save_tasks(&path, &config::TaskSettings::default()).unwrap();
        watch.refresh(&mut inner.board);
        assert_eq!(inner.board.settings, config::TaskSettings::default());

        let log = fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        let count = |event: &str| log.lines().filter(|line| line.contains(event)).count();
        assert_eq!(count(" task_settings "), 2, "{log}");
        assert_eq!(count(" settings_reload_failed "), 2, "{log}");
        assert!(log.contains("auto_squash_merge=true auto_clean_worktree=true"), "{log}");
        assert!(log.contains("auto_squash_merge=false auto_clean_worktree=false"), "{log}");
        assert!(!log.contains("secret-looking"), "{log}");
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

    #[test]
    fn an_unparseable_request_is_answered_under_its_own_id() {
        let dir = temp_dir("badrequest");
        let log = RunLog::runner(&dir);
        let (mut client, server) = UnixStream::pair().unwrap();
        let (requests, _kept) = mpsc::channel();
        let serving = thread::spawn(move || serve_connection(server, &requests, &log));
        let line = r#"{"id":42,"request":{"op":"handle","call":{"call":"from_the_future","prompt":"hushhush"}}}"#;
        writeln!(client, "{line}").unwrap();
        let mut answer = String::new();
        BufReader::new(client.try_clone().unwrap()).read_line(&mut answer).unwrap();
        let reply: Reply = serde_json::from_str(&answer).unwrap();
        assert_eq!(reply.id, 42);
        assert!(matches!(reply.kind, ReplyKind::Result { result: Err(_) }));
        drop(client);
        serving.join().unwrap();
        let text = fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        assert!(text.contains("bad_request id=42 op=handle call=from_the_future"), "{text}");
        assert!(!text.contains("hushhush"), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_error_without_an_id_answers_the_request_just_sent() {
        let (stream, server) = UnixStream::pair().unwrap();
        let serving = thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let mut writer = server;
            reader.read_line(&mut String::new()).unwrap();
            let old = r#"{"id":0,"kind":{"kind":"result","result":{"Err":"bad request: x"}}}"#;
            writeln!(writer, "{old}").unwrap();
        });
        let mut client = RunnerClient::from_stream(stream);
        let id = client.send(Request::StopAll);
        let reply = loop {
            if let Some(reply) = client.try_recv() {
                break reply;
            }
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(reply.id, id);
        serving.join().unwrap();
    }

    /// A listener that answers as a runner would with `answer`, until told to
    /// shut down. Returns the names of the requests it got.
    pub(crate) fn scripted_runner(
        dir: &Path,
        answer: impl Fn(&Request) -> Reply + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<&'static str>>> {
        let sock = socket_path(dir);
        let listener = UnixListener::bind(&sock).unwrap();
        let asked: Arc<Mutex<Vec<&'static str>>> = Default::default();
        let (log, answer) = (asked.clone(), Arc::new(answer));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let (log, answer, sock) = (log.clone(), answer.clone(), sock.clone());
                thread::spawn(move || {
                    let mut writer = stream.try_clone().unwrap();
                    for line in BufReader::new(stream).lines() {
                        let Ok(line) = line else { break };
                        let envelope: RequestEnvelope = serde_json::from_str(&line).unwrap();
                        log.lock().unwrap().push(match envelope.request {
                            Request::Hello { .. } => "hello",
                            Request::Snapshot { .. } => "snapshot",
                            Request::Shutdown => "shutdown",
                            _ => "other",
                        });
                        if matches!(envelope.request, Request::Shutdown) {
                            let _ = fs::remove_file(&sock);
                        }
                        let mut reply = answer(&envelope.request);
                        if reply.id != 0 {
                            reply.id = envelope.id;
                        }
                        let text = serde_json::to_string(&reply).unwrap();
                        if writeln!(writer, "{text}").is_err() {
                            break;
                        }
                    }
                });
            }
        });
        asked
    }

    /// A runner from before `Hello`, with `active` tasks and one notice.
    fn old_runner(dir: &Path, active: usize) -> Arc<Mutex<Vec<&'static str>>> {
        scripted_runner(dir, move |request| match request {
            Request::Hello { .. } => Reply {
                id: 0,
                kind: ReplyKind::Result { result: Err("bad request: unknown".into()) },
            },
            Request::Snapshot { .. } => Reply {
                id: 1,
                kind: ReplyKind::Snapshot {
                    state: BoardState::default(),
                    notices: vec!["Task 1 finished".into()],
                    active,
                },
            },
            _ => Reply { id: 1, kind: ReplyKind::Result { result: Ok(String::new()) } },
        })
    }

    #[test]
    fn a_busy_runner_of_another_protocol_is_kept_and_an_idle_one_replaced() {
        let dir = temp_dir("oldbusy");
        let asked = old_runner(&dir, 2);
        let found = ensure_supervisor(&dir, &dir).unwrap();
        assert!(found.outdated && !found.restarted);
        assert_eq!((found.protocol, found.notices.len()), (0, 1));
        assert_eq!(*asked.lock().unwrap(), ["hello", "snapshot"]);
        let _ = fs::remove_file(socket_path(&dir));
        let _ = fs::remove_dir_all(&dir);

        let dir = temp_dir("oldidle");
        let asked = old_runner(&dir, 0);
        // The replacement is this test binary, which is no task runner.
        let err = ensure_supervisor(&dir, &dir).unwrap_err();
        assert!(err.to_string().contains("did not start"), "{err}");
        assert_eq!(*asked.lock().unwrap(), ["hello", "snapshot", "shutdown"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
