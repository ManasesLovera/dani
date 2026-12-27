//! Sessions on disk: one JSON file each, in
//! `~/.config/dani/sessions/<folder>/<title>-<id>.json`.
//!
//! The TUI and the task runner both write a session, each its own fields, so
//! every write goes through [`update`] under a lock.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::app::{ChatMessage, Role};
use crate::config;
use crate::runner;
use crate::tasks::{BoardState, ChatState, State, TaskState};
use crate::workspace;

const LOCK_FILE: &str = ".lock";
const OPEN_LOCK: &str = "open.lock";
const MAX_TITLE: usize = 60;
const MAX_FOLDER: usize = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub cwd: PathBuf,
    /// Empty until the first prompt.
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub model: String,
    /// Unix seconds.
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub board: BoardState,
    /// The main chat, without its images.
    #[serde(default)]
    pub chat: Option<ChatState>,
}

impl Session {
    fn new(id: &str, cwd: &Path) -> Self {
        let now = now();
        Self {
            id: id.to_string(),
            cwd: cwd.to_path_buf(),
            title: String::new(),
            provider: String::new(),
            model: String::new(),
            created_at: now,
            updated_at: now,
            board: BoardState::default(),
            chat: None,
        }
    }

    pub fn name(&self) -> &str {
        if self.title.is_empty() { "Untitled session" } else { &self.title }
    }

    pub fn short_id(&self) -> &str {
        short_id(&self.id)
    }

    pub fn has_active_tasks(&self) -> bool {
        self.board.tasks.iter().any(|task| matches!(task.state, State::Running | State::Queued))
    }
}

pub fn short_id(id: &str) -> &str {
    id.get(id.len().saturating_sub(6)..).unwrap_or(id)
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// Ids are hex, so the last `-` of a file name always precedes one.
pub fn new_id() -> String {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let salt = since.subsec_nanos() ^ std::process::id().rotate_left(16);
    format!("{:08x}{salt:08x}", since.as_secs())
}

pub fn base_dir() -> PathBuf {
    config::config_dir()
        .unwrap_or_else(|| std::env::temp_dir().join("dani-config"))
        .join("sessions")
}

/// The folder that groups the sessions of a project.
fn folder_name(cwd: &Path) -> String {
    let text = cwd.to_string_lossy();
    let name: String = text
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect();
    let name = name.trim_matches('-');
    if name.len() > MAX_FOLDER {
        // Only ASCII is left, so any byte is a boundary.
        let tail = &name[name.len() - MAX_FOLDER..];
        return format!("{tail}-{:08x}", runner::path_hash(&text) as u32);
    }
    if name.is_empty() { "root".to_string() } else { name.to_string() }
}

fn file_of(base: &Path, session: &Session) -> PathBuf {
    base.join(folder_name(&session.cwd))
        .join(format!("{}-{}.json", workspace::slug(session.name()), session.id))
}

fn files(base: &Path) -> impl Iterator<Item = PathBuf> {
    let entries = |dir: &Path| fs::read_dir(dir).into_iter().flatten().flatten().map(|entry| entry.path());
    entries(base)
        .flat_map(move |folder| entries(&folder))
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
}

fn find(base: &Path, id: &str) -> Option<PathBuf> {
    let suffix = format!("-{id}.json");
    files(base).find(|path| path.to_string_lossy().ends_with(&suffix))
}

fn parse(path: &Path) -> Option<Session> {
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

/// None when the session is missing or its file cannot be read.
pub fn load(base: &Path, id: &str) -> Option<Session> {
    parse(&find(base, id)?)
}

fn flock(path: &Path, operation: libc::c_int) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create(true).truncate(false).write(true).open(path)?;
    if unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// Marks a session as open in this dani until the file is dropped; None when
/// another one has it. `runtime` is the session's runner folder.
pub fn hold(runtime: &Path) -> Option<File> {
    flock(&runtime.join(OPEN_LOCK), libc::LOCK_EX | libc::LOCK_NB).ok()
}

/// Changes a session and writes it atomically; an unchanged one is left alone.
/// A missing session is only made when `create` gives its folder, and a file
/// that does not parse is never overwritten.
pub fn update(
    base: &Path,
    id: &str,
    create: Option<&Path>,
    change: impl FnOnce(&mut Session),
) -> io::Result<()> {
    let invalid = |err: serde_json::Error| io::Error::new(io::ErrorKind::InvalidData, err);
    let _lock = flock(&base.join(LOCK_FILE), libc::LOCK_EX)?;
    let old_path = find(base, id);
    let (mut session, old_text) = match (&old_path, create) {
        (Some(path), _) => {
            let text = fs::read_to_string(path)?;
            (serde_json::from_str::<Session>(&text).map_err(invalid)?, Some(text))
        }
        (None, Some(cwd)) => (Session::new(id, cwd), None),
        (None, None) => return Ok(()),
    };
    change(&mut session);
    let path = file_of(base, &session);
    let mut text = serde_json::to_string(&session).map_err(invalid)?;
    if old_path.as_ref() == Some(&path) && old_text.as_ref() == Some(&text) {
        return Ok(());
    }
    session.updated_at = now();
    text = serde_json::to_string(&session).map_err(invalid)?;
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    // Chats can quote secrets, so only the owner reads them.
    let _ = fs::remove_file(&temporary);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?
        .write_all(text.as_bytes())?;
    fs::rename(&temporary, &path)?;
    // A new title renames the file.
    if let Some(old) = old_path.filter(|old| *old != path) {
        fs::remove_file(old)?;
    }
    Ok(())
}

/// Whether a task runner is listening for the session.
pub fn runner_alive(runtime: &Path) -> bool {
    UnixStream::connect(runner::socket_path(runtime)).is_ok()
}

/// Whether unfinished tasks are being worked on. Only those sessions are
/// probed, as a connection can put off the exit of an idle runner.
pub fn working(session: &Session, runtime: &Path) -> bool {
    session.has_active_tasks() && runner_alive(runtime)
}

/// Removes a session and its runner folder. Git branches and worktrees stay.
pub fn delete(base: &Path, runtime: &Path, id: &str) -> Result<(), String> {
    let _open = hold(runtime).ok_or("it is open in a running dani")?;
    let alive = runner_alive(runtime);
    if alive && load(base, id).is_some_and(|session| session.has_active_tasks()) {
        return Err("it has tasks still running".to_string());
    }
    let failed = |err: io::Error| err.to_string();
    let _lock = flock(&base.join(LOCK_FILE), libc::LOCK_EX).map_err(failed)?;
    let path = find(base, id).ok_or("there is no such session")?;
    fs::remove_file(&path).map_err(failed)?;
    if let Some(folder) = path.parent() {
        // Fails, as intended, while other sessions are in it.
        let _ = fs::remove_dir(folder);
    }
    if !alive {
        let _ = fs::remove_dir_all(runtime);
    }
    Ok(())
}

/// Parsed files by modification time and size, so a refresh only reads what
/// changed.
#[derive(Default)]
pub struct Cache(HashMap<PathBuf, (SystemTime, u64, Session)>);

impl Cache {
    /// Every readable session, grouped by project: the project used last comes
    /// first, and so does the session used last within it.
    pub fn list(&mut self, base: &Path) -> Vec<Session> {
        let mut fresh = HashMap::new();
        for path in files(base) {
            let Ok(meta) = fs::metadata(&path) else { continue };
            let stamp = (meta.modified().unwrap_or(UNIX_EPOCH), meta.len());
            let entry = match self.0.remove(&path) {
                Some(entry) if (entry.0, entry.1) == stamp => entry,
                _ => {
                    let Some(mut session) = parse(&path) else { continue };
                    // Listings never show the chat.
                    session.chat = None;
                    (stamp.0, stamp.1, session)
                }
            };
            fresh.insert(path, entry);
        }
        self.0 = fresh;
        grouped(self.0.values().map(|entry| entry.2.clone()).collect())
    }
}

pub fn list(base: &Path) -> Vec<Session> {
    Cache::default().list(base)
}

fn grouped(mut sessions: Vec<Session>) -> Vec<Session> {
    let mut latest: HashMap<PathBuf, u64> = HashMap::new();
    for session in &sessions {
        let newest = latest.entry(session.cwd.clone()).or_default();
        *newest = (*newest).max(session.updated_at);
    }
    sessions.sort_by(|a, b| {
        latest[&b.cwd]
            .cmp(&latest[&a.cwd])
            .then_with(|| a.cwd.cmp(&b.cwd))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| b.id.cmp(&a.id))
    });
    sessions
}

/// The first prompt of a chat, or its first `!` command, as a title.
pub fn title_from(messages: &[ChatMessage]) -> Option<String> {
    let text = messages
        .iter()
        .find(|message| message.role == Role::User && !message.text.trim().is_empty())
        .map(|message| message.text.clone())
        .or_else(|| {
            let shell = messages.iter().find(|message| message.role == Role::Shell)?;
            Some(format!("!{}", shell.shell_command()))
        })?;
    Some(text.trim().lines().next()?.chars().take(MAX_TITLE).collect())
}

/// What a task or session is up to, most pressing first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    NeedsInput,
    Running,
    Queued,
    Failed,
    Stopped,
    Done,
    Idle,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::NeedsInput => "needs input",
            Status::Running => "running",
            Status::Queued => "queued",
            Status::Failed => "failed",
            Status::Stopped => "stopped",
            Status::Done => "done",
            Status::Idle => "no tasks",
        }
    }
}

/// `alive` says whether a runner works on the task; without one, unfinished
/// work was cut off.
pub fn task_status(task: &TaskState, alive: bool) -> Status {
    let asking = || {
        task.steps
            .get(task.current)
            .and_then(|step| step.chat.as_ref())
            .is_some_and(|chat| chat.pending_tool.is_some() || chat.question.is_some())
    };
    match task.state {
        State::Running | State::Queued if !alive => Status::Stopped,
        State::Running if asking() => Status::NeedsInput,
        State::Running => Status::Running,
        State::Queued => Status::Queued,
        State::NeedsYou => Status::NeedsInput,
        State::Done => Status::Done,
        State::Failed => Status::Failed,
        State::Stopped => Status::Stopped,
    }
}

pub fn status(session: &Session, alive: bool) -> Status {
    session.board.tasks.iter().map(|task| task_status(task, alive)).min().unwrap_or(Status::Idle)
}

pub fn count(session: &Session, alive: bool, status: Status) -> usize {
    session.board.tasks.iter().filter(|task| task_status(task, alive) == status).count()
}

/// `1 needs input · 2 running`, or `no tasks`.
pub fn counts(session: &Session, alive: bool) -> String {
    use Status::*;
    let parts: Vec<String> = [NeedsInput, Running, Queued, Done, Failed, Stopped]
        .into_iter()
        .filter_map(|status| {
            let count = count(session, alive, status);
            (count > 0).then(|| format!("{count} {}", status.label()))
        })
        .collect();
    if parts.is_empty() { Idle.label().to_string() } else { parts.join(" · ") }
}

/// `now`, `11m`, `4h` or `3d`.
pub fn age(then: u64, now: u64) -> String {
    match now.saturating_sub(then) {
        secs if secs < 60 => "now".to_string(),
        secs if secs < 3600 => format!("{}m", secs / 60),
        secs if secs < 86_400 => format!("{}h", secs / 3600),
        secs => format!("{}d", secs / 86_400),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tasks::StepState;

    pub fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dani-sessions-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub fn task(title: &str, state: State) -> TaskState {
        TaskState {
            id: 1,
            title: title.into(),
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
                report: None,
                review: None,
                inbox: Vec::new(),
                last_error: None,
            }],
            current: 0,
            state,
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
            ended: false,
            worker: None,
            awaiting_workers: false,
        }
    }

    /// Writes a session with one finished task named after it.
    pub fn save(base: &Path, id: &str, cwd: &str, title: &str) {
        update(base, id, Some(Path::new(cwd)), |session| {
            session.title = title.into();
            session.board.tasks = vec![task(title, State::Done)];
        })
        .unwrap();
    }

    #[test]
    fn sessions_round_trip_under_their_folder_and_title() {
        let base = temp("roundtrip");
        update(&base, "0a", Some(Path::new("/home/u/dev/app")), |session| {
            session.provider = "claude".into();
        })
        .unwrap();
        assert!(base.join("home-u-dev-app/untitled-session-0a.json").exists());
        // A title renames the file.
        update(&base, "0a", None, |session| session.title = "Fix the login!".into()).unwrap();
        assert!(base.join("home-u-dev-app/fix-the-login-0a.json").exists());
        assert_eq!(files(&base).count(), 1);
        let loaded = load(&base, "0a").unwrap();
        let mode = fs::metadata(find(&base, "0a").unwrap()).unwrap().permissions();
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777, 0o600);
        assert_eq!((loaded.title.as_str(), loaded.provider.as_str()), ("Fix the login!", "claude"));
        assert_eq!(loaded.cwd, Path::new("/home/u/dev/app"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn listing_covers_projects_and_keeps_their_boards_apart() {
        let base = temp("listing");
        save(&base, "01", "/p/one", "first");
        save(&base, "02", "/p/two", "second");
        save(&base, "03", "/p/one", "third");
        let all = list(&base);
        assert_eq!(all.len(), 3);
        for session in &all {
            assert_eq!(session.board.tasks.len(), 1);
            assert_eq!(session.board.tasks[0].title, session.title);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn projects_stay_together_newest_first() {
        let at = |id: &str, cwd: &str, updated| {
            let mut session = Session::new(id, Path::new(cwd));
            session.updated_at = updated;
            session
        };
        let order: Vec<_> = grouped(vec![at("a", "/x", 1), at("b", "/y", 5), at("c", "/x", 9)])
            .into_iter()
            .map(|session| session.id)
            .collect();
        assert_eq!(order, ["c", "a", "b"]);
    }

    #[test]
    fn missing_and_corrupt_files_are_skipped_and_never_overwritten() {
        let base = temp("corrupt");
        assert!(list(&base.join("missing")).is_empty());
        assert!(load(&base, "0a").is_none());
        // Nothing is made without a folder to make it for.
        update(&base, "0a", None, |_| {}).unwrap();
        assert_eq!(files(&base).count(), 0);

        let broken = base.join("p/broken-0b.json");
        fs::create_dir_all(broken.parent().unwrap()).unwrap();
        fs::write(&broken, "{not json").unwrap();
        save(&base, "0a", "/p", "good");
        assert_eq!(list(&base).len(), 1);
        assert!(update(&base, "0b", Some(Path::new("/p")), |_| {}).is_err());
        assert_eq!(fs::read_to_string(&broken).unwrap(), "{not json");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn an_unchanged_session_is_not_rewritten() {
        let base = temp("unchanged");
        save(&base, "0a", "/p", "same");
        let path = find(&base, "0a").unwrap();
        let mut session = parse(&path).unwrap();
        session.updated_at = 5;
        fs::write(&path, serde_json::to_string(&session).unwrap()).unwrap();
        update(&base, "0a", None, |_| {}).unwrap();
        assert_eq!(load(&base, "0a").unwrap().updated_at, 5);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn open_or_busy_sessions_cannot_be_deleted() {
        let dir = temp("delete");
        let (base, runtime) = (dir.join("sessions"), dir.join("run"));
        save(&base, "0a", "/p", "doomed");
        let open = hold(&runtime).unwrap();
        assert!(delete(&base, &runtime, "0a").unwrap_err().contains("open"));
        drop(open);

        update(&base, "0a", None, |session| session.board.tasks[0].state = State::Running).unwrap();
        let socket = runner::socket_path(&runtime);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(delete(&base, &runtime, "0a").unwrap_err().contains("running"));
        drop(listener);
        fs::remove_file(&socket).unwrap();

        // Without a runner the task is stale, so the session can go.
        delete(&base, &runtime, "0a").unwrap();
        assert!(load(&base, "0a").is_none());
        assert!(!runtime.exists());
        assert!(!base.join("p").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_counts_and_ages_read_well() {
        let mut session = Session::new("0a", Path::new("/p"));
        assert_eq!(status(&session, true), Status::Idle);
        assert_eq!(counts(&session, true), "no tasks");
        session.board.tasks = vec![
            task("a", State::Done),
            task("b", State::Running),
            task("c", State::NeedsYou),
        ];
        assert_eq!(status(&session, true), Status::NeedsInput);
        assert_eq!(counts(&session, true), "1 needs input · 1 running · 1 done");
        // With no runner the running task was cut off.
        assert_eq!(counts(&session, false), "1 needs input · 1 done · 1 stopped");
        assert_eq!(
            [age(100, 130), age(0, 660), age(0, 7200), age(0, 200_000)],
            ["now", "11m", "2h", "2d"]
        );
    }
}
