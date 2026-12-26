//! Child processes that can always be stopped, together with anything they
//! started: each one leads a process group of its own.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::ops::{Deref, DerefMut};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(20);

/// Groups still running, so quitting can end them.
static GROUPS: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

fn kill_group(id: u32) {
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{id}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Kills every process dani started and still waits for.
pub fn kill_all() {
    let groups = GROUPS.lock().map(|groups| groups.clone()).unwrap_or_default();
    for id in groups {
        kill_group(id);
    }
}

pub struct Group {
    child: Child,
    watcher: Option<(Arc<AtomicBool>, thread::JoinHandle<()>)>,
}

pub fn spawn(command: &mut Command) -> io::Result<Group> {
    let child = command.process_group(0).spawn()?;
    if let Ok(mut groups) = GROUPS.lock() {
        groups.insert(child.id());
    }
    Ok(Group { child, watcher: None })
}

impl Group {
    pub fn kill(&self) {
        kill_group(self.child.id());
    }

    /// Kills the group as soon as `cancel` is set.
    pub fn kill_on(&mut self, cancel: Arc<AtomicBool>) {
        let id = self.child.id();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let handle = thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if cancel.load(Ordering::Relaxed) {
                    return kill_group(id);
                }
                thread::sleep(POLL);
            }
        });
        self.watcher = Some((done, handle));
    }

    /// The process id can be reused once the child is reaped, so nothing may
    /// signal the group after that.
    fn release(&mut self) {
        if let Some((done, handle)) = self.watcher.take() {
            done.store(true, Ordering::Relaxed);
            let _ = handle.join();
        }
        if let Ok(mut groups) = GROUPS.lock() {
            groups.remove(&self.child.id());
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.release();
        self.child.wait()
    }

    /// Returns the exit status without waiting; releases the group once it ends.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.release();
        }
        Ok(status)
    }
}

impl Deref for Group {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl DerefMut for Group {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.release();
    }
}

pub struct Output {
    /// None when a signal ended the process.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Reads a pipe on its own thread into a buffer that can be read at any time.
/// Bytes past `max` are drained and dropped, which sets the returned flag.
fn collect(
    pipe: Option<impl Read + Send + 'static>,
    max: usize,
) -> (Arc<Mutex<Vec<u8>>>, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let shared = buffer.clone();
    let cut = Arc::new(AtomicBool::new(false));
    let over = cut.clone();
    let handle = thread::spawn(move || {
        let Some(mut pipe) = pipe else { return };
        let mut chunk = [0u8; 8192];
        while let Ok(count) = pipe.read(&mut chunk) {
            if count == 0 {
                break;
            }
            if let Ok(mut buffer) = shared.lock() {
                let keep = count.min(max.saturating_sub(buffer.len()));
                buffer.extend_from_slice(&chunk[..keep]);
                if keep < count {
                    over.store(true, Ordering::Relaxed);
                }
            }
        }
    });
    (buffer, cut, handle)
}

/// Runs a command to its end, or kills it on `cancel` or after `limit`; a
/// timeout reports exit code 124, as `timeout` does.
pub fn output(command: &mut Command, limit: Duration, cancel: &AtomicBool) -> io::Result<Output> {
    output_bounded(command, Stdio::null(), limit, cancel, usize::MAX).map(|(done, _)| done)
}

/// Like `output`, reading `stdin` and keeping at most `max` bytes of stdout and
/// of stderr; the flag says whether stdout was cut.
pub fn output_bounded(
    command: &mut Command,
    stdin: Stdio,
    limit: Duration,
    cancel: &AtomicBool,
    max: usize,
) -> io::Result<(Output, bool)> {
    command.stdin(stdin).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut group = spawn(command)?;
    let (stdout, cut, out_reader) = collect(group.stdout.take(), max);
    let (stderr, _, err_reader) = collect(group.stderr.take(), max);

    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = group.child.try_wait()? {
            group.release();
            break status;
        }
        timed_out = started.elapsed() >= limit;
        if timed_out || cancel.load(Ordering::Relaxed) {
            group.kill();
            break group.wait()?;
        }
        thread::sleep(POLL);
    };

    // A process left in the background keeps the pipes open; do not wait for it.
    let grace = Instant::now();
    while !(out_reader.is_finished() && err_reader.is_finished())
        && grace.elapsed() < Duration::from_millis(500)
    {
        thread::sleep(Duration::from_millis(2));
    }
    let take = |buffer: &Mutex<Vec<u8>>| buffer.lock().map(|mut b| std::mem::take(&mut *b)).unwrap_or_default();
    let done = Output {
        code: if timed_out { Some(124) } else { status.code() },
        stdout: take(&stdout),
        stderr: take(&stderr),
    };
    Ok((done, cut.load(Ordering::Relaxed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.arg("-c").arg(script);
        command
    }

    #[test]
    fn bounded_output_reads_stdin_and_marks_what_it_cut() {
        let never = AtomicBool::new(false);
        let limit = Duration::from_secs(20);
        let run = |script: &str, max| output_bounded(&mut shell(script), Stdio::null(), limit, &never, max).unwrap();
        let (done, cut) = run("head -c 100000 /dev/zero", 10);
        assert_eq!((done.code, done.stdout.len(), cut), (Some(0), 10, true));
        let (done, cut) = run("echo hi", 10);
        assert_eq!((done.stdout, cut), (b"hi\n".to_vec(), false));
    }

    #[test]
    fn cancelling_ends_a_command_and_its_children() {
        let cancel = Arc::new(AtomicBool::new(false));
        let setter = cancel.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            setter.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        let done = output(&mut shell("sleep 30 & sleep 30; wait"), Duration::from_secs(20), &cancel).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(done.code, None);
    }

    #[test]
    fn output_is_kept_on_timeout_and_with_a_process_left_behind() {
        let never = AtomicBool::new(false);
        let done = output(&mut shell("echo hi; sleep 30"), Duration::from_millis(200), &never).unwrap();
        assert_eq!((done.code, done.stdout), (Some(124), b"hi\n".to_vec()));

        let pid_file = std::env::temp_dir().join(format!("dani-bg-{}.pid", std::process::id()));
        let _ = std::fs::remove_file(&pid_file);
        let script = format!("echo up; sleep 8 & echo $! > '{}'", pid_file.display());
        let started = Instant::now();
        let done = output(&mut shell(&script), Duration::from_secs(20), &never).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!((done.code, done.stdout), (Some(0), b"up\n".to_vec()));
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        assert!(Command::new("kill").args(["-KILL", pid.trim()]).status().unwrap().success());
        let _ = std::fs::remove_file(&pid_file);
    }
}
