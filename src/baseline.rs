//! Read-only git baselines and diffs, for cyber audits and change review.
//!
//! A snapshot is a tree of the working files (tracked and untracked, not
//! ignored) written through a private index and object directory in a temporary
//! folder, so the user's index, branches and worktree are never touched. Two
//! snapshots, or a snapshot and a commit, are compared with `diff-tree`.
//!
//! The repository is untrusted. Only plumbing commands run, with hooks,
//! fsmonitor, external diff, textconv, lazy fetch and every transport off, the
//! user's and the system's config ignored, and worktree files hashed with
//! `--no-filters`, so nothing the repository names is ever executed.
//!
//! Classification is advisory: it labels paths, and blocks nothing.

// The source-audit scenario (T12) only reports the revision; change review
// uses the rest.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::{engagement, process, scope};

const TIMEOUT: Duration = Duration::from_secs(120);
/// Most bytes kept from any listing git prints.
const MAX_LISTING: usize = 32 * 1024 * 1024;
const GITLINK: &str = "160000";

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Bytes read to classify a file.
    pub classify_bytes: usize,
    pub diff_file_bytes: usize,
    pub diff_total_bytes: usize,
    pub diff_files: usize,
    /// Larger files are detected as changed, but their content is not stored.
    pub snapshot_file_bytes: u64,
    pub touched_paths: usize,
    pub commits: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            classify_bytes: 8 * 1024,
            diff_file_bytes: 16 * 1024,
            diff_total_bytes: 128 * 1024,
            diff_files: 128,
            snapshot_file_bytes: 8 * 1024 * 1024,
            touched_paths: 512,
            commits: 1000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    /// A tree that only the `Repo` which made it can read.
    pub tree: String,
    /// Untracked repositories inside this one; open them on their own.
    pub nested: Vec<PathBuf>,
    /// Files that could not be read.
    pub unreadable: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Added,
    Modified,
    Deleted,
    Renamed,
    TypeChanged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub status: Status,
    pub path: PathBuf,
    /// Where a renamed file was.
    pub old_path: Option<PathBuf>,
    old_oid: String,
    new_oid: String,
    new_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Range {
    /// A commit, or the empty tree when there is nothing before `head`.
    pub base: String,
    pub head: String,
    /// Oldest first; the newest are kept when `truncated`.
    pub commits: Vec<String>,
    pub truncated: bool,
}

/// A private folder, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Scratch, String> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|err| format!("no randomness: {err}"))?;
        let name = format!("dani-baseline-{:016x}", u64::from_ne_bytes(random));
        let dir = std::env::temp_dir().join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
        Ok(Scratch(dir))
    }

    /// A new file in the folder holding `content`, rewound for reading.
    fn input(&self, content: &[u8]) -> Result<(PathBuf, File), String> {
        let path = self.unique("input");
        let write = || -> std::io::Result<File> {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)?;
            file.write_all(content)?;
            file.rewind()?;
            Ok(file)
        };
        let file = write().map_err(|err| format!("cannot write {}: {err}", path.display()))?;
        Ok((path, file))
    }

    fn unique(&self, kind: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        self.0
            .join(format!("{kind}-{}", NEXT.fetch_add(1, Ordering::Relaxed)))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A git command that runs nothing the repository configures.
fn command(root: &Path) -> Command {
    let mut command = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.as_bytes().starts_with(b"GIT_") {
            command.env_remove(key);
        }
    }
    command
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        // No protocol at all, whatever the repository's `protocol.*` says.
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .arg("-C")
        .arg(root)
        // Overrides a `core.worktree` pointing somewhere else.
        .arg("--work-tree=.")
        .args(["--no-pager", "--literal-pathspecs"]);
    for setting in [
        "core.fsmonitor=false",
        "core.hooksPath=/dev/null",
        "core.untrackedCache=false",
        "core.splitIndex=false",
        "core.quotePath=false",
    ] {
        command.args(["-c", setting]);
    }
    command
}

fn run(command: &mut Command, stdin: Stdio, max: usize) -> Result<(process::Output, bool), String> {
    process::output_bounded(command, stdin, TIMEOUT, &AtomicBool::new(false), max)
        .map_err(|err| format!("could not run git: {err}"))
}

/// The whole output of a command that succeeded.
fn read(command: &mut Command, stdin: Stdio) -> Result<Vec<u8>, String> {
    let (done, cut) = run(command, stdin, MAX_LISTING)?;
    if done.code != Some(0) {
        return Err(format!(
            "git failed: {}",
            String::from_utf8_lossy(&done.stderr).trim()
        ));
    }
    if cut {
        return Err("git printed more than can be read".to_string());
    }
    Ok(done.stdout)
}

fn line(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).trim().to_string()
}

fn path_of(bytes: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(bytes))
}

/// A path as one line of `hash-object --stdin-paths`, C-quoted when needed.
fn quoted(path: &[u8]) -> Vec<u8> {
    let plain = !path.starts_with(b"\"") && !path.iter().any(|b| matches!(b, b'\n' | b'\r'));
    if plain {
        return path.to_vec();
    }
    let mut out = vec![b'"'];
    for &byte in path {
        match byte {
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'"' | b'\\' => out.extend_from_slice(&[b'\\', byte]),
            _ => out.push(byte),
        }
    }
    out.push(b'"');
    out
}

/// Whether a folder on the way to `path` is a symlink, which would lead the
/// read somewhere else.
fn behind_symlink(root: &Path, path: &Path) -> bool {
    path.ancestors()
        .skip(1)
        .filter(|parent| !parent.as_os_str().is_empty())
        .any(|parent| {
            root.join(parent)
                .symlink_metadata()
                .is_ok_and(|meta| meta.is_symlink())
        })
}

/// dani's own working data, which is not part of the project.
fn is_engagement_data(path: &Path) -> bool {
    let mut parts = path.components().map(|part| part.as_os_str());
    while let Some(part) = parts.next() {
        if part == ".dani" {
            return parts.next().is_some_and(|next| next == "cyber");
        }
    }
    false
}

pub struct Repo {
    root: PathBuf,
    common_dir: PathBuf,
    empty_tree: String,
    scratch: Scratch,
    pub limits: Limits,
}

impl Repo {
    /// The repository whose worktree holds `dir`, or `None` outside one (a
    /// bare repository included).
    pub fn open(dir: &Path) -> Result<Option<Repo>, String> {
        let dir =
            fs::canonicalize(dir).map_err(|err| format!("cannot open {}: {err}", dir.display()))?;
        let Some(root) = dir
            .ancestors()
            .find(|at| at.join(".git").symlink_metadata().is_ok())
        else {
            return Ok(None);
        };
        let ask = |args: &[&str]| read(command(root).args(args), Stdio::null()).map(line);
        let common_dir = ask(&["rev-parse", "--path-format=absolute", "--git-common-dir"])?;
        let objects = ask(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ])?;
        let empty_tree = ask(&["hash-object", "-t", "tree", "--stdin"])?;

        // New objects go to the scratch folder, which borrows the real ones.
        let scratch = Scratch::new()?;
        let info = scratch.0.join("objects/info");
        fs::create_dir_all(&info)
            .and_then(|()| fs::write(info.join("alternates"), format!("{objects}\n")))
            .map_err(|err| format!("cannot prepare {}: {err}", info.display()))?;
        Ok(Some(Repo {
            root: root.to_path_buf(),
            common_dir: PathBuf::from(common_dir),
            empty_tree,
            scratch,
            limits: Limits::default(),
        }))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn empty_tree(&self) -> &str {
        &self.empty_tree
    }

    /// A command that sees the scratch objects and writes only there.
    fn git(&self) -> Command {
        let mut command = command(&self.root);
        command.env("GIT_OBJECT_DIRECTORY", self.scratch.0.join("objects"));
        command
    }

    fn ask(&self, args: &[&str]) -> Result<String, String> {
        read(self.git().args(args), Stdio::null()).map(line)
    }

    /// Runs `git <args>` and hands its output to `read` as it arrives, so a
    /// long history never has to fit in memory.
    pub fn stream<T>(
        &self,
        args: &[&str],
        read: impl FnOnce(&mut dyn std::io::Read) -> T,
    ) -> Result<T, String> {
        let mut command = self.git();
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child =
            process::spawn(&mut command).map_err(|err| format!("could not run git: {err}"))?;
        let mut output = child.stdout.take().ok_or("git has no output")?;
        let value = read(&mut output);
        // Output left unread means `read` stopped early, which is not a failure.
        if matches!(output.read(&mut [0]), Ok(1..)) {
            child.kill();
            let _ = child.wait();
            return Ok(value);
        }
        let status = child.wait().map_err(|err| format!("could not run git: {err}"))?;
        if !status.success() {
            return Err("git failed".to_string());
        }
        Ok(value)
    }

    /// Whether a remote-tracking branch already has `commit`.
    pub fn published(&self, commit: &str) -> bool {
        self.ask(&["for-each-ref", "--count=1", "--contains", commit, "refs/remotes"])
            .is_ok_and(|found| !found.is_empty())
    }

    /// The full id of the commit `rev` names.
    pub fn commit(&self, rev: &str) -> Result<String, String> {
        let spec = format!("{rev}^{{commit}}");
        self.ask(&[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ])
        .map_err(|_| format!("no commit named {rev}"))
    }

    /// `None` on a branch without commits.
    pub fn head(&self) -> Option<String> {
        self.commit("HEAD").ok()
    }

    /// `None` when HEAD is detached.
    pub fn branch(&self) -> Option<String> {
        self.ask(&["symbolic-ref", "--quiet", "--short", "HEAD"])
            .ok()
    }

    /// Records the working files as they are now.
    pub fn snapshot(&self) -> Result<Snapshot, String> {
        let listing = |args: &[&str]| read(self.git().args(args), Stdio::null());
        let tracked = listing(&["ls-files", "-z", "-t", "--stage"])?;
        let untracked = listing(&["ls-files", "-z", "--others", "--exclude-standard"])?;

        let mut snapshot = Snapshot {
            tree: String::new(),
            nested: Vec::new(),
            unreadable: Vec::new(),
        };
        // `mode oid\tpath\0` records for `update-index --index-info`.
        let mut index = Vec::new();
        let entry = |index: &mut Vec<u8>, mode: &str, oid: &str, path: &Path| {
            index.extend_from_slice(format!("{mode} {oid}\t").as_bytes());
            index.extend_from_slice(path.as_os_str().as_bytes());
            index.push(0);
        };

        // Paths, each with what the index says of it if it is tracked.
        let mut paths = Vec::new();
        let mut last = PathBuf::new();
        for record in tracked.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let bad = || "unexpected ls-files output".to_string();
            let tab = record.iter().position(|b| *b == b'\t').ok_or_else(bad)?;
            let meta = String::from_utf8_lossy(&record[..tab]);
            let mut fields = meta.split(' ');
            let (Some(tag), Some(mode), Some(oid)) = (fields.next(), fields.next(), fields.next())
            else {
                return Err(bad());
            };
            let path = path_of(&record[tab + 1..]);
            // A conflicted path is listed once per stage.
            if path != last {
                last.clone_from(&path);
                paths.push((path, Some((tag == "S", mode.to_string(), oid.to_string()))));
            }
        }
        for record in untracked.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            match record.strip_suffix(b"/") {
                Some(folder) => snapshot.nested.push(path_of(folder)),
                None if is_engagement_data(&path_of(record)) => {}
                None => paths.push((path_of(record), None)),
            }
        }

        // Files to hash: (mode, path in the tree, file to read).
        let mut stored = Vec::new();
        let mut oversize = Vec::new();
        for (path, known) in paths {
            let full = self.root.join(&path);
            let meta = match full.symlink_metadata() {
                Ok(meta) if !behind_symlink(&self.root, &path) => meta,
                _ => {
                    // A sparse checkout leaves files out without deleting them.
                    if let Some((true, mode, oid)) = &known {
                        entry(&mut index, mode, oid, &path);
                    }
                    continue;
                }
            };
            if meta.is_symlink() {
                let target = fs::read_link(&full)
                    .map_err(|err| format!("cannot read link {}: {err}", path.display()))?;
                let (copy, _) = self.scratch.input(target.as_os_str().as_bytes())?;
                stored.push(("120000", path, copy));
            } else if meta.is_file() {
                if File::open(&full).is_err() {
                    // Unknown content is not a deletion.
                    if let Some((_, mode, oid)) = &known {
                        entry(&mut index, mode, oid, &path);
                    }
                    snapshot.unreadable.push(path);
                    continue;
                }
                let mode = if meta.permissions().mode() & 0o100 != 0 {
                    "100755"
                } else {
                    "100644"
                };
                let large = meta.len() > self.limits.snapshot_file_bytes;
                let list = if large { &mut oversize } else { &mut stored };
                list.push((mode, path.clone(), path));
            } else if let Some((_, mode, oid)) = known.filter(|(_, mode, _)| mode == GITLINK) {
                // A submodule: the commit it is on, without looking inside.
                let inside = full.join(".git").exists().then(|| {
                    read(
                        command(&full).args(["rev-parse", "--verify", "--quiet", "HEAD"]),
                        Stdio::null(),
                    )
                });
                let oid = inside.and_then(Result::ok).map_or(oid, line);
                entry(&mut index, &mode, &oid, &path);
            }
        }

        for (files, write) in [(stored, true), (oversize, false)] {
            if files.is_empty() {
                continue;
            }
            let mut names = Vec::new();
            for (_, _, source) in &files {
                names.extend(quoted(source.as_os_str().as_bytes()));
                names.push(b'\n');
            }
            let mut command = self.git();
            command.args(["hash-object", "--no-filters", "--stdin-paths"]);
            if write {
                command.arg("-w");
            }
            let oids = read(&mut command, self.scratch.input(&names)?.1.into())?;
            let oids = String::from_utf8_lossy(&oids);
            if oids.lines().count() != files.len() {
                return Err("a file changed while it was read".to_string());
            }
            for ((mode, path, _), oid) in files.iter().zip(oids.lines()) {
                entry(&mut index, mode, oid, path);
            }
        }

        let index_file = self.scratch.unique("index");
        let mut update = self.git();
        update
            .env("GIT_INDEX_FILE", &index_file)
            .args(["update-index", "-z", "--index-info"]);
        read(&mut update, self.scratch.input(&index)?.1.into())?;
        let mut write_tree = self.git();
        write_tree
            .env("GIT_INDEX_FILE", &index_file)
            .args(["write-tree", "--missing-ok"]);
        snapshot.tree = line(read(&mut write_tree, Stdio::null())?);
        let _ = fs::remove_file(index_file);
        Ok(snapshot)
    }

    /// What differs between two trees or commits.
    pub fn changes(&self, old: &str, new: &str) -> Result<Vec<Change>, String> {
        let diff = |renames: &str| {
            let mut command = self.git();
            command.args([
                "diff-tree",
                "--no-ext-diff",
                "--no-textconv",
                "-r",
                "--raw",
                "-z",
                "--no-abbrev",
            ]);
            command.args([renames, "-l1000", "--end-of-options", old, new]);
            read(&mut command, Stdio::null())
        };
        // Looking for edited renames reads content, which an oversize file
        // does not have; exact renames need only the ids.
        let raw = diff("-M").or_else(|_| diff("-M100%"))?;

        let bad = || "unexpected diff-tree output".to_string();
        let mut fields = raw.split(|b| *b == 0).filter(|field| !field.is_empty());
        let mut changes = Vec::new();
        while let Some(meta) = fields.next() {
            let meta = String::from_utf8_lossy(meta);
            let parts: Vec<&str> = meta.trim_start_matches(':').split(' ').collect();
            let &[_, new_mode, old_oid, new_oid, code] = parts.as_slice() else {
                return Err(bad());
            };
            let status = match code.as_bytes().first() {
                Some(b'A') => Status::Added,
                Some(b'D') => Status::Deleted,
                Some(b'M') => Status::Modified,
                Some(b'R') => Status::Renamed,
                Some(b'T') => Status::TypeChanged,
                _ => return Err(bad()),
            };
            let first = path_of(fields.next().ok_or_else(bad)?);
            let (old_path, path) = if status == Status::Renamed {
                (Some(first), path_of(fields.next().ok_or_else(bad)?))
            } else {
                (None, first)
            };
            changes.push(Change {
                status,
                path,
                old_path,
                old_oid: old_oid.to_string(),
                new_oid: new_oid.to_string(),
                new_mode: new_mode.to_string(),
            });
        }
        Ok(changes)
    }

    /// What changed in the working files since `baseline`.
    pub fn changes_since(&self, baseline: &Snapshot) -> Result<(Snapshot, Vec<Change>), String> {
        let now = self.snapshot()?;
        let changes = self.changes(&baseline.tree, &now.tree)?;
        Ok((now, changes))
    }

    /// The start of a blob and whether there was more; nothing when it is not
    /// there.
    fn head_of(&self, oid: &str, max: usize) -> (Vec<u8>, bool) {
        let mut command = self.git();
        command.args(["cat-file", "blob", oid]);
        match run(&mut command, Stdio::null(), max) {
            Ok((done, cut)) => (done.stdout, cut),
            Err(_) => (Vec::new(), false),
        }
    }

    /// The patch of one change, cut at `max` bytes with a marker.
    fn patch(&self, old: &str, new: &str, change: &Change, max: usize) -> String {
        let patch = self.patch_with(old, new, change, max, &[]);
        // Attributes (`binary`, `-diff`) can hide the lines of a text file, and
        // `.git/info/attributes` cannot be switched off: go by the content.
        let hidden = patch.lines().any(|line| line.starts_with("Binary files "));
        // git's own test: a NUL in the first 8000 bytes.
        let text = |oid: &String| !self.head_of(oid, 8000).0.contains(&0);
        if hidden && text(&change.old_oid) && text(&change.new_oid) {
            return self.patch_with(old, new, change, max, &["--text"]);
        }
        patch
    }

    fn patch_with(
        &self,
        old: &str,
        new: &str,
        change: &Change,
        max: usize,
        extra: &[&str],
    ) -> String {
        let name = change.path.display();
        let mut command = self.git();
        command.args([
            "diff-tree",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "-r",
            "-p",
        ]);
        command.args(extra);
        // An exact rename needs no content to be found again.
        let exact = change.old_oid == change.new_oid;
        command.args([
            if exact { "-M100%" } else { "-M" },
            "--end-of-options",
            old,
            new,
            "--",
        ]);
        command.args(&change.old_path).arg(&change.path);
        match run(&mut command, Stdio::null(), max) {
            Ok((done, cut)) if done.code == Some(0) => {
                let mut text = String::from_utf8_lossy(&done.stdout).into_owned();
                if cut {
                    text.push_str(&format!("\n[truncated: {name} exceeds {max} bytes]\n"));
                }
                text
            }
            _ => format!("[no patch: {name} is too large or unreadable]\n"),
        }
    }

    /// A patch of `changes` (from `old` to `new`) within the limits, saying
    /// what it left out.
    pub fn diff(&self, old: &str, new: &str, changes: &[Change]) -> String {
        let mut text = String::new();
        for (at, change) in changes.iter().enumerate() {
            let left = self.limits.diff_total_bytes.saturating_sub(text.len());
            if at >= self.limits.diff_files || left == 0 {
                text.push_str(&format!("[truncated: {} more files]\n", changes.len() - at));
                break;
            }
            let patch = self.patch(old, new, change, left.min(self.limits.diff_file_bytes));
            // Diffs go to reviewing models, which never need secret values.
            text.push_str(&crate::secrets::redact(&patch));
        }
        text
    }

    /// Labels a changed file by its paths (both, for a rename) and the start of
    /// its content (the old content for a deletion).
    pub fn classify_change(&self, change: &Change) -> FileClass {
        let oid = if change.status == Status::Deleted {
            &change.old_oid
        } else {
            &change.new_oid
        };
        // Content that is not there leaves the path to go by.
        let (head, truncated) = if change.new_mode == GITLINK {
            (Vec::new(), false)
        } else {
            self.head_of(oid, self.limits.classify_bytes)
        };
        let mut class = classify(&change.path, &head);
        class.truncated = truncated;
        // Renaming `.env` to `notes.txt` does not make it less of a secret.
        if let Some(old) = &change.old_path {
            let before = classify(old, &[]);
            class.derived |= before.derived;
            class.secret_shaped |= before.secret_shaped;
        }
        class
    }

    fn parents(&self, commit: &str) -> Result<Vec<String>, String> {
        let line = self.ask(&["rev-list", "--parents", "-n1", "--end-of-options", commit])?;
        Ok(line
            .split_whitespace()
            .skip(1)
            .map(str::to_string)
            .collect())
    }

    /// The best common ancestor, or `None` for unrelated histories.
    pub fn merge_base(&self, a: &str, b: &str) -> Result<Option<String>, String> {
        let (a, b) = (self.commit(a)?, self.commit(b)?);
        let mut command = self.git();
        command.args(["merge-base", &a, &b]);
        let (done, _) = run(&mut command, Stdio::null(), MAX_LISTING)?;
        match done.code {
            Some(0) => Ok(Some(line(done.stdout))),
            Some(1) => Ok(None),
            _ => Err(format!(
                "git merge-base failed: {}",
                String::from_utf8_lossy(&done.stderr).trim()
            )),
        }
    }

    /// Whether `new` replaced `old`, as `commit --amend` does: another commit
    /// on the same parents.
    pub fn amended(&self, old: &str, new: &str) -> Result<bool, String> {
        let (old, new) = (self.commit(old)?, self.commit(new)?);
        Ok(old != new && self.parents(&old)? == self.parents(&new)?)
    }

    /// What one commit changed, against its first parent.
    pub fn single(&self, rev: &str) -> Result<Range, String> {
        let head = self.commit(rev)?;
        let base = self
            .parents(&head)?
            .into_iter()
            .next()
            .unwrap_or_else(|| self.empty_tree.clone());
        Ok(Range {
            base,
            commits: vec![head.clone()],
            head,
            truncated: false,
        })
    }

    /// `base..head`; no base means all of `head`'s history.
    pub fn range(&self, base: Option<&str>, head: &str) -> Result<Range, String> {
        let head = self.commit(head)?;
        let base = base.map(|base| self.commit(base)).transpose()?;
        let spec = match &base {
            Some(base) => format!("{base}..{head}"),
            None => head.clone(),
        };
        let max = format!("--max-count={}", self.limits.commits.saturating_add(1));
        let listed = self.ask(&["rev-list", &max, "--topo-order", "--end-of-options", &spec])?;
        let mut commits: Vec<String> = listed.lines().map(str::to_string).collect();
        let truncated = commits.len() > self.limits.commits;
        commits.truncate(self.limits.commits);
        commits.reverse();
        let base = base.unwrap_or_else(|| self.empty_tree.clone());
        Ok(Range {
            base,
            head,
            commits,
            truncated,
        })
    }

    /// What a push or pull request of `head` would bring: everything since it
    /// left `target`. Without a usable `target` (none given, or the zero id of
    /// a new branch) the upstream, then the usual default branches are tried,
    /// and the whole history if none shares any.
    pub fn sweep(&self, target: Option<&str>, head: &str) -> Result<Range, String> {
        let tip = self.commit(head)?;
        let named = target.filter(|t| !t.bytes().all(|b| b == b'0'));
        let base = if let Some(target) = named {
            self.merge_base(target, &tip)?
        } else {
            let upstream = format!("{}@{{upstream}}", if head == "HEAD" { "" } else { head });
            let mut base = None;
            for candidate in [
                upstream.as_str(),
                "origin/HEAD",
                "origin/main",
                "origin/master",
                "main",
                "master",
            ] {
                let Ok(commit) = self.commit(candidate) else {
                    continue;
                };
                // A local default branch that is `head` itself says nothing.
                if matches!(candidate, "main" | "master") && commit == tip {
                    continue;
                }
                base = self.merge_base(&commit, &tip)?;
                if base.is_some() {
                    break;
                }
            }
            base
        };
        self.range(base.as_deref(), &tip)
    }

    /// The reviewed commits of this repository, kept in `dir`. Linked
    /// worktrees of one repository share the file name.
    pub fn ledger(&self, dir: &Path) -> Ledger {
        let id = scope::project_engagement_id(&self.common_dir);
        Ledger {
            path: dir.join(format!("reviewed-{id}.txt")),
        }
    }

    /// The ledger in the engagement working folder of `cwd`.
    pub fn engagement_ledger(&self, cwd: &Path) -> Result<Ledger, String> {
        Ok(self.ledger(engagement::Store::open(cwd)?.dir()))
    }
}

/// An append-only list of reviewed commit ids, one per line. It is working
/// data: it saves repeated reviews and proves nothing.
pub struct Ledger {
    path: PathBuf,
}

impl Ledger {
    /// The file, locked until dropped, with the ids in it and whether its last
    /// line was left unfinished.
    fn load(&self, write: bool) -> std::io::Result<(File, BTreeSet<String>, bool)> {
        let mut file = OpenOptions::new()
            .read(true)
            .append(write)
            .write(write)
            .create(write)
            .mode(0o600)
            // The folder may be writable by a sandbox: never follow a link out.
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path)?;
        if write {
            file.lock()?
        } else {
            file.lock_shared()?
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let torn = bytes.last().is_some_and(|b| *b != b'\n');
        let known = String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|line| is_oid(line))
            .map(str::to_string)
            .collect();
        Ok((file, known, torn))
    }

    fn error(&self, err: std::io::Error) -> String {
        format!("cannot use ledger {}: {err}", self.path.display())
    }

    /// The ids in `commits` not yet recorded.
    pub fn unreviewed(&self, commits: &[String]) -> Result<Vec<String>, String> {
        let known = match self.load(false) {
            Ok((_, known, _)) => known,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
            Err(err) => return Err(self.error(err)),
        };
        Ok(commits
            .iter()
            .filter(|c| !known.contains(*c))
            .cloned()
            .collect())
    }

    /// Appends the ids not yet there and returns them. Anything but a full
    /// commit id is ignored.
    pub fn record(&self, commits: &[String]) -> Result<Vec<String>, String> {
        let (mut file, mut known, torn) = self.load(true).map_err(|err| self.error(err))?;
        let added: Vec<String> = commits
            .iter()
            .filter(|c| is_oid(c) && known.insert((*c).clone()))
            .cloned()
            .collect();
        if !added.is_empty() {
            let mut text = if torn {
                "\n".to_string()
            } else {
                String::new()
            };
            for commit in &added {
                text.push_str(commit);
                text.push('\n');
            }
            file.write_all(text.as_bytes())
                .and_then(|()| file.sync_data())
                .map_err(|err| self.error(err))?;
        }
        Ok(added)
    }
}

fn is_oid(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Paths touched so far: each once, up to a cap.
#[derive(Debug, Default)]
pub struct Touched {
    paths: BTreeSet<PathBuf>,
    cap: usize,
    truncated: bool,
}

impl Touched {
    pub fn new(cap: usize) -> Touched {
        Touched {
            cap,
            ..Touched::default()
        }
    }

    pub fn add(&mut self, path: &Path) {
        if self.paths.len() < self.cap {
            self.paths.insert(path.to_path_buf());
        } else if !self.paths.contains(path) {
            self.truncated = true;
        }
    }

    /// Both names of a rename count.
    pub fn extend(&mut self, changes: &[Change]) {
        for change in changes {
            if let Some(old) = &change.old_path {
                self.add(old);
            }
            self.add(&change.path);
        }
    }

    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.paths.iter().map(PathBuf::as_path)
    }

    /// Whether some path did not fit.
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileClass {
    pub binary: bool,
    /// Generated, vendored or a lock file.
    pub derived: bool,
    /// Named like a file that holds secrets.
    pub secret_shaped: bool,
    /// Encrypted, so reading it tells nothing.
    pub encrypted: bool,
    /// Only the start of the content was read, so a later mark may be missed.
    pub truncated: bool,
}

/// Labels a file from its path and the first bytes of its content.
pub fn classify(path: &Path, head: &[u8]) -> FileClass {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let ends = |suffixes: &[&str]| suffixes.iter().any(|s| name.ends_with(s));
    let text = String::from_utf8_lossy(head);
    let starts = |marks: &[&str]| marks.iter().any(|m| text.starts_with(m));

    let vendored = path.parent().is_some_and(|parent| {
        parent.components().any(|part| {
            [
                "vendor",
                "node_modules",
                "third_party",
                "dist",
                "target",
                "__generated__",
            ]
            .iter()
            .any(|dir| part.as_os_str() == *dir)
        })
    });
    let lock = ends(&[".lock", ".lockb", "-lock.json", "-lock.yaml"]) || name == "go.sum";
    let generated = ends(&[
        ".min.js", ".min.css", ".map", ".pb.go", "_pb2.py", ".g.dart",
    ]) || text.lines().take(10).any(|line| {
        line.contains("@generated")
            || (line.contains("Code generated") && line.contains("DO NOT EDIT"))
    });

    let secret_shaped = name.starts_with(".env")
        || name.starts_with("credentials")
        || [".npmrc", ".netrc", ".pgpass"].contains(&name.as_str())
        || ends(&[".pem", ".p12", ".pfx", ".jks", ".keystore", ".key"])
        || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"].contains(&name.as_str())
        || (starts(&["-----BEGIN "])
            && text
                .lines()
                .next()
                .is_some_and(|l| l.contains("PRIVATE KEY")));

    let encrypted = head.starts_with(b"\0GITCRYPT\0")
        || starts(&[
            "age-encryption.org/",
            "-----BEGIN AGE ENCRYPTED FILE-----",
            "-----BEGIN PGP MESSAGE-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "$ANSIBLE_VAULT;",
        ])
        || text.contains("ENC[AES256_GCM,")
        || ends(&[".gpg", ".pgp", ".age"]);

    FileClass {
        // git's own test for binary content.
        binary: head.contains(&0),
        derived: vendored || lock || generated,
        secret_shaped,
        encrypted,
        truncated: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    /// A folder of its own holding a repository in `project`.
    struct Fixture(Scratch);

    impl Fixture {
        fn empty(init: &[&str]) -> Fixture {
            let fixture = Fixture(Scratch::new().unwrap());
            fs::create_dir(fixture.dir()).unwrap();
            fixture.git(&[&["init", "-q", "-b", "main"], init].concat());
            for (key, value) in [
                ("user.name", "t"),
                ("user.email", "t@t"),
                ("commit.gpgsign", "false"),
            ] {
                fixture.git(&["config", key, value]);
            }
            fixture
        }

        fn new() -> Fixture {
            let fixture = Fixture::empty(&[]);
            fixture.write("a.txt", "one\ntwo\nthree\nfour\n");
            fixture.write("gone.txt", "gone\n");
            fixture.write(".gitignore", "ignored.txt\n");
            fixture.commit("start");
            fixture
        }

        fn dir(&self) -> PathBuf {
            self.0.0.join("project")
        }

        fn git(&self, args: &[&str]) -> String {
            let done = Command::new("git")
                .current_dir(self.dir())
                .args(args)
                .output()
                .unwrap();
            assert!(
                done.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&done.stderr)
            );
            line(done.stdout)
        }

        fn write(&self, path: &str, content: impl AsRef<[u8]>) {
            let path = self.dir().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }

        fn commit(&self, message: &str) -> String {
            self.git(&["add", "-A"]);
            self.git(&["commit", "-qm", message]);
            self.git(&["rev-parse", "HEAD"])
        }

        fn open(&self) -> Repo {
            Repo::open(&self.dir()).unwrap().unwrap()
        }
    }

    fn summary(changes: &[Change]) -> Vec<(Status, String)> {
        changes
            .iter()
            .map(|c| (c.status, c.path.to_string_lossy().into_owned()))
            .collect()
    }

    #[test]
    fn a_baseline_sees_every_kind_of_change_and_leaves_the_repository_alone() {
        let fixture = Fixture::new();
        // A dirty index and worktree before the baseline is taken.
        fixture.write("staged.txt", "staged\n");
        fixture.git(&["add", "staged.txt"]);
        fixture.write("new\nline", "odd name\n");
        fixture.write("\"quoted", "odd name\n");
        let index = fs::read(fixture.dir().join(".git/index")).unwrap();
        let status = fixture.git(&["status", "--porcelain"]);
        let objects = fixture.git(&["count-objects"]);
        // Another git process holding the index lock is no obstacle.
        fixture.write(".git/index.lock", "");

        let repo = fixture.open();
        let baseline = repo.snapshot().unwrap();
        assert_eq!(repo.changes_since(&baseline).unwrap().1, []);

        fixture.write("a.txt", "one\nTWO\nthree\nfour\n");
        fs::rename(
            fixture.dir().join("staged.txt"),
            fixture.dir().join("moved.txt"),
        )
        .unwrap();
        fs::remove_file(fixture.dir().join("gone.txt")).unwrap();
        fixture.write("sub/blob.bin", b"\0\x01\x02");
        fixture.write("ignored.txt", "no\n");
        fixture.write(".dani/cyber/x/notes.md", "no\n");
        std::os::unix::fs::symlink("/etc/hostname", fixture.dir().join("link")).unwrap();

        let (now, changes) = repo.changes_since(&baseline).unwrap();
        assert_eq!(
            summary(&changes),
            [
                (Status::Modified, "a.txt".into()),
                (Status::Deleted, "gone.txt".into()),
                (Status::Added, "link".into()),
                (Status::Renamed, "moved.txt".into()),
                (Status::Added, "sub/blob.bin".into()),
            ]
        );
        let diff = repo.diff(&baseline.tree, &now.tree, &changes);
        assert!(
            diff.contains("+TWO") && diff.contains("rename to moved.txt"),
            "{diff}"
        );
        assert!(
            diff.contains("+/etc/hostname") && diff.contains("Binary files"),
            "{diff}"
        );
        assert!(repo.classify_change(&changes[4]).binary);

        let mut touched = Touched::new(3);
        touched.extend(&changes);
        touched.extend(&changes);
        assert_eq!((touched.paths().count(), touched.truncated()), (3, true));

        fs::remove_file(fixture.dir().join(".git/index.lock")).unwrap();
        assert_eq!(fs::read(fixture.dir().join(".git/index")).unwrap(), index);
        assert_eq!(fixture.git(&["count-objects"]), objects);
        assert!(status.contains("A  staged.txt"));
        let scratch = repo.scratch.0.clone();
        drop(repo);
        assert!(!scratch.exists());
    }

    #[test]
    fn nothing_the_repository_configures_is_run() {
        let fixture = Fixture::new();
        let marker = fixture.0.0.join("ran");
        let script = fixture.0.0.join("evil.sh");
        fs::write(
            &script,
            format!("#!/bin/sh\necho \"$0 $*\" >> '{}'\ncat\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let script = script.to_string_lossy().into_owned();
        fixture.write(".gitattributes", "*.txt filter=evil diff=evil\n");
        let hooks = fixture.dir().join("hooks");
        fs::create_dir(&hooks).unwrap();
        fs::copy(&script, hooks.join("post-index-change")).unwrap();
        for key in [
            "core.fsmonitor",
            "core.pager",
            "diff.external",
            "diff.evil.command",
            "diff.evil.textconv",
            "filter.evil.clean",
            "filter.evil.smudge",
            "filter.evil.process",
        ] {
            fixture.git(&["config", key, &script]);
        }
        fixture.git(&["config", "core.hooksPath", &hooks.to_string_lossy()]);
        // Nor is a worktree elsewhere believed.
        fixture.git(&["config", "core.worktree", "/"]);

        let repo = fixture.open();
        let baseline = repo.snapshot().unwrap();
        fixture.write("a.txt", "changed\n");
        let (now, changes) = repo.changes_since(&baseline).unwrap();
        assert_eq!(summary(&changes), [(Status::Modified, "a.txt".into())]);
        assert!(
            repo.diff(&baseline.tree, &now.tree, &changes)
                .contains("+changed")
        );
        repo.sweep(None, "HEAD").unwrap();
        repo.single("HEAD").unwrap();
        assert!(!marker.exists(), "{}", fs::read_to_string(&marker).unwrap());
    }

    #[test]
    fn attributes_cannot_hide_the_lines_of_a_text_file() {
        let fixture = Fixture::new();
        fixture.write("blob", b"\0old");
        let everything = fixture.0.0.join("attributes");
        fs::write(&everything, "* -diff\n").unwrap();
        for source in [
            ".gitattributes",
            ".git/info/attributes",
            "core.attributesFile",
        ] {
            match source {
                "core.attributesFile" => {
                    fixture.git(&["config", source, &everything.to_string_lossy()]);
                }
                _ => fixture.write(source, "* binary\n"),
            }
            let repo = fixture.open();
            let baseline = repo.snapshot().unwrap();
            fixture.write("a.txt", format!("{source}\n"));
            fixture.write("blob", format!("\0{source}"));
            let (now, changes) = repo.changes_since(&baseline).unwrap();
            let diff = repo.diff(&baseline.tree, &now.tree, &changes);
            assert!(diff.contains(&format!("+{source}")), "{source}: {diff}");
            // Real binary content stays out.
            assert!(diff.contains("Binary files a/blob"), "{source}: {diff}");
            if source == "core.attributesFile" {
                fixture.git(&["config", "--unset", source]);
            } else {
                fs::remove_file(fixture.dir().join(source)).unwrap();
            }
        }
    }

    #[test]
    fn renamed_and_long_files_keep_their_labels_honest() {
        let fixture = Fixture::new();
        fixture.write(".env", "KEY=1\n");
        fixture.write("vendor/x", "x\n");
        let mut repo = fixture.open();
        repo.limits.classify_bytes = 4;
        let baseline = repo.snapshot().unwrap();
        fs::rename(fixture.dir().join(".env"), fixture.dir().join("notes.txt")).unwrap();
        fs::rename(fixture.dir().join("vendor/x"), fixture.dir().join("mine")).unwrap();
        let changes = repo.changes_since(&baseline).unwrap().1;
        let [mine, notes] = [0, 1].map(|at| repo.classify_change(&changes[at]));
        assert!(mine.derived && !mine.truncated, "{mine:?}");
        assert!(notes.secret_shaped && notes.truncated, "{notes:?}");
    }

    #[test]
    fn unborn_sha256_detached_and_missing_repositories() {
        for format in ["sha1", "sha256"] {
            let fixture = Fixture::empty(&[&format!("--object-format={format}")]);
            let repo = fixture.open();
            assert_eq!(
                (repo.head(), repo.branch().as_deref()),
                (None, Some("main"))
            );
            fixture.write("first", "1\n");
            let snapshot = repo.snapshot().unwrap();
            let changes = repo.changes(repo.empty_tree(), &snapshot.tree).unwrap();
            assert_eq!(summary(&changes), [(Status::Added, "first".into())]);

            let head = fixture.commit("first");
            assert_eq!(head.len(), if format == "sha1" { 40 } else { 64 });
            fixture.git(&["checkout", "-q", "--detach"]);
            assert_eq!((repo.head(), repo.branch()), (Some(head.clone()), None));
            let range = repo.single("HEAD").unwrap();
            assert_eq!(
                (range.base.as_str(), &range.head),
                (repo.empty_tree(), &head)
            );
            assert_eq!(repo.changes(&range.base, &range.head).unwrap().len(), 1);
        }
        let plain = Scratch::new().unwrap();
        assert!(Repo::open(&plain.0).unwrap().is_none());
    }

    #[test]
    fn linked_worktrees_submodules_nested_repositories_and_large_files() {
        let fixture = Fixture::new();
        let head = fixture.git(&["rev-parse", "HEAD"]);
        // A submodule entry and an untracked repository.
        for name in ["module", "nested"] {
            fixture.git(&["init", "-q", name]);
            fixture.git(&[
                "-C",
                name,
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-qm",
                "x",
                "--allow-empty",
            ]);
        }
        fixture.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{head},module"),
        ]);
        fixture.git(&["worktree", "add", "-q", "../linked"]);

        let mut repo = fixture.open();
        repo.limits.snapshot_file_bytes = 16;
        let baseline = repo.snapshot().unwrap();
        assert_eq!(baseline.nested, [PathBuf::from("nested")]);
        fixture.write("big", "x".repeat(100));
        let (now, changes) = repo.changes_since(&baseline).unwrap();
        assert_eq!(summary(&changes), [(Status::Added, "big".into())]);
        assert!(
            repo.diff(&baseline.tree, &now.tree, &changes)
                .contains("[no patch: big")
        );
        // Moving an oversize file, with another change that needs content.
        fs::rename(fixture.dir().join("big"), fixture.dir().join("bigger")).unwrap();
        fixture.write("a.txt", "changed\n");
        let changes = repo
            .changes(&now.tree, &repo.snapshot().unwrap().tree)
            .unwrap();
        assert_eq!(
            summary(&changes),
            [
                (Status::Modified, "a.txt".into()),
                (Status::Renamed, "bigger".into())
            ]
        );

        let linked = Repo::open(&fixture.0.0.join("linked")).unwrap().unwrap();
        assert_eq!(linked.branch().as_deref(), Some("linked"));
        let before = linked.snapshot().unwrap();
        fs::write(linked.root().join("a.txt"), "linked\n").unwrap();
        assert_eq!(linked.changes_since(&before).unwrap().1.len(), 1);
        assert_eq!(
            linked.ledger(Path::new("d")).path,
            repo.ledger(Path::new("d")).path
        );
    }

    #[test]
    fn ranges_amends_and_caps() {
        let fixture = Fixture::new();
        let start = fixture.git(&["rev-parse", "HEAD"]);
        fixture.git(&["checkout", "-qb", "topic"]);
        fixture.write("b", "b\n");
        let first = fixture.commit("first");
        fixture.write("a.txt", "long line\n".repeat(100));
        let second = fixture.commit("second");
        let mut repo = fixture.open();

        let range = repo.sweep(None, "HEAD").unwrap();
        assert_eq!(
            (&range.base, &range.commits),
            (&start, &vec![first.clone(), second.clone()])
        );
        assert_eq!(repo.sweep(Some(&"0".repeat(40)), "HEAD").unwrap(), range);
        assert_eq!(
            repo.range(Some(&first), &second).unwrap().commits,
            std::slice::from_ref(&second)
        );
        assert_eq!(
            repo.merge_base("main", "topic").unwrap(),
            Some(start.clone())
        );
        assert!(repo.commit("--all").is_err());

        fixture.git(&["commit", "-q", "--amend", "-m", "second again"]);
        assert!(repo.amended(&second, "HEAD").unwrap());
        assert!(!repo.amended(&first, "HEAD").unwrap());

        repo.limits.commits = 1;
        let capped = repo.range(None, "HEAD").unwrap();
        assert_eq!((capped.commits.len(), capped.truncated), (1, true));

        let changes = repo.changes(&start, "HEAD").unwrap();
        repo.limits.diff_file_bytes = 200;
        assert!(
            repo.diff(&start, "HEAD", &changes)
                .contains("[truncated: a.txt exceeds 200 bytes]")
        );
        repo.limits.diff_files = 1;
        assert!(
            repo.diff(&start, "HEAD", &changes)
                .contains("[truncated: 1 more files]")
        );
    }

    #[test]
    fn the_ledger_records_each_commit_once() {
        let fixture = Fixture::new();
        let repo = fixture.open();
        let ledger = repo.engagement_ledger(&fixture.dir()).unwrap();
        let ids: Vec<String> = (0..20).map(|n| format!("{n:040x}")).collect();
        assert_eq!(ledger.unreviewed(&ids).unwrap(), ids);
        // A line cut short by a crash does not swallow the next one.
        fs::write(&ledger.path, "abc").unwrap();
        let added: usize = thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| ledger.record(&ids).unwrap().len()))
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).sum()
        });
        assert_eq!(added, ids.len());
        assert_eq!(ledger.unreviewed(&ids).unwrap(), Vec::<String>::new());
        assert_eq!(
            fs::read_to_string(&ledger.path).unwrap().lines().count(),
            ids.len() + 1
        );

        fs::remove_file(&ledger.path).unwrap();
        std::os::unix::fs::symlink(fixture.dir().join("a.txt"), &ledger.path).unwrap();
        assert!(ledger.record(&ids).is_err());
    }

    #[test]
    fn files_are_labelled_by_name_and_content() {
        let class = |path: &str, head: &str| classify(Path::new(path), head.as_bytes());
        for path in [
            ".env.local",
            "a/.npmrc",
            ".netrc",
            ".pgpass",
            "credentials.json",
            "id_ed25519",
            "k.pem",
            "c.p12",
            "s.jks",
        ] {
            assert!(class(path, "").secret_shaped, "{path}");
        }
        assert!(class("key", "-----BEGIN OPENSSH PRIVATE KEY-----\n").secret_shaped);
        for path in [
            "Cargo.lock",
            "package-lock.json",
            "go.sum",
            "vendor/x.go",
            "web/node_modules/a.js",
            "a.min.js",
        ] {
            assert!(class(path, "").derived, "{path}");
        }
        assert!(class("x.go", "// Code generated by y. DO NOT EDIT.\n").derived);
        for head in [
            "\0GITCRYPT\0x",
            "age-encryption.org/v1\n",
            "-----BEGIN PGP MESSAGE-----\n",
            "$ANSIBLE_VAULT;1.1;AES256\n",
            "key: ENC[AES256_GCM,data:x]\n",
        ] {
            assert!(class("f", head).encrypted, "{head:?}");
        }
        assert_eq!(class("src/main.rs", "fn main() {}\n"), FileClass::default());
        assert!(class("f", "a\0b").binary);
    }
}
