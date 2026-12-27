//! Git worktrees that keep each task's changes apart from the user's checkout.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use regex::Regex;

use crate::process;

const MAX_DIFF: usize = 20_000;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Workspace {
    pub root: PathBuf,
    /// The folder in it that matches where dani was started.
    pub cwd: PathBuf,
    pub branch: String,
    /// The commit the branch started from.
    pub base: String,
}

/// What a step left behind.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Changes {
    pub diff: String,
    pub stat: String,
    pub problem: Option<String>,
}

const GIT_LIMIT: Duration = Duration::from_secs(120);
/// Checking out a large repository on a slow disk takes a while.
const WORKTREE_LIMIT: Duration = Duration::from_secs(15 * 60);
const MAX_GIT_ERROR: usize = 600;

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    git_within(dir, args, GIT_LIMIT)
}

fn git_within(dir: &Path, args: &[&str], limit: Duration) -> Result<String, String> {
    let mut command = Command::new("git");
    command
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_EDITOR", "true")
        // Errors are matched and filtered by their English text.
        .env("LC_ALL", "C");
    let done = process::output(&mut command, limit, &AtomicBool::new(false))
        .map_err(|err| format!("could not run git: {err}"))?;
    if done.code == Some(0) {
        return Ok(String::from_utf8_lossy(&done.stdout).to_string());
    }
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&done.stderr),
        String::from_utf8_lossy(&done.stdout)
    );
    let mut why = without_progress(&text);
    if done.code == Some(124) {
        why = format!("timed out after {} s. {why}", limit.as_secs()).trim_end().to_string();
    }
    Err(format!("git {} failed: {why}", args[0]))
}

/// What git said without its progress meters, keeping the end if it is long.
fn without_progress(text: &str) -> String {
    static PROGRESS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(remote: )?[A-Z][A-Za-z ]+:\s+\d+% \(").expect("progress regex compiles")
    });
    let text = text
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty() && !PROGRESS.is_match(line))
        .collect::<Vec<_>>()
        .join("\n");
    let count = text.chars().count();
    if count <= MAX_GIT_ERROR {
        return text;
    }
    format!("…{}", text.chars().skip(count - MAX_GIT_ERROR).collect::<String>())
}

/// Whether a worktree can be made here: a repository with a commit.
pub fn available(dir: &Path) -> bool {
    git(dir, &["rev-parse", "--verify", "--quiet", "HEAD"]).is_ok()
}

/// Whether a local branch with this name exists in the repository at `dir`.
pub fn branch_exists(dir: &Path, branch: &str) -> bool {
    git(dir, &["rev-parse", "--verify", "--quiet", &format!("refs/heads/{branch}")]).is_ok()
}

/// Conventional Commits types, with the words task titles tend to start with.
const TYPES: [(&str, &[&str]); 9] = [
    ("fix", &["fix", "fixes", "fixed", "bug", "bugfix", "repair"]),
    (
        "feat",
        &["feat", "feature", "add", "adds", "implement", "introduce", "support", "new"],
    ),
    ("docs", &["docs", "doc", "document", "documentation", "readme"]),
    ("test", &["test", "tests", "testing"]),
    (
        "refactor",
        &["refactor", "rename", "move", "extract", "clean", "cleanup", "simplify"],
    ),
    ("perf", &["perf", "optimize", "optimise", "speed", "faster"]),
    ("style", &["style", "format", "lint"]),
    ("chore", &["chore", "bump", "upgrade", "update", "tidy", "polish"]),
    ("ci", &["ci"]),
];

/// The conventional branch type for a task, and the part of its title to slug.
fn split_type(title: &str) -> (&'static str, &str) {
    let title = title.trim();
    let end = title.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(title.len());
    let word = title[..end].to_ascii_lowercase();
    let rest = title[end..]
        .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '-' | '/' | '_'))
        .trim_start();
    let kind = TYPES
        .iter()
        .find(|(_, words)| words.contains(&word.as_str()))
        .map(|(kind, _)| *kind);
    match (kind, rest.is_empty()) {
        (Some(kind), false) => (kind, rest),
        (Some(kind), true) => (kind, title),
        (None, _) => ("feat", title),
    }
}

/// A branch name such as `fix/login-timeout`.
pub fn branch_name(title: &str) -> String {
    let (kind, rest) = split_type(title);
    format!("{kind}/{}", slug(rest))
}

pub fn slug(title: &str) -> String {
    let mut out = String::new();
    for ch in title.to_lowercase().chars() {
        if out.len() >= 40 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_end_matches('-');
    if out.is_empty() { "task".to_string() } else { out.to_string() }
}

/// Makes a worktree on a new branch that starts from `from`, or else from the
/// last commit.
pub fn create(dir: &Path, home: &Path, title: &str, from: Option<&str>) -> Result<Workspace, String> {
    let prefix = git(dir, &["rev-parse", "--show-prefix"])?.trim().to_string();
    let common = git(dir, &["rev-parse", "--path-format=absolute", "--git-common-dir"])?;
    let common = PathBuf::from(common.trim());
    let project = if common.ends_with(".git") { common.parent().unwrap_or(&common) } else { &common };
    let project = project.file_name().unwrap_or_default();

    let name = branch_name(title);
    let free = || {
        (1..)
            .map(|nth| if nth == 1 { name.clone() } else { format!("{name}-{nth}") })
            .map(|branch| (home.join(project).join(&branch), branch))
            .find(|(root, branch)| !root.exists() && !branch_exists(dir, branch))
            .ok_or("no free branch name")
    };
    // Two tasks with one title must not both take the same free name.
    static NAMING: Mutex<()> = Mutex::new(());
    let naming = NAMING.lock().unwrap_or_else(PoisonError::into_inner);
    let mut tries = 0;
    let (root, branch) = loop {
        let (root, branch) = free()?;
        let path = root.to_string_lossy().to_string();
        let args = ["worktree", "add", "--quiet", "-b", &branch, &path, from.unwrap_or("HEAD")];
        let Err(err) = git_within(dir, &args, WORKTREE_LIMIT) else {
            break (root, branch);
        };
        // Someone else owns a branch or folder that is already there, such as
        // another session's runner: leave it alone and take the next name.
        if err.contains("already exists") || err.contains("already used by") {
            tries += 1;
            if tries < 3 {
                continue;
            }
            return Err(err);
        }
        return Err(match clean_up(dir, &root, Some(&branch)) {
            Ok(()) => err,
            Err(left) => format!("{err}\n{left}"),
        });
    };
    drop(naming);
    let base = git(&root, &["rev-parse", "HEAD"])?.trim().to_string();
    let cwd = root.join(prefix);
    // The folder may hold no committed file yet.
    let _ = std::fs::create_dir_all(&cwd);
    Ok(Workspace { root, cwd, branch, base })
}

/// Removes a half-made worktree, locked or not, and the branch made for it, or
/// says what is left to remove by hand.
fn clean_up(dir: &Path, root: &Path, branch: Option<&str>) -> Result<(), String> {
    let path = root.to_string_lossy();
    // Fails when nothing was made, which is fine.
    let _ = git(dir, &["worktree", "remove", "--force", "--force", &path]);
    if let Some(branch) = branch
        && branch_exists(dir, branch)
    {
        let _ = git(dir, &["branch", "-D", branch]);
    }
    let left = root.exists() || branch.is_some_and(|branch| branch_exists(dir, branch));
    if !left {
        return Ok(());
    }
    let delete = branch.map(|branch| format!(" and `git branch -D {branch}`")).unwrap_or_default();
    Err(format!(
        "A partial worktree is left in {path}; remove it with `git worktree remove --force \
         --force {path}`{delete}."
    ))
}

/// Makes the worktree of `space` again on its own branch, which is never
/// created or deleted here.
pub fn restore(dir: &Path, space: &Workspace) -> Result<Workspace, String> {
    check_restorable(dir, space)?;
    if !space.root.exists() {
        let path = space.root.to_string_lossy();
        // Clears a registration left by a folder that was deleted or locked.
        let _ = git(dir, &["worktree", "remove", "--force", "--force", &path]);
        let args = ["worktree", "add", "--quiet", &path, &space.branch];
        if let Err(err) = git_within(dir, &args, WORKTREE_LIMIT) {
            // Without `--force` git refuses a branch checked out elsewhere,
            // so whatever is at `root` now was made by this call.
            if !err.contains("already") {
                let _ = clean_up(dir, &space.root, None);
            }
            return Err(format!("cannot rebuild the worktree in {path}: {err}"));
        }
    }
    let _ = std::fs::create_dir_all(&space.cwd);
    Ok(space.clone())
}

/// Says why the worktree of `space` cannot be rebuilt.
pub fn check_restorable(dir: &Path, space: &Workspace) -> Result<(), String> {
    let gone = |what: String| {
        Err(format!("cannot rebuild the worktree in {}: {what} is gone", space.root.display()))
    };
    if !branch_exists(dir, &space.branch) {
        return gone(format!("its branch {}", space.branch));
    }
    if git(dir, &["cat-file", "-e", &format!("{}^{{commit}}", space.base)]).is_err() {
        return gone(format!("its base commit {}", space.base));
    }
    Ok(())
}

impl Workspace {
    /// Takes back a worktree nobody has used.
    pub fn discard(&self, dir: &Path) {
        if git(dir, &["worktree", "remove", &self.root.to_string_lossy()]).is_ok() {
            let _ = git(dir, &["branch", "-d", &self.branch]);
        }
    }

    /// Takes away the worktree but not its branch, or says why it has to stay.
    pub fn remove(&self, dir: &Path) -> Result<(), String> {
        if !self.root.exists() {
            return Ok(());
        }
        // Commits outside any branch would be lost with the worktree.
        git(&self.root, &["symbolic-ref", "--quiet", "HEAD"]).map_err(|_| "it is not on a branch")?;
        // git checks this too, but the user's config can hide untracked files from it.
        if !git(&self.root, &["status", "--porcelain", "--untracked-files=normal"])?.trim().is_empty() {
            return Err("it has uncommitted changes".to_string());
        }
        git(dir, &["worktree", "remove", &self.root.to_string_lossy()]).map(drop)
    }

    /// Commits what the agent left uncommitted, so later work can build on the
    /// branch, and collects everything the branch changed.
    pub fn settle(&self, id: usize) -> Changes {
        let mut changes = Changes::default();
        let commit = || -> Result<(), String> {
            if git(&self.root, &["status", "--porcelain"])?.trim().is_empty() {
                return Ok(());
            }
            git(&self.root, &["add", "-A"])?;
            git(&self.root, &["commit", "-m", &format!("chore: save the work of task {id}")])?;
            Ok(())
        };
        if let Err(err) = commit() {
            changes.problem = Some(format!("Some work is not committed: {err}"));
        }
        changes.stat = git(&self.root, &["diff", "--shortstat", &self.base])
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut diff = git(&self.root, &["diff", &self.base]).unwrap_or_default();
        if diff.len() > MAX_DIFF {
            let end = (0..=MAX_DIFF).rev().find(|at| diff.is_char_boundary(*at)).unwrap_or(0);
            diff.truncate(end);
            diff.push_str(&format!("\n… cut here; `git diff {}` shows the rest", self.base));
        }
        changes.diff = diff;
        changes
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A repository with one commit, in a folder of its own.
    pub fn repo(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dani-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let project = dir.join("project");
        std::fs::create_dir_all(project.join("sub")).unwrap();
        std::fs::write(project.join("sub/a.txt"), "one\n").unwrap();
        for args in [
            &["init", "-q"][..],
            &["config", "user.name", "t"],
            &["config", "user.email", "t@t"],
            &["config", "commit.gpgsign", "false"],
            &["add", "-A"],
            &["commit", "-qm", "chore: start"],
        ] {
            git(&project, args).unwrap();
        }
        dir
    }

    #[test]
    fn work_lands_on_its_own_branch() {
        let dir = repo("workspace");
        let project = dir.join("project");
        assert_eq!(branch_name("Fix: the Thing!"), "fix/the-thing");
        assert_eq!(branch_name("Add the jump button"), "feat/the-jump-button");
        assert_eq!(branch_name("Docs: rewrite setup"), "docs/rewrite-setup");
        assert_eq!(branch_name("Refactor the parser"), "refactor/the-parser");
        assert_eq!(branch_name("Jump to bottom"), "feat/jump-to-bottom");
        assert_eq!(branch_name("Fix"), "fix/fix");

        let first =
            create(&project.join("sub"), &dir.join("trees"), "Fix: the Thing!", None).unwrap();
        assert_eq!(first.branch, "fix/the-thing");
        assert_eq!(first.cwd, dir.join("trees/project/fix/the-thing/sub"));

        std::fs::write(first.cwd.join("a.txt"), "two\n").unwrap();
        std::fs::write(first.cwd.join("b.txt"), "new\n").unwrap();
        let changes = first.settle(1);
        assert_eq!(changes.problem, None);
        assert!(changes.diff.contains("+two") && changes.diff.contains("b.txt"), "{}", changes.diff);
        assert_eq!(std::fs::read_to_string(project.join("sub/a.txt")).unwrap(), "one\n");

        // The same name again gets another branch, and can build on the first.
        let second =
            create(&project, &dir.join("trees"), "Fix: the Thing!", Some(&first.branch)).unwrap();
        assert_eq!(second.branch, "fix/the-thing-2");
        assert_eq!(std::fs::read_to_string(second.cwd.join("sub/a.txt")).unwrap(), "two\n");
        second.discard(&project);
        assert!(!second.root.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_worktree_is_removed_only_when_nothing_is_lost() {
        let dir = repo("remove");
        let project = dir.join("project");
        let space = create(&project, &dir.join("trees"), "Fix it", None).unwrap();

        // Even when git is told not to mention untracked files.
        git(&project, &["config", "status.showUntrackedFiles", "no"]).unwrap();
        std::fs::write(space.root.join("new.txt"), "new\n").unwrap();
        assert!(space.remove(&project).unwrap_err().contains("uncommitted"));
        assert!(space.root.join("new.txt").exists());

        git(&space.root, &["add", "-A"]).unwrap();
        git(&space.root, &["commit", "-qm", "feat: new"]).unwrap();
        git(&space.root, &["checkout", "-q", "--detach"]).unwrap();
        assert!(space.remove(&project).unwrap_err().contains("not on a branch"));

        git(&space.root, &["checkout", "-q", &space.branch]).unwrap();
        space.remove(&project).unwrap();
        assert!(!space.root.exists());
        assert_eq!(git(&project, &["show", "fix/it:new.txt"]).unwrap(), "new\n");
        // Gone already, which is fine.
        space.remove(&project).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_errors_drop_progress_meters() {
        let text = "Preparing worktree\nUpdating files:  12% (1/8)\rUpdating files: 100% (8/8), done.\nerror: disk full\n";
        assert_eq!(without_progress(text), "Preparing worktree\nerror: disk full");
        assert!(without_progress(&"x".repeat(5000)).chars().count() <= MAX_GIT_ERROR + 1);
    }

    #[test]
    fn a_failed_checkout_leaves_nothing_behind() {
        let dir = repo("smudge");
        let project = dir.join("project");
        std::fs::write(project.join(".gitattributes"), "*.txt filter=broken\n").unwrap();
        git(&project, &["add", "-A"]).unwrap();
        git(&project, &["commit", "-qm", "chore: filter"]).unwrap();
        git(&project, &["config", "filter.broken.smudge", "false"]).unwrap();
        git(&project, &["config", "filter.broken.required", "true"]).unwrap();
        assert!(create(&project, &dir.join("trees"), "Fix it", None).is_err());
        assert!(!dir.join("trees/project/fix/it").exists());
        assert!(!branch_exists(&project, "fix/it"));
        assert!(!git(&project, &["worktree", "list"]).unwrap().contains("fix/it"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parallel_tasks_with_one_title_get_their_own_worktrees() {
        let dir = repo("parallel");
        let project = dir.join("project");
        let trees = dir.join("trees");
        let made: Vec<Workspace> = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..2)
                .map(|_| scope.spawn(|| create(&project, &trees, "Fix it", None).unwrap()))
                .collect();
            jobs.into_iter().map(|job| job.join().unwrap()).collect()
        });
        assert_ne!(made[0].branch, made[1].branch);
        assert!(made.iter().all(|space| space.root.join("sub/a.txt").exists()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_worktree_is_rebuilt_on_its_own_branch() {
        let dir = repo("restore");
        let project = dir.join("project");
        let space = create(&project, &dir.join("trees"), "Fix it", None).unwrap();
        std::fs::write(space.root.join("new.txt"), "new\n").unwrap();
        space.settle(1);
        std::fs::remove_dir_all(&space.root).unwrap();
        let back = restore(&project, &space).unwrap();
        assert_eq!((&back.branch, &back.base), (&space.branch, &space.base));
        assert!(back.root.join("new.txt").exists());

        back.remove(&project).unwrap();
        git(&project, &["checkout", "-q", &space.branch]).unwrap();
        let err = restore(&project, &space).unwrap_err();
        assert!(err.contains("cannot rebuild"), "{err}");
        assert!(branch_exists(&project, &space.branch));
        git(&project, &["checkout", "-q", "--detach"]).unwrap();
        git(&project, &["branch", "-D", &space.branch]).unwrap();
        assert!(restore(&project, &space).unwrap_err().contains("its branch fix/it is gone"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
