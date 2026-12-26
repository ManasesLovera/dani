//! Deterministic secret scanner (T19): known credential formats and private
//! keys in files, diffs and git history. No model and no network.
//!
//! A secret value never leaves this module: findings carry only file, line,
//! rule, location, commit and count, and `redact` masks values in any text.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

use regex::{Regex, RegexBuilder, RegexSet};
use serde::{Deserialize, Serialize};

use crate::baseline::Repo;

const PROJECT_RULES_PATH: &str = ".dani/cyber/secrets.toml";
const MAX_RULE_FILE_BYTES: u64 = 64 * 1024;
const MAX_EXTRA_RULES: usize = 100;
const MAX_PATTERN_BYTES: usize = 512;
/// Longer lines are matched in pieces that overlap, so memory stays bounded.
const CHUNK: usize = 64 * 1024;
const OVERLAP: usize = 1024;
const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_COMMIT_BYTES: u64 = 10 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_FILES: usize = 20_000;
const MAX_COMMITS: usize = 100_000;
const MAX_FINDINGS: usize = 1_000;
/// Commits scanned by `history` when nothing else is asked for.
const DEFAULT_COMMITS: usize = 100;
/// Lines after a key header in which its body has to start.
const KEY_LOOKAHEAD: usize = 4;
const SKIPPED_DIRS: [&str; 6] = [".git", ".dani", "node_modules", "vendor", "third_party", "target"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    id: String,
    kind: Option<String>,
    pattern: String,
}

struct Rule {
    id: String,
    kind: String,
    regex: Regex,
}

#[derive(Deserialize)]
struct Pack {
    #[serde(default)]
    rule: Vec<RuleSpec>,
}

static BUILTIN: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let pack: Pack = toml::from_str(include_str!("../assets/cyber/secrets.toml"))
        .expect("built-in secret rules parse");
    pack.rule
        .into_iter()
        .map(|spec| Rule {
            regex: Regex::new(&spec.pattern.replace(r"\b", r"(?-u:\b)"))
                .expect("built-in secret regex compiles"),
            kind: spec.kind.unwrap_or_else(|| spec.id.clone()),
            id: spec.id,
        })
        .collect()
});

/// All built-in patterns in one pass, so a line is matched once however many
/// rules there are.
static PREFILTER: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(BUILTIN.iter().map(|rule| rule.regex.as_str()))
        .expect("built-in secret regexes combine")
});

/// The rules that can match `text`: those built-ins that do, and every extra.
fn candidates<'a>(text: &str, extra: &'a [Rule]) -> impl Iterator<Item = &'a Rule> {
    PREFILTER
        .matches(text)
        .into_iter()
        .map(|index| &BUILTIN[index])
        .chain(extra)
}

static KEY_BEGIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-{4,5} ?BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)? ?-{4,5}")
        .expect("key header regex compiles")
});
static KEY_END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-{4,5} ?END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)? ?-{4,5}")
        .expect("key footer regex compiles")
});

/// The base64 run a line ends in, whatever prefixes it (diff marks, line
/// numbers, `path:12:`).
fn key_material(line: &str) -> Option<&str> {
    let line = line.trim_end_matches(|ch: char| ch.is_whitespace() || "\"',;\\".contains(ch));
    let line = line.strip_suffix(r"\n").unwrap_or(line);
    let start = line
        .rfind(|ch: char| !(ch.is_ascii_alphanumeric() || "+/=".contains(ch)))
        .map_or(0, |at| at + line[at..].chars().next().map_or(1, char::len_utf8));
    Some(&line[start..]).filter(|run| run.len() >= 16)
}

/// OpenSSH names its cipher inside the body; "none" is an unprotected key.
fn is_encrypted_openssh(material: &str) -> bool {
    material.starts_with("b3BlbnNzaC1rZXktdjE")
        && !material.starts_with("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU")
}

fn is_key_header_field(line: &str) -> bool {
    ["Proc-Type:", "DEK-Info:", "Comment:", "Version:", "Subject:"]
        .iter()
        .any(|field| line.contains(field))
}

/// Masks private key blocks, complete or truncated.
fn redact_keys(text: &str) -> String {
    if !text.contains("PRIVATE KEY") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut inside = false;
    for piece in text.split_inclusive('\n') {
        let line = piece.trim_end_matches(['\n', '\r']);
        let ending = &piece[line.len()..];
        let mut rest = line;
        if inside {
            if let Some(end) = KEY_END.find(rest) {
                rest = &rest[end.end()..];
                inside = false;
            } else if key_material(rest).is_some()
                || is_key_header_field(rest)
                || rest.trim().len() < 16
            {
                out.push_str("[redacted:private-key]");
                out.push_str(ending);
                continue;
            } else {
                inside = false;
            }
        }
        while let Some(begin) = KEY_BEGIN.find(rest) {
            out.push_str(&rest[..begin.start()]);
            out.push_str("[redacted:private-key]");
            let body = &rest[begin.end()..];
            match KEY_END.find(body) {
                Some(end) => rest = &body[end.end()..],
                None => {
                    inside = true;
                    rest = "";
                }
            }
        }
        out.push_str(rest);
        out.push_str(ending);
    }
    out
}

fn redact_with(text: &str, extra: &[Rule]) -> String {
    static URL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(://[^\s/:@]+:)[^\s/@\[$<{]+@").expect("url regex compiles")
    });
    static BEARER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=\-]{20,}").expect("bearer regex compiles")
    });
    let mut text = redact_keys(text);
    let rules: Vec<&Rule> = candidates(&text, extra).collect();
    for rule in rules {
        if !rule.regex.is_match(&text) {
            continue;
        }
        text = rule
            .regex
            .replace_all(&text, |hit: &regex::Captures| {
                let whole = hit.get(0).expect("a match");
                let secret = hit.get(1).unwrap_or(whole);
                format!(
                    "{}[redacted:{}]{}",
                    &whole.as_str()[..secret.start() - whole.start()],
                    rule.id,
                    &whole.as_str()[secret.end() - whole.start()..]
                )
            })
            .into_owned();
    }
    let text = URL.replace_all(&text, "${1}[redacted]@");
    BEARER.replace_all(&text, "${1}[redacted]").into_owned()
}

/// Masks every built-in secret format and private key in `text`.
pub fn redact(text: &str) -> String {
    redact_with(text, &[])
}

/// Redacts `text` for export, refusing if anything key-like is left.
pub fn redact_report(text: &str) -> Result<String, String> {
    let clean = redact(text);
    let left = PREFILTER.is_match(&clean);
    if left {
        return Err("refusing to emit a report that still holds key-like values".to_string());
    }
    Ok(clean)
}

fn is_placeholder(value: &str) -> bool {
    const WORDS: [&str; 10] = [
        "example", "dummy", "placeholder", "sample", "changeme", "notreal", "fake", "redacted",
        "xxxxx", "your_",
    ];
    let lower = value.to_ascii_lowercase();
    let mut run = 0;
    let mut last = 0;
    WORDS.iter().any(|word| lower.contains(word))
        || lower.bytes().any(|byte| {
            run = if byte == last { run + 1 } else { 1 };
            last = byte;
            run >= 10
        })
}

fn is_test_path(path: &str) -> bool {
    static TEST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)(^|/)(tests?|__tests__|__mocks__|spec|fixtures?|testdata)/|(_test\.go|\.(test|spec)\.[jt]sx?|(^|/)test_[^/]*\.py)$",
        )
        .expect("test path regex compiles")
    });
    TEST.is_match(path)
}

fn is_vendor_path(path: &str) -> bool {
    path.split('/').any(|part| SKIPPED_DIRS.contains(&part))
}

/// Firebase client keys ship inside apps by design.
fn is_public_firebase_key(path: &str, line: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with("google-services.json")
        || lower.ends_with("googleservice-info.plist")
        || lower.contains("firebase") && line.contains("apiKey")
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub kind: String,
    pub file: String,
    pub line: usize,
    /// `file`, `worktree` or `history`.
    pub location: &'static str,
    /// The oldest scanned commit that added it.
    pub commit: Option<String>,
    pub count: usize,
    /// The redacted line, for evidence files only.
    #[serde(skip)]
    snippet: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub notices: Vec<String>,
    /// A size, count or time cap left something unscanned.
    pub cut: bool,
    pub files_scanned: usize,
    pub commits_scanned: usize,
    pub bytes_scanned: u64,
    /// Matches dropped as placeholders, public keys or excluded paths.
    pub suppressed: usize,
    /// Commits with findings that a remote already has.
    pub published: Vec<String>,
    /// Where each finding is. The hash of its value stays in memory.
    #[serde(skip)]
    seen: HashMap<(String, String, u64), usize>,
}

impl Report {
    fn cut(&mut self, why: String) {
        self.cut = true;
        if !self.notices.contains(&why) {
            self.notices.push(why);
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "Secret scan: {} finding(s), {} file(s), {} commit(s), {} bytes, {} suppressed{}.",
            self.findings.len(),
            self.files_scanned,
            self.commits_scanned,
            self.bytes_scanned,
            self.suppressed,
            if self.cut { "; INCOMPLETE, a cap was reached" } else { "" }
        )
    }

    pub fn render(&self) -> String {
        let mut text = self.summary();
        for finding in &self.findings {
            let _ = write!(
                text,
                "\n- {} ({}) {}:{} [{}",
                finding.kind, finding.rule_id, finding.file, finding.line, finding.location
            );
            if let Some(commit) = &finding.commit {
                let _ = write!(text, " {}", short(commit));
                if self.published.contains(commit) {
                    text.push_str(", pushed");
                }
            }
            let _ = write!(text, "] count={}", finding.count);
        }
        for notice in &self.notices {
            let _ = write!(text, "\nNote: {notice}");
        }
        if !self.findings.is_empty() {
            text.push_str(
                "\nRemediation: rotate or revoke anything committed or pushed; removing it from \
                 the code is not enough. For unpublished commits, amend or fixup and rebase so \
                 the value leaves history (still rotate if it was shared elsewhere). dani never \
                 rewrites history; the operator decides.",
            );
        }
        text
    }
}

fn short(commit: &str) -> &str {
    commit.get(..12).unwrap_or(commit)
}

/// Where the lines being fed come from.
struct Source<'a> {
    file: &'a str,
    location: &'static str,
    commit: Option<&'a str>,
}

/// A key header waiting for its body.
struct Header {
    line: usize,
    encrypted: bool,
    left: usize,
}

#[derive(Default)]
pub struct Scanner {
    extra: Vec<Rule>,
    include_tests: bool,
    notices: Vec<String>,
}

/// What to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Files and folders; the whole project when empty.
    Tree(Vec<PathBuf>),
    /// Lines added by uncommitted changes, untracked files included.
    Changes,
    /// Lines added by the commits a push would bring.
    Push,
    /// Lines added by past commits: `all`, a count, `base..head` or a commit.
    History(Option<String>),
}

impl Target {
    pub fn parse(source: Option<&str>, path: Option<&str>, range: Option<&str>) -> Result<Self, String> {
        Ok(match source.unwrap_or("tree") {
            "tree" => Target::Tree(path.map(PathBuf::from).into_iter().collect()),
            "changes" => Target::Changes,
            "push" => Target::Push,
            "history" => Target::History(range.map(str::to_string)),
            other => return Err(format!("unknown source {other:?}")),
        })
    }
}

impl Scanner {
    /// Built-in rules plus the user's and the project's additions.
    pub fn for_project(root: &Path) -> Self {
        let mut scanner = Scanner::default();
        if let Some(dir) = crate::config::config_dir() {
            scanner.load(&dir.join("cyber/secrets.toml"), "user");
        }
        scanner.load(&root.join(PROJECT_RULES_PATH), "project");
        scanner
    }

    pub fn include_tests(mut self, include: bool) -> Self {
        self.include_tests = include;
        self
    }

    /// Adds rules from a file that may be repo-controlled, so untrusted. Errors
    /// never quote its content.
    fn load(&mut self, path: &Path, prefix: &str) {
        let Ok(meta) = path.symlink_metadata() else {
            return;
        };
        let mut text = String::new();
        let read = meta.is_file()
            && meta.len() <= MAX_RULE_FILE_BYTES
            && std::fs::File::open(path)
                .and_then(|file| file.take(MAX_RULE_FILE_BYTES).read_to_string(&mut text))
                .is_ok();
        let pack = read.then(|| toml::from_str::<Pack>(&text).ok()).flatten();
        let Some(pack) = pack else {
            self.notices.push(format!(
                "Skipping {prefix} secret rules: not a small, regular, valid rule file."
            ));
            return;
        };
        for (index, spec) in pack.rule.into_iter().take(MAX_EXTRA_RULES).enumerate() {
            let valid_id = !spec.id.is_empty()
                && spec.id.len() <= 64
                && spec.id.chars().all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch));
            let regex = (valid_id && spec.pattern.len() <= MAX_PATTERN_BYTES)
                .then(|| {
                    RegexBuilder::new(&spec.pattern)
                        .size_limit(1 << 20)
                        .dfa_size_limit(1 << 20)
                        .build()
                        .ok()
                })
                .flatten()
                .filter(|regex| !regex.is_match(""));
            match regex {
                Some(regex) => {
                    let id = format!("{prefix}/{}", spec.id);
                    let kind = spec.kind.map_or_else(|| id.clone(), |kind| kind.chars().take(80).collect());
                    self.extra.push(Rule { regex, kind: redact(&kind), id });
                }
                None => self
                    .notices
                    .push(format!("Skipping unusable {prefix} secret rule #{}.", index + 1)),
            }
        }
    }

    /// `redact`, project and user formats included.
    pub fn redact(&self, text: &str) -> String {
        redact_with(text, &self.extra)
    }

    fn excluded(&self, path: &str) -> bool {
        is_vendor_path(path) || !self.include_tests && is_test_path(path)
    }

    #[allow(clippy::too_many_arguments)]
    fn add(
        &self,
        report: &mut Report,
        source: &Source,
        line: usize,
        rule_id: &str,
        kind: &str,
        value: &str,
        text: &str,
    ) {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        // Files report each line; diffs report a value once per file, however
        // many commits repeat it.
        let mut place = self.redact(source.file);
        if source.location == "file" {
            let _ = write!(place, ":{line}");
        }
        let key = (rule_id.to_string(), place, hasher.finish());
        if let Some(&at) = report.seen.get(&key) {
            let found = &mut report.findings[at];
            found.count += 1;
            // History comes newest first, so the last one seen introduced it.
            if let Some(commit) = source.commit {
                found.commit = Some(commit.to_string());
                found.line = line;
            }
            return;
        }
        if report.findings.len() >= MAX_FINDINGS {
            report.cut(format!("Only the first {MAX_FINDINGS} findings are listed."));
            return;
        }
        // The generic masks of the rule engine cover other secrets on the line.
        let snippet: String = crate::rules::redact(&self.redact(text.trim()))
            .chars()
            .take(160)
            .collect();
        report.seen.insert(key, report.findings.len());
        report.findings.push(Finding {
            rule_id: rule_id.to_string(),
            kind: kind.to_string(),
            file: self.redact(source.file),
            line,
            location: source.location,
            commit: source.commit.map(str::to_string),
            count: 1,
            snippet,
        });
    }

    /// One line, or one piece of a long one. `header` carries a private key
    /// header over to the lines that follow it.
    fn line(
        &self,
        report: &mut Report,
        source: &Source,
        number: usize,
        text: &str,
        header: &mut Option<Header>,
    ) {
        if let Some(open) = header {
            if key_material(text).is_some() {
                let material = key_material(text).unwrap_or_default();
                let encrypted = open.encrypted || is_encrypted_openssh(material);
                self.key(report, source, open.line, encrypted, material);
                *header = None;
            } else {
                open.encrypted |= text.contains("ENCRYPTED");
                open.left = open.left.saturating_sub(1);
                if open.left == 0 || !(is_key_header_field(text) || text.trim().is_empty()) {
                    *header = None;
                }
            }
        }
        if text.contains("PRIVATE KEY")
            && let Some(begin) = KEY_BEGIN.find(text)
        {
            // Key on one line, often with literal `\n` separators.
            let body = text[begin.end()..].replace(r"\r", " ").replace(r"\n", " ");
            let body = KEY_END.split(&body).next().unwrap_or_default();
            match body.split_whitespace().find_map(key_material) {
                Some(material) => {
                    // `Proc-Type: 4,ENCRYPTED` sits in the body here.
                    let encrypted = begin.as_str().contains("ENCRYPTED")
                        || body.contains("ENCRYPTED")
                        || is_encrypted_openssh(material);
                    self.key(report, source, number, encrypted, material);
                }
                None => {
                    let encrypted = begin.as_str().contains("ENCRYPTED");
                    *header = Some(Header { line: number, encrypted, left: KEY_LOOKAHEAD });
                }
            }
        }
        for rule in candidates(text, &self.extra) {
            for hit in rule.regex.captures_iter(text) {
                let Some(value) = hit.get(1).or_else(|| hit.get(0)) else {
                    continue;
                };
                if is_placeholder(value.as_str())
                    || rule.id == "google-api-key" && is_public_firebase_key(source.file, text)
                {
                    report.suppressed += 1;
                    continue;
                }
                self.add(report, source, number, &rule.id, &rule.kind, value.as_str(), text);
            }
        }
    }

    fn key(&self, report: &mut Report, source: &Source, line: usize, encrypted: bool, body: &str) {
        if is_placeholder(body) {
            report.suppressed += 1;
            return;
        }
        let kind = if encrypted {
            "private key (passphrase protected)"
        } else {
            "private key"
        };
        self.add(report, source, line, "private-key", kind, body, "[redacted:private-key]");
    }

    /// Scans a whole stream that lives at `source.file`.
    fn stream(&self, report: &mut Report, source: &Source, reader: impl Read, cancel: &AtomicBool) {
        let mut header = None;
        let mut number = 1;
        let read = chunks(reader.take(MAX_FILE_BYTES + 1), |piece, ends| {
            report.bytes_scanned += piece.len() as u64;
            // Binary files have no lines worth matching.
            if piece.contains(&0) || cancel.load(Ordering::Relaxed) {
                return false;
            }
            self.line(report, source, number, &String::from_utf8_lossy(piece), &mut header);
            number += usize::from(ends);
            true
        });
        match read {
            Ok(total) if total > MAX_FILE_BYTES => report.cut(format!(
                "Only the first {MAX_FILE_BYTES} bytes of large files were scanned."
            )),
            Ok(_) => {}
            Err(err) => report.cut(format!("Could not read {}: {err}", self.redact(source.file))),
        }
    }

    /// Scans the added lines of a `git log -p` or `diff-tree -p` stream.
    fn patch(
        &self,
        report: &mut Report,
        location: &'static str,
        reader: impl Read,
        cancel: &AtomicBool,
    ) -> std::io::Result<()> {
        let (mut commit, mut file) = (None::<String>, String::new());
        let (mut hunk, mut skip, mut added) = (false, false, false);
        let (mut number, mut commit_bytes) = (0usize, 0u64);
        let mut header = None;
        let mut continued = false;
        chunks(reader, |piece, ends| {
            report.bytes_scanned += piece.len() as u64;
            commit_bytes += piece.len() as u64;
            if cancel.load(Ordering::Relaxed) || report.bytes_scanned > MAX_TOTAL_BYTES {
                report.cut("The scan stopped before the end of the diff.".to_string());
                return false;
            }
            let text = String::from_utf8_lossy(piece);
            let first = !continued;
            continued = !ends;
            if first {
                added = false;
                if let Some(id) = text.strip_prefix('\x01') {
                    commit = Some(id.trim().to_string());
                    report.commits_scanned += 1;
                    (hunk, commit_bytes) = (false, 0);
                    return true;
                }
                if text.starts_with("diff --git ") {
                    (hunk, skip, header) = (false, true, None);
                    return true;
                }
                if !hunk && let Some(name) = text.strip_prefix("+++ ") {
                    let name = name.trim_end().trim_matches('"');
                    file = name.strip_prefix("b/").unwrap_or(name).to_string();
                    skip = name == "/dev/null" || self.excluded(&file);
                    report.files_scanned += usize::from(!skip);
                    return true;
                }
                if let Some(range) = text.strip_prefix("@@ -") {
                    number = new_start(range);
                    (hunk, header) = (true, None);
                    return true;
                }
                added = hunk && piece.first() == Some(&b'+');
            }
            if added && !skip {
                if commit_bytes > MAX_COMMIT_BYTES {
                    report.cut(format!(
                        "Commits over {MAX_COMMIT_BYTES} bytes were only partly scanned."
                    ));
                } else {
                    let source = Source { file: &file, location, commit: commit.as_deref() };
                    let line = if first { &text[1..] } else { &text[..] };
                    self.line(report, &source, number, line, &mut header);
                }
            }
            number += usize::from(added && ends);
            true
        })
        .map(drop)
    }

    fn tree(
        &self,
        report: &mut Report,
        root: &Path,
        paths: &[PathBuf],
        cancel: &AtomicBool,
    ) -> Result<(), String> {
        let root_only = [PathBuf::new()];
        let paths = if paths.is_empty() { &root_only[..] } else { paths };
        let mut files = BTreeSet::new();
        // A file named directly is always read.
        let mut named = HashSet::new();
        for path in paths {
            let full = root.join(path);
            if full.is_file() {
                named.insert(full.clone());
                files.insert(full);
            } else if full.is_dir() {
                let walker = ignore::WalkBuilder::new(&full)
                    .hidden(false)
                    .require_git(false)
                    .git_global(false)
                    .filter_entry(|entry| {
                        entry.depth() == 0
                            || !entry.file_type().is_some_and(|kind| kind.is_dir())
                            || !SKIPPED_DIRS.iter().any(|name| entry.file_name() == *name)
                    })
                    .build();
                for entry in walker.flatten() {
                    if files.len() > MAX_FILES || cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    if entry.file_type().is_some_and(|kind| kind.is_file()) {
                        files.insert(entry.into_path());
                    }
                }
            } else {
                return Err(format!("{} is not a file or folder", self.redact(&path.display().to_string())));
            }
        }
        for (index, path) in files.iter().enumerate() {
            if index == MAX_FILES
                || report.bytes_scanned > MAX_TOTAL_BYTES
                || cancel.load(Ordering::Relaxed)
            {
                report.cut(format!("The scan stopped after {index} files."));
                break;
            }
            let shown = path.strip_prefix(root).unwrap_or(path).display().to_string();
            if !named.contains(path) && !self.include_tests && is_test_path(&shown) {
                report.suppressed += 1;
                continue;
            }
            match std::fs::File::open(path) {
                Ok(file) => {
                    report.files_scanned += 1;
                    let source = Source { file: &shown, location: "file", commit: None };
                    self.stream(report, &source, file, cancel);
                }
                Err(err) => report.cut(format!("Could not open {}: {err}", self.redact(&shown))),
            }
        }
        Ok(())
    }

    pub fn scan(&self, root: &Path, target: &Target, cancel: &AtomicBool) -> Result<Report, String> {
        let mut report = Report { notices: self.notices.clone(), ..Report::default() };
        if let Target::Tree(paths) = target {
            self.tree(&mut report, root, paths, cancel)?;
            return Ok(report);
        }
        let repo = Repo::open(root)?.ok_or("not inside a git repository")?;
        // Without a commit there is no history, and `git log` would fail.
        if *target != Target::Changes && repo.head().is_none() {
            return Ok(report);
        }
        let location = if *target == Target::Changes { "worktree" } else { "history" };
        let mut args: Vec<String> = [
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--no-renames",
            // Attributes must not hide the lines of a text file.
            "--text",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "-p",
            "-U0",
        ]
        .map(String::from)
        .to_vec();
        if *target == Target::Changes {
            let base = repo.head().unwrap_or_else(|| repo.empty_tree().to_string());
            let snapshot = repo.snapshot()?;
            args.insert(0, "diff-tree".to_string());
            args.extend(["-r".into(), "--end-of-options".into(), base, snapshot.tree]);
            if !snapshot.unreadable.is_empty() {
                report.cut("Some changed files could not be read.".to_string());
            }
        } else {
            args.insert(0, "log".to_string());
            // Merges are compared with their first parent, or secrets added
            // while resolving one would be missed.
            args.extend(["--diff-merges=first-parent".into(), "--format=%x01%H".into()]);
            args.extend(revisions(&repo, target, &mut report)?);
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        repo.stream(&args, |reader| self.patch(&mut report, location, reader, cancel))?
            .map_err(|err| format!("could not read the diff: {err}"))?;
        let commits: BTreeSet<String> =
            report.findings.iter().filter_map(|finding| finding.commit.clone()).collect();
        report.published = commits.into_iter().filter(|commit| repo.published(commit)).collect();
        Ok(report)
    }
}

/// The revision arguments of `git log` for `target`.
fn revisions(repo: &Repo, target: &Target, report: &mut Report) -> Result<Vec<String>, String> {
    let capped = |max: usize, rest: &[&str]| {
        let mut args = vec![format!("--max-count={max}"), "--end-of-options".to_string()];
        args.extend(rest.iter().map(|rev| rev.to_string()));
        args
    };
    Ok(match target {
        Target::Push => {
            let range = repo.sweep(None, "HEAD")?;
            if range.truncated {
                report.cut("The push range was too long to scan whole.".to_string());
            }
            if range.commits.is_empty() {
                capped(0, &["HEAD"])
            } else if range.base == repo.empty_tree() {
                capped(range.commits.len(), &[&range.head])
            } else {
                capped(MAX_COMMITS, &[&format!("{}..{}", range.base, range.head)])
            }
        }
        Target::History(range) => match range.as_deref().map(str::trim) {
            Some("all") => {
                let mut args = vec!["--all".to_string()];
                args.extend(capped(MAX_COMMITS, &[]));
                args
            }
            Some(range) if range.contains("..") => {
                let (base, head) = range.split_once("..").unwrap_or_default();
                let head = if head.is_empty() { "HEAD" } else { head };
                let range = format!("{}..{}", repo.commit(base)?, repo.commit(head)?);
                capped(MAX_COMMITS, &[&range])
            }
            Some(text) if text.len() < 7 && text.parse::<usize>().is_ok() => {
                capped(text.parse().unwrap_or(DEFAULT_COMMITS), &["HEAD"])
            }
            Some(commit) => capped(1, &[&repo.commit(commit)?]),
            None => {
                report
                    .notices
                    .push(format!("History: the last {DEFAULT_COMMITS} commits only."));
                capped(DEFAULT_COMMITS, &["HEAD"])
            }
        },
        _ => Vec::new(),
    })
}

/// The new-file start line of a hunk header, after its `@@ -`.
fn new_start(range: &str) -> usize {
    range
        .split_once('+')
        .and_then(|(_, rest)| rest.split([',', ' ']).next())
        .and_then(|start| start.parse().ok())
        .unwrap_or(0)
}

/// Feeds `sink` each line, cut into overlapping pieces when longer than
/// `CHUNK`; the flag marks the piece that ends the line. Returns the bytes
/// read. `sink` returns false to stop.
fn chunks(reader: impl Read, mut sink: impl FnMut(&[u8], bool) -> bool) -> std::io::Result<u64> {
    let mut reader = BufReader::new(reader);
    let mut buffer = Vec::new();
    let mut total = 0;
    loop {
        let room = (CHUNK - buffer.len()) as u64;
        let read = (&mut reader).take(room).read_until(b'\n', &mut buffer)?;
        total += read as u64;
        let ends = buffer.last() == Some(&b'\n') || reader.fill_buf()?.is_empty();
        if buffer.is_empty() {
            return Ok(total);
        }
        let line = buffer.strip_suffix(b"\n").unwrap_or(&buffer);
        if !sink(line.strip_suffix(b"\r").unwrap_or(line), ends) {
            return Ok(total);
        }
        if ends {
            buffer.clear();
        } else {
            buffer.drain(..buffer.len() - OVERLAP);
        }
    }
}

/// Saves new findings to the engagement ledger as `suspected`, each with a
/// redacted evidence file; ones already there are left as they are.
pub fn record(cwd: &Path, report: &Report) -> Result<String, String> {
    let store = crate::engagement::Store::open(cwd)?;
    let known = store.load_findings()?;
    let mut saved = 0;
    for finding in &report.findings {
        let place = format!("{}:{}", finding.file, finding.line);
        let endpoint = match &finding.commit {
            Some(commit) => format!("{place}@{}", short(commit)),
            None => place.clone(),
        };
        let is_known = known.iter().any(|old| {
            old.vuln_class == "secret-exposure"
                && old.parameter == finding.rule_id
                && old.endpoint.split('@').next() == Some(place.as_str())
        });
        if is_known {
            continue;
        }
        let mut hasher = DefaultHasher::new();
        (&finding.rule_id, &endpoint).hash(&mut hasher);
        let evidence = store.write_evidence(
            &format!("secret-{:016x}.txt", hasher.finish()),
            &format!("rule: {}\nat: {endpoint}\nline: {}\n", finding.rule_id, finding.snippet),
        )?;
        store.save_finding(
            None,
            crate::engagement::FindingDraft {
                title: format!("{} exposed in {}", finding.kind, finding.file),
                vuln_class: "secret-exposure".to_string(),
                target: "repository".to_string(),
                endpoint: Some(endpoint),
                parameter: Some(finding.rule_id.clone()),
                severity: Some("high".to_string()),
                status: Some("suspected".to_string()),
                description: "A credential format was found. Validate with a fresh secret_scan. \
                              If it was committed or pushed, rotate or revoke it; removing it \
                              from the code is not enough."
                    .to_string(),
                evidence: Some(evidence),
                poc: None,
                details: Default::default(),
            },
        )?;
        saved += 1;
    }
    Ok(format!(
        "Recorded {saved} new suspected finding(s); {} already known.",
        report.findings.len() - saved
    ))
}

/// What a cyber chat appends after a call that changed or committed files.
pub fn feedback(cwd: &Path, call: &crate::tools::ToolCall) -> Option<String> {
    use crate::tools::ToolCall;
    let target = match call {
        ToolCall::WriteFile { path, .. } | ToolCall::EditFile { path, .. } => {
            Target::Tree(vec![PathBuf::from(path)])
        }
        ToolCall::Bash { command } if command.contains("git") && command.contains("commit") => {
            Target::History(Some("1".to_string()))
        }
        _ => return None,
    };
    let report = Scanner::for_project(cwd)
        .scan(cwd, &target, &AtomicBool::new(false))
        .ok()?;
    (!report.findings.is_empty()).then(|| report.render())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// Secrets are assembled at run time, so none sits in this file.
    fn filler(alphabet: &str, len: usize) -> String {
        alphabet.chars().cycle().skip(3).step_by(7).take(len).collect()
    }

    const ALNUM: &str = "a1B2c3D4e5F6g7H8i9J0kLmNpQrStUvWxYz";
    const HEX: &str = "0a1b2c3d4e5f6789";
    const UPPER: &str = "ABCD2EFGH3JKLM4NPQR5";

    fn samples() -> Vec<(&'static str, String)> {
        let a = |len| filler(ALNUM, len);
        let h = |len| filler(HEX, len);
        let mut samples = vec![
            ("aws-access-key", format!("AKIA{}", filler(UPPER, 16))),
            ("aws-access-key", format!("ASIA{}", filler(UPPER, 16))),
            ("github-fine-grained-token", format!("github_pat_{}", a(82))),
            ("gitlab-token", format!("glpat-{}", a(20))),
            ("slack-token", format!("xoxb-{}", a(30))),
            ("slack-token", format!("xoxp-{}", a(30))),
            ("slack-app-token", format!("xapp-1-{}", a(30))),
            ("anthropic-api-key", format!("sk-ant-api03-{}", a(90))),
            ("openai-api-key", format!("sk-proj-{}", a(48))),
            ("google-api-key", format!("AIza{}", a(35))),
            ("stripe-live-key", format!("sk_live_{}", a(24))),
            ("npm-token", format!("npm_{}", a(36))),
            ("pypi-token", format!("pypi-AgEIcHlwaS5vcmc{}", a(60))),
            ("huggingface-token", format!("hf_{}", a(34))),
            ("sendgrid-key", format!("SG.{}.{}", a(22), a(43))),
            ("shopify-token", format!("shpat_{}", h(32))),
            ("digitalocean-token", format!("dop_v1_{}", h(64))),
            ("databricks-token", format!("dapi{}", h(32))),
            ("terraform-cloud-token", format!("{}.atlasv1.{}", a(14), a(64))),
            ("grafana-token", format!("glsa_{}_{}", a(32), h(8))),
            ("postman-key", format!("PMAK-{}-{}", h(24), h(34))),
            ("pulumi-token", format!("pul-{}", h(40))),
            ("sentry-token", format!("sntrys_{}", a(50))),
            ("telegram-bot-token", format!("123456789:AA{}", a(33))),
            ("azure-client-secret", format!("{}8Q~{}", a(3), a(34))),
        ];
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            samples.push(("github-token", format!("{prefix}{}", a(36))));
        }
        samples
    }

    fn key(label: &str, body: &str) -> String {
        let dashes = "-".repeat(5);
        format!("{dashes}BEGIN {label}PRIVATE KEY{dashes}\n{body}\n{dashes}END {label}PRIVATE KEY{dashes}\n")
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("dani-secrets-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Dir(std::fs::canonicalize(dir).unwrap())
        }

        fn write(&self, path: &str, content: &str) {
            let path = self.0.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }

        fn git(&self, args: &[&str]) {
            let done = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"])
                .args(args)
                .current_dir(&self.0)
                .output()
                .unwrap();
            assert!(done.status.success(), "{args:?}");
        }

        fn scan(&self, target: Target) -> Report {
            Scanner::for_project(&self.0)
                .scan(&self.0, &target, &AtomicBool::new(false))
                .unwrap()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tree() -> Target {
        Target::Tree(Vec::new())
    }

    #[test]
    fn every_format_is_found_and_redacted_and_never_reported() {
        let dir = Dir::new("formats");
        let samples = samples();
        for (index, (rule, value)) in samples.iter().enumerate() {
            dir.write(&format!("f{index}.cfg"), &format!("value = \"{value}\"\n"));
            let clean = redact(&format!("x {value} y"));
            assert_eq!(clean, format!("x [redacted:{rule}] y"));
        }
        let report = dir.scan(tree());
        assert_eq!(report.findings.len(), samples.len(), "{}", report.render());
        record(&dir.0, &report).unwrap();
        let mut output = format!("{}{}", report.render(), serde_json::to_string(&report).unwrap());
        let state = crate::engagement::engagement_dir(&dir.0);
        output += &std::fs::read_to_string(state.join("findings.jsonl")).unwrap();
        for entry in std::fs::read_dir(state.join("evidence")).unwrap() {
            output += &std::fs::read_to_string(entry.unwrap().path()).unwrap();
        }
        for (rule, value) in &samples {
            assert!(report.findings.iter().any(|found| found.rule_id == *rule), "{rule}");
            assert!(!output.contains(value), "{rule} leaked");
        }
        assert!(record(&dir.0, &report).unwrap().starts_with("Recorded 0 new"));
    }

    #[test]
    fn placeholders_near_misses_tests_and_public_keys_are_left_out() {
        let dir = Dir::new("negatives");
        let real = format!("ghp_{}", filler(ALNUM, 36));
        dir.write(
            "a.txt",
            &format!(
                "AKIAIOSFODNN7EXAMPLE\nghp_{}\nghp_short\nsk_test_{}\n-----BEGIN PRIVATE KEY----- is a header\n",
                "x".repeat(36),
                filler(ALNUM, 24),
            ),
        );
        dir.write("tests/a.txt", &real);
        dir.write("vendor/a.txt", &real);
        dir.write("app/google-services.json", &format!("\"AIza{}\"", filler(ALNUM, 35)));
        let report = dir.scan(tree());
        assert!(report.findings.is_empty(), "{}", report.render());
        assert!(report.suppressed >= 4);
        let scanner = Scanner::for_project(&dir.0).include_tests(true);
        let report = scanner.scan(&dir.0, &tree(), &AtomicBool::new(false)).unwrap();
        assert_eq!(report.findings.len(), 1);
    }

    #[test]
    fn private_keys_in_every_shape_are_found_and_masked() {
        let body = filler(ALNUM, 64);
        for label in ["RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ", ""] {
            let text = key(label, &body);
            assert!(!redact(&text).contains(&body), "{label}");
            let truncated = text.split("\n-----END").next().unwrap();
            assert!(!redact(truncated).contains(&body), "truncated {label}");
        }
        let dir = Dir::new("keys");
        dir.write("pgp", &key("PGP ", &body).replace("KEY-", "KEY BLOCK-"));
        dir.write("ssh2", &format!("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nComment: a\n{body}\n"));
        dir.write("line.json", &format!("{{\"k\": \"{}\"}}", key("", &body).replace('\n', r"\n")));
        dir.write("pem", &key("RSA ", &format!("Proc-Type: 4,ENCRYPTED\nDEK-Info: x\n\n{body}")));
        let report = dir.scan(tree());
        let kind = |file: &str| {
            let found = report.findings.iter().find(|found| found.file == file);
            found.unwrap_or_else(|| panic!("{file}: {}", report.render())).kind.clone()
        };
        assert_eq!(kind("line.json"), "private key");
        assert_eq!(kind("pem"), "private key (passphrase protected)");
        assert_eq!(kind("ssh2"), "private key (passphrase protected)");
        kind("pgp");

        let openssh = |cipher: &str| format!("b3BlbnNzaC1rZXktdjEAAAAA{cipher}{body}");
        let one_line = |label: &str, body: &str| key(label, body).replace('\n', r"\r\n");
        dir.write("enc-ssh", &one_line("OPENSSH ", &openssh("CmFlczI1Ni1jdHIA")));
        dir.write("plain-ssh", &one_line("OPENSSH ", &openssh("BG5vbmUA")));
        dir.write("enc-pem", &one_line("RSA ", &format!("Proc-Type: 4,ENCRYPTED\n\n{body}")));
        let report = dir.scan(tree());
        let kind = |file: &str| {
            let found = report.findings.iter().find(|found| found.file == file);
            found.unwrap_or_else(|| panic!("{file}: {}", report.render())).kind.clone()
        };
        assert_eq!(kind("enc-ssh"), "private key (passphrase protected)");
        assert_eq!(kind("enc-pem"), "private key (passphrase protected)");
        assert_eq!(kind("plain-ssh"), "private key");
        assert!(!report.render().contains(&body));
    }

    #[test]
    fn diffs_count_only_added_lines_and_history_keeps_the_first_commit() {
        let dir = Dir::new("git");
        let old = format!("ghp_{}", filler(ALNUM, 36));
        let new = format!("npm_{}", filler(ALNUM, 36));
        dir.git(&["init", "-q"]);
        // No commit yet: an empty report rather than a git failure.
        for target in [Target::Push, Target::History(Some("all".into()))] {
            assert!(dir.scan(target).findings.is_empty());
        }
        dir.write("a.txt", &format!("{old}\n"));
        dir.git(&["add", "-A"]);
        dir.git(&["commit", "-qm", "add"]);
        dir.write("a.txt", &format!("{old}\nmore\n"));
        dir.write("untracked.txt", &new);
        let report = dir.scan(Target::Changes);
        assert_eq!(report.findings.len(), 1, "{}", report.render());
        assert_eq!((report.findings[0].rule_id.as_str(), report.findings[0].line), ("npm-token", 1));

        std::fs::remove_file(dir.0.join("untracked.txt")).unwrap();
        dir.write("a.txt", "gone\n");
        dir.git(&["commit", "-qam", "remove"]);
        assert!(dir.scan(tree()).findings.is_empty());
        assert!(dir.scan(Target::History(Some("1".into()))).findings.is_empty());
        for range in [None, Some("all".to_string())] {
            let report = dir.scan(Target::History(range));
            assert_eq!(report.findings.len(), 1, "{}", report.render());
            assert!(report.findings[0].commit.is_some() && report.published.is_empty());
            assert!(!report.render().contains(&old));
        }
        let push = dir.scan(Target::Push);
        assert!(!push.render().contains(&old));
    }

    #[test]
    fn long_lines_and_large_files_stay_bounded() {
        let dir = Dir::new("caps");
        let value = format!("npm_{}", filler(ALNUM, 36));
        // Across a chunk boundary.
        dir.write("long.js", &format!("{} {value} {}", " ".repeat(CHUNK - 20), "y ".repeat(CHUNK)));
        let report = dir.scan(tree());
        assert_eq!(report.findings.len(), 1, "{}", report.render());
        assert!(!report.cut);
        let line = format!("{}\n", "a ".repeat(2048));
        let lines = line.repeat(MAX_FILE_BYTES as usize / line.len() + 1);
        dir.write("long.js", &format!("{lines}{value}"));
        let report = dir.scan(tree());
        assert!(report.cut && report.findings.is_empty());
    }

    #[test]
    fn project_rules_only_add_and_never_echo_their_file() {
        let dir = Dir::new("rules");
        dir.write(
            PROJECT_RULES_PATH,
            "[[rule]]\nid = 'acme'\npattern = 'ACME-[0-9]{6}'\n[[rule]]\nid = 'aws-access-key'\npattern = ''\n",
        );
        dir.write("a", "ACME-481516");
        let report = dir.scan(tree());
        assert_eq!(report.findings[0].rule_id, "project/acme");
        assert_eq!(report.notices.len(), 1);
        assert!(!report.render().contains("481516"));
    }

    #[test]
    fn exports_and_engagement_state_are_redacted() {
        let value = format!("ghp_{}", filler(ALNUM, 36));
        let text = format!("url https://u:{}@host and {value}", "hunter2hunter2");
        let clean = redact_report(&text).unwrap();
        assert!(!clean.contains(&value) && !clean.contains("hunter2"), "{clean}");
        let dir = Dir::new("state");
        let store = crate::engagement::Store::open(&dir.0).unwrap();
        store.append_note(&format!("saw {value}")).unwrap();
        assert!(!store.notes().unwrap().contains(&value));

        let in_url = format!("https://host/x?access={value}");
        let draft = crate::engagement::FindingDraft {
            title: "t".into(),
            vuln_class: value.clone(),
            target: value.clone(),
            endpoint: Some(in_url.clone()),
            parameter: Some(value.clone()),
            severity: None,
            status: None,
            description: "d".into(),
            evidence: None,
            poc: None,
            details: Default::default(),
        };
        store.save_finding(None, draft).unwrap();
        let mark = crate::engagement::CoverageMark {
            target: value.clone(),
            endpoint: Some(in_url),
            parameter: Some(value.clone()),
            vuln_class: value.clone(),
            status: None,
            note: Some(format!("saw {value}")),
        };
        store.mark_coverage(mark).unwrap();
        for file in ["findings.jsonl", "coverage.jsonl"] {
            let saved = std::fs::read_to_string(store.dir().join(file)).unwrap();
            let token = &value[4..];
            assert!(!saved.to_lowercase().contains(&token.to_lowercase()), "{file}: {saved}");
        }
    }
}
