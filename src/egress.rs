//! Privacy egress filter (T20): classifies files and filters source or target
//! content before any of it is sent to a model provider.
//!
//! Files whose name or content says they hold secrets (`.env*`, `.npmrc`,
//! `.netrc`, `.pgpass`, `credentials*`, private keys, SSH keys, `*.p12`,
//! `*.jks`, encrypted/opaque and binary files) never reach a provider through
//! review payloads. Generated, vendored and lock files are left out of review
//! payloads too. Explicit file reads are never silently dropped: they get a
//! warning and detected secrets are redacted, unless the operator opted in to
//! raw content. Local engagement files stay raw; only model egress is
//! filtered.

use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::baseline;
use crate::config::{Config, EgressSettings};
use crate::secrets::Scanner;
use crate::tools::ToolCall;

/// Default per-file and per-call egress byte budgets.
pub const MAX_FILE_BYTES: usize = 32 * 1024;
pub const MAX_CALL_BYTES: usize = 128 * 1024;

const PROJECT_EGRESS_FILE: &str = ".dani/cyber/egress.toml";
const TRUSTED_EGRESS_FILE: &str = "egress.toml";
/// Untrusted and trusted overlays are small; larger files are ignored.
const MAX_OVERLAY_BYTES: u64 = 64 * 1024;
/// At most this many extra exclude patterns and bytes per pattern.
const MAX_EXCLUDE_PATTERNS: usize = 100;
const MAX_PATTERN_BYTES: usize = 256;

/// Effective egress settings after config, environment, trusted engagement and
/// project overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    pub raw_opt_in: bool,
    pub max_file_bytes: usize,
    pub max_call_bytes: usize,
    pub extra_exclude: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            raw_opt_in: false,
            max_file_bytes: MAX_FILE_BYTES,
            max_call_bytes: MAX_CALL_BYTES,
            extra_exclude: Vec::new(),
        }
    }
}

impl Settings {
    /// Settings straight from the `[egress]` table, ignoring files and env.
    pub fn from_config(config: &Config) -> Self {
        let mut settings = Settings::default();
        settings.apply(&config.egress);
        settings
    }

    /// Loads the effective settings for `cwd` under the default state root.
    pub fn load(cwd: &Path) -> Self {
        Self::load_with(cwd, &crate::config::load(), &crate::scope::default_state_root())
    }

    /// Loads settings from an explicit config and state root. Tests use this
    /// to stay away from the user's files and environment.
    pub fn load_with(cwd: &Path, config: &Config, state_root: &Path) -> Self {
        let mut settings = Settings::from_config(config);
        settings.apply_env();
        // Trusted engagement state is host-owned and may loosen defaults.
        let trusted = crate::scope::trusted_engagement_path_in(state_root, cwd);
        if let Some(parent) = trusted.parent()
            && let Some(overlay) = read_overlay(&parent.join(TRUSTED_EGRESS_FILE))
        {
            settings.apply(&overlay);
        }
        // Project-local files are untrusted repository content: they can
        // tighten filters and budgets, never loosen them.
        if let Some(overlay) = read_overlay(&cwd.join(PROJECT_EGRESS_FILE)) {
            settings.apply_untrusted(&overlay);
        }
        settings
    }

    fn apply(&mut self, overlay: &EgressSettings) {
        if let Some(enabled) = overlay.enabled {
            self.enabled = enabled;
        }
        if let Some(raw_opt_in) = overlay.raw_opt_in {
            self.raw_opt_in = raw_opt_in;
        }
        if let Some(value) = overlay.max_file_bytes.filter(|value| *value > 0) {
            self.max_file_bytes = value;
        }
        if let Some(value) = overlay.max_call_bytes.filter(|value| *value > 0) {
            self.max_call_bytes = value;
        }
        for pattern in &overlay.extra_exclude {
            if self.extra_exclude.len() >= MAX_EXCLUDE_PATTERNS {
                break;
            }
            let pattern = pattern.trim();
            if !pattern.is_empty()
                && pattern.len() <= MAX_PATTERN_BYTES
                && !self.extra_exclude.iter().any(|seen| seen == pattern)
            {
                self.extra_exclude.push(pattern.to_string());
            }
        }
    }

    /// Tighten-only merge of an untrusted project overlay. It can enable or
    /// tighten filtering, never disable the filter or opt in to raw content.
    fn apply_untrusted(&mut self, overlay: &EgressSettings) {
        if overlay.enabled == Some(true) {
            self.enabled = true;
        }
        if overlay.raw_opt_in == Some(false) {
            self.raw_opt_in = false;
        }
        if let Some(value) = overlay.max_file_bytes.filter(|value| *value > 0) {
            self.max_file_bytes = self.max_file_bytes.min(value);
        }
        if let Some(value) = overlay.max_call_bytes.filter(|value| *value > 0) {
            self.max_call_bytes = self.max_call_bytes.min(value);
        }
        for pattern in &overlay.extra_exclude {
            if self.extra_exclude.len() >= MAX_EXCLUDE_PATTERNS {
                break;
            }
            let pattern = pattern.trim();
            if !pattern.is_empty()
                && pattern.len() <= MAX_PATTERN_BYTES
                && !self.extra_exclude.iter().any(|seen| seen == pattern)
            {
                self.extra_exclude.push(pattern.to_string());
            }
        }
    }

    fn apply_env(&mut self) {
        self.apply_env_with(|key| std::env::var(key).ok());
    }

    /// Applies `DANI_EGRESS*` overrides with a caller-supplied lookup.
    pub fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) {
        if let Some(value) = get("DANI_EGRESS").as_deref().and_then(parse_switch) {
            self.enabled = value;
        }
        if let Some(value) = get("DANI_EGRESS_RAW_OPT_IN").as_deref().and_then(parse_switch) {
            self.raw_opt_in = value;
        }
        if let Some(value) = get("DANI_EGRESS_MAX_FILE_BYTES").and_then(|v| parse_positive(&v)) {
            self.max_file_bytes = value;
        }
        if let Some(value) = get("DANI_EGRESS_MAX_CALL_BYTES").and_then(|v| parse_positive(&v)) {
            self.max_call_bytes = value;
        }
    }
}

fn parse_switch(value: &str) -> Option<bool> {
    match value.trim() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_positive(value: &str) -> Option<usize> {
    value.trim().parse::<usize>().ok().filter(|value| *value > 0)
}

fn read_overlay(path: &Path) -> Option<EgressSettings> {
    use std::io::Read;
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_OVERLAY_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_OVERLAY_BYTES {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    let table = match value.get("egress") {
        Some(inner) => inner.clone(),
        None => value,
    };
    table.try_into().ok()
}

/// Why a file is excluded from model egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A path convention that holds credentials (`.env*`, `.npmrc`, ...).
    SecretShaped,
    /// A private key, SSH key or keystore file.
    PrivateKey,
    /// Encrypted or opaque content (age, PGP, Ansible Vault, git-crypt, ...).
    Encrypted,
    /// Binary content or a git binary patch.
    Binary,
    /// Non-text content (invalid UTF-8 or mostly control bytes).
    NonText,
    /// Generated, vendored or a lock file (review payloads only).
    Derived,
}

impl Reason {
    pub fn label(self) -> &'static str {
        match self {
            Reason::SecretShaped => "secret-shaped path",
            Reason::PrivateKey => "private key",
            Reason::Encrypted => "encrypted or opaque file",
            Reason::Binary => "binary file",
            Reason::NonText => "non-text file",
            Reason::Derived => "generated, vendored or lock file",
        }
    }
}

/// A file left out of a model payload, with only its path and reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excluded {
    pub path: String,
    pub reason: Reason,
}

const TEMPLATE_SUFFIXES: [&str; 4] = [".j2", ".erb", ".tmpl", ".tpl"];

fn strip_template(name: &str) -> &str {
    for suffix in TEMPLATE_SUFFIXES {
        if let Some(base) = name.strip_suffix(suffix)
            && !base.is_empty()
        {
            return base;
        }
    }
    name
}

/// Labels a path (and optional first content bytes) by convention.
pub fn classify(path: &str, content: &[u8]) -> Option<Reason> {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let stripped = strip_template(&normalized);
    let name = stripped.rsplit('/').next().unwrap_or(stripped);
    let class = baseline::classify(Path::new(stripped), content);
    let template = stripped != normalized;

    let key_name = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|prefix| name == *prefix || name.starts_with(&format!("{prefix}.")))
        || [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"]
            .iter()
            .any(|suffix| name.ends_with(suffix));
    let key_content = {
        let head = String::from_utf8_lossy(&content[..content.len().min(4096)]);
        head.lines()
            .find(|line| !line.trim().is_empty())
            .is_some_and(|line| line.starts_with("-----BEGIN ") && line.contains("PRIVATE KEY"))
    };
    if key_name || key_content {
        return Some(Reason::PrivateKey);
    }
    if class.encrypted {
        return Some(Reason::Encrypted);
    }
    // A template standing for `.env` / `env` is excluded; ordinary source
    // files such as `env.py` or `env.test.js` are not.
    let env_template = template
        && (name == "env" || name.starts_with("env.") || name.starts_with(".env"));
    if class.secret_shaped || env_template {
        return Some(Reason::SecretShaped);
    }
    if !content.is_empty() {
        if content.contains(&0) || std::str::from_utf8(content).is_err() {
            return Some(Reason::Binary);
        }
        let controls = content
            .iter()
            .filter(|byte| **byte < 0x09 || (**byte > 0x0d && **byte < 0x20))
            .count();
        if controls * 10 > content.len() {
            return Some(Reason::NonText);
        }
    }
    if class.derived {
        return Some(Reason::Derived);
    }
    None
}

/// Labels a path without content.
pub fn classify_path(path: &str) -> Option<Reason> {
    classify(path, &[])
}

/// Clips `text` to at most `max` bytes on a UTF-8 boundary and appends
/// `\n[truncated N bytes]`, where N is the number of omitted bytes.
pub fn truncate_marked(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut cut = max;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let omitted = text.len() - cut;
    format!("{}\n[truncated {omitted} bytes]", &text[..cut])
}

/// Accumulates one model egress call (a review payload, a tool result or a
/// multi-file read), enforcing per-file and per-call byte budgets and
/// collecting excluded file reports.
pub struct CallFilter {
    settings: Settings,
    scanner: Scanner,
    remaining: usize,
    excluded: Vec<Excluded>,
}

impl CallFilter {
    pub fn new(cwd: &Path, settings: Settings) -> Self {
        let remaining = settings.max_call_bytes;
        Self {
            scanner: Scanner::for_project(cwd),
            settings,
            remaining,
            excluded: Vec::new(),
        }
    }

    /// Records a file left out of the payload. Only the path and reason are
    /// kept, never content.
    pub fn exclude(&mut self, path: &str, reason: Reason) {
        if !self.settings.enabled {
            return;
        }
        if !self.excluded.iter().any(|entry| entry.path == path) {
            self.excluded.push(Excluded { path: path.to_string(), reason });
        }
    }

    /// `[egress filter] excluded N file(s) from model egress: a, b`
    pub fn header(&self) -> Option<String> {
        if self.excluded.is_empty() {
            return None;
        }
        let names: Vec<&str> = self.excluded.iter().map(|entry| entry.path.as_str()).collect();
        Some(format!(
            "[egress filter] excluded {} file(s) from model egress: {}",
            self.excluded.len(),
            names.join(", ")
        ))
    }

    /// Filters one file for model egress. Returns None when the file is
    /// excluded; explicit reads are never dropped.
    pub fn add(&mut self, path: &str, content: &str, explicit: bool) -> Option<String> {
        if !self.settings.enabled {
            return Some(content.to_string());
        }
        let reason = classify(path, content.as_bytes())
            .or_else(|| extra_excluded(path, &self.settings).then_some(Reason::SecretShaped));
        if !explicit {
            if let Some(reason) = reason {
                self.exclude(path, reason);
                return None;
            }
            let redacted = self.scanner.redact(content);
            return Some(self.budget(redacted));
        }
        // Explicit request: warn and redact detected secrets, or proceed raw
        // only with explicit opt-in.
        let mut text = if let Some(reason) = reason {
            if reason == Reason::Derived {
                // Allowed on an explicit read without a privacy warning, but
                // detected secrets are still redacted unless opted in.
                if self.settings.raw_opt_in {
                    content.to_string()
                } else {
                    self.scanner.redact(content)
                }
            } else if self.settings.raw_opt_in {
                format!(
                    "[egress filter] warning: {path} is excluded ({}); raw content sent per explicit opt-in.\n{content}",
                    reason.label()
                )
            } else {
                format!(
                    "[egress filter] warning: {path} is excluded ({}); detected secrets were redacted.\n{}",
                    reason.label(),
                    self.scanner.redact(content)
                )
            }
        } else {
            self.scanner.redact(content)
        };
        text = self.budget(text);
        Some(text)
    }

    /// Applies the per-file and remaining per-call byte budgets, appending
    /// `\n[truncated N bytes]` when content had to be cut.
    fn budget(&mut self, text: String) -> String {
        let max = self.remaining.min(self.settings.max_file_bytes);
        if text.len() <= max {
            self.remaining = self.remaining.saturating_sub(text.len());
            return text;
        }
        let mut cut = max;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        let omitted = text.len() - cut;
        self.remaining = self.remaining.saturating_sub(cut);
        format!("{}\n[truncated {omitted} bytes]", &text[..cut])
    }

    /// Prepends the exclusion header (names and count only) to `body`.
    pub fn finish(&self, body: &str) -> String {
        if let Some(header) = self.header() {
            if body.is_empty() {
                header
            } else {
                format!("{header}\n{body}")
            }
        } else {
            body.to_string()
        }
    }
}

fn extra_excluded(path: &str, settings: &Settings) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    settings.extra_exclude.iter().any(|pattern| {
        let pattern = pattern.trim().replace('\\', "/").to_ascii_lowercase();
        if pattern.is_empty() {
            return false;
        }
        if pattern.contains('*') || pattern.contains('?') {
            wildcard_match(&pattern, &normalized)
                || normalized
                    .split('/')
                    .any(|part| wildcard_match(&pattern, part))
        } else if pattern.ends_with('/') {
            normalized.starts_with(&pattern)
        } else {
            normalized == pattern
                || normalized.ends_with(&format!("/{pattern}"))
                || normalized.starts_with(&format!("{pattern}/"))
        }
    })
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if let Some(at) = star {
            p = at + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Filters one file for model egress as its own call.
pub fn filter_file(
    cwd: &Path,
    path: &str,
    content: &str,
    explicit: bool,
    settings: &Settings,
) -> String {
    let mut filter = CallFilter::new(cwd, settings.clone());
    let body = filter.add(path, content, explicit).unwrap_or_default();
    filter.finish(&body)
}

/// Filters several files as one review payload with a shared call budget.
/// Excluded files are listed by name and count only.
#[allow(dead_code)]
pub fn filter_files(
    cwd: &Path,
    files: &[(String, String)],
    explicit: bool,
    settings: &Settings,
) -> String {
    let mut filter = CallFilter::new(cwd, settings.clone());
    let mut parts = Vec::new();
    for (path, content) in files {
        if let Some(text) = filter.add(path, content, explicit) {
            parts.push(format!("--- {path} ---\n{text}"));
        }
    }
    filter.finish(&parts.join("\n"))
}

/// Filters a raw `git diff` review payload: blocks touching secret-shaped,
/// private-key, encrypted, binary or derived files are left out entirely,
/// the rest is redacted and capped.
pub fn filter_diff(cwd: &Path, diff: &str, settings: &Settings) -> String {
    if !settings.enabled {
        return diff.to_string();
    }
    let mut filter = CallFilter::new(cwd, settings.clone());
    let mut body = String::new();
    for block in split_diff(diff) {
        let paths = diff_paths(block);
        let mut excluded: Option<Reason> = None;
        if block.contains("\nBinary files ") || block.contains("\nGIT binary patch") {
            excluded = Some(Reason::Binary);
        }
        for path in &paths {
            if excluded.is_some() {
                break;
            }
            if extra_excluded(path, settings) {
                excluded = Some(Reason::SecretShaped);
                break;
            }
            if let Some(reason) = classify(path, block.as_bytes()) {
                excluded = Some(reason);
                break;
            }
        }
        if let Some(reason) = excluded {
            for path in &paths {
                filter.exclude(path, reason);
            }
            if paths.is_empty() {
                filter.exclude("(diff block)", reason);
            }
            continue;
        }
        if !body.is_empty() {
            body.push('\n');
        }
        let redacted = filter.scanner.redact(block);
        body.push_str(&filter.budget(redacted));
    }
    filter.finish(&body)
}

/// Splits a unified diff into blocks that each start with `diff --git `.
fn split_diff(diff: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut start = None;
    let mut offset = 0usize;
    for line in diff.split_inclusive('\n') {
        if line.starts_with("diff --git ") {
            if let Some(at) = start {
                blocks.push(&diff[at..offset]);
            }
            start = Some(offset);
        }
        offset += line.len();
    }
    if let Some(at) = start {
        if at < diff.len() {
            blocks.push(&diff[at..]);
        }
    } else if !diff.trim().is_empty() {
        blocks.push(diff);
    }
    blocks
}

/// Every path a diff block touches (old and new names, renames included).
fn diff_paths(block: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut add = |raw: &str| {
        let path = clean_diff_path(raw);
        if let Some(path) = path
            && !paths.contains(&path)
        {
            paths.push(path);
        }
    };
    for line in block.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            for token in diff_tokens(rest) {
                add(&token);
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            add(rest);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            add(rest);
        } else if let Some(rest) = line.strip_prefix("rename from ") {
            add(rest);
        } else if let Some(rest) = line.strip_prefix("rename to ") {
            add(rest);
        } else if let Some(rest) = line.strip_prefix("copy from ") {
            add(rest);
        } else if let Some(rest) = line.strip_prefix("copy to ") {
            add(rest);
        }
    }
    paths
}

fn diff_tokens(rest: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = rest.trim().chars().peekable();
    while let Some(ch) = chars.next() {
        if quoted {
            match ch {
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                '"' => {
                    quoted = false;
                    tokens.push(std::mem::take(&mut current));
                }
                _ => current.push(ch),
            }
        } else if ch == '"' {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            quoted = true;
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn clean_diff_path(raw: &str) -> Option<String> {
    let mut path = raw.trim().trim_matches('"').to_string();
    if let Some(at) = path.find('\t') {
        path.truncate(at);
    }
    if path == "/dev/null" || path.is_empty() {
        return None;
    }
    for prefix in ["a/", "b/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            path = rest.to_string();
            break;
        }
    }
    Some(path)
}

fn parse_grep_line(line: &str) -> Option<&str> {
    static GREP: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(.+?):(\d+): ").expect("grep line regex compiles"));
    Some(GREP.captures(line)?.get(1)?.as_str())
}

fn cap_call(text: &str, settings: &Settings) -> String {
    if !settings.enabled {
        return text.to_string();
    }
    truncate_marked(text, settings.max_call_bytes)
}

/// Filters a tool result before it is shown to the model. Explicit file reads
/// warn and redact, grep drops matches from excluded files, everything else is
/// redacted and capped.
pub fn filter_tool_output(
    cwd: &Path,
    call: &ToolCall,
    output: &str,
    settings: &Settings,
) -> String {
    if !settings.enabled {
        return output.to_string();
    }
    match call {
        ToolCall::ReadFile { path, .. } => {
            if output.starts_with("Error") {
                return cap_call(&Scanner::for_project(cwd).redact(output), settings);
            }
            filter_file(cwd, path, output, true, settings)
        }
        ToolCall::Grep { .. } => {
            let mut filter = CallFilter::new(cwd, settings.clone());
            let mut kept = Vec::new();
            for line in output.lines() {
                if let Some(path) = parse_grep_line(line) {
                    if extra_excluded(path, settings) {
                        filter.exclude(path, Reason::SecretShaped);
                        continue;
                    }
                    if let Some(reason) = classify_path(path) {
                        filter.exclude(path, reason);
                        continue;
                    }
                }
                kept.push(filter.scanner.redact(line));
            }
            let body = truncate_marked(&kept.join("\n"), settings.max_call_bytes);
            filter.finish(&body)
        }
        _ => cap_call(&Scanner::for_project(cwd).redact(output), settings),
    }
}

/// Filters a command the user ran themselves (`!cmd`) before the model sees
/// it in the next turn. The transcript keeps the raw output.
pub fn filter_shell_output(cwd: &Path, output: &str, settings: &Settings) -> String {
    if !settings.enabled {
        return output.to_string();
    }
    cap_call(&Scanner::for_project(cwd).redact(output), settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "dani-egress-{}-{name}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn settings() -> Settings {
        Settings {
            max_file_bytes: 1024,
            max_call_bytes: 4096,
            ..Settings::default()
        }
    }

    /// A token-shaped string assembled at run time so none sits in this file.
    fn secret() -> String {
        let body: String = "a1B2c3D4e5F6g7H8i9J0kLmNpQrStUvWxYz"
            .chars()
            .cycle()
            .skip(3)
            .step_by(7)
            .take(48)
            .collect();
        format!("sk-proj-{body}")
    }

    #[test]
    fn path_conventions_are_classified() {
        for path in [
            ".env",
            ".env.local",
            ".env.production",
            ".env.j2",
            "env.j2",
            "config/.npmrc",
            ".netrc",
            "secrets/.pgpass",
            "credentials.json",
            "config/credentials.yml",
            "cert.pem",
            "server.key",
            "store.p12",
            "keystore.jks",
            ".ssh/id_rsa",
            ".ssh/id_ed25519",
            "keys/id_ecdsa",
        ] {
            assert!(classify_path(path).is_some(), "{path} was not excluded");
        }
        assert_eq!(classify_path(".env"), Some(Reason::SecretShaped));
        assert_eq!(classify_path(".env.j2"), Some(Reason::SecretShaped));
        assert_eq!(classify_path("env.j2"), Some(Reason::SecretShaped));
        assert_eq!(classify_path("store.p12"), Some(Reason::PrivateKey));
        assert_eq!(classify_path(".ssh/id_rsa"), Some(Reason::PrivateKey));
        // Ordinary source files with an `env` name are not secret-shaped.
        for path in ["env.py", "env.ts", "env.test.js", "env.example"] {
            assert_eq!(classify_path(path), None, "{path}");
        }
        assert_eq!(classify_path("env.j2"), Some(Reason::SecretShaped));
        assert_eq!(classify_path("env.local.j2"), Some(Reason::SecretShaped));
    }

    #[test]
    fn content_conventions_are_classified() {
        use super::classify;
        let key = format!(
            "-----BEGIN {} PRIVATE KEY-----\nabc\n-----END {} PRIVATE KEY-----\n",
            "RSA", "RSA"
        );
        assert_eq!(classify("notes.txt", key.as_bytes()), Some(Reason::PrivateKey));
        assert_eq!(
            classify("blob.bin", &[0u8, 1, 2, 3]),
            Some(Reason::Binary)
        );
        assert_eq!(
            classify("data.txt", &[0xff, 0xfe, 0xfd]),
            Some(Reason::Binary)
        );
        assert_eq!(
            classify("vault.txt", b"$ANSIBLE_VAULT;1.1;AES256\nabc"),
            Some(Reason::Encrypted)
        );
        assert_eq!(
            classify("message.txt", b"-----BEGIN PGP MESSAGE-----\nabc"),
            Some(Reason::Encrypted)
        );
        assert_eq!(
            classify("bundle.min.js", b"console.log(1)"),
            Some(Reason::Derived)
        );
        assert_eq!(classify("package-lock.json", b"{}"), Some(Reason::Derived));
        assert_eq!(classify("src/main.rs", b"fn main() {}\n"), None);
        // YAML/TOML holding secrets still goes out unless the name says so.
        assert_eq!(classify("secrets.yaml", b"password: x\n"), None);
    }

    #[test]
    fn truncation_has_an_explicit_marker_and_utf8_boundaries() {
        let text = "abcdéfgh"; // 9 bytes, é is 2 bytes
        let kept = truncate_marked(text, 5);
        assert_eq!(kept, "abcd\n[truncated 5 bytes]");
        // Cutting inside a multi-byte character falls back to a boundary.
        let kept = truncate_marked(text, 6);
        assert_eq!(kept, "abcdé\n[truncated 3 bytes]");
        assert_eq!(truncate_marked("short", 10), "short");
        assert_eq!(truncate_marked("abcdef", 0), "\n[truncated 6 bytes]");
    }

    #[test]
    fn non_explicit_files_exclude_secrets_and_report_names_only() {
        let root = dir("exclude");
        let secret = secret();
        let files = vec![
            ("src/main.rs".to_string(), format!("const K: &str = \"{secret}\";\n")),
            (".env".to_string(), format!("TOKEN={secret}\n")),
            ("package-lock.json".to_string(), "{}".to_string()),
        ];
        let out = filter_files(&root, &files, false, &settings());
        assert!(out.contains("[egress filter] excluded 2 file(s) from model egress"), "{out}");
        assert!(out.contains(".env"), "{out}");
        assert!(out.contains("package-lock.json"), "{out}");
        assert!(!out.contains(&secret), "secret leaked: {out}");
        assert!(out.contains("[redacted:openai-api-key]"), "{out}");
        assert!(out.contains("src/main.rs"), "{out}");
    }

    #[test]
    fn explicit_read_warns_and_redacts_or_opts_in_raw() {
        let root = dir("explicit");
        let secret = secret();
        let content = format!("KEY={secret}\n");
        let redacted = filter_file(&root, ".env", &content, true, &settings());
        assert!(redacted.contains("warning: .env is excluded"), "{redacted}");
        assert!(redacted.contains("[redacted:openai-api-key]"), "{redacted}");
        assert!(!redacted.contains(&secret), "{redacted}");

        let raw_settings = Settings { raw_opt_in: true, ..settings() };
        let raw = filter_file(&root, ".env", &content, true, &raw_settings);
        assert!(raw.contains("explicit opt-in"), "{raw}");
        assert!(raw.contains("raw content sent"), "{raw}");
        assert!(raw.contains(&secret), "{raw}");

        // A normal file is redacted too, without a warning.
        let normal = filter_file(&root, "notes.txt", &content, true, &settings());
        assert!(!normal.contains("warning:"), "{normal}");
        assert!(!normal.contains(&secret), "{normal}");

        // Explicit reads of generated/vendored/lock files still redact
        // detected secrets, with no exclusion warning.
        let derived = filter_file(&root, "package-lock.json", &content, true, &settings());
        assert!(!derived.contains("warning:"), "{derived}");
        assert!(!derived.contains(&secret), "secret leaked: {derived}");
        assert!(derived.contains("[redacted:openai-api-key]"), "{derived}");
        // With raw opt-in the operator explicitly asked for raw content.
        let derived_raw = filter_file(&root, "dist/bundle.min.js", &content, true, &raw_settings);
        assert!(derived_raw.contains(&secret), "{derived_raw}");
    }

    #[test]
    fn per_file_and_per_call_budgets_use_markers() {
        let root = dir("budgets");
        let settings = Settings {
            max_file_bytes: 10,
            max_call_bytes: 16,
            ..Settings::default()
        };
        let one = filter_files(&root, &[("a.txt".to_string(), "0123456789abcdef".to_string())], false, &settings);
        assert!(one.contains("[truncated 6 bytes]"), "{one}");
        assert!(one.len() < 60);

        let two = filter_files(
            &root,
            &[
                ("a.txt".to_string(), "0123456789".to_string()),
                ("b.txt".to_string(), "abcdefghij".to_string()),
            ],
            false,
            &settings,
        );
        let omitted = two.matches("[truncated ").count();
        assert!(omitted >= 1, "{two}");
        assert!(two.contains("--- a.txt ---"), "{two}");
    }

    #[test]
    fn diff_filter_drops_secret_and_derived_blocks_and_redacts_rest() {
        let root = dir("diff");
        let secret = secret();
        let diff = format!(
            "diff --git a/src/lib.rs b/src/lib.rs\n\
             index 111..222 100644\n\
             --- a/src/lib.rs\n\
             +++ b/src/lib.rs\n\
             @@ -1 +1 @@\n\
             -old\n\
             +const K: &str = \"{secret}\";\n\
             diff --git a/.env b/.env\n\
             new file mode 100644\n\
             --- /dev/null\n\
             +++ b/.env\n\
             @@ -0,0 +1 @@\n\
             +TOKEN={secret}\n\
             diff --git a/package-lock.json b/package-lock.json\n\
             --- a/package-lock.json\n\
             +++ b/package-lock.json\n\
             @@ -1 +1 @@\n\
             +{{}}\n\
             diff --git a/certs/server.pem b/certs/server.pem\n\
             --- a/certs/server.pem\n\
             +++ b/certs/server.pem\n\
             @@ -1 +1 @@\n\
             +{secret}\n"
        );
        let out = filter_diff(&root, &diff, &settings());
        assert!(out.contains("excluded 3 file(s) from model egress"), "{out}");
        assert!(out.contains(".env"), "{out}");
        assert!(out.contains("package-lock.json"), "{out}");
        assert!(out.contains("certs/server.pem"), "{out}");
        assert!(!out.contains(&secret), "secret leaked: {out}");
        assert!(out.contains("src/lib.rs"), "{out}");
        assert!(out.contains("[redacted:openai-api-key]"), "{out}");
        assert!(!out.contains("diff --git a/.env"), "{out}");
    }

    #[test]
    fn diff_filter_handles_renames_and_binary_blocks() {
        let root = dir("diff2");
        let diff = "diff --git a/certs/id_rsa b/certs/key.txt\n\
                    similarity index 100%\n\
                    rename from certs/id_rsa\n\
                    rename to certs/key.txt\n\
                    diff --git a/img.png b/img.png\n\
                    new file mode 100644\n\
                    Binary files /dev/null and b/img.png differ\n";
        let out = filter_diff(&root, diff, &settings());
        assert!(out.contains("excluded 3 file(s)"), "{out}");
        assert!(!out.contains("similarity index"), "{out}");
        assert!(!out.contains("Binary files"), "{out}");
    }

    #[test]
    fn tool_output_filters_reads_and_grep_hits() {
        let root = dir("tools");
        let secret = secret();
        let call = ToolCall::ReadFile { path: ".env".into(), offset: None, limit: None };
        let out = filter_tool_output(&root, &call, &format!("TOKEN={secret}\n"), &settings());
        assert!(out.contains("warning: .env is excluded"), "{out}");
        assert!(!out.contains(&secret), "{out}");

        let grep = ToolCall::Grep {
            pattern: "TOKEN".into(),
            path: None,
            glob: None,
            ignore_case: false,
        };
        let output = format!(".env:1: TOKEN={secret}\nsrc/a.rs:2: let x = 1;\ncredentials.json:1: x");
        let out = filter_tool_output(&root, &grep, &output, &settings());
        assert!(out.contains("excluded 2 file(s)"), "{out}");
        assert!(!out.contains(&secret), "{out}");
        assert!(!out.contains("credentials.json:1"), "{out}");
        assert!(out.contains("src/a.rs:2"), "{out}");
    }

    #[test]
    fn project_overlay_can_only_tighten() {
        let root = dir("overlay");
        let state = dir("state");
        let project = root.join(".dani/cyber/egress.toml");
        fs::create_dir_all(project.parent().unwrap()).unwrap();
        fs::write(
            &project,
            "enabled = false\nraw_opt_in = true\nmax_file_bytes = 10\nmax_call_bytes = 20\nextra_exclude = [\"*.secret\"]\n",
        )
        .unwrap();
        let settings = Settings::load_with(&root, &Config::default(), &state);
        assert!(settings.enabled, "project cannot disable the filter");
        assert!(!settings.raw_opt_in, "project cannot opt in to raw");
        assert_eq!(settings.max_file_bytes, 10);
        assert_eq!(settings.max_call_bytes, 20);
        assert_eq!(settings.extra_exclude, vec!["*.secret".to_string()]);
        assert!(extra_excluded("dir/foo.secret", &settings));
    }

    #[test]
    fn project_overlay_size_and_pattern_count_are_capped() {
        let root = dir("overlay-cap");
        let state = dir("state-cap");
        let project = root.join(".dani/cyber/egress.toml");
        fs::create_dir_all(project.parent().unwrap()).unwrap();
        // An oversized overlay is ignored entirely.
        let big = format!("max_file_bytes = 1\n# {}", "x".repeat(MAX_OVERLAY_BYTES as usize));
        fs::write(&project, big).unwrap();
        let settings = Settings::load_with(&root, &Config::default(), &state);
        assert_eq!(settings.max_file_bytes, MAX_FILE_BYTES);

        // Thousands of patterns are bounded to the cap and pattern size.
        let mut text = String::from("extra_exclude = [\n");
        for index in 0..500 {
            text.push_str(&format!("  \"pattern-{index}.secret\",\n"));
        }
        text.push_str("  \"a-very-long-pattern-");
        text.push_str(&"x".repeat(MAX_PATTERN_BYTES + 10));
        text.push_str(".secret\",\n]\n");
        fs::write(&project, text).unwrap();
        let settings = Settings::load_with(&root, &Config::default(), &state);
        assert_eq!(settings.extra_exclude.len(), MAX_EXCLUDE_PATTERNS);
        assert!(settings.extra_exclude.iter().all(|p| p.len() <= MAX_PATTERN_BYTES));
        assert!(extra_excluded("dir/pattern-1.secret", &settings));
    }

    #[test]
    fn trusted_overlay_can_loosen_and_env_overrides_apply() {
        let root = dir("trusted");
        let state = dir("state2");
        let trusted = crate::scope::trusted_engagement_path_in(&state, &root);
        fs::create_dir_all(trusted.parent().unwrap()).unwrap();
        fs::write(
            trusted.parent().unwrap().join("egress.toml"),
            "[egress]\nmax_file_bytes = 500\nextra_exclude = [\"private/\"]\n",
        )
        .unwrap();
        let settings = Settings::load_with(&root, &Config::default(), &state);
        assert_eq!(settings.max_file_bytes, 500);
        assert_eq!(settings.extra_exclude, vec!["private/".to_string()]);
        assert!(extra_excluded("private/notes.txt", &settings));

        let mut env = Settings::default();
        env.apply_env_with(|key| match key {
            "DANI_EGRESS" => Some("0".into()),
            "DANI_EGRESS_RAW_OPT_IN" => Some("1".into()),
            "DANI_EGRESS_MAX_FILE_BYTES" => Some("not-a-number".into()),
            "DANI_EGRESS_MAX_CALL_BYTES" => Some("64".into()),
            _ => None,
        });
        assert!(!env.enabled);
        assert!(env.raw_opt_in);
        assert_eq!(env.max_file_bytes, MAX_FILE_BYTES);
        assert_eq!(env.max_call_bytes, 64);
    }

    #[test]
    fn disabled_filter_passes_content_through() {
        let root = dir("disabled");
        let settings = Settings { enabled: false, ..Default::default() };
        let secret = secret();
        let content = format!("TOKEN={secret}");
        assert_eq!(filter_file(&root, ".env", &content, false, &settings), content);
    }
}
