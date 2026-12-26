//! False-positive suppression, accepted-risk governance and inline source
//! annotations (T22).
//!
//! Three layers keep suppression auditable, reversible and never silent:
//!
//! 1. **Inline annotations.** Source comments such as
//!    `// dani-ignore: rule.id why` or `# cyber-safe: why` on a finding line
//!    (or the comment line immediately above it) are parsed into
//!    [`Annotation`] claims. Deterministic built-in rules are never disabled
//!    by a comment: the hit is still reported, and the annotation is shown as
//!    a claim to verify, not as a suppressor.
//! 2. **Registry.** `.dani/cyber/<engagement-id>/suppressions.jsonl` stores
//!    [`Suppression`] records with a stable `S-NNN` id, scope (finding id or
//!    rule + path/target), author, reason, created/expiry timestamps and
//!    engagement id. Writes take the engagement `flock` and replace the file
//!    atomically; malformed lines are skipped on read and dropped on the next
//!    write; duplicate active scopes are deduplicated.
//! 3. **Operator decision.** An agent may only propose. Accepting, adding or
//!    rejecting requires the operator's explicit confirmation flow
//!    (`pending_tool`), which the harness passes as [`Operator`]; rejected,
//!    revoked and expired entries never suppress anything, and expired
//!    entries surface the finding again.
//!
//! Accepted risk never changes a finding's status or removes it from the
//! ledger: findings and reports show `accepted-risk S-NNN` with the visible
//! justification. A proposed annotation shows `suppressed-by-annotation` with
//! its justification until the operator accepts or rejects it.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::engagement::{Store, SUPPRESSIONS_FILE, now_text, unix_now};
use crate::finding::Finding;

/// Longest justification kept from an annotation or tool call.
pub const MAX_REASON_CHARS: usize = 1000;
/// Most annotations parsed from one file.
pub const MAX_ANNOTATIONS_PER_FILE: usize = 50;
const MAX_SCOPE_TEXT_CHARS: usize = 512;
const MAX_AUTHOR_CHARS: usize = 80;

/// One configurable marker name in a source comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub name: String,
    /// `true` for `dani-ignore: <rule-id> <reason>`, `false` for
    /// `cyber-safe: <reason>`.
    pub requires_rule: bool,
}

/// Configurable inline annotation syntax. The default accepts
/// `dani-ignore: <rule-id> <reason>` and `cyber-safe: <reason>` in the usual
/// comment forms (`//`, `#`, `--`, `;`, `%`, `/* ... */`, `<!-- ... -->`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotationSyntax {
    pub markers: Vec<Marker>,
    /// Comment openers recognised before a marker.
    pub comment_prefixes: Vec<String>,
}

impl Default for AnnotationSyntax {
    fn default() -> Self {
        Self {
            markers: vec![
                Marker { name: "dani-ignore".to_string(), requires_rule: true },
                Marker { name: "cyber-safe".to_string(), requires_rule: false },
            ],
            comment_prefixes: ["//", "#", "--", ";", "%", "/*", "*", "<!--", "REM "]
                .into_iter()
                .map(str::to_string)
                .collect(),
        }
    }
}

impl AnnotationSyntax {
    /// A syntax with custom markers and the default comment prefixes.
    pub fn with_markers(markers: &[(&str, bool)]) -> Self {
        Self {
            markers: markers
                .iter()
                .map(|(name, requires_rule)| Marker {
                    name: name.to_string(),
                    requires_rule: *requires_rule,
                })
                .collect(),
            ..Self::default()
        }
    }

    /// Builds syntax from user config entries such as `"audit-ok=rule"` or
    /// `"cyber-safe=line"`. An empty list keeps the default markers; invalid
    /// entries are skipped with a notice.
    pub fn from_config(entries: &[String]) -> (Self, Vec<String>) {
        if entries.is_empty() {
            return (Self::default(), Vec::new());
        }
        let mut syntax = Self { markers: Vec::new(), ..Self::default() };
        let mut notices = Vec::new();
        for raw in entries {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            let (name, kind) = match entry.split_once('=') {
                Some((name, kind)) => (name.trim(), Some(kind.trim())),
                None => (entry, None),
            };
            let requires_rule = match kind {
                None | Some("rule") => true,
                Some("line") | Some("any") => false,
                Some(other) => {
                    notices.push(format!(
                        "Ignoring annotation marker {entry:?}: use name=rule or name=line, not {other:?}."
                    ));
                    continue;
                }
            };
            let valid = !name.is_empty()
                && name.chars().count() <= 40
                && name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
            if !valid {
                notices.push(format!("Ignoring invalid annotation marker {name:?}."));
                continue;
            }
            if syntax.markers.iter().any(|marker| marker.name.eq_ignore_ascii_case(name)) {
                notices.push(format!("Ignoring duplicate annotation marker {name:?}."));
                continue;
            }
            syntax.markers.push(Marker { name: name.to_string(), requires_rule });
        }
        if syntax.markers.is_empty() {
            syntax = Self::default();
        }
        (syntax, notices)
    }
}

/// One parsed inline annotation. `line` is the finding line it applies to;
/// `annotation_line` is where the comment sits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotation {
    pub file: String,
    pub line: usize,
    pub annotation_line: usize,
    pub marker: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub justification: String,
}

/// Parses annotations from `content` for `file`. Malformed markers (missing
/// rule id or justification) are ignored. Never returns more than
/// [`MAX_ANNOTATIONS_PER_FILE`] entries.
pub fn parse_annotations(file: &str, content: &str, syntax: &AnnotationSyntax) -> Vec<Annotation> {
    let file = file.trim_start_matches("./").to_string();
    let mut annotations = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut index = 0;
    while index < lines.len() && annotations.len() < MAX_ANNOTATIONS_PER_FILE {
        let line_no = index + 1;
        let line = lines[index];
        if let Some(found) = open_comment(line, syntax) {
            if found.block_open {
                if let Some((text, close_line)) = collect_block(&lines, index, found.start) {
                    let target = if found.inline { line_no } else { close_line + 2 };
                    parse_markers(
                        &file,
                        target,
                        line_no,
                        &text,
                        syntax,
                        &mut annotations,
                    );
                    index = close_line;
                    index += 1;
                    continue;
                }
            } else {
                let target = if found.inline { line_no } else { line_no + 1 };
                parse_markers(
                    &file,
                    target,
                    line_no,
                    &found.content,
                    syntax,
                    &mut annotations,
                );
            }
        }
        index += 1;
    }
    annotations
}

struct Comment<'a> {
    start: usize,
    inline: bool,
    block_open: bool,
    content: &'a str,
}

fn open_comment<'a>(line: &'a str, syntax: &AnnotationSyntax) -> Option<Comment<'a>> {
    let trimmed_start = line.len() - line.trim_start().len();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut chars = line.char_indices().peekable();
    while let Some((at, ch)) = chars.next() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(quote) = in_quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_quote = None;
            }
            continue;
        }
        if ch == '\'' {
            // Rust lifetimes such as `&'static str` are an odd apostrophe,
            // not an opening string quote. Only treat `'` as a quote when a
            // closing apostrophe follows on the same line (char/string
            // literal), so trailing comment markers after lifetimes are seen.
            if line[at + 1..].contains('\'') {
                in_quote = Some('\'');
            }
            continue;
        }
        if matches!(ch, '"' | '`') {
            in_quote = Some(ch);
            continue;
        }
        let rest = &line[at..];
        for prefix in &syntax.comment_prefixes {
            let matches = rest.get(..prefix.len()).is_some_and(|head| {
                head.eq_ignore_ascii_case(prefix.as_str())
            });
            if !matches {
                continue;
            }
            // `*` only starts a comment at the start of a line (block
            // continuation), not as a multiplication operator.
            if prefix == "*" && at != trimmed_start {
                continue;
            }
            let inline = line[..at].chars().any(|c| !c.is_whitespace());
            let after = &rest[prefix.len()..];
            if prefix == "/*" || prefix == "<!--" {
                return Some(Comment { start: at, inline, block_open: true, content: after });
            }
            let content = after
                .split("*/")
                .next()
                .unwrap_or(after)
                .split("-->")
                .next()
                .unwrap_or(after);
            return Some(Comment { start: at, inline, block_open: false, content });
        }
    }
    None
}

/// Collects a block comment starting at (line_index, column `start`) through
/// its closing `*/` or `-->`. Returns the body and the 0-based closing line.
fn collect_block(lines: &[&str], line_index: usize, start: usize) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut index = line_index;
    let mut first = true;
    while index < lines.len() {
        let slice = if first {
            let line = lines[index];
            // Find the opener on this line (it is `/*` or `<!--`).
            let open_len = if line[start..].starts_with("<!--") { 4 } else { 2 };
            &line[start + open_len..]
        } else {
            lines[index]
        };
        first = false;
        let close = if index == line_index {
            // The closer might belong to this same opener style.
            slice
                .find("-->")
                .map(|at| (at, 3))
                .filter(|_| lines[line_index][start..].starts_with("<!--"))
                .or_else(|| {
                    slice
                        .find("*/")
                        .map(|at| (at, 2))
                        .filter(|_| lines[line_index][start..].starts_with("/*"))
                })
        } else {
            slice
                .find("*/")
                .map(|at| (at, 2))
                .or_else(|| slice.find("-->").map(|at| (at, 3)))
        };
        match close {
            Some((at, len)) => {
                text.push_str(&slice[..at]);
                let _ = len;
                return Some((text, index));
            }
            None => {
                if text.len() > 8192 {
                    return None;
                }
                text.push_str(slice);
                text.push('\n');
                index += 1;
            }
        }
    }
    // Unterminated block comment: still treat its content as a claim.
    Some((text, lines.len().saturating_sub(1)))
}

fn parse_markers(
    file: &str,
    target_line: usize,
    annotation_line: usize,
    text: &str,
    syntax: &AnnotationSyntax,
    out: &mut Vec<Annotation>,
) {
    if out.len() >= MAX_ANNOTATIONS_PER_FILE {
        return;
    }
    let lower = text.to_ascii_lowercase();
    // Earliest configured marker wins, so custom syntaxes can override.
    let mut best: Option<(usize, &Marker)> = None;
    for marker in &syntax.markers {
        let name = marker.name.to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let mut from = 0;
        while let Some(at) = lower[from..].find(&name) {
            let at = from + at;
            let before_ok = at == 0
                || !lower[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            let after = at + name.len();
            let rest = text[after..].trim_start();
            if before_ok && rest.starts_with(':') {
                if best.is_none_or(|(best_at, _)| at < best_at) {
                    best = Some((at, marker));
                }
                break;
            }
            from = at + name.len();
        }
    }
    let Some((at, marker)) = best else {
        return;
    };
    let after_name = &text[at + marker.name.len()..];
    let Some((_, rest)) = after_name.split_once(':') else {
        return;
    };
    let rest = rest.trim();
    let (rule, justification) = if marker.requires_rule {
        let mut parts = rest.splitn(2, char::is_whitespace);
        let Some(rule) = parts.next().map(str::trim).filter(|rule| !rule.is_empty()) else {
            return;
        };
        if !valid_rule_id(rule) {
            return;
        }
        let Some(reason) = parts.next().map(str::trim).filter(|reason| !reason.is_empty()) else {
            return;
        };
        (Some(rule.to_string()), reason.to_string())
    } else {
        (None, rest.to_string())
    };
    let justification = clean_text(&justification, MAX_REASON_CHARS);
    if justification.is_empty() {
        return;
    }
    out.push(Annotation {
        file: file.to_string(),
        line: target_line,
        annotation_line,
        marker: marker.name.clone(),
        rule,
        justification,
    });
}

fn valid_rule_id(rule: &str) -> bool {
    !rule.is_empty()
        && rule.chars().count() <= 128
        && rule
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':' | '/'))
}

fn clean_text(text: &str, max: usize) -> String {
    let joined = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let clipped: String = joined.chars().take(max).collect();
    clipped.trim().to_string()
}

/// Stored lifecycle of a suppression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SuppressionStatus {
    Proposed,
    Accepted,
    Rejected,
    Revoked,
}

impl SuppressionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }
}

impl fmt::Display for SuppressionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Status after expiry is taken into account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveStatus {
    Proposed,
    Accepted,
    Expired,
    Rejected,
    Revoked,
}

impl EffectiveStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Accepted => "accepted",
            Self::Expired => "expired",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }
}

impl fmt::Display for EffectiveStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a suppression covers: one finding id, or a rule at a path/target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Scope {
    Finding {
        id: String,
    },
    Rule {
        rule: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        path: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        line: Option<usize>,
    },
}

impl Scope {
    /// Stable scope key used for dedupe and report text.
    pub fn key(&self) -> String {
        match self {
            Scope::Finding { id } => format!("finding:{}", id.to_ascii_uppercase()),
            Scope::Rule { rule, path, target, line } => format!(
                "rule:{}|{}|{}|{}",
                rule.to_ascii_lowercase(),
                path.to_ascii_lowercase(),
                target.to_ascii_lowercase(),
                line.map(|line| line.to_string()).unwrap_or_default()
            ),
        }
    }

    pub fn display(&self) -> String {
        match self {
            Scope::Finding { id } => format!("finding {id}"),
            Scope::Rule { rule, path, target, line } => {
                let mut text = format!("rule {rule}");
                if !path.is_empty() {
                    text.push_str(" at ");
                    text.push_str(path);
                    if let Some(line) = line {
                        text.push_str(&format!(":{line}"));
                    }
                }
                if !target.is_empty() {
                    text.push_str(" on ");
                    text.push_str(target);
                }
                text
            }
        }
    }
}

/// Reference back to the inline annotation a proposal came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnotationRef {
    pub file: String,
    pub line: usize,
    pub annotation_line: usize,
    pub marker: String,
}

impl From<&Annotation> for AnnotationRef {
    fn from(annotation: &Annotation) -> Self {
        Self {
            file: annotation.file.clone(),
            line: annotation.line,
            annotation_line: annotation.annotation_line,
            marker: annotation.marker.clone(),
        }
    }
}

/// One record in `suppressions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    pub id: String,
    pub status: SuppressionStatus,
    pub scope: Scope,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub reason: String,
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub engagement_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation: Option<AnnotationRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
}

impl Suppression {
    /// Effective status at `now` (unix seconds). An expired accepted or
    /// proposed entry surfaces again; an unparseable expiry is treated as
    /// expired (fail safe: never hide a finding on bad data).
    pub fn effective_status(&self, now: u64) -> EffectiveStatus {
        match self.status {
            SuppressionStatus::Proposed if self.is_expired(now) => EffectiveStatus::Expired,
            SuppressionStatus::Proposed => EffectiveStatus::Proposed,
            SuppressionStatus::Accepted if self.is_expired(now) => EffectiveStatus::Expired,
            SuppressionStatus::Accepted => EffectiveStatus::Accepted,
            SuppressionStatus::Rejected => EffectiveStatus::Rejected,
            SuppressionStatus::Revoked => EffectiveStatus::Revoked,
        }
    }

    pub fn is_expired(&self, now: u64) -> bool {
        let Some(expires) = self.expires_at.as_deref().map(str::trim).filter(|exp| !exp.is_empty())
        else {
            return false;
        };
        match timestamp_unix(expires) {
            Some(expires) => now >= expires,
            None => true,
        }
    }

    /// True when this record matches `finding` by scope.
    pub fn matches(&self, finding: &Finding) -> bool {
        match &self.scope {
            Scope::Finding { id } => id.trim().eq_ignore_ascii_case(finding.id.trim()),
            Scope::Rule { rule, path, target, line } => {
                if !rule.trim().eq_ignore_ascii_case(finding.parameter.trim()) {
                    return false;
                }
                if !target.trim().is_empty()
                    && normalize_target(target) != normalize_target(&finding.target)
                {
                    return false;
                }
                if !path.trim().is_empty() && !path_matches(path, *line, &finding.endpoint) {
                    return false;
                }
                if path.trim().is_empty() && target.trim().is_empty() {
                    return false;
                }
                true
            }
        }
    }
}

/// Parses an RFC 3339 / ISO timestamp used by `engagement::now_text`, or a
/// plain unix-seconds integer.
pub fn timestamp_unix(stamp: &str) -> Option<u64> {
    let stamp = stamp.trim();
    if let Ok(seconds) = stamp.parse::<u64>() {
        return Some(seconds);
    }
    let parsed = stamp.parse::<jiff::Timestamp>().ok()?;
    u64::try_from(parsed.as_second()).ok()
}

fn normalize_target(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn path_matches(scope_path: &str, line: Option<usize>, endpoint: &str) -> bool {
    let scope_path = normalize_path(scope_path);
    let endpoint = normalize_path(endpoint);
    if let Some(line) = line {
        return endpoint == format!("{scope_path}:{line}") || endpoint == scope_path;
    }
    endpoint == scope_path
        || endpoint
            .strip_prefix(&scope_path)
            .is_some_and(|rest| rest.starts_with(':'))
}

fn normalize_path(raw: &str) -> String {
    let raw = raw.trim().replace('\\', "/");
    let mut out = raw.as_str();
    while let Some(rest) = out.strip_prefix("./") {
        out = rest;
    }
    out.to_string()
}

/// Input for adding or proposing a suppression.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuppressionRequest {
    pub finding: Option<String>,
    pub rule: Option<String>,
    pub path: Option<String>,
    pub target: Option<String>,
    pub reason: String,
    pub expires_at: Option<String>,
    pub author: String,
    pub annotation: Option<AnnotationRef>,
}

/// Handle to one engagement's suppression registry.
#[derive(Debug, Clone)]
pub struct Registry {
    store: Store,
    engagement_id: String,
}

impl Registry {
    pub fn open(cwd: &Path) -> Result<Self, String> {
        Ok(Self::from_store(Store::open(cwd)?))
    }

    pub fn from_store(store: Store) -> Self {
        let engagement_id = store
            .dir()
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("engagement")
            .to_string();
        Self { store, engagement_id }
    }

    pub fn dir(&self) -> &Path {
        self.store.dir()
    }

    /// Raw entries in file order (malformed lines skipped). Callers apply
    /// [`Suppression::effective_status`] with the current time.
    pub fn list(&self) -> Result<Vec<Suppression>, String> {
        load_from_dir(self.store.dir())
    }

    /// Proposes a suppression. The record is `proposed` and hides nothing
    /// until the operator accepts it. Returns `(record, created)`; an active
    /// proposal or accepted risk with the same scope is returned unchanged.
    pub fn propose(&self, request: SuppressionRequest) -> Result<(Suppression, bool), String> {
        self.insert(request, SuppressionStatus::Proposed, None, false)
    }

    /// Operator-confirmed acceptance of a proposed id.
    pub fn accept(
        &self,
        id: &str,
        by: &str,
        expires_at: Option<&str>,
    ) -> Result<Suppression, String> {
        let wanted = normalize_id(id)?;
        let expires = validate_expiry(expires_at)?;
        let _lock = crate::engagement::lock_exclusive(self.store.dir())?;
        let mut entries = self.read_locked()?;
        let now = unix_now();
        let index = entries
            .iter()
            .position(|entry| entry.id == wanted)
            .ok_or_else(|| format!("unknown suppression id {wanted:?}"))?;
        let current = entries[index].effective_status(now);
        if matches!(current, EffectiveStatus::Rejected | EffectiveStatus::Revoked) {
            return Err(format!(
                "{wanted} is {}; create a new proposal instead",
                current
            ));
        }
        if current == EffectiveStatus::Accepted && expires.is_none() {
            return Ok(entries[index].clone());
        }
        if let Some(expiry) = expires.as_deref() {
            require_future_expiry(expiry, now)?;
        } else if current == EffectiveStatus::Expired {
            return Err(format!(
                "{wanted} is expired; pass a new future expires_at to accept it again"
            ));
        }
        let stamp = now_text();
        let entry = &mut entries[index];
        entry.status = SuppressionStatus::Accepted;
        entry.decided_by = Some(clean_author(by));
        entry.decided_at = Some(stamp.clone());
        if expires.is_some() {
            entry.expires_at = expires;
        }
        entry.updated_at = stamp;
        let saved = entry.clone();
        self.write_locked(&entries)?;
        Ok(saved)
    }

    /// Operator-confirmed rejection of a proposal.
    pub fn reject(&self, id: &str, by: &str) -> Result<Suppression, String> {
        let wanted = normalize_id(id)?;
        let _lock = crate::engagement::lock_exclusive(self.store.dir())?;
        let mut entries = self.read_locked()?;
        let now = unix_now();
        let index = entries
            .iter()
            .position(|entry| entry.id == wanted)
            .ok_or_else(|| format!("unknown suppression id {wanted:?}"))?;
        match entries[index].effective_status(now) {
            EffectiveStatus::Rejected => return Ok(entries[index].clone()),
            EffectiveStatus::Accepted | EffectiveStatus::Expired
                if entries[index].status == SuppressionStatus::Accepted =>
            {
                return Err(format!("{wanted} is already accepted; revoke it instead"));
            }
            EffectiveStatus::Revoked => {
                return Err(format!("{wanted} is revoked; create a new proposal instead"));
            }
            _ => {}
        }
        let stamp = now_text();
        let entry = &mut entries[index];
        entry.status = SuppressionStatus::Rejected;
        entry.decided_by = Some(clean_author(by));
        entry.decided_at = Some(stamp.clone());
        entry.updated_at = stamp;
        let saved = entry.clone();
        self.write_locked(&entries)?;
        Ok(saved)
    }

    /// Revokes an entry. Reversible in the audit trail; the finding surfaces
    /// as not suppressed immediately.
    pub fn revoke(&self, id: &str, by: &str) -> Result<Suppression, String> {
        let wanted = normalize_id(id)?;
        let _lock = crate::engagement::lock_exclusive(self.store.dir())?;
        let mut entries = self.read_locked()?;
        let index = entries
            .iter()
            .position(|entry| entry.id == wanted)
            .ok_or_else(|| format!("unknown suppression id {wanted:?}"))?;
        if entries[index].status == SuppressionStatus::Revoked {
            return Ok(entries[index].clone());
        }
        let stamp = now_text();
        let entry = &mut entries[index];
        entry.status = SuppressionStatus::Revoked;
        if entry.decided_by.is_none() {
            entry.decided_by = Some(clean_author(by));
            entry.decided_at = Some(stamp.clone());
        }
        entry.updated_at = stamp;
        let saved = entry.clone();
        self.write_locked(&entries)?;
        Ok(saved)
    }

    /// Operator-confirmed direct add of an accepted risk. Refuses without
    /// operator confirmation on the caller side; this method is the operator
    /// path itself.
    pub fn add_accepted(
        &self,
        request: SuppressionRequest,
        by: &str,
    ) -> Result<(Suppression, bool), String> {
        let by = clean_author(by);
        // If a pending proposal for the same scope exists, the operator's add
        // replaces its wording/author/expiry before accepting it.
        self.insert(request, SuppressionStatus::Accepted, Some(&by), true)
    }

    fn insert(
        &self,
        request: SuppressionRequest,
        status: SuppressionStatus,
        decided_by: Option<&str>,
        refresh_proposal: bool,
    ) -> Result<(Suppression, bool), String> {
        let reason = clean_text(&crate::secrets::redact(&request.reason), MAX_REASON_CHARS);
        if reason.is_empty() {
            return Err("suppression reason must not be empty".to_string());
        }
        let expires_at = validate_expiry(request.expires_at.as_deref())?;
        let author = clean_author(
            if request.author.trim().is_empty() { "agent" } else { &request.author },
        );
        let _lock = crate::engagement::lock_exclusive(self.store.dir())?;
        let scope = self.validate_scope(&request)?;
        let mut entries = self.read_locked()?;
        let now = unix_now();
        if status == SuppressionStatus::Accepted
            && let Some(expiry) = expires_at.as_deref()
        {
            require_future_expiry(expiry, now)?;
        }
        if let Some(index) = entries.iter().position(|entry| {
            entry.scope.key() == scope.key()
                && matches!(
                    entry.effective_status(now),
                    EffectiveStatus::Proposed | EffectiveStatus::Accepted
                )
        }) {
            let existing = &entries[index];
            if refresh_proposal
                && status == SuppressionStatus::Accepted
                && existing.status == SuppressionStatus::Proposed
            {
                let stamp = now_text();
                let entry = &mut entries[index];
                entry.status = SuppressionStatus::Accepted;
                entry.author = author;
                entry.reason = reason;
                entry.expires_at = expires_at;
                entry.decided_by = decided_by.map(str::to_string);
                entry.decided_at = Some(stamp.clone());
                entry.updated_at = stamp;
                let saved = entry.clone();
                self.write_locked(&entries)?;
                return Ok((saved, false));
            }
            return Ok((existing.clone(), false));
        }
        let next = next_suppression_number(&entries);
        let stamp = now_text();
        let record = Suppression {
            id: format!("S-{next:03}"),
            status,
            scope,
            author: author.clone(),
            reason,
            created_at: stamp.clone(),
            updated_at: stamp.clone(),
            expires_at,
            engagement_id: self.engagement_id.clone(),
            annotation: request.annotation,
            decided_by: decided_by.map(str::to_string),
            decided_at: decided_by.map(|_| stamp),
        };
        entries.push(record.clone());
        self.write_locked(&entries)?;
        Ok((record, true))
    }

    fn validate_scope(&self, request: &SuppressionRequest) -> Result<Scope, String> {
        let finding = request
            .finding
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty());
        if let Some(id) = finding {
            let wanted = id.to_ascii_uppercase();
            let known = self.store.read_findings()?;
            if !known.iter().any(|finding| finding.id == wanted) {
                return Err(format!("unknown finding id {wanted:?}"));
            }
            return Ok(Scope::Finding { id: wanted });
        }
        let rule = request
            .rule
            .as_deref()
            .map(str::trim)
            .filter(|rule| !rule.is_empty())
            .ok_or_else(|| {
                "suppression scope needs a finding id or a rule with a path or target".to_string()
            })?;
        if !valid_rule_id(rule) {
            return Err(format!("invalid rule id {rule:?}"));
        }
        let path = request
            .path
            .as_deref()
            .map(normalize_path)
            .filter(|path| !path.is_empty());
        let target = request
            .target
            .as_deref()
            .map(str::trim)
            .filter(|target| !target.is_empty())
            .map(normalize_target);
        if path.is_none() && target.is_none() {
            return Err("a rule suppression needs a path or a target".to_string());
        }
        let path = match path {
            Some(path) => {
                if path.starts_with('/')
                    || path.split('/').any(|part| part == "..")
                    || path.chars().any(|ch| ch.is_control())
                    || path.chars().count() > MAX_SCOPE_TEXT_CHARS
                {
                    return Err(format!("invalid suppression path {path:?}; use a project-relative path"));
                }
                path
            }
            None => String::new(),
        };
        let target = match target {
            Some(target) => {
                if target.chars().any(|ch| ch.is_control())
                    || target.chars().count() > MAX_SCOPE_TEXT_CHARS
                {
                    return Err("invalid suppression target".to_string());
                }
                crate::secrets::redact(&target)
            }
            None => String::new(),
        };
        // A trailing `:line` in the path is recorded separately so matching
        // and display stay unambiguous.
        let (path, line) = match path.rsplit_once(':') {
            Some((base, line)) if !base.is_empty() && !line.is_empty() && line.chars().all(|c| c.is_ascii_digit()) => {
                match line.parse::<usize>() {
                    Ok(line) => (base.to_string(), Some(line)),
                    Err(_) => (path, None),
                }
            }
            _ => (path, None),
        };
        Ok(Scope::Rule { rule: rule.to_string(), path, target, line })
    }

    fn read_locked(&self) -> Result<Vec<Suppression>, String> {
        crate::engagement::read_jsonl(&self.store.dir().join(SUPPRESSIONS_FILE))
    }

    fn write_locked(&self, entries: &[Suppression]) -> Result<(), String> {
        crate::engagement::write_jsonl(self.store.dir(), SUPPRESSIONS_FILE, entries)
    }
}

/// Loads entries from an engagement directory with a shared lock.
pub fn load_from_dir(dir: &Path) -> Result<Vec<Suppression>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let path = dir.join(SUPPRESSIONS_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("refusing symlinked suppression registry {}", path.display()));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot read {}: {err}", path.display())),
    }
    let _lock = crate::engagement::lock_shared(dir)?;
    crate::engagement::read_jsonl(&path)
}

fn normalize_id(id: &str) -> Result<String, String> {
    let wanted = id.trim().to_ascii_uppercase();
    if wanted.is_empty() {
        return Err("suppression id must not be empty".to_string());
    }
    Ok(wanted)
}

fn clean_author(raw: &str) -> String {
    let cleaned = clean_text(&crate::secrets::redact(raw), MAX_AUTHOR_CHARS);
    if cleaned.is_empty() { "operator".to_string() } else { cleaned }
}

fn validate_expiry(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    if timestamp_unix(raw).is_none() {
        return Err(format!(
            "invalid expiry {raw:?}; use an RFC 3339 timestamp such as 2027-01-31T00:00:00+00:00"
        ));
    }
    Ok(Some(raw.to_string()))
}

fn require_future_expiry(expiry: &str, now: u64) -> Result<(), String> {
    match timestamp_unix(expiry) {
        Some(at) if at > now => Ok(()),
        Some(_) => Err(format!("expires_at {expiry:?} must be in the future")),
        None => Err(format!("invalid expiry {expiry:?}")),
    }
}

fn next_suppression_number(entries: &[Suppression]) -> u32 {
    entries
        .iter()
        .filter_map(|entry| entry.id.strip_prefix("S-"))
        .filter_map(|rest| rest.parse::<u32>().ok())
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

/// Builds a proposed annotation suppression request for a hit line. The
/// annotation must apply to `line` and (when it names a rule) match it.
pub fn annotation_request(
    annotation: &Annotation,
    rule_id: &str,
    path: &str,
    line: usize,
) -> Option<SuppressionRequest> {
    if annotation.line != line || !annotation.file.eq_ignore_ascii_case(path) {
        return None;
    }
    if let Some(rule) = &annotation.rule
        && !rule.eq_ignore_ascii_case(rule_id)
    {
        return None;
    }
    Some(SuppressionRequest {
        finding: None,
        rule: Some(rule_id.to_string()),
        path: Some(format!("{}:{line}", normalize_path(path))),
        target: None,
        reason: annotation.justification.clone(),
        expires_at: None,
        author: "annotation".to_string(),
        annotation: Some(AnnotationRef::from(annotation)),
    })
}

/// Proposes suppression entries for annotations that match recorded rule
/// hits. Built-in rule hits are never hidden: the finding is already saved,
/// and every proposal waits for the operator.
pub fn propose_annotations(
    cwd: &Path,
    annotations: &[Annotation],
    hits: &[(String, String, usize)],
) -> Result<Vec<Suppression>, String> {
    let registry = Registry::open(cwd)?;
    let mut created = Vec::new();
    for (rule_id, path, line) in hits {
        for annotation in annotations {
            let Some(request) = annotation_request(annotation, rule_id, path, *line) else {
                continue;
            };
            let (record, was_created) = registry.propose(request)?;
            if was_created {
                created.push(record);
            }
        }
    }
    Ok(created)
}

/// The suppression state of one finding, for `finding_list` and the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingState {
    pub id: String,
    pub status: EffectiveStatus,
    pub reason: String,
    pub annotation: bool,
}

impl FindingState {
    /// Compact trail for finding lines, always with the justification.
    pub fn label(&self) -> String {
        let reason = clip_text(&self.reason, 120);
        match (&self.status, self.annotation) {
            (EffectiveStatus::Accepted, _) => {
                format!("accepted-risk {} ({reason})", self.id)
            }
            (EffectiveStatus::Proposed, true) => format!(
                "suppressed-by-annotation {} (claim to verify; pending operator; {reason})",
                self.id
            ),
            (EffectiveStatus::Proposed, false) => {
                format!("proposed-suppression {} (pending operator; {reason})", self.id)
            }
            (EffectiveStatus::Expired, _) => {
                format!("suppression-expired {} (finding surfaces again; {reason})", self.id)
            }
            (EffectiveStatus::Rejected, _) => {
                format!("suppression-rejected {} ({reason})", self.id)
            }
            (EffectiveStatus::Revoked, _) => {
                format!("suppression-revoked {} ({reason})", self.id)
            }
        }
    }
}

/// Effective suppression states matching `finding`, active accepted risk
/// first.
pub fn finding_states(
    entries: &[Suppression],
    finding: &Finding,
    now: u64,
) -> Vec<FindingState> {
    let mut states: Vec<FindingState> = entries
        .iter()
        .filter(|entry| entry.matches(finding))
        .map(|entry| FindingState {
            id: entry.id.clone(),
            status: entry.effective_status(now),
            reason: entry.reason.clone(),
            annotation: entry.annotation.is_some(),
        })
        .collect();
    states.sort_by_key(|state| (state.status != EffectiveStatus::Accepted, state.id.clone()));
    states
}

fn clip_text(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let clipped: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{clipped}…")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::FindingDraft;
    use std::fs;
    use std::path::PathBuf;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dani-suppression-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn project(name: &str) -> PathBuf {
        let root = temp(name);
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        project
    }

    fn request(reason: &str) -> SuppressionRequest {
        SuppressionRequest {
            finding: Some("F-001".into()),
            reason: reason.into(),
            ..Default::default()
        }
    }

    fn save_finding(project: &Path) -> Finding {
        Store::open(project)
            .unwrap()
            .save_finding(
                None,
                FindingDraft {
                    title: "SQL injection".into(),
                    vuln_class: "sql-injection".into(),
                    target: "example.com".into(),
                    endpoint: Some("/login".into()),
                    parameter: Some("q".into()),
                    severity: None,
                    status: None,
                    description: "Injection".into(),
                    evidence: None,
                    poc: None,
                    details: Default::default(),
                },
            )
            .unwrap()
            .0
    }

    #[test]
    fn parses_annotations_across_common_comment_styles() {
        let syntax = AnnotationSyntax::default();
        let source = "\
fn a() { let q = build(\"SELECT\"); // dani-ignore: injection.sql concatenated by design
fn b() {
    # cyber-safe: framework escapes the value
    let x = raw();
}
fn c() { let y = z(); /* dani-ignore: crypto.weak-hash legacy checksum only */ }
fn d() { let z = 1; }
/*
 * dani-ignore: config.debug-enabled debug build only
 */
fn e() {}
-- dani-ignore: db.raw-query read-only reporting query
let q = raw_sql();
; cyber-safe: template engine escapes output
let t = html();
    \"not a comment // dani-ignore: fake.rule should be ignored\"
";
        let found = parse_annotations("src/lib.rs", source, &syntax);
        let matches: Vec<(usize, Option<&str>, &str)> = found
            .iter()
            .map(|a| (a.line, a.rule.as_deref(), a.justification.as_str()))
            .collect();
        assert_eq!(
            matches,
            vec![
                (1, Some("injection.sql"), "concatenated by design"),
                (4, None, "framework escapes the value"),
                (6, Some("crypto.weak-hash"), "legacy checksum only"),
                (11, Some("config.debug-enabled"), "debug build only"),
                (13, Some("db.raw-query"), "read-only reporting query"),
                (15, None, "template engine escapes output"),
            ],
            "{found:#?}"
        );
        // `cyber-safe` on line 3 applies to the code line below it.
        assert_eq!(found[1].annotation_line, 3);
        assert_eq!(found[1].marker, "cyber-safe");
    }

    #[test]
    fn malformed_annotations_are_ignored_and_syntax_is_configurable() {
        let syntax = AnnotationSyntax::with_markers(&[("audit-ok", false)]);
        let source = "\
// dani-ignore: no-reason-here
// dani-ignore: rule.only
// audit-ok: reviewed by security team
// audit-ok: ignored but has colon yes
";
        let found = parse_annotations("a.rs", source, &syntax);
        assert_eq!(found.len(), 2, "{found:#?}");
        assert!(found.iter().all(|a| a.rule.is_none()));
        assert_eq!(found[0].marker, "audit-ok");
        assert_eq!(found[0].line, 4);
        // The default syntax does not know the custom marker.
        assert!(parse_annotations("a.rs", source, &AnnotationSyntax::default()).is_empty());
    }


    #[test]
    fn annotation_syntax_is_configurable_from_config_entries() {
        let (syntax, notices) = AnnotationSyntax::from_config(&[
            "audit-ok=line".into(),
            "dani-ignore=rule".into(),
            "bad=kind".into(),
            "no spaces allowed".into(),
        ]);
        assert_eq!(syntax.markers.len(), 2, "{syntax:?}");
        assert!(!syntax.markers[0].requires_rule);
        assert!(syntax.markers[1].requires_rule);
        assert_eq!(notices.len(), 2, "{notices:?}");
        let found = parse_annotations(
            "a.rs",
            "let x = 1; // audit-ok: reviewed by security\n",
            &syntax,
        );
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].justification, "reviewed by security");
        let ignored = parse_annotations("a.rs", "let x = 1; // dani-ignore: r why\n", &syntax);
        assert_eq!(ignored.len(), 1);
        assert_eq!(ignored[0].rule.as_deref(), Some("r"));
    }

    #[test]
    fn registry_round_trips_dedupes_and_is_lock_safe() {
        let project = project("roundtrip");
        let finding = save_finding(&project);
        assert_eq!(finding.id, "F-001");
        let registry = Registry::open(&project).unwrap();

        let (first, created) = registry.propose(request("accepted by reviewer")).unwrap();
        assert!(created);
        assert_eq!(first.id, "S-001");
        // A future expiry is not expired yet.
        let future = Suppression {
            expires_at: Some("2999-01-01T00:00:00+00:00".into()),
            status: SuppressionStatus::Accepted,
            ..first.clone()
        };
        assert_eq!(future.effective_status(unix_now()), EffectiveStatus::Accepted);
        assert_eq!(first.status, SuppressionStatus::Proposed);
        assert_eq!(first.engagement_id, registry.dir().file_name().unwrap().to_str().unwrap());
        assert!(!first.created_at.is_empty());
        assert!(first.expires_at.is_none());

        // Same scope is deduplicated, even from another handle.
        let again = Registry::open(&project).unwrap();
        let (duplicate, created) = again.propose(request("duplicate wording")).unwrap();
        assert!(!created);
        assert_eq!(duplicate.id, first.id);

        // A proposed entry never suppresses a finding yet.
        let findings = Store::open(&project).unwrap().load_findings().unwrap();
        let states = finding_states(&registry.list().unwrap(), &findings[0], unix_now());
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].status, EffectiveStatus::Proposed);
        assert!(states[0].label().contains("suppressed-by-annotation") == false);
        assert!(states[0].label().contains("proposed-suppression"));

        // Operator acceptance makes it an accepted risk, still visible.
        let accepted = registry.accept("s-001", "operator", None).unwrap();
        assert_eq!(accepted.status, SuppressionStatus::Accepted);
        assert_eq!(accepted.decided_by.as_deref(), Some("operator"));
        let states = finding_states(&registry.list().unwrap(), &findings[0], unix_now());
        assert_eq!(states[0].status, EffectiveStatus::Accepted);
        assert!(states[0].label().contains("accepted-risk S-001 (accepted by reviewer)"));

        // The ledger file has exactly one record; reopening keeps the id.
        let raw = fs::read_to_string(registry.dir().join(SUPPRESSIONS_FILE)).unwrap();
        assert_eq!(raw.lines().count(), 1);
        assert_eq!(Registry::open(&project).unwrap().list().unwrap().len(), 1);
    }

    #[test]
    fn rule_scope_matching_and_annotation_proposals() {
        let project = project("rules");
        let store = Store::open(&project).unwrap();
        let (finding, _) = store
            .save_finding(
                None,
                FindingDraft {
                    title: "rule hit".into(),
                    vuln_class: "crypto".into(),
                    target: "repository".into(),
                    endpoint: Some("src/lib.rs:1".into()),
                    parameter: Some("crypto.weak-hash".into()),
                    severity: Some("medium".into()),
                    status: None,
                    description: "weak hash".into(),
                    evidence: None,
                    poc: None,
                    details: Default::default(),
                },
            )
            .unwrap();
        let annotations = parse_annotations(
            "src/lib.rs",
            "let h = md5(x); // dani-ignore: crypto.weak-hash legacy checksum only\n",
            &AnnotationSyntax::default(),
        );
        assert_eq!(annotations.len(), 1);
        let created = propose_annotations(&project, &annotations, &[(
            "crypto.weak-hash".into(),
            "src/lib.rs".into(),
            1,
        )])
        .unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].scope.key(), "rule:crypto.weak-hash|src/lib.rs||1");
        assert!(created[0].annotation.is_some());
        let registry = Registry::open(&project).unwrap();
        let entries = registry.list().unwrap();
        let states = finding_states(&entries, &finding, unix_now());
        assert_eq!(states.len(), 1);
        assert!(states[0].annotation);
        assert!(states[0].label().contains("suppressed-by-annotation S-001"));
        assert!(states[0].label().contains("legacy checksum only"));
        // A non-matching rule/path does not suppress.
        assert!(states[0].label().contains("pending operator"));
    }

    #[test]
    fn expired_and_revoked_entries_surface_again_and_reject_is_recorded() {
        let project = project("expiry");
        let finding = save_finding(&project);
        let registry = Registry::open(&project).unwrap();

        let (entry, _) = registry
            .propose(SuppressionRequest {
                expires_at: Some("2000-01-01T00:00:00+00:00".into()),
                ..request("temporary false positive")
            })
            .unwrap();
        let now = unix_now();
        assert_eq!(entry.effective_status(now), EffectiveStatus::Expired);
        let states = finding_states(&registry.list().unwrap(), &finding, now);
        assert_eq!(states[0].status, EffectiveStatus::Expired);
        assert!(states[0].label().contains("finding surfaces again"));

        // Re-accepting an expired entry needs a new future expiry; otherwise
        // it would report success while staying expired.
        assert!(registry.accept(&entry.id, "operator", None).is_err());
        assert!(registry
            .accept(&entry.id, "operator", Some("2000-01-01T00:00:00+00:00"))
            .is_err());

        // An expired entry does not dedupe a fresh proposal.
        let (fresh, created) = registry.propose(request("now with longer expiry")).unwrap();
        assert!(created);
        assert_eq!(fresh.id, "S-002");

        // Rejected proposals stay visible in the audit trail.
        let rejected = registry.reject(&fresh.id, "operator").unwrap();
        assert_eq!(rejected.status, SuppressionStatus::Rejected);
        let states = finding_states(&registry.list().unwrap(), &finding, now);
        let state = states.iter().find(|state| state.id == fresh.id).unwrap();
        assert_eq!(state.status, EffectiveStatus::Rejected);

        // Rejecting an already accepted risk suggests revoking instead.
        let (third, created) = registry.propose(request("another")).unwrap();
        assert!(created);
        assert_eq!(third.id, "S-003");
        registry.accept(&third.id, "operator", None).unwrap();
        assert!(registry.reject(&third.id, "operator").is_err());

        // Revocation removes the suppression immediately.
        let revoked = registry.revoke(&third.id, "operator").unwrap();
        assert_eq!(revoked.status, SuppressionStatus::Revoked);
        assert_eq!(
            finding_states(&registry.list().unwrap(), &finding, now)
                .iter()
                .find(|state| state.id == third.id)
                .unwrap()
                .status,
            EffectiveStatus::Revoked
        );

        // An expired entry can be re-accepted with a new future expiry.
        let accepted = registry
            .accept(&entry.id, "operator", Some("2999-01-01T00:00:00+00:00"))
            .unwrap();
        assert_eq!(accepted.status, SuppressionStatus::Accepted);
        assert_eq!(accepted.effective_status(now), EffectiveStatus::Accepted);

        // Invalid expiry and unknown ids are rejected.
        assert!(registry
            .propose(SuppressionRequest {
                expires_at: Some("tomorrow".into()),
                ..request("bad expiry")
            })
            .is_err());
        assert!(registry.accept("S-999", "operator", None).is_err());
        assert!(registry.revoke("nope", "operator").is_err());
    }

    #[test]
    fn operator_add_over_an_active_proposal_uses_the_operators_reason_and_expiry() {
        let project = project("add-over-proposal");
        save_finding(&project);
        let registry = Registry::open(&project).unwrap();
        let (proposal, _) = registry
            .propose(SuppressionRequest {
                reason: "agent wording".into(),
                expires_at: Some("2999-01-01T00:00:00+00:00".into()),
                author: "cyber".into(),
                ..request("ignored")
            })
            .unwrap();
        assert_eq!(proposal.status, SuppressionStatus::Proposed);
        let (accepted, created) = registry
            .add_accepted(
                SuppressionRequest {
                    reason: "operator wording".into(),
                    author: "operator".into(),
                    expires_at: Some("2998-01-01T00:00:00+00:00".into()),
                    ..request("ignored")
                },
                "operator",
            )
            .unwrap();
        assert!(!created);
        assert_eq!(accepted.id, proposal.id);
        assert_eq!(accepted.status, SuppressionStatus::Accepted);
        assert_eq!(accepted.reason, "operator wording");
        assert_eq!(accepted.author, "operator");
        assert_eq!(accepted.expires_at.as_deref(), Some("2998-01-01T00:00:00+00:00"));
        assert_eq!(accepted.decided_by.as_deref(), Some("operator"));
        let now = unix_now();
        assert_eq!(accepted.effective_status(now), EffectiveStatus::Accepted);
        // Operator add without an expiry clears the proposal's expiry.
        let (second, _) = registry
            .propose(SuppressionRequest {
                rule: Some("crypto.weak-hash".into()),
                path: Some("src/a.rs".into()),
                reason: "agent".into(),
                expires_at: Some("2999-01-01T00:00:00+00:00".into()),
                ..Default::default()
            })
            .unwrap();
        let (cleared, _) = registry
            .add_accepted(
                SuppressionRequest {
                    rule: Some("crypto.weak-hash".into()),
                    path: Some("src/a.rs".into()),
                    reason: "operator permanent".into(),
                    ..Default::default()
                },
                "operator",
            )
            .unwrap();
        assert_eq!(cleared.id, second.id);
        assert_eq!(cleared.status, SuppressionStatus::Accepted);
        assert_eq!(cleared.expires_at, None);
        assert_eq!(cleared.reason, "operator permanent");
        // A new accepted add with a past expiry is refused.
        assert!(registry
            .add_accepted(
                SuppressionRequest {
                    rule: Some("crypto.weak-hash".into()),
                    path: Some("src/b.rs".into()),
                    reason: "past".into(),
                    expires_at: Some("2000-01-01T00:00:00+00:00".into()),
                    ..Default::default()
                },
                "operator",
            )
            .is_err());
    }

    #[test]
    fn rust_lifetimes_do_not_hide_trailing_annotations() {
        let found = parse_annotations(
            "src/lib.rs",
            "let s: &'static str = \"x\"; // dani-ignore: crypto.weak-hash legacy constant\n",
            &AnnotationSyntax::default(),
        );
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].rule.as_deref(), Some("crypto.weak-hash"));
        assert_eq!(found[0].line, 1);
        // Char and quoted string literals still hide comment-looking text.
        let hidden = parse_annotations(
            "src/lib.rs",
            "let a = \"'// dani-ignore: fake.rule not a comment'\";\nlet c = 'x'; // dani-ignore: crypto.weak-hash real\n",
            &AnnotationSyntax::default(),
        );
        assert_eq!(hidden.len(), 1, "{hidden:#?}");
        assert_eq!(hidden[0].line, 2);
    }

    #[test]
    fn malformed_lines_recover_and_next_write_repairs() {
        let project = project("malformed");
        save_finding(&project);
        let registry = Registry::open(&project).unwrap();
        registry.propose(request("valid entry")).unwrap();
        let path = registry.dir().join(SUPPRESSIONS_FILE);
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("{not json\n");
        text.push_str("\"wrong shape\"\n");
        fs::write(&path, &text).unwrap();
        let loaded = registry.list().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].reason, "valid entry");
        // A write rewrites only valid records.
        let (second, _) = registry.propose(SuppressionRequest {
            finding: None,
            rule: Some("crypto.weak-hash".into()),
            path: Some("src/a.rs:5".into()),
            ..request("second")
        })
        .unwrap();
        assert_eq!(second.id, "S-002");
        let repaired = fs::read_to_string(&path).unwrap();
        assert_eq!(repaired.lines().count(), 2);
        assert!(repaired.lines().all(|line| serde_json::from_str::<Suppression>(line).is_ok()));
    }


    #[test]
    fn concurrent_writers_are_serialized_by_the_registry_lock() {
        let project = project("locking");
        let store = Store::open(&project).unwrap();
        for title in ["First", "Second"] {
            store
                .save_finding(
                    None,
                    FindingDraft {
                        title: title.into(),
                        vuln_class: "sql-injection".into(),
                        target: "example.com".into(),
                        endpoint: Some("/login".into()),
                        parameter: Some("q".into()),
                        severity: None,
                        status: None,
                        description: "Injection".into(),
                        evidence: None,
                        poc: None,
                        details: Default::default(),
                    },
                )
                .unwrap();
        }
        let directory = project.clone();
        let handles: Vec<_> = ["F-001", "F-002"]
            .into_iter()
            .map(|finding| {
                let directory = directory.clone();
                std::thread::spawn(move || {
                    Registry::open(&directory)
                        .unwrap()
                        .propose(SuppressionRequest {
                            finding: Some(finding.into()),
                            reason: format!("reason for {finding}"),
                            ..Default::default()
                        })
                        .unwrap()
                        .0
                })
            })
            .collect();
        let records: Vec<Suppression> = handles.into_iter().map(|handle| handle.join().unwrap()).collect();
        let mut ids: Vec<&str> = records.iter().map(|record| record.id.as_str()).collect();
        ids.sort();
        assert_eq!(ids, ["S-001", "S-002"]);
        let entries = Registry::open(&project).unwrap().list().unwrap();
        assert_eq!(entries.len(), 2);
        let raw = fs::read_to_string(Registry::open(&project).unwrap().dir().join(SUPPRESSIONS_FILE)).unwrap();
        assert_eq!(raw.lines().count(), 2);
    }

    #[test]
    fn accepted_risk_never_removes_or_changes_a_validated_finding() {
        let project = project("validated");
        let finding = save_finding(&project);
        let registry = Registry::open(&project).unwrap();
        let (entry, _) = registry.propose(request("risk accepted by owner")).unwrap();
        registry.accept(&entry.id, "operator", None).unwrap();
        let states = finding_states(&registry.list().unwrap(), &finding, unix_now());
        assert_eq!(states[0].status, EffectiveStatus::Accepted);
        // The ledger finding itself is unchanged.
        let loaded = Store::open(&project).unwrap().load_findings().unwrap();
        assert_eq!(loaded[0], finding);
    }
}
