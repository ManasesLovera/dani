//! Engagement scope for cyber profiles: parses `engagement.toml` and decides
//! whether a target host, port, path and method is authorized.
//!
//! The authoritative scope lives in host-owned state outside the project and
//! outside every sandbox mount:
//! `$XDG_STATE_HOME/dani/cyber/engagements/<project-id>/engagement.toml`
//! (default `~/.local/state/dani/cyber/...`). Project-local files under
//! `.dani/cyber/` are writable working data (findings, coverage, evidence;
//! T5) or explicit import templates, never authoritative on their own.
//! A missing trusted file means no engagement: cyber network access stays
//! closed. An invalid trusted file is an error and never falls back to
//! unrestricted access. Source-audit mode has no network scope at all.

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

/// What kind of engagement this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// White-box source audit. No network access at all.
    Source,
    /// Black-box testing against the targets in `[scope]`.
    Blackbox,
    /// Grey-box testing against the targets in `[scope]`.
    Greybox,
}

impl Mode {
    pub fn parse(value: &str) -> Result<Mode, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "source" => Ok(Mode::Source),
            "blackbox" => Ok(Mode::Blackbox),
            "greybox" => Ok(Mode::Greybox),
            other => Err(format!(
                "unknown engagement mode {other:?}; use \"source\", \"blackbox\" or \"greybox\""
            )),
        }
    }

    pub fn is_source(self) -> bool {
        self == Mode::Source
    }
}

/// A packaged audit workflow, selected by `scenario` in `engagement.toml`.
/// Its steps live in the skill of the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    /// White-box source audit: scope mode `source`, `cyber-source` profile.
    SourceAudit,
    /// Black-box or grey-box test of a running app, `cyber` profile.
    DeployedApp,
    /// Opt-in bounded load and rate-limit checks in a targeted mode. Requires
    /// `[load_testing] approved = true`.
    LoadTesting,
}

impl Scenario {
    pub fn parse(value: &str) -> Result<Scenario, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "source-audit" => Ok(Scenario::SourceAudit),
            "deployed-app" => Ok(Scenario::DeployedApp),
            "load-testing" => Ok(Scenario::LoadTesting),
            other => Err(format!(
                "unknown scenario {other:?}; use \"source-audit\", \"deployed-app\", or \"load-testing\""
            )),
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Scenario::SourceAudit => "source-audit",
            Scenario::DeployedApp => "deployed-app",
            Scenario::LoadTesting => "load-testing",
        }
    }

    /// The engagement mode used when `mode` is omitted.
    pub fn default_mode(self) -> Mode {
        match self {
            Scenario::SourceAudit => Mode::Source,
            Scenario::DeployedApp | Scenario::LoadTesting => Mode::Blackbox,
        }
    }

    pub fn allows_mode(self, mode: Mode) -> bool {
        match self {
            Scenario::SourceAudit => mode.is_source(),
            Scenario::DeployedApp | Scenario::LoadTesting => !mode.is_source(),
        }
    }
}

/// A parsed `engagement.toml`.
#[derive(Debug, Clone, PartialEq)]
pub struct Engagement {
    pub id: Option<String>,
    pub name: Option<String>,
    pub mode: Mode,
    /// Named by `scenario`, or implied by source mode.
    pub scenario: Option<Scenario>,
    pub scope: Scope,
    /// Shell approval rules (`[approval]`); empty rules deny unmatched
    /// commands in cyber profiles.
    pub approval: crate::approval::Rules,
    /// True when the trusted engagement explicitly approved bounded load
    /// testing (`[load_testing] approved = true`). Each run still needs its
    /// own user confirmation.
    pub load_testing: bool,
}

/// A host entry in `allowed_hosts` or `excluded_hosts`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HostRule {
    /// Exact hostname (normalized: lowercase, no trailing dot).
    Exact(String),
    /// `*.suffix`: matches subdomains at any depth, never the apex.
    Wildcard(String),
    /// A single IP address (IPv4-mapped IPv6 canonicalized to IPv4).
    Ip(IpAddr),
    /// An IPv4 or IPv6 CIDR block.
    Cidr { network: IpAddr, prefix: u8 },
}

impl HostRule {
    fn matches_name(&self, name: &str) -> bool {
        match self {
            HostRule::Exact(host) => host == name,
            HostRule::Wildcard(suffix) => {
                name.len() > suffix.len()
                    && name.ends_with(suffix.as_str())
                    && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
            }
            HostRule::Ip(_) | HostRule::Cidr { .. } => false,
        }
    }

    fn matches_ip(&self, ip: IpAddr) -> bool {
        match self {
            HostRule::Ip(rule) => *rule == ip,
            HostRule::Cidr { network, prefix } => cidr_contains(*network, *prefix, ip),
            HostRule::Exact(_) | HostRule::Wildcard(_) => false,
        }
    }

    /// Human-readable form for prompt scope summaries.
    pub fn display(&self) -> String {
        match self {
            HostRule::Exact(host) => host.clone(),
            HostRule::Wildcard(suffix) => format!("*.{suffix}"),
            HostRule::Ip(ip) => ip.to_string(),
            HostRule::Cidr { network, prefix } => format!("{network}/{prefix}"),
        }
    }
}

/// A host from a request or rule, normalized before matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizedHost {
    Ip(IpAddr),
    Name(String),
}

impl NormalizedHost {
    pub fn display(&self) -> String {
        match self {
            NormalizedHost::Ip(ip) => ip.to_string(),
            NormalizedHost::Name(name) => name.clone(),
        }
    }
}

/// The authorized targets and budgets from an engagement's `[scope]` table.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Scope {
    pub allowed_hosts: Vec<HostRule>,
    pub allowed_domains: Vec<String>,
    pub excluded_hosts: Vec<HostRule>,
    /// Inclusive `(start, end)` port ranges; `[80, 443]` by default.
    pub ports: Vec<(u16, u16)>,
    /// Allowed path patterns; empty means any path.
    pub paths: Vec<String>,
    /// Allowed HTTP methods, uppercase; empty means any method.
    pub methods: Vec<String>,
    /// Requests per second per host, when configured.
    pub max_rate: Option<f64>,
    /// Concurrent requests per host, when configured.
    pub max_concurrency: Option<u32>,
    /// Wall-clock engagement budget, when configured.
    pub max_time: Option<Duration>,
    /// Wall-clock budget for each host, counted from its first request.
    pub max_host_time: Option<Duration>,
    /// URLs to start testing from; each one is inside the scope.
    pub target_urls: Vec<String>,
    /// Total network requests allowed for the engagement, when configured.
    /// `0` refuses every request.
    pub max_requests: Option<u64>,
    /// Total admitted tool calls allowed for the engagement, when configured.
    /// `0` refuses every tool call.
    pub max_tool_calls: Option<u64>,
    /// Total provider-reported output tokens allowed, when configured.
    /// `0` stops the engagement before it starts.
    pub max_tokens: Option<u64>,
    /// Token-bucket burst capacity per host. Defaults to
    /// `ceil(max_rate).max(1)` when `max_rate` is set.
    pub max_burst: Option<u32>,
    /// Maximum uniform jitter added after acquiring a rate token, in
    /// milliseconds.
    pub jitter_ms: Option<u64>,
}

impl Scope {
    /// True when the scope restricts URL paths (so raw tunnels cannot
    /// enforce it).
    pub fn paths_restricted(&self) -> bool {
        !self.paths.is_empty()
    }

    /// True when the scope restricts HTTP methods (so raw tunnels cannot
    /// enforce it).
    pub fn methods_restricted(&self) -> bool {
        !self.methods.is_empty()
    }

    /// Effective token-bucket capacity per host, when `max_rate` is set.
    pub fn effective_burst(&self) -> Option<u32> {
        let rate = self.max_rate?;
        Some(
            self.max_burst
                .unwrap_or_else(|| rate.ceil().clamp(1.0, f64::from(u32::MAX)) as u32),
        )
    }

    pub fn port_allowed(&self, port: u16) -> bool {
        self.ports.iter().any(|(start, end)| (*start..=*end).contains(&port))
    }

    /// True when the hostname matches an `allowed_hosts` or `allowed_domains`
    /// rule (exclusions are separate).
    pub fn name_allowed(&self, name: &str) -> bool {
        self.allowed_hosts.iter().any(|rule| rule.matches_name(name))
            || self.allowed_domains.iter().any(|domain| domain_matches(domain, name))
    }

    /// True when the hostname matches an `excluded_hosts` name rule.
    pub fn name_excluded(&self, name: &str) -> bool {
        self.excluded_hosts.iter().any(|rule| rule.matches_name(name))
    }

    /// True when the IP is in an IP or CIDR entry of `allowed_hosts`.
    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        self.allowed_hosts.iter().any(|rule| rule.matches_ip(ip))
    }

    /// True when the exact IP is listed as an IP literal in `allowed_hosts`
    /// (not merely covered by a CIDR). Used for metadata addresses.
    pub fn ip_exact_allowed(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        self.allowed_hosts
            .iter()
            .any(|rule| matches!(rule, HostRule::Ip(rule_ip) if *rule_ip == ip))
    }

    /// True when the IP is in an IP or CIDR entry of `excluded_hosts`.
    pub fn ip_excluded(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        self.excluded_hosts.iter().any(|rule| rule.matches_ip(ip))
    }

    /// Checks a host and port against host rules, exclusions and ports.
    /// Returns the normalized host.
    pub fn check_host_port(&self, host: &str, port: u16) -> Result<NormalizedHost, String> {
        let normalized = normalize_host(host)?;
        match &normalized {
            NormalizedHost::Ip(ip) => {
                if self.ip_excluded(*ip) {
                    return Err(format!("address {ip} is excluded by the engagement scope"));
                }
                if !self.ip_allowed(*ip) {
                    return Err(format!("address {ip} is not in the engagement scope"));
                }
            }
            NormalizedHost::Name(name) => {
                if self.name_excluded(name) {
                    return Err(format!("host {name:?} is excluded by the engagement scope"));
                }
                if !self.name_allowed(name) {
                    return Err(format!("host {name:?} is not in the engagement scope"));
                }
            }
        }
        if !self.port_allowed(port) {
            return Err(format!(
                "port {port} on {} is not in the engagement scope",
                normalized.display()
            ));
        }
        Ok(normalized)
    }

    /// Canonicalizes and checks an HTTP path against the path patterns.
    pub fn check_path(&self, raw: &str) -> Result<String, String> {
        let canonical = canonical_path(raw)?;
        if self.paths.is_empty()
            || self.paths.iter().any(|pattern| glob_match(pattern, &canonical))
        {
            return Ok(canonical);
        }
        Err(format!("path {canonical:?} is not in the engagement scope"))
    }

    /// Validates and uppercases an HTTP method against the method list.
    pub fn check_method(&self, raw: &str) -> Result<String, String> {
        let method = raw.trim().to_ascii_uppercase();
        if method.is_empty() || !method.bytes().all(is_token_char) {
            return Err(format!("invalid HTTP method {raw:?}"));
        }
        if self.methods.is_empty() || self.methods.iter().any(|allowed| allowed == &method) {
            Ok(method)
        } else {
            Err(format!("method {method} is not allowed by the engagement scope"))
        }
    }

    /// Checks host, port, path and method together. Returns the canonical
    /// path.
    pub fn check_request(
        &self,
        host: &str,
        port: u16,
        path: &str,
        method: &str,
    ) -> Result<(NormalizedHost, String), String> {
        let normalized = self.check_host_port(host, port)?;
        let path = self.check_path(path)?;
        self.check_method(method)?;
        Ok((normalized, path))
    }

    /// A short, bounded, deterministic description of the authorized scope,
    /// injected into cyber prompts so the model states it before testing.
    pub fn summary_text(&self) -> String {
        fn list(items: Vec<String>) -> String {
            let total = items.len();
            let mut shown: Vec<String> = items.into_iter().take(16).collect();
            if total > shown.len() {
                shown.push(format!("+{} more", total - shown.len()));
            }
            shown.join(", ")
        }
        let mut parts: Vec<String> = Vec::new();
        if !self.allowed_hosts.is_empty() {
            parts.push(format!(
                "allowed_hosts = [{}]",
                list(self.allowed_hosts.iter().map(HostRule::display).collect())
            ));
        }
        if !self.allowed_domains.is_empty() {
            parts.push(format!(
                "allowed_domains = [{}]",
                list(self.allowed_domains.clone())
            ));
        }
        if !self.excluded_hosts.is_empty() {
            parts.push(format!(
                "excluded_hosts = [{}]",
                list(self.excluded_hosts.iter().map(HostRule::display).collect())
            ));
        }
        if !self.ports.is_empty() {
            let ports: Vec<String> = self
                .ports
                .iter()
                .map(|(start, end)| {
                    if start == end {
                        start.to_string()
                    } else {
                        format!("{start}-{end}")
                    }
                })
                .collect();
            parts.push(format!("ports = [{}]", list(ports)));
        }
        if !self.paths.is_empty() {
            parts.push(format!("paths = [{}]", list(self.paths.clone())));
        }
        if !self.methods.is_empty() {
            parts.push(format!("methods = [{}]", list(self.methods.clone())));
        }
        if let Some(rate) = self.max_rate {
            parts.push(format!("max_rate = {rate}/s"));
        }
        if let Some(concurrency) = self.max_concurrency {
            parts.push(format!("max_concurrency = {concurrency}"));
        }
        if let Some(time) = self.max_time {
            parts.push(format!("max_time = {}s", time.as_secs()));
        }
        if let Some(time) = self.max_host_time {
            parts.push(format!("max_host_time = {}s", time.as_secs()));
        }
        if !self.target_urls.is_empty() {
            parts.push(format!("target_urls = [{}]", list(self.target_urls.clone())));
        }
        if let Some(requests) = self.max_requests {
            parts.push(format!("max_requests = {requests}"));
        }
        if let Some(calls) = self.max_tool_calls {
            parts.push(format!("max_tool_calls = {calls}"));
        }
        if let Some(tokens) = self.max_tokens {
            parts.push(format!("max_tokens = {tokens}"));
        }
        if let Some(burst) = self.max_burst {
            parts.push(format!("max_burst = {burst}"));
        }
        if let Some(jitter) = self.jitter_ms {
            parts.push(format!("jitter_ms = {jitter}"));
        }
        if parts.is_empty() {
            "no scope restrictions".to_string()
        } else {
            parts.join("; ")
        }
    }
}

impl Engagement {
    /// Loads the trusted engagement for `cwd` from the host state directory.
    /// Project-local files are never authoritative; returns `Ok(None)` when
    /// no trusted engagement has been imported (cyber runs closed).
    pub fn load_trusted(cwd: &Path) -> Result<Option<Engagement>, String> {
        Engagement::load_trusted_in(&default_state_root(), cwd)
    }

    /// Loads the trusted engagement for `cwd` from an explicit state root
    /// (tests inject a temporary directory).
    pub fn load_trusted_in(state_root: &Path, cwd: &Path) -> Result<Option<Engagement>, String> {
        let path = trusted_engagement_path_in(state_root, cwd);
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => Engagement::load_file(&path).map(Some),
            Ok(_) => Err(format!("{} is not a file", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(format!("cannot read {}: {err}", path.display())),
        }
    }

    /// Reads and validates one engagement file.
    pub fn load_file(path: &Path) -> Result<Engagement, String> {
        let text = fs::read_to_string(path)
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        parse_engagement(&text).map_err(|err| format!("invalid engagement file {}: {err}", path.display()))
    }

    pub fn is_source(&self) -> bool {
        self.mode.is_source()
    }
}

/// The host-owned state root for cyber control files:
/// `$XDG_STATE_HOME/dani/cyber` or `~/.local/state/dani/cyber`.
pub fn default_state_root() -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".local").join("state"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("dani-state"));
    base.join("dani").join("cyber")
}

fn stable_hash(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Stable engagement id for a project, derived from the canonical project
/// path so the trusted file can be found deterministically from `cwd`.
pub fn project_engagement_id(cwd: &Path) -> String {
    let canonical = fs::canonicalize(cwd)
        .map(|path| normalize_lexical(&path))
        .unwrap_or_else(|_| normalize_lexical(cwd));
    let text = canonical.to_string_lossy();
    let name = canonical
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("project");
    let sanitized: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    let trimmed = sanitized.trim_matches('-').to_string();
    let name = if trimmed.is_empty() { "project".to_string() } else { trimmed };
    format!("{name}-{:016x}", stable_hash(&text))
}

/// The trusted engagement file for `cwd` under an explicit state root.
pub fn trusted_engagement_path_in(state_root: &Path, cwd: &Path) -> PathBuf {
    state_root
        .join("engagements")
        .join(project_engagement_id(cwd))
        .join("engagement.toml")
}

/// The trusted engagement file for `cwd` under the default state root.
pub fn trusted_engagement_path(cwd: &Path) -> PathBuf {
    trusted_engagement_path_in(&default_state_root(), cwd)
}

/// The project-local template candidate, never authoritative: either
/// `.dani/cyber/engagement.toml` or the single
/// `.dani/cyber/<id>/engagement.toml`. The comment-only working-state marker
/// written by engagement state (T5) is not a candidate. Ambiguity is an error.
pub fn project_template_path(cwd: &Path) -> Result<Option<PathBuf>, String> {
    let root = cwd.join(".dani").join("cyber");
    let root_file = root.join("engagement.toml");
    if root_file.is_file() && !crate::engagement::is_marker_placeholder(&root_file) {
        return Ok(Some(root_file));
    }
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot list {}: {err}", root.display())),
    };
    let mut found: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("cannot list {}: {err}", root.display()))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let file = path.join("engagement.toml");
        if file.is_file() && !crate::engagement::is_marker_placeholder(&file) {
            found.push(file);
        }
    }
    found.sort();
    match found.len() {
        0 => Ok(None),
        1 => Ok(Some(found.remove(0))),
        _ => Err(format!(
            "multiple project-local engagement templates found under {}: {}; pass --template to \
             import one explicitly",
            root.display(),
            found
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// A project-local template that was explicitly imported into the trusted
/// host state directory.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportedEngagement {
    pub id: String,
    pub path: PathBuf,
    pub engagement: Engagement,
}

/// Imports a project-local engagement template into the default trusted
/// state directory. This is the only operation that makes a project-local
/// template authoritative.
pub fn import_engagement(
    cwd: &Path,
    template: Option<&Path>,
) -> Result<ImportedEngagement, String> {
    import_engagement_in(&default_state_root(), cwd, template)
}

/// Imports a project-local engagement template into an explicit trusted state
/// root. The template is validated first and copied host-side with private
/// permissions (0600) into `engagements/<id>/engagement.toml`.
pub fn import_engagement_in(
    state_root: &Path,
    cwd: &Path,
    template: Option<&Path>,
) -> Result<ImportedEngagement, String> {
    let project = fs::canonicalize(cwd)
        .map_err(|err| format!("cannot use project folder {}: {err}", cwd.display()))?;
    let template = match template {
        Some(path) => {
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                project.join(path)
            }
        }
        None => project_template_path(&project)?.ok_or_else(|| {
            format!(
                "no project-local engagement template found under {}; create \
                 .dani/cyber/<id>/engagement.toml (or .dani/cyber/engagement.toml) and run the \
                 import again",
                project.join(".dani").join("cyber").display()
            )
        })?,
    };
    let metadata = fs::metadata(&template)
        .map_err(|err| format!("cannot read template {}: {err}", template.display()))?;
    if !metadata.is_file() {
        return Err(format!("template {} is not a file", template.display()));
    }
    let text = fs::read_to_string(&template)
        .map_err(|err| format!("cannot read template {}: {err}", template.display()))?;
    let engagement = parse_engagement(&text)
        .map_err(|err| format!("invalid engagement template {}: {err}", template.display()))?;

    let id = project_engagement_id(&project);
    ensure_private_dir(state_root)?;
    ensure_private_dir(&state_root.join("engagements"))?;
    let dir = state_root.join("engagements").join(&id);
    ensure_private_dir(&dir)?;
    let path = dir.join("engagement.toml");
    let temporary = dir.join(format!(".engagement.toml.tmp-{}", std::process::id()));
    fs::write(&temporary, text.as_bytes())
        .map_err(|err| format!("cannot write {}: {err}", temporary.display()))?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("cannot secure {}: {err}", temporary.display()))?;
    if let Err(err) = fs::rename(&temporary, &path) {
        let _ = fs::remove_file(&temporary);
        return Err(format!("cannot install {}: {err}", path.display()));
    }
    // A fresh scope starts a fresh governor: reset counters and locks, but
    // keep the append-only audit log (working data) and any kill switch flag.
    for name in ["governor.json", "governor.lock"] {
        let stale = dir.join(name);
        match fs::remove_file(&stale) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("cannot reset {}: {err}", stale.display()));
            }
        }
    }
    Ok(ImportedEngagement { id, path, engagement })
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_dir() {
            return Err(format!("{} is not a directory", path.display()));
        }
    } else {
        fs::create_dir_all(path)
            .map_err(|err| format!("cannot create {}: {err}", path.display()))?;
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())
}

/// True when `target` resolves to a trusted control path (anything under the
/// host cyber state root) or to a project-local engagement import template.
/// Both lexical and symlink-resolved paths are checked so aliases are caught.
pub fn is_protected_control_path(state_root: &Path, cwd: &Path, target: &Path) -> bool {
    let joined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        cwd.join(target)
    };
    let lexical = normalize_lexical(&joined);
    let mut seen = HashSet::new();
    let resolved = resolve_path(&joined, 0, &mut seen);
    let trusted_lexical = normalize_lexical(state_root);
    let mut seen = HashSet::new();
    let trusted_resolved = resolve_path(state_root, 0, &mut seen);
    if is_within(&resolved, &trusted_resolved)
        || is_within(&lexical, &trusted_lexical)
        || is_within(&resolved, &trusted_lexical)
        || is_within(&lexical, &trusted_resolved)
    {
        return true;
    }
    let cyber = scope_dir(cwd);
    template_match(&resolved, &cyber) || template_match(&lexical, &cyber)
}

fn template_match(path: &Path, cyber: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(cyber) else {
        return false;
    };
    let parts: Vec<&std::ffi::OsStr> = relative.iter().collect();
    // Import templates are trusted-scope inputs; suppressions.jsonl holds
    // operator-only accepted-risk decisions (T22). Both are refused to model
    // file tools, while findings/coverage/notes remain writable working data.
    let protected = |name: &std::ffi::OsStr| {
        name == "engagement.toml" || name == "suppressions.jsonl"
    };
    match parts.as_slice() {
        [file] => protected(file),
        [dir, file] => !dir.is_empty() && protected(file),
        _ => false,
    }
}

/// True when bind-mounting `path` into a sandbox would expose the trusted
/// host cyber state directory (or when `path` itself lives inside it).
pub fn mount_overlaps_trusted_state(path: &Path, state_root: &Path) -> bool {
    let lexical_path = normalize_lexical(path);
    let lexical_state = normalize_lexical(state_root);
    let mut seen = HashSet::new();
    let resolved_path = resolve_path(path, 0, &mut seen);
    let mut seen = HashSet::new();
    let resolved_state = resolve_path(state_root, 0, &mut seen);
    is_within(&resolved_state, &resolved_path)
        || is_within(&resolved_path, &resolved_state)
        || is_within(&lexical_state, &lexical_path)
        || is_within(&lexical_path, &lexical_state)
}

/// Refuses a project-local working-data path that goes through a symlink, at
/// any level from `.dani` down to the file itself. Repository content and the
/// sandbox can create links that would send dani's host writes elsewhere.
pub fn refuse_links(path: &Path) -> Result<(), String> {
    for part in path.ancestors() {
        if fs::symlink_metadata(part).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(format!("refusing to write through the symlink {}", part.display()));
        }
        if part.file_name().is_some_and(|name| name == ".dani") {
            break;
        }
    }
    Ok(())
}

fn scope_dir(cwd: &Path) -> PathBuf {
    match fs::canonicalize(cwd) {
        Ok(cwd_canon) => normalize_lexical(&cwd_canon.join(".dani").join("cyber")),
        Err(_) => normalize_lexical(&cwd.join(".dani").join("cyber")),
    }
}

fn is_within(path: &Path, dir: &Path) -> bool {
    path == dir || path.starts_with(dir)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<Component<'_>> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                } else if !matches!(parts.last(), Some(Component::RootDir)) {
                    parts.push(component);
                }
            }
            other => parts.push(other),
        }
    }
    parts.iter().collect()
}

/// Resolves `path` to an absolute path, canonicalizing existing ancestors
/// and following symlinks (including dangling ones). `seen` stops loops; the
/// kernel's symlink limit is 40, so a chain that cannot be resolved would
/// fail for an actual write anyway.
fn resolve_path(path: &Path, depth: u8, seen: &mut HashSet<PathBuf>) -> PathBuf {
    if depth > 64 || !seen.insert(path.to_path_buf()) {
        return normalize_lexical(path);
    }
    if let Ok(canonical) = fs::canonicalize(path) {
        return normalize_lexical(&canonical);
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
        && let Ok(link) = fs::read_link(path)
    {
        let base = path.parent().unwrap_or_else(|| Path::new("/"));
        let target = if link.is_absolute() { link } else { base.join(link) };
        return resolve_path(&target, depth + 1, seen);
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            let mut resolved = resolve_path(parent, depth + 1, seen);
            resolved.push(name);
            normalize_lexical(&resolved)
        }
        _ => normalize_lexical(path),
    }
}

/// Raw TOML shape. New engagement keys (for example T3 approval rules or T5
/// artifacts) are added here and to `RawScope`; `deny_unknown_fields` keeps
/// typos failing closed instead of being ignored.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEngagement {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    /// Optional when `scenario` implies it.
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    scenario: Option<String>,
    #[serde(default)]
    scope: RawScope,
    #[serde(default)]
    approval: RawApproval,
    #[serde(default)]
    load_testing: RawLoadTesting,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawApproval {
    allow: Vec<String>,
    confirm: Vec<String>,
}

/// `[load_testing]`: explicit per-engagement opt-in for bounded load checks.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawLoadTesting {
    approved: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawScope {
    allowed_hosts: Vec<String>,
    allowed_domains: Vec<String>,
    excluded_hosts: Vec<String>,
    ports: Option<Vec<toml::Value>>,
    paths: Vec<String>,
    methods: Vec<String>,
    max_rate: Option<toml::Value>,
    max_concurrency: Option<toml::Value>,
    max_time: Option<toml::Value>,
    max_host_time: Option<toml::Value>,
    target_urls: Vec<String>,
    max_requests: Option<toml::Value>,
    max_tool_calls: Option<toml::Value>,
    max_tokens: Option<toml::Value>,
    max_burst: Option<toml::Value>,
    jitter_ms: Option<toml::Value>,
}

impl RawScope {
    /// Fields that only make sense for a targeted (network) engagement.
    fn has_network_fields(&self) -> bool {
        !self.allowed_hosts.is_empty()
            || !self.allowed_domains.is_empty()
            || !self.excluded_hosts.is_empty()
            || self.ports.is_some()
            || !self.paths.is_empty()
            || !self.methods.is_empty()
            || self.max_rate.is_some()
            || self.max_concurrency.is_some()
            || self.max_requests.is_some()
            || self.max_burst.is_some()
            || self.jitter_ms.is_some()
            || self.max_host_time.is_some()
            || !self.target_urls.is_empty()
    }
}

/// Parses and validates the text of an `engagement.toml`.
pub fn parse_engagement(text: &str) -> Result<Engagement, String> {
    let raw: RawEngagement = toml::from_str(text).map_err(|err| err.to_string())?;
    let named = raw.scenario.as_deref().map(Scenario::parse).transpose()?;
    let mode = match (raw.mode.as_deref().map(Mode::parse).transpose()?, named) {
        (Some(mode), Some(scenario)) if !scenario.allows_mode(mode) => {
            return Err(format!("scenario {:?} does not run in this mode", scenario.id()));
        }
        (Some(mode), _) => mode,
        (None, Some(scenario)) => scenario.default_mode(),
        (None, None) => return Err("missing field `mode` (or `scenario`)".to_string()),
    };
    let scenario = named.or(mode.is_source().then_some(Scenario::SourceAudit));
    let load_testing = raw.load_testing.approved;

    let text_field = |value: Option<String>, field: &str| -> Result<Option<String>, String> {
        match value {
            None => Ok(None),
            Some(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Err(format!("{field} must not be empty"));
                }
                Ok(Some(trimmed.to_string()))
            }
        }
    };
    let id = text_field(raw.id, "id")?;
    let name = text_field(raw.name, "name")?;
    let approval = crate::approval::Rules::from_lists(&raw.approval.allow, &raw.approval.confirm)
        .map_err(|err| format!("approval: {err}"))?;

    if mode.is_source() {
        if raw.scope.has_network_fields() {
            return Err(
                "source mode has no network scope; remove [scope] network fields (operational \
                 budgets max_time, max_tool_calls and max_tokens are allowed)"
                    .to_string(),
            );
        }
        if load_testing {
            return Err(
                "source mode has no network scope; remove [load_testing] (load testing needs a \
                 targeted engagement with [load_testing] approved = true)"
                    .to_string(),
            );
        }
        let scope = parse_source_scope(raw.scope)?;
        return Ok(Engagement { id, name, mode, scenario, scope, approval, load_testing });
    }
    if scenario == Some(Scenario::LoadTesting) && !load_testing {
        return Err(
            "scenario \"load-testing\" requires [load_testing] approved = true in the trusted \
             engagement"
                .to_string(),
        );
    }

    let scope = parse_scope(raw.scope)?;
    Ok(Engagement { id, name, mode, scenario, scope, approval, load_testing })
}

fn parse_scope(raw: RawScope) -> Result<Scope, String> {
    if raw.allowed_hosts.is_empty() && raw.allowed_domains.is_empty() {
        return Err(
            "targeted mode requires at least one allowed host or domain in [scope]".to_string(),
        );
    }
    let allowed_hosts = raw
        .allowed_hosts
        .iter()
        .map(|host| parse_host_rule(host, "allowed_hosts"))
        .collect::<Result<Vec<_>, _>>()?;
    let allowed_domains = raw
        .allowed_domains
        .iter()
        .map(|domain| parse_domain(domain, "allowed_domains"))
        .collect::<Result<Vec<_>, _>>()?;
    let excluded_hosts = raw
        .excluded_hosts
        .iter()
        .map(|host| parse_host_rule(host, "excluded_hosts"))
        .collect::<Result<Vec<_>, _>>()?;

    let ports = match raw.ports {
        None => vec![(80, 80), (443, 443)],
        Some(values) if values.is_empty() => {
            return Err(
                "ports must not be empty; omit it to use the default [80, 443]".to_string()
            );
        }
        Some(values) => {
            let ranges = values
                .iter()
                .map(|value| parse_port_value(value, "ports"))
                .collect::<Result<Vec<_>, _>>()?;
            merge_ranges(ranges)
        }
    };

    let paths = raw
        .paths
        .iter()
        .map(|path| parse_path_pattern(path, "paths"))
        .collect::<Result<Vec<_>, _>>()?;
    let methods = raw
        .methods
        .iter()
        .map(|method| parse_method(method, "methods"))
        .collect::<Result<Vec<_>, _>>()?;

    let max_rate = raw.max_rate.as_ref().map(parse_max_rate).transpose()?;
    let max_concurrency = raw.max_concurrency.as_ref().map(parse_max_concurrency).transpose()?;
    let max_time = raw.max_time.as_ref().map(parse_max_time_value).transpose()?;
    let max_host_time = raw
        .max_host_time
        .as_ref()
        .map(|value| {
            parse_max_time_value(value).map_err(|err| format!("max_host_time: {err}"))
        })
        .transpose()?;
    let max_requests = parse_count_budget(raw.max_requests.as_ref(), "max_requests")?;
    let max_tool_calls = parse_count_budget(raw.max_tool_calls.as_ref(), "max_tool_calls")?;
    let max_tokens = parse_count_budget(raw.max_tokens.as_ref(), "max_tokens")?;
    let max_burst = raw.max_burst.as_ref().map(parse_max_burst).transpose()?;
    let jitter_ms = raw.jitter_ms.as_ref().map(parse_jitter_ms).transpose()?;
    if max_burst.is_some() && max_rate.is_none() {
        return Err("max_burst requires max_rate".to_string());
    }
    if jitter_ms.is_some() && max_rate.is_none() {
        return Err("jitter_ms requires max_rate".to_string());
    }

    let mut scope = Scope {
        allowed_hosts,
        allowed_domains,
        excluded_hosts,
        ports,
        paths,
        methods,
        max_rate,
        max_concurrency,
        max_time,
        max_host_time,
        target_urls: Vec::new(),
        max_requests,
        max_tool_calls,
        max_tokens,
        max_burst,
        jitter_ms,
    };
    scope.target_urls = raw
        .target_urls
        .iter()
        .enumerate()
        .map(|(index, url)| parse_target_url(&scope, index, url))
        .collect::<Result<_, _>>()?;
    Ok(scope)
}

/// Validates a `target_urls` entry against the rest of the scope. Errors name
/// the entry by index: its text may hold a credential or token.
fn parse_target_url(scope: &Scope, index: usize, raw: &str) -> Result<String, String> {
    let fail = |why: &str| format!("target_urls[{index}]: {why}");
    let mut url = reqwest::Url::parse(raw.trim()).map_err(|err| fail(&err.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(fail("only http and https URLs are allowed"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(fail("embedded credentials are not allowed"));
    }
    url.set_fragment(None);
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Err(fail("it has no host and port"));
    };
    scope
        .check_request(host, port, url.path(), "GET")
        .map_err(|err| fail(&err))?;
    Ok(url.to_string())
}

/// Operational budgets allowed in source-audit mode (no network scope).
fn parse_source_scope(raw: RawScope) -> Result<Scope, String> {
    let max_time = raw.max_time.as_ref().map(parse_max_time_value).transpose()?;
    let max_tool_calls = parse_count_budget(raw.max_tool_calls.as_ref(), "max_tool_calls")?;
    let max_tokens = parse_count_budget(raw.max_tokens.as_ref(), "max_tokens")?;
    Ok(Scope { max_time, max_tool_calls, max_tokens, ..Scope::default() })
}

/// Canonicalizes an IP: IPv4-mapped IPv6 (`::ffff:10.0.0.1`) becomes IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn parse_host_rule(raw: &str, field: &str) -> Result<HostRule, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(format!("{field} entry must not be empty"));
    }
    if text.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(format!("{field} entry {raw:?} contains whitespace or control characters"));
    }
    if text.starts_with('[') {
        let inner = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .ok_or_else(|| format!("{field} entry {raw:?} has unbalanced brackets"))?;
        let ip = inner.parse::<IpAddr>().map_err(|_| {
            format!("{field} entry {raw:?} is not a valid bracketed IP address")
        })?;
        return Ok(HostRule::Ip(canonical_ip(ip)));
    }
    if text.contains('*') {
        let Some(suffix_raw) = text.strip_prefix("*.") else {
            return Err(format!(
                "{field} entry {raw:?} is an invalid wildcard; use *.example.com"
            ));
        };
        if suffix_raw.contains('*') || suffix_raw.contains('/') {
            return Err(format!(
                "{field} entry {raw:?} is an invalid wildcard; use *.example.com"
            ));
        }
        let suffix = normalize_hostname(suffix_raw)
            .map_err(|err| format!("{field} entry {raw:?}: {err}"))?;
        return Ok(HostRule::Wildcard(suffix));
    }
    if let Some((ip_raw, prefix_raw)) = text.split_once('/') {
        let ip = ip_raw
            .parse::<IpAddr>()
            .map_err(|_| format!("{field} entry {raw:?} has an invalid CIDR address"))?;
        if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            return Err(format!(
                "{field} entry {raw:?} is an IPv4-mapped IPv6 CIDR; use the IPv4 CIDR"
            ));
        }
        let prefix = prefix_raw
            .parse::<u8>()
            .map_err(|_| format!("{field} entry {raw:?} has an invalid CIDR prefix"))?;
        let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
        let network = ip_network(ip, prefix).ok_or_else(|| {
            format!("{field} entry {raw:?} has a CIDR prefix longer than {max_prefix}")
        })?;
        if network != ip {
            return Err(format!(
                "{field} entry {raw:?} has host bits set; use {network}/{prefix}"
            ));
        }
        return Ok(HostRule::Cidr { network, prefix });
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(HostRule::Ip(canonical_ip(ip)));
    }
    if text.contains(':') {
        return Err(format!(
            "{field} entry {raw:?} contains ':' but is not an IP literal; do not include a \
             port, list ports separately"
        ));
    }
    let name =
        normalize_hostname(text).map_err(|err| format!("{field} entry {raw:?}: {err}"))?;
    Ok(HostRule::Exact(name))
}

fn parse_domain(raw: &str, field: &str) -> Result<String, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(format!("{field} entry must not be empty"));
    }
    if text.contains('*') {
        return Err(format!(
            "{field} entry {raw:?} contains '*'; allowed_domains entries are plain domain names \
             (apex and subdomains); use allowed_hosts for wildcards"
        ));
    }
    if text.parse::<IpAddr>().is_ok() || text.contains('/') {
        return Err(format!(
            "{field} entry {raw:?} is not a domain name; use allowed_hosts for IPs and CIDRs"
        ));
    }
    normalize_hostname(text).map_err(|err| format!("{field} entry {raw:?}: {err}"))
}

/// Normalizes a hostname: trim, ASCII lowercase, strip one trailing dot, and
/// validate labels. IP literals and wildcards are not hostnames.
pub fn normalize_hostname(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("hostname is empty".to_string());
    }
    if !text.is_ascii() {
        return Err(format!("hostname {raw:?} contains non-ASCII characters; use punycode"));
    }
    let lower = text.to_ascii_lowercase();
    let name = lower.strip_suffix('.').unwrap_or(&lower);
    if name.is_empty() {
        return Err(format!("hostname {raw:?} is empty"));
    }
    if name.ends_with('.') {
        return Err(format!("hostname {raw:?} has an empty label"));
    }
    if name.len() > 253 {
        return Err(format!("hostname {raw:?} is longer than 253 characters"));
    }
    let labels: Vec<&str> = name.split('.').collect();
    for label in &labels {
        if label.is_empty() {
            return Err(format!("hostname {raw:?} has an empty label"));
        }
        if label.len() > 63 {
            return Err(format!("hostname {raw:?} has a label longer than 63 characters"));
        }
        let bytes = label.as_bytes();
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err(format!("hostname {raw:?} has a label starting or ending with '-'"));
        }
        if let Some(bad) = label
            .chars()
            .find(|ch| !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || *ch == '-'))
        {
            return Err(format!(
                "hostname {raw:?} contains {bad:?}; use ASCII letters, digits and '-'"
            ));
        }
    }
    let last = labels.last().expect("at least one label");
    if last.chars().all(|ch| ch.is_ascii_digit()) {
        return Err(format!(
            "hostname {raw:?} has an all-numeric final label; write IPv4 addresses as a \
             canonical dotted quad"
        ));
    }
    Ok(name.to_string())
}

/// Normalizes a request host: an IP literal (IPv4, IPv6, bracketed IPv6,
/// IPv4-mapped IPv6) or a hostname.
pub fn normalize_host(raw: &str) -> Result<NormalizedHost, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("host is empty".to_string());
    }
    if text.starts_with('[') || text.ends_with(']') {
        let inner = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .ok_or_else(|| format!("host {raw:?} has unbalanced brackets"))?;
        let ip = inner
            .parse::<IpAddr>()
            .map_err(|_| format!("host {raw:?} is not a valid bracketed IP address"))?;
        return Ok(NormalizedHost::Ip(canonical_ip(ip)));
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(NormalizedHost::Ip(canonical_ip(ip)));
    }
    if text.contains(':') {
        return Err(format!(
            "host {raw:?} contains ':' but is not an IP literal; do not include a port"
        ));
    }
    Ok(NormalizedHost::Name(normalize_hostname(text)?))
}

fn parse_port_value(value: &toml::Value, field: &str) -> Result<(u16, u16), String> {
    match value {
        toml::Value::Integer(number) => {
            let port = u16::try_from(*number).ok().filter(|port| *port >= 1).ok_or_else(|| {
                format!("{field} entry {number} is not a port between 1 and 65535")
            })?;
            Ok((port, port))
        }
        toml::Value::String(text) => parse_port_text(text.trim())
            .map_err(|err| format!("{field} entry {err}")),
        other => Err(format!(
            "{field} entry {other} must be a port number or a \"start-end\" string"
        )),
    }
}

fn parse_port_text(text: &str) -> Result<(u16, u16), String> {
    if let Some((start_raw, end_raw)) = text.split_once('-') {
        if end_raw.contains('-') {
            return Err(format!("{text:?} is not a valid port range"));
        }
        let start = parse_port(start_raw.trim())
            .ok_or_else(|| format!("{text:?} is not a valid port range"))?;
        let end =
            parse_port(end_raw.trim()).ok_or_else(|| format!("{text:?} is not a valid port range"))?;
        if start > end {
            return Err(format!("port range {text:?} runs backwards"));
        }
        Ok((start, end))
    } else {
        let port =
            parse_port(text).ok_or_else(|| format!("{text:?} is not a valid port number"))?;
        Ok((port, port))
    }
}

fn parse_port(text: &str) -> Option<u16> {
    let port: u16 = text.parse().ok()?;
    (port >= 1).then_some(port)
}

fn merge_ranges(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    ranges.sort();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            let touches = start <= last.1 || last.1.checked_add(1) == Some(start);
            if touches {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn parse_path_pattern(raw: &str, field: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err(format!("{field} entry must not be empty"));
    }
    if !raw.starts_with('/') {
        return Err(format!("{field} entry {raw:?} must start with '/'"));
    }
    if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(format!(
            "{field} entry {raw:?} contains whitespace or control characters"
        ));
    }
    if raw.contains('\\') {
        return Err(format!("{field} entry {raw:?} contains a backslash"));
    }
    if raw.split('/').any(|segment| segment == "..") {
        return Err(format!("{field} entry {raw:?} contains a '..' segment"));
    }
    Ok(raw.to_string())
}

fn parse_method(raw: &str, field: &str) -> Result<String, String> {
    let method = raw.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(is_token_char) {
        return Err(format!("{field} entry {raw:?} is not a valid HTTP method"));
    }
    Ok(method)
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn parse_max_rate(value: &toml::Value) -> Result<f64, String> {
    let rate = match value {
        toml::Value::Integer(number) => *number as f64,
        toml::Value::Float(number) => *number,
        other => {
            return Err(format!(
                "max_rate must be a number of requests per second, got {other}"
            ));
        }
    };
    if !rate.is_finite() || rate <= 0.0 {
        return Err(format!("max_rate must be greater than zero, got {value}"));
    }
    Ok(rate)
}

fn parse_max_concurrency(value: &toml::Value) -> Result<u32, String> {
    match value {
        toml::Value::Integer(number) if *number >= 1 && *number <= i64::from(u32::MAX) => {
            Ok(*number as u32)
        }
        other => Err(format!(
            "max_concurrency must be an integer of at least 1, got {other}"
        )),
    }
}

fn parse_max_time_value(value: &toml::Value) -> Result<Duration, String> {
    match value {
        toml::Value::Integer(seconds) if *seconds > 0 => Ok(Duration::from_secs(*seconds as u64)),
        toml::Value::Integer(seconds) => {
            Err(format!("max_time must be greater than zero, got {seconds}"))
        }
        toml::Value::String(text) => parse_duration(text),
        other => Err(format!(
            "max_time must be seconds or a duration like \"30m\" or \"1h30m\", got {other}"
        )),
    }
}

/// Count budgets (`max_requests`, `max_tool_calls`, `max_tokens`) accept zero
/// to refuse that resource outright.
fn parse_count_budget(value: Option<&toml::Value>, field: &str) -> Result<Option<u64>, String> {
    match value {
        None => Ok(None),
        Some(toml::Value::Integer(number)) if *number >= 0 => Ok(Some(*number as u64)),
        Some(toml::Value::Integer(number)) => Err(format!(
            "{field} must be zero or a positive integer, got {number}"
        )),
        Some(other) => Err(format!("{field} must be an integer, got {other}")),
    }
}

fn parse_max_burst(value: &toml::Value) -> Result<u32, String> {
    match value {
        toml::Value::Integer(number) if *number >= 1 && *number <= i64::from(u32::MAX) => {
            Ok(*number as u32)
        }
        other => Err(format!(
            "max_burst must be an integer of at least 1, got {other}"
        )),
    }
}

fn parse_jitter_ms(value: &toml::Value) -> Result<u64, String> {
    match value {
        toml::Value::Integer(number) if (0..=60_000).contains(number) => Ok(*number as u64),
        other => Err(format!(
            "jitter_ms must be an integer between 0 and 60000, got {other}"
        )),
    }
}

/// Parses a duration: an integer number of seconds or a sequence such as
/// `30m`, `1h30m` or `2d`.
pub fn parse_duration(raw: &str) -> Result<Duration, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("duration must not be empty".to_string());
    }
    if text.chars().all(|ch| ch.is_ascii_digit()) {
        let seconds: u64 = text
            .parse()
            .map_err(|_| format!("invalid duration {raw:?}"))?;
        if seconds == 0 {
            return Err(format!("duration {raw:?} must be greater than zero"));
        }
        return Ok(Duration::from_secs(seconds));
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut total: u64 = 0;
    let mut any = false;
    while index < bytes.len() {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return Err(format!(
                "invalid duration {raw:?}; use forms like \"30m\" or \"1h30m\""
            ));
        }
        let number: u64 = text[start..index]
            .parse()
            .map_err(|_| format!("invalid duration {raw:?}"))?;
        if index >= bytes.len() {
            return Err(format!("invalid duration {raw:?}; missing unit after {number}"));
        }
        let unit = bytes[index] as char;
        index += 1;
        let multiplier: u64 = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            other => {
                return Err(format!(
                    "invalid duration {raw:?}; unknown unit {other:?} (use s, m, h or d)"
                ));
            }
        };
        let part = number
            .checked_mul(multiplier)
            .ok_or_else(|| format!("duration {raw:?} is too large"))?;
        total = total
            .checked_add(part)
            .ok_or_else(|| format!("duration {raw:?} is too large"))?;
        any = true;
    }
    if !any || total == 0 {
        return Err(format!("duration {raw:?} must be greater than zero"));
    }
    Ok(Duration::from_secs(total))
}

fn ip_network(ip: IpAddr, prefix: u8) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            Some(IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)))
        }
    }
}

fn cidr_contains(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(network) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(network) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

fn domain_matches(domain: &str, name: &str) -> bool {
    name == domain
        || (name.len() > domain.len()
            && name.ends_with(domain)
            && name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

/// Canonicalizes a request path before scope matching: strips any query or
/// fragment, percent-decodes up to 4 layers, rejects control characters,
/// backslashes and invalid UTF-8, resolves `.`/`..` (never above the root),
/// and collapses duplicate slashes.
pub fn canonical_path(raw: &str) -> Result<String, String> {
    let raw = raw.split(['?', '#']).next().unwrap_or("");
    if raw.is_empty() {
        return Ok("/".to_string());
    }
    if !raw.starts_with('/') {
        return Err(format!("path {raw:?} must start with '/'"));
    }
    let mut current = raw.to_string();
    for _ in 0..4 {
        let decoded = percent_decode(&current)?;
        if decoded == current {
            return finish_path(current);
        }
        current = decoded;
    }
    if percent_decode(&current)? != current {
        return Err("path uses too many layers of percent-encoding".to_string());
    }
    finish_path(current)
}

fn percent_decode(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = hex_value(bytes[index + 1]);
            let low = hex_value(bytes[index + 2]);
            if let (Some(high), Some(low)) = (high, low) {
                out.push(high << 4 | low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(out).map_err(|_| "path is not valid UTF-8 after percent-decoding".to_string())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn finish_path(decoded: String) -> Result<String, String> {
    if decoded
        .chars()
        .any(|ch| ch == '\0' || ch.is_control() || ch == '\\')
    {
        return Err("path contains a control character or backslash".to_string());
    }
    let trailing_slash = decoded.ends_with('/')
        || decoded
            .rsplit('/')
            .next()
            .is_some_and(|segment| segment == "." || segment == "..");
    let mut segments: Vec<&str> = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segments.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    Ok(out)
}

/// Matches a path pattern where `*` matches any characters, including `/`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern = pattern.as_bytes();
    let text = text.as_bytes();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<usize> = None;
    let mut mark = 0;
    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(star_index) = star {
            pi = star_index + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Engagement {
        parse_engagement(text).unwrap_or_else(|err| panic!("parse failed: {err}\n{text}"))
    }

    fn scope(text: &str) -> Scope {
        parse(text).scope
    }

    fn targeted(scope_body: &str) -> Scope {
        scope(&format!("mode = \"blackbox\"\n[scope]\n{scope_body}\n"))
    }

    const FULL: &str = r#"
id = "acme-web"
name = "ACME web app"
mode = "GreyBox"

[scope]
allowed_hosts = ["app.example.com", "*.example.com", "203.0.113.10", "10.0.0.0/8", "2001:db8::/32", "::1"]
allowed_domains = ["example.com"]
excluded_hosts = ["staging.example.com", "*.internal.example.com", "10.0.0.5", "10.9.0.0/16"]
ports = [80, 443, "8000-8100", "9000"]
paths = ["/api/*", "/login"]
methods = ["GET", "POST"]
max_rate = 5.0
max_concurrency = 4
max_time = "1h30m"
"#;

    #[test]
    fn deployed_app_scenario_and_target_urls() {
        let body = |head: &str, extra: &str| {
            format!("{head}[scope]\nallowed_hosts = [\"app.test\"]\n{extra}")
        };
        let parsed = parse_engagement(&body(
            "scenario = \"Deployed-App\"\n",
            "target_urls = [\"https://app.test/login#top\"]\nmax_host_time = \"30m\"\n",
        ))
        .unwrap();
        assert_eq!(parsed.mode, Mode::Blackbox);
        assert_eq!(parsed.scenario, Some(Scenario::DeployedApp));
        assert_eq!(parsed.scope.target_urls, ["https://app.test/login"]);
        assert_eq!(parsed.scope.max_host_time, Some(Duration::from_secs(1800)));
        let summary = parsed.scope.summary_text();
        assert!(summary.contains("max_host_time = 1800s"), "{summary}");
        assert!(summary.contains("target_urls = [https://app.test/login]"), "{summary}");

        let grey = body("scenario = \"deployed-app\"\nmode = \"greybox\"\n", "");
        assert_eq!(parse_engagement(&grey).unwrap().mode, Mode::Greybox);
        let source = "scenario = \"deployed-app\"\nmode = \"source\"\n";
        assert!(parse_engagement(source).unwrap_err().contains("does not run"));
        let offline = "mode = \"source\"\n[scope]\nmax_host_time = 60\n";
        assert!(parse_engagement(offline).unwrap_err().contains("no network scope"));

        for (extra, needle) in [
            ("target_urls = [\"https://other.test/\"]", "not in the engagement scope"),
            ("target_urls = [\"https://app.test:8443/\"]", "port 8443"),
            ("target_urls = [\"ftp://app.test/\"]", "only http and https"),
            ("target_urls = [\"https://u:hunter2@app.test/\"]", "credentials"),
            ("target_urls = [\"https://u:hunter2@app.test:99999/\"]", "invalid port"),
            ("target_urls = [\"ftp://u:hunter2@app.test/\"]", "only http and https"),
            ("target_urls = [\"https://app.test:8443/?token=hunter2\"]", "port 8443"),
            ("max_host_time = \"soon\"", "max_host_time"),
        ] {
            let err = parse_engagement(&body("scenario = \"deployed-app\"\n", extra)).unwrap_err();
            assert!(err.contains(needle), "{extra}: {err}");
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    #[test]
    fn parses_a_full_engagement() {
        let engagement = parse(FULL);
        assert_eq!(engagement.id.as_deref(), Some("acme-web"));
        assert_eq!(engagement.name.as_deref(), Some("ACME web app"));
        assert_eq!(engagement.mode, Mode::Greybox);
        let scope = &engagement.scope;
        assert_eq!(scope.ports, vec![(80, 80), (443, 443), (8000, 8100), (9000, 9000)]);
        assert_eq!(scope.paths, vec!["/api/*", "/login"]);
        assert_eq!(scope.methods, vec!["GET", "POST"]);
        assert_eq!(scope.max_rate, Some(5.0));
        assert_eq!(scope.max_concurrency, Some(4));
        assert_eq!(scope.max_time, Some(Duration::from_secs(5400)));
        assert!(scope.port_allowed(8080));
        assert!(scope.port_allowed(8100));
        assert!(!scope.port_allowed(8101));
        assert!(scope.port_allowed(9000));
    }

    #[test]
    fn defaults_ports_to_http_and_https() {
        let scope = targeted(r#"allowed_hosts = ["app.example.com"]"#);
        assert_eq!(scope.ports, vec![(80, 80), (443, 443)]);
        assert!(scope.paths.is_empty());
        assert!(scope.methods.is_empty());
        assert!(scope.max_rate.is_none());
        assert!(scope.max_concurrency.is_none());
        assert!(scope.max_time.is_none());
        assert!(scope.max_requests.is_none());
        assert!(scope.max_tool_calls.is_none());
        assert!(scope.max_tokens.is_none());
        assert!(scope.max_burst.is_none());
        assert!(scope.jitter_ms.is_none());
        assert!(scope.effective_burst().is_none());
        assert!(scope.port_allowed(80) && scope.port_allowed(443));
        assert!(!scope.port_allowed(8080));
    }

    #[test]
    fn refuse_links_catches_linked_files_and_directories_under_dani() {
        let root = crate::sandbox::test_support::temp_dir("refuse-links");
        let runs = root.join(".dani/cyber/runs");
        fs::create_dir_all(&runs).unwrap();
        assert!(refuse_links(&runs.join("audit.jsonl")).is_ok());
        std::os::unix::fs::symlink("../../../main.rs", runs.join("audit.jsonl")).unwrap();
        assert!(refuse_links(&runs.join("audit.jsonl")).is_err());
        std::os::unix::fs::symlink("runs", root.join(".dani/cyber/linked")).unwrap();
        assert!(refuse_links(&root.join(".dani/cyber/linked/new")).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scenario_selects_the_scope_mode() {
        for text in [
            "scenario = \"source-audit\"\n",
            "scenario = \"Source-Audit\"\nmode = \"source\"\n",
            "mode = \"source\"\n",
        ] {
            let engagement = parse(text);
            assert_eq!(engagement.mode, Mode::Source, "{text}");
            assert_eq!(engagement.scenario, Some(Scenario::SourceAudit), "{text}");
        }
        let targeted = parse("mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\n");
        assert_eq!(targeted.scenario, None);
        for (text, needle) in [
            ("scenario = \"nope\"\n", "unknown scenario"),
            ("scenario = \"source-audit\"\nmode = \"blackbox\"\n", "does not run in this mode"),
            (
                "scenario = \"source-audit\"\n[scope]\nallowed_hosts = [\"a.test\"]\n",
                "no network scope",
            ),
        ] {
            let err = parse_engagement(text).unwrap_err();
            assert!(err.contains(needle), "{text}: {err}");
        }
    }

    #[test]
    fn load_testing_scenario_requires_targeted_mode_and_explicit_approval() {
        // The scenario defaults to blackbox and works in greybox too.
        let engagement = parse(
            "scenario = \"load-testing\"\n[load_testing]\napproved = true\n[scope]\n\
             allowed_hosts = [\"a.test\"]\n",
        );
        assert_eq!(engagement.mode, Mode::Blackbox);
        assert_eq!(engagement.scenario, Some(Scenario::LoadTesting));
        assert!(engagement.load_testing);
        let greybox = parse(
            "mode = \"greybox\"\nscenario = \"load-testing\"\n\
             [load_testing]\napproved = true\n[scope]\nallowed_hosts = [\"a.test\"]\n",
        );
        assert_eq!(greybox.mode, Mode::Greybox);
        assert!(greybox.load_testing);

        // A targeted engagement may approve load testing without the scenario.
        let approved = parse(
            "mode = \"blackbox\"\n[load_testing]\napproved = true\n\
             [scope]\nallowed_hosts = [\"a.test\"]\n",
        );
        assert!(approved.load_testing);
        assert_eq!(approved.scenario, None);
        // The flag defaults off and unknown keys fail closed.
        let off = parse("mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\n");
        assert!(!off.load_testing);
        assert!(parse_engagement(
            "mode = \"blackbox\"\n[load_testing]\nallowed = true\n\
             [scope]\nallowed_hosts = [\"a.test\"]\n"
        )
        .is_err());

        for (text, needle) in [
            (
                "scenario = \"load-testing\"\n[scope]\nallowed_hosts = [\"a.test\"]\n",
                "requires [load_testing] approved = true",
            ),
            (
                "mode = \"source\"\n[load_testing]\napproved = true\n",
                "source mode has no network scope",
            ),
            (
                "scenario = \"load-testing\"\nmode = \"source\"\n",
                "does not run in this mode",
            ),
        ] {
            let err = parse_engagement(text).unwrap_err();
            assert!(err.contains(needle), "{text}: {err}");
        }
    }

    #[test]
    fn source_mode_has_no_network_scope() {
        let engagement = parse("mode = \"Source\"\n");
        assert_eq!(engagement.mode, Mode::Source);
        assert!(engagement.is_source());
        assert!(engagement.scope.allowed_hosts.is_empty());
        assert!(engagement.scope.ports.is_empty());
        parse("mode = \"source\"\n[scope]\n");
        for field in [
            "allowed_hosts = [\"example.com\"]",
            "allowed_domains = [\"example.com\"]",
            "excluded_hosts = [\"example.com\"]",
            "ports = [80]",
            "paths = [\"/\"]",
            "methods = [\"GET\"]",
            "max_rate = 1.0",
            "max_concurrency = 1",
            "max_requests = 10",
            "max_burst = 2",
            "jitter_ms = 10",
        ] {
            let err = parse_engagement(&format!("mode = \"source\"\n[scope]\n{field}\n"))
                .expect_err(field);
            assert!(err.contains("source mode has no network scope"), "{field}: {err}");
        }
        // Operational budgets stay available in source mode.
        let scope = parse(
            "mode = \"source\"\n[scope]\nmax_time = \"30m\"\nmax_tool_calls = 10\n\
             max_tokens = 0\n",
        )
        .scope;
        assert_eq!(scope.max_time, Some(Duration::from_secs(1800)));
        assert_eq!(scope.max_tool_calls, Some(10));
        assert_eq!(scope.max_tokens, Some(0));
        assert!(scope.allowed_hosts.is_empty());
    }

    #[test]
    fn parses_operational_budgets_and_rejects_invalid_values() {
        let scope = targeted(
            r#"
allowed_hosts = ["a.test"]
max_rate = 5
max_burst = 8
jitter_ms = 250
max_requests = 100
max_tool_calls = 0
max_tokens = 500
"#,
        );
        assert_eq!(scope.max_rate, Some(5.0));
        assert_eq!(scope.max_burst, Some(8));
        assert_eq!(scope.effective_burst(), Some(8));
        assert_eq!(scope.jitter_ms, Some(250));
        assert_eq!(scope.max_requests, Some(100));
        assert_eq!(scope.max_tool_calls, Some(0));
        assert_eq!(scope.max_tokens, Some(500));

        // Default burst is ceil(max_rate), at least 1.
        let scope = targeted("allowed_hosts = [\"a.test\"]\nmax_rate = 2.5\n");
        assert_eq!(scope.effective_burst(), Some(3));
        let scope = targeted("allowed_hosts = [\"a.test\"]\nmax_rate = 0.4\n");
        assert_eq!(scope.effective_burst(), Some(1));

        let cases = [
            ("max_requests = -1", "max_requests must be zero or a positive integer"),
            ("max_requests = \"10\"", "max_requests must be an integer"),
            ("max_tool_calls = -2", "max_tool_calls must be zero or a positive integer"),
            ("max_tool_calls = 1.5", "max_tool_calls must be an integer"),
            ("max_tokens = -1", "max_tokens must be zero or a positive integer"),
            ("max_tokens = true", "max_tokens must be an integer"),
            ("max_burst = 0", "max_burst must be an integer of at least 1"),
            ("max_burst = 2", "max_burst requires max_rate"),
            ("jitter_ms = 60001", "jitter_ms must be an integer between 0 and 60000"),
            ("jitter_ms = -1", "jitter_ms must be an integer between 0 and 60000"),
            ("jitter_ms = 5", "jitter_ms requires max_rate"),
        ];
        for (field, expected) in cases {
            let err = parse_engagement(&format!(
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\n{field}\n"
            ))
            .expect_err(field);
            assert!(err.contains(expected), "{field}: expected {expected:?} in {err:?}");
        }
        // max_burst and jitter_ms are accepted alongside max_rate.
        let scope = targeted(
            "allowed_hosts = [\"a.test\"]\nmax_rate = 1.0\nmax_burst = 1\njitter_ms = 0\n",
        );
        assert_eq!(scope.effective_burst(), Some(1));
        assert_eq!(scope.jitter_ms, Some(0));
    }

    #[test]
    fn rejects_invalid_engagement_files() {
        let cases = [
            ("name = \"x\"\n", "mode"),
            ("mode = \"unknown\"\n", "unknown engagement mode"),
            ("mode = \"blackbox\"\n", "at least one allowed host or domain"),
            ("mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\nextra = 1\n", "extra"),
            ("id = \"x\"\nmode = \"source\"\nbogus = true\n", "bogus"),
            ("mode = \"blackbox\"\n[scope]\nports = []\nallowed_hosts = [\"a.test\"]\n", "ports must not be empty"),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\nports = [0]\n",
                "between 1 and 65535",
            ),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\nports = [\"8100-8000\"]\n",
                "backwards",
            ),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\nports = [\"abc\"]\n",
                "valid port",
            ),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\nports = [70000]\n",
                "between 1 and 65535",
            ),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\nmax_rate = 0\n",
                "greater than zero",
            ),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\nmax_concurrency = 0\n",
                "at least 1",
            ),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\nmax_time = \"0s\"\n",
                "greater than zero",
            ),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\nmax_time = \"5x\"\n",
                "unknown unit",
            ),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\npaths = [\"api\"]\n",
                "must start with '/'",
            ),
            (
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"a.test\"]\npaths = [\"/a/../b\"]\n",
                "'..'",
            ),
        ];
        for (text, expected) in cases {
            let err = parse_engagement(text).expect_err(text);
            assert!(err.contains(expected), "{text}: expected {expected:?} in {err:?}");
        }
        let err = parse_engagement(FULL).unwrap().scope;
        assert!(err.paths_restricted() && err.methods_restricted());
    }

    #[test]
    fn rejects_unsafe_or_ambiguous_host_rules() {
        let cases = [
            ("\"*\"", "invalid wildcard"),
            ("\"a.*\"", "invalid wildcard"),
            ("\"*.*\"", "invalid wildcard"),
            ("\"*.a.*\"", "invalid wildcard"),
            ("\"host:443\"", "do not include a port"),
            ("\"ex\u{e4}mple.com\"", "non-ASCII"),
            ("\"ex\u{e4}mple.com\"", "punycode"),
            ("\"_service.example.com\"", "'_'"),
            ("\"-bad.example.com\"", "'-'"),
            ("\"bad-.example.com\"", "'-'"),
            ("\"a..b.com\"", "empty label"),
            ("\"a.com..\"", "empty label"),
            ("\".\"", "empty"),
            ("\"127.1\"", "canonical dotted quad"),
            ("\"2130706433\"", "canonical dotted quad"),
            ("\"10.0.0.5/8\"", "host bits set"),
            ("\"10.0.0.0/33\"", "prefix longer than 32"),
            ("\"2001:db8::/129\"", "prefix longer than 128"),
            ("\"::ffff:10.0.0.0/104\"", "IPv4-mapped"),
            ("\"\"", "must not be empty"),
        ];
        for (entry, expected) in cases {
            let err =
                parse_engagement(&format!("mode = \"blackbox\"\n[scope]\nallowed_hosts = [{entry}]\n"))
                    .expect_err(entry);
            assert!(err.contains(expected), "{entry}: expected {expected:?} in {err:?}");
        }
        for entry in ["\"*.example.com\"", "\"10.0.0.1\"", "\"203.0.113.10\""] {
            let err = parse_engagement(&format!(
                "mode = \"blackbox\"\n[scope]\nallowed_domains = [{entry}]\n"
            ))
            .expect_err(entry);
            assert!(
                err.contains("plain domain names") || err.contains("not a domain name"),
                "{entry}: {err}"
            );
        }
        // Bare IPv6, bracketed IPv6 and CIDRs are accepted.
        let scope = targeted(
            r#"allowed_hosts = ["::1", "[2001:db8::1]", "2001:db8::/32", "0.0.0.0/0", "10.0.0.0/8"]"#,
        );
        assert!(scope.ip_allowed("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn host_matching_table() {
        let scope = targeted(
            r#"
allowed_hosts = ["app.example.com", "*.example.com", "203.0.113.10", "10.0.0.0/8", "2001:db8::/32", "::1"]
allowed_domains = ["acme.test"]
excluded_hosts = ["staging.example.com", "*.internal.example.com", "bad.acme.test", "10.0.0.5", "10.9.0.0/16", "*.sub.acme.test"]
ports = [80, 443, 8000]
"#,
        );
        let allowed = [
            ("app.example.com", 443),
            ("APP.Example.COM", 80),
            ("app.example.com.", 80),
            ("api.example.com", 8000),
            ("deep.api.example.com", 443),
            ("acme.test", 443),
            ("app.acme.test", 443),
            ("203.0.113.10", 80),
            ("10.1.2.3", 80),
            ("2001:db8::1", 443),
            ("[2001:db8::1]", 443),
            ("[::1]", 443),
            ("::1", 443),
        ];
        for (host, port) in allowed {
            assert!(scope.check_host_port(host, port).is_ok(), "{host}:{port} should be allowed");
        }
        let denied = [
            ("example.com", 443),
            ("evilexample.com", 443),
            ("app.example.com.evil.com", 443),
            ("notacme.test", 443),
            ("bad.acme.test", 443),
            ("x.sub.acme.test", 443),
            ("staging.example.com", 443),
            ("STAGING.EXAMPLE.COM.", 443),
            ("a.internal.example.com", 443),
            ("deep.a.internal.example.com", 443),
            ("10.0.0.5", 80),
            ("10.9.1.1", 80),
            ("10.9.0.1", 80),
            ("203.0.113.10", 8001),
            ("10.1.2.3", 22),
            ("2001:db8::1", 22),
            ("203.0.113.11", 80),
            ("", 80),
        ];
        for (host, port) in denied {
            assert!(scope.check_host_port(host, port).is_err(), "{host}:{port} should be denied");
        }
        // `*.example.com` does not cover the apex unless allowed separately.
        let wildcard_only = targeted(r#"allowed_hosts = ["*.example.com"]"#);
        assert!(wildcard_only.check_host_port("example.com", 443).is_err());
        assert!(wildcard_only.check_host_port("a.b.example.com", 443).is_ok());
        // `allowed_domains` covers the apex and subdomains.
        let domain_only = targeted(r#"allowed_domains = ["example.com"]"#);
        assert!(domain_only.check_host_port("example.com", 443).is_ok());
        assert!(domain_only.check_host_port("a.b.example.com", 443).is_ok());
        assert!(domain_only.check_host_port("notexample.com", 443).is_err());
    }

    #[test]
    fn ipv4_mapped_ipv6_is_canonicalized_everywhere() {
        let scope = targeted(r#"allowed_hosts = ["10.0.0.0/8", "203.0.113.5"]"#);
        assert!(scope.check_host_port("::ffff:10.1.2.3", 443).is_ok());
        assert!(scope.check_host_port("[::ffff:203.0.113.5]", 443).is_ok());
        assert!(scope.ip_allowed("::ffff:10.1.2.3".parse().unwrap()));
        assert!(scope.ip_exact_allowed("::ffff:203.0.113.5".parse().unwrap()));
        // Excluded IPs also match through the mapped form.
        let scope = targeted("allowed_hosts = [\"10.0.0.0/8\"]\nexcluded_hosts = [\"10.0.0.5\"]");
        assert!(scope.check_host_port("::ffff:10.0.0.5", 443).is_err());
        assert!(scope.ip_excluded("::ffff:10.0.0.5".parse().unwrap()));
    }

    #[test]
    fn path_matching_table() {
        let scope = targeted("allowed_hosts = [\"a.test\"]\npaths = [\"/api/*\", \"/login\", \"/exact\"]");
        let allowed = [
            "/api/",
            "/api/users",
            "/api/users/1",
            "/login",
            "//login",
            "/api/./users",
            "/api/x/../users",
            "/login?next=/admin",
            "/login#frag",
        ];
        for path in allowed {
            assert!(scope.check_path(path).is_ok(), "{path} should be allowed");
        }
        let denied = [
            "/api",
            "/api/../admin",
            "/api/%2e%2e/admin",
            "/api/%2e%2e/%2e%2e/admin",
            "/api/%2f..%2fadmin",
            "/api/%252e%252e/admin",
            "/admin",
            "/login/",
            "/exact/",
            "/EXACT",
        ];
        for path in denied {
            assert!(scope.check_path(path).is_err(), "{path} should be denied");
        }
        assert_eq!(scope.check_path("/api/%2e%2e/admin").unwrap_err(), "path \"/admin\" is not in the engagement scope");
        assert_eq!(canonical_path("/api/%2fok").unwrap(), "/api/ok");
        assert_eq!(canonical_path("//api//ok/").unwrap(), "/api/ok/");
        assert_eq!(canonical_path("/../../etc/passwd").unwrap(), "/etc/passwd");
        assert_eq!(canonical_path("/api/..").unwrap(), "/");
        assert_eq!(canonical_path("/api/.").unwrap(), "/api/");
        assert_eq!(canonical_path("").unwrap(), "/");
        assert_eq!(canonical_path("/x?y=1").unwrap(), "/x");
    }

    #[test]
    fn path_rejects_dangerous_encodings() {
        let scope = targeted("allowed_hosts = [\"a.test\"]\npaths = [\"/api/*\"]");
        for (path, expected) in [
            ("/api/%00", "control"),
            ("/api/%5c..%5cadmin", "backslash"),
            ("/api/\\..\\admin", "backslash"),
            ("/api/%ff", "UTF-8"),
            ("/api/%252525252e%252525252e/admin", "percent-encoding"),
            ("api/users", "must start with '/'"),
        ] {
            let err = scope.check_path(path).expect_err(path);
            assert!(err.contains(expected), "{path}: expected {expected:?} in {err:?}");
            let _ = canonical_path(path);
        }
        // An empty path pattern list means any path.
        let open = targeted(r#"allowed_hosts = ["a.test"]"#);
        assert_eq!(open.check_path("/anything/at/all").unwrap(), "/anything/at/all");
        // Three layers still canonicalize to /admin and are denied.
        assert!(scope.check_path("/api/%25252e%25252e/admin").is_err());
        assert_eq!(canonical_path("/api/%25252e%25252e/ok").unwrap(), "/ok");
    }

    #[test]
    fn method_matching_and_validation() {
        let scope = targeted("allowed_hosts = [\"a.test\"]\nmethods = [\"get\", \" Post \"]");
        assert_eq!(scope.check_method("GET").unwrap(), "GET");
        assert_eq!(scope.check_method("post").unwrap(), "POST");
        assert!(scope.check_method("DELETE").unwrap_err().contains("not allowed"));
        assert!(scope.check_method("GE T").is_err());
        let open = targeted(r#"allowed_hosts = ["a.test"]"#);
        assert_eq!(open.check_method("delete").unwrap(), "DELETE");
        assert!(open.check_method("").is_err());
    }

    #[test]
    fn check_request_combines_host_port_path_and_method() {
        let scope = targeted(
            r#"allowed_hosts = ["a.test"]
ports = [8443]
paths = ["/api/*"]
methods = ["POST"]"#,
        );
        assert!(scope.check_request("A.TEST.", 8443, "/api/%2e%2e/api/x?q=1", "post").is_ok());
        assert!(scope.check_request("a.test", 443, "/api/x", "POST").is_err());
        assert!(scope.check_request("a.test", 8443, "/admin", "POST").is_err());
        assert!(scope.check_request("a.test", 8443, "/api/x", "GET").is_err());
        assert!(scope.check_request("b.test", 8443, "/api/x", "POST").is_err());
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_duration("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_duration("2d").unwrap(), Duration::from_secs(172_800));
        assert_eq!(parse_duration("1h30m15s").unwrap(), Duration::from_secs(5415));
        assert_eq!(parse_duration("1").unwrap(), Duration::from_secs(1));
        for bad in ["", "0", "0s", "-1s", "1h 30m", "h", "1x", "1h30"] {
            assert!(parse_duration(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn wildcard_glob_matches_paths() {
        assert!(glob_match("/api/*", "/api/"));
        assert!(glob_match("/api/*", "/api/a/b/c"));
        assert!(!glob_match("/api/*", "/api"));
        assert!(glob_match("*", "/anything"));
        assert!(glob_match("/a*b*c", "/abc"));
        assert!(glob_match("/a*b*c", "/axxbyyc"));
        assert!(!glob_match("/a*b*c", "/axxbyy"));
        assert!(glob_match("/login", "/login"));
        assert!(!glob_match("/login", "/login/"));
    }

    #[test]
    fn trusted_engagements_live_in_state_and_ignore_project_files() {
        let root = std::env::temp_dir().join(format!("dani-scope-trust-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let project = root.join("project");
        let state = root.join("state");
        let cyber = project.join(".dani").join("cyber");
        let template = cyber.join("acme").join("engagement.toml");
        fs::create_dir_all(template.parent().unwrap()).unwrap();
        fs::write(
            &template,
            "id = \"acme\"\nmode = \"blackbox\"\n[scope]\nallowed_hosts = [\"app.acme.test\"]\n",
        )
        .unwrap();

        // Project-local files are never authoritative.
        assert!(Engagement::load_trusted_in(&state, &project).unwrap().is_none());
        assert!(project_template_path(&project).unwrap().unwrap().ends_with("acme/engagement.toml"));
        let expected = trusted_engagement_path_in(&state, &project);
        assert!(expected.starts_with(state.join("engagements")), "{}", expected.display());
        assert!(project_engagement_id(&project).starts_with("project-"));

        // Explicit import installs it host-side with private permissions.
        let imported = import_engagement_in(&state, &project, None).unwrap();
        assert_eq!(imported.path, expected);
        assert_eq!(imported.engagement.mode, Mode::Blackbox);
        assert!(expected.is_file());
        let mode = fs::metadata(&expected).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "trusted file mode {mode:o}");
        let loaded = Engagement::load_trusted_in(&state, &project).unwrap().expect("trusted");
        assert_eq!(loaded.id.as_deref(), Some("acme"));
        assert!(loaded.scope.check_host_port("app.acme.test", 443).is_ok());

        // Changing the project-local template after import has no effect on
        // the trusted engagement.
        fs::write(&template, "mode = \"source\"\n").unwrap();
        let loaded = Engagement::load_trusted_in(&state, &project).unwrap().expect("trusted");
        assert_eq!(loaded.mode, Mode::Blackbox);
        assert!(loaded.scope.check_host_port("app.acme.test", 443).is_ok());

        // An explicit --template import replaces the trusted engagement.
        let explicit = root.join("explicit.toml");
        fs::write(&explicit, "mode = \"source\"\n").unwrap();
        let imported = import_engagement_in(&state, &project, Some(&explicit)).unwrap();
        assert_eq!(imported.engagement.mode, Mode::Source);
        assert_eq!(Engagement::load_trusted_in(&state, &project).unwrap().unwrap().mode, Mode::Source);

        // Invalid templates fail and leave the previous trusted file alone.
        fs::write(&explicit, "mode = \"nope\"\n").unwrap();
        let err = import_engagement_in(&state, &project, Some(&explicit)).unwrap_err();
        assert!(err.contains("invalid engagement template"), "{err}");
        assert_eq!(Engagement::load_trusted_in(&state, &project).unwrap().unwrap().mode, Mode::Source);

        // Missing and ambiguous project-local templates are reported.
        let fresh = root.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        let err = import_engagement_in(&state, &fresh, None).unwrap_err();
        assert!(err.contains("no project-local engagement template"), "{err}");
        let ambiguous = fresh.join(".dani").join("cyber");
        fs::create_dir_all(ambiguous.join("a")).unwrap();
        fs::create_dir_all(ambiguous.join("b")).unwrap();
        fs::write(ambiguous.join("a").join("engagement.toml"), "mode = \"source\"\n").unwrap();
        fs::write(ambiguous.join("b").join("engagement.toml"), "mode = \"source\"\n").unwrap();
        let err = project_template_path(&fresh).unwrap_err();
        assert!(err.contains("multiple project-local engagement templates"), "{err}");
        // A root template takes precedence over subdirectories.
        fs::write(ambiguous.join("engagement.toml"), "mode = \"source\"\n").unwrap();
        assert_eq!(project_template_path(&fresh).unwrap().unwrap(), ambiguous.join("engagement.toml"));

        // A broken trusted file fails closed.
        fs::write(&expected, "mode = \"nope\"\n").unwrap();
        let err = Engagement::load_trusted_in(&state, &project).unwrap_err();
        assert!(err.contains("invalid engagement file"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn engagement_working_marker_is_not_a_template_candidate() {
        let root = std::env::temp_dir().join(format!("dani-scope-marker-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let project = root.join("project");
        let state = root.join("state");
        fs::create_dir_all(&project).unwrap();

        // Opening engagement state writes the comment-only marker. It must
        // not hide a missing template behind a parse error.
        crate::engagement::Store::open(&project).unwrap();
        let marker = crate::engagement::engagement_dir(&project).join("engagement.toml");
        assert!(marker.is_file());
        assert!(crate::engagement::is_marker_placeholder(&marker));
        assert_eq!(project_template_path(&project).unwrap(), None);
        let err = import_engagement_in(&state, &project, None).unwrap_err();
        assert!(err.contains("no project-local engagement template"), "{err}");

        // An existing template under another id stays the single candidate
        // and imports without ambiguity.
        let acme = project.join(".dani").join("cyber").join("acme").join("engagement.toml");
        fs::create_dir_all(acme.parent().unwrap()).unwrap();
        fs::write(&acme, "id = \"acme\"\nmode = \"blackbox\"\n[scope]\nallowed_hosts = [\"app.acme.test\"]\n").unwrap();
        assert_eq!(project_template_path(&project).unwrap().unwrap(), acme);
        let imported = import_engagement_in(&state, &project, None).unwrap();
        assert_eq!(imported.engagement.mode, Mode::Blackbox);
        assert_eq!(imported.engagement.id.as_deref(), Some("acme"));

        // A real template at the engagement-id path is found while the marker
        // lives elsewhere, and editing the marker itself makes it a template.
        fs::remove_file(&acme).unwrap();
        fs::write(&marker, "mode = \"source\"\n").unwrap();
        assert!(!crate::engagement::is_marker_placeholder(&marker));
        assert_eq!(project_template_path(&project).unwrap().unwrap(), marker);
        let imported = import_engagement_in(&state, &project, None).unwrap();
        assert_eq!(imported.engagement.mode, Mode::Source);

        // The marker under another id alongside a real template is ignored.
        let other = project.join(".dani").join("cyber").join("other").join("engagement.toml");
        fs::create_dir_all(other.parent().unwrap()).unwrap();
        fs::write(&other, crate::engagement::MARKER_TEXT).unwrap();
        assert_eq!(project_template_path(&project).unwrap().unwrap(), marker);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn protects_trusted_state_and_import_templates_against_aliases() {
        let root = std::env::temp_dir().join(format!("dani-scope-protect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let project = root.join("project");
        let state = root.join("state");
        let cyber = project.join(".dani").join("cyber");
        fs::create_dir_all(cyber.join("acme")).unwrap();
        let trusted = trusted_engagement_path_in(&state, &project);
        fs::create_dir_all(trusted.parent().unwrap()).unwrap();
        fs::write(&trusted, "mode = \"source\"\n").unwrap();
        fs::write(cyber.join("engagement.toml"), "mode = \"source\"\n").unwrap();
        fs::write(cyber.join("acme").join("engagement.toml"), "mode = \"source\"\n").unwrap();
        fs::write(cyber.join("acme").join("notes.md"), "findings").unwrap();

        // Trusted state tree: direct, absolute, traversal and the root itself.
        assert!(is_protected_control_path(&state, &project, &state));
        assert!(is_protected_control_path(&state, &project, &trusted));
        assert!(is_protected_control_path(
            &state,
            &project,
            &trusted.parent().unwrap().join("engagement.toml")
        ));
        let relative_traversal = format!(
            "../state/engagements/{}/engagement.toml",
            project_engagement_id(&project)
        );
        assert!(is_protected_control_path(
            &state,
            &project,
            Path::new(&relative_traversal)
        ));

        // Symlink aliases to the trusted file and directory are rejected.
        std::os::unix::fs::symlink(&trusted, project.join("alias.toml")).unwrap();
        assert!(is_protected_control_path(&state, &project, Path::new("alias.toml")));
        std::os::unix::fs::symlink(&state, project.join("state-link")).unwrap();
        assert!(is_protected_control_path(
            &state,
            &project,
            Path::new("state-link/engagements")
        ));
        let chain = project.join("chain.toml");
        std::os::unix::fs::symlink("alias.toml", &chain).unwrap();
        assert!(is_protected_control_path(&state, &project, Path::new("chain.toml")));

        // Import templates are protected too, directly and through symlinks.
        assert!(is_protected_control_path(
            &state,
            &project,
            Path::new(".dani/cyber/engagement.toml")
        ));
        assert!(is_protected_control_path(
            &state,
            &project,
            Path::new(".dani/cyber/acme/engagement.toml")
        ));
        std::os::unix::fs::symlink(
            ".dani/cyber/engagement.toml",
            project.join("template-alias.toml"),
        )
        .unwrap();
        assert!(is_protected_control_path(
            &state,
            &project,
            Path::new("template-alias.toml")
        ));

        // Working state under .dani/cyber and ordinary project files are not
        // control files: findings, coverage and evidence are writable data.
        assert!(!is_protected_control_path(&state, &project, Path::new("src/main.rs")));
        assert!(!is_protected_control_path(&state, &project, Path::new(".dani/cyber/findings.jsonl")));
        assert!(!is_protected_control_path(&state, &project, Path::new(".dani/cyber/acme/notes.md")));
        assert!(!is_protected_control_path(&state, &project, Path::new(".dani/cyber/acme/evidence/x.txt")));
        assert!(!is_protected_control_path(&state, &project, Path::new(".dani/agents/auditor.md")));
        // The suppression registry is operator-only and never model-writable.
        assert!(is_protected_control_path(
            &state,
            &project,
            Path::new(".dani/cyber/suppressions.jsonl")
        ));
        assert!(is_protected_control_path(
            &state,
            &project,
            Path::new(".dani/cyber/acme/suppressions.jsonl")
        ));
        assert!(is_protected_control_path(
            &state,
            &project,
            &project.join(".dani/cyber/acme/suppressions.jsonl")
        ));
        std::os::unix::fs::symlink(
            project.join(".dani/cyber/acme/suppressions.jsonl"),
            project.join("registry-alias.txt"),
        )
        .unwrap();
        assert!(is_protected_control_path(&state, &project, Path::new("registry-alias.txt")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn normalize_host_rejects_ports_and_garbage() {
        assert!(normalize_host("app.example.com:443").is_err());
        assert!(normalize_host("example.com..").is_err());
        assert!(normalize_host("exa mple.com").is_err());
        assert!(normalize_host("[::1").is_err());
        assert!(normalize_host("[not:an:ip]").is_err());
        assert_eq!(normalize_host("App.Example.Com.").unwrap(), NormalizedHost::Name("app.example.com".into()));
        assert_eq!(normalize_host("[2001:DB8::1]").unwrap(), NormalizedHost::Ip("2001:db8::1".parse().unwrap()));
        assert_eq!(normalize_host("::ffff:127.0.0.1").unwrap(), NormalizedHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn approval_rules_parse_in_targeted_and_source_engagement() {
        let engagement = parse(
            "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"app.example.com\"]\n[approval]\nallow = [\"nmap -sV\", \"echo \\\"hi there\\\"\"]\nconfirm = [\"cat\"]\n",
        );
        assert_eq!(
            engagement.approval.allow,
            vec![
                vec!["nmap".to_string(), "-sV".to_string()],
                vec!["echo".to_string(), "hi there".to_string()],
            ]
        );
        assert_eq!(engagement.approval.confirm, vec![vec!["cat".to_string()]]);

        let source = parse("mode = \"source\"\n[approval]\nallow = [\"grep -R\"]\n");
        assert_eq!(
            source.approval.allow,
            vec![vec!["grep".to_string(), "-R".to_string()]]
        );
        let no_rules = parse("mode = \"source\"\n");
        assert!(no_rules.approval.allow.is_empty());
        assert!(no_rules.approval.confirm.is_empty());

        for bad in [
            "nmap -sV; curl x",
            "nmap | sh",
            "FOO=1 nmap",
            "nmap $X",
            "nmap > out",
            "nmap |",
        ] {
            let text = format!("mode = \"source\"\n[approval]\nallow = [{:?}]\n", bad);
            let err = parse_engagement(&text).unwrap_err();
            assert!(err.contains("approval") && err.contains("allow"), "{bad}: {err}");
        }
        let unknown = parse_engagement(
            "mode = \"source\"\n[approval]\nallow = [\"cat\"]\nextra = true\n",
        )
        .unwrap_err();
        assert!(unknown.contains("extra"), "{unknown}");
    }

    #[test]
    fn summary_text_is_deterministic_and_bounded() {
        let mut scope = Scope::default();
        for index in 0..20 {
            scope.allowed_hosts.push(HostRule::Exact(format!("host{index}.example")));
        }
        scope.allowed_domains = vec!["example.com".into()];
        scope.excluded_hosts = vec![HostRule::Wildcard("internal.example".into())];
        scope.ports = vec![(80, 80), (443, 443), (8000, 8100)];
        scope.paths = vec!["/api/*".into()];
        scope.methods = vec!["GET".into(), "POST".into()];
        scope.max_rate = Some(5.0);
        scope.max_concurrency = Some(4);
        scope.max_time = Some(Duration::from_secs(5400));
        scope.max_requests = Some(100);
        scope.max_tool_calls = Some(20);
        scope.max_tokens = Some(5000);
        let text = scope.summary_text();
        assert_eq!(text, scope.summary_text());
        for needle in [
            "allowed_hosts = [host0.example, host1.example",
            "+4 more]",
            "allowed_domains = [example.com]",
            "excluded_hosts = [*.internal.example]",
            "ports = [80, 443, 8000-8100]",
            "paths = [/api/*]",
            "methods = [GET, POST]",
            "max_rate = 5/s",
            "max_concurrency = 4",
            "max_time = 5400s",
            "max_requests = 100",
            "max_tool_calls = 20",
            "max_tokens = 5000",
        ] {
            assert!(text.contains(needle), "summary lacks {needle:?}: {text}");
        }
        assert!(text.len() < 1000, "{}", text.len());
        assert_eq!(Scope::default().summary_text(), "no scope restrictions");
        assert_eq!(HostRule::Ip("203.0.113.10".parse().unwrap()).display(), "203.0.113.10");
        assert_eq!(
            HostRule::Cidr { network: "2001:db8::".parse().unwrap(), prefix: 32 }.display(),
            "2001:db8::/32"
        );
    }
}
