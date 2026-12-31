use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::catalog::{self, ModelInfo, ProviderId};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub theme: Option<String>,
    /// Folder for the git worktrees of agents; `~/dev/worktrees` by default.
    pub worktrees: Option<String>,
    /// One Claude Code-style interface and one model list for every provider.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unified_providers: bool,
    /// Defaults for background tasks, edited in `/settings`.
    #[serde(skip_serializing_if = "TaskSettings::is_empty")]
    pub tasks: TaskSettings,
    /// Container runtime and image for cyber commands.
    #[serde(skip_serializing_if = "SandboxSettings::is_empty")]
    pub sandbox: SandboxSettings,
    /// Shell approval rules for cyber profiles: exact argv prefixes.
    #[serde(skip_serializing_if = "ApprovalSettings::is_empty")]
    pub approval: ApprovalSettings,
    /// Preferences of the deterministic security rules.
    #[serde(skip_serializing_if = "RuleSettings::is_empty")]
    pub rules: RuleSettings,
    /// Privacy egress filter applied to content sent to a model provider.
    #[serde(skip_serializing_if = "EgressSettings::is_empty")]
    pub egress: EgressSettings,
    /// Layer switches, review caps and model fallback (T20).
    #[serde(skip_serializing_if = "LayerSettings::is_empty")]
    pub layers: LayerSettings,
    /// Advisory security guardrails for coding chats (T23); the table's
    /// presence opts in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guardrails: Option<GuardrailSettings>,
}

/// The `[egress]` table: content filtering before source or target content is
/// sent to a model provider. The trusted engagement and project overrides are
/// resolved by `egress::Settings::load`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EgressSettings {
    pub enabled: Option<bool>,
    /// Send explicitly requested excluded files raw, only warning first.
    pub raw_opt_in: Option<bool>,
    pub max_file_bytes: Option<usize>,
    pub max_call_bytes: Option<usize>,
    /// Extra path prefixes or suffixes never sent to a model.
    pub extra_exclude: Vec<String>,
}

impl EgressSettings {
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.raw_opt_in.is_none()
            && self.max_file_bytes.is_none()
            && self.max_call_bytes.is_none()
            && self.extra_exclude.is_empty()
    }
}

/// The `[layers]` table: independent switches for each review layer, the
/// per-hour review cap (counted in reviews, not tokens), deterministic-only
/// mode and the optional fallback model for failed reviewer/worker steps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LayerSettings {
    pub pattern_rules: Option<bool>,
    pub llm_diff_review: Option<bool>,
    pub commit_review: Option<bool>,
    pub push_review: Option<bool>,
    pub cyber_reviews: Option<bool>,
    pub cyber_workers: Option<bool>,
    /// A second independent pass per cyber worker shard (default off).
    pub cyber_dual_run: Option<bool>,
    /// One more worker looking for classes not yet found (default off).
    pub cyber_second_look: Option<bool>,
    pub deterministic_only: Option<bool>,
    /// Reviews per rolling hour; `<= 0` disables the layer and a non-numeric
    /// value is ignored (the default `20` applies).
    #[serde(default, deserialize_with = "lenient::opt_i64")]
    pub max_reviews_per_hour: Option<i64>,
    /// `<provider>/<id>` to try on reviewer/worker failure, or `none` to
    /// disable fallback. Unset uses the built-in chain.
    pub fallback_model: Option<String>,
}

impl LayerSettings {
    pub fn is_empty(&self) -> bool {
        self.pattern_rules.is_none()
            && self.llm_diff_review.is_none()
            && self.commit_review.is_none()
            && self.push_review.is_none()
            && self.cyber_reviews.is_none()
            && self.cyber_workers.is_none()
            && self.cyber_dual_run.is_none()
            && self.cyber_second_look.is_none()
            && self.deterministic_only.is_none()
            && self.max_reviews_per_hour.is_none()
            && self.fallback_model.is_none()
    }
}

/// The `[guardrails]` table, also read from `.dani/guardrails.toml`. Once
/// opted in, `pattern_warnings` and `commit_secret_scan` default on and the
/// model reviews, `diff_review` and `push_review`, default off.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardrailSettings {
    pub enabled: Option<bool>,
    pub pattern_warnings: Option<bool>,
    pub diff_review: Option<bool>,
    pub commit_secret_scan: Option<bool>,
    pub push_review: Option<bool>,
    /// `<provider>/<id>` of the reviewing model; the chat's by default.
    pub model: Option<String>,
    /// Never above `[layers] max_reviews_per_hour`; `<= 0` disables reviews.
    pub max_reviews_per_hour: Option<i64>,
    /// Tool calls one review may make (default 30).
    pub max_tool_calls: Option<u32>,
    /// Bytes of diff sent to the model (default 131072).
    pub max_diff_bytes: Option<usize>,
    /// Seconds one model may take (default 300).
    pub max_review_secs: Option<u64>,
    /// Path prefixes or suffixes left out of every check.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
}

/// Deserializers that ignore a value of the wrong shape or a non-numeric
/// string instead of rejecting the whole config file.
mod lenient {
    use serde::{Deserialize, Deserializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Int(i64),
        Float(f64),
        Text(String),
        Bool(bool),
    }

    pub fn opt_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(match Option::<Raw>::deserialize(deserializer)? {
            Some(Raw::Int(value)) => Some(value),
            Some(Raw::Float(value)) if value.fract() == 0.0 => {
                (value >= i64::MIN as f64 && value <= i64::MAX as f64).then_some(value as i64)
            }
            Some(Raw::Text(text)) => text.trim().parse::<i64>().ok(),
            Some(Raw::Float(_)) | None => None,
            Some(Raw::Bool(value)) => {
                let _ = value;
                None
            }
        })
    }
}

/// The `[rules]` table. `policy_severity` is the severity of preference rules
/// (TLS 1.3, key sizes, post-quantum): `info` by default, or `off`.
/// `annotation_markers` configures inline source annotation syntax (T22):
/// entries like `"audit-ok=rule"` (needs a rule id) or `"cyber-safe=line"`
/// (any rule on the line); an empty list keeps the defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSettings {
    pub policy_severity: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub annotation_markers: Vec<String>,
}

impl RuleSettings {
    pub fn is_empty(&self) -> bool {
        self.policy_severity.is_none() && self.annotation_markers.is_empty()
    }
}

/// The `[approval]` table: `allow` and `confirm` lists of exact argv prefixes
/// (for example `"nmap -sV"`). Rules are validated when a cyber command is
/// evaluated; an invalid rule makes cyber commands fail closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApprovalSettings {
    pub allow: Vec<String>,
    pub confirm: Vec<String>,
}

impl ApprovalSettings {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.confirm.is_empty()
    }
}

/// The `[sandbox]` table: `runtime` is `auto` (Podman then Docker), `podman`,
/// `docker` or `host` (explicit consent to run without a container).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxSettings {
    pub runtime: Option<String>,
    pub image: Option<String>,
}

impl SandboxSettings {
    pub fn is_empty(&self) -> bool {
        self.runtime.is_none() && self.image.is_none()
    }
}

/// The settings of the tasks board. Models are stored as `<provider>/<id>` so
/// that they mean the same whichever provider the main chat uses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaskSettings {
    pub default_general: Option<String>,
    pub default_coder: Option<String>,
    pub default_reviewer: Option<String>,
    pub auto_squash_merge: bool,
    pub auto_clean_worktree: bool,
}

impl TaskSettings {
    pub fn is_empty(&self) -> bool {
        self.default_general.is_none()
            && self.default_coder.is_none()
            && self.default_reviewer.is_none()
            && !self.auto_squash_merge
            && !self.auto_clean_worktree
    }

    /// The model configured for an agent role, as it was written.
    pub fn role_default(&self, role: &str) -> Option<&str> {
        let value = match role {
            "general" => self.default_general.as_deref(),
            "coder" => self.default_coder.as_deref(),
            "reviewer" => self.default_reviewer.as_deref(),
            _ => None,
        }?;
        let value = value.trim();
        (!value.is_empty()).then_some(value)
    }

    /// How a model is stored in `config.toml`.
    pub fn model_key(model: &ModelInfo) -> String {
        format!("{}/{}", model.provider.slug(), model.id)
    }

    /// The model a stored value names, or None when it is missing or unknown.
    pub fn parse_model(stored: &str) -> Option<&'static ModelInfo> {
        let stored = stored.trim();
        if let Some((provider, id)) = stored.split_once('/') {
            let provider = ProviderId::from_slug(provider.trim())?;
            return catalog::find_model(provider, id.trim());
        }
        // Hand-edited bare ids are accepted when they name exactly one model.
        let mut matching = catalog::models_matching(stored);
        let first = matching.next()?;
        matching.next().is_none().then_some(first)
    }

    /// The model a role should use, falling back to None for a missing or
    /// invalid entry so callers keep their own default.
    pub fn resolve_role_model(&self, role: &str) -> Option<&'static ModelInfo> {
        Self::parse_model(self.role_default(role)?)
    }
}

impl Config {
    pub fn worktree_home(&self) -> PathBuf {
        let folder = self.worktrees.as_deref().unwrap_or("~/dev/worktrees");
        match (folder.strip_prefix("~/"), std::env::var_os("HOME")) {
            (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
            _ => PathBuf::from(folder),
        }
    }
}

pub fn config_path() -> Option<PathBuf> {
    Some(config_dir()?.join("config.toml"))
}

pub fn credentials_path() -> Option<PathBuf> {
    Some(config_dir()?.join("credentials.toml"))
}

#[cfg(not(test))]
pub fn config_dir() -> Option<PathBuf> {
    user_config_dir()
}

/// Tests never see the user's files: each test thread gets an empty directory
/// of its own, so tests do not see each other's either.
#[cfg(test)]
pub fn config_dir() -> Option<PathBuf> {
    thread_local! {
        static DIR: PathBuf = {
            let name = format!(
                "dani-test-config-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            );
            let dir = std::env::temp_dir().join(name);
            // Left over from an earlier process with the same id.
            let _ = fs::remove_dir_all(&dir);
            dir
        };
    }
    Some(DIR.with(PathBuf::clone))
}

pub(crate) fn user_config_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;

    Some(base.join("dani"))
}

pub fn load() -> Config {
    let Some(path) = config_path() else {
        return Config::default();
    };

    fs::read_to_string(path)
        .ok()
        .and_then(|text| toml::from_str(&text).ok())
        .unwrap_or_default()
}

/// The `[tasks]` table of a config file. Unlike `load`, a file that cannot be
/// read or parsed is an error, so the caller can keep what it had.
pub fn load_tasks(path: &Path) -> io::Result<TaskSettings> {
    let text = fs::read_to_string(path)?;
    // The parser's message quotes the file, so it is not passed on.
    toml::from_str::<Config>(&text).map(|config| config.tasks).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "config.toml is not a valid config")
    })
}

/// Replaces a config file in one step, so that a running task runner never reads
/// half of it. Keeps its permissions, and a symlink stays one.
fn replace_file(path: &Path, text: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let temp = target.with_extension(format!("toml.{}.tmp", std::process::id()));
    let written = fs::write(&temp, text)
        .and_then(|()| match fs::metadata(&target) {
            Ok(meta) => fs::set_permissions(&temp, meta.permissions()),
            Err(_) => Ok(()),
        })
        .and_then(|()| fs::rename(&temp, &target));
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

pub fn save(config: &Config) -> io::Result<()> {
    let Some(path) = config_path() else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "could not resolve a config directory",
        ));
    };

    let text = toml::to_string_pretty(config)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    replace_file(&path, &text)
}

/// Writes the `[tasks]` table of a config file, keeping every other field and
/// table, including ones edited by hand. An invalid file is left alone.
pub fn save_tasks(path: &Path, tasks: &TaskSettings) -> io::Result<()> {
    let mut table = read_table(path)?;

    if tasks.is_empty() {
        table.remove("tasks");
    } else {
        let mut section = toml::Table::new();
        for (key, value) in [
            ("default_general", &tasks.default_general),
            ("default_coder", &tasks.default_coder),
            ("default_reviewer", &tasks.default_reviewer),
        ] {
            if let Some(value) = value {
                section.insert(key.into(), value.clone().into());
            }
        }
        section.insert("auto_squash_merge".into(), tasks.auto_squash_merge.into());
        section.insert("auto_clean_worktree".into(), tasks.auto_clean_worktree.into());
        table.insert("tasks".into(), toml::Value::Table(section));
    }

    write_table(path, &table)
}

/// Writes `unified_providers`, keeping the rest of the file like `save_tasks`.
pub fn save_unified_providers(path: &Path, on: bool) -> io::Result<()> {
    let mut table = read_table(path)?;
    if on {
        table.insert("unified_providers".into(), true.into());
    } else {
        table.remove("unified_providers");
    }
    write_table(path, &table)
}

fn invalid_config() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "config.toml is not valid TOML")
}

fn read_table(path: &Path) -> io::Result<toml::Table> {
    match fs::read_to_string(path) {
        Ok(text) if !text.trim().is_empty() => text.parse().map_err(|_| invalid_config()),
        Ok(_) => Ok(toml::Table::new()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(toml::Table::new()),
        Err(err) => Err(err),
    }
}

fn write_table(path: &Path, table: &toml::Table) -> io::Result<()> {
    let text = toml::to_string_pretty(table).map_err(|_| invalid_config())?;
    replace_file(path, &text)
}

const CREDENTIALS_HEADER: &str = "# dani credentials. Written by /settings; safe to edit by hand.\n\
# OPENROUTER_API_KEY in the environment overrides [openrouter].api_key.\n";

/// Creates an empty credentials file at startup. Failures are ignored, so a
/// read-only home never stops dani.
pub fn ensure_credentials_file() {
    if let Some(path) = credentials_path() {
        let _ = create_credentials(&path);
    }
}

/// Writes the template, owner-only, unless the file already exists.
fn create_credentials(path: &Path) -> io::Result<()> {
    write_new(path, &format!("{CREDENTIALS_HEADER}\n[openrouter]\napi_key = \"\"\n"))
}

fn write_new(path: &Path, text: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(text.as_bytes())
}

/// The key saved in the credentials file; a missing, malformed or empty one
/// counts as unset.
pub fn load_openrouter_key(path: &Path) -> Option<String> {
    let table: toml::Table = fs::read_to_string(path).ok()?.parse().ok()?;
    let key = table.get("openrouter")?.get("api_key")?.as_str()?.trim();
    (!key.is_empty()).then(|| key.to_string())
}

/// Sets `[openrouter].api_key`, keeping the other sections. A file that does
/// not parse is left alone. Errors never quote the file, which holds secrets.
pub fn save_openrouter_key(path: &Path, key: &str) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "credentials.toml is not valid TOML");
    let mut table: toml::Table = match fs::read_to_string(path) {
        Ok(text) => text.parse().map_err(|_| invalid())?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => toml::Table::new(),
        Err(err) => return Err(err),
    };
    table
        .entry("openrouter")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .ok_or_else(invalid)?
        .insert("api_key".into(), key.trim().into());
    let body = toml::to_string(&table).map_err(|_| invalid())?;

    // Replace the file in one step through an owner-only temporary, following
    // a symlink so that it stays one.
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let temp = target.with_extension(format!("toml.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temp);
    let written = write_new(&temp, &format!("{CREDENTIALS_HEADER}\n{body}"))
        .and_then(|()| fs::rename(&temp, &target));
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dani-cred-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir.join("dani").join("credentials.toml")
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn tests_never_resolve_the_users_config_directory() {
        let home = std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config/dani"));
        let real: Vec<PathBuf> = user_config_dir().into_iter().chain(home).collect();
        for path in [config_dir(), config_path(), credentials_path()] {
            let path = path.unwrap();
            assert!(path.starts_with(std::env::temp_dir()), "{path:?}");
            assert!(real.iter().all(|real| !path.starts_with(real)), "{path:?}");
        }
        let other = std::thread::spawn(config_dir).join().unwrap();
        assert_ne!(other, config_dir());
    }

    #[test]
    fn unified_providers_defaults_off_and_saves_without_touching_the_rest() {
        let path = temp("unified").with_file_name("config.toml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "theme = \"dark\"\n[sandbox]\nruntime = \"podman\"\n").unwrap();
        let load = || toml::from_str::<Config>(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(!load().unified_providers);
        save_unified_providers(&path, true).unwrap();
        let config = load();
        assert!(config.unified_providers);
        assert_eq!(config.theme.as_deref(), Some("dark"));
        assert_eq!(config.sandbox.runtime.as_deref(), Some("podman"));
        save_unified_providers(&path, false).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("unified"));
    }

    #[test]
    fn saving_tasks_keeps_a_symlinked_config_and_its_mode() {
        let real = temp("replace").with_file_name("real.toml");
        let link = real.with_file_name("config.toml");
        fs::create_dir_all(real.parent().unwrap()).unwrap();
        fs::write(&real, "theme = \"dark\"\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let tasks = TaskSettings { auto_squash_merge: true, ..TaskSettings::default() };
        save_tasks(&link, &tasks).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(mode(&real), 0o640);
        assert_eq!(load_tasks(&link).unwrap(), tasks);
        assert_eq!(fs::read_dir(real.parent().unwrap()).unwrap().count(), 2);
    }

    #[test]
    fn ensure_creates_an_empty_private_file_and_never_overwrites_it() {
        let path = temp("ensure");
        create_credentials(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(CREDENTIALS_HEADER));
        assert!(text.contains("api_key = \"\""));
        assert_eq!(mode(&path), 0o600);
        assert_eq!(load_openrouter_key(&path), None);

        save_openrouter_key(&path, "sk-or-v1-test").unwrap();
        assert!(create_credentials(&path).is_err());
        assert_eq!(load_openrouter_key(&path).as_deref(), Some("sk-or-v1-test"));
    }

    #[test]
    fn missing_and_malformed_files_hold_no_key_and_are_not_clobbered() {
        let path = temp("malformed");
        assert_eq!(load_openrouter_key(&path), None);
        for text in ["", "[openrouter", "openrouter = 1"] {
            write_new(&path, text).unwrap();
            assert_eq!(load_openrouter_key(&path), None);
            fs::remove_file(&path).unwrap();
        }
        write_new(&path, "[openrouter]\napi_key = \"sk-or-v1-test").unwrap();
        let err = save_openrouter_key(&path, "sk-or-v1-testnew").unwrap_err();
        assert!(!err.to_string().contains("sk-or"));
        assert!(fs::read_to_string(&path).unwrap().ends_with("sk-or-v1-test"));
    }

    #[test]
    fn save_keeps_other_sections_and_the_header_and_tightens_the_mode() {
        let path = temp("save");
        write_new(&path, "[other]\ntoken = \"keep\"\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        save_openrouter_key(&path, " sk-or-v1-test ").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(CREDENTIALS_HEADER));
        assert!(text.contains("[other]\ntoken = \"keep\""));
        assert_eq!(load_openrouter_key(&path).as_deref(), Some("sk-or-v1-test"));
        assert_eq!(mode(&path), 0o600);
    }

    fn config_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dani-config-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir.join("config.toml")
    }

    #[test]
    fn task_settings_round_trip_and_old_files_still_load() {
        let tasks = TaskSettings {
            default_general: Some("claude/claude-opus-5-6".into()),
            default_coder: Some("antigravity/gemini-helium".into()),
            default_reviewer: None,
            auto_squash_merge: true,
            auto_clean_worktree: false,
        };
        let config = Config {
            unified_providers: false,
            guardrails: None,
            provider: Some("claude".into()),
            model: Some("claude-sonnet-5-6".into()),
            theme: Some("midnight".into()),
            worktrees: Some("~/trees".into()),
            tasks: tasks.clone(),
            sandbox: SandboxSettings::default(),
            approval: ApprovalSettings::default(),
            rules: RuleSettings::default(),
            egress: EgressSettings::default(),
            layers: LayerSettings::default(),
        };
        let text = toml::to_string_pretty(&config).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.provider.as_deref(), Some("claude"));
        assert_eq!(parsed.model.as_deref(), Some("claude-sonnet-5-6"));
        assert_eq!(parsed.theme.as_deref(), Some("midnight"));
        assert_eq!(parsed.worktrees.as_deref(), Some("~/trees"));
        assert_eq!(parsed.tasks, tasks);
        assert_eq!(parsed.sandbox, SandboxSettings::default());

        let old: Config = toml::from_str("provider = \"claude\"\nmodel = \"claude-sonnet-5-6\"\n").unwrap();
        assert_eq!(old.tasks, TaskSettings::default());
        assert!(old.tasks.is_empty());
        assert_eq!(old.sandbox, SandboxSettings::default());
        // An empty TaskSettings or SandboxSettings adds no table to old-looking configs.
        let default = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(!default.contains("[tasks]"), "{default}");
        assert!(!default.contains("[sandbox]"), "{default}");
    }

    #[test]
    fn sandbox_settings_round_trip_and_old_configs_stay_empty() {
        let config = Config {
            provider: Some("claude".into()),
            sandbox: SandboxSettings {
                runtime: Some("auto".into()),
                image: Some("localhost/dani-cyber:latest".into()),
            },
            ..Config::default()
        };
        let text = toml::to_string_pretty(&config).unwrap();
        assert!(text.contains("[sandbox]"), "{text}");
        assert!(text.contains("runtime = \"auto\""), "{text}");
        assert!(text.contains("image = \"localhost/dani-cyber:latest\""), "{text}");
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.sandbox, config.sandbox);
        assert_eq!(parsed.provider.as_deref(), Some("claude"));

        let old: Config = toml::from_str("provider = \"claude\"\n").unwrap();
        assert_eq!(old.sandbox, SandboxSettings::default());
        assert!(old.sandbox.is_empty());
    }

    #[test]
    fn stored_models_resolve_or_fall_back_gracefully() {
        let tasks = TaskSettings {
            default_general: Some("claude/claude-opus-5-6".into()),
            default_coder: Some("antigravity/gemini-helium".into()),
            default_reviewer: Some("nope/not-a-model".into()),
            ..TaskSettings::default()
        };
        assert_eq!(
            tasks.resolve_role_model("general").map(|m| (m.provider, m.id)),
            Some((ProviderId::Claude, "claude-opus-5-6"))
        );
        assert_eq!(
            tasks.resolve_role_model("coder").map(|m| (m.provider, m.id)),
            Some((ProviderId::Antigravity, "gemini-helium"))
        );
        // Missing or invalid entries fall back to the caller's default.
        assert!(tasks.resolve_role_model("reviewer").is_none());
        assert!(TaskSettings::default().resolve_role_model("general").is_none());
        assert!(TaskSettings::parse_model("claude/nope").is_none());
        assert!(TaskSettings::parse_model("claude").is_none());
        assert_eq!(
            TaskSettings::parse_model("claude-opus-5-6").map(|m| m.id),
            Some("claude-opus-5-6")
        );
        // Unknown bare ids are refused.
        assert!(TaskSettings::parse_model("not-a-model").is_none());
    }

    #[test]
    fn save_tasks_preserves_every_other_field_and_touches_no_credentials() {
        let path = config_file("save-tasks");
        let credentials = path.with_file_name("credentials.toml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            "provider = \"claude\"\nmodel = \"claude-sonnet-5-6\"\ntheme = \"midnight\"\nworktrees = \"~/trees\"\n\n[hand]\nvalue = 3\n",
        )
        .unwrap();
        save_openrouter_key(&credentials, "sk-or-v1-secret").unwrap();

        let tasks = TaskSettings {
            default_general: Some("claude/claude-opus-5-6".into()),
            default_coder: Some("opencode-go/deepseek-v4.1-flash".into()),
            default_reviewer: None,
            auto_squash_merge: true,
            auto_clean_worktree: true,
        };
        save_tasks(&path, &tasks).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("provider = \"claude\""), "{text}");
        assert!(text.contains("model = \"claude-sonnet-5-6\""), "{text}");
        assert!(text.contains("theme = \"midnight\""), "{text}");
        assert!(text.contains("worktrees = \"~/trees\""), "{text}");
        assert!(text.contains("[hand]"), "{text}");
        assert!(text.contains("value = 3"), "{text}");
        let loaded: Config = toml::from_str(&text).unwrap();
        assert_eq!(loaded.tasks, tasks);
        assert_eq!(load_openrouter_key(&credentials).as_deref(), Some("sk-or-v1-secret"));

        // Clearing every task setting removes the table but keeps the rest.
        save_tasks(&path, &TaskSettings::default()).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("[tasks]"), "{text}");
        assert!(text.contains("value = 3"), "{text}");
        assert_eq!(toml::from_str::<Config>(&text).unwrap().tasks, TaskSettings::default());

        // An invalid config file is not overwritten.
        fs::write(&path, "[broken").unwrap();
        let err = save_tasks(&path, &tasks).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read_to_string(&path).unwrap(), "[broken");
    }

    #[test]
    fn approval_settings_round_trip_and_old_configs_stay_empty() {
        let config = Config {
            approval: ApprovalSettings {
                allow: vec!["nmap -sV".into(), "echo".into()],
                confirm: vec!["cat".into()],
            },
            ..Config::default()
        };
        let text = toml::to_string_pretty(&config).unwrap();
        assert!(text.contains("[approval]"), "{text}");
        assert!(text.contains("allow = ["), "{text}");
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.approval, config.approval);

        let old: Config = toml::from_str("provider = \"claude\"\n").unwrap();
        assert_eq!(old.approval, ApprovalSettings::default());
        assert!(old.approval.is_empty());
        let default = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(!default.contains("[approval]"), "{default}");
    }
}
