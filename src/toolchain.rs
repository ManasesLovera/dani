//! Cyber tool inventory and setup assistant (T9).
//!
//! The single embedded catalog in `assets/cyber/tools.toml` lists every
//! external tool, base utility and dani Rust helper the cyber profiles know
//! about: what it is for, which scenarios and skills use it, its binary and
//! package names, per-distro install hints, whether the sandbox image ships
//! it, and whether using it needs explicit user consent (`intrusive`).
//!
//! Detection is read-only and happens on the host PATH and inside the
//! sandbox image through a single `command -v` probe. Missing tools are
//! reported with why they help and how to install them, and the availability
//! report is recorded in the engagement working directory
//! (`<cwd>/.dani/cyber/<engagement-id>/toolchain.json`).
//!
//! dani never installs packages or runs install commands on its own: the
//! install hints are guidance for the user, and any install or install
//! command must be approved by the user through `ask_user` first.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::sandbox;

/// The embedded catalog text.
pub const CATALOG: &str = include_str!("../assets/cyber/tools.toml");
/// The one supported catalog schema version.
pub const CATALOG_VERSION: u32 = 1;
/// File name of the recorded availability report inside the engagement dir.
pub const STATE_FILE: &str = "toolchain.json";
/// Policy sentence shown with every inventory report.
pub const INSTALL_POLICY: &str = "dani never installs packages or runs install commands on its own. Ask the user with ask_user before installing a tool or running any install command.";
/// Distro keys accepted in `packages` and `install`.
pub const DISTROS: [&str; 6] = ["apt", "dnf", "pacman", "apk", "brew", "zypper"];
/// Install hints every non-Rust catalog entry must provide.
const REQUIRED_INSTALL_DISTROS: [&str; 3] = ["apt", "dnf", "pacman"];
const PROBE_PREFIX: &str = "DANI_TOOL:";
const PROBE_TIMEOUT: Duration = Duration::from_secs(20);

/// The parsed `tools.toml` catalog.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Catalog {
    pub version: u32,
    #[serde(default)]
    pub tools: Vec<ToolEntry>,
}

/// One catalogued tool, base utility or Rust helper.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolEntry {
    pub name: String,
    pub purpose: String,
    #[serde(default)]
    pub scenarios: Vec<String>,
    #[serde(default)]
    pub skills: Vec<String>,
    pub binaries: Vec<String>,
    #[serde(default)]
    pub packages: BTreeMap<String, String>,
    #[serde(default)]
    pub install: BTreeMap<String, String>,
    #[serde(default)]
    pub in_image: bool,
    #[serde(default)]
    pub rust_helper: bool,
    /// Part of dani itself: always available, nothing to detect or install.
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub intrusive: bool,
}

impl Catalog {
    pub fn tool(&self, name: &str) -> Option<&ToolEntry> {
        self.tools.iter().find(|tool| tool.name == name)
    }
}

/// Parses and validates the embedded catalog.
pub fn load_catalog() -> Result<Catalog, String> {
    let catalog: Catalog =
        toml::from_str(CATALOG).map_err(|err| format!("assets/cyber/tools.toml: {err}"))?;
    validate_catalog(&catalog).map_err(|errors| {
        format!("invalid cyber tool catalog assets/cyber/tools.toml: {}", errors.join("; "))
    })?;
    Ok(catalog)
}

/// Checks the catalog's internal consistency: unique names, required fields,
/// valid distro keys, install hints for every non-Rust tool and the
/// invariants of Rust helpers (in the image, no host install hints, binary
/// names under `dani-cyber-`).
pub fn validate_catalog(catalog: &Catalog) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if catalog.version != CATALOG_VERSION {
        errors.push(format!(
            "version must be {CATALOG_VERSION}, got {}",
            catalog.version
        ));
    }
    if catalog.tools.is_empty() {
        errors.push("catalog lists no tools".to_string());
    }
    let mut names = BTreeSet::new();
    for entry in &catalog.tools {
        let at = format!("tool {:?}", entry.name);
        if !valid_tool_name(&entry.name) {
            errors.push(format!(
                "{at}: name must use only ASCII letters, digits, '-' or '_'"
            ));
        }
        if !names.insert(entry.name.as_str()) {
            errors.push(format!("{at}: duplicate tool name"));
        }
        if entry.purpose.trim().is_empty() {
            errors.push(format!("{at}: purpose must not be empty"));
        }
        for (field, values) in [("scenarios", &entry.scenarios), ("skills", &entry.skills)] {
            if values.is_empty() {
                errors.push(format!("{at}: {field} must not be empty"));
            }
            if values.iter().any(|value| value.trim().is_empty()) {
                errors.push(format!("{at}: {field} contains an empty entry"));
            }
        }
        if entry.binaries.is_empty() && !entry.builtin {
            errors.push(format!("{at}: binaries must not be empty"));
        }
        let mut seen_binaries = BTreeSet::new();
        for binary in &entry.binaries {
            if !valid_binary_name(binary) {
                errors.push(format!(
                    "{at}: binary {binary:?} is not a plain executable name"
                ));
            }
            if !seen_binaries.insert(binary.as_str()) {
                errors.push(format!("{at}: duplicate binary {binary:?}"));
            }
        }
        validate_distro_map(&mut errors, &at, "packages", &entry.packages);
        validate_distro_map(&mut errors, &at, "install", &entry.install);
        if entry.builtin {
            if entry.rust_helper
                || entry.in_image
                || !entry.binaries.is_empty()
                || !entry.packages.is_empty()
                || !entry.install.is_empty()
            {
                errors.push(format!(
                    "{at}: built-in tools carry no binaries, packages, install hints or image flags"
                ));
            }
        } else if entry.rust_helper {
            if !entry.packages.is_empty() || !entry.install.is_empty() {
                errors.push(format!(
                    "{at}: Rust helpers are provided by the sandbox image and must not carry packages or install hints"
                ));
            }
            if !entry.in_image {
                errors.push(format!("{at}: Rust helpers must set in_image = true"));
            }
            if entry
                .binaries
                .iter()
                .any(|binary| !binary.starts_with("dani-cyber-"))
            {
                errors.push(format!(
                    "{at}: Rust helper binaries must start with \"dani-cyber-\""
                ));
            }
        } else {
            for distro in REQUIRED_INSTALL_DISTROS {
                if entry
                    .install
                    .get(distro)
                    .is_none_or(|command| command.trim().is_empty())
                {
                    errors.push(format!("{at}: missing {distro} install hint"));
                }
            }
            if entry.binaries.iter().any(|binary| binary.starts_with("dani-cyber-")) {
                errors.push(format!(
                    "{at}: binaries named dani-cyber-* must be marked rust_helper = true"
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_distro_map(
    errors: &mut Vec<String>,
    at: &str,
    field: &str,
    map: &BTreeMap<String, String>,
) {
    for (distro, value) in map {
        if !DISTROS.contains(&distro.as_str()) {
            errors.push(format!(
                "{at}: {field} has unknown distro {distro:?} (known: {})",
                DISTROS.join(", ")
            ));
        }
        if value.trim().is_empty() {
            errors.push(format!("{at}: {field}.{distro} must not be empty"));
        }
    }
}

fn valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
}

fn valid_binary_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '+'))
}

/// Validates skill definitions against the catalog: every tool a skill
/// references must exist in `catalog`. T7's skill index uses this when it
/// loads embedded or overridden skills; tests use it with fixture skills.
#[allow(dead_code)]
pub fn validate_skill_references(
    catalog: &Catalog,
    skills: &[(&str, &[&str])],
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    for (skill, tools) in skills {
        if skill.trim().is_empty() {
            errors.push("skill reference has an empty skill name".to_string());
        }
        for tool in *tools {
            if catalog.tool(tool).is_none() {
                errors.push(format!(
                    "skill {skill:?} references unknown tool {tool:?}"
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validates that every skill name referenced by the catalog exists in the
/// T7 skill library. Kept as a validation helper for tests and future
/// catalog/skill consistency checks.
#[allow(dead_code)]
pub fn validate_catalog_skills(
    catalog: &Catalog,
    library: &crate::skills::Library,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    for entry in &catalog.tools {
        for skill in &entry.skills {
            if library.get(skill).is_none() {
                errors.push(format!(
                    "tool {:?} references unknown skill {skill:?}",
                    entry.name
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// What detection needs from the environment: the host `PATH`, the resolved
/// sandbox runtime (if any) and the configured image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectEnv {
    pub host_path: OsString,
    pub runtime: Option<sandbox::Runtime>,
    pub image: String,
}

impl DetectEnv {
    /// Resolves the environment from the current config and `PATH`.
    pub fn resolve() -> DetectEnv {
        let settings =
            sandbox::Settings::from_config(&crate::config::load()).unwrap_or_default();
        DetectEnv {
            host_path: std::env::var_os("PATH").unwrap_or_default(),
            runtime: settings.resolve(),
            image: settings.image,
        }
    }
}

/// Result of probing the sandbox image for catalogued binaries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SandboxProbe {
    /// The image exists and the probe ran; `found` maps tool name to the
    /// binary found in the image.
    Available {
        runtime: String,
        image: String,
        found: BTreeMap<String, String>,
    },
    /// A runtime exists, but the configured image is not in the local store.
    ImageMissing { runtime: String, image: String },
    /// No container runtime was found.
    NoRuntime,
    /// The image check or probe could not run.
    Failed {
        runtime: String,
        image: String,
        error: String,
    },
}

/// Which environment the availability verdict currently follows.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    /// Tools run in the sandbox image; probe results are authoritative and
    /// tools found in the image are preferred.
    Sandbox,
    /// No sandbox runtime is available, or host mode is configured: host
    /// detection is authoritative.
    Host,
    /// A sandbox runtime exists but the image is missing or the probe failed:
    /// nothing can run in the sandbox until the image is built.
    Unavailable,
}

/// Per-tool detection result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolStatus {
    pub name: String,
    /// Binary found on the host PATH.
    pub host: Option<String>,
    /// Binary found in the sandbox image, when the image was probed.
    pub sandbox: Option<String>,
}

/// Availability report, also recorded as `toolchain.json` in the engagement
/// working directory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Report {
    pub checked_at: String,
    pub environment: Environment,
    pub host_path: String,
    pub sandbox: SandboxProbe,
    pub tools: Vec<ToolStatus>,
    /// Catalogued tools missing from the active environment (names in catalog
    /// order). In `Unavailable` mode, tools the image is expected to provide
    /// are not listed as missing; building the image fills them.
    pub missing: Vec<String>,
}

/// Optional filter for a report: a scenario id and/or explicit tool names.
/// Both constraints apply when both are present.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub scenario: Option<String>,
    pub tools: Vec<String>,
}

impl Filter {
    pub fn matches(&self, entry: &ToolEntry) -> bool {
        let scenario_ok = self
            .scenario
            .as_deref()
            .is_none_or(|scenario| entry.scenarios.iter().any(|item| item == scenario));
        let tools_ok = self.tools.is_empty()
            || self.tools.iter().any(|tool| tool == &entry.name);
        scenario_ok && tools_ok
    }

    pub fn validate(&self, catalog: &Catalog) -> Result<(), String> {
        if let Some(scenario) = &self.scenario {
            let mut scenarios: Vec<&str> = catalog
                .tools
                .iter()
                .flat_map(|tool| tool.scenarios.iter().map(String::as_str))
                .collect();
            scenarios.sort_unstable();
            scenarios.dedup();
            if !scenarios.contains(&scenario.as_str()) {
                return Err(format!(
                    "unknown scenario {scenario:?}; known scenarios: {}",
                    scenarios.join(", ")
                ));
            }
        }
        if !self.tools.is_empty() {
            let known: Vec<&str> = catalog.tools.iter().map(|tool| tool.name.as_str()).collect();
            let unknown: Vec<&str> = self
                .tools
                .iter()
                .filter(|tool| !known.contains(&tool.as_str()))
                .map(String::as_str)
                .collect();
            if !unknown.is_empty() {
                return Err(format!(
                    "unknown tool(s): {}; known tools: {}",
                    unknown.join(", "),
                    known.join(", ")
                ));
            }
        }
        if !catalog.tools.iter().any(|tool| self.matches(tool)) {
            return Err(
                "no catalogued tool matches the requested scenario/tool filter".to_string()
            );
        }
        Ok(())
    }
}

/// Runs the full check requested by the `check_tools` tool, records the
/// report in the engagement state and returns the report plus formatted text.
pub fn check(
    cwd: &Path,
    env: &DetectEnv,
    filter: &Filter,
) -> Result<(Report, String), String> {
    let (report, mut text) = inspect(env, filter)?;
    match record_state(cwd, &report) {
        Ok(path) => text.push_str(&format!(
            "\nAvailability recorded in the engagement state ({}).",
            relative_state_path(cwd, &path)
        )),
        Err(err) => text.push_str(&format!(
            "\nWarning: could not record tool availability in the engagement state: {err}"
        )),
    }
    Ok((report, text))
}

/// Detects tools and formats the report without writing engagement state.
pub fn inspect(
    env: &DetectEnv,
    filter: &Filter,
) -> Result<(Report, String), String> {
    let catalog = load_catalog()?;
    filter.validate(&catalog)?;
    let report = detect(env, &catalog);
    let text = format_report(&catalog, &report, filter);
    Ok((report, text))
}

/// Executes `check_tools` from a tool call, turning errors into tool text.
/// `record` is true only for cyber profiles: other agents get a read-only
/// report and never create the engagement state file.
pub fn execute_check_tools(
    cwd: &Path,
    env: &DetectEnv,
    scenario: Option<&str>,
    tools: &[String],
    record: bool,
) -> String {
    let filter = Filter {
        scenario: scenario
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string),
        tools: tools
            .iter()
            .map(|tool| tool.trim())
            .filter(|tool| !tool.is_empty())
            .map(str::to_string)
            .collect(),
    };
    let result = if record {
        check(cwd, env, &filter)
    } else {
        inspect(env, &filter)
    };
    match result {
        Ok((_, text)) => text,
        Err(err) => format!("Error: {err}"),
    }
}

fn relative_state_path(cwd: &Path, path: &Path) -> String {
    let root = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    path.strip_prefix(&root).unwrap_or(path).display().to_string()
}

/// Startup check for a new cyber chat/task: detects host and sandbox tools,
/// records availability in the engagement state and returns a short summary
/// for the system prompt. Never fails the chat; errors become summary text.
pub fn startup_summary(cwd: &Path, env: &DetectEnv) -> String {
    let catalog = match load_catalog() {
        Ok(catalog) => catalog,
        Err(err) => return format!("Cyber tool check failed: {err}"),
    };
    let report = detect(env, &catalog);
    let mut text = summary(&catalog, &report);
    if let Err(err) = record_state(cwd, &report) {
        text.push_str(&format!(
            " Warning: could not record tool availability in the engagement state: {err}"
        ));
    }
    text
}

/// One-line plus policy summary of a report for the system prompt.
pub fn summary(catalog: &Catalog, report: &Report) -> String {
    // External tools only: built-ins cannot be missing.
    let total = catalog.tools.iter().filter(|tool| !tool.builtin).count();
    let place = match report.environment {
        Environment::Sandbox => match &report.sandbox {
            SandboxProbe::Available { runtime, image, .. } => {
                format!("sandbox {runtime} image {image}")
            }
            _ => "sandbox".to_string(),
        },
        Environment::Host => "host (no sandbox runtime)".to_string(),
        Environment::Unavailable => match &report.sandbox {
            SandboxProbe::ImageMissing { runtime, image } => {
                format!("sandbox image {image} for {runtime} is missing")
            }
            SandboxProbe::Failed { runtime, image, .. } => {
                format!("sandbox probe failed for {runtime} image {image}")
            }
            _ => "sandbox unavailable".to_string(),
        },
    };
    let mut text = format!("Cyber tool check ({place}): ");
    if report.missing.is_empty() {
        text.push_str(&format!("all {total} catalogued tools are available."));
    } else {
        text.push_str(&format!(
            "{} of {total} catalogued tools missing: {}.",
            report.missing.len(),
            report.missing.join(", ")
        ));
    }
    if let Environment::Unavailable = report.environment
        && let SandboxProbe::ImageMissing { runtime, image } = &report.sandbox
    {
        text.push_str(&format!(
            " Build it once: {runtime} build -t {image} -f assets/cyber/Containerfile . (in the dani source folder)."
        ));
    }
    text.push_str(
        " Call check_tools for why each helps, which scenarios/skills use it and install hints; \
         prefer tools available in the sandbox image. ",
    );
    text.push_str(INSTALL_POLICY);
    text
}

/// Detects tools on the host PATH and in the sandbox image and builds the
/// report (without writing state).
pub fn detect(env: &DetectEnv, catalog: &Catalog) -> Report {
    let host = detect_host(catalog, &env.host_path);
    let sandbox = probe_sandbox(env, catalog);
    let environment = match &sandbox {
        SandboxProbe::Available { .. } => Environment::Sandbox,
        SandboxProbe::NoRuntime => Environment::Host,
        SandboxProbe::ImageMissing { .. } | SandboxProbe::Failed { .. } => {
            Environment::Unavailable
        }
    };
    let sandbox_found = match &sandbox {
        SandboxProbe::Available { found, .. } => Some(found),
        _ => None,
    };
    let tools: Vec<ToolStatus> = catalog
        .tools
        .iter()
        .map(|entry| ToolStatus {
            name: entry.name.clone(),
            host: host.get(&entry.name).cloned(),
            sandbox: sandbox_found.and_then(|found| found.get(&entry.name).cloned()),
        })
        .collect();
    let missing: Vec<String> = catalog
        .tools
        .iter()
        .filter(|entry| !entry.builtin)
        .filter(|entry| {
            let status = tools
                .iter()
                .find(|status| status.name == entry.name)
                .expect("one status per catalog entry");
            match environment {
                Environment::Sandbox => status.sandbox.is_none(),
                Environment::Host => status.host.is_none(),
                Environment::Unavailable => status.host.is_none() && !entry.in_image,
            }
        })
        .map(|entry| entry.name.clone())
        .collect();
    Report {
        checked_at: now_text(),
        environment,
        host_path: env.host_path.to_string_lossy().to_string(),
        sandbox,
        tools,
        missing,
    }
}

/// Finds catalogued binaries as executable files on `path` (absolute
/// entries only, first matching binary per tool in catalog order).
pub fn detect_host(catalog: &Catalog, path: &OsStr) -> BTreeMap<String, String> {
    let dirs: Vec<PathBuf> = std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .collect();
    let mut found = BTreeMap::new();
    for entry in &catalog.tools {
        for binary in &entry.binaries {
            if dirs.iter().any(|dir| is_executable(&dir.join(binary))) {
                found.insert(entry.name.clone(), binary.clone());
                break;
            }
        }
    }
    found
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| {
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    })
}

/// The shell command used inside the sandbox image to check which catalogued
/// binaries exist. Read-only: only runs `command -v`.
fn probe_command(binaries: &[String]) -> String {
    let mut command = String::from("for dani_tool in");
    for binary in binaries {
        command.push(' ');
        command.push_str(&shell_quote(binary));
    }
    command.push_str(
        "; do if command -v \"$dani_tool\" >/dev/null 2>&1; then \
         printf 'DANI_TOOL:%s\\n' \"$dani_tool\"; fi; done; exit 0",
    );
    command
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn catalog_binaries(catalog: &Catalog) -> Vec<String> {
    let mut binaries = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in &catalog.tools {
        for binary in &entry.binaries {
            if seen.insert(binary.as_str()) {
                binaries.push(binary.clone());
            }
        }
    }
    binaries
}

fn parse_probe(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| line.trim().strip_prefix(PROBE_PREFIX))
        .map(str::trim)
        .filter(|binary| !binary.is_empty())
        .map(str::to_string)
        .collect()
}

fn map_found(catalog: &Catalog, binaries: &[String]) -> BTreeMap<String, String> {
    let found: BTreeSet<&str> = binaries.iter().map(String::as_str).collect();
    let mut map = BTreeMap::new();
    for entry in &catalog.tools {
        if let Some(binary) = entry
            .binaries
            .iter()
            .find(|binary| found.contains(binary.as_str()))
        {
            map.insert(entry.name.clone(), binary.clone());
        }
    }
    map
}

/// Probes the sandbox image for catalogued binaries. Never pulls or builds
/// an image, and only runs the read-only `command -v` probe.
pub fn probe_sandbox(env: &DetectEnv, catalog: &Catalog) -> SandboxProbe {
    let Some(runtime) = &env.runtime else {
        return SandboxProbe::NoRuntime;
    };
    let runtime_name = runtime.name().to_string();
    let image = env.image.clone();
    let sandbox = sandbox::Sandbox::new(runtime.clone(), image.clone());
    let binaries = catalog_binaries(catalog);
    let command = probe_command(&binaries);
    let cancel = AtomicBool::new(false);
    let limits = sandbox::Limits {
        timeout: PROBE_TIMEOUT,
        ..Default::default()
    };
    match sandbox.run(
        &command,
        &[],
        sandbox::NetPolicy::None,
        &limits,
        &cancel,
    ) {
        Ok(output) => {
            if output.code != Some(0) {
                let code = output
                    .code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "signal".to_string());
                let stderr = String::from_utf8_lossy(&output.stderr);
                let mut error = format!("probe exited with {code}");
                let stderr = stderr.trim();
                if !stderr.is_empty() {
                    error.push_str(": ");
                    error.extend(stderr.chars().take(240));
                }
                return SandboxProbe::Failed {
                    runtime: runtime_name,
                    image,
                    error,
                };
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let found = map_found(catalog, &parse_probe(&stdout));
            SandboxProbe::Available {
                runtime: runtime_name,
                image,
                found,
            }
        }
        Err(error) if error == sandbox.missing_image_guidance() => {
            SandboxProbe::ImageMissing { runtime: runtime_name, image }
        }
        Err(error) => SandboxProbe::Failed {
            runtime: runtime_name,
            image,
            error,
        },
    }
}

fn now_text() -> String {
    jiff::ZonedDateTime::now()
        .strftime("%Y-%m-%dT%H:%M:%S%:z")
        .to_string()
}

/// Path of the recorded availability report in the engagement working
/// directory (T5's `engagement::engagement_dir`):
/// `<cwd>/.dani/cyber/<engagement-id>/toolchain.json`.
pub fn state_path(cwd: &Path) -> PathBuf {
    crate::engagement::engagement_dir(cwd).join(STATE_FILE)
}

/// Writes the availability report atomically into the engagement working
/// directory (`.dani/cyber/<engagement-id>/toolchain.json`).
pub fn record_state(cwd: &Path, report: &Report) -> Result<PathBuf, String> {
    let path = state_path(cwd);
    crate::scope::refuse_links(&path)?;
    let text = serde_json::to_string_pretty(report)
        .map_err(|err| format!("cannot serialize tool availability: {err}"))?;
    atomic_write(&path, &text)?;
    Ok(path)
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn atomic_write(path: &Path, text: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
    let temp = parent.join(format!(
        ".{}-{}-{}.tmp",
        STATE_FILE,
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&temp, text).map_err(|err| format!("cannot write {}: {err}", temp.display()))?;
    if let Err(err) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(format!("cannot replace {}: {err}", path.display()));
    }
    Ok(())
}

fn status_for<'a>(report: &'a Report, name: &str) -> Option<&'a ToolStatus> {
    report.tools.iter().find(|status| status.name == name)
}

/// Formats a report for the model/user, honouring `filter`.
pub fn format_report(catalog: &Catalog, report: &Report, filter: &Filter) -> String {
    let scoped: Vec<&ToolEntry> = catalog
        .tools
        .iter()
        .filter(|entry| filter.matches(entry))
        .collect();
    let has = |entry: &ToolEntry, f: fn(&ToolStatus) -> bool| {
        status_for(report, &entry.name).is_some_and(f)
    };
    let sandbox_available: Vec<&str> = scoped
        .iter()
        .filter(|entry| has(entry, |status| status.sandbox.is_some()))
        .map(|entry| entry.name.as_str())
        .collect();
    let host_available: Vec<&str> = scoped
        .iter()
        .filter(|entry| has(entry, |status| status.host.is_some()))
        .map(|entry| entry.name.as_str())
        .collect();
    let missing: Vec<&ToolEntry> = scoped
        .iter()
        .copied()
        .filter(|entry| report.missing.iter().any(|name| name == &entry.name))
        .collect();

    let mut lines: Vec<String> = Vec::new();
    let place = match report.environment {
        Environment::Sandbox => "sandbox environment",
        Environment::Host => "host environment",
        Environment::Unavailable => "sandbox unavailable",
    };
    lines.push(format!(
        "Cyber tool inventory ({place})."
    ));
    match &report.sandbox {
        SandboxProbe::Available { runtime, image, .. } => lines.push(format!(
            "Sandbox probe: {runtime} image {image} is available; prefer tools shipped in the image."
        )),
        SandboxProbe::ImageMissing { runtime, image } => lines.push(format!(
            "Sandbox image {image} is missing for {runtime}. Build it once: {runtime} build -t {image} -f assets/cyber/Containerfile ."
        )),
        SandboxProbe::Failed { runtime, image, error } => lines.push(format!(
            "Sandbox probe failed for {runtime} image {image}: {error}"
        )),
        SandboxProbe::NoRuntime => lines.push(
            "No container runtime found; only host tools can run. Prefer rootless Podman (or Docker) and build the sandbox image."
                .to_string(),
        ),
    }
    let builtin: Vec<&str> = scoped
        .iter()
        .filter(|entry| entry.builtin)
        .map(|entry| entry.name.as_str())
        .collect();
    if !builtin.is_empty() {
        lines.push(format!("Built into dani: {}", builtin.join(", ")));
    }
    if !sandbox_available.is_empty() {
        lines.push(format!("Available in sandbox: {}", sandbox_available.join(", ")));
    }
    if !host_available.is_empty() {
        lines.push(format!("Available on host: {}", host_available.join(", ")));
    }
    if report.environment == Environment::Unavailable {
        let expected: Vec<&str> = scoped
            .iter()
            .filter(|entry| {
                entry.in_image
                    && !status_for(report, &entry.name)
                        .is_some_and(|status| status.sandbox.is_some())
                    && !host_available.contains(&entry.name.as_str())
            })
            .map(|entry| entry.name.as_str())
            .collect();
        if !expected.is_empty() {
            lines.push(format!(
                "Provided by the sandbox image once built: {}",
                expected.join(", ")
            ));
        }
    }
    if missing.is_empty() {
        lines.push("Missing: none".to_string());
    } else {
        lines.push(format!(
            "Missing: {}",
            missing
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        lines.push("Missing tools:".to_string());
        for entry in &missing {
            lines.extend(missing_detail(entry, report));
        }
    }
    lines.push(INSTALL_POLICY.to_string());
    lines.join("\n")
}

fn missing_detail(entry: &ToolEntry, report: &Report) -> Vec<String> {
    let purpose = entry.purpose.trim();
    let first = format!(
        "- {}: {}",
        entry.name,
        if purpose.ends_with('.') {
            purpose.to_string()
        } else {
            format!("{purpose}.")
        }
    );
    let mut second = format!(
        "  Used by: scenarios {}; skills {}.",
        entry.scenarios.join(", "),
        entry.skills.join(", ")
    );
    if entry.intrusive {
        second.push_str(
            " Intrusive: yes; ask the user with ask_user before active probing or load.",
        );
    } else {
        second.push_str(" Intrusive: no.");
    }
    if !entry.packages.is_empty() {
        let packages: Vec<String> = entry
            .packages
            .iter()
            .map(|(distro, package)| format!("{distro}: {package}"))
            .collect();
        second.push_str(&format!(" Packages: {}.", packages.join(", ")));
    }
    let mut third = format!("  {}", install_guidance(entry, report));
    if report.environment == Environment::Sandbox
        && status_for(report, &entry.name).is_some_and(|status| status.host.is_some())
    {
        third.push_str(" (Available on the host, but prefer tools in the sandbox image.)");
    }
    vec![first, second, third]
}

fn install_guidance(entry: &ToolEntry, report: &Report) -> String {
    if entry.rust_helper {
        return "Provided by dani's Rust helpers in the sandbox image; rebuild the image from assets/cyber/Containerfile."
            .to_string();
    }
    let installs: Vec<String> = DISTROS
        .iter()
        .filter_map(|distro| {
            entry
                .install
                .get(*distro)
                .map(|command| format!("{distro}: {command}"))
        })
        .collect();
    let mut text = if installs.is_empty() {
        "No install hint in the catalog.".to_string()
    } else {
        format!("Install: {}", installs.join(" | "))
    };
    if entry.in_image {
        text.push_str(
            " Shipped in the default sandbox image; if missing, rebuild it from assets/cyber/Containerfile.",
        );
    } else if report.environment != Environment::Host {
        text.push_str(
            " Not in the default sandbox image: add it to assets/cyber/Containerfile and rebuild for sandbox use, or install on the host.",
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::{Rules, Verdict, evaluate_command};
    use crate::netguard::NetGuard;
    use crate::sandbox::test_support::{calls, put_script, temp_dir};

    fn entry(name: &str) -> ToolEntry {
        ToolEntry {
            name: name.to_string(),
            purpose: "why it helps".to_string(),
            scenarios: vec!["web-assessment".to_string()],
            skills: vec!["tool-syntax/x".to_string()],
            binaries: vec![name.to_string()],
            packages: BTreeMap::from([("apt".to_string(), name.to_string())]),
            install: BTreeMap::from([
                ("apt".to_string(), format!("sudo apt-get install -y {name}")),
                ("dnf".to_string(), format!("sudo dnf install -y {name}")),
                ("pacman".to_string(), format!("sudo pacman -S {name}")),
            ]),
            in_image: false,
            rust_helper: false,
            builtin: false,
            intrusive: false,
        }
    }

    fn fixture_catalog(tools: Vec<ToolEntry>) -> Catalog {
        Catalog { version: CATALOG_VERSION, tools }
    }

    fn make_executable(dir: &Path, name: &str) {
        put_script(dir, name, "#!/bin/sh\nexit 0\n");
    }

    fn fake_probe_runtime(dir: &Path, log: &Path, image_ok: bool, stdout: &str) -> sandbox::Runtime {
        let image_exit = if image_ok { 0 } else { 1 };
        let body = format!(
            "#!/bin/sh\n\
             log='{}'\n\
             printf 'CALL' >> \"$log\"\n\
             for arg in \"$@\"; do printf '\\t%s' \"$arg\" >> \"$log\"; done\n\
             printf '\\n' >> \"$log\"\n\
             case \"$1\" in\n\
               image) exit {image_exit} ;;\n\
               run) printf '%b' '{}'; exit 0 ;;\n\
               rm) exit 0 ;;\n\
             esac\n\
             exit 1\n",
            log.display(),
            stdout.replace('\'', "'\\''"),
        );
        put_script(dir, "podman", &body);
        sandbox::Runtime::detect_in(dir.as_os_str()).expect("fake podman")
    }

    #[test]
    fn catalog_parses_and_validates() {
        let catalog = load_catalog().expect("embedded catalog parses and validates");
        assert_eq!(catalog.version, CATALOG_VERSION);
        let names: Vec<&str> = catalog.tools.iter().map(|tool| tool.name.as_str()).collect();
        for required in [
            "semgrep",
            "trivy",
            "osv-scanner",
            "gitleaks",
            "nmap",
            "zaproxy",
            "lynis",
            "k6",
            "sqlmap",
            "nikto",
            "curl",
            "openssl",
            "python3",
            "dani-cyber-http",
            "dani-cyber-discover",
            "dani-cyber-ports",
            "dani-cyber-db",
            "dani-cyber-load",
            "dani-cyber-poc",
            "dani-cyber-cvss",
            "dani-cyber-report",
        ] {
            assert!(names.contains(&required), "catalog lacks {required}");
        }
        let nmap = catalog.tool("nmap").unwrap();
        assert!(nmap.in_image && nmap.intrusive && !nmap.rust_helper);
        assert!(catalog.tool("semgrep").unwrap().install.contains_key("apt"));

        let helpers: Vec<&ToolEntry> =
            catalog.tools.iter().filter(|tool| tool.rust_helper).collect();
        assert_eq!(helpers.len(), 8);
        for helper in helpers {
            assert!(helper.in_image, "{}", helper.name);
            assert!(helper.packages.is_empty(), "{}", helper.name);
            assert!(helper.install.is_empty(), "{}", helper.name);
            assert!(helper.binaries[0].starts_with("dani-cyber-"), "{}", helper.name);
        }

        // Every tool's purpose and skill/scenario metadata is present.
        for tool in &catalog.tools {
            assert!(!tool.purpose.trim().is_empty(), "{}", tool.name);
            assert!(!tool.scenarios.is_empty(), "{}", tool.name);
            assert!(!tool.skills.is_empty(), "{}", tool.name);
        }
    }

    #[test]
    fn builtin_tools_are_available_without_detection() {
        let catalog = load_catalog().unwrap();
        assert!(catalog.tool("security_scan").unwrap().builtin);
        let env = DetectEnv {
            host_path: "".into(),
            runtime: None,
            image: "img".into(),
        };
        let report = detect(&env, &catalog);
        assert!(!report.missing.iter().any(|name| name == "security_scan"));
        let text = format_report(&catalog, &report, &Filter::default());
        assert!(text.contains("Built into dani: security_scan"), "{text}");

        let mut bad = fixture_catalog(vec![entry("x")]);
        bad.tools[0].builtin = true;
        assert!(validate_catalog(&bad).is_err());
    }

    #[test]
    fn catalog_validation_rejects_bad_entries() {
        let good = fixture_catalog(vec![entry("example")]);
        assert_eq!(validate_catalog(&good), Ok(()));

        let mut wrong_version = good.clone();
        wrong_version.version = 2;
        assert!(validate_catalog(&wrong_version).is_err());

        let mut duplicate = good.clone();
        duplicate.tools.push(entry("example"));
        assert!(validate_catalog(&duplicate).is_err());

        let mut no_install = good.clone();
        no_install.tools[0].install.remove("dnf");
        assert!(validate_catalog(&no_install).is_err());

        let mut bad_distro = good.clone();
        bad_distro.tools[0]
            .install
            .insert("chocolatey".to_string(), "choco install x".to_string());
        assert!(validate_catalog(&bad_distro).is_err());

        let mut empty_purpose = good.clone();
        empty_purpose.tools[0].purpose = "  ".to_string();
        assert!(validate_catalog(&empty_purpose).is_err());

        let mut empty_skills = good.clone();
        empty_skills.tools[0].skills.clear();
        assert!(validate_catalog(&empty_skills).is_err());

        let mut helper = good.clone();
        helper.tools[0] = ToolEntry {
            name: "dani-cyber-x".to_string(),
            binaries: vec!["dani-cyber-x".to_string()],
            in_image: true,
            rust_helper: true,
            builtin: false,
            install: BTreeMap::new(),
            packages: BTreeMap::new(),
            ..helper.tools[0].clone()
        };
        assert_eq!(validate_catalog(&helper), Ok(()));

        let mut helper_with_install = helper.clone();
        helper_with_install.tools[0]
            .install
            .insert("apt".to_string(), "sudo apt-get install -y x".to_string());
        assert!(validate_catalog(&helper_with_install).is_err());

        let mut helper_not_in_image = helper.clone();
        helper_not_in_image.tools[0].in_image = false;
        assert!(validate_catalog(&helper_not_in_image).is_err());

        let mut helper_bad_binary = helper;
        helper_bad_binary.tools[0].binaries = vec!["semgrep".to_string()];
        assert!(validate_catalog(&helper_bad_binary).is_err());
    }

    #[test]
    fn skill_tool_references_exist_in_catalog() {
        let catalog = load_catalog().unwrap();
        // Every skill the catalog references exists in the T7 skill library.
        let root = temp_dir("toolchain-skills");
        let library = crate::skills::Library::load(&root);
        assert_eq!(validate_catalog_skills(&catalog, &library), Ok(()));
        for tool in &catalog.tools {
            for skill in &tool.skills {
                assert!(
                    library.get(skill).is_some(),
                    "{} references unknown skill {skill:?}",
                    tool.name
                );
            }
        }
        let missing_skill = crate::skills::Library::default();
        let errors = validate_catalog_skills(&catalog, &missing_skill)
            .expect_err("skill names must exist in the T7 library");
        assert!(errors.iter().any(|error| error.contains("unknown skill")), "{errors:?}");

        // The inverse index of the catalog's own skills: every skill lists
        // tools that exist in the catalog.
        let mut refs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for tool in &catalog.tools {
            for skill in &tool.skills {
                let list = refs.entry(skill.clone()).or_default();
                if !list.contains(&tool.name) {
                    list.push(tool.name.clone());
                }
            }
        }
        let pairs: Vec<(&str, Vec<&str>)> = refs
            .iter()
            .map(|(skill, tools)| {
                (skill.as_str(), tools.iter().map(String::as_str).collect())
            })
            .collect();
        let borrowed: Vec<(&str, &[&str])> =
            pairs.iter().map(|(skill, tools)| (*skill, tools.as_slice())).collect();
        assert_eq!(validate_skill_references(&catalog, &borrowed), Ok(()));

        let missing = validate_skill_references(
            &catalog,
            &[("tool-syntax/x", &["semgrep", "not-a-real-tool"])],
        )
        .expect_err("unknown tool is rejected");
        assert!(
            missing[0].contains("not-a-real-tool") && missing[0].contains("tool-syntax/x"),
            "{missing:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn host_detection_uses_fake_path_and_ignores_non_executables() {
        let root = temp_dir("toolchain-host");
        let first = root.join("first");
        let second = root.join("second");
        make_executable(&first, "semgrep");
        make_executable(&first, "curl");
        put_script(&first, "trivy", "#!/bin/sh\nexit 0\n");
        fs::set_permissions(first.join("trivy"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::create_dir_all(first.join("gitleaks")).unwrap();
        make_executable(&second, "nmap");
        // A relative PATH entry is ignored.
        let path = format!(
            "{}:{}:relative-bin",
            first.display(),
            second.display()
        );
        let catalog = load_catalog().unwrap();
        let found = detect_host(&catalog, OsStr::new(&path));
        assert_eq!(found.get("semgrep").map(String::as_str), Some("semgrep"));
        assert_eq!(found.get("curl").map(String::as_str), Some("curl"));
        assert_eq!(found.get("nmap").map(String::as_str), Some("nmap"));
        assert!(!found.contains_key("trivy"), "non-executable must be skipped");
        assert!(!found.contains_key("gitleaks"), "directory must be skipped");
        assert!(!found.contains_key("openssl"));

        // Catalog binary order picks the first binary found for a tool.
        let mut multi = fixture_catalog(vec![ToolEntry {
            binaries: vec!["zap.sh".to_string(), "zaproxy".to_string()],
            ..entry("zaproxy")
        }]);
        multi.tools[0].install = entry("zaproxy").install;
        let both = root.join("both");
        make_executable(&both, "zap.sh");
        make_executable(&both, "zaproxy");
        let found = detect_host(&multi, both.as_os_str());
        assert_eq!(found.get("zaproxy").map(String::as_str), Some("zap.sh"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sandbox_probe_runs_inside_runtime_and_parses_found_tools() {
        let root = temp_dir("toolchain-probe");
        let bin = root.join("bin");
        let log = root.join("calls.log");
        let runtime = fake_probe_runtime(
            &bin,
            &log,
            true,
            "DANI_TOOL:semgrep\\nDANI_TOOL:curl\\nDANI_TOOL:dani-cyber-report\\n",
        );
        let env = DetectEnv {
            host_path: OsString::new(),
            runtime: Some(runtime),
            image: "fake-cyber:test".to_string(),
        };
        let catalog = load_catalog().unwrap();
        let probe = probe_sandbox(&env, &catalog);
        let SandboxProbe::Available { runtime: name, image, found } = probe else {
            panic!("expected available probe, got {probe:?}");
        };
        assert_eq!(name, "podman");
        assert_eq!(image, "fake-cyber:test");
        assert_eq!(found.get("semgrep").map(String::as_str), Some("semgrep"));
        assert_eq!(found.get("curl").map(String::as_str), Some("curl"));
        assert_eq!(
            found.get("dani-cyber-report").map(String::as_str),
            Some("dani-cyber-report")
        );
        assert!(!found.contains_key("nmap"));

        let recorded = calls(&log);
        // `Sandbox::run` performs the single read-only image check itself.
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[0], ["image", "exists", "fake-cyber:test"]);
        let run = &recorded[1];
        assert_eq!(&run[0..2], ["run", "--rm"]);
        assert!(run.contains(&"--network=none".to_string()), "{run:?}");
        assert!(run.contains(&"--read-only".to_string()), "{run:?}");
        assert!(!run.iter().any(|arg| arg == "--mount"), "probe needs no mounts: {run:?}");
        let tail = &run[run.len() - 3..];
        assert_eq!(&tail[..2], ["sh", "-c"]);
        assert!(tail[2].contains("command -v"), "{}", tail[2]);
        assert!(tail[2].contains("DANI_TOOL:"), "{}", tail[2]);
        assert!(!tail[2].contains("install"), "probe must be read-only: {}", tail[2]);

        let report = detect(&env, &catalog);
        assert_eq!(report.environment, Environment::Sandbox);
        let status = |name: &str| report.tools.iter().find(|tool| tool.name == name).unwrap();
        assert_eq!(status("semgrep").sandbox.as_deref(), Some("semgrep"));
        assert_eq!(status("nmap").sandbox, None);
        assert!(report.missing.contains(&"nmap".to_string()));
        assert!(!report.missing.contains(&"semgrep".to_string()));
        assert!(!report.missing.contains(&"curl".to_string()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_image_or_runtime_reports_the_right_environment() {
        let root = temp_dir("toolchain-images");
        let bin = root.join("bin");
        let log = root.join("calls.log");
        let catalog = load_catalog().unwrap();

        // No runtime: host environment.
        let host = root.join("hostbin");
        make_executable(&host, "semgrep");
        let env = DetectEnv {
            host_path: host.clone().into_os_string(),
            runtime: None,
            image: "fake-cyber:test".to_string(),
        };
        let report = detect(&env, &catalog);
        assert_eq!(report.environment, Environment::Host);
        assert_eq!(report.sandbox, SandboxProbe::NoRuntime);
        assert!(report.missing.contains(&"nmap".to_string()));
        assert!(!report.missing.contains(&"semgrep".to_string()));

        // Runtime present, image missing: no `run` is ever attempted.
        let runtime = fake_probe_runtime(&bin, &log, false, "");
        let env = DetectEnv {
            host_path: OsString::new(),
            runtime: Some(runtime),
            image: "fake-cyber:test".to_string(),
        };
        let report = detect(&env, &catalog);
        assert_eq!(report.environment, Environment::Unavailable);
        assert_eq!(
            report.sandbox,
            SandboxProbe::ImageMissing {
                runtime: "podman".to_string(),
                image: "fake-cyber:test".to_string(),
            }
        );
        // In-image tools are expected once the image is built; tools not in
        // the image are missing on both sides.
        assert!(!report.missing.contains(&"nmap".to_string()));
        assert!(!report.missing.contains(&"dani-cyber-report".to_string()));
        assert!(report.missing.contains(&"semgrep".to_string()));
        let recorded = calls(&log);
        assert_eq!(recorded.len(), 1, "{recorded:?}");
        assert_eq!(recorded[0][0], "image");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn check_tools_reports_missing_details_and_records_state() {
        let root = temp_dir("toolchain-check");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let host = root.join("hostbin");
        make_executable(&host, "curl");
        make_executable(&host, "nmap");
        let env = DetectEnv {
            host_path: host.into_os_string(),
            runtime: None,
            image: "fake-cyber:test".to_string(),
        };

        // Unfiltered report: missing tools carry why-it-helps, usage and
        // install hints; the policy is always included.
        let (report, text) = check(&project, &env, &Filter::default()).unwrap();
        assert_eq!(report.environment, Environment::Host);
        assert!(report.missing.contains(&"semgrep".to_string()));
        assert!(text.contains("semgrep"), "{text}");
        assert!(text.contains("Fast multi-language static analysis"), "{text}");
        assert!(text.contains("Used by: scenarios source-audit"), "{text}");
        assert!(
            text.contains("sudo apt-get install -y pipx && pipx install semgrep"),
            "{text}"
        );
        assert!(text.contains("sudo dnf install -y semgrep"), "{text}");
        assert!(text.contains("sudo pacman -S semgrep"), "{text}");
        assert!(text.contains("Intrusive: yes"), "{text}");
        assert!(text.contains(INSTALL_POLICY), "{text}");
        assert!(
            text.contains("Availability recorded in the engagement state (.dani/cyber/"),
            "{text}"
        );
        assert!(text.contains("Available on host: curl, nmap"), "{text}");
        assert!(!text.contains("Missing: semgrep, trivy"), "nmap is on host: {text}");

        // A read-only inspection never creates or mentions the state file.
        let fresh = root.join("fresh");
        fs::create_dir_all(&fresh).unwrap();
        let readonly = execute_check_tools(&fresh, &env, None, &[], false);
        assert!(readonly.contains("Cyber tool inventory"), "{readonly}");
        assert!(!readonly.contains("Availability recorded"), "{readonly}");
        assert!(
            !fresh.join(".dani").exists(),
            "a read-only check must not create engagement state"
        );

        // Filtering by scenario only reports that scenario's tools.
        let filter = Filter {
            scenario: Some("reporting".to_string()),
            tools: Vec::new(),
        };
        let (_, text) = check(&project, &env, &filter).unwrap();
        assert!(text.contains("dani-cyber-cvss"), "{text}");
        assert!(text.contains("dani-cyber-report"), "{text}");
        assert!(!text.contains("- semgrep:"), "{text}");
        assert!(!text.contains("- k6:"), "{text}");

        // Filtering by explicit tool names.
        let filter = Filter {
            scenario: None,
            tools: vec!["semgrep".to_string(), "nmap".to_string()],
        };
        let (_, text) = check(&project, &env, &filter).unwrap();
        assert!(text.contains("- semgrep:"), "{text}");
        assert!(!text.contains("- trivy:"), "{text}");
        assert!(!text.contains("Missing: semgrep, nmap"), "{text}");

        // Unknown filters are errors, not silent empty reports.
        let bad = Filter {
            scenario: None,
            tools: vec!["not-a-tool".to_string()],
        };
        let err = check(&project, &env, &bad).unwrap_err();
        assert!(err.contains("unknown tool(s): not-a-tool"), "{err}");
        let bad = Filter {
            scenario: Some("not-a-scenario".to_string()),
            tools: Vec::new(),
        };
        let err = check(&project, &env, &bad).unwrap_err();
        assert!(err.contains("unknown scenario"), "{err}");

        // Availability is recorded as JSON under the engagement working dir.
        let state = state_path(&project);
        assert!(
            state.ends_with(
                Path::new(".dani")
                    .join("cyber")
                    .join(crate::scope::project_engagement_id(&fs::canonicalize(&project).unwrap()))
                    .join(STATE_FILE)
            ),
            "{}",
            state.display()
        );
        let stored: Report = serde_json::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
        assert_eq!(stored.environment, Environment::Host);
        assert!(stored.missing.contains(&"semgrep".to_string()));
        assert!(stored.tools.iter().any(|tool| {
            tool.name == "curl" && tool.host.as_deref() == Some("curl")
        }));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn startup_summary_records_state_and_mentions_missing_tools() {
        let root = temp_dir("toolchain-startup");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let host = root.join("hostbin");
        make_executable(&host, "curl");
        let env = DetectEnv {
            host_path: host.into_os_string(),
            runtime: None,
            image: "fake-cyber:test".to_string(),
        };
        let summary = startup_summary(&project, &env);
        assert!(summary.starts_with("Cyber tool check (host"), "{summary}");
        assert!(summary.contains("missing:"), "{summary}");
        assert!(summary.contains("semgrep"), "{summary}");
        assert!(summary.contains("check_tools"), "{summary}");
        assert!(summary.contains("ask_user"), "{summary}");
        assert!(summary.contains(INSTALL_POLICY), "{summary}");
        assert!(state_path(&project).is_file());

        // An image-missing startup summary tells the user how to build it.
        let bin = root.join("bin");
        let log = root.join("calls.log");
        let runtime = fake_probe_runtime(&bin, &log, false, "");
        let env = DetectEnv {
            host_path: OsString::new(),
            runtime: Some(runtime),
            image: "fake-cyber:test".to_string(),
        };
        let summary = startup_summary(&project, &env);
        assert!(summary.contains("image fake-cyber:test for podman is missing"), "{summary}");
        assert!(
            summary.contains("podman build -t fake-cyber:test -f assets/cyber/Containerfile ."),
            "{summary}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn no_install_is_attempted_without_user_approval() {
        let root = temp_dir("toolchain-noinstall");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let marker = root.join("install-ran");
        let bin = root.join("bin");
        for name in ["apt-get", "apt", "dnf", "pacman", "pip", "pipx", "brew", "go", "curl"] {
            put_script(
                &bin,
                name,
                &format!("#!/bin/sh\nprintf ran > '{}'\nexit 0\n", marker.display()),
            );
        }
        let env = DetectEnv {
            host_path: bin.clone().into_os_string(),
            runtime: None,
            image: "fake-cyber:test".to_string(),
        };
        // Detection and check_tools only inspect executable metadata; they
        // never execute a package manager or any install command.
        let (_, text) = check(&project, &env, &Filter::default()).unwrap();
        assert!(text.contains(INSTALL_POLICY), "{text}");
        assert!(!marker.exists(), "check_tools must not run any binary");
        let catalog = load_catalog().unwrap();
        for tool in &catalog.tools {
            for (distro, command) in &tool.install {
                assert!(!command.trim().is_empty());
                let verdict = evaluate_command(&Rules::default(), &NetGuard::closed(), command);
                assert!(
                    matches!(verdict, Verdict::Confirm(_) | Verdict::Deny(_)),
                    "{tool_name} {distro} install hint {command:?} must not run without approval: {verdict:?}",
                    tool_name = tool.name
                );
                assert!(!marker.exists(), "install hint {command:?} was executed");
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_protocol_ignores_noise_and_validates_binary_names() {
        let root = temp_dir("toolchain-parse");
        let catalog = load_catalog().unwrap();
        let binaries = catalog_binaries(&catalog);
        assert!(binaries.contains(&"semgrep".to_string()));
        assert!(binaries.contains(&"dani-cyber-http".to_string()));
        let command = probe_command(&binaries);
        assert!(command.contains("'semgrep'"), "{command}");
        assert!(command.contains("'dani-cyber-http'"), "{command}");
        assert!(command.ends_with("exit 0"), "{command}");

        let parsed = parse_probe("warning\nDANI_TOOL:semgrep\nnoise\nDANI_TOOL:\nDANI_TOOL:curl\n");
        assert_eq!(parsed, ["semgrep", "curl"]);
        let found = map_found(&catalog, &parsed);
        assert_eq!(found.get("semgrep").map(String::as_str), Some("semgrep"));
        assert_eq!(found.get("curl").map(String::as_str), Some("curl"));
        let _ = root;
    }
}
