//! Sandboxed execution for cyber tools: run commands in a fresh container
//! instead of on the host.
//!
//! Podman is preferred (rootless Podman maps the host user into the container),
//! with Docker as the fallback. If neither is found the caller must ask the
//! user before falling back to the host; dani never installs packages, pulls or
//! builds images silently.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::process;
pub use crate::process::Output;
use crate::question;

/// Where the workspace is mounted inside the container.
pub const WORKSPACE_TARGET: &str = "/workspace";
/// Where the engagement directory is mounted inside the container.
pub const ENGAGEMENT_TARGET: &str = "/engagement";
/// Default container image, built from `assets/cyber/Containerfile`.
pub const DEFAULT_IMAGE: &str = "localhost/dani-cyber:latest";
/// Non-root identity used inside the container.
pub const CONTAINER_UID: u32 = 1000;
pub const CONTAINER_GID: u32 = 1000;
/// Answer label that lets this chat run commands on the host.
pub const HOST_CONSENT_LABEL: &str = "Run on host";
/// Recommended answer to the sandbox consent question.
pub const STOP_LABEL: &str = "Stop; show setup guidance (Recommended)";

const TMPFS: &str = "/tmp:rw,noexec,nosuid,nodev,size=256m,mode=1777";
const CONTAINER_PREFIX: &str = "dani-cyber";
const DEFAULT_PIDS: u32 = 256;
const DEFAULT_MEMORY_MB: u64 = 2048;
const DEFAULT_CPUS: &str = "2.0";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// Upper bound for the read-only `image exists` / `image inspect` check.
const IMAGE_CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const CONTAINERFILE_BUILD_HINT: &str = "assets/cyber/Containerfile";

/// A container program found on `PATH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeKind {
    Podman,
    Docker,
}

impl RuntimeKind {
    pub fn name(self) -> &'static str {
        match self {
            RuntimeKind::Podman => "podman",
            RuntimeKind::Docker => "docker",
        }
    }
}

/// A detected runtime: its kind and the absolute path of its CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Runtime {
    kind: RuntimeKind,
    program: PathBuf,
}

impl Runtime {
    /// Detects Podman first, then Docker, on the current `PATH`.
    pub fn detect() -> Option<Runtime> {
        Runtime::detect_in(&std::env::var_os("PATH")?)
    }

    /// Detects a runtime by probing the directories in `path`.
    pub fn detect_in(path: &OsStr) -> Option<Runtime> {
        for kind in [RuntimeKind::Podman, RuntimeKind::Docker] {
            if let Some(runtime) = Runtime::detect_kind_in(kind, path) {
                return Some(runtime);
            }
        }
        None
    }

    /// Detects only `kind`, never falling back to the other runtime.
    pub fn detect_kind_in(kind: RuntimeKind, path: &OsStr) -> Option<Runtime> {
        for dir in std::env::split_paths(path) {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join(kind.name());
            let Ok(metadata) = fs::metadata(&candidate) else {
                continue;
            };
            if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
                return Some(Runtime { kind, program: candidate });
            }
        }
        None
    }

    pub fn kind(&self) -> RuntimeKind {
        self.kind
    }

    pub fn name(&self) -> &'static str {
        self.kind.name()
    }

    pub fn program(&self) -> &Path {
        &self.program
    }
}

/// How `[sandbox] runtime` selects a runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuntimeChoice {
    #[default]
    Auto,
    Podman,
    Docker,
    Host,
}

impl RuntimeChoice {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(RuntimeChoice::Auto),
            "podman" => Ok(RuntimeChoice::Podman),
            "docker" => Ok(RuntimeChoice::Docker),
            "host" => Ok(RuntimeChoice::Host),
            other => Err(format!(
                "unknown sandbox runtime {other:?}; use \"auto\", \"podman\", \"docker\" or \"host\""
            )),
        }
    }

    pub fn resolve(self) -> Option<Runtime> {
        match self {
            RuntimeChoice::Auto => Runtime::detect(),
            _ => {
                let path = std::env::var_os("PATH")?;
                self.resolve_in(&path)
            }
        }
    }

    pub fn resolve_in(self, path: &OsStr) -> Option<Runtime> {
        match self {
            RuntimeChoice::Auto => Runtime::detect_in(path),
            RuntimeChoice::Podman => Runtime::detect_kind_in(RuntimeKind::Podman, path),
            RuntimeChoice::Docker => Runtime::detect_kind_in(RuntimeKind::Docker, path),
            RuntimeChoice::Host => None,
        }
    }
}

/// Whether this chat consented to running on the host when no runtime exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Consent {
    /// Not asked yet.
    #[default]
    Unasked,
    /// The user picked "Run on host" for this chat.
    Host,
    /// The user chose to stop and see setup guidance.
    Stopped,
}

/// Resolved `[sandbox]` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub choice: RuntimeChoice,
    pub image: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { choice: RuntimeChoice::Auto, image: DEFAULT_IMAGE.to_string() }
    }
}

impl Settings {
    /// Reads `[sandbox] runtime` and `[sandbox] image` from the config.
    pub fn from_config(config: &Config) -> Result<Settings, String> {
        let choice = match config.sandbox.runtime.as_deref() {
            Some(value) => RuntimeChoice::parse(value)?,
            None => RuntimeChoice::Auto,
        };
        let image = config
            .sandbox
            .image
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(DEFAULT_IMAGE)
            .to_string();
        Ok(Settings { choice, image })
    }

    pub fn resolve(&self) -> Option<Runtime> {
        self.choice.resolve()
    }

    #[cfg(test)]
    pub fn resolve_in(&self, path: &OsStr) -> Option<Runtime> {
        self.choice.resolve_in(path)
    }

    /// Actionable steps to install a runtime, or how to allow host execution.
    pub fn guidance(&self) -> String {
        missing_runtime_guidance(self.choice)
    }

    /// Decides how a cyber command runs given the detected runtime and the
    /// chat's consent state. An explicit `host` config or a host consent runs
    /// on the host; a missing runtime otherwise asks the user first.
    pub fn decide(&self, runtime: Option<Runtime>, consent: Consent) -> Decision {
        if self.choice == RuntimeChoice::Host {
            return Decision::Host;
        }
        match runtime {
            Some(runtime) => Decision::Sandbox(runtime),
            None => match consent {
                Consent::Host => Decision::Host,
                Consent::Stopped => Decision::Refuse(self.guidance()),
                Consent::Unasked => Decision::Ask,
            },
        }
    }
}

/// What to do with a cyber command before running it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Run on the host (explicit config or explicit user consent).
    Host,
    /// Run inside the detected runtime.
    Sandbox(Runtime),
    /// No runtime: ask the user for consent first.
    Ask,
    /// Do not run; return this setup guidance.
    Refuse(String),
}

/// Setup guidance for a missing runtime.
pub fn missing_runtime_guidance(choice: RuntimeChoice) -> String {
    let header = match choice {
        RuntimeChoice::Podman => {
            "The configured sandbox runtime \"podman\" was not found on PATH (no Docker \
             fallback is used when a runtime is named explicitly)."
        }
        RuntimeChoice::Docker => {
            "The configured sandbox runtime \"docker\" was not found on PATH (no Podman \
             fallback is used when a runtime is named explicitly)."
        }
        RuntimeChoice::Auto => {
            "No container runtime was found on PATH for cyber commands (dani prefers \
             rootless Podman and falls back to Docker)."
        }
        RuntimeChoice::Host => "The sandbox runtime is configured as \"host\".",
    };
    if choice == RuntimeChoice::Host {
        return header.to_string();
    }
    format!(
        "{header}\n\
         Install rootless Podman (recommended):\n\
         - Ubuntu/Debian: sudo apt-get install -y podman\n\
         - Fedora: sudo dnf install -y podman\n\
         - Arch: sudo pacman -S podman\n\
         Or install Docker (Ubuntu/Debian package docker.io; other distros: \
         https://docs.docker.com/engine/install/).\n\
         dani never installs packages or changes your system. After installing, check \
         `podman --version` or `docker --version` and restart dani so it sees the new PATH.\n\
         To run cyber commands on the host without container isolation for this chat, choose \
         \"{HOST_CONSENT_LABEL}\" when asked, or set `[sandbox] runtime = \"host\"` in config.toml."
    )
}

/// The question shown when a cyber command needs a runtime but none is found.
pub fn consent_question() -> question::Question {
    question::Question {
        header: "Sandbox".to_string(),
        text: "No container runtime is available for cyber commands. Install Podman (preferred) \
               or Docker, or allow this chat to run commands on the host without a container."
            .to_string(),
        multi: false,
        options: vec![
            question::Choice {
                label: STOP_LABEL.to_string(),
                description: "Do not run the command; show setup guidance instead.".to_string(),
            },
            question::Choice {
                label: HOST_CONSENT_LABEL.to_string(),
                description: "Run cyber commands directly on the host for the rest of this chat \
                              (no container isolation)."
                    .to_string(),
            },
        ],
    }
}

/// True when the formatted question result picked `Run on host`.
pub fn answer_allows_host(result: &str) -> bool {
    let questions = [consent_question()];
    let Some(answers) = question::read_answers(&questions, result) else {
        return false;
    };
    let Some(Some(answer)) = answers.first() else {
        return false;
    };
    let answer = answer.split(" · note:").next().unwrap_or(answer).trim();
    answer == HOST_CONSENT_LABEL
}

/// A directory bind-mounted at a fixed container target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub source: PathBuf,
    pub target: String,
    pub read_only: bool,
}

impl Mount {
    /// The project folder, mounted at `/workspace`.
    pub fn workspace(path: impl AsRef<Path>, read_only: bool) -> Result<Mount, String> {
        Mount::new(path.as_ref(), WORKSPACE_TARGET, read_only)
    }

    /// The engagement directory, mounted at `/engagement`.
    pub fn engagement(path: impl AsRef<Path>, read_only: bool) -> Result<Mount, String> {
        Mount::new(path.as_ref(), ENGAGEMENT_TARGET, read_only)
    }

    fn new(source: &Path, target: &str, read_only: bool) -> Result<Mount, String> {
        let (source, _) = checked_source(source)?;
        if !source.is_dir() {
            return Err(format!("cannot mount {}: not a directory", source.display()));
        }
        Ok(Mount { source, target: target.to_string(), read_only })
    }

    fn file(source: &Path, target: &str) -> Result<Mount, String> {
        let (source, _text) = checked_source(source)?;
        if !source.is_file() {
            return Err(format!("cannot mount {}: not a file", source.display()));
        }
        Ok(Mount { source, target: target.to_string(), read_only: true })
    }
}

fn checked_source(source: &Path) -> Result<(PathBuf, String), String> {
    let source = fs::canonicalize(source)
        .map_err(|err| format!("cannot mount {}: {err}", source.display()))?;
    let text = source
        .to_str()
        .ok_or_else(|| format!("cannot mount {}: path is not valid UTF-8", source.display()))?
        .to_string();
    if text.contains(',') || text.contains('\n') || text.contains('\0') {
        return Err(format!(
            "cannot mount {text:?}: path contains a character the runtime's --mount \
             option cannot carry"
        ));
    }
    Ok((source, text))
}

/// The default mounts with the default trusted state root.
#[cfg(test)]
pub fn default_mounts(cwd: &Path) -> Result<Vec<Mount>, String> {
    default_mounts_with_state(cwd, &crate::scope::default_state_root())
}

/// The source-audit mounts: [`default_mounts_with_state`] with the project
/// read-only, leaving only `/engagement` writable. The engagement directory
/// must be a real folder of the project: repository content is untrusted, and
/// a symlinked `.dani` would turn it into a writable view of something else.
pub fn source_mounts(cwd: &Path, state_root: &Path) -> Result<Vec<Mount>, String> {
    source_engagement_dir(cwd)?;
    let mut mounts = default_mounts_with_state(cwd, state_root)?;
    for mount in &mut mounts {
        if mount.target != ENGAGEMENT_TARGET {
            mount.read_only = true;
        }
    }
    Ok(mounts)
}

/// `<cwd>/.dani/cyber`, refused when it or a directory dani writes into is a
/// symlink or a file.
pub fn source_engagement_dir(cwd: &Path) -> Result<PathBuf, String> {
    let workspace = fs::canonicalize(cwd)
        .map_err(|err| format!("cannot use {}: {err}", cwd.display()))?;
    let real = |path: PathBuf| {
        if fs::symlink_metadata(&path).is_ok_and(|meta| !meta.is_dir()) {
            return Err(format!("{} must be a real directory, not a link or file", path.display()));
        }
        Ok(path)
    };
    let dir = real(real(workspace.join(".dani"))?.join("cyber"))?;
    for sub in ["evidence", "pocs", "runs"] {
        real(dir.join(sub))?;
    }
    Ok(dir)
}

/// Whether a host file tool may write `path` for a source audit: under the
/// engagement directory, with no `..` or symlink on the way.
pub fn source_writable(cwd: &Path, path: &str) -> bool {
    let (Ok(dir), Ok(workspace)) = (source_engagement_dir(cwd), fs::canonicalize(cwd)) else {
        return false;
    };
    let full = workspace.join(path);
    let Ok(rest) = full.strip_prefix(&dir) else {
        return false;
    };
    let mut current = dir.clone();
    rest.components().all(|part| {
        current.push(part);
        matches!(part, std::path::Component::Normal(_))
            && !fs::symlink_metadata(&current).is_ok_and(|meta| meta.file_type().is_symlink())
    })
}

/// The default mounts: the workspace read-write at `/workspace`, and
/// `<cwd>/.dani/cyber` at `/engagement` (created when missing) as writable
/// working data for findings, coverage and evidence. The authoritative scope
/// lives in the host cyber state directory and is never mounted; mounting a
/// path that overlaps it is refused. Existing project-local import templates
/// (`engagement.toml`) are mounted read-only over both views as extra
/// protection, though they carry no authority until explicitly imported.
pub fn default_mounts_with_state(cwd: &Path, state_root: &Path) -> Result<Vec<Mount>, String> {
    let workspace = fs::canonicalize(cwd)
        .map_err(|err| format!("cannot mount {}: {err}", cwd.display()))?;
    if crate::scope::mount_overlaps_trusted_state(&workspace, state_root) {
        return Err(format!(
            "refusing to mount {} into the sandbox: it overlaps the trusted cyber state \
             directory {}; choose a project folder outside the state directory",
            workspace.display(),
            state_root.display()
        ));
    }
    let engagement_dir = workspace.join(".dani").join("cyber");
    fs::create_dir_all(&engagement_dir).map_err(|err| {
        format!("cannot create engagement directory {}: {err}", engagement_dir.display())
    })?;
    if crate::scope::mount_overlaps_trusted_state(&engagement_dir, state_root) {
        return Err(format!(
            "refusing to mount {} into the sandbox: it overlaps the trusted cyber state \
             directory {}",
            engagement_dir.display(),
            state_root.display()
        ));
    }
    let mut mounts = vec![
        Mount::workspace(&workspace, false)?,
        Mount::engagement(&engagement_dir, false)?,
    ];
    for (relative, source) in engagement_file_mounts(&engagement_dir)? {
        let workspace_target = format!("{WORKSPACE_TARGET}/.dani/cyber/{relative}");
        let engagement_target = format!("{ENGAGEMENT_TARGET}/{relative}");
        mounts.push(Mount::file(&source, &workspace_target)?);
        mounts.push(Mount::file(&source, &engagement_target)?);
    }
    Ok(mounts)
}

/// Existing project-local engagement import templates under
/// `<cwd>/.dani/cyber`: relative paths (`engagement.toml` or
/// `<id>/engagement.toml`) and host paths, sorted.
fn engagement_file_mounts(engagement_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let root = engagement_dir.join("engagement.toml");
    if root.is_file() {
        files.push(("engagement.toml".to_string(), root));
    }
    let entries = match fs::read_dir(engagement_dir) {
        Ok(entries) => entries,
        Err(err) => {
            return Err(format!(
                "cannot list engagement directory {}: {err}",
                engagement_dir.display()
            ));
        }
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let file = dir.join("engagement.toml");
        if !file.is_file() {
            continue;
        }
        let Some(name) = dir.file_name().and_then(|name| name.to_str()) else {
            return Err(format!(
                "engagement directory {} is not valid UTF-8 and cannot be mounted read-only",
                dir.display()
            ));
        };
        if name.contains('/') || name.contains(',') || name.contains('\n') {
            return Err(format!(
                "engagement directory {name:?} contains a character that cannot be mounted \
                 read-only"
            ));
        }
        files.push((format!("{name}/engagement.toml"), file));
    }
    files.sort();
    Ok(files)
}

/// Where a sandboxed container finds the egress gate directory and socket.
pub const EGRESS_TARGET: &str = "/run/dani-egress";
pub const EGRESS_SOCKET: &str = "/run/dani-egress/proxy.sock";
/// Local proxy port inside the container's own loopback (linked to the
/// mounted Unix socket with `socat`).
pub const EGRESS_PORT: u16 = 3128;

/// Network policy for a sandboxed command.
///
/// `None` is used for untargeted audits (source mode) and whenever no
/// engagement scope exists: the container gets `--network=none` with no way
/// out. `Egress` is used for targeted blackbox/greybox engagements: the
/// container still has `--network=none`, so the only way out is a scope-
/// enforcing proxy on the host, reached through a read-only bind-mounted Unix
/// socket at `/run/dani-egress/proxy.sock`. Inside the container `socat`
/// exposes that socket as the HTTP proxy on `127.0.0.1:3128` and the proxy
/// environment variables point tools at it. Tools that ignore the proxy
/// variables cannot connect anywhere (fail closed); the socket is served by
/// `netguard::EgressGate`, which checks scope, DNS pinning and redirects.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NetPolicy {
    #[default]
    None,
    Egress { gate_dir: PathBuf },
}

/// Resource limits applied to every sandboxed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub pids: u32,
    pub memory_mb: u64,
    pub cpus: String,
    pub timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            pids: DEFAULT_PIDS,
            memory_mb: DEFAULT_MEMORY_MB,
            cpus: DEFAULT_CPUS.to_string(),
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// A container runtime and image used to run commands in isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sandbox {
    runtime: Runtime,
    image: String,
}

impl Sandbox {
    pub fn new(runtime: Runtime, image: impl Into<String>) -> Self {
        Sandbox { runtime, image: image.into() }
    }

    /// Runs `command` in a fresh container, or returns setup guidance when the
    /// image is not present locally. The runtime CLI is never asked to pull
    /// the image, and the container is removed on exit.
    pub fn run(
        &self,
        command: &str,
        mounts: &[Mount],
        net_policy: NetPolicy,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<Output, String> {
        if !self.image_available()? {
            return Err(self.missing_image_guidance());
        }
        let name = container_name();
        let argv = self.argv(command, mounts, net_policy, limits, &name)?;
        let mut cli = Command::new(&argv[0]);
        cli.args(&argv[1..]);
        let output = process::output(&mut cli, limits.timeout, cancel)
            .map_err(|err| format!("failed to run {}: {err}", self.runtime.name()))?;
        // process::output kills the CLI process group on cancellation or
        // timeout; the container itself may live in the runtime daemon, so
        // remove it by name as a best effort.
        if matches!(output.code, None | Some(124)) {
            self.remove_container(&name);
        }
        Ok(output)
    }

    /// True when the image exists in the local store (no network is used).
    pub fn image_available(&self) -> Result<bool, String> {
        let mut command = Command::new(self.runtime.program());
        match self.runtime.kind() {
            RuntimeKind::Podman => {
                command.args(["image", "exists", self.image.as_str()]);
            }
            RuntimeKind::Docker => {
                command.args(["image", "inspect", "--format={{.Id}}", self.image.as_str()]);
            }
        }
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let cancel = AtomicBool::new(false);
        let output = process::output(&mut command, IMAGE_CHECK_TIMEOUT, &cancel).map_err(|err| {
            format!(
                "failed to check for image {} with {}: {err}",
                self.image,
                self.runtime.name()
            )
        })?;
        if output.code == Some(124) {
            return Err(format!(
                "timed out after {}s checking for image {} with {}",
                IMAGE_CHECK_TIMEOUT.as_secs(),
                self.image,
                self.runtime.name()
            ));
        }
        Ok(output.code == Some(0))
    }

    /// Build steps the user can run when the image is missing.
    pub fn missing_image_guidance(&self) -> String {
        let runtime = self.runtime.name();
        format!(
            "Container image {} is not available locally for {runtime}. dani never pulls or \
             builds images on its own.\n\
             Build the image once from the recipe, in the dani source folder:\n  \
             {runtime} build -t {image} -f {CONTAINERFILE_BUILD_HINT} .\n\
             Then retry. To use an image you already have, set `[sandbox] image = \"...\"` in \
             config.toml.",
            self.image,
            image = self.image,
        )
    }

    /// The complete argv used for a container run, including the runtime
    /// program at index 0. Exposed so tests and the future audit log can check
    /// the exact isolation flags.
    pub fn argv(
        &self,
        command: &str,
        mounts: &[Mount],
        net_policy: NetPolicy,
        limits: &Limits,
        name: &str,
    ) -> Result<Vec<String>, String> {
        if self.image.trim().is_empty() {
            return Err("sandbox image is empty".to_string());
        }
        if name.is_empty()
            || !name.chars().all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch))
        {
            return Err(format!("invalid container name {name:?}"));
        }
        if limits.pids == 0 || limits.memory_mb == 0 {
            return Err("sandbox limits must be positive".to_string());
        }
        let cpus = limits.cpus.trim();
        if !cpus.parse::<f32>().is_ok_and(|cpus| cpus > 0.0) {
            return Err(format!("invalid sandbox cpu limit {:?}", limits.cpus));
        }
        let program = self.runtime.program().to_str().ok_or_else(|| {
            format!("runtime path {} is not valid UTF-8", self.runtime.program().display())
        })?;

        let mut argv = vec![
            program.to_string(),
            "run".to_string(),
            "--rm".to_string(),
            "--pull=never".to_string(),
            "--name".to_string(),
            name.to_string(),
            "--read-only".to_string(),
        ];
        if self.runtime.kind() == RuntimeKind::Podman {
            // Podman's read-only mode mounts writable tmpfs on /dev, /dev/shm,
            // /run, /tmp and /var/tmp by default; keep only our /tmp tmpfs.
            argv.push("--read-only-tmpfs=false".to_string());
        }
        for arg in [
            "--tmpfs",
            TMPFS,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--network=none",
        ] {
            argv.push(arg.to_string());
        }
        argv.push(format!("--pids-limit={}", limits.pids));
        argv.push(format!("--memory={}m", limits.memory_mb));
        argv.push(format!("--cpus={cpus}"));
        argv.extend(identity_args(
            self.runtime.kind(),
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() },
        ));
        for arg in ["--env", "HOME=/tmp", "--workdir", WORKSPACE_TARGET] {
            argv.push(arg.to_string());
        }
        if let NetPolicy::Egress { gate_dir } = &net_policy {
            let proxy = format!("http://127.0.0.1:{EGRESS_PORT}");
            for key in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ] {
                argv.push("--env".to_string());
                argv.push(format!("{key}={proxy}"));
            }
            let _ = gate_dir;
            // Tells the dani-cyber helpers to use the proxy, never a direct
            // socket.
            argv.push("--env".to_string());
            argv.push("DANI_CYBER_EGRESS=1".to_string());
        }
        // The ledger of this project inside the `/engagement` mount.
        if mounts.iter().any(|mount| mount.target == ENGAGEMENT_TARGET)
            && let Some(workspace) = mounts.iter().find(|mount| mount.target == WORKSPACE_TARGET)
        {
            let id = crate::scope::project_engagement_id(&workspace.source);
            argv.push("--env".to_string());
            argv.push(format!("DANI_ENGAGEMENT_DIR={ENGAGEMENT_TARGET}/{id}"));
        }
        let mut targets: Vec<&str> = Vec::new();
        for mount in mounts {
            let source = mount.source.to_str().ok_or_else(|| {
                format!("cannot mount {}: path is not valid UTF-8", mount.source.display())
            })?;
            if !mount.source.is_absolute() {
                return Err(format!("cannot mount {}: not an absolute path", mount.source.display()));
            }
            if !mount.target.starts_with('/')
                || mount.target.contains(',')
                || mount.target.contains('\n')
            {
                return Err(format!("invalid mount target {:?}", mount.target));
            }
            if source.contains(',') || source.contains('\n') {
                return Err(format!(
                    "cannot mount {source:?}: path contains a character the runtime's --mount \
                     option cannot carry"
                ));
            }
            if targets.contains(&mount.target.as_str()) {
                return Err(format!("duplicate mount target {}", mount.target));
            }
            targets.push(mount.target.as_str());
            let mut option = format!("type=bind,source={source},target={}", mount.target);
            if mount.read_only {
                option.push_str(",readonly");
            }
            argv.push("--mount".to_string());
            argv.push(option);
        }
        if let NetPolicy::Egress { gate_dir } = &net_policy {
            let source = validate_egress_gate_dir(gate_dir)?;
            if targets.contains(&EGRESS_TARGET) {
                return Err(format!("duplicate mount target {EGRESS_TARGET}"));
            }
            argv.push("--mount".to_string());
            argv.push(format!("type=bind,source={source},target={EGRESS_TARGET},readonly"));
        }
        argv.push(self.image.trim().to_string());
        argv.push("sh".to_string());
        argv.push("-c".to_string());
        match &net_policy {
            NetPolicy::None => argv.push(command.to_string()),
            NetPolicy::Egress { .. } => argv.push(egress_command(command)),
        }
        Ok(argv)
    }

    fn remove_container(&self, name: &str) {
        let mut command = Command::new(self.runtime.program());
        command.args(["rm", "-f", name]);
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let never = AtomicBool::new(false);
        let _ = process::output(&mut command, Duration::from_secs(10), &never);
    }
}

/// Validates the host directory that holds `proxy.sock` and returns its
/// canonical path for the `--mount` option.
fn validate_egress_gate_dir(gate_dir: &Path) -> Result<String, String> {
    let canonical = fs::canonicalize(gate_dir).map_err(|err| {
        format!("cannot mount egress gate directory {}: {err}", gate_dir.display())
    })?;
    if !canonical.is_dir() {
        return Err(format!(
            "cannot mount egress gate directory {}: not a directory",
            gate_dir.display()
        ));
    }
    let socket = canonical.join(crate::netguard::GATE_SOCKET_FILE);
    if !socket.exists() {
        return Err(format!("egress gate socket {} is missing", socket.display()));
    }
    let text = canonical.to_str().ok_or_else(|| {
        format!("cannot mount {}: path is not valid UTF-8", canonical.display())
    })?;
    if text.contains(',') || text.contains('\n') || text.contains('\0') {
        return Err(format!(
            "cannot mount {text:?}: path contains a character the runtime's --mount option \
             cannot carry"
        ));
    }
    Ok(text.to_string())
}

/// The in-container entry command for targeted egress: start the `socat`
/// loopback-to-Unix-socket bridge, then run the user command. If `socat` or
/// the socket is missing, tools cannot use the proxy and fail closed.
fn egress_command(command: &str) -> String {
    format!(
        "socat TCP-LISTEN:{EGRESS_PORT},bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:{EGRESS_SOCKET} \
         >/dev/null 2>&1 & sleep 0.1; exec sh -c {}",
        shell_quote(command)
    )
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Runs as the calling user inside rootless Podman via `--userns=keep-id`
/// plus an explicit `--user`, so the bind-mounted workspace stays writable.
/// Podman 5.x's `keep-id` does not override an image `USER` (the image here
/// has `USER 1000:1000`), which would run as container UID 1000 on a host
/// whose user is not 1000 and make the host-owned bind mounts read-only; the
/// explicit `--user` fixes that and is harmless on Podman 6.x. Docker and
/// rootful Podman map an explicit non-root uid/gid. The container never runs
/// as root. Running dani as root is not a supported path: the host-owned
/// workspace would still be owned by root inside the container.
fn identity_args(kind: RuntimeKind, euid: u32, egid: u32) -> Vec<String> {
    if kind == RuntimeKind::Podman && euid != 0 {
        vec![
            "--userns=keep-id".to_string(),
            "--user".to_string(),
            format!("{euid}:{egid}"),
        ]
    } else if euid != 0 {
        vec!["--user".to_string(), format!("{euid}:{egid}")]
    } else {
        vec!["--user".to_string(), format!("{CONTAINER_UID}:{CONTAINER_GID}")]
    }
}

fn container_name() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("{CONTAINER_PREFIX}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A per-test folder under the system temp directory.
    pub fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dani-sandbox-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Writes an executable shell script at `dir/name`.
    pub fn put_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// A fake podman/docker CLI that logs its argv (tab-separated per call
    /// in `log`) and answers image checks and runs without a container.
    pub fn fake_runtime_script(log: &Path, image_ok: bool) -> String {
        let log = log.display().to_string().replace('\'', "'\\''");
        let image_exit = if image_ok { 0 } else { 1 };
        format!(
            "#!/bin/sh\n\
             log='{log}'\n\
             printf 'CALL' >> \"$log\"\n\
             for arg in \"$@\"; do printf '\\t%s' \"$arg\" >> \"$log\"; done\n\
             printf '\\n' >> \"$log\"\n\
             case \"$1\" in\n\
               image) exit {image_exit} ;;\n\
               run)\n\
                 printf 'fake-stdout\\n'\n\
                 printf 'fake-stderr\\n' >&2\n\
                 exit 0 ;;\n\
               rm) exit 0 ;;\n\
             esac\n\
             exit 1\n"
        )
    }

    /// Parsed invocations logged by a fake runtime script.
    pub fn calls(log: &Path) -> Vec<Vec<String>> {
        fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|line| line.split('\t').skip(1).map(str::to_string).collect())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{calls, fake_runtime_script, put_script, temp_dir};
    use super::*;
    use crate::config::SandboxSettings;
    use crate::question::Prompt;

    fn strs(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn runtime(kind: RuntimeKind, program: &str) -> Runtime {
        Runtime { kind, program: PathBuf::from(program) }
    }

    #[test]
    fn detect_prefers_podman_then_falls_back_to_docker() {
        let root = temp_dir("detect");
        let first = root.join("first");
        let second = root.join("second");
        put_script(&first, "docker", "#!/bin/sh\nexit 0\n");
        put_script(&second, "podman", "#!/bin/sh\nexit 0\n");
        // A non-executable podman earlier on PATH is skipped.
        put_script(&first, "podman", "#!/bin/sh\nexit 0\n");
        fs::set_permissions(first.join("podman"), fs::Permissions::from_mode(0o644)).unwrap();
        let path = format!("{}:{}", first.display(), second.display());

        let found = Runtime::detect_in(OsStr::new(&path)).expect("podman in second dir");
        assert_eq!(found.kind(), RuntimeKind::Podman);
        assert_eq!(found.program(), second.join("podman"));

        // Podman wins over Docker even when Docker is earlier on PATH.
        fs::remove_file(second.join("podman")).unwrap();
        let found = Runtime::detect_in(OsStr::new(&path)).expect("docker fallback");
        assert_eq!(found.kind(), RuntimeKind::Docker);
        assert_eq!(found.program(), first.join("docker"));

        // Explicit choices never fall back to the other runtime.
        assert!(RuntimeChoice::Podman.resolve_in(OsStr::new(&path)).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn explicit_runtime_choice_never_falls_back_to_the_other() {
        let root = temp_dir("explicit");
        let bin = root.join("bin");
        put_script(&bin, "docker", "#!/bin/sh\nexit 0\n");
        let path = bin.as_os_str();
        assert!(RuntimeChoice::Podman.resolve_in(path).is_none());
        let docker = RuntimeChoice::Docker.resolve_in(path).expect("explicit docker");
        assert_eq!(docker.kind(), RuntimeKind::Docker);
        let auto = RuntimeChoice::Auto.resolve_in(path).expect("auto docker fallback");
        assert_eq!(auto.kind(), RuntimeKind::Docker);
        assert!(RuntimeChoice::Host.resolve_in(path).is_none());

        // Only non-executable candidates: none found.
        put_script(&bin, "podman", "#!/bin/sh\nexit 0\n");
        fs::set_permissions(bin.join("podman"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(RuntimeChoice::Podman.resolve_in(path).is_none());
        assert_eq!(RuntimeChoice::Auto.resolve_in(path).map(|r| r.kind()), Some(RuntimeKind::Docker));

        // Relative and empty PATH entries are ignored.
        let relative = format!("bin::{}", bin.display());
        assert_eq!(RuntimeChoice::Auto.resolve_in(OsStr::new(&relative)).map(|r| r.kind()), Some(RuntimeKind::Docker));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn identity_args_never_run_as_container_root() {
        assert_eq!(
            identity_args(RuntimeKind::Podman, 1000, 1000),
            strs(&["--userns=keep-id", "--user", "1000:1000"])
        );
        assert_eq!(
            identity_args(RuntimeKind::Podman, 0, 0),
            strs(&["--user", "1000:1000"])
        );
        assert_eq!(
            identity_args(RuntimeKind::Docker, 1234, 5678),
            strs(&["--user", "1234:5678"])
        );
        assert_eq!(identity_args(RuntimeKind::Docker, 0, 0), strs(&["--user", "1000:1000"]));
    }

    #[test]
    fn rootless_podman_user_overrides_the_image_user_for_non_1000_hosts() {
        // Podman 5.x leaves the image USER 1000 in place with only keep-id,
        // breaking bind mounts for hosts whose uid is not 1000. The explicit
        // --user makes the process run as the host uid instead.
        let args = identity_args(RuntimeKind::Podman, 1001, 1002);
        assert_eq!(args, strs(&["--userns=keep-id", "--user", "1001:1002"]));
    }

    #[test]
    fn podman_argv_has_isolation_and_fixed_mounts() {
        let root = temp_dir("argv-podman");
        let workspace = root.join("project");
        let engagement = root.join("engagement");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&engagement).unwrap();
        let mounts = vec![
            Mount::workspace(&workspace, false).unwrap(),
            Mount::engagement(&engagement, true).unwrap(),
        ];
        let sandbox = Sandbox::new(runtime(RuntimeKind::Podman, "/usr/bin/podman"), DEFAULT_IMAGE);
        let argv = sandbox
            .argv("echo hi", &mounts, NetPolicy::None, &Limits::default(), "dani-test")
            .unwrap();

        assert_eq!(&argv[0..6], strs(&["/usr/bin/podman", "run", "--rm", "--pull=never", "--name", "dani-test"]));
        for flag in [
            "--read-only",
            "--read-only-tmpfs=false",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--network=none",
            "--pids-limit=256",
            "--memory=2048m",
            "--cpus=2.0",
        ] {
            assert!(argv.contains(&flag.to_string()), "argv lacks {flag}: {argv:?}");
        }
        let tmpfs = argv.iter().position(|arg| arg == "--tmpfs").expect("tmpfs flag");
        assert_eq!(argv[tmpfs + 1], "/tmp:rw,noexec,nosuid,nodev,size=256m,mode=1777");
        let env = argv.iter().position(|arg| arg == "--env").expect("env flag");
        assert_eq!(argv[env + 1], "HOME=/tmp");
        let workdir = argv.iter().position(|arg| arg == "--workdir").expect("workdir flag");
        assert_eq!(argv[workdir + 1], "/workspace");

        let source = fs::canonicalize(&workspace).unwrap();
        let engagement = fs::canonicalize(&engagement).unwrap();
        assert!(argv.contains(&format!(
            "type=bind,source={},target=/workspace",
            source.display()
        )));
        assert!(argv.contains(&format!(
            "type=bind,source={},target=/engagement,readonly",
            engagement.display()
        )));

        // Identity: rootless Podman uses keep-id plus an explicit --user so
        // the image USER 1000 does not win on Podman 5.x.
        let euid = unsafe { libc::geteuid() };
        let user = argv.iter().position(|arg| arg == "--user").expect("--user");
        if euid != 0 {
            assert!(argv.contains(&"--userns=keep-id".to_string()));
            let egid = unsafe { libc::getegid() };
            assert_eq!(argv[user + 1], format!("{euid}:{egid}"));
        } else {
            assert_eq!(argv[user + 1], "1000:1000");
        }

        // Image precedes the command.
        let image = argv.iter().position(|arg| arg == DEFAULT_IMAGE).expect("image");
        assert_eq!(&argv[image + 1..], strs(&["sh", "-c", "echo hi"]));
        assert!(!argv.iter().any(|arg| arg.starts_with("--network=") && arg != "--network=none"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn docker_argv_uses_user_and_no_podman_only_flags() {
        let root = temp_dir("argv-docker");
        let workspace = root.join("project");
        fs::create_dir_all(&workspace).unwrap();
        let mounts = vec![Mount::workspace(&workspace, false).unwrap()];
        let sandbox = Sandbox::new(runtime(RuntimeKind::Docker, "/usr/bin/docker"), "my/image:1");
        let argv = sandbox
            .argv("id", &mounts, NetPolicy::None, &Limits::default(), "dani-docker")
            .unwrap();
        assert_eq!(argv[0], "/usr/bin/docker");
        assert!(!argv.contains(&"--read-only-tmpfs=false".to_string()));
        assert!(!argv.contains(&"--userns=keep-id".to_string()));
        let user = argv.iter().position(|arg| arg == "--user").expect("--user");
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        let expected = if euid != 0 { format!("{euid}:{egid}") } else { "1000:1000".to_string() };
        assert_eq!(argv[user + 1], expected);
        assert!(argv.contains(&"--network=none".to_string()));
        assert!(argv.contains(&"--read-only".to_string()));
        let image = argv.iter().position(|arg| arg == "my/image:1").expect("image");
        assert_eq!(&argv[image + 1..], strs(&["sh", "-c", "id"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mounts_never_expose_the_trusted_state_directory() {
        let root = temp_dir("state-overlap");
        let state = root.join("state");
        let project = root.join("project");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(&project).unwrap();

        // A project inside the state directory is refused.
        let inside = state.join("engagements").join("proj");
        fs::create_dir_all(&inside).unwrap();
        let err = default_mounts_with_state(&inside, &state).unwrap_err();
        assert!(err.contains("overlaps the trusted cyber state directory"), "{err}");

        // A project that contains the state directory would expose it through
        // the workspace mount, so it is refused too.
        let err = default_mounts_with_state(&root, &state).unwrap_err();
        assert!(err.contains("overlaps the trusted cyber state directory"), "{err}");

        // Sibling project and state root work.
        let mounts = default_mounts_with_state(&project, &state).unwrap();
        assert_eq!(mounts.len(), 2);
        assert!(!mounts.iter().any(|mount| mount.source.starts_with(&state)));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn existing_scope_files_are_mounted_read_only_in_both_views() {
        let root = temp_dir("scope-file-mounts");
        let project = root.join("project");
        let cyber = project.join(".dani").join("cyber");
        fs::create_dir_all(cyber.join("acme")).unwrap();
        fs::write(cyber.join("engagement.toml"), "mode = \"source\"\n").unwrap();
        fs::write(cyber.join("acme").join("engagement.toml"), "mode = \"source\"\n").unwrap();
        fs::write(cyber.join("acme").join("notes.md"), "notes").unwrap();

        let mounts = default_mounts(&project).unwrap();
        let root_file = fs::canonicalize(cyber.join("engagement.toml")).unwrap();
        let acme_file = fs::canonicalize(cyber.join("acme").join("engagement.toml")).unwrap();
        for (source, target) in [
            (&root_file, "/workspace/.dani/cyber/engagement.toml"),
            (&root_file, "/engagement/engagement.toml"),
            (&acme_file, "/workspace/.dani/cyber/acme/engagement.toml"),
            (&acme_file, "/engagement/acme/engagement.toml"),
        ] {
            let mount = mounts
                .iter()
                .find(|mount| mount.target == target)
                .unwrap_or_else(|| panic!("missing mount {target}: {mounts:?}"));
            assert_eq!(&mount.source, source, "{target}");
            assert!(mount.read_only, "{target} must be read-only");
        }
        // The directory mounts themselves remain writable for findings and
        // evidence, and unrelated files are not mounted read-only.
        assert_eq!(mounts.iter().filter(|m| m.target == WORKSPACE_TARGET).count(), 1);
        assert!(!mounts.iter().any(|m| m.target.ends_with("notes.md")));
        assert!(!mounts.iter().find(|m| m.target == ENGAGEMENT_TARGET).unwrap().read_only);

        // With no engagement files there are no extra mounts.
        let plain = root.join("plain");
        fs::create_dir_all(&plain).unwrap();
        assert_eq!(default_mounts(&plain).unwrap().len(), 2);

        // The argv carries the read-only mounts in both views as well.
        let sandbox = Sandbox::new(runtime(RuntimeKind::Podman, "/usr/bin/podman"), DEFAULT_IMAGE);
        let argv = sandbox
            .argv("true", &mounts, NetPolicy::None, &Limits::default(), "scope-mounts")
            .unwrap();
        for target in [
            "/workspace/.dani/cyber/engagement.toml",
            "/engagement/engagement.toml",
            "/workspace/.dani/cyber/acme/engagement.toml",
            "/engagement/acme/engagement.toml",
        ] {
            assert!(
                argv.iter()
                    .any(|arg| arg.starts_with("type=bind,source=")
                        && arg.ends_with(&format!(",target={target},readonly"))),
                "argv lacks read-only {target}: {argv:?}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn egress_policy_mounts_the_gate_and_points_proxy_env_at_it() {
        let root = temp_dir("argv-egress");
        let workspace = root.join("project");
        let gate_dir = root.join("gate");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&gate_dir).unwrap();
        fs::write(gate_dir.join(crate::netguard::GATE_SOCKET_FILE), "").unwrap();
        let mounts = vec![Mount::workspace(&workspace, false).unwrap()];
        let sandbox = Sandbox::new(runtime(RuntimeKind::Podman, "/usr/bin/podman"), DEFAULT_IMAGE);
        let argv = sandbox
            .argv(
                "echo it's",
                &mounts,
                NetPolicy::Egress { gate_dir: gate_dir.clone() },
                &Limits::default(),
                "dani-egress",
            )
            .unwrap();

        // Egress keeps --network=none; the mounted gate is the only way out.
        assert!(argv.contains(&"--network=none".to_string()), "{argv:?}");
        assert!(!argv.iter().any(|arg| arg.starts_with("--network=") && arg != "--network=none"));
        let canonical = fs::canonicalize(&gate_dir).unwrap();
        assert!(
            argv.contains(&format!(
                "type=bind,source={},target={EGRESS_TARGET},readonly",
                canonical.display()
            )),
            "{argv:?}"
        );
        let proxy = format!("http://127.0.0.1:{EGRESS_PORT}");
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            assert!(
                argv.contains(&format!("{key}={proxy}")),
                "argv lacks {key}: {argv:?}"
            );
        }
        assert!(argv.contains(&"DANI_CYBER_EGRESS=1".to_string()), "{argv:?}");
        // Without an /engagement mount there is no ledger to point at.
        assert!(!argv.iter().any(|arg| arg.starts_with("DANI_ENGAGEMENT_DIR=")));
        let engagement = vec![
            Mount::workspace(&workspace, false).unwrap(),
            Mount::engagement(&workspace, false).unwrap(),
        ];
        let with_ledger = sandbox
            .argv("id", &engagement, NetPolicy::None, &Limits::default(), "n")
            .unwrap();
        let id = crate::scope::project_engagement_id(&workspace);
        assert!(with_ledger.contains(&format!("DANI_ENGAGEMENT_DIR=/engagement/{id}")));
        assert!(!with_ledger.contains(&"DANI_CYBER_EGRESS=1".to_string()));
        let image = argv.iter().position(|arg| arg == DEFAULT_IMAGE).expect("image");
        let tail = &argv[image + 1..];
        assert_eq!(&tail[..2], ["sh", "-c"]);
        let wrapper = &tail[2];
        assert!(wrapper.contains("socat TCP-LISTEN:3128"), "{wrapper}");
        assert!(wrapper.contains("UNIX-CONNECT:/run/dani-egress/proxy.sock"), "{wrapper}");
        assert!(wrapper.ends_with("exec sh -c 'echo it'\\''s'"), "{wrapper}");

        // Docker gets the same policy.
        let docker = Sandbox::new(runtime(RuntimeKind::Docker, "/usr/bin/docker"), "my/image:1");
        let argv = docker
            .argv(
                "id",
                &mounts,
                NetPolicy::Egress { gate_dir: gate_dir.clone() },
                &Limits::default(),
                "dani-docker-egress",
            )
            .unwrap();
        assert!(argv.contains(&"--network=none".to_string()));
        assert!(argv.iter().any(|arg| arg == &format!("HTTP_PROXY=http://127.0.0.1:{EGRESS_PORT}")));

        // A missing socket fails closed instead of running without a gate.
        let empty_gate = root.join("empty-gate");
        fs::create_dir_all(&empty_gate).unwrap();
        let err = sandbox
            .argv(
                "id",
                &mounts,
                NetPolicy::Egress { gate_dir: empty_gate },
                &Limits::default(),
                "n",
            )
            .unwrap_err();
        assert!(err.contains("egress gate socket") && err.contains("missing"), "{err}");
        let err = sandbox
            .argv(
                "id",
                &mounts,
                NetPolicy::Egress { gate_dir: root.join("missing-gate") },
                &Limits::default(),
                "n",
            )
            .unwrap_err();
        assert!(err.contains("cannot mount egress gate directory"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn argv_rejects_duplicate_targets_and_bad_limits() {
        let root = temp_dir("argv-invalid");
        let workspace = root.join("project");
        fs::create_dir_all(&workspace).unwrap();
        let mount = Mount::workspace(&workspace, false).unwrap();
        let sandbox = Sandbox::new(runtime(RuntimeKind::Podman, "/usr/bin/podman"), DEFAULT_IMAGE);

        let err = sandbox
            .argv("true", &[mount.clone(), mount], NetPolicy::None, &Limits::default(), "n")
            .unwrap_err();
        assert!(err.contains("duplicate mount target"), "{err}");

        for limits in [
            Limits { pids: 0, ..Limits::default() },
            Limits { memory_mb: 0, ..Limits::default() },
            Limits { cpus: "0".into(), ..Limits::default() },
            Limits { cpus: "lots".into(), ..Limits::default() },
        ] {
            assert!(sandbox.argv("true", &[], NetPolicy::None, &limits, "n").is_err());
        }
        let empty = Sandbox::new(runtime(RuntimeKind::Podman, "/usr/bin/podman"), " ");
        assert!(empty.argv("true", &[], NetPolicy::None, &Limits::default(), "n").is_err());
        assert!(sandbox.argv("true", &[], NetPolicy::None, &Limits::default(), "bad name").is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mounts_validate_sources_and_default_mounts_create_engagement_dir() {
        let root = temp_dir("mounts");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        assert!(Mount::workspace(root.join("missing"), false).is_err());
        let file = root.join("file");
        fs::write(&file, "x").unwrap();
        assert!(Mount::workspace(&file, false).unwrap_err().contains("not a directory"));
        let comma = root.join("a,b");
        fs::create_dir_all(&comma).unwrap();
        assert!(Mount::workspace(&comma, false).unwrap_err().contains("--mount"));

        let mounts = default_mounts(&project).unwrap();
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].target, WORKSPACE_TARGET);
        assert_eq!(mounts[0].source, fs::canonicalize(&project).unwrap());
        assert!(!mounts[0].read_only);
        assert_eq!(mounts[1].target, ENGAGEMENT_TARGET);
        assert!(project.join(".dani").join("cyber").is_dir());
        assert_eq!(mounts[1].source, fs::canonicalize(project.join(".dani/cyber")).unwrap());
        assert!(!mounts[1].read_only);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fake_podman_run_receives_isolation_flags_and_returns_output() {
        let root = temp_dir("run-podman");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let bin = root.join("bin");
        let log = root.join("calls.log");
        put_script(&bin, "podman", &fake_runtime_script(&log, true));
        let runtime = Runtime::detect_kind_in(RuntimeKind::Podman, bin.as_os_str()).unwrap();
        let sandbox = Sandbox::new(runtime, "localhost/test-cyber:latest");
        let mounts = default_mounts(&project).unwrap();
        let cancel = AtomicBool::new(false);
        let output = sandbox
            .run("echo sandbox-ok", &mounts, NetPolicy::None, &Limits::default(), &cancel)
            .unwrap();
        assert_eq!(output.code, Some(0));
        assert_eq!(String::from_utf8_lossy(&output.stdout), "fake-stdout\n");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "fake-stderr\n");

        let recorded = calls(&log);
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[0], strs(&["image", "exists", "localhost/test-cyber:latest"]));
        let run = &recorded[1];
        assert_eq!(&run[0..2], strs(&["run", "--rm"]));
        for flag in [
            "--pull=never",
            "--read-only",
            "--read-only-tmpfs=false",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--network=none",
            "--pids-limit=256",
            "--memory=2048m",
            "--cpus=2.0",
            "--userns=keep-id",
            "--user",
        ] {
            if flag == "--userns=keep-id" && unsafe { libc::geteuid() } == 0 {
                continue;
            }
            assert!(run.contains(&flag.to_string()), "run lacks {flag}: {run:?}");
        }
        let user = run.iter().position(|arg| arg == "--user").expect("--user");
        let euid = unsafe { libc::geteuid() };
        let expected_user = if euid != 0 {
            format!("{euid}:{}", unsafe { libc::getegid() })
        } else {
            "1000:1000".to_string()
        };
        assert_eq!(run[user + 1], expected_user);
        assert!(run.contains(&"/tmp:rw,noexec,nosuid,nodev,size=256m,mode=1777".to_string()));
        let source = fs::canonicalize(&project).unwrap();
        assert!(run.contains(&format!(
            "type=bind,source={},target=/workspace",
            source.display()
        )));
        assert!(run.contains(&format!(
            "type=bind,source={},target=/engagement",
            fs::canonicalize(project.join(".dani/cyber")).unwrap().display()
        )));
        let image = run.iter().position(|arg| arg == "localhost/test-cyber:latest").expect("image");
        assert_eq!(&run[image + 1..], strs(&["sh", "-c", "echo sandbox-ok"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fake_docker_run_uses_docker_flags() {
        let root = temp_dir("run-docker");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let bin = root.join("bin");
        let log = root.join("calls.log");
        put_script(&bin, "docker", &fake_runtime_script(&log, true));
        let runtime = Runtime::detect_kind_in(RuntimeKind::Docker, bin.as_os_str()).unwrap();
        let sandbox = Sandbox::new(runtime, "localhost/test-cyber:latest");
        let mounts = default_mounts(&project).unwrap();
        let cancel = AtomicBool::new(false);
        let output = sandbox
            .run("echo docker-ok", &mounts, NetPolicy::None, &Limits::default(), &cancel)
            .unwrap();
        assert_eq!(output.code, Some(0));
        let recorded = calls(&log);
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(
            recorded[0],
            strs(&["image", "inspect", "--format={{.Id}}", "localhost/test-cyber:latest"])
        );
        let run = &recorded[1];
        assert!(!run.contains(&"--read-only-tmpfs=false".to_string()));
        assert!(!run.contains(&"--userns=keep-id".to_string()));
        assert!(run.contains(&"--user".to_string()));
        assert!(run.contains(&"--network=none".to_string()));
        assert!(run.contains(&"--read-only".to_string()));
        assert!(run.contains(&"--cap-drop=ALL".to_string()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_image_returns_build_guidance_and_never_runs() {
        let root = temp_dir("missing-image");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let bin = root.join("bin");
        let log = root.join("calls.log");
        put_script(&bin, "podman", &fake_runtime_script(&log, false));
        let runtime = Runtime::detect_kind_in(RuntimeKind::Podman, bin.as_os_str()).unwrap();
        let sandbox = Sandbox::new(runtime, "localhost/missing:latest");
        let mounts = default_mounts(&project).unwrap();
        let cancel = AtomicBool::new(false);
        let err = sandbox
            .run("echo nope", &mounts, NetPolicy::None, &Limits::default(), &cancel)
            .err()
            .expect("missing image must fail");
        assert!(err.contains("not available locally"), "{err}");
        assert!(err.contains("podman build -t localhost/missing:latest"), "{err}");
        assert!(err.contains("assets/cyber/Containerfile"), "{err}");
        let recorded = calls(&log);
        assert_eq!(recorded.len(), 1, "no run may happen when the image is missing: {recorded:?}");
        assert_eq!(recorded[0], strs(&["image", "exists", "localhost/missing:latest"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_runtime_asks_before_host_and_explains_setup() {
        let fake = runtime(RuntimeKind::Podman, "/usr/bin/podman");
        let settings = Settings::default();
        assert_eq!(settings.choice, RuntimeChoice::Auto);
        assert_eq!(settings.image, DEFAULT_IMAGE);
        assert_eq!(settings.decide(Some(fake.clone()), Consent::Unasked), Decision::Sandbox(fake.clone()));
        assert_eq!(settings.decide(None, Consent::Unasked), Decision::Ask);
        assert_eq!(settings.decide(None, Consent::Host), Decision::Host);
        let Decision::Refuse(text) = settings.decide(None, Consent::Stopped) else {
            panic!("missing runtime after stopping must refuse");
        };
        assert!(text.contains("apt-get install -y podman"), "{text}");
        assert!(text.contains("docker"), "{text}");
        assert!(text.contains("runtime = \"host\""), "{text}");

        let host = Settings { choice: RuntimeChoice::Host, ..Settings::default() };
        assert_eq!(host.decide(None, Consent::Unasked), Decision::Host);
        assert_eq!(host.decide(Some(fake.clone()), Consent::Unasked), Decision::Host);

        let explicit = Settings { choice: RuntimeChoice::Docker, ..Settings::default() };
        let guidance = explicit.guidance();
        assert!(guidance.contains("docker"), "{guidance}");
        assert!(guidance.contains("no Podman fallback"), "{guidance}");
        let _ = fake;
    }

    #[test]
    fn settings_parse_runtime_and_image_and_reject_unknown_values() {
        let mut config = Config::default();
        assert_eq!(Settings::from_config(&config).unwrap(), Settings::default());
        config.sandbox = SandboxSettings {
            runtime: Some(" AUTO ".into()),
            image: Some(" my/image:1 ".into()),
        };
        let settings = Settings::from_config(&config).unwrap();
        assert_eq!(settings.choice, RuntimeChoice::Auto);
        assert_eq!(settings.image, "my/image:1");
        for (text, expected) in [
            ("podman", RuntimeChoice::Podman),
            ("Docker", RuntimeChoice::Docker),
            ("host", RuntimeChoice::Host),
        ] {
            config.sandbox.runtime = Some(text.into());
            assert_eq!(Settings::from_config(&config).unwrap().choice, expected);
        }
        config.sandbox.runtime = Some("firecracker".into());
        let err = Settings::from_config(&config).unwrap_err();
        assert!(err.contains("unknown sandbox runtime"), "{err}");
        for valid in ["auto", "podman", "docker", "host"] {
            assert!(RuntimeChoice::parse(valid).is_ok());
            assert!(err.contains(valid), "{err} should list {valid}");
        }
    }

    #[test]
    fn consent_question_recommends_stopping_and_only_run_on_host_consents() {
        let question = consent_question();
        assert!(question.header.chars().count() <= 12);
        assert_eq!(question.options[0].label, STOP_LABEL);
        assert!(question.options[0].label.starts_with("Stop;"));
        assert!(question.options[0].label.contains("(Recommended)"));
        assert_eq!(question.options[1].label, HOST_CONSENT_LABEL);
        assert!(!question.text.contains('\n'));
        let result = |picked: usize| {
            let mut prompt = Prompt::new(vec![question.clone()]);
            prompt.answers[0].picked[picked] = true;
            prompt.result(crate::catalog::ProviderId::OpencodeGo)
        };
        let stop = result(0);
        let host = result(1);
        assert!(!answer_allows_host(&stop), "{stop}");
        assert!(answer_allows_host(&host), "{host}");
        assert!(answer_allows_host(&format!("{host} · note: typed")));
        assert!(!answer_allows_host(&question::DECLINED));
        assert!(!answer_allows_host(""));
    }

    #[test]
    fn source_mounts_refuse_a_linked_engagement_directory() {
        let root = super::test_support::temp_dir("source-link");
        let project = root.join("project");
        fs::create_dir_all(project.join("src")).unwrap();
        std::os::unix::fs::symlink("src", project.join(".dani")).unwrap();
        let err = source_mounts(&project, &root.join("state")).unwrap_err();
        assert!(err.contains("real directory"), "{err}");
        assert!(!project.join("src/cyber").exists());
        let _ = fs::remove_dir_all(&root);
    }

}
