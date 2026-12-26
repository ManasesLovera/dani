//! Network gate for cyber profiles: enforces the engagement scope on URLs,
//! hosts and ports, resolves DNS once and pins the validated addresses, and
//! re-checks every redirect hop.
//!
//! Defense in depth: the gate lives at the tool layer (`fetch_web`,
//! `search_web`, bash approval in T3) and as an allowlisted egress proxy
//! ([`EgressGate`]) that a sandboxed container reaches over a bind-mounted
//! Unix socket with `--network=none`.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use reqwest::Url;
use reqwest::blocking::Client;
use reqwest::redirect::Policy;

use crate::scope::{
    Engagement, HostRule, Mode, NormalizedHost, Scenario, Scope, canonical_ip,
};

/// Redirects followed before `fetch` gives up.
pub const MAX_REDIRECTS: usize = 10;
/// File name of the Unix socket inside a sandbox gate directory.
pub const GATE_SOCKET_FILE: &str = "proxy.sock";
/// File name of the [`GateLimits`] next to the socket.
const GATE_LIMITS_FILE: &str = "limits.json";
/// Where a sandboxed helper reads the [`GateLimits`].
pub const GATE_LIMITS_PATH: &str = "/run/dani-egress/limits.json";

/// The scope restrictions a sandboxed helper checks before asking the gate,
/// so discovering an out-of-scope URL does not count as a violation. This is
/// a read-only hint: the gate on the host stays authoritative.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct GateLimits {
    pub allowed_hosts: Vec<HostRule>,
    pub allowed_domains: Vec<String>,
    pub excluded_hosts: Vec<HostRule>,
    pub ports: Vec<(u16, u16)>,
    pub paths: Vec<String>,
    pub methods: Vec<String>,
    pub max_rate: Option<f64>,
    pub max_concurrency: Option<u32>,
    /// The trusted engagement's `[load_testing] approved` flag. A read-only
    /// hint for the load helper; the host tool checks the trusted guard.
    #[serde(default)]
    pub load_testing: bool,
}

impl GateLimits {
    pub fn from_scope(scope: &Scope) -> Self {
        Self {
            allowed_hosts: scope.allowed_hosts.clone(),
            allowed_domains: scope.allowed_domains.clone(),
            excluded_hosts: scope.excluded_hosts.clone(),
            ports: scope.ports.clone(),
            paths: scope.paths.clone(),
            methods: scope.methods.clone(),
            max_rate: scope.max_rate,
            max_concurrency: scope.max_concurrency,
            load_testing: false,
        }
    }

    /// A scope carrying only these restrictions (no budgets).
    pub fn to_scope(&self) -> Scope {
        Scope {
            allowed_hosts: self.allowed_hosts.clone(),
            allowed_domains: self.allowed_domains.clone(),
            excluded_hosts: self.excluded_hosts.clone(),
            ports: self.ports.clone(),
            paths: self.paths.clone(),
            methods: self.methods.clone(),
            max_rate: self.max_rate,
            max_concurrency: self.max_concurrency,
            ..Scope::default()
        }
    }
}

const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY: u64 = 64 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(120);

/// Resolves a hostname to IP addresses. Injectable so tests never touch DNS.
pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String>;
}

/// The operating system resolver.
#[derive(Debug, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        let addrs = (host, port).to_socket_addrs().map_err(|err| err.to_string())?;
        let mut ips: Vec<IpAddr> = Vec::new();
        for addr in addrs {
            let ip = canonical_ip(addr.ip());
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        Ok(ips)
    }
}

/// How an IP address may be used as a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClass {
    /// Publicly routable (including documentation ranges); allowed by a host
    /// or domain rule.
    Global,
    /// Loopback, private, link-local, CGNAT, unique-local and similar ranges:
    /// denied unless the IP or its CIDR is explicitly in `allowed_hosts`.
    Sensitive,
    /// Cloud metadata endpoints: denied unless the exact IP literal is in
    /// `allowed_hosts`.
    Metadata,
    /// Unspecified, multicast, broadcast, NAT64/6to4/Teredo and other
    /// non-usable targets: always denied.
    Never,
}

/// Classifies an IP for the network gate. IPv4-mapped IPv6 is canonicalized
/// to IPv4 first.
pub fn classify_ip(ip: IpAddr) -> IpClass {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClass {
    if ip == Ipv4Addr::new(169, 254, 169, 254) || ip == Ipv4Addr::new(100, 100, 100, 200) {
        return IpClass::Metadata;
    }
    let [a, b, c, _] = ip.octets();
    match a {
        0 => IpClass::Never,          // unspecified / "this network"
        224..=255 => IpClass::Never,  // multicast, reserved and broadcast
        127 => IpClass::Sensitive,    // loopback
        10 => IpClass::Sensitive,
        100 if (64..=127).contains(&b) => IpClass::Sensitive, // CGNAT
        169 if b == 254 => IpClass::Sensitive,                // link-local
        172 if (16..=31).contains(&b) => IpClass::Sensitive,
        192 if b == 168 => IpClass::Sensitive,
        192 if b == 0 && c == 0 => IpClass::Sensitive, // IETF protocol assignments
        198 if b & 0xfe == 18 => IpClass::Sensitive,   // benchmarking 198.18.0.0/15
        _ => IpClass::Global,
    }
}

fn classify_v6(ip: Ipv6Addr) -> IpClass {
    if ip == Ipv6Addr::UNSPECIFIED {
        return IpClass::Never;
    }
    if ip == Ipv6Addr::LOCALHOST {
        return IpClass::Sensitive;
    }
    if ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
        return IpClass::Metadata;
    }
    let segments = ip.segments();
    let first = segments[0];
    let second = segments[1];
    // IPv4-compatible (::a.b.c.d) other than :: and ::1.
    if segments[..6] == [0, 0, 0, 0, 0, 0] {
        return IpClass::Never;
    }
    if first & 0xfe00 == 0xfc00 {
        return IpClass::Sensitive; // fc00::/7 unique local
    }
    if first & 0xffc0 == 0xfe80 {
        return IpClass::Sensitive; // fe80::/10 link-local
    }
    if first & 0xffc0 == 0xfec0 {
        return IpClass::Sensitive; // fec0::/10 deprecated site-local
    }
    if first & 0xff00 == 0xff00 {
        return IpClass::Never; // ff00::/8 multicast
    }
    if first == 0x0064 && second == 0xff9b {
        return IpClass::Never; // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
    }
    if first == 0x2002 {
        return IpClass::Never; // 6to4 2002::/16 embeds IPv4
    }
    if first == 0x2001 && second == 0x0000 {
        return IpClass::Never; // Teredo 2001:0000::/32
    }
    if first == 0x0100 && second == 0 && segments[2] == 0 && segments[3] == 0 {
        return IpClass::Never; // discard-only 100::/64
    }
    IpClass::Global
}

/// A validated request target: normalized host, port, canonical path,
/// uppercase method and the DNS-pinned socket addresses that passed policy.
#[derive(Debug, Clone)]
pub struct CheckedTarget {
    pub url: Option<Url>,
    pub host: NormalizedHost,
    pub host_string: String,
    pub port: u16,
    pub addrs: Vec<SocketAddr>,
}

/// A fetched page returned by [`NetGuard::fetch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub body: String,
}

#[derive(Clone)]
enum GuardState {
    /// No engagement file: cyber network access stays closed.
    Closed,
    /// Source-audit mode: no network scope at all.
    Source,
    /// Blackbox/greybox with `[scope]` targets.
    Targeted(Arc<Scope>),
}

/// A worker's own request allowance, shared by every clone of its guard
/// (tool fetches and sandbox egress gates).
#[derive(Debug)]
pub struct RequestBudget {
    max: u64,
    used: AtomicU64,
    exceeded: AtomicBool,
}

impl RequestBudget {
    pub fn new(max: u64) -> Self {
        Self { max, used: AtomicU64::new(0), exceeded: AtomicBool::new(false) }
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed).min(self.max)
    }

    /// True once a request was refused for lack of budget.
    pub fn exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Relaxed)
    }

    fn reserve(&self) -> bool {
        if self.used.fetch_add(1, Ordering::Relaxed) < self.max {
            return true;
        }
        self.release();
        self.exceeded.store(true, Ordering::Relaxed);
        false
    }

    /// Spends the whole allowance and records a refusal.
    #[cfg(test)]
    pub fn exhaust(&self) {
        while self.reserve() {}
    }

    fn release(&self) {
        self.used.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Scope-enforcing gate for network access from cyber tools.
#[derive(Clone)]
pub struct NetGuard {
    state: GuardState,
    /// Engagement mode label when loaded from a trusted engagement file.
    mode: Option<&'static str>,
    resolver: Arc<dyn Resolver>,
    approval: crate::approval::Rules,
    /// The packaged workflow the engagement selects.
    scenario: Option<Scenario>,
    /// Pinned operational governor (budgets, rate limits, kill switch,
    /// audit). Set when the guard is loaded from a trusted engagement.
    governor: Option<crate::governor::Governor>,
    /// Per-worker request allowance, on top of the engagement budgets.
    budget: Option<Arc<RequestBudget>>,
    /// True when the trusted engagement set `[load_testing] approved = true`.
    load_testing: bool,
}

impl NetGuard {
    /// No engagement configured: deny every network target.
    pub fn closed() -> NetGuard {
        NetGuard {
            state: GuardState::Closed,
            mode: None,
            resolver: Arc::new(SystemResolver),
            approval: crate::approval::Rules::default(),
            scenario: None,
            governor: None,
            budget: None,
            load_testing: false,
        }
    }

    /// Source-audit mode: no network scope.
    pub fn source() -> NetGuard {
        NetGuard {
            state: GuardState::Source,
            mode: Some("source"),
            resolver: Arc::new(SystemResolver),
            approval: crate::approval::Rules::default(),
            scenario: None,
            governor: None,
            budget: None,
            load_testing: false,
        }
    }

    /// A guard for a targeted scope (blackbox/greybox).
    pub fn targeted(scope: Scope) -> NetGuard {
        NetGuard {
            state: GuardState::Targeted(Arc::new(scope)),
            mode: None,
            resolver: Arc::new(SystemResolver),
            approval: crate::approval::Rules::default(),
            scenario: None,
            governor: None,
            budget: None,
            load_testing: false,
        }
    }

    /// Builds a guard from a parsed engagement, pinning its approval rules.
    pub fn from_engagement(engagement: &Engagement) -> NetGuard {
        let mut guard = if engagement.is_source() {
            NetGuard::source()
        } else {
            NetGuard::targeted(engagement.scope.clone())
        };
        guard.approval = engagement.approval.clone();
        guard.load_testing = engagement.load_testing;
        guard.scenario = engagement.scenario;
        guard.mode = match engagement.mode {
            Mode::Source => Some("source"),
            Mode::Blackbox => Some("blackbox"),
            Mode::Greybox => Some("greybox"),
        };
        guard
    }

    /// The scenario of the pinned engagement.
    pub fn scenario(&self) -> Option<Scenario> {
        self.scenario
    }

    /// Shell approval rules pinned from the trusted engagement.
    pub fn approval(&self) -> &crate::approval::Rules {
        &self.approval
    }

    /// Loads the trusted engagement for `cwd` from an explicit host state
    /// root (tests inject a temporary directory).
    pub fn for_cyber_in(cwd: &Path, state_root: &Path) -> Result<NetGuard, String> {
        match Engagement::load_trusted_in(state_root, cwd)? {
            None => Ok(NetGuard::closed()),
            Some(engagement) => {
                let governor = crate::governor::Governor::new(cwd, state_root, &engagement)?;
                let mut guard = NetGuard::from_engagement(&engagement);
                guard.governor = Some(governor);
                Ok(guard)
            }
        }
    }

    /// True when the trusted engagement explicitly approved load testing
    /// (`[load_testing] approved = true`). Each run still needs its own user
    /// confirmation.
    pub fn load_testing_approved(&self) -> bool {
        self.load_testing
    }

    /// The pinned operational governor, when loaded from a trusted
    /// engagement.
    pub fn governor(&self) -> Option<&crate::governor::Governor> {
        self.governor.as_ref()
    }

    fn note_scope_violation(&self, reason: &str) {
        // Only policy denials (host/port/path/method/IP/exclusion/source
        // mode or raw-tunnel scope) are scope violation attempts; malformed
        // URLs, unsupported schemes and transient DNS failures are ordinary
        // failed calls and must not halt the engagement.
        if !crate::governor::is_scope_reason(reason) {
            return;
        }
        if let Some(governor) = &self.governor {
            governor.record_scope_violation(reason);
        }
    }

    /// Limits this guard and its clones to a worker's request allowance.
    pub fn with_budget(mut self, budget: Arc<RequestBudget>) -> NetGuard {
        self.budget = Some(budget);
        self
    }

    /// Asks the governor for a request slot (budget, rate, concurrency,
    /// kill switch) and sleeps the configured jitter. Returns the held
    /// admission; dropping it releases the concurrency slot.
    fn admit_network(
        &self,
        host: &str,
        method: &str,
        target: &str,
    ) -> Result<Option<crate::governor::RequestAdmission>, String> {
        if let Some(budget) = &self.budget
            && !budget.reserve()
        {
            return Err(format!("Blocked: worker request budget ({}) reached", budget.max));
        }
        let Some(governor) = &self.governor else {
            return Ok(None);
        };
        let admission = governor.admit_request(host, method, target).map_err(|err| {
            // A request the engagement refused does not use up the worker's.
            if let Some(budget) = &self.budget {
                budget.release();
            }
            format!("Blocked by governor: {err}")
        })?;
        let jitter = admission.jitter();
        if !jitter.is_zero() {
            std::thread::sleep(jitter);
        }
        Ok(Some(admission))
    }

    /// Replaces the resolver (tests use a fake to avoid real DNS).
    #[cfg(test)]
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> NetGuard {
        self.resolver = resolver;
        self
    }

    #[cfg(test)]
    pub fn is_closed(&self) -> bool {
        matches!(self.state, GuardState::Closed)
    }

    #[cfg(test)]
    pub fn is_source(&self) -> bool {
        matches!(self.state, GuardState::Source)
    }

    pub fn is_targeted(&self) -> bool {
        matches!(self.state, GuardState::Targeted(_))
    }

    /// True when a trusted engagement is loaded (source or targeted mode).
    pub fn has_engagement(&self) -> bool {
        !matches!(self.state, GuardState::Closed)
    }

    pub fn scope(&self) -> Option<&Scope> {
        match &self.state {
            GuardState::Targeted(scope) => Some(scope),
            GuardState::Closed | GuardState::Source => None,
        }
    }

    /// A short deterministic description of the pinned scope for the system
    /// prompt: the mode and the allowed/excluded targets and budgets, or a
    /// closed notice when no trusted engagement is loaded.
    pub fn scope_summary(&self) -> String {
        match &self.state {
            GuardState::Closed => "no trusted engagement loaded (closed; network access and \
                 remote targets are blocked until `dani cyber import` installs one for this \
                 project path)"
                .to_string(),
            GuardState::Source => format!(
                "mode = {} (white-box source audit; no network access; scenario = source-audit)",
                self.mode.unwrap_or("source")
            ),
            GuardState::Targeted(scope) => {
                let mut text = format!(
                    "mode = {}; {}{}",
                    self.mode.unwrap_or("targeted"),
                    scope.summary_text(),
                    self.scenario
                        .map(|scenario| format!("; scenario = {}", scenario.id()))
                        .unwrap_or_default()
                );
                if self.load_testing {
                    text.push_str(
                        "; load_testing = approved (explicit engagement flag; each load test \
                         still needs user confirmation)",
                    );
                }
                text
            }
        }
    }

    fn scope_or_denial(&self) -> Result<&Scope, String> {
        match &self.state {
            GuardState::Closed => Err(
                "no engagement scope found; create `.dani/cyber/<engagement-id>/engagement.toml` \
                 with mode = \"blackbox\" or \"greybox\" and a [scope] section to allow network \
                 targets"
                    .to_string(),
            ),
            GuardState::Source => {
                Err("source-audit mode has no network scope; network access is disabled".to_string())
            }
            GuardState::Targeted(scope) => Ok(scope),
        }
    }

    /// Checks a URL (scheme, host, port, path, method, DNS and IP policy).
    pub fn check_url(&self, raw_url: &str, method: &str) -> Result<CheckedTarget, String> {
        let scope = self.scope_or_denial()?;
        let url = Url::parse(raw_url)
            .map_err(|err| format!("invalid URL {raw_url:?}: {err}"))?;
        match url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(format!(
                    "URL scheme {other:?} is not allowed; only http and https targets are scoped"
                ));
            }
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("URLs with embedded credentials are not allowed".to_string());
        }
        let host_raw = url
            .host_str()
            .ok_or_else(|| format!("URL {raw_url:?} has no host"))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| format!("URL {raw_url:?} has no port"))?;
        let (normalized, _path) = scope.check_request(host_raw, port, url.path(), method)?;
        let (host_string, addrs) = self.resolve_target(scope, &normalized, port)?;
        Ok(CheckedTarget { url: Some(url), host: normalized, host_string, port, addrs })
    }

    /// Checks a host and port without a URL path or method (for raw tunnels,
    /// CONNECT requests and the T3 bash approval layer).
    pub fn check_host_port(&self, raw_host: &str, port: u16) -> Result<CheckedTarget, String> {
        let scope = self.scope_or_denial()?;
        let normalized = scope.check_host_port(raw_host, port)?;
        let (host_string, addrs) = self.resolve_target(scope, &normalized, port)?;
        Ok(CheckedTarget { url: None, host: normalized, host_string, port, addrs })
    }

    /// Checks a host without restricting a port (for portless tools such as
    /// ping): scope host rules, exclusions, DNS resolution and IP policy, but
    /// no port check.
    pub fn check_host(&self, raw_host: &str) -> Result<CheckedTarget, String> {
        let scope = self.scope_or_denial()?;
        let normalized = crate::scope::normalize_host(raw_host)?;
        match &normalized {
            NormalizedHost::Ip(ip) => {
                if scope.ip_excluded(*ip) {
                    return Err(format!("address {ip} is excluded by the engagement scope"));
                }
                if !scope.ip_allowed(*ip) {
                    return Err(format!("address {ip} is not in the engagement scope"));
                }
            }
            NormalizedHost::Name(name) => {
                if scope.name_excluded(name) {
                    return Err(format!("host {name:?} is excluded by the engagement scope"));
                }
                if !scope.name_allowed(name) {
                    return Err(format!("host {name:?} is not in the engagement scope"));
                }
            }
        }
        let (host_string, addrs) = self.resolve_target(scope, &normalized, 0)?;
        Ok(CheckedTarget { url: None, host: normalized, host_string, port: 0, addrs })
    }

    /// Resolves and validates every address; any bad address rejects the
    /// whole target. The returned addresses are pinned for the connection.
    fn resolve_target(
        &self,
        scope: &Scope,
        host: &NormalizedHost,
        port: u16,
    ) -> Result<(String, Vec<SocketAddr>), String> {
        let ips: Vec<IpAddr> = match host {
            NormalizedHost::Ip(ip) => vec![*ip],
            NormalizedHost::Name(name) => {
                let resolved = self
                    .resolver
                    .resolve(name, port)
                    .map_err(|err| format!("could not resolve host {name:?}: {err}"))?;
                if resolved.is_empty() {
                    return Err(format!("host {name:?} resolved to no addresses"));
                }
                resolved
            }
        };
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for ip in ips {
            let ip = canonical_ip(ip);
            check_ip_policy(scope, ip, host)?;
            let addr = SocketAddr::new(ip, port);
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
        if addrs.is_empty() {
            return Err(format!("host {} resolved to no usable addresses", host.display()));
        }
        Ok((host.display(), addrs))
    }

    /// Builds an HTTP client pinned to the validated addresses, with
    /// redirects disabled and environment proxies ignored.
    /// Builds an HTTP client for one guarded request. The returned request
    /// admission must be held until the response (and its body) has been
    /// read so the governor's concurrency lease covers the whole request.
    pub fn client_for(
        &self,
        raw_url: &str,
        method: &str,
    ) -> Result<(Client, Url, Option<crate::governor::RequestAdmission>), String> {
        let checked = self.check_url(raw_url, method).map_err(|err| {
            self.note_scope_violation(&err);
            err
        })?;
        let url = checked.url.clone().expect("check_url sets the URL");
        let admission = self.admit_network(&checked.host_string, method, raw_url)?;
        let client = build_client(&checked, Duration::from_secs(30), None)?;
        Ok((client, url, admission))
    }

    /// Fetches a URL through the scope gate, following redirects manually and
    /// re-validating and re-pinning every hop.
    pub fn fetch(&self, raw_url: &str, user_agent: &str) -> Result<Fetched, String> {
        let mut current = raw_url.to_string();
        for hop in 0..=MAX_REDIRECTS {
            let checked = self.check_url(&current, "GET").map_err(|err| {
                self.note_scope_violation(&err);
                if hop == 0 {
                    err
                } else {
                    format!("redirect to {current} blocked: {err}")
                }
            })?;
            let _admission = self.admit_network(&checked.host_string, "GET", &current)?;
            let url = checked.url.clone().expect("check_url sets the URL");
            let client = build_client(&checked, Duration::from_secs(30), Some(user_agent))?;
            let response = client
                .get(url.clone())
                .header(
                    "accept",
                    "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
                )
                .send()
                .map_err(|err| format!("Fetch failed for {current}: {err}"))?;
            let status = response.status();
            if status.is_redirection()
                && let Some(location) = response.headers().get(reqwest::header::LOCATION)
            {
                let location = location.to_str().map_err(|_| {
                    format!("redirect from {current} has an invalid Location header")
                })?;
                if hop == MAX_REDIRECTS {
                    return Err(format!(
                        "too many redirects (more than {MAX_REDIRECTS}) starting from {raw_url}"
                    ));
                }
                let next = url.join(location).map_err(|err| {
                    format!("invalid redirect location {location:?} from {current}: {err}")
                })?;
                current = next.to_string();
                continue;
            }
            let content_type = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_lowercase();
            let body = response
                .text()
                .map_err(|err| format!("Could not read {current}: {err}"))?;
            return Ok(Fetched {
                final_url: current,
                status: status.as_u16(),
                content_type,
                body,
            });
        }
        unreachable!("the redirect loop returns at MAX_REDIRECTS")
    }

    /// Starts a Unix-socket egress proxy at `socket`.
    pub fn start_gate_unix(&self, socket: &Path) -> Result<EgressGate, String> {
        if let Some(parent) = socket.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                format!("cannot create egress gate directory {}: {err}", parent.display())
            })?;
        }
        let _ = fs::remove_file(socket);
        let listener = UnixListener::bind(socket)
            .map_err(|err| format!("cannot bind egress gate at {}: {err}", socket.display()))?;
        listener
            .set_nonblocking(true)
            .map_err(|err| format!("cannot configure egress gate listener: {err}"))?;
        let guard = Arc::new(self.clone());
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = shutdown.clone();
        let accept = thread::spawn(move || accept_loop(listener, guard, thread_shutdown));
        Ok(EgressGate {
            socket: socket.to_path_buf(),
            shutdown,
            accept: Some(accept),
            dir: None,
        })
    }

    /// Starts a Unix-socket egress proxy in a private temporary directory so
    /// a sandbox can bind-mount the directory at `/run/dani-egress`. The
    /// directory is created mode 0700 so other local users cannot connect to
    /// the proxy.
    pub fn start_sandbox_gate(&self) -> Result<EgressGate, String> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut last_error: Option<String> = None;
        for _ in 0..8 {
            let dir = std::env::temp_dir().join(format!(
                "dani-egress-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    let socket = dir.join(GATE_SOCKET_FILE);
                    let mut gate = match self.start_gate_unix(&socket) {
                        Ok(gate) => gate,
                        Err(err) => {
                            let _ = fs::remove_dir_all(&dir);
                            return Err(err);
                        }
                    };
                    gate.dir = Some(dir);
                    if let Some(scope) = self.scope() {
                        let path = socket.with_file_name(GATE_LIMITS_FILE);
                        let mut limits = GateLimits::from_scope(scope);
                        limits.load_testing = self.load_testing;
                        serde_json::to_vec(&limits)
                            .map_err(io::Error::from)
                            .and_then(|data| fs::write(&path, data))
                            .map_err(|err| {
                                format!("cannot write {}: {err}", path.display())
                            })?;
                    }
                    return Ok(gate);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    last_error = Some(err.to_string());
                }
                Err(err) => {
                    return Err(format!(
                        "cannot create egress gate directory {}: {err}",
                        dir.display()
                    ));
                }
            }
        }
        Err(format!(
            "cannot create a private egress gate directory: {}",
            last_error.unwrap_or_else(|| "name collision".to_string())
        ))
    }
}

/// Applies the IP rules for a target or a resolved address.
fn check_ip_policy(scope: &Scope, ip: IpAddr, target: &NormalizedHost) -> Result<(), String> {
    let ip = canonical_ip(ip);
    let who = match target {
        NormalizedHost::Name(name) => format!("host {name:?} resolves to {ip}"),
        NormalizedHost::Ip(_) => format!("address {ip}"),
    };
    if scope.ip_excluded(ip) {
        return Err(format!("{who}, which is excluded by the engagement scope"));
    }
    match classify_ip(ip) {
        IpClass::Never => Err(format!(
            "{who}, which is an unspecified, multicast, broadcast or reserved address and is \
             denied"
        )),
        IpClass::Metadata => {
            if scope.ip_exact_allowed(ip) {
                Ok(())
            } else {
                Err(format!(
                    "{who}, a metadata address; metadata IPs are denied unless the exact IP is \
                     listed in allowed_hosts"
                ))
            }
        }
        IpClass::Sensitive => {
            if scope.ip_allowed(ip) {
                Ok(())
            } else {
                Err(format!(
                    "{who}, which is in a private, loopback or link-local range not explicitly \
                     in scope (add the IP or CIDR to allowed_hosts)"
                ))
            }
        }
        IpClass::Global => Ok(()),
    }
}

fn build_client(
    checked: &CheckedTarget,
    timeout: Duration,
    user_agent: Option<&str>,
) -> Result<Client, String> {
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout);
    if let Some(agent) = user_agent {
        builder = builder.user_agent(agent);
    }
    if let NormalizedHost::Name(_) = checked.host {
        // Pin the exact name hyper resolves (the URL host, including any
        // trailing dot) to the addresses that passed scope and IP policy.
        let domain = checked
            .url
            .as_ref()
            .and_then(|url| url.host_str())
            .unwrap_or(&checked.host_string);
        builder = builder.resolve_to_addrs(domain, &checked.addrs);
    }
    builder.build().map_err(|err| format!("could not build HTTP client: {err}"))
}

/// A running scope-enforcing egress proxy listening on a Unix socket.
/// Dropping it stops the listener and removes any temporary socket or
/// directory it owns.
pub struct EgressGate {
    socket: PathBuf,
    shutdown: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
    dir: Option<PathBuf>,
}

impl EgressGate {
    /// The directory containing `proxy.sock` (the sandbox bind-mount source).
    pub fn gate_dir(&self) -> Option<&Path> {
        self.dir.as_deref().or_else(|| self.socket.parent())
    }
}

impl Drop for EgressGate {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        // Wake the accept loop so it observes the flag promptly.
        let _ = UnixStream::connect(&self.socket);
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket);
        if let Some(dir) = &self.dir {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn accept_loop(listener: UnixListener, guard: Arc<NetGuard>, shutdown: Arc<AtomicBool>) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let guard = guard.clone();
                thread::spawn(move || handle_gate_connection(stream, &guard));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(_) => thread::sleep(Duration::from_millis(2)),
        }
    }
}

struct Header {
    name: String,
    value: String,
}

fn handle_gate_connection(mut client: UnixStream, guard: &NetGuard) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(15)));
    let mut buffer: Vec<u8> = Vec::new();
    let head_end = match read_request_head(&mut client, &mut buffer) {
        Ok(Some(end)) => end,
        Ok(None) => return,
        Err(_) => {
            let _ = send_error(&mut client, 400, "malformed proxy request");
            return;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let leftover = buffer[head_end..].to_vec();
    let Some(request_line) = head.lines().next() else {
        let _ = send_error(&mut client, 400, "malformed proxy request");
        return;
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        let _ = send_error(&mut client, 400, "malformed proxy request");
        return;
    }
    let method = parts[0];
    let target = parts[1];
    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, target, guard);
    } else {
        let headers = parse_headers(&head);
        handle_forward(client, method, target, &headers, leftover, guard);
    }
}

fn read_request_head(stream: &mut UnixStream, buffer: &mut Vec<u8>) -> io::Result<Option<usize>> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = find_header_end(buffer) {
            return Ok(Some(end));
        }
        if buffer.len() > MAX_HEAD_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "header too large"));
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
        return Some(index + 4);
    }
    buffer
        .windows(2)
        .position(|window| window == b"\n\n")
        .map(|index| index + 2)
}

fn parse_headers(head: &str) -> Vec<Header> {
    head.lines()
        .skip(1)
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty() || name.contains(' ') {
                return None;
            }
            Some(Header { name, value: value.trim().to_string() })
        })
        .collect()
}

fn split_host_port(target: &str) -> Result<(&str, u16), String> {
    let target = target.trim();
    if target.is_empty() {
        return Err("empty CONNECT target".to_string());
    }
    let (host, port_raw) = if let Some(rest) = target.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "invalid bracketed CONNECT target".to_string())?;
        let port_raw = after
            .strip_prefix(':')
            .ok_or_else(|| "CONNECT target is missing a port".to_string())?;
        (host, port_raw)
    } else {
        let (host, port_raw) = target
            .rsplit_once(':')
            .ok_or_else(|| "CONNECT target is missing a port".to_string())?;
        if host.contains(':') {
            return Err("bracket IPv6 addresses in CONNECT targets".to_string());
        }
        (host, port_raw)
    };
    if host.is_empty() {
        return Err("CONNECT target has an empty host".to_string());
    }
    let port: u16 = port_raw
        .parse()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| format!("invalid CONNECT port {port_raw:?}"))?;
    Ok((host, port))
}

fn handle_connect(mut client: UnixStream, target: &str, guard: &NetGuard) {
    let (host, port) = match split_host_port(target) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = send_error(&mut client, 400, &err);
            return;
        }
    };
    let checked = match guard.check_host_port(host, port) {
        Ok(checked) => checked,
        Err(err) => {
            guard.note_scope_violation(&err);
            let _ = send_error(&mut client, 403, &err);
            return;
        }
    };
    if let Some(scope) = guard.scope()
        && (scope.paths_restricted() || scope.methods_restricted())
    {
        guard.note_scope_violation("CONNECT tunnels cannot enforce path or method scope");
        let _ = send_error(
            &mut client,
            403,
            "CONNECT tunnels cannot enforce path or method scope; remove [scope] paths/methods \
             for tunnelled tools or fetch targets with fetch_web",
        );
        return;
    }
    let _admission = match guard.admit_network(&checked.host_string, "CONNECT", target) {
        Ok(admission) => admission,
        Err(err) => {
            let status = if err.contains("rate limit") { 429 } else { 403 };
            let _ = send_error(&mut client, status, &err);
            return;
        }
    };
    let upstream = match connect_any(&checked.addrs) {
        Ok(stream) => stream,
        Err(err) => {
            let _ = send_error(
                &mut client,
                502,
                &format!("cannot connect to {}:{port}: {err}", checked.host_string),
            );
            return;
        }
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));
    relay_tunnel(client, upstream);
}

/// How the single request body on a forwarded proxy connection is framed.
enum RequestBody {
    None,
    Length(u64),
    Chunked,
}

/// Parses and validates the request body framing headers. Ambiguous or
/// unsupported framing (both `Content-Length` and `Transfer-Encoding`,
/// duplicate lengths, non-chunked transfer codings) is rejected so the gate
/// never has to guess where the request ends. Returns the body framing and
/// whether the client asked for `Expect: 100-continue`.
fn request_body_framing(headers: &[Header]) -> Result<(RequestBody, bool), String> {
    let mut content_length: Option<u64> = None;
    let mut transfer_encoding: Option<String> = None;
    let mut expect_continue = false;
    for header in headers {
        match header.name.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err("duplicate Content-Length header".to_string());
                }
                let value = header.value.trim();
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(format!("invalid Content-Length {value:?}"));
                }
                let length: u64 = value
                    .parse()
                    .map_err(|_| format!("invalid Content-Length {value:?}"))?;
                if length > MAX_REQUEST_BODY {
                    return Err(format!(
                        "request body is larger than the {MAX_REQUEST_BODY}-byte limit"
                    ));
                }
                content_length = Some(length);
            }
            "transfer-encoding" => {
                if transfer_encoding.is_some() {
                    return Err("duplicate Transfer-Encoding header".to_string());
                }
                let value = header.value.trim();
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err(format!(
                        "unsupported Transfer-Encoding {value:?}; only chunked is allowed"
                    ));
                }
                transfer_encoding = Some(value.to_string());
            }
            "expect" => {
                let value = header.value.trim();
                if value.eq_ignore_ascii_case("100-continue") {
                    expect_continue = true;
                } else {
                    return Err(format!(
                        "unsupported Expect header {value:?}; only 100-continue is allowed"
                    ));
                }
            }
            _ => {}
        }
    }
    let body = match (content_length, transfer_encoding) {
        (Some(_), Some(_)) => {
            return Err(
                "ambiguous request framing: both Content-Length and Transfer-Encoding".to_string(),
            );
        }
        (Some(length), None) => RequestBody::Length(length),
        (None, Some(_)) => RequestBody::Chunked,
        (None, None) => RequestBody::None,
    };
    Ok((body, expect_continue))
}

/// Reads from the client with the already-buffered bytes first, so nothing
/// beyond the framed request can reach the upstream connection.
struct BodyReader<'a> {
    stream: &'a mut UnixStream,
    pending: Vec<u8>,
}

impl<'a> BodyReader<'a> {
    fn new(stream: &'a mut UnixStream, pending: Vec<u8>) -> Self {
        Self { stream, pending }
    }

    fn fill(&mut self) -> io::Result<bool> {
        let mut chunk = [0u8; 8192];
        let read = self.stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(false);
        }
        self.pending.extend_from_slice(&chunk[..read]);
        Ok(true)
    }

    fn read_line(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        loop {
            if let Some(position) = self.pending.iter().position(|byte| *byte == b'\n') {
                let mut line: Vec<u8> = self.pending.drain(..=position).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if line.len() > limit {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "body line too long"));
                }
                return Ok(line);
            }
            if self.pending.len() > limit + 2 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "body line too long"));
            }
            if !self.fill()? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected end of request body",
                ));
            }
        }
    }

    fn copy_exact(&mut self, mut remaining: u64, sink: &mut TcpStream) -> io::Result<()> {
        while remaining > 0 {
            if self.pending.is_empty() && !self.fill()? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "request body ended early",
                ));
            }
            let take = remaining.min(self.pending.len() as u64) as usize;
            if take == 0 {
                continue;
            }
            sink.write_all(&self.pending[..take])?;
            self.pending.drain(..take);
            remaining -= take as u64;
        }
        Ok(())
    }

    fn expect_crlf(&mut self) -> io::Result<()> {
        let line = self.read_line(2)?;
        if line.is_empty() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk data is not followed by CRLF",
            ))
        }
    }

    fn forward_chunked(&mut self, sink: &mut TcpStream) -> io::Result<()> {
        let mut total: u64 = 0;
        loop {
            let line = self.read_line(1024)?;
            let text = std::str::from_utf8(&line)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
            let size_text = text.split(';').next().unwrap_or("").trim();
            if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"));
            }
            let size = u64::from_str_radix(size_text, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
            if size > 0 {
                total = total.checked_add(size).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "request body is too large")
                })?;
                if total > MAX_REQUEST_BODY {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request body is too large",
                    ));
                }
            }
            sink.write_all(&line)?;
            sink.write_all(b"\r\n")?;
            if size == 0 {
                // Drain and drop client trailers so they cannot smuggle
                // headers; forward the clean terminating blank line.
                loop {
                    let trailer = self.read_line(8192)?;
                    if trailer.is_empty() {
                        break;
                    }
                }
                sink.write_all(b"\r\n")?;
                return Ok(());
            }
            self.copy_exact(size, sink)?;
            self.expect_crlf()?;
            sink.write_all(b"\r\n")?;
        }
    }
}

fn handle_forward(
    mut client: UnixStream,
    method: &str,
    target: &str,
    headers: &[Header],
    leftover: Vec<u8>,
    guard: &NetGuard,
) {
    if !target.starts_with("http://") && !target.starts_with("https://") {
        let _ = send_error(&mut client, 400, "proxy requests must use an absolute http:// URL");
        return;
    }
    let checked = match guard.check_url(target, method) {
        Ok(checked) => checked,
        Err(err) => {
            guard.note_scope_violation(&err);
            let _ = send_error(&mut client, 403, &err);
            return;
        }
    };
    let url = checked.url.clone().expect("check_url sets the URL");
    if url.scheme() != "http" {
        let _ = send_error(&mut client, 400, "https URLs must use CONNECT");
        return;
    }
    let (body, expect_continue) = match request_body_framing(headers) {
        Ok(framing) => framing,
        Err(err) => {
            let _ = send_error(&mut client, 400, &err);
            return;
        }
    };
    let _admission = match guard.admit_network(&checked.host_string, method, target) {
        Ok(admission) => admission,
        Err(err) => {
            let status = if err.contains("rate limit") { 429 } else { 403 };
            let _ = send_error(&mut client, status, &err);
            return;
        }
    };
    let mut upstream = match connect_any(&checked.addrs) {
        Ok(stream) => stream,
        Err(err) => {
            let _ = send_error(
                &mut client,
                502,
                &format!(
                    "cannot connect to {}:{}: {err}",
                    checked.host_string, checked.port
                ),
            );
            return;
        }
    };
    let mut host_header = url.host_str().unwrap_or(&checked.host_string).to_string();
    if let Some(port) = url.port() {
        host_header.push(':');
        host_header.push_str(&port.to_string());
    }
    let mut path_and_query = url.path().to_string();
    if let Some(query) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(query);
    }
    let mut request = format!("{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\n");
    for header in headers {
        if header.name == "proxy-connection"
            || header.name == "proxy-authorization"
            || header.name == "host"
            || header.name == "connection"
            || header.name == "expect"
        {
            continue;
        }
        request.push_str(&format!("{}: {}\r\n", header.name, header.value));
    }
    request.push_str("Connection: close\r\n\r\n");
    if upstream.write_all(request.as_bytes()).is_err() {
        return;
    }
    // Standard clients send `Expect: 100-continue` before large bodies; the
    // target is already validated and connected, so invite the body now.
    if expect_continue
        && client
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .is_err()
    {
        return;
    }
    // Forward only the validated request and its correctly framed body. The
    // client connection carries exactly one request; any pipelined bytes in
    // `leftover` or later on the socket are never sent upstream.
    let body_result = {
        let mut reader = BodyReader::new(&mut client, leftover);
        match body {
            RequestBody::None => Ok(()),
            RequestBody::Length(length) => reader.copy_exact(length, &mut upstream),
            RequestBody::Chunked => reader.forward_chunked(&mut upstream),
        }
    };
    if body_result.is_err() {
        let _ = send_error(&mut client, 400, "malformed or truncated request body");
        return;
    }
    let _ = client.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Write);
}

fn connect_any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last_error = io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                return Ok(stream);
            }
            Err(err) => last_error = err,
        }
    }
    Err(last_error)
}

fn relay_tunnel(client: UnixStream, upstream: TcpStream) {
    let (Ok(mut client_reader), Ok(mut upstream_writer)) =
        (client.try_clone(), upstream.try_clone())
    else {
        return;
    };
    let mut upstream_reader = upstream;
    let mut client_writer = client;
    // Client -> upstream runs on its own thread; upstream -> client finishes
    // this one. The client writer's half-close signals EOF to the proxy client.
    thread::spawn(move || {
        let _ = io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream_reader, &mut client_writer);
    let _ = client_writer.shutdown(Shutdown::Write);
}

fn send_error(stream: &mut UnixStream, status: u16, message: &str) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let body = format!("egress gate: {message}\n");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::parse_engagement;
    use std::collections::HashMap;
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    struct FakeResolver {
        map: Mutex<HashMap<String, Vec<IpAddr>>>,
        calls: AtomicUsize,
    }

    impl FakeResolver {
        fn new(entries: &[(&str, &[&str])]) -> Arc<FakeResolver> {
            let mut map = HashMap::new();
            for (host, ips) in entries {
                map.insert(
                    host.to_string(),
                    ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                );
            }
            Arc::new(FakeResolver { map: Mutex::new(map), calls: AtomicUsize::new(0) })
        }
    }

    impl Resolver for FakeResolver {
        fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, String> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let map = self.map.lock().unwrap();
            map.get(host).cloned().ok_or_else(|| format!("fake resolver has no entry for {host}"))
        }
    }

    fn guard_from(toml: &str, resolver: Option<Arc<FakeResolver>>) -> NetGuard {
        let engagement = parse_engagement(toml).expect("engagement");
        let guard = NetGuard::from_engagement(&engagement);
        match resolver {
            Some(resolver) => guard.with_resolver(resolver),
            None => guard,
        }
    }

    fn targeted_guard(scope_body: &str) -> NetGuard {
        guard_from(
            &format!("mode = \"blackbox\"\n[scope]\n{scope_body}\n"),
            None,
        )
    }

    #[test]
    fn classifies_ip_ranges() {
        let cases: &[(&str, IpClass)] = &[
            ("8.8.8.8", IpClass::Global),
            ("203.0.113.10", IpClass::Global),
            ("192.0.2.1", IpClass::Global),
            ("198.51.100.7", IpClass::Global),
            ("::ffff:203.0.113.10", IpClass::Global),
            ("127.0.0.1", IpClass::Sensitive),
            ("127.9.9.9", IpClass::Sensitive),
            ("10.0.0.1", IpClass::Sensitive),
            ("172.16.0.1", IpClass::Sensitive),
            ("172.31.255.255", IpClass::Sensitive),
            ("192.168.1.1", IpClass::Sensitive),
            ("169.254.1.1", IpClass::Sensitive),
            ("100.64.0.1", IpClass::Sensitive),
            ("192.0.0.8", IpClass::Sensitive),
            ("198.18.0.1", IpClass::Sensitive),
            ("198.19.255.255", IpClass::Sensitive),
            ("::1", IpClass::Sensitive),
            ("fc00::1", IpClass::Sensitive),
            ("fd12:3456::1", IpClass::Sensitive),
            ("fe80::1", IpClass::Sensitive),
            ("fec0::1", IpClass::Sensitive),
            ("2001:db8::1", IpClass::Global),
            ("169.254.169.254", IpClass::Metadata),
            ("fd00:ec2::254", IpClass::Metadata),
            ("100.100.100.200", IpClass::Metadata),
            ("::ffff:169.254.169.254", IpClass::Metadata),
            ("0.0.0.0", IpClass::Never),
            ("0.1.2.3", IpClass::Never),
            ("224.0.0.1", IpClass::Never),
            ("239.255.255.255", IpClass::Never),
            ("240.0.0.1", IpClass::Never),
            ("255.255.255.255", IpClass::Never),
            ("::", IpClass::Never),
            ("ff02::1", IpClass::Never),
            ("::127.0.0.1", IpClass::Never),
            ("64:ff9b::7f00:1", IpClass::Never),
            ("64:ff9b:1::1", IpClass::Never),
            ("2002:7f00:1::", IpClass::Never),
            ("2001:0:4136:e378::1", IpClass::Never),
            ("100::1", IpClass::Never),
        ];
        for (text, expected) in cases {
            let ip: IpAddr = text.parse().unwrap();
            assert_eq!(classify_ip(ip), *expected, "{text}");
        }
    }

    #[test]
    fn hard_denylist_and_sensitive_ranges() {
        let guard = targeted_guard(
            r#"allowed_hosts = ["0.0.0.0/0", "::/0", "app.test", "127.0.0.0/8", "10.0.0.0/8"]"#,
        );
        for host in [
            "0.0.0.0",
            "224.0.0.1",
            "239.1.2.3",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "ff02::1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001:0:4136:e378::1",
        ] {
            let err = guard.check_host_port(host, 80).unwrap_err();
            assert!(
                err.contains("unspecified, multicast, broadcast or reserved"),
                "{host}: {err}"
            );
        }
        for host in ["169.254.169.254", "100.100.100.200", "fd00:ec2::254", "::ffff:169.254.169.254"] {
            let err = guard.check_host_port(host, 80).unwrap_err();
            assert!(err.contains("metadata"), "{host}: {err}");
        }
        // A CIDR covering metadata still does not allow the metadata exact IP.
        let cidr = targeted_guard(r#"allowed_hosts = ["169.254.0.0/16", "fd00:ec2::/64"]"#);
        for host in ["169.254.169.254", "fd00:ec2::254"] {
            let err = cidr.check_host_port(host, 80).unwrap_err();
            assert!(err.contains("metadata"), "{host}: {err}");
        }
        assert!(cidr.check_host_port("169.254.1.1", 80).is_ok());
        // Exact IP literals in allowed_hosts do allow metadata.
        let exact = targeted_guard(
            r#"allowed_hosts = ["169.254.169.254", "fd00:ec2::254", "100.100.100.200"]"#,
        );
        for host in ["169.254.169.254", "fd00:ec2::254", "100.100.100.200"] {
            assert!(exact.check_host_port(host, 80).is_ok(), "{host}");
        }
        // Exclusions win, including for metadata.
        let excluded = targeted_guard(
            r#"allowed_hosts = ["169.254.169.254", "10.0.0.0/8"]
excluded_hosts = ["169.254.169.254", "10.0.0.0/16"]"#,
        );
        assert!(excluded.check_host_port("169.254.169.254", 80).unwrap_err().contains("excluded"));
        assert!(excluded.check_host_port("10.0.0.1", 80).unwrap_err().contains("excluded"));
        assert!(excluded.check_host_port("10.1.0.1", 80).is_ok());
        // Loopback and private addresses are denied through a hostname rule alone.
        let guard = targeted_guard(r#"allowed_hosts = ["app.test"]"#)
            .with_resolver(FakeResolver::new(&[("app.test", &["127.0.0.1"])]));
        let err = guard.check_host_port("app.test", 443).unwrap_err();
        assert!(err.contains("private, loopback or link-local"), "{err}");
        let guard = targeted_guard(r#"allowed_hosts = ["app.test", "127.0.0.0/8"]"#)
            .with_resolver(FakeResolver::new(&[("app.test", &["127.0.0.1"])]));
        assert!(guard.check_host_port("app.test", 443).is_ok());
    }

    #[test]
    fn resolves_checks_every_address_and_pins_the_result() {
        let resolver = FakeResolver::new(&[
            ("mixed.test", &["203.0.113.10", "10.0.0.5"]),
            ("bad.test", &["203.0.113.10", "169.254.169.254"]),
            ("empty.test", &[]),
        ]);
        let guard = targeted_guard(
            r#"allowed_hosts = ["mixed.test", "bad.test", "empty.test", "10.0.0.0/8"]"#,
        )
        .with_resolver(resolver.clone());

        let checked = guard.check_host_port("mixed.test", 443).unwrap();
        assert_eq!(
            checked.addrs,
            vec![
                SocketAddr::new("203.0.113.10".parse().unwrap(), 443),
                SocketAddr::new("10.0.0.5".parse().unwrap(), 443),
            ]
        );
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);

        // One bad address rejects the whole host.
        let err = guard.check_host_port("bad.test", 443).unwrap_err();
        assert!(err.contains("169.254.169.254") && err.contains("metadata"), "{err}");

        let err = guard.check_host_port("empty.test", 443).unwrap_err();
        assert!(err.contains("no addresses"), "{err}");

        // A sensitive address is allowed only when an IP rule covers it.
        let guard = targeted_guard(r#"allowed_hosts = ["private.test"]"#)
            .with_resolver(FakeResolver::new(&[("private.test", &["10.1.2.3"])]));
        let err = guard.check_host_port("private.test", 443).unwrap_err();
        assert!(err.contains("private, loopback or link-local"), "{err}");

        // Resolution errors are reported, not swallowed.
        let guard = targeted_guard(r#"allowed_hosts = ["missing.test"]"#)
            .with_resolver(FakeResolver::new(&[]));
        let err = guard.check_host_port("missing.test", 443).unwrap_err();
        assert!(err.contains("could not resolve"), "{err}");

        // Excluded IPs reject a hostname that resolves to them.
        let guard = targeted_guard(
            r#"allowed_hosts = ["mixed.test"]
excluded_hosts = ["203.0.113.10"]"#,
        )
        .with_resolver(FakeResolver::new(&[("mixed.test", &["203.0.113.10"])]));
        let err = guard.check_host_port("mixed.test", 443).unwrap_err();
        assert!(err.contains("excluded"), "{err}");
    }

    #[test]
    fn a_worker_request_budget_is_shared_by_guard_clones() {
        let budget = Arc::new(RequestBudget::new(2));
        let guard = NetGuard::closed().with_budget(budget.clone());
        let clone = guard.clone();
        assert!(guard.admit_network("a.test", "GET", "http://a.test/").is_ok());
        assert!(clone.admit_network("a.test", "GET", "http://a.test/").is_ok());
        assert!(!budget.exceeded());
        let err = guard.admit_network("a.test", "GET", "http://a.test/").unwrap_err();
        assert!(err.contains("worker request budget (2) reached"), "{err}");
        assert!(budget.exceeded());
        assert_eq!(budget.used(), 2);
    }

    #[test]
    fn url_checks_cover_scheme_default_ports_paths_methods_and_ipv6() {
        let guard = guard_from(
            r#"
mode = "blackbox"
[scope]
allowed_hosts = ["app.test.", "127.0.0.1", "::1"]
ports = [80, 443, 8443]
paths = ["/api/*"]
methods = ["GET"]
"#,
            Some(FakeResolver::new(&[("app.test", &["203.0.113.10"])])),
        );
        let checked = guard.check_url("https://APP.TEST./api/users?x=1", "get").unwrap();
        assert_eq!(checked.host, NormalizedHost::Name("app.test".into()));
        assert_eq!(checked.host_string, "app.test");
        assert_eq!(checked.port, 443);
        assert_eq!(checked.addrs, vec![SocketAddr::new("203.0.113.10".parse().unwrap(), 443)]);
        assert!(guard.check_url("http://app.test/api/users", "GET").is_ok());

        for (url, method, expected) in [
            ("http://app.test:8080/api/users", "GET", "port 8080"),
            ("ftp://app.test/api/users", "GET", "scheme"),
            ("http://user:pass@app.test/api/users", "GET", "credentials"),
            ("http://app.test/admin", "GET", "path"),
            ("http://app.test/api/users", "POST", "method"),
            ("http://169.254.169.254/api/users", "GET", "not in the engagement scope"),
            ("http://127.0.0.1:9000/api/users", "GET", "port 9000"),
        ] {
            let err = guard.check_url(url, method).unwrap_err();
            assert!(err.contains(expected), "{url}: expected {expected:?} in {err:?}");
        }

        // IPv6 literals, including bracketed URLs and mapped forms.
        let v6 = guard_from(
            r#"
mode = "blackbox"
[scope]
allowed_hosts = ["::1", "::ffff:127.0.0.1"]
ports = [8443]
"#,
            None,
        );
        let checked = v6.check_url("http://[::1]:8443/anything", "GET").unwrap();
        assert_eq!(checked.host, NormalizedHost::Ip("::1".parse().unwrap()));
        assert_eq!(checked.addrs, vec![SocketAddr::new("::1".parse().unwrap(), 8443)]);
        let checked = v6.check_url("http://[::ffff:127.0.0.1]:8443/anything", "GET").unwrap();
        assert_eq!(checked.host, NormalizedHost::Ip("127.0.0.1".parse().unwrap()));
        assert_eq!(checked.addrs, vec![SocketAddr::new("127.0.0.1".parse().unwrap(), 8443)]);
    }

    #[test]
    fn closed_and_source_guards_deny_all_network_access() {
        for (guard, expected) in [
            (NetGuard::closed(), "no engagement scope found"),
            (NetGuard::source(), "source-audit mode has no network scope"),
        ] {
            assert!(guard.check_url("http://127.0.0.1/", "GET").unwrap_err().contains(expected));
            assert!(guard.check_host_port("127.0.0.1", 80).unwrap_err().contains(expected));
            assert_eq!(guard.scope(), None);
        }
        let root = std::env::temp_dir().join(format!("dani-netguard-load-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let project = root.join("project");
        let state = root.join("state");
        let cyber = project.join(".dani").join("cyber");
        fs::create_dir_all(&cyber).unwrap();
        // No trusted engagement: closed, even with a project-local file.
        fs::write(cyber.join("engagement.toml"), "mode = \"source\"\n").unwrap();
        assert!(NetGuard::for_cyber_in(&project, &state).unwrap().is_closed());
        // Explicit import makes the template authoritative.
        crate::scope::import_engagement_in(&state, &project, None).unwrap();
        assert!(NetGuard::for_cyber_in(&project, &state).unwrap().is_source());
        // Project-local changes after import are ignored.
        fs::write(
            cyber.join("engagement.toml"),
            "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"evil.test\"]\n",
        )
        .unwrap();
        assert!(NetGuard::for_cyber_in(&project, &state).unwrap().is_source());
        // A broken trusted file fails closed.
        let trusted = crate::scope::trusted_engagement_path_in(&state, &project);
        fs::write(&trusted, "mode = \"nope\"\n").unwrap();
        assert!(NetGuard::for_cyber_in(&project, &state).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    type Response = (u16, Vec<(String, String)>, String);

    struct TestServer {
        addr: SocketAddr,
        thread: Option<JoinHandle<()>>,
        shutdown: Arc<AtomicBool>,
        requests: Arc<AtomicUsize>,
        accepts: Arc<AtomicUsize>,
    }

    impl TestServer {
        fn start(
            route: impl Fn(&str, u16) -> Response + Send + Sync + 'static,
        ) -> TestServer {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let port = addr.port();
            listener.set_nonblocking(true).unwrap();
            let shutdown = Arc::new(AtomicBool::new(false));
            let thread_shutdown = shutdown.clone();
            let requests = Arc::new(AtomicUsize::new(0));
            let thread_requests = requests.clone();
            let accepts = Arc::new(AtomicUsize::new(0));
            let thread_accepts = accepts.clone();
            let route = Arc::new(route);
            let thread = thread::spawn(move || {
                while !thread_shutdown.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            thread_accepts.fetch_add(1, Ordering::Relaxed);
                            let route = route.clone();
                            let requests = thread_requests.clone();
                            thread::spawn(move || {
                                handle_test_connection(stream, port, &*route, &requests);
                            });
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(2)),
                    }
                }
            });
            TestServer { addr, thread: Some(thread), shutdown, requests, accepts }
        }

        fn port(&self) -> u16 {
            self.addr.port()
        }

        fn requests(&self) -> usize {
            self.requests.load(Ordering::Relaxed)
        }

        fn accepts(&self) -> usize {
            self.accepts.load(Ordering::Relaxed)
        }
    }

    fn handle_test_connection(
        mut stream: TcpStream,
        port: u16,
        route: &(dyn Fn(&str, u16) -> Response + Send + Sync),
        requests: &AtomicUsize,
    ) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            }
        }
        let head = String::from_utf8_lossy(&buffer).into_owned();
        let request_line = head.lines().next().unwrap_or("").to_string();
        let path = request_line.split_whitespace().nth(1).unwrap_or("/").to_string();
        requests.fetch_add(1, Ordering::Relaxed);
        let (status, headers, body) = route(&path, port);
        let reason = match status {
            200 => "OK",
            302 => "Found",
            _ => "Error",
        };
        let mut response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in headers {
            response.push_str(&format!("{name}: {value}\r\n"));
        }
        response.push_str("\r\n");
        response.push_str(&body);
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn fetch_route(path: &str, port: u16) -> Response {
        match path {
            "/ok" | "/api/ok" => (
                200,
                vec![("Content-Type".into(), "text/plain".into())],
                "hello-ok".into(),
            ),
            "/go" => (302, vec![("Location".into(), "/ok".into())], String::new()),
            "/api/redirect" => {
                (302, vec![("Location".into(), "/api/ok".into())], String::new())
            }
            "/to-admin" => (302, vec![("Location".into(), "/admin".into())], String::new()),
            "/to-other-host" => (
                302,
                vec![("Location".into(), format!("http://evil.test:{port}/ok"))],
                String::new(),
            ),
            "/to-other-port" => (
                302,
                vec![("Location".into(), format!("http://127.0.0.1:{}/ok", port + 1))],
                String::new(),
            ),
            "/to-internal" => (
                302,
                vec![("Location".into(), format!("http://internal.test:{port}/ok"))],
                String::new(),
            ),
            "/to-metadata" => (
                302,
                vec![("Location".into(), format!("http://metadata.test:{port}/ok"))],
                String::new(),
            ),
            "/loop" => (302, vec![("Location".into(), "/loop".into())], String::new()),
            _ => (404, Vec::new(), "not-found".into()),
        }
    }

    #[test]
    fn fetch_follows_in_scope_redirects_and_rejects_bad_hops() {
        let server = TestServer::start(fetch_route);
        let port = server.port();
        let resolver = FakeResolver::new(&[
            ("target.test", &["127.0.0.1"]),
            ("internal.test", &["10.0.0.1"]),
            ("metadata.test", &["169.254.169.254"]),
        ]);
        let guard = targeted_guard(&format!(
            r#"
allowed_hosts = ["127.0.0.1", "target.test"]
allowed_domains = ["internal.test", "metadata.test"]
ports = [{port}]
paths = ["/go", "/ok", "/api/redirect", "/api/ok", "/to-admin", "/to-other-host", "/to-other-port", "/to-internal", "/to-metadata", "/loop"]
"#
        ))
        .with_resolver(resolver);

        // In-scope relative redirect, pinned through the fake resolver.
        let fetched = guard
            .fetch(&format!("http://target.test:{port}/go"), "dani-test")
            .unwrap();
        assert_eq!(fetched.status, 200);
        assert_eq!(fetched.body, "hello-ok");
        assert!(fetched.final_url.ends_with("/ok"), "{}", fetched.final_url);

        // Trailing-dot and uppercase hostnames normalize before matching and
        // pinning (the fake resolver is the only DNS source).
        let fetched = guard
            .fetch(&format!("http://TARGET.TEST.:{port}/ok"), "dani-test")
            .unwrap();
        assert_eq!(fetched.body, "hello-ok");

        // In-scope absolute-path redirect.
        let fetched = guard
            .fetch(&format!("http://target.test:{port}/api/redirect"), "dani-test")
            .unwrap();
        assert_eq!(fetched.status, 200);
        assert!(fetched.final_url.ends_with("/api/ok"), "{}", fetched.final_url);

        // Redirect to an out-of-scope path on the same host.
        let err = guard
            .fetch(&format!("http://target.test:{port}/to-admin"), "dani-test")
            .unwrap_err();
        assert!(err.contains("redirect") && err.contains("path"), "{err}");

        // Redirect to an out-of-scope host.
        let err = guard
            .fetch(&format!("http://127.0.0.1:{port}/to-other-host"), "dani-test")
            .unwrap_err();
        assert!(err.contains("redirect") && err.contains("evil.test"), "{err}");

        // Redirect to an out-of-scope port.
        let err = guard
            .fetch(&format!("http://127.0.0.1:{port}/to-other-port"), "dani-test")
            .unwrap_err();
        assert!(err.contains("redirect") && err.contains("port"), "{err}");

        // Redirect to a hostname resolving to a private address not in scope.
        let err = guard
            .fetch(&format!("http://127.0.0.1:{port}/to-internal"), "dani-test")
            .unwrap_err();
        assert!(
            err.contains("redirect") && err.contains("private, loopback or link-local"),
            "{err}"
        );

        // Redirect resolving to a metadata address.
        let err = guard
            .fetch(&format!("http://127.0.0.1:{port}/to-metadata"), "dani-test")
            .unwrap_err();
        assert!(err.contains("redirect") && err.contains("metadata"), "{err}");

        // Redirect loops stop at MAX_REDIRECTS.
        let err = guard
            .fetch(&format!("http://127.0.0.1:{port}/loop"), "dani-test")
            .unwrap_err();
        assert!(err.contains("too many redirects"), "{err}");

        assert!(server.requests() >= 2);
    }

    fn read_to_end(stream: &mut impl Read) -> String {
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&response).into_owned()
    }

    fn read_head(stream: &mut impl Read) -> String {
        let mut buffer = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    buffer.push(byte[0]);
                    if buffer.ends_with(b"\r\n\r\n") || buffer.ends_with(b"\n\n") {
                        break;
                    }
                }
            }
        }
        String::from_utf8_lossy(&buffer).into_owned()
    }

    fn test_gate(guard: &NetGuard) -> (EgressGate, PathBuf) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "dani-gate-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let socket = dir.join(GATE_SOCKET_FILE);
        let gate = guard.start_gate_unix(&socket).unwrap();
        (gate, socket)
    }

    fn connect_gate(socket: &Path) -> UnixStream {
        let stream = UnixStream::connect(socket).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        stream
    }

    fn send_gate_request(stream: &mut UnixStream, request: &str) -> String {
        stream.write_all(request.as_bytes()).unwrap();
        stream.flush().unwrap();
        read_to_end(stream)
    }

    #[test]
    fn egress_gate_forwards_http_and_blocks_out_of_scope_requests() {
        let target = TestServer::start(|path, _port| match path {
            "/ok" => (200, Vec::new(), "gate-ok".to_string()),
            _ => (404, Vec::new(), "nope".to_string()),
        });
        let port = target.port();
        let guard = targeted_guard(&format!(
            r#"
allowed_hosts = ["127.0.0.1"]
ports = [{port}]
paths = ["/ok"]
methods = ["GET"]
"#
        ));
        let (gate, socket) = test_gate(&guard);

        // Allowed absolute-form request.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!(
                "GET http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("gate-ok"), "{response}");
        assert_eq!(target.requests(), 1);

        // Out-of-scope path.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!("GET http://127.0.0.1:{port}/admin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("path"), "{response}");
        assert_eq!(target.requests(), 1);

        // Out-of-scope method.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!("POST http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("method"), "{response}");
        assert_eq!(target.requests(), 1);

        // Out-of-scope port (never connects anywhere).
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!("GET http://127.0.0.1:{}/ok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", port + 1),
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("port"), "{response}");
        assert_eq!(target.requests(), 1);

        // Out-of-scope host.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            "GET http://example.com/ok HTTP/1.1\r\nHost: example.com\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("not in the engagement scope"), "{response}");
        assert_eq!(target.requests(), 1);

        // CONNECT cannot enforce path or method restrictions, so it is denied.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("CONNECT"), "{response}");
        assert_eq!(target.requests(), 1);
        assert_eq!(target.accepts(), 1);
        drop(gate);
        let _ = fs::remove_dir_all(socket.parent().unwrap());
    }

    #[test]
    fn egress_gate_tunnels_scoped_connect_and_uses_pinned_resolution() {
        let target = TestServer::start(|_path, _port| (200, Vec::new(), "tunnel-ok".to_string()));
        let port = target.port();
        let resolver = FakeResolver::new(&[
            ("allowed.test", &["127.0.0.1"]),
            ("metadata.test", &["169.254.169.254"]),
            ("internal.test", &["10.0.0.1"]),
        ]);
        let guard = targeted_guard(&format!(
            r#"
allowed_hosts = ["allowed.test", "metadata.test", "internal.test", "127.0.0.1"]
ports = [{port}]
"#
        ))
        .with_resolver(resolver.clone());
        let (gate, socket) = test_gate(&guard);

        // CONNECT to an allowed hostname resolves, pins 127.0.0.1 and tunnels.
        let mut stream = connect_gate(&socket);
        stream
            .write_all(
                format!("CONNECT allowed.test:{port} HTTP/1.1\r\nHost: allowed.test:{port}\r\n\r\n")
                    .as_bytes(),
            )
            .unwrap();
        stream.flush().unwrap();
        let head = read_head(&mut stream);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        stream
            .write_all(b"GET /tunnel HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n")
            .unwrap();
        stream.flush().unwrap();
        let tunnel_response = read_to_end(&mut stream);
        assert!(tunnel_response.contains("tunnel-ok"), "{tunnel_response}");
        assert_eq!(target.requests(), 1);
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);

        // CONNECT by IP literal also tunnels.
        let mut stream = connect_gate(&socket);
        stream
            .write_all(
                format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .as_bytes(),
            )
            .unwrap();
        stream.flush().unwrap();
        let head = read_head(&mut stream);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        stream
            .write_all(b"GET /ip-tunnel HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        stream.flush().unwrap();
        let tunnel_response = read_to_end(&mut stream);
        assert!(tunnel_response.contains("tunnel-ok"), "{tunnel_response}");
        assert_eq!(target.requests(), 2);

        // CONNECT to a metadata address is denied after resolution.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!("CONNECT metadata.test:{port} HTTP/1.1\r\nHost: metadata.test:{port}\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("metadata"), "{response}");

        // CONNECT to a private address outside scope.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!("CONNECT internal.test:{port} HTTP/1.1\r\nHost: internal.test:{port}\r\n\r\n"),
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("private, loopback or link-local"), "{response}");

        // CONNECT to an out-of-scope port and host.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", port + 1),
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("port"), "{response}");

        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            "CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test:443\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");

        assert_eq!(target.requests(), 2);

        // Closed and source guards deny all gate traffic.
        for (guard, expected) in [
            (NetGuard::closed(), "no engagement scope found"),
            (NetGuard::source(), "source-audit mode has no network scope"),
        ] {
            let (_gate, socket) = test_gate(&guard);
            let mut stream = connect_gate(&socket);
            let response = send_gate_request(
                &mut stream,
                &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
            );
            assert!(response.starts_with("HTTP/1.1 403"), "{response}");
            assert!(response.contains(expected), "{response}");
            drop(_gate);
            let _ = fs::remove_dir_all(socket.parent().unwrap());
        }
        drop(gate);
        let _ = fs::remove_dir_all(socket.parent().unwrap());
    }

    struct MultiRequestServer {
        addr: SocketAddr,
        seen: Arc<Mutex<Vec<(String, String, Vec<u8>)>>>,
        shutdown: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl MultiRequestServer {
        fn start() -> MultiRequestServer {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let shutdown = Arc::new(AtomicBool::new(false));
            let thread_shutdown = shutdown.clone();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let thread_seen = seen.clone();
            let thread = thread::spawn(move || {
                while !thread_shutdown.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let seen = thread_seen.clone();
                            thread::spawn(move || handle_multi_connection(stream, &seen));
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(2)),
                    }
                }
            });
            MultiRequestServer { addr, seen, shutdown, thread: Some(thread) }
        }

        fn port(&self) -> u16 {
            self.addr.port()
        }

        fn seen(&self) -> Vec<(String, String, Vec<u8>)> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl Drop for MultiRequestServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    struct BufferedTcp {
        stream: TcpStream,
        pending: Vec<u8>,
    }

    impl BufferedTcp {
        fn fill(&mut self) -> io::Result<bool> {
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) => Ok(false),
                Ok(read) => {
                    self.pending.extend_from_slice(&chunk[..read]);
                    Ok(true)
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    Ok(false)
                }
                Err(err) => Err(err),
            }
        }

        fn read_line(&mut self) -> io::Result<Option<Vec<u8>>> {
            loop {
                if let Some(position) = self.pending.iter().position(|byte| *byte == b'\n') {
                    let mut line: Vec<u8> = self.pending.drain(..=position).collect();
                    line.pop();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(Some(line));
                }
                if !self.fill()? {
                    return Ok(None);
                }
            }
        }

        fn read_exact_bytes(&mut self, count: usize) -> io::Result<Vec<u8>> {
            while self.pending.len() < count {
                if !self.fill()? {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short body"));
                }
            }
            Ok(self.pending.drain(..count).collect())
        }
    }

    /// Accepts several requests on one connection and records every request
    /// that arrives, so a leaked pipelined request would be visible.
    fn handle_multi_connection(
        stream: TcpStream,
        seen: &Arc<Mutex<Vec<(String, String, Vec<u8>)>>>,
    ) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buffered = BufferedTcp { stream, pending: Vec::new() };
        loop {
            let Some(line) = (match buffered.read_line() {
                Ok(Some(line)) => Some(line),
                _ => None,
            }) else {
                break;
            };
            if line.is_empty() {
                continue;
            }
            let _ = buffered.stream.set_read_timeout(Some(Duration::from_secs(2)));
            let request_line = String::from_utf8_lossy(&line).into_owned();
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let mut content_length = 0usize;
            let mut chunked = false;
            loop {
                let Some(header) = (match buffered.read_line() {
                    Ok(Some(line)) => Some(line),
                    _ => None,
                }) else {
                    return;
                };
                if header.is_empty() {
                    break;
                }
                if let Some((name, value)) = String::from_utf8_lossy(&header).split_once(':') {
                    match name.trim().to_ascii_lowercase().as_str() {
                        "content-length" => content_length = value.trim().parse().unwrap_or(0),
                        "transfer-encoding"
                            if value.trim().eq_ignore_ascii_case("chunked") =>
                        {
                            chunked = true;
                        }
                        _ => {}
                    }
                }
            }
            let body = if chunked {
                let mut body = Vec::new();
                loop {
                    let Some(size_line) = (match buffered.read_line() {
                        Ok(Some(line)) => Some(line),
                        _ => None,
                    }) else {
                        return;
                    };
                    let size_text = String::from_utf8_lossy(&size_line);
                    let size = usize::from_str_radix(
                        size_text.trim().split(';').next().unwrap_or("").trim(),
                        16,
                    )
                    .unwrap_or(0);
                    if size == 0 {
                        loop {
                            match buffered.read_line() {
                                Ok(Some(trailer)) if trailer.is_empty() => break,
                                Ok(Some(_)) => {}
                                _ => return,
                            }
                        }
                        break;
                    }
                    match buffered.read_exact_bytes(size) {
                        Ok(data) => body.extend_from_slice(&data),
                        Err(_) => return,
                    }
                    if buffered.read_exact_bytes(2).is_err() {
                        return;
                    }
                }
                body
            } else if content_length > 0 {
                match buffered.read_exact_bytes(content_length) {
                    Ok(data) => data,
                    Err(_) => return,
                }
            } else {
                Vec::new()
            };
            seen.lock().unwrap().push((method, path.clone(), body));
            let response_body = format!("saw {path}");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{response_body}",
                response_body.len()
            );
            if buffered.stream.write_all(response.as_bytes()).is_err() {
                return;
            }
            let _ = buffered.stream.flush();
            // Wait only briefly for a leaked pipelined request before closing.
            let _ = buffered.stream.set_read_timeout(Some(Duration::from_millis(150)));
        }
    }

    #[test]
    fn forward_proxy_never_relays_bytes_after_the_validated_request() {
        let server = MultiRequestServer::start();
        let port = server.port();
        let guard = targeted_guard(&format!(
            r#"
allowed_hosts = ["127.0.0.1"]
ports = [{port}]
paths = ["/ok"]
methods = ["GET", "POST"]
"#
        ));
        let (gate, socket) = test_gate(&guard);

        // A pipelined second request in the same write must not reach upstream.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!(
                "GET http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n\
                 GET http://127.0.0.1:{port}/admin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("saw /ok"), "{response}");
        assert!(!response.contains("admin"), "{response}");
        assert_eq!(
            server.seen(),
            vec![("GET".to_string(), "/ok".to_string(), Vec::new())]
        );

        // Content-Length body plus a pipelined request: only the body crosses.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!(
                "POST http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\n\r\n\
                 helloGET http://127.0.0.1:{port}/admin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("saw /ok"), "{response}");
        let seen = server.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[1], ("POST".to_string(), "/ok".to_string(), b"hello".to_vec()));

        // Chunked body plus a pipelined request: only the framed chunks cross.
        let mut stream = connect_gate(&socket);
        let response = send_gate_request(
            &mut stream,
            &format!(
                "POST http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nhello\r\n0\r\n\r\nGET http://127.0.0.1:{port}/admin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ),
        );
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("saw /ok"), "{response}");
        let seen = server.seen();
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert_eq!(seen[2], ("POST".to_string(), "/ok".to_string(), b"hello".to_vec()));

        // Ambiguous or unsupported framing is rejected before any connection.
        for (headers, expected) in [
            ("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", "ambiguous"),
            ("Content-Length: 5\r\nContent-Length: 5\r\n", "duplicate Content-Length"),
            ("Content-Length: nope\r\n", "invalid Content-Length"),
            ("Transfer-Encoding: gzip\r\n", "unsupported Transfer-Encoding"),
            ("Expect: something-else\r\n", "unsupported Expect"),
        ] {
            let mut stream = connect_gate(&socket);
            let response = send_gate_request(
                &mut stream,
                &format!(
                    "POST http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{headers}\r\n"
                ),
            );
            assert!(response.starts_with("HTTP/1.1 400"), "{headers}: {response}");
            assert!(response.contains(expected), "{headers}: {response}");
        }
        assert_eq!(server.seen().len(), 3, "bad framing must not reach upstream");

        // Standard large uploads send `Expect: 100-continue`; the gate
        // answers 100 Continue after validation, strips the header, then
        // forwards the framed body.
        let body = vec![b'a'; 2 * 1024 * 1024];
        let mut stream = connect_gate(&socket);
        stream
            .write_all(
                format!(
                    "POST http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .unwrap();
        stream.flush().unwrap();
        let interim = read_head(&mut stream);
        assert!(interim.starts_with("HTTP/1.1 100 Continue"), "{interim}");
        stream.write_all(&body).unwrap();
        stream.flush().unwrap();
        let response = read_to_end(&mut stream);
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("saw /ok"), "{response}");
        let seen = server.seen();
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert_eq!(seen[3].0, "POST");
        assert_eq!(seen[3].1, "/ok");
        assert_eq!(seen[3].2.len(), body.len());
        assert_eq!(seen[3].2, body);
        drop(gate);
        let _ = fs::remove_dir_all(socket.parent().unwrap());
    }

    #[test]
    fn unix_socket_gate_and_sandbox_gate_lifecycle() {
        let target = TestServer::start(|_path, _port| (200, Vec::new(), "unix-ok".to_string()));
        let port = target.port();
        let guard = targeted_guard(&format!(
            r#"
allowed_hosts = ["127.0.0.1"]
ports = [{port}]
"#
        ));
        let root = std::env::temp_dir().join(format!("dani-netguard-gate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let socket_path = root.join("proxy.sock");
        let gate = guard.start_gate_unix(&socket_path).unwrap();
        assert_eq!(gate.gate_dir(), Some(root.as_path()));
        assert!(socket_path.exists());
        let mut stream = UnixStream::connect(&socket_path).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        stream
            .write_all(
                format!(
                    "GET http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        stream.flush().unwrap();
        let response = read_to_end(&mut stream);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("unix-ok"), "{response}");
        drop(stream);
        drop(gate);
        assert!(!socket_path.exists(), "the gate must remove its socket on drop");
        let _ = fs::remove_dir_all(&root);

        // Sandbox gate: temporary directory with proxy.sock, cleaned up on drop.
        let gate = guard.start_sandbox_gate().unwrap();
        let dir = gate.gate_dir().expect("gate dir").to_path_buf();
        assert!(dir.join(GATE_SOCKET_FILE).exists());
        drop(gate);
        assert!(!dir.exists(), "the sandbox gate must remove its directory on drop");
    }

    #[test]
    fn sandbox_gate_publishes_the_scope_restrictions_for_helpers() {
        let engagement = parse_engagement(
            "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"127.0.0.1\"]\n\
             ports = [8080]\npaths = [\"/api/*\"]\nmax_rate = 2\n",
        )
        .unwrap();
        let gate = NetGuard::from_engagement(&engagement)
            .start_sandbox_gate()
            .unwrap();
        let text = fs::read_to_string(gate.gate_dir().unwrap().join(GATE_LIMITS_FILE)).unwrap();
        let limits: GateLimits = serde_json::from_str(&text).unwrap();
        assert_eq!(limits, GateLimits::from_scope(&engagement.scope));
        assert!(!limits.load_testing);
        assert!(!NetGuard::from_engagement(&engagement).load_testing_approved());
        assert_eq!(limits.to_scope().max_rate, Some(2.0));
        assert!(limits.to_scope().check_path("/admin").is_err());
        assert!(limits.to_scope().check_host_port("127.0.0.1", 8080).is_ok());
        assert!(limits.to_scope().check_host_port("localhost", 8080).is_err());

        // The trusted [load_testing] approval is propagated to the helper
        // through the gate limits, and shown in the scope summary.
        let approved = parse_engagement(
            "mode = \"blackbox\"\n[load_testing]\napproved = true\n\
             [scope]\nallowed_hosts = [\"127.0.0.1\"]\nports = [8080]\n",
        )
        .unwrap();
        let guard = NetGuard::from_engagement(&approved);
        assert!(guard.load_testing_approved());
        assert!(guard.scope_summary().contains("load_testing = approved"));
        let gate = guard.start_sandbox_gate().unwrap();
        let text = fs::read_to_string(gate.gate_dir().unwrap().join(GATE_LIMITS_FILE)).unwrap();
        let limits: GateLimits = serde_json::from_str(&text).unwrap();
        assert!(limits.load_testing);
    }

    #[test]
    fn governor_admission_and_scope_classification_in_the_network_gate() {
        let root = std::env::temp_dir().join(format!("dani-netguard-governor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let project = root.join("project");
        let state = root.join("state");
        let cyber = project.join(".dani").join("cyber");
        fs::create_dir_all(&cyber).unwrap();
        let template = cyber.join("engagement.toml");
        fs::write(
            &template,
            "id = \"acme\"\nmode = \"blackbox\"\n[scope]\nallowed_hosts = [\"127.0.0.1\", \"app.test\"]\nports = [1]\npaths = [\"/ok\"]\nmethods = [\"GET\"]\nmax_rate = 10\nmax_burst = 10\nmax_concurrency = 1\nmax_requests = 10\n",
        )
        .unwrap();
        crate::scope::import_engagement_in(&state, &project, Some(&template)).unwrap();
        let guard = NetGuard::for_cyber_in(&project, &state).unwrap();
        let governor = guard.governor().unwrap().clone();

        // Malformed URLs, unsupported schemes and DNS errors are ordinary
        // failed calls, not scope violation attempts.
        assert!(guard.fetch("not a url", "ua").is_err());
        assert!(guard.fetch("ftp://127.0.0.1/ok", "ua").is_err());
        let dns_guard = NetGuard::for_cyber_in(&project, &state)
            .unwrap()
            .with_resolver(FakeResolver::new(&[]));
        let err = dns_guard.fetch("http://app.test:1/ok", "ua").unwrap_err();
        assert!(err.contains("could not resolve host"), "{err}");
        let status = governor.status();
        assert_eq!(status.scope_violations, 0, "{status:?}");
        assert!(status.stop_reason.is_none(), "{status:?}");

        // client_for returns the admission, so holding it keeps the
        // concurrency lease until the request/response completes.
        let (_, _, first) = guard.client_for("http://127.0.0.1:1/ok", "GET").unwrap();
        assert!(first.is_some());
        let err = guard.client_for("http://127.0.0.1:1/ok", "GET").unwrap_err();
        assert!(err.contains("concurrency limit reached for host 127.0.0.1"), "{err}");
        drop(first);
        let (_, _, again) = guard.client_for("http://127.0.0.1:1/ok", "GET").unwrap();
        assert!(again.is_some());
        drop(again);

        // An actual policy denial records a scope violation and stops.
        let err = guard.fetch("http://127.0.0.1:1/admin", "ua").unwrap_err();
        assert!(err.contains("path"), "{err}");
        let status = governor.status();
        assert_eq!(status.scope_violations, 1);
        assert!(
            status.stop_reason.as_deref().unwrap().contains("scope violation attempt"),
            "{status:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
