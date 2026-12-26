//! The only network path of the helpers.
//!
//! *Direct* mode (host): the trusted engagement's [`NetGuard`] checks scope,
//! pins DNS and charges the governor. *Gated* mode (sandbox,
//! `DANI_CYBER_EGRESS=1`): everything goes through the loopback egress proxy,
//! which does the same checks on the host side.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use dani::governor::{RequestAdmission, is_scope_reason};
use dani::netguard::{GATE_LIMITS_PATH, GateLimits, NetGuard};
use dani::ratelimit::{LimitError, Limits, Permit, RateLimiter};
use dani::scope::{Scope, default_state_root};
use reqwest::blocking::{Client, Response};
use reqwest::{Method, Url, redirect::Policy};

use crate::Failure;

/// Requests per second per host when neither scope nor `--rate` sets one.
const DEFAULT_RATE: f64 = 10.0;
/// How long a helper waits for a rate or concurrency slot before giving up.
const SLOT_WAIT: Duration = Duration::from_secs(60);
const GATE_PREFIX: &str = "egress gate: ";
/// Headers that would reach another virtual host or break request framing.
const FORBIDDEN_HEADERS: [&str; 6] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "expect",
    "upgrade",
];

/// Options shared by every network helper.
#[derive(Debug, Clone, clap::Args)]
pub struct NetArgs {
    /// Project folder whose trusted engagement applies (host use).
    #[arg(long, default_value = ".")]
    pub project: PathBuf,
    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=60))]
    pub timeout: u64,
    /// Requests per second per host; can only lower the engagement limit.
    #[arg(long)]
    pub rate: Option<f64>,
    /// Print JSON.
    #[arg(long)]
    pub json: bool,
}

enum Mode {
    Direct(Box<NetGuard>),
    Gated(SocketAddr),
}

pub struct Net {
    mode: Mode,
    /// Restrictions checked locally so a helper never trips the gate (one
    /// scope violation stops the whole engagement).
    restrictions: Scope,
    pacer: RateLimiter,
    rate: f64,
    timeout: Duration,
    max_concurrency: Option<u32>,
    load_testing: bool,
}

/// A buffered HTTP response.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    /// Lowercase names, in arrival order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
    /// Time from sending to the end of the body, without rate-limit waits.
    pub elapsed: Duration,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// A connected raw TCP stream holding its rate and concurrency slots.
pub struct Tunnel {
    pub stream: TcpStream,
    _permit: Permit,
    _admission: Option<RequestAdmission>,
}

/// The gate proxy address: only the loopback bridge the sandbox sets up.
fn gate_proxy(value: &str) -> Result<SocketAddr, Failure> {
    let refuse = || {
        Failure::Refused(format!(
            "DANI_CYBER_EGRESS is set but HTTP_PROXY is not the loopback egress gate: {value:?}"
        ))
    };
    let url = Url::parse(value).map_err(|_| refuse())?;
    let host = url.host_str().ok_or_else(refuse)?;
    let ip: std::net::IpAddr = host
        .trim_matches(['[', ']'])
        .parse()
        .map_err(|_| refuse())?;
    match (ip.is_loopback(), url.port()) {
        (true, Some(port)) => Ok(SocketAddr::new(ip, port)),
        _ => Err(refuse()),
    }
}

/// The effective rate: `--rate` may only lower the scope limit. `default` is
/// a helper's own gentler default, itself capped by the scope.
fn effective_rate(
    requested: Option<f64>,
    scope: Option<f64>,
    default: Option<f64>,
) -> Result<f64, Failure> {
    let Some(rate) = requested else {
        return Ok(match (scope, default) {
            (Some(max), Some(default)) => max.min(default),
            (Some(max), None) => max,
            (None, default) => default.unwrap_or(DEFAULT_RATE),
        });
    };
    if !rate.is_finite() || rate <= 0.0 {
        return Err(Failure::Refused(
            "--rate must be a positive number".to_string(),
        ));
    }
    match scope {
        Some(max) if rate > max => Err(Failure::Refused(format!(
            "--rate {rate} is above the engagement limit of {max} requests per second"
        ))),
        _ => Ok(rate),
    }
}

fn retry_after_ms(error: &str) -> Option<Duration> {
    let rest = error.split("retry after ").nth(1)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok().map(Duration::from_millis)
}

/// Delay before retrying a transient rate or concurrency refusal.
fn transient(error: &str) -> Option<Duration> {
    if error.contains("rate limit reached") {
        Some(retry_after_ms(error).unwrap_or(Duration::from_millis(100)))
    } else if error.contains("concurrency limit reached") {
        Some(Duration::from_millis(50))
    } else {
        None
    }
}

fn classify(error: String) -> Failure {
    if error.starts_with("Blocked by governor")
        || error.starts_with("no engagement scope")
        || is_scope_reason(&error)
    {
        Failure::Refused(error)
    } else {
        Failure::Failed(error)
    }
}

fn record_violation(guard: &NetGuard, error: &str) {
    if is_scope_reason(error)
        && let Some(governor) = guard.governor()
    {
        governor.record_scope_violation(error);
    }
}

impl Net {
    /// `default_rate` and `concurrency` are only set by the load tester.
    pub fn open(
        args: &NetArgs,
        default_rate: Option<f64>,
        concurrency: Option<u32>,
    ) -> Result<Net, Failure> {
        let gated = std::env::var("DANI_CYBER_EGRESS").is_ok_and(|value| value == "1");
        let (mode, limits) = if gated {
            let proxy = std::env::var("HTTP_PROXY").unwrap_or_default();
            // Without the host rules a redirect could not be judged locally
            // and would cost a scope violation: fail closed.
            let path = std::env::var_os("DANI_CYBER_LIMITS")
                .map_or_else(|| PathBuf::from(GATE_LIMITS_PATH), PathBuf::from);
            let limits: GateLimits = std::fs::read_to_string(&path)
                .map_err(|err| err.to_string())
                .and_then(|text| serde_json::from_str(&text).map_err(|err| err.to_string()))
                .map_err(|err| {
                    Failure::Refused(format!(
                        "cannot read the egress gate limits {}: {err}",
                        path.display()
                    ))
                })?;
            (Mode::Gated(gate_proxy(&proxy)?), limits)
        } else {
            let guard = NetGuard::for_cyber_in(&args.project, &default_state_root())
                .map_err(Failure::Refused)?;
            let Some(scope) = guard.scope() else {
                return Err(Failure::Refused(
                    "no targeted engagement scope for this project: network access is closed \
                     (run `dani cyber import` with mode blackbox or greybox)"
                        .to_string(),
                ));
            };
            let mut limits = GateLimits::from_scope(scope);
            limits.load_testing = guard.load_testing_approved();
            (Mode::Direct(Box::new(guard)), limits)
        };
        let load_testing = limits.load_testing;
        let rate = effective_rate(args.rate, limits.max_rate, default_rate)?;
        if let (Some(wanted), Some(max)) = (concurrency, limits.max_concurrency)
            && wanted > max
        {
            return Err(Failure::Refused(format!(
                "concurrency {wanted} is above the engagement limit of {max}"
            )));
        }
        let pacer = RateLimiter::new(Limits {
            rate_per_sec: Some(rate),
            burst: Some(1),
            jitter_ms: 0,
            max_concurrency: limits.max_concurrency,
        });
        pacer.validate().map_err(Failure::Refused)?;
        Ok(Net {
            mode,
            restrictions: limits.to_scope(),
            pacer,
            rate,
            timeout: Duration::from_secs(args.timeout),
            max_concurrency: limits.max_concurrency,
            load_testing,
        })
    }

    pub fn is_gated(&self) -> bool {
        matches!(self.mode, Mode::Gated(_))
    }

    /// Requests per second per host this helper paces itself to.
    pub fn rate(&self) -> f64 {
        self.rate
    }

    pub fn max_concurrency(&self) -> Option<u32> {
        self.max_concurrency
    }

    /// The engagement's per-host `max_rate` limit, when configured.
    pub fn scope_max_rate(&self) -> Option<f64> {
        self.restrictions.max_rate
    }

    /// True when the trusted engagement approved load testing
    /// (`[load_testing] approved = true`); gated helpers read the flag from
    /// the host-written gate limits.
    pub fn load_testing_approved(&self) -> bool {
        self.load_testing
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Side-effect-free check used to filter discovered URLs: nothing is
    /// sent and no violation is recorded.
    pub fn permits(&self, url: &Url, method: &str) -> Result<(), String> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!("scheme {:?} is not allowed", url.scheme()));
        }
        let host = url.host_str().ok_or("URL has no host")?;
        let port = url.port_or_known_default().ok_or("URL has no port")?;
        self.restrictions
            .check_request(host, port, url.path(), method)?;
        self.gate_can_enforce(url)
    }

    /// HTTPS through the gate is an opaque tunnel.
    fn gate_can_enforce(&self, url: &Url) -> Result<(), String> {
        if self.is_gated() && url.scheme() == "https" && self.restricts_requests() {
            return Err(
                "the egress gate cannot enforce path or method scope over HTTPS".to_string(),
            );
        }
        Ok(())
    }

    fn restricts_requests(&self) -> bool {
        self.restrictions.paths_restricted() || self.restrictions.methods_restricted()
    }

    fn pace(&self, host: &str) -> Result<Permit, Failure> {
        let deadline = Instant::now() + SLOT_WAIT;
        loop {
            let wait = match self.pacer.acquire(host) {
                Ok((permit, _)) => return Ok(permit),
                Err(LimitError::Rate { retry_after }) => retry_after,
                Err(LimitError::Concurrency { .. }) => Duration::from_millis(20),
            };
            if Instant::now() + wait > deadline {
                return Err(Failure::Refused(format!(
                    "no request slot for {host} within {}s",
                    SLOT_WAIT.as_secs()
                )));
            }
            thread::sleep(wait.max(Duration::from_millis(1)));
        }
    }

    /// Sends one request without following redirects and reads at most
    /// `max_body` bytes of the response.
    pub fn send(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<&str>,
        max_body: usize,
    ) -> Result<Reply, Failure> {
        self.send_with_deadline(
            method,
            url,
            headers,
            body,
            max_body,
            Instant::now() + SLOT_WAIT,
            false,
        )
    }

    /// Like [`Net::send`], but retry waits end at `deadline`; used by the
    /// bounded load tester so a slow governor retry never outlives the
    /// approved run duration. A transient wait that does not fit returns a
    /// clear refusal instead of sleeping past the deadline.
    pub fn send_until(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<&str>,
        max_body: usize,
        deadline: Instant,
    ) -> Result<Reply, Failure> {
        self.send_with_deadline(method, url, headers, body, max_body, deadline, true)
    }

    fn send_with_deadline(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<&str>,
        max_body: usize,
        deadline: Instant,
        bounded: bool,
    ) -> Result<Reply, Failure> {
        let verb = Method::from_bytes(method.as_bytes())
            .map_err(|_| Failure::Refused(format!("invalid HTTP method {method:?}")))?;
        for (name, _) in headers {
            let name = name.trim().to_ascii_lowercase();
            if FORBIDDEN_HEADERS.contains(&name.as_str()) || name.starts_with("proxy-") {
                return Err(Failure::Refused(format!(
                    "header {name:?} cannot be overridden"
                )));
            }
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Failure::Refused(
                "URLs with embedded credentials are not allowed".to_string(),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| Failure::Refused(format!("URL {url} has no host")))?;
        loop {
            let _permit = self.pace(host)?;
            let (client, _admission) = match &self.mode {
                Mode::Direct(guard) => match guard.client_for(url.as_str(), method) {
                    Ok((client, _, admission)) => (client, admission),
                    Err(err) => match transient(&err) {
                        Some(wait) => {
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            if wait < remaining {
                                thread::sleep(wait);
                                continue;
                            }
                            if bounded {
                                return Err(Failure::Refused(format!(
                                    "run duration reached while waiting for the governor: {err}"
                                )));
                            }
                            return Err(classify(err));
                        }
                        None => return Err(classify(err)),
                    },
                },
                Mode::Gated(proxy) => {
                    // Explicit targets are left to the gate, which checks and
                    // records them.
                    self.gate_can_enforce(url).map_err(Failure::Refused)?;
                    (self.proxy_client(*proxy)?, None)
                }
            };
            let mut request = client
                .request(verb.clone(), url.clone())
                .timeout(self.timeout);
            for (name, value) in headers {
                request = request.header(name, value);
            }
            if let Some(body) = body {
                request = request.body(body.to_string());
            }
            let started = Instant::now();
            let response = request.send().map_err(|err| {
                Failure::Failed(format!("request to {url} failed: {}", chain(&err)))
            })?;
            let mut reply = read_reply(response, max_body)?;
            reply.elapsed = started.elapsed();
            if self.is_gated()
                && let Some(message) = gate_refusal(&reply)
            {
                match transient(&message) {
                    Some(wait) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if wait < remaining {
                            thread::sleep(wait);
                            continue;
                        }
                        if bounded {
                            return Err(Failure::Refused(format!(
                                "run duration reached while waiting for the gate: {message}"
                            )));
                        }
                        if reply.status == 502 {
                            return Err(Failure::Failed(message));
                        }
                        return Err(Failure::Refused(message));
                    }
                    None if reply.status == 502 => return Err(Failure::Failed(message)),
                    None => return Err(Failure::Refused(message)),
                }
            }
            return Ok(reply);
        }
    }

    fn proxy_client(&self, proxy: SocketAddr) -> Result<Client, Failure> {
        let proxy = reqwest::Proxy::all(format!("http://{proxy}"))
            .map_err(|err| Failure::Failed(format!("invalid proxy: {err}")))?;
        Client::builder()
            .proxy(proxy)
            .redirect(Policy::none())
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|err| Failure::Failed(format!("could not build HTTP client: {err}")))
    }

    /// Records the scope violation and refuses when `port` on `host` is out
    /// of scope, before anything is probed.
    pub fn require_port(&self, host: &str, port: u16) -> Result<(), Failure> {
        match &self.mode {
            Mode::Direct(guard) => {
                let scope = guard
                    .scope()
                    .ok_or_else(|| Failure::Refused("no network scope".to_string()))?;
                if let Err(err) = scope.check_host_port(host, port) {
                    record_violation(guard, &err);
                    return Err(Failure::Refused(err));
                }
            }
            Mode::Gated(_) => {
                if !self.restrictions.ports.is_empty() && !self.restrictions.port_allowed(port) {
                    return Err(Failure::Refused(format!(
                        "port {port} is not in the engagement scope"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Opens a raw TCP connection for banner and protocol probes. Refused
    /// when the scope limits paths or methods, which raw bytes cannot honor.
    pub fn connect(&self, host: &str, port: u16) -> Result<Tunnel, Failure> {
        if self.restricts_requests() {
            return Err(Failure::Refused(
                "raw TCP probes cannot enforce path or method scope".to_string(),
            ));
        }
        self.dial(host, port)
    }

    /// Connects for a TLS handshake only (no application data), after the
    /// caller checked the https URL.
    pub fn connect_tls(&self, url: &Url) -> Result<Tunnel, Failure> {
        self.permits(url, "GET").map_err(Failure::Refused)?;
        let host = url.host_str().unwrap_or_default();
        self.dial(host, url.port_or_known_default().unwrap_or(443))
    }

    fn dial(&self, host: &str, port: u16) -> Result<Tunnel, Failure> {
        self.require_port(host, port)?;
        let bare = host.trim_matches(['[', ']']);
        let authority = if bare.contains(':') {
            format!("[{bare}]:{port}")
        } else {
            format!("{bare}:{port}")
        };
        let deadline = Instant::now() + SLOT_WAIT;
        loop {
            let permit = self.pace(bare)?;
            let (stream, admission) = match &self.mode {
                Mode::Direct(guard) => {
                    let checked = guard.check_host_port(host, port).map_err(|err| {
                        record_violation(guard, &err);
                        classify(err)
                    })?;
                    let admission = match guard.governor() {
                        Some(governor) => {
                            match governor.admit_request(
                                &checked.host_string,
                                "CONNECT",
                                &authority,
                            ) {
                                Ok(admission) => {
                                    thread::sleep(admission.jitter());
                                    Some(admission)
                                }
                                Err(err) => match transient(&err) {
                                    Some(wait) if Instant::now() + wait < deadline => {
                                        thread::sleep(wait);
                                        continue;
                                    }
                                    _ => return Err(Failure::Refused(err)),
                                },
                            }
                        }
                        None => None,
                    };
                    (connect_any(&checked.addrs, self.timeout)?, admission)
                }
                Mode::Gated(proxy) => match tunnel(*proxy, &authority, self.timeout) {
                    Ok(stream) => (stream, None),
                    Err(Failure::Refused(err)) => match transient(&err) {
                        Some(wait) if Instant::now() + wait < deadline => {
                            thread::sleep(wait);
                            continue;
                        }
                        _ => return Err(Failure::Refused(err)),
                    },
                    Err(err) => return Err(err),
                },
            };
            stream
                .set_read_timeout(Some(self.timeout))
                .and_then(|()| stream.set_write_timeout(Some(self.timeout)))
                .map_err(|err| Failure::Failed(format!("cannot set timeouts: {err}")))?;
            return Ok(Tunnel {
                stream,
                _permit: permit,
                _admission: admission,
            });
        }
    }
}

fn chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        text.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    text
}

fn gate_refusal(reply: &Reply) -> Option<String> {
    if !matches!(reply.status, 400 | 403 | 429 | 502) {
        return None;
    }
    let text = reply.text();
    text.strip_prefix(GATE_PREFIX)
        .map(|message| message.trim().to_string())
}

fn read_reply(response: Response, max_body: usize) -> Result<Reply, Failure> {
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            (name.as_str().to_string(), value)
        })
        .collect();
    let mut body = Vec::new();
    response
        .take(max_body as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|err| Failure::Failed(format!("could not read the response: {err}")))?;
    let truncated = body.len() > max_body;
    body.truncate(max_body);
    Ok(Reply {
        status,
        headers,
        body,
        truncated,
        elapsed: Duration::ZERO,
    })
}

fn connect_any(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, Failure> {
    let mut last = io::Error::other("no address");
    for addr in addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last = err,
        }
    }
    Err(Failure::Failed(format!("connect failed: {last}")))
}

/// HTTP `CONNECT` through the gate. The head is read byte by byte so no
/// bytes of the target's banner are consumed.
fn tunnel(proxy: SocketAddr, authority: &str, timeout: Duration) -> Result<TcpStream, Failure> {
    let io_error = |err: io::Error| Failure::Failed(format!("egress gate: {err}"));
    let addr = proxy
        .to_socket_addrs()
        .map_err(io_error)?
        .next()
        .ok_or_else(|| Failure::Failed("egress gate has no address".to_string()))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(io_error)?;
    stream.set_read_timeout(Some(timeout)).map_err(io_error)?;
    write!(
        stream,
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
    )
    .map_err(io_error)?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 || stream.read(&mut byte).map_err(io_error)? == 0 {
            return Err(Failure::Failed("egress gate closed the tunnel".to_string()));
        }
        head.push(byte[0]);
    }
    let status = String::from_utf8_lossy(&head)
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_string();
    if status == "200" {
        return Ok(stream);
    }
    let mut body = Vec::new();
    let _ = stream.take(4096).read_to_end(&mut body);
    let text = String::from_utf8_lossy(&body);
    let message = text
        .strip_prefix(GATE_PREFIX)
        .unwrap_or(&text)
        .trim()
        .to_string();
    if status == "502" {
        Err(Failure::Failed(message))
    } else {
        Err(Failure::Refused(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_loopback_proxy_is_accepted_as_the_gate() {
        assert!(gate_proxy("http://127.0.0.1:3128").is_ok());
        for bad in [
            "",
            "http://10.0.0.1:3128",
            "http://evil.example:80",
            "http://127.0.0.1",
        ] {
            assert!(matches!(gate_proxy(bad), Err(Failure::Refused(_))), "{bad}");
        }
    }

    #[test]
    fn rate_can_only_be_lowered() {
        assert_eq!(effective_rate(None, None, None), Ok(DEFAULT_RATE));
        assert_eq!(effective_rate(None, Some(2.0), None), Ok(2.0));
        assert_eq!(effective_rate(None, Some(2.0), Some(5.0)), Ok(2.0));
        assert_eq!(effective_rate(None, Some(20.0), Some(5.0)), Ok(5.0));
        assert_eq!(effective_rate(Some(1.0), Some(2.0), None), Ok(1.0));
        assert!(effective_rate(Some(3.0), Some(2.0), None).is_err());
        assert!(effective_rate(Some(0.0), None, None).is_err());
        assert!(effective_rate(Some(f64::NAN), None, None).is_err());
    }

    #[test]
    fn transient_refusals_are_retried_and_others_are_not() {
        let wait =
            transient("rate governor refused the request: rate limit reached; retry after 250ms");
        assert_eq!(wait, Some(Duration::from_millis(250)));
        assert!(transient("concurrency limit reached for host a").is_some());
        assert!(transient("budget exhausted: request budget (3) reached").is_none());
    }
}
