//! End-to-end tests of the helper binaries against local mock servers. No
//! external network and no container runtime are needed.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dani::netguard::{GATE_SOCKET_FILE, NetGuard};
use serde_json::{Value, json};

const HTTP: &str = env!("CARGO_BIN_EXE_dani-cyber-http");
const DISCOVER: &str = env!("CARGO_BIN_EXE_dani-cyber-discover");
const PORTS: &str = env!("CARGO_BIN_EXE_dani-cyber-ports");
const DB: &str = env!("CARGO_BIN_EXE_dani-cyber-db");
const LOAD: &str = env!("CARGO_BIN_EXE_dani-cyber-load");
const POC: &str = env!("CARGO_BIN_EXE_dani-cyber-poc");
const CVSS: &str = env!("CARGO_BIN_EXE_dani-cyber-cvss");
const REPORT: &str = env!("CARGO_BIN_EXE_dani-cyber-report");

struct Temp(PathBuf);

impl Temp {
    fn new() -> Temp {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "dani-cyber-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join("project")).unwrap();
        Temp(path)
    }

    fn project(&self) -> PathBuf {
        self.0.join("project")
    }

    fn state_root(&self) -> PathBuf {
        self.0.join("state").join("dani").join("cyber")
    }

    /// Imports a trusted blackbox engagement for loopback `ports`.
    fn engage(&self, ports: &[u16], extra: &str) {
        let template = self.project().join("template.toml");
        std::fs::write(
            &template,
            format!(
                "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"127.0.0.1\"]\n\
                 ports = {ports:?}\n{extra}"
            ),
        )
        .unwrap();
        dani::scope::import_engagement_in(&self.state_root(), &self.project(), Some(&template))
            .unwrap();
    }

    fn command(&self, binary: &str, args: &[&str]) -> Command {
        let mut command = Command::new(binary);
        command
            .args(args)
            .current_dir(self.project())
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env_remove("DANI_CYBER_EGRESS")
            .env_remove("DANI_ENGAGEMENT_DIR");
        command
    }

    fn run(&self, binary: &str, args: &[&str]) -> (i32, Value) {
        output(self.command(binary, args).arg("--json"))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn output(command: &mut Command) -> (i32, Value) {
    let output = command.output().unwrap();
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "no JSON: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code().unwrap_or(-1), value)
}

/// `(status, extra headers, body)` for a request line and port.
type Route = fn(&str, u16) -> (u16, String, String);

/// A minimal HTTP server recording each request line.
fn serve(route: Route) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let seen = seen.clone();
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head);
                let mut parts = head.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let target = parts.next().unwrap_or_default();
                let line = format!("{method} {target}");
                seen.lock().unwrap().push(line.clone());
                let (status, headers, body) = route(&line, port);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
                    body.len()
                );
            });
        }
    });
    (port, log)
}

/// A TCP service that sends `greeting`, then answers one read with `reply`.
fn tcp_service(greeting: &'static [u8], reply: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            thread::spawn(move || {
                let _ = stream.write_all(greeting);
                if !reply.is_empty() && stream.read(&mut [0u8; 512]).unwrap_or(0) > 0 {
                    let _ = stream.write_all(reply);
                }
                thread::sleep(Duration::from_millis(200));
            });
        }
    });
    port
}

fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn site(line: &str, port: u16) -> (u16, String, String) {
    let ok = |body: &str| (200, String::new(), body.to_string());
    match line.split_whitespace().nth(1).unwrap_or_default() {
        "/" => (
            200,
            "Server: mock/1.0\r\nSet-Cookie: PHPSESSID=topsecret; HttpOnly\r\n".to_string(),
            "<title>Mock</title><a href=\"/about\">a</a><a href=\"/logout\">out</a>\
             <a href=\"http://other.invalid/x\">x</a><script src=\"/app.js\"></script>"
                .to_string(),
        ),
        "/about" => ok("about"),
        "/app.js" => ok("fetch('/api/users')\n//# sourceMappingURL=app.js.map\n"),
        "/app.js.map" => {
            ok(r#"{"sources":["src/admin.ts"],"sourcesContent":["get('/api/admin')"]}"#)
        }
        "/robots.txt" => ok("Disallow: /hidden\n"),
        "/sitemap.xml" => ok(&format!(
            "<urlset><url><loc>http://127.0.0.1:{port}/from-sitemap</loc></url></urlset>"
        )),
        "/openapi.json" => ok(r#"{"openapi":"3.1.0","paths":{"/api/items":{"post":{}}}}"#),
        "/away" => (
            302,
            "Location: http://other.invalid/\r\n".to_string(),
            String::new(),
        ),
        "/elsewhere" => (
            302,
            format!("Location: http://localhost:{port}/\r\n"),
            String::new(),
        ),
        "/limited" => (429, "Retry-After: 30\r\n".to_string(), String::new()),
        _ => (404, String::new(), "no".to_string()),
    }
}

#[test]
fn every_helper_has_help() {
    for binary in [HTTP, DISCOVER, PORTS, DB, LOAD, POC, CVSS, REPORT] {
        let output = Command::new(binary).arg("--help").output().unwrap();
        assert!(output.status.success(), "{binary}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("--json"), "{binary}: {text}");
    }
}

#[test]
fn cvss_prints_scores_and_rejects_bad_vectors() {
    let temp = Temp::new();
    let (code, report) = temp.run(CVSS, &["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]);
    assert_eq!((code, &report["base_score"]), (0, &json!(9.8)));
    let (code, report) = temp.run(CVSS, &["CVSS:3.1/AV:N"]);
    assert_eq!(code, 1, "{report}");
}

#[test]
fn network_helpers_fail_closed_without_an_engagement() {
    let (port, log) = serve(site);
    let temp = Temp::new();
    let (code, report) = temp.run(HTTP, &[&format!("http://127.0.0.1:{port}/")]);
    assert_eq!((code, &report["refused"]), (2, &json!(true)), "{report}");
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn probe_fingerprints_and_does_not_follow_out_of_scope_redirects() {
    let (port, log) = serve(site);
    let temp = Temp::new();
    temp.engage(&[port], "");
    let base = format!("http://127.0.0.1:{port}");

    let (code, report) = temp.run(HTTP, &[&format!("{base}/away")]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["status"], 302);
    assert!(report["redirect_not_followed"].is_string(), "{report}");

    // Not following it did not stop the engagement.
    let (code, report) = temp.run(HTTP, &[&base]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["title"], "Mock");
    assert!(!report.to_string().contains("topsecret"), "{report}");
    assert!(report["technologies"].to_string().contains("mock/1.0"));

    // An out-of-scope target is refused and then stops the engagement.
    let (code, report) = temp.run(HTTP, &["http://127.0.0.1:1/"]);
    assert_eq!(code, 2, "{report}");
    let (code, report) = temp.run(HTTP, &[&base]);
    assert_eq!(code, 2, "{report}");
    assert_eq!(log.lock().unwrap().len(), 2);
}

#[test]
fn discovery_collects_endpoints_without_leaving_the_origin() {
    let (port, log) = serve(site);
    let temp = Temp::new();
    temp.engage(&[port], "");
    let (code, report) = temp.run(
        DISCOVER,
        &[&format!("http://127.0.0.1:{port}/"), "--rate", "200"],
    );
    assert_eq!(code, 0, "{report}");
    let endpoints = report["endpoints"].to_string();
    for expected in [
        "/about",
        "/app.js",
        "/api/users",
        "/api/admin",
        "/hidden",
        "/from-sitemap",
        "POST http",
        "/logout",
    ] {
        assert!(endpoints.contains(expected), "{expected}: {endpoints}");
    }
    assert_eq!(report["external"], json!(["http://other.invalid/x"]));
    assert!(report["source_maps"].to_string().contains("src/admin.ts"));
    let log = log.lock().unwrap();
    assert!(log.iter().all(|line| line.starts_with("GET /")), "{log:?}");
    assert!(!log.iter().any(|line| line.contains("logout")), "{log:?}");
}

#[test]
fn discovery_stops_at_the_request_budget() {
    let (port, log) = serve(site);
    let temp = Temp::new();
    temp.engage(&[port], "max_requests = 2\n");
    let (code, report) = temp.run(DISCOVER, &[&format!("http://127.0.0.1:{port}/")]);
    assert_eq!(code, 0, "{report}");
    assert!(
        report["stopped"].as_str().unwrap().contains("budget"),
        "{report}"
    );
    assert_eq!(log.lock().unwrap().len(), 2);
}

#[test]
fn ports_reports_banners_and_respects_scope_and_rate() {
    let open = tcp_service(b"SSH-2.0-mock\r\n", b"");
    let closed = closed_port();
    let temp = Temp::new();
    temp.engage(&[open, closed], "max_rate = 4\n");
    let list = format!("{open},{closed}");

    let (code, report) = temp.run(PORTS, &["127.0.0.1", "--ports", &list, "--rate", "5"]);
    assert_eq!(code, 2, "a rate above the scope is refused: {report}");

    let started = Instant::now();
    let (code, report) = temp.run(PORTS, &["127.0.0.1", "--ports", &list]);
    assert_eq!(code, 0, "{report}");
    assert!(started.elapsed() >= Duration::from_millis(200));
    let ports = report["ports"].as_array().unwrap();
    let state = |port: u16| ports.iter().find(|p| p["port"] == port).unwrap().clone();
    assert_eq!(state(open)["banner"], "SSH-2.0-mock");
    assert_eq!(state(closed)["state"], "closed");

    let (code, report) = temp.run(PORTS, &["127.0.0.1", "--ports", "1"]);
    assert_eq!(code, 2, "{report}");
}

#[test]
fn database_probe_reports_unauthenticated_redis() {
    let port = tcp_service(b"", b"+PONG\r\n");
    let temp = Temp::new();
    temp.engage(&[port], "");
    let (code, report) = temp.run(
        DB,
        &[
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--service",
            "redis",
        ],
    );
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["auth_required"], false);
}

#[test]
fn load_needs_confirmation_engagement_approval_and_detects_rate_limiting() {
    let (port, log) = serve(site);
    let temp = Temp::new();
    temp.engage(&[port], "");
    let url = format!("http://127.0.0.1:{port}/limited");
    // Without --confirm-load the helper refuses before touching the network.
    let (code, report) = temp.run(LOAD, &[&url]);
    assert_eq!(code, 2, "{report}");
    // With confirmation but without [load_testing] approved = true it still refuses.
    let (code, report) = temp.run(LOAD, &[&url, "--confirm-load"]);
    assert_eq!(code, 2, "{report}");
    assert!(
        report["error"].as_str().unwrap().contains("not approved"),
        "{report}"
    );
    assert!(log.lock().unwrap().is_empty());

    // The trusted engagement opts in; per-run confirmation is still required
    // and the hard ceiling is refused instead of clamped.
    temp.engage(&[port], "[load_testing]\napproved = true\n");
    let (code, report) = temp.run(LOAD, &[&url, "--confirm-load", "--rate", "51"]);
    assert_eq!(code, 2, "{report}");
    assert!(
        report["error"].as_str().unwrap().contains("hard cap"),
        "{report}"
    );
    assert!(log.lock().unwrap().is_empty());

    let (code, report) = temp.run(
        LOAD,
        &[&url, "--confirm-load", "--rate", "20", "--duration", "2"],
    );
    assert_eq!(code, 0, "{report}");
    assert!(report["completed"].as_u64().unwrap() >= 1, "{report}");
    assert_eq!(report["rate_limiting_observed"], true);
    assert_eq!(report["retry_after"], "30");
    assert_eq!(report["rate_limit"]["retry_after_seconds"], 30);
    assert!(report["completed"].as_u64().unwrap() <= 40, "{report}");
    assert!(log.lock().unwrap().len() <= 40);
}

#[test]
fn poc_capture_is_deterministic_and_replayable() {
    let (port, _) = serve(site);
    let temp = Temp::new();
    temp.engage(&[port], "");
    let poc = temp.project().join("poc.json");
    std::fs::write(
        &poc,
        format!(
            r#"{{"name":"title","requests":[{{"url":"http://127.0.0.1:{port}/",
                "expect":{{"status":200,"body_contains":["Mock"]}}}}]}}"#
        ),
    )
    .unwrap();
    let poc = poc.to_str().unwrap();
    let (code, report) = temp.run(POC, &[poc, "--out", "first"]);
    assert_eq!(code, 0, "{report}");
    let (code, report) = temp.run(
        POC,
        &[poc, "--out", "second", "--replay", "first/capture.json"],
    );
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["differences"], json!([]));
    let read = |dir: &str| std::fs::read(temp.project().join(dir).join("capture.json")).unwrap();
    assert_eq!(read("first"), read("second"));

    let forged = temp.project().join("forged.json");
    std::fs::write(
        &forged,
        format!(
            r#"{{"requests":[{{"url":"http://127.0.0.1:{port}/",
                "headers":{{"Host":"other.invalid"}},"expect":{{"status":200}}}}]}}"#
        ),
    )
    .unwrap();
    let (code, report) = temp.run(POC, &[forged.to_str().unwrap()]);
    assert_eq!(code, 2, "{report}");
}

#[test]
fn report_exports_the_ledger() {
    let temp = Temp::new();
    let store = dani::engagement::Store::open(&temp.project()).unwrap();
    store
        .save_finding(
            None,
            dani::engagement::FindingDraft {
                title: "Open redirect".to_string(),
                vuln_class: "open redirect".to_string(),
                target: "http://127.0.0.1".to_string(),
                description: "redirects anywhere".to_string(),
                endpoint: None,
                parameter: None,
                severity: Some("medium".to_string()),
                status: None,
                evidence: None,
                poc: None,
                details: Default::default(),
            },
        )
        .unwrap();
    let (code, report) = temp.run(REPORT, &["--format", "sarif", "--out", "report.sarif"]);
    assert_eq!(code, 0, "{report}");
    let sarif: Value =
        serde_json::from_slice(&std::fs::read(temp.project().join("report.sarif")).unwrap())
            .unwrap();
    assert_eq!(sarif["runs"][0]["results"][0]["level"], "warning");

    // Without --json the Markdown document keeps its lines.
    let output_text = temp.command(REPORT, &[]).output().unwrap();
    let text = String::from_utf8(output_text.stdout).unwrap();
    assert!(
        text.starts_with("# Security assessment report\n\n## Confirmed findings\n"),
        "{text}"
    );

    // A hand-edited `validated` without a proof is exported as confirmed.
    let ledger = store.dir().join("findings.jsonl");
    let text = std::fs::read_to_string(&ledger).unwrap();
    assert!(text.contains(r#""status":"suspected""#), "{text}");
    std::fs::write(&ledger, text.replace("suspected", "validated")).unwrap();
    let (code, report) = temp.run(REPORT, &[]);
    assert_eq!(code, 0, "{report}");
    assert!(
        report["document"]
            .as_str()
            .unwrap()
            .contains("- Status: confirmed"),
        "{report}"
    );

    // Inside the sandbox the folder comes from the environment.
    let (code, report) = output(
        temp.command(REPORT, &["--json", "--project", "/nonexistent"])
            .env("DANI_ENGAGEMENT_DIR", store.dir()),
    );
    assert_eq!(code, 0, "{report}");
    assert!(
        report["document"]
            .as_str()
            .unwrap()
            .contains("Open redirect")
    );
}

/// Bridges a loopback TCP port to the gate's Unix socket, as `socat` does in
/// the sandbox.
fn bridge(socket: &Path) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let socket = socket.to_path_buf();
    thread::spawn(move || {
        for client in listener.incoming() {
            let Ok(client) = client else { continue };
            let Ok(gate) = UnixStream::connect(&socket) else {
                continue;
            };
            relay(client, gate);
        }
    });
    port
}

fn relay(client: TcpStream, gate: UnixStream) {
    let (mut from_client, mut to_client) = (client.try_clone().unwrap(), client);
    let (mut from_gate, mut to_gate) = (gate.try_clone().unwrap(), gate);
    thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_gate);
        let _ = to_gate.shutdown(Shutdown::Write);
    });
    thread::spawn(move || {
        let _ = std::io::copy(&mut from_gate, &mut to_client);
        let _ = to_client.shutdown(Shutdown::Write);
    });
}

#[test]
fn inside_the_sandbox_everything_goes_through_the_egress_gate() {
    let (port, log) = serve(site);
    let banner = tcp_service(b"220 mock\r\n", b"");
    let temp = Temp::new();
    temp.engage(&[port, banner], "");
    let gate = NetGuard::for_cyber_in(&temp.project(), &temp.state_root())
        .unwrap()
        .start_sandbox_gate()
        .unwrap();
    let proxy = bridge(&gate.gate_dir().unwrap().join(GATE_SOCKET_FILE));
    let limits = gate.gate_dir().unwrap().join("limits.json");
    // The helper gets no trusted state: only the proxy and the limits.
    let run = |binary: &str, args: &[&str]| {
        output(
            temp.command(binary, args)
                .arg("--json")
                .env("XDG_STATE_HOME", temp.0.join("nothing"))
                .env("DANI_CYBER_EGRESS", "1")
                .env("DANI_CYBER_LIMITS", &limits)
                .env("HTTP_PROXY", format!("http://127.0.0.1:{proxy}")),
        )
    };
    let (code, report) = run(HTTP, &[&format!("http://127.0.0.1:{port}/")]);
    assert_eq!((code, &report["title"]), (0, &json!("Mock")), "{report}");
    let (code, report) = run(PORTS, &["127.0.0.1", "--ports", &banner.to_string()]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["ports"][0]["banner"], "220 mock", "{report}");
    // A redirect to another host on the same port never reaches the gate, so
    // it costs no violation: the next request still works.
    let (code, report) = run(HTTP, &[&format!("http://127.0.0.1:{port}/elsewhere")]);
    assert_eq!(code, 0, "{report}");
    assert!(report["redirect_not_followed"].is_string(), "{report}");
    let (code, report) = run(HTTP, &[&format!("http://127.0.0.1:{port}/about")]);
    assert_eq!((code, &report["status"]), (0, &json!(200)), "{report}");
    // An explicit out-of-scope target is checked and recorded by the gate.
    let (code, report) = run(HTTP, &["http://127.0.0.1:1/"]);
    assert_eq!(code, 2, "{report}");
    let (code, report) = run(HTTP, &[&format!("http://127.0.0.1:{port}/")]);
    assert_eq!(code, 2, "the violation stops the engagement: {report}");
    assert_eq!(log.lock().unwrap().len(), 3);
}

#[test]
fn a_raw_probe_denied_after_dns_counts_as_a_scope_violation() {
    let port = tcp_service(b"hi\r\n", b"");
    let temp = Temp::new();
    let template = temp.project().join("template.toml");
    // `localhost` is allowed by name, its loopback address is not.
    std::fs::write(
        &template,
        format!(
            "mode = \"blackbox\"\n[scope]\nallowed_hosts = [\"localhost\", \"10.0.0.1\"]\n\
             ports = [{port}]\n"
        ),
    )
    .unwrap();
    dani::scope::import_engagement_in(&temp.state_root(), &temp.project(), Some(&template))
        .unwrap();
    let ports = port.to_string();
    let (code, report) = temp.run(PORTS, &["localhost", "--ports", &ports]);
    assert_eq!(code, 2, "{report}");
    let (code, report) = temp.run(PORTS, &["10.0.0.1", "--ports", &ports]);
    assert_eq!(code, 2, "{report}");
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("scope violation"),
        "{report}"
    );
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn probe_reports_an_untrusted_certificate() {
    let temp = Temp::new();
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=mock.test",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .current_dir(temp.project())
        .stderr(Stdio::null())
        .status();
    if !generated.is_ok_and(|status| status.success()) {
        eprintln!("skipping: openssl is not installed");
        return;
    }
    let port = closed_port();
    let _server = Server(
        Command::new("openssl")
            .args([
                "s_server", "-quiet", "-www", "-cert", "cert.pem", "-key", "key.pem",
            ])
            .args(["-accept", &format!("127.0.0.1:{port}")])
            .current_dir(temp.project())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "openssl s_server did not start");
        thread::sleep(Duration::from_millis(50));
    }
    temp.engage(&[port], "");
    let (code, report) = temp.run(HTTP, &[&format!("https://127.0.0.1:{port}/")]);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["tls"]["chain_trusted"], false, "{report}");
    assert_eq!(report["tls"]["certificate"]["subject"], "CN=mock.test");
    assert!(report["http_error"].is_string(), "{report}");
}

/// A deliberately vulnerable app: `/api/users/2` needs no authorization, while
/// `/api/admin` does (the negative control).
fn vulnerable(line: &str, port: u16) -> (u16, String, String) {
    match line.split_whitespace().nth(1).unwrap_or_default() {
        "/" => (
            200,
            "Server: vuln/0.1\r\n".to_string(),
            "<title>Vuln</title><script src=\"/app.js\"></script>".to_string(),
        ),
        "/app.js" => (200, String::new(), "fetch('/api/users/2')".to_string()),
        "/api/users/2" => (200, String::new(), "email=bob@example.test".to_string()),
        "/api/admin" => (401, String::new(), "unauthorized".to_string()),
        _ => site("GET /missing", port),
    }
}

/// Stands in for Podman: runs the script dani would run in the container as a
/// host process, so replay needs no image. The helpers still enforce the
/// trusted scope and governor.
fn fake_podman(temp: &Temp) -> dani::sandbox::Sandbox {
    use std::os::unix::fs::PermissionsExt;
    let bin = temp.0.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let script = format!(
        "#!/bin/sh\n[ \"$1\" = run ] || exit 0\n\
         for last; do :; done\n\
         cd '{project}' && export XDG_STATE_HOME='{state}' PATH='{helpers}':\"$PATH\"\n\
         eval \"exec sh -c ${{last##*exec sh -c }}\"\n",
        project = temp.project().display(),
        state = temp.0.join("state").display(),
        helpers = Path::new(POC).parent().unwrap().display(),
    );
    let podman = bin.join("podman");
    std::fs::write(&podman, script).unwrap();
    std::fs::set_permissions(&podman, std::fs::Permissions::from_mode(0o755)).unwrap();
    let runtime = dani::sandbox::Runtime::detect_kind_in(
        dani::sandbox::RuntimeKind::Podman,
        bin.as_os_str(),
    )
    .unwrap();
    dani::sandbox::Sandbox::new(runtime, "fixture")
}

#[test]
fn deployed_app_scenario_end_to_end() {
    let (port, log) = serve(vulnerable);
    let redis = tcp_service(b"", b"+PONG\r\n");
    let temp = Temp::new();
    let template = temp.project().join("template.toml");
    let base = format!("http://127.0.0.1:{port}");
    std::fs::write(
        &template,
        format!(
            "scenario = \"deployed-app\"\n[scope]\nallowed_hosts = [\"127.0.0.1\"]\n\
             ports = [{port}, {redis}]\ntarget_urls = [\"{base}/\"]\nmax_host_time = \"5m\"\n\
             [approval]\nallow = [\"dani-cyber-poc\"]\n"
        ),
    )
    .unwrap();
    dani::scope::import_engagement_in(&temp.state_root(), &temp.project(), Some(&template))
        .unwrap();

    // Discovery, fingerprint, ports and database exposure.
    let (code, report) = temp.run(DISCOVER, &[&format!("{base}/"), "--rate", "200"]);
    assert_eq!(code, 0, "{report}");
    assert!(report["endpoints"].to_string().contains("/api/users/2"), "{report}");
    let (code, report) = temp.run(HTTP, &[&format!("{base}/")]);
    assert_eq!(code, 0, "{report}");
    assert!(report["technologies"].to_string().contains("vuln/0.1"), "{report}");
    let (code, report) = temp.run(PORTS, &["127.0.0.1", "--ports", &redis.to_string()]);
    assert_eq!((code, &report["ports"][0]["state"]), (0, &json!("open")), "{report}");
    let redis_port = redis.to_string();
    let (code, report) = temp.run(
        DB,
        &["127.0.0.1", "--port", &redis_port, "--service", "redis"],
    );
    assert_eq!((code, &report["auth_required"]), (0, &json!(false)), "{report}");

    // Coverage, evidence, standalone PoCs and findings.
    let store = dani::engagement::Store::open(&temp.project()).unwrap();
    store
        .mark_coverage(dani::engagement::CoverageMark {
            target: base.clone(),
            endpoint: Some("/api/users/2".to_string()),
            vuln_class: "authz".to_string(),
            status: Some("tested".to_string()),
            parameter: None,
            note: None,
        })
        .unwrap();
    let evidence = store.write_evidence("users.txt", &report.to_string()).unwrap();
    let pocs = store.dir().join("pocs");
    std::fs::create_dir_all(&pocs).unwrap();
    let relative = pocs.strip_prefix(temp.project()).unwrap().display();
    // Each script exits 0 when the app behaves as it asserts.
    for (name, path, status, body) in [
        ("leak", "/api/users/2", 200, "email="),
        ("admin", "/api/admin", 401, "unauthorized"),
    ] {
        std::fs::write(
            pocs.join(format!("{name}.json")),
            format!(
                r#"{{"requests":[{{"url":"{base}{path}",
                    "expect":{{"status":{status},"body_contains":["{body}"]}}}}]}}"#
            ),
        )
        .unwrap();
        std::fs::write(
            pocs.join(format!("{name}.sh")),
            // Replay runs from the project folder.
            format!("dani-cyber-poc {relative}/{name}.json --json\n"),
        )
        .unwrap();
    }
    // A broken control: it reaches the vulnerable endpoint too.
    std::fs::write(
        pocs.join("noisy.sh"),
        format!("dani-cyber-poc ./{relative}/leak.json --json\n"),
    )
    .unwrap();
    let save = |control: &str| {
        let draft = dani::engagement::FindingDraft {
            title: "Unauthenticated user record".to_string(),
            vuln_class: "authz".to_string(),
            target: base.clone(),
            description: "user records need no authentication".to_string(),
            endpoint: Some("/api/users/2".to_string()),
            parameter: None,
            severity: Some("high".to_string()),
            status: None,
            evidence: Some(evidence.clone()),
            poc: Some("pocs/leak.sh".to_string()),
            details: dani::finding::FindingDetails {
                expected_result: Some("\"status\": 200".to_string()),
                control_description: Some("protected endpoint".to_string()),
                control: Some(format!("pocs/{control}.sh")),
                control_expected: Some("\"status\": 401".to_string()),
                ..Default::default()
            },
        };
        store.save_finding(None, draft).unwrap().0.id
    };

    // Validation: a silent control validates, a control that fires does not.
    let guard = NetGuard::for_cyber_in(&temp.project(), &temp.state_root()).unwrap();
    let sandbox = fake_podman(&temp);
    let validate = |id: &str| {
        dani::validate::run(
            &temp.project(),
            id,
            &guard,
            guard.approval(),
            &sandbox,
            &temp.state_root(),
            false,
            &std::sync::atomic::AtomicBool::new(false),
        )
    };
    let good = save("admin");
    let out = validate(&good);
    assert!(out.contains("passed; status validated"), "{out}");
    let noisy = save("noisy");
    let out = validate(&noisy);
    assert!(out.contains("failed; status"), "{out}");

    // An out-of-scope host is refused before anything is sent.
    let sent = log.lock().unwrap().len();
    let (code, report) = temp.run(HTTP, &[&format!("http://localhost:{port}/")]);
    assert_eq!((code, &report["refused"]), (2, &json!(true)), "{report}");
    assert_eq!(log.lock().unwrap().len(), sent);
}
