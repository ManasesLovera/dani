use std::io::{self, Write, stdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::Duration;

use clap::{Parser, Subcommand};
use crossterm::cursor::{Hide, Show};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::{Backend, CrosstermBackend};

use dani::app::App;
use dani::input::{InputEvent, MouseInput, MouseKind};
use dani::{
    accounting, auth, catalog, config, display_path, governor, herdr, input, llm, process, report,
    rules, runner, scope, secrets, ui, viewer,
};

#[derive(Debug, Parser)]
#[command(name = "dani", version, about = "Rust coding-agent harness")]
struct Cli {
    /// Provider: opencode-go, claude, or antigravity.
    #[arg(short, long)]
    provider: Option<String>,

    /// Model id, for example claude-sonnet-5-6.
    #[arg(short, long)]
    model: Option<String>,

    /// Folder to work in; `.` means the current folder.
    path: Option<std::path::PathBuf>,

    /// List providers and models, then exit.
    #[arg(long)]
    list_models: bool,

    /// Turn the advisory security guardrails on for this session.
    #[arg(long, conflicts_with = "no_guardrails")]
    guardrails: bool,

    /// Turn the security guardrails off, whatever the config says.
    #[arg(long)]
    no_guardrails: bool,

    #[command(subcommand)]
    command: Option<Command>,

    /// Internal: run the detached task supervisor for this state folder.
    #[arg(long, hide = true)]
    task_runner: Option<std::path::PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Watch the sessions and tasks of every project.
    #[command(visible_alias = "agents")]
    Sessions,
    /// Review this branch's changes for security problems (advisory).
    SecurityReview {
        /// Project folder (default: the current folder).
        #[arg(long)]
        project: Option<std::path::PathBuf>,
        /// Revision to compare with (default: where the branch left the
        /// default one).
        #[arg(long)]
        base: Option<String>,
    },
    /// Manage cyber engagement scopes stored in the host state directory.
    Cyber {
        #[command(subcommand)]
        action: CyberAction,
    },
}

#[derive(Debug, Subcommand)]
enum CyberAction {
    /// Import a project-local engagement.toml template into the trusted host
    /// state directory. Project-local files are never authoritative until
    /// imported.
    Import {
        /// Project folder (default: the current folder).
        #[arg(long)]
        project: Option<std::path::PathBuf>,
        /// Template file to import (default: .dani/cyber/engagement.toml or
        /// the single .dani/cyber/<id>/engagement.toml of the project).
        #[arg(long)]
        template: Option<std::path::PathBuf>,
    },
    /// Scan for leaked credentials and private keys (offline)
    #[command(alias = "secret-scan", alias = "scan-secrets")]
    Secrets {
        /// Files or folders; the whole project by default
        #[arg(conflicts_with_all = ["changes", "push", "history"])]
        paths: Vec<std::path::PathBuf>,
        #[arg(long, value_name = "DIR")]
        project: Option<std::path::PathBuf>,
        /// Lines added by uncommitted changes
        #[arg(long, conflicts_with_all = ["push", "history"])]
        changes: bool,
        /// Lines added by commits a push would bring
        #[arg(long, conflicts_with = "history")]
        push: bool,
        /// Past commits: `all`, a count, `base..head` or a commit
        #[arg(long, value_name = "RANGE", num_args = 0..=1, default_missing_value = "100")]
        history: Option<String>,
        #[arg(long)]
        include_tests: bool,
        #[arg(long)]
        json: bool,
    },
    /// Send a triaged candidate to validation whatever triage said, or opt
    /// an off-scope one in.
    Requeue {
        /// Finding id, such as F-001.
        id: String,
        #[arg(long)]
        reason: String,
        /// Project folder (default: the current folder).
        #[arg(long)]
        project: Option<std::path::PathBuf>,
    },
    /// Run the offline security rules over files of a project.
    Scan {
        /// Files or folders (default: the whole project).
        paths: Vec<std::path::PathBuf>,
        /// Project folder (default: the current folder).
        #[arg(long)]
        project: Option<std::path::PathBuf>,
        /// Lowest severity to list: info, low, medium, high or critical.
        #[arg(long, default_value = "info")]
        severity: String,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show the trusted engagement path and mode for a project.
    Show {
        /// Project folder (default: the current folder).
        #[arg(long)]
        project: Option<std::path::PathBuf>,
    },
    /// Engage the cyber kill switch: stop one engagement (with --project)
    /// or every cyber engagement and worker (without it).
    Stop {
        /// Project folder whose engagement is stopped; omit to stop every
        /// cyber engagement with the global STOP flag.
        #[arg(long)]
        project: Option<std::path::PathBuf>,
    },
    /// Release the cyber kill switch flag (one project, or globally).
    Resume {
        /// Project folder whose engagement flag is cleared; omit to clear
        /// the global STOP flag.
        #[arg(long)]
        project: Option<std::path::PathBuf>,
    },
    /// Show the local usage and estimated cost summary (never uploaded).
    Usage {
        /// Project folder (default: the current folder).
        #[arg(long)]
        project: Option<std::path::PathBuf>,
        /// Print the summary and entries as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Export the engagement report from its working data (offline).
    Report {
        /// Project folder (default: the current folder).
        #[arg(long)]
        project: Option<std::path::PathBuf>,
        /// Engagement folder id under .dani/cyber/<id> (default: this
        /// project's engagement folder).
        #[arg(long)]
        engagement: Option<String>,
        /// Report format: markdown, sarif or both (default: both, or markdown
        /// with --out).
        #[arg(long)]
        format: Option<String>,
        /// Write the document to this file instead of the engagement folder.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// Print the outcome as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Set by SIGTERM, SIGINT or SIGHUP so the TUI restores the terminal before
/// exiting. The task supervisor lives in another process and is not stopped.
static TERMINATE: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    TERMINATE.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    unsafe {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::signal(signal, on_signal as *const () as libc::sighandler_t);
        }
    }
}

fn main() -> io::Result<()> {
    let cli = Cli::parse();

    if cli.list_models {
        catalog::print_catalog();
        return Ok(());
    }

    if let Some(state_dir) = &cli.task_runner {
        // A signal stops the runner cleanly, saving the board.
        install_signal_handlers();
        return runner::run_supervisor(state_dir, &TERMINATE).map_err(|err| {
            eprintln!("dani task runner: {err}");
            err
        });
    }

    let switch = cli.guardrails.then_some(true).or(cli.no_guardrails.then_some(false));

    match cli.command {
        Some(Command::Sessions) => {
            install_panic_hook();
            install_signal_handlers();
            return viewer::run(&TERMINATE);
        }
        Some(Command::Cyber { action }) => {
            if let Err(err) = run_cyber_command(action) {
                eprintln!("dani cyber: {err}");
                std::process::exit(2);
            }
            return Ok(());
        }
        Some(Command::SecurityReview { project, base }) => {
            let mut app = App::new();
            let dir = project.unwrap_or_else(|| ".".into());
            let review = std::fs::canonicalize(&dir)
                .map_err(|err| format!("cannot use project folder {}: {err}", dir.display()))
                .and_then(|dir| {
                    app.cwd = dir;
                    app.apply_cli(cli.provider.as_deref(), cli.model.as_deref())?;
                    app.chat.guard.switch = switch;
                    app.chat.review_on_demand(base.as_deref())
                });
            match review {
                Ok(()) => {
                    while app.chat.reviewing() {
                        if let Some(text) = app.chat.poll_review() {
                            println!("{text}");
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
                Err(err) => {
                    eprintln!("dani security-review: {err}");
                    std::process::exit(2);
                }
            }
            return Ok(());
        }
        None => {}
    }

    let mut app = App::new();
    {
        // No path given: use the current folder, same as passing `.`.
        let dir = cli.path.clone().unwrap_or_else(|| ".".into());
        let dir = &dir;
        match std::fs::canonicalize(dir)
            .and_then(|abs| std::env::set_current_dir(&abs).map(|_| abs))
        {
            Ok(abs) => {
                app.path = display_path(&abs);
                app.cwd = abs;
            }
            Err(err) => {
                eprintln!("dani: cannot use {}: {err}", dir.display());
                std::process::exit(2);
            }
        }
    }
    if let Err(err) = app.apply_cli(cli.provider.as_deref(), cli.model.as_deref()) {
        eprintln!("dani: {err}");
        eprintln!("Try `dani --list-models`.");
        std::process::exit(2);
    }

    // Here rather than in `App::new`, which tests also run.
    config::ensure_credentials_file();
    app.voice_ready = auth::openrouter_key().is_some();
    app.chat.guard.switch = switch;
    app.load_agents();
    app.notice_deterministic_mode();
    app.attach_sessions();

    install_panic_hook();
    install_signal_handlers();

    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen, Hide)?;
    // Ask for the kitty keyboard protocol (disambiguate only) so terminals can
    // report Shift+Enter and Ctrl+Enter; terminals without support ignore it.
    let _ = out.write_all(b"\x1b[>1u");
    // xterm modifyOtherKeys level 2 covers terminals and multiplexers (xterm,
    // tmux) that report extended keys in the tilde form but not kitty's CSI u
    // form; terminals that do not implement it ignore this.
    let _ = out.write_all(b"\x1b[>4;2m");
    // Enable bracketed paste so dragged files and multi-line pastes stay intact.
    let _ = out.write_all(b"\x1b[?2004h");
    // Report the wheel and left-button drags (SGR encoding), so the transcript
    // can scroll and selected text can be copied.
    let _ = out.write_all(b"\x1b[?1002h\x1b[?1006h");
    let _ = out.flush();

    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;
    app.herdr = herdr::Reporter::from_env();

    let keys = input::spawn_key_reader();
    let (events_tx, events_rx) = channel();
    let key_tx = events_tx.clone();
    thread::spawn(move || relay_keys(keys, key_tx));
    let (wake_tx, wake_rx) = channel();
    llm::set_waker(wake_tx);
    thread::spawn(move || {
        for () in wake_rx {
            if events_tx.send(LoopEvent::Wake).is_err() {
                break;
            }
        }
    });
    let result = run(&mut terminal, &mut app, &events_rx);
    process::kill_all();
    app.save_session();
    app.herdr.release();

    let _ = terminal
        .backend_mut()
        .write_all(b"\x1b[?1006l\x1b[?1002l\x1b[?2004l\x1b[>4m\x1b[<u");
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, Show)?;
    terminal.show_cursor()?;

    if let Err(err) = result {
        eprintln!("dani: {err}");
        std::process::exit(1);
    }

    Ok(())
}

fn run_cyber_command(action: CyberAction) -> Result<(), String> {
    let resolve_project = |project: Option<std::path::PathBuf>| -> Result<std::path::PathBuf, String> {
        let dir = project.unwrap_or_else(|| std::path::PathBuf::from("."));
        std::fs::canonicalize(&dir)
            .map_err(|err| format!("cannot use project folder {}: {err}", dir.display()))
    };
    match action {
        CyberAction::Usage { project, json } => {
            let project = resolve_project(project)?;
            let summary = accounting::summary(&project)?;
            if json {
                let entries = accounting::read_entries(&project)?;
                let value = serde_json::json!({ "summary": summary, "entries": entries });
                println!("{}", serde_json::to_string_pretty(&value).map_err(|err| err.to_string())?);
            } else {
                println!("{}", summary.render());
            }
            Ok(())
        }
        CyberAction::Import { project, template } => {
            let project = resolve_project(project)?;
            // A relative --template path is resolved from the current process
            // directory, not from --project; make it absolute up front.
            let template = match template {
                Some(path) if path.is_absolute() => Some(path),
                Some(path) => Some(
                    std::env::current_dir()
                        .map_err(|err| format!("cannot resolve template path: {err}"))?
                        .join(path),
                ),
                None => None,
            };
            let imported = scope::import_engagement(&project, template.as_deref())?;
            println!("Imported {}", imported.path.display());
            println!(
                "Trusted engagement {} for {}: mode = {}",
                imported.id,
                project.display(),
                match imported.engagement.mode {
                    scope::Mode::Source => "source",
                    scope::Mode::Blackbox => "blackbox",
                    scope::Mode::Greybox => "greybox",
                }
            );
            Ok(())
        }
        CyberAction::Secrets { paths, project, changes, push, history, include_tests, json } => {
            let project = resolve_project(project)?;
            let current = std::env::current_dir().map_err(|err| err.to_string())?;
            let target = match history {
                Some(range) => secrets::Target::History(Some(range)),
                None if changes => secrets::Target::Changes,
                None if push => secrets::Target::Push,
                None => secrets::Target::Tree(paths.iter().map(|path| current.join(path)).collect()),
            };
            let report = secrets::Scanner::for_project(&project)
                .include_tests(include_tests)
                .scan(&project, &target, &AtomicBool::new(false))?;
            let text = if json {
                serde_json::to_string_pretty(&report).map_err(|err| err.to_string())?
            } else {
                report.render()
            };
            let _ = writeln!(stdout(), "{}", secrets::redact_report(&text)?);
            Ok(())
        }
        CyberAction::Scan { paths, project, severity, json } => {
            let project = resolve_project(project)?;
            let severity = rules::Severity::parse(&severity)
                .ok_or_else(|| format!("unknown severity {severity:?}"))?;
            // Relative paths are resolved from the current directory.
            let current = std::env::current_dir().map_err(|err| err.to_string())?;
            let paths: Vec<_> = paths.iter().map(|path| current.join(path)).collect();
            let report = rules::Scanner::for_project(&project)
                .min_severity(severity)
                .scan(&paths, &AtomicBool::new(false))?;
            let text = if json {
                serde_json::to_string_pretty(&report).map_err(|err| err.to_string())?
            } else {
                report.render()
            };
            // A closed pipe (`| head`) is not an error worth reporting.
            let _ = writeln!(stdout(), "{text}");
            Ok(())
        }
        CyberAction::Requeue { id, reason, project } => {
            let project = resolve_project(project)?;
            let finding = dani::triage::requeue(&project, &id, &reason)?;
            println!("Requeued {} for validation", finding.id);
            Ok(())
        }
        CyberAction::Stop { project } => {
            let state = scope::default_state_root();
            match project {
                Some(project) => {
                    let project = resolve_project(Some(project))?;
                    let path = governor::set_engagement_stop(&state, &project)?;
                    println!(
                        "Stopped cyber engagement for {}: {}",
                        project.display(),
                        path.display()
                    );
                }
                None => {
                    let path = governor::set_global_stop(&state)?;
                    println!("Stopped every cyber engagement: {}", path.display());
                }
            }
            Ok(())
        }
        CyberAction::Resume { project } => {
            let state = scope::default_state_root();
            match project {
                Some(project) => {
                    let project = resolve_project(Some(project))?;
                    governor::clear_engagement_stop(&state, &project)?;
                    println!("Resumed cyber engagement for {}", project.display());
                }
                None => {
                    governor::clear_global_stop(&state)?;
                    println!("Resumed every cyber engagement");
                }
            }
            Ok(())
        }
        CyberAction::Report { project, engagement: id, format, out, json } => {
            let project = resolve_project(project)?;
            let data = report::load_for(&project, id.as_deref())?;
            let requested: Option<Vec<report::Format>> = match format.as_deref().map(str::trim) {
                None => None,
                Some(raw) if raw.eq_ignore_ascii_case("both") => {
                    Some(vec![report::Format::Markdown, report::Format::Sarif])
                }
                Some(raw) => Some(vec![report::Format::parse(raw)?]),
            };
            let mut written: Vec<String> = Vec::new();
            match out {
                Some(path) => {
                    let formats =
                        requested.unwrap_or_else(|| vec![report::Format::Markdown]);
                    if formats.len() != 1 {
                        return Err(
                            "--out writes one format; use --format markdown or --format sarif"
                                .to_string(),
                        );
                    }
                    let text = report::render(&data, formats[0])?;
                    std::fs::write(&path, text)
                        .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
                    written.push(path.display().to_string());
                }
                None => {
                    let formats = requested.unwrap_or_else(|| {
                        vec![report::Format::Markdown, report::Format::Sarif]
                    });
                    for chosen in formats {
                        let path = report::write_report(&data, chosen)?;
                        written.push(path.display().to_string());
                    }
                }
            }
            let counts = report::counts(&data);
            if json {
                let value = serde_json::json!({
                    "findings": counts.findings,
                    "validated": counts.validated,
                    "confirmed": counts.confirmed,
                    "suspected": counts.suspected,
                    "falsePositive": counts.false_positive,
                    "coverage": counts.coverage,
                    "notCovered": counts.not_covered,
                    "written": written,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).map_err(|err| err.to_string())?
                );
            } else {
                for path in &written {
                    println!("Wrote {path}");
                }
                println!(
                    "Findings: {} ({} validated, {} confirmed, {} suspected, {} false positive);                      coverage: {} cells, {} not covered",
                    counts.findings,
                    counts.validated,
                    counts.confirmed,
                    counts.suspected,
                    counts.false_positive,
                    counts.coverage,
                    counts.not_covered
                );
            }
            Ok(())
        }
        CyberAction::Show { project } => {
            let project = resolve_project(project)?;
            let path = scope::trusted_engagement_path(&project);
            match scope::Engagement::load_trusted(&project) {
                Ok(Some(engagement)) => {
                    println!("{}", path.display());
                    println!(
                        "mode = {}",
                        match engagement.mode {
                            scope::Mode::Source => "source",
                            scope::Mode::Blackbox => "blackbox",
                            scope::Mode::Greybox => "greybox",
                        }
                    );
                    if let Some(scenario) = engagement.scenario {
                        println!("scenario = {}", scenario.id());
                    }
                    let state = scope::default_state_root();
                    if governor::global_stop_active(&state) {
                        println!("global kill switch = active ({})", governor::global_stop_path(&state).display());
                    }
                    if governor::engagement_stop_active(&state, &project) {
                        println!(
                            "engagement kill switch = active ({})",
                            governor::engagement_stop_path(&state, &project).display()
                        );
                    }
                    Ok(())
                }
                Ok(None) => {
                    println!("No trusted engagement for {}", project.display());
                    println!("Expected {}", path.display());
                    println!(
                        "Create a project-local template under .dani/cyber/ and run \
                         `dani cyber import` to install it."
                    );
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }
    }
}

/// What the event loop waits for.
#[derive(Debug)]
enum LoopEvent {
    Input(InputEvent),
    /// Something finished in the background; poll the chats and tasks now.
    Wake,
    /// The key reader reached EOF or failed; restore the terminal and exit.
    Close,
}

fn relay_keys(keys: Receiver<InputEvent>, events: Sender<LoopEvent>) {
    for event in keys {
        if events.send(LoopEvent::Input(event)).is_err() {
            return;
        }
    }
    let _ = events.send(LoopEvent::Close);
}

fn event_timeout(busy: bool) -> Duration {
    if busy {
        Duration::from_millis(40)
    } else {
        Duration::from_millis(100)
    }
}

fn next_event(
    events: &Receiver<LoopEvent>,
    timeout: Duration,
) -> Result<LoopEvent, RecvTimeoutError> {
    events.recv_timeout(timeout)
}

fn run<B: Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
    events: &Receiver<LoopEvent>,
) -> io::Result<()> {
    loop {
        if TERMINATE.load(Ordering::Relaxed) {
            app.should_quit = true;
        }
        app.report_herdr();
        terminal
            .draw(|frame| ui::draw(frame, app))
            .map_err(|err| io::Error::other(err.to_string()))?;
        if app.copy_selection() {
            // Show the notice right away.
            terminal
                .draw(|frame| ui::draw(frame, app))
                .map_err(|err| io::Error::other(err.to_string()))?;
        }

        let timeout = event_timeout(app.busy() || app.board.active() > 0 || app.voice.is_some());

        let mut closed = false;
        match next_event(events, timeout) {
            Ok(LoopEvent::Input(input)) => {
                let mut pending = Some(input);
                while let Some(input) = pending.take() {
                    // Drags come in bursts; draw once for all that are waiting.
                    let drag = matches!(
                        input,
                        InputEvent::Mouse(MouseInput { kind: MouseKind::Drag, .. })
                    );
                    app.handle_input(input);
                    if !drag {
                        break;
                    }
                    match events.try_recv() {
                        Ok(LoopEvent::Input(next)) => pending = Some(next),
                        Ok(LoopEvent::Wake) => llm::clear_wake(),
                        Ok(LoopEvent::Close) => {
                            closed = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            Ok(LoopEvent::Wake) => llm::clear_wake(),
            Ok(LoopEvent::Close) => closed = true,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => closed = true,
        }
        if closed {
            break;
        }

        app.drag_scroll();
        app.poll_llm();
        app.poll_usage();
        app.poll_usage_popup();
        app.poll_settings();
        app.poll_tool();
        app.poll_shell();
        app.poll_compaction();
        app.poll_voice();
        app.poll_queue();
        app.poll_tasks();
        app.autosave();
        app.tick = app.tick.wrapping_add(1);

        if app.should_quit {
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dani::{engagement, finding};
    use ratatui::backend::TestBackend;
    use std::time::Instant;

    #[test]
    fn sessions_and_agents_open_the_viewer_and_paths_still_work() {
        for name in ["sessions", "agents"] {
            let cli = Cli::try_parse_from(["dani", name]).unwrap();
            assert!(matches!(cli.command, Some(Command::Sessions)), "{name}");
            assert!(cli.path.is_none());
        }
        let cli = Cli::try_parse_from(["dani", "./sessions"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.path.as_deref(), Some(std::path::Path::new("./sessions")));
    }

    #[test]
    fn cyber_import_and_show_parse_as_subcommands() {
        let cli = Cli::try_parse_from(["dani", "cyber", "import"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Cyber { action: CyberAction::Import { .. } })));
        let cli = Cli::try_parse_from([
            "dani",
            "cyber",
            "import",
            "--project",
            "/tmp/p",
            "--template",
            "scope.toml",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Cyber {
                action: CyberAction::Import { project, template },
            }) => {
                assert_eq!(project.as_deref(), Some(std::path::Path::new("/tmp/p")));
                assert_eq!(template.as_deref(), Some(std::path::Path::new("scope.toml")));
            }
            _ => panic!("expected cyber import"),
        }
        let cli = Cli::try_parse_from(["dani", "cyber", "show", "--project", "/tmp/p"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Cyber { action: CyberAction::Show { .. } })
        ));
        let args = ["dani", "cyber", "requeue", "F-001", "--reason", "reachable"];
        assert!(matches!(
            Cli::try_parse_from(args).unwrap().command,
            Some(Command::Cyber { action: CyberAction::Requeue { .. } })
        ));
        assert!(Cli::try_parse_from(["dani", "cyber", "requeue", "F-001"]).is_err());
        let cli = Cli::try_parse_from(["dani", "cyber", "stop"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Cyber { action: CyberAction::Stop { project: None } })
        ));
        let cli = Cli::try_parse_from(["dani", "cyber", "stop", "--project", "/tmp/p"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Cyber { action: CyberAction::Stop { project: Some(_) } })
        ));
        let cli = Cli::try_parse_from(["dani", "cyber", "resume"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Cyber { action: CyberAction::Resume { project: None } })
        ));
        let cli = Cli::try_parse_from(["dani", "cyber", "resume", "--project", "/tmp/p"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Cyber { action: CyberAction::Resume { project: Some(_) } })
        ));
    }

    #[test]
    fn cyber_report_parses_and_writes_reports() {
        let dir = std::env::temp_dir().join(format!("dani-report-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = engagement::Store::open(&dir).unwrap();
        store
            .save_finding(
                None,
                engagement::FindingDraft {
                    title: "Open redirect".to_string(),
                    vuln_class: "open redirect".to_string(),
                    target: "https://app.test".to_string(),
                    endpoint: Some("/go".to_string()),
                    parameter: Some("next".to_string()),
                    severity: Some("medium".to_string()),
                    status: Some("confirmed".to_string()),
                    description: "Redirects off-site.".to_string(),
                    evidence: None,
                    poc: None,
                    details: finding::FindingDetails {
                        cvss_vector: Some(
                            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N".to_string(),
                        ),
                        ..Default::default()
                    },
                },
            )
            .unwrap();
        let project_dir = dir.to_str().unwrap();
        let run = |extra: &[&str]| {
            let args = ["dani", "cyber", "report", "--project", project_dir];
            Cli::try_parse_from(args.iter().copied().chain(extra.iter().copied())).unwrap()
        };
        match run(&[]).command {
            Some(Command::Cyber { action: CyberAction::Report { project, engagement, format, out, json } }) => {
                assert_eq!(project.as_deref(), Some(std::path::Path::new(project_dir)));
                assert!(engagement.is_none());
                assert!(format.is_none());
                assert!(out.is_none());
                assert!(!json);
            }
            _ => panic!("expected cyber report"),
        }
        let args = ["dani", "cyber", "report", "--engagement", "acme", "--format", "sarif", "--out", "x.sarif", "--json"];
        match Cli::try_parse_from(args).unwrap().command {
            Some(Command::Cyber { action: CyberAction::Report { engagement, format, out, json, .. } }) => {
                assert_eq!(engagement.as_deref(), Some("acme"));
                assert_eq!(format.as_deref(), Some("sarif"));
                assert_eq!(out.as_deref(), Some(std::path::Path::new("x.sarif")));
                assert!(json);
            }
            _ => panic!("expected cyber report"),
        }

        // Default invocation writes report.md and report.sarif into the
        // project's engagement directory.
        let action = |extra: &[&str]| match run(extra).command {
            Some(Command::Cyber { action }) => action,
            _ => panic!("expected cyber report"),
        };
        run_cyber_command(action(&[])).unwrap();
        let md = std::fs::read_to_string(store.dir().join("report.md")).unwrap();
        assert!(md.starts_with("# Security assessment report\n"), "{md}");
        assert!(md.contains("### F-001: Open redirect"), "{md}");
        let sarif: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(store.dir().join("report.sarif")).unwrap())
                .unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "warning");
        assert_eq!(sarif["runs"][0]["results"][0]["properties"]["cvssScore"], 6.1);

        // Selecting the folder by engagement id and writing one format to --out.
        let id = store.dir().file_name().unwrap().to_str().unwrap();
        let out = dir.join("chosen.sarif");
        let extra = [
            "--engagement",
            id,
            "--format",
            "sarif",
            "--out",
            out.to_str().unwrap(),
            "--json",
        ];
        assert!(run_cyber_command(action(&extra)).is_ok());
        let chosen: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(chosen["version"], "2.1.0");

        // --out needs one format.
        assert!(run_cyber_command(action(&[
            "--format", "both", "--out", out.to_str().unwrap()
        ]))
        .is_err());

        // Invalid ids, formats and missing folders are refused.
        assert!(run_cyber_command(action(&["--engagement", "../escape"])).is_err());
        assert!(run_cyber_command(action(&["--format", "pdf"])).is_err());
        let missing = dir.join("missing");
        std::fs::create_dir_all(&missing).unwrap();
        let args = ["dani", "cyber", "report", "--project", missing.to_str().unwrap()];
        match Cli::try_parse_from(args).unwrap().command {
            Some(Command::Cyber { action }) => assert!(run_cyber_command(action).is_err()),
            _ => panic!("expected cyber report"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cyber_scan_parses_and_runs() {
        let dir = std::env::temp_dir().join(format!("dani-scan-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.py"), "eval(x)").unwrap();
        let project = dir.to_str().unwrap();
        let run = |extra: &[&str]| {
            let args = [&["dani", "cyber", "scan", "--project", project], extra].concat();
            match Cli::try_parse_from(args).unwrap().command {
                Some(Command::Cyber { action }) => run_cyber_command(action),
                _ => panic!("expected cyber scan"),
            }
        };
        assert!(run(&["--json", "--severity", "high"]).is_ok());
        assert!(run(&["--severity", "huge"]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn busy_and_idle_poll_timeouts_are_kept() {
        assert_eq!(event_timeout(true), Duration::from_millis(40));
        assert_eq!(event_timeout(false), Duration::from_millis(100));
    }

    #[test]
    fn wake_returns_immediately_without_waiting_for_the_timeout() {
        let (tx, rx) = channel();
        tx.send(LoopEvent::Wake).unwrap();
        let started = Instant::now();
        assert!(matches!(
            next_event(&rx, Duration::from_secs(5)).unwrap(),
            LoopEvent::Wake
        ));
        assert!(started.elapsed() < Duration::from_millis(50));
    }

    #[test]
    fn llm_wake_delivers_a_wake_event() {
        let (wake_tx, wake_rx) = channel();
        llm::set_waker(wake_tx);
        let (tx, rx) = channel();
        let relay = thread::spawn(move || {
            let () = wake_rx.recv().unwrap();
            let _ = tx.send(LoopEvent::Wake);
        });
        llm::wake();
        let event = next_event(&rx, Duration::from_secs(1)).unwrap();
        assert!(matches!(event, LoopEvent::Wake));
        llm::clear_wake();
        relay.join().unwrap();
    }

    #[test]
    fn key_reader_close_ends_the_event_loop() {
        let (key_tx, keys) = channel();
        let (events_tx, events) = channel();
        let relay = thread::spawn(move || relay_keys(keys, events_tx));
        drop(key_tx);
        assert!(matches!(events.recv().unwrap(), LoopEvent::Close));
        relay.join().unwrap();

        let mut terminal = Terminal::new(TestBackend::new(20, 5)).unwrap();
        let mut app = App::new();
        let (tx, rx) = channel();
        tx.send(LoopEvent::Close).unwrap();
        drop(tx);
        run(&mut terminal, &mut app, &rx).unwrap();
    }
}

fn install_panic_hook() {
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = stdout().write_all(b"\x1b[?1006l\x1b[?1002l\x1b[?2004l\x1b[>4m\x1b[<u");
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), LeaveAlternateScreen, Show);
        original(info);
    }));
}
