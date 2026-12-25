mod agents;
mod app;
mod auth;
mod catalog;
mod claude_view;
mod compact;
mod config;
mod conversation;
mod guard;
mod herdr;
mod images;
mod input;
mod input_box;
mod llm;
mod logo;
mod markdown;
mod process;
mod question;
mod question_view;
mod runner;
mod sandbox;
mod selection;
mod session_picker;
mod sessions;
mod sidebar;
mod tasks;
mod theme;
mod tools;
mod ui;
mod usage;
mod viewer;
mod voice;
mod workspace;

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

use app::App;
use input::{InputEvent, MouseInput, MouseKind};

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
        return runner::run_supervisor(state_dir).map_err(|err| {
            eprintln!("dani task runner: {err}");
            err
        });
    }

    if let Some(Command::Sessions) = cli.command {
        install_panic_hook();
        install_signal_handlers();
        return viewer::run(&TERMINATE);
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
    app.load_agents();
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

/// Shortens the home directory prefix to `~` for display.
pub fn display_path(abs: &std::path::Path) -> String {
    if let Some(home) = std::env::var_os("HOME") {
        if let Ok(rest) = abs.strip_prefix(&home) {
            return if rest.as_os_str().is_empty() {
                "~/".to_string()
            } else {
                format!("~/{}", rest.display())
            };
        }
    }
    abs.display().to_string()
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
