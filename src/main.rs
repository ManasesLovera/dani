mod agents;
mod app;
mod auth;
mod catalog;
mod claude_view;
mod config;
mod conversation;
mod images;
mod input;
mod input_box;
mod llm;
mod logo;
mod markdown;
mod process;
mod question;
mod question_view;
mod selection;
mod sidebar;
mod tasks;
mod theme;
mod tools;
mod ui;
mod workspace;

use std::io::{self, Stdout, Write, stdout};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use clap::Parser;
use crossterm::cursor::{Hide, Show};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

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
}

fn main() -> io::Result<()> {
    let cli = Cli::parse();

    if cli.list_models {
        catalog::print_catalog();
        return Ok(());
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

    app.load_agents();

    install_panic_hook();

    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen, Hide)?;
    // Ask for the kitty keyboard protocol (disambiguate only) so terminals can
    // report Shift+Enter; terminals without support ignore it.
    let _ = out.write_all(b"\x1b[>1u");
    // Enable bracketed paste so dragged files and multi-line pastes stay intact.
    let _ = out.write_all(b"\x1b[?2004h");
    // Report the wheel and left-button drags (SGR encoding), so the transcript
    // can scroll and selected text can be copied.
    let _ = out.write_all(b"\x1b[?1002h\x1b[?1006h");
    let _ = out.flush();

    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let keys = input::spawn_key_reader();
    let result = run(&mut terminal, &mut app, &keys);
    process::kill_all();

    let _ = terminal
        .backend_mut()
        .write_all(b"\x1b[?1006l\x1b[?1002l\x1b[?2004l\x1b[<u");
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

fn run(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    app: &mut App,
    keys: &Receiver<InputEvent>,
) -> io::Result<()> {
    loop {
        terminal.draw(|frame| ui::draw(frame, app))?;
        if app.copy_selection() {
            // Show the notice right away.
            terminal.draw(|frame| ui::draw(frame, app))?;
        }

        let timeout = if app.busy() || app.board.active() > 0 {
            Duration::from_millis(40)
        } else {
            Duration::from_millis(100)
        };

        match keys.recv_timeout(timeout) {
            Ok(mut event) => loop {
                // Drags come in bursts; draw once for all that are waiting.
                let drag = matches!(
                    event,
                    InputEvent::Mouse(MouseInput { kind: MouseKind::Drag, .. })
                );
                app.handle_input(event);
                if !drag {
                    break;
                }
                let Ok(next) = keys.try_recv() else {
                    break;
                };
                event = next;
            },
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        app.drag_scroll();
        app.poll_llm();
        app.poll_usage();
        app.poll_tool();
        app.poll_shell();
        app.poll_queue();
        app.poll_tasks();
        app.tick = app.tick.wrapping_add(1);

        if app.should_quit {
            break;
        }
    }

    Ok(())
}

fn install_panic_hook() {
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = stdout().write_all(b"\x1b[?1006l\x1b[?1002l\x1b[?2004l\x1b[<u");
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), LeaveAlternateScreen, Show);
        original(info);
    }));
}
