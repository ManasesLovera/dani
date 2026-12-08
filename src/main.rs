mod app;
mod auth;
mod catalog;
mod config;
mod logo;
mod ui;

use std::io::{self, Stdout, stdout};
use std::time::Duration;

use clap::Parser;
use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use app::App;

#[derive(Debug, Parser)]
#[command(name = "dani", version, about = "Rust coding-agent harness")]
struct Cli {
    /// Provider: opencode-go, claude, or antigravity.
    #[arg(short, long)]
    provider: Option<String>,

    /// Model id, for example claude-sonnet-4-6.
    #[arg(short, long)]
    model: Option<String>,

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
    if let Err(err) = app.apply_cli(cli.provider.as_deref(), cli.model.as_deref()) {
        eprintln!("dani: {err}");
        eprintln!("Try `dani --list-models`.");
        std::process::exit(2);
    }

    install_panic_hook();

    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen, Hide)?;

    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let result = run(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, Show)?;
    terminal.show_cursor()?;

    if let Err(err) = result {
        eprintln!("dani: {err}");
        std::process::exit(1);
    }

    Ok(())
}

fn run(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &mut App) -> io::Result<()> {
    loop {
        terminal.draw(|frame| ui::draw(frame, app))?;

        if event::poll(Duration::from_millis(100))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => app.handle_key(key),
                Event::Resize(_, _) => {}
                _ => {}
            }
        }

        if app.should_quit {
            break;
        }
    }

    Ok(())
}

fn install_panic_hook() {
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), LeaveAlternateScreen, Show);
        original(info);
    }));
}
