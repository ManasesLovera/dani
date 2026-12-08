use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::app::{App, Role, Screen};
use crate::logo;

const BG: Color = Color::Rgb(7, 4, 14);
const PANEL: Color = Color::Rgb(14, 10, 24);
const ACCENT: Color = Color::Rgb(255, 166, 120);
const MUTED: Color = Color::Rgb(132, 128, 148);
const BORDER: Color = Color::Rgb(58, 46, 72);

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    frame.render_widget(
        Block::default().style(Style::default().bg(BG)),
        area,
    );

    match app.screen {
        Screen::Splash => draw_splash(frame),
        Screen::Chat => draw_chat(frame, app),
    }
}

fn draw_splash(frame: &mut Frame) {
    let chunks = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(5),
    ])
    .split(frame.area());

    frame.render_widget(logo::Logo, chunks[0]);

    let text = Text::from(vec![
        Line::from(Span::styled(
            "dani",
            Style::default()
                .fg(ACCENT)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "rust coding-agent harness",
            Style::default().fg(MUTED),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "press any key",
            Style::default().fg(Color::Rgb(92, 84, 108)),
        )),
    ]);

    frame.render_widget(
        Paragraph::new(text).alignment(Alignment::Center),
        chunks[1],
    );
}

fn draw_chat(frame: &mut Frame, app: &App) {
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .split(frame.area());

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " dani ",
            Style::default()
                .bg(ACCENT)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled("tui shell", Style::default().fg(MUTED)),
        Span::raw("  "),
        Span::styled("providers: not wired", Style::default().fg(Color::Rgb(92, 84, 108))),
    ]))
    .style(Style::default().bg(PANEL));
    frame.render_widget(header, chunks[0]);

    let mut lines: Vec<Line> = Vec::new();
    for message in &app.messages {
        let (label, color) = match message.role {
            Role::User => ("you", Color::Rgb(120, 200, 255)),
            Role::Assistant => ("dani", ACCENT),
            Role::System => ("sys", MUTED),
        };

        let mut first = true;
        for text_line in message.text.lines() {
            if first {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{label:>4} "),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(text_line.to_string()),
                ]));
                first = false;
            } else {
                lines.push(Line::from(vec![
                    Span::raw("     "),
                    Span::raw(text_line.to_string()),
                ]));
            }
        }
        lines.push(Line::from(""));
    }

    let visible = chunks[1].height as usize;
    let scroll = lines.len().saturating_sub(visible) as u16;

    let transcript = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::LEFT)
                .border_style(Style::default().fg(BORDER)),
        )
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(transcript, chunks[1]);

    let input = Paragraph::new(Line::from(vec![
        Span::styled(
            "> ",
            Style::default()
                .fg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(app.input.as_str()),
        Span::styled("▌", Style::default().fg(ACCENT)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" message ")
            .border_style(Style::default().fg(BORDER)),
    );
    frame.render_widget(input, chunks[2]);

    let footer = Paragraph::new(Line::from(vec![
        Span::styled(
            " Enter ",
            Style::default().bg(BORDER).fg(Color::Rgb(225, 215, 235)),
        ),
        Span::styled(" send   ", Style::default().fg(MUTED)),
        Span::styled(
            " Esc / Ctrl-C ",
            Style::default().bg(BORDER).fg(Color::Rgb(225, 215, 235)),
        ),
        Span::styled(" quit   ", Style::default().fg(MUTED)),
        Span::styled(
            "TUI only",
            Style::default().fg(Color::Rgb(92, 84, 108)),
        ),
    ]))
    .alignment(Alignment::Right);
    frame.render_widget(footer, chunks[3]);
}
