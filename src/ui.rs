use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};

use crate::app::{App, Picker, Role, Screen};
use crate::catalog::{self, ProviderId};
use crate::logo;

const BG: Color = Color::Rgb(7, 4, 14);
const PANEL: Color = Color::Rgb(14, 10, 24);
const ACCENT: Color = Color::Rgb(255, 166, 120);
const MUTED: Color = Color::Rgb(132, 128, 148);
const BORDER: Color = Color::Rgb(58, 46, 72);
const OK: Color = Color::Rgb(142, 214, 154);
const MISSING: Color = Color::Rgb(226, 120, 120);

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(BG)), area);

    match app.screen {
        Screen::Splash => draw_splash(frame, app),
        Screen::Chat => draw_chat(frame, app),
    }

    if let Some(picker) = &app.picker {
        draw_picker(frame, app, picker);
    }
}

fn draw_splash(frame: &mut Frame, app: &App) {
    let chunks = Layout::vertical([Constraint::Min(0), Constraint::Length(6)]).split(frame.area());

    frame.render_widget(logo::Logo, chunks[0]);

    let text = Text::from(vec![
        Line::from(Span::styled(
            "dani",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "rust coding-agent harness",
            Style::default().fg(MUTED),
        )),
        Line::from(Span::styled(
            format!("{} / {}", app.provider.slug(), app.model),
            Style::default().fg(Color::Rgb(196, 176, 214)),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "press any key  ·  /model to change",
            Style::default().fg(Color::Rgb(92, 84, 108)),
        )),
    ]);

    frame.render_widget(Paragraph::new(text).alignment(Alignment::Center), chunks[1]);
}

fn draw_chat(frame: &mut Frame, app: &App) {
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .split(frame.area());

    let status = app.auth_status[app.provider.index()];
    let status_color = if status.is_ready() { OK } else { MISSING };

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " dani ",
            Style::default()
                .bg(ACCENT)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            app.provider.slug(),
            Style::default()
                .fg(provider_color(app.provider))
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" / ", Style::default().fg(BORDER)),
        Span::styled(app.model, Style::default().fg(Color::Rgb(226, 214, 238))),
        Span::raw("  "),
        Span::styled(status.label(), Style::default().fg(status_color)),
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
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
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
            " /model ",
            Style::default().bg(BORDER).fg(Color::Rgb(225, 215, 235)),
        ),
        Span::styled(" choose   ", Style::default().fg(MUTED)),
        Span::styled(
            " Esc / Ctrl-C ",
            Style::default().bg(BORDER).fg(Color::Rgb(225, 215, 235)),
        ),
        Span::styled(" quit", Style::default().fg(MUTED)),
    ]))
    .alignment(Alignment::Right);
    frame.render_widget(footer, chunks[3]);
}

fn draw_picker(frame: &mut Frame, app: &App, picker: &Picker) {
    let area = centered_rect(78, 80, frame.area());
    frame.render_widget(Clear, area);

    let items: Vec<ListItem> = catalog::MODELS
        .iter()
        .map(|model| {
            let status = app.auth_status[model.provider.index()];
            let status_color = if status.is_ready() { OK } else { MISSING };

            let line = Line::from(vec![
                Span::styled(
                    format!("{:<13}", model.provider.slug()),
                    Style::default().fg(provider_color(model.provider)),
                ),
                Span::raw(" "),
                Span::styled(
                    format!("{:<36}", model.id),
                    Style::default().fg(Color::Rgb(226, 214, 238)),
                ),
                Span::raw(" "),
                Span::styled(status.label(), Style::default().fg(status_color)),
            ]);

            ListItem::new(line)
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" select model  ·  ↑↓ move  ·  Enter apply  ·  Esc cancel ")
                .border_style(Style::default().fg(BORDER))
                .style(Style::default().bg(PANEL)),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(48, 32, 62))
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    let mut state = ListState::default();
    state.select(Some(picker.selected));
    frame.render_stateful_widget(list, area, &mut state);
}

fn provider_color(provider: ProviderId) -> Color {
    match provider {
        ProviderId::OpencodeGo => ACCENT,
        ProviderId::Claude => Color::Rgb(255, 138, 120),
        ProviderId::Antigravity => Color::Rgb(128, 190, 255),
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(area);

    let horizontal = Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(vertical[1]);

    horizontal[1]
}
