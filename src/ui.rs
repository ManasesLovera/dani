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
const PATH_COLOR: Color = Color::Rgb(92, 164, 255);
const EFFORT_COLOR: Color = Color::Rgb(255, 120, 200);
const QUOTA_COLOR: Color = Color::Rgb(110, 170, 255);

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
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(frame.area());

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

    let visible = chunks[0].height as usize;
    let scroll = lines.len().saturating_sub(visible) as u16;
    let transcript = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(transcript, chunks[0]);

    let hint = Paragraph::new(Line::from(vec![
        Span::styled("◐ ", Style::default().fg(EFFORT_COLOR)),
        Span::styled(app.effort, Style::default().fg(EFFORT_COLOR)),
        Span::styled(" · /effort", Style::default().fg(MUTED)),
    ]))
    .alignment(Alignment::Right);
    frame.render_widget(hint, chunks[1]);

    let input = if app.input.is_empty() {
        Line::from(vec![
            Span::styled(
                "> ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled("▌ ", Style::default().fg(ACCENT)),
            Span::styled(
                "\"fix typecheck errors\"",
                Style::default()
                    .fg(Color::Rgb(100, 95, 115))
                    .add_modifier(Modifier::ITALIC),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                "> ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::raw(app.input.as_str()),
            Span::styled("▌", Style::default().fg(ACCENT)),
        ])
    };
    frame.render_widget(Paragraph::new(input), chunks[2]);

    frame.render_widget(
        Block::default()
            .borders(Borders::TOP)
            .border_style(Style::default().fg(Color::Rgb(45, 45, 58))),
        chunks[3],
    );

    let model = catalog::find_model(app.provider, app.model)
        .map(|model| model.short)
        .unwrap_or(app.model);
    let status = Paragraph::new(Line::from(vec![
        Span::styled(app.path.as_str(), Style::default().fg(PATH_COLOR)),
        Span::styled(" | ", Style::default().fg(BORDER)),
        Span::styled(model, Style::default().fg(ACCENT)),
        Span::styled(" | ", Style::default().fg(BORDER)),
        Span::styled(
            format!("effort: {}", app.effort),
            Style::default().fg(EFFORT_COLOR),
        ),
        Span::styled(" | ", Style::default().fg(BORDER)),
        Span::styled("5h: -- left", Style::default().fg(QUOTA_COLOR)),
        Span::styled(", ", Style::default().fg(BORDER)),
        Span::styled("7d: -- left", Style::default().fg(QUOTA_COLOR)),
    ]));
    frame.render_widget(status, chunks[4]);

    let auto_mode = if app.auto_mode { "on" } else { "off" };
    let mode = Paragraph::new(Line::from(vec![
        Span::styled("↘↘ ", Style::default().fg(QUOTA_COLOR)),
        Span::styled(
            format!("auto mode {auto_mode} "),
            Style::default().fg(QUOTA_COLOR),
        ),
        Span::styled("(shift+tab to cycle)", Style::default().fg(MUTED)),
        Span::styled(" · ", Style::default().fg(BORDER)),
        Span::styled(
            format!("↻ {} agents", app.agents),
            Style::default().fg(QUOTA_COLOR),
        ),
    ]));
    frame.render_widget(mode, chunks[5]);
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
