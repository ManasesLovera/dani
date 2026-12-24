use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap,
};

use crate::app::{App, COMMANDS, CommandPalette, Picker, Role, Screen, ThemePicker};
use crate::catalog::{self, ProviderId};
use crate::claude_view;
use crate::logo;
use crate::markdown::{self, LinkRegion};
use crate::question_view;
use crate::theme::{self, Theme};
use crate::tools::ToolCall;

const LOGO_BG: Color = Color::Rgb(7, 4, 14);
const EFFORTS: [&str; 4] = ["low", "medium", "high", "xhigh"];

pub fn draw(frame: &mut Frame, app: &mut App) {
    let theme = theme::active(app.provider, app.theme_choice);
    let background = if app.screen == Screen::Splash {
        LOGO_BG
    } else {
        theme.bg
    };

    frame.render_widget(
        Block::default().style(Style::default().bg(background)),
        frame.area(),
    );

    match app.screen {
        Screen::Splash => draw_splash(frame, app, theme),
        // The question takes the place of the input, as in each harness.
        Screen::Chat if app.question.is_some() => question_view::draw(frame, app, theme),
        Screen::Chat => match app.provider {
            ProviderId::Claude => draw_claude_chat(frame, app, theme),
            ProviderId::OpencodeGo => draw_opencode_chat(frame, app, theme),
            ProviderId::Antigravity => draw_antigravity_chat(frame, app, theme),
        },
    }

    draw_slash_popup(frame, app, theme);

    if let Some(call) = &app.pending_tool
        && app.provider == ProviderId::Claude
    {
        claude_view::draw_tool_prompt(frame, app, call, theme);
    } else if let Some(call) = &app.pending_tool {
        draw_tool_prompt(frame, app, call, theme);
    } else if let Some(theme_picker) = &app.theme_picker {
        draw_theme_picker(frame, app, theme_picker, theme);
    } else if let Some(picker) = &app.picker {
        draw_picker(frame, app, picker, theme);
    } else if let Some(commands) = &app.commands {
        draw_command_palette(frame, app, commands, theme);
    }
}

fn draw_splash(frame: &mut Frame, app: &App, theme: Theme) {
    let chunks = Layout::vertical([Constraint::Min(0), Constraint::Length(6)]).split(frame.area());

    frame.render_widget(logo::Logo, chunks[0]);

    let model = model_short(app);
    let text = Text::from(vec![
        Line::from(Span::styled(
            "dani",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "rust coding-agent harness",
            Style::default().fg(theme.muted),
        )),
        Line::from(Span::styled(
            format!("{} / {model}", app.provider.label()),
            Style::default().fg(theme.accent2),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "any key  ·  /model  ·  ctrl+o provider",
            Style::default().fg(theme.muted),
        )),
    ]);

    frame.render_widget(Paragraph::new(text).alignment(Alignment::Center), chunks[1]);
}

fn draw_claude_chat(frame: &mut Frame, app: &mut App, theme: Theme) {
    let width = frame.area().width;
    let spinner = claude_view::spinner_lines(app, theme);
    let queued = queue_lines(app, theme, width);
    let attached = attachment_lines(app, theme, width);
    let [transcript, _gap, spinner_rows, queue, top_rule, attach_row, input_row, rule, status, mode_row] =
        Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(1),
            Constraint::Length(spinner.len() as u16),
            Constraint::Length(queued.len() as u16),
            Constraint::Length(1),
            Constraint::Length(attached.len() as u16),
            Constraint::Length(input_height(app, width)),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());

    draw_transcript(frame, app, transcript, theme);
    frame.render_widget(Paragraph::new(spinner), spinner_rows);
    frame.render_widget(Paragraph::new(queued), queue);
    frame.render_widget(Paragraph::new(attached), attach_row);

    app.input_area = input_row;
    let fresh = !app.messages.iter().any(|message| message.role == Role::User);
    let placeholder = if fresh { "Try \"fix typecheck errors\"" } else { "" };
    let input = input_lines(app, theme, placeholder, width);
    frame.render_widget(Paragraph::new(input), input_row);

    for area in [top_rule, rule] {
        frame.render_widget(
            Block::default()
                .borders(Borders::TOP)
                .border_style(Style::default().fg(theme.border)),
            area,
        );
    }

    let muted = Style::default().fg(theme.muted);
    let mut status_spans = vec![Span::raw("  ")];
    status_spans.extend(status_line(app, theme).spans);
    frame.render_widget(Paragraph::new(Line::from(status_spans)), status);

    let mode_color = mode_color(app.provider, app.mode());
    let mut mode_spans = vec![
        Span::styled(
            format!("  {} {}", mode_glyph(app.mode()), mode_text(app)),
            Style::default().fg(mode_color),
        ),
        Span::styled(" (shift+tab to cycle)", muted),
    ];
    if app.busy() {
        mode_spans.push(Span::styled(" · esc to interrupt", muted));
    }
    if app.agents > 0 {
        mode_spans.push(Span::styled(format!(" · {} agents", app.agents), muted));
    }
    frame.render_widget(Paragraph::new(Line::from(mode_spans)), mode_row);
}

fn draw_opencode_chat(frame: &mut Frame, app: &mut App, theme: Theme) {
    let queued = queue_lines(app, theme, frame.area().width);
    let attached = attachment_lines(app, theme, frame.area().width.saturating_sub(1));
    let [transcript, gap, queue, _queue_gap, panel, path_row, footer] = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(queued.len() as u16),
        Constraint::Length(u16::from(!queued.is_empty())),
        Constraint::Length(3 + attached.len() as u16 + input_height(app, frame.area().width.saturating_sub(1))),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    let chunks = [transcript, gap, panel, path_row, footer];

    draw_transcript(frame, app, chunks[0], theme);
    frame.render_widget(Paragraph::new(queued), queue);

    let block = Block::default()
        .borders(Borders::LEFT)
        .border_style(Style::default().fg(theme.accent))
        .style(Style::default().bg(theme.panel));
    let inner = block.inner(chunks[2]);
    frame.render_widget(block, chunks[2]);

    let inner_chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(attached.len() as u16),
        Constraint::Length(input_height(app, frame.area().width.saturating_sub(1))),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .split(inner);

    if !attached.is_empty() {
        frame.render_widget(Paragraph::new(attached), inner_chunks[1]);
    }

    app.input_area = inner_chunks[2];
    frame.render_widget(
        Paragraph::new(input_lines(app, theme, "\"fix typecheck errors\"", inner_chunks[2].width)),
        inner_chunks[2],
    );

    let model = model_short(app);
    let mode_color = mode_color(app.provider, app.mode());
    let status_spans = vec![
        Span::styled(
            capitalize(app.mode()),
            Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" · ", Style::default().fg(theme.muted)),
        Span::styled(model, Style::default().fg(theme.fg)),
        Span::styled(
            format!(" {}", app.provider.label()),
            Style::default().fg(theme.muted),
        ),
        Span::styled(" · ", Style::default().fg(theme.muted)),
        Span::styled(app.effort, Style::default().fg(theme.effort)),
    ];
    frame.render_widget(Paragraph::new(Line::from(status_spans)), inner_chunks[4]);

    let path = Paragraph::new(Line::from(Span::styled(
        app.path.clone(),
        Style::default().fg(theme.path),
    )))
    .alignment(Alignment::Right);
    frame.render_widget(path, chunks[3]);

    let bottom = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[4]);

    let left = Paragraph::new(Line::from(vec![
        Span::styled("....... ", Style::default().fg(theme.accent)),
        Span::styled("esc interrupt", Style::default().fg(theme.muted)),
    ]));
    frame.render_widget(left, bottom[0]);

    // Mirrors the OpenCode footer: "1.2K (12%) · $0.0031" then the shortcuts.
    let mut right_spans = Vec::new();
    if let Some(usage) = usage_summary(app) {
        right_spans.push(Span::styled(
            format!("{usage}   "),
            Style::default().fg(theme.muted),
        ));
    }
    right_spans.extend([
        Span::styled("ctrl+p ", Style::default().fg(theme.accent)),
        Span::styled("commands   ", Style::default().fg(theme.muted)),
        Span::styled("● ", Style::default().fg(theme.ok)),
        Span::styled("OpenCode Go", Style::default().fg(theme.ok)),
    ]);
    let right = Paragraph::new(Line::from(right_spans)).alignment(Alignment::Right);
    frame.render_widget(right, bottom[1]);
}

fn draw_antigravity_chat(frame: &mut Frame, app: &mut App, theme: Theme) {
    let queued = queue_lines(app, theme, frame.area().width);
    let attached = attachment_lines(app, theme, frame.area().width);
    let [transcript, _gap, queue, hint_row, attach_row, input_row, rule, status_row, hints_row] =
        Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(1),
            Constraint::Length(queued.len() as u16),
            Constraint::Length(1),
            Constraint::Length(attached.len() as u16),
            Constraint::Length(input_height(app, frame.area().width)),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());

    draw_transcript(frame, app, transcript, theme);
    frame.render_widget(Paragraph::new(queued), queue);

    let hint = Paragraph::new(Line::from(vec![
        Span::styled("◐ ", Style::default().fg(theme.effort)),
        Span::styled(app.effort, Style::default().fg(theme.effort)),
        Span::styled(" · /effort", Style::default().fg(theme.muted)),
    ]))
    .alignment(Alignment::Right);
    frame.render_widget(hint, hint_row);

    if !attached.is_empty() {
        frame.render_widget(Paragraph::new(attached), attach_row);
    }

    app.input_area = input_row;
    frame.render_widget(
        Paragraph::new(input_lines(app, theme, "\"Ask anything\"", frame.area().width)),
        input_row,
    );

    frame.render_widget(
        Block::default()
            .borders(Borders::TOP)
            .border_style(Style::default().fg(theme.border)),
        rule,
    );

    frame.render_widget(Paragraph::new(antigravity_status(app, theme)), status_row);

    let hints = Paragraph::new(Line::from(vec![
        Span::styled("shift+tab ", Style::default().fg(theme.accent)),
        Span::styled("mode  ·  ", Style::default().fg(theme.muted)),
        Span::styled("ctrl+o ", Style::default().fg(theme.accent)),
        Span::styled("provider  ·  ", Style::default().fg(theme.muted)),
        Span::styled("ctrl+p ", Style::default().fg(theme.accent)),
        Span::styled("commands", Style::default().fg(theme.muted)),
    ]));
    frame.render_widget(hints, hints_row);
}

pub fn antigravity_status(app: &App, theme: Theme) -> Line<'static> {
    let model = model_short(app);
    let mode_color = mode_color(app.provider, app.mode());
    Line::from(vec![
        Span::styled(app.path.clone(), Style::default().fg(theme.path)),
        Span::styled(" | ", Style::default().fg(theme.border)),
        Span::styled(model, Style::default().fg(theme.accent)),
        Span::styled(" | ", Style::default().fg(theme.border)),
        Span::styled(
            format!("effort: {}", app.effort),
            Style::default().fg(theme.effort),
        ),
        Span::styled(" | ", Style::default().fg(theme.border)),
        Span::styled(
            mode_text(app),
            Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
        ),
    ])
}

pub fn draw_transcript(frame: &mut Frame, app: &mut App, area: Rect, theme: Theme) {
    let (lines, links) = if app.provider == ProviderId::Claude {
        claude_view::transcript_lines(app, theme, area.width)
    } else {
        transcript_lines(app, theme, area.width)
    };
    // Scrolling counts screen rows, and a long line wraps into several. Count
    // them the way the paragraph wraps, or the newest lines end up off screen.
    let mut row_of = Vec::with_capacity(lines.len());
    let mut rows = 0usize;
    for line in &lines {
        row_of.push(rows);
        rows += Paragraph::new(line.clone())
            .wrap(Wrap { trim: false })
            .line_count(area.width);
    }

    let max_scroll = rows.saturating_sub(area.height as usize) as u16;
    app.scroll = app.scroll.min(max_scroll);
    let scroll = max_scroll - app.scroll;

    let transcript = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(transcript, area);

    let visible: Vec<(u16, u16, u16, &str)> = links
        .iter()
        .filter_map(|link| {
            let row = row_of.get(link.line)?.checked_sub(scroll as usize)?;
            (row < area.height as usize)
                .then(|| (area.y + row as u16, link.start, link.end, link.url.as_str()))
        })
        .collect();
    markdown::apply_links(frame.buffer_mut(), area, &visible);
}

const MAX_QUEUE_LINES: usize = 5;

/// One row per queued prompt, drawn above the input.
fn queue_lines(app: &App, theme: Theme, width: u16) -> Vec<Line<'static>> {
    let room = (width as usize).saturating_sub(11);
    let mut lines: Vec<Line<'static>> = app
        .queue
        .iter()
        .take(MAX_QUEUE_LINES)
        .map(|prompt| {
            let mut spans = vec![Span::styled("  queued ", Style::default().fg(theme.accent))];
            let mut left = room;
            if !prompt.images.is_empty() {
                let tag = if prompt.images.len() == 1 {
                    format!("[Image #{}] ", prompt.images[0].id)
                } else {
                    format!("[{} images] ", prompt.images.len())
                };
                left = left.saturating_sub(tag.chars().count());
                spans.push(Span::styled(tag, Style::default().fg(theme.accent2)));
            }
            spans.push(Span::styled(
                clip(&prompt.text.replace('\n', " "), left),
                Style::default().fg(theme.muted),
            ));
            Line::from(spans)
        })
        .collect();
    if app.queue.len() > MAX_QUEUE_LINES {
        lines.push(Line::from(Span::styled(
            format!("  … +{} more", app.queue.len() - MAX_QUEUE_LINES),
            Style::default().fg(theme.muted),
        )));
    }
    lines
}

/// Staged image attachment pills and/or transient paste notices drawn above the prompt.
fn attachment_lines(app: &App, theme: Theme, width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let max_width = width as usize;

    if !app.attachments.is_empty() {
        let mut spans = vec![Span::raw("  ")];
        let mut used = 2usize;

        for (index, img) in app.attachments.iter().enumerate() {
            let badge = img.badge();
            let sep = if index > 0 { 1 } else { 0 };
            let needed = sep + badge.chars().count();
            if index > 0 && used + needed > max_width {
                let remaining = app.attachments.len() - index;
                spans.push(Span::styled(
                    format!(" +{remaining} more"),
                    Style::default().fg(theme.muted),
                ));
                break;
            }
            if index > 0 {
                spans.push(Span::raw(" "));
            }
            spans.push(Span::styled(
                badge,
                Style::default()
                    .fg(theme.accent2)
                    .bg(theme.panel)
                    .add_modifier(Modifier::BOLD),
            ));
            used += needed;
        }

        let hint = "  (backspace removes)";
        if app.input.is_empty() && used + hint.chars().count() <= max_width {
            spans.push(Span::styled(hint, Style::default().fg(theme.muted)));
        }

        lines.push(Line::from(spans));
    }

    if let Some(notice) = app.active_notice() {
        let is_error = notice.starts_with("Paste failed:") || notice.starts_with("Could not");
        // Skip the redundant "Attached ..." toast when the chip strip is already visible.
        if app.attachments.is_empty() || is_error {
            let color = if is_error { theme.warn } else { theme.muted };
            lines.push(Line::from(Span::styled(
                format!("  {}", clip(notice, max_width.saturating_sub(2))),
                Style::default().fg(color),
            )));
        }
    }

    lines
}

const TOOL_PREVIEW_LINES: usize = 3;

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut clipped: String = text.chars().take(max.saturating_sub(1)).collect();
    clipped.push('…');
    clipped
}

fn transcript_lines(app: &App, theme: Theme, width: u16) -> (Vec<Line<'static>>, Vec<LinkRegion>) {
    let mut lines = Vec::new();
    let mut links: Vec<LinkRegion> = Vec::new();
    let last_assistant = app
        .messages
        .iter()
        .rev()
        .find(|message| message.role == Role::Assistant);

    // Tool results already drawn under the call that produced them.
    let mut drawn = std::collections::HashSet::new();

    for (index, message) in app.messages.iter().enumerate() {
        if drawn.contains(&index) {
            continue;
        }
        match message.role {
            Role::User => {
                let mut first = true;
                if !message.images.is_empty() {
                    let badges = message
                        .images
                        .iter()
                        .map(|img| img.badge())
                        .collect::<Vec<_>>()
                        .join(" ");
                    lines.push(user_attachment_line("> ", &badges, width, theme));
                    first = false;
                }
                for text_line in message.text.lines() {
                    let prefix = if first { "> " } else { "  " };
                    lines.push(user_message_line(prefix, text_line, first, width, theme));
                    first = false;
                }
            }
            Role::Assistant => {
                let is_last = last_assistant.is_some_and(|last| std::ptr::eq(message, last));
                let reasoning = message.reasoning.trim();
                if !reasoning.is_empty() {
                    if is_last && app.streaming && message.text.is_empty() {
                        let mut first = true;
                        for text_line in reasoning.lines() {
                            let prefix = if first {
                                format!("{} ", app.spinner())
                            } else {
                                "  ".to_string()
                            };
                            let color = if first { theme.quota } else { theme.muted };
                            lines.push(Line::from(vec![
                                Span::styled(prefix, Style::default().fg(color)),
                                Span::styled(
                                    text_line.to_string(),
                                    Style::default()
                                        .fg(theme.muted)
                                        .add_modifier(Modifier::ITALIC),
                                ),
                            ]));
                            first = false;
                        }
                    } else {
                        lines.push(Line::from(vec![
                            Span::styled("✻ ", Style::default().fg(theme.muted)),
                            Span::styled(
                                format!("thought · {} chars", reasoning.chars().count()),
                                Style::default().fg(theme.muted),
                            ),
                        ]));
                    }
                }
                let (prose, calls, partial) = match message.parsed() {
                    Some(parsed) => (parsed.text, parsed.calls, false),
                    None => match message.broken_call() {
                        Some(at) => (message.text[..at].trim_end().to_string(), Vec::new(), true),
                        None => (message.text.clone(), Vec::new(), false),
                    },
                };

                // "Interrupted." is appended by dani, not written by the model.
                let trimmed = prose.trim_end();
                let (body, interrupted) = match trimmed.strip_suffix("Interrupted.") {
                    Some(rest) if rest.is_empty() || rest.ends_with('\n') => (rest, true),
                    _ => (trimmed, false),
                };

                let rendered = markdown::render(body, theme, width.saturating_sub(2) as usize);
                let base = lines.len();
                let mut first = true;
                for mut line in rendered.lines {
                    let prefix = if first { "● " } else { "  " };
                    line.spans
                        .insert(0, Span::styled(prefix, Style::default().fg(theme.muted)));
                    lines.push(line);
                    first = false;
                }
                links.extend(rendered.links.into_iter().map(|link| LinkRegion {
                    line: base + link.line,
                    start: link.start + 2,
                    end: link.end + 2,
                    url: link.url,
                }));

                if interrupted {
                    let prefix = if first { "● " } else { "  " };
                    lines.push(Line::from(vec![
                        Span::styled(prefix, Style::default().fg(theme.warn)),
                        Span::styled(
                            "Interrupted.",
                            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
                        ),
                    ]));
                }

                let results: Vec<usize> = app
                    .messages
                    .iter()
                    .enumerate()
                    .skip(index + 1)
                    .take_while(|(_, next)| !matches!(next.role, Role::User | Role::Assistant))
                    .filter(|(_, next)| next.role == Role::Tool)
                    .map(|(at, _)| at)
                    .collect();

                for (nth, block) in calls.iter().enumerate() {
                    if let Ok(ToolCall::AskUser { questions }) = &block.call {
                        let result = results.get(nth).map(|&at| app.messages[at].text.as_str());
                        question_view::result(
                            &mut lines, app.provider, questions, result, theme, width,
                        );
                        drawn.extend(results.get(nth));
                        continue;
                    }
                    match &block.call {
                        Ok(call) => {
                            let running =
                                is_last && app.running_tool.is_some() && nth == results.len();
                            let (marker, marker_color) = if running {
                                (app.spinner(), theme.quota)
                            } else {
                                ("⏺", theme.accent)
                            };
                            lines.push(Line::from(vec![
                                Span::styled(
                                    format!("  {marker} "),
                                    Style::default().fg(marker_color),
                                ),
                                Span::styled(
                                    call.summary(),
                                    Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
                                ),
                            ]));
                        }
                        Err(_) => lines.push(unreadable_call_line(app, is_last, theme)),
                    }
                    if let Some(&at) = results.get(nth) {
                        tool_result_lines(&mut lines, &app.messages[at].text, theme, width);
                        drawn.insert(at);
                    }
                }

                if partial {
                    lines.push(unreadable_call_line(app, is_last, theme));
                }
            }
            Role::Tool => tool_result_lines(&mut lines, &message.text, theme, width),
            Role::System => {
                for text_line in message.text.lines() {
                    lines.push(Line::from(Span::styled(
                        text_line.to_string(),
                        Style::default().fg(theme.muted),
                    )));
                }
            }
        }

        lines.push(Line::from(""));
    }

    if app.streaming
        && app.messages.last().is_some_and(|message| {
            message.role == Role::Assistant
                && message.text.is_empty()
                && message.reasoning.is_empty()
        })
    {
        lines.push(Line::from(vec![
            Span::styled("● ", Style::default().fg(theme.muted)),
            Span::styled(
                app.spinner(),
                Style::default()
                    .fg(theme.quota)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" generating…", Style::default().fg(theme.muted)),
        ]));
    }

    (lines, links)
}

/// A tool call that is still streaming (or malformed): never show the raw
/// markup, only that something is happening.
fn unreadable_call_line(app: &App, is_last: bool, theme: Theme) -> Line<'static> {
    let (marker, label) = if is_last && app.streaming {
        (app.spinner(), "preparing tool call…")
    } else {
        ("⚠", "unreadable tool call")
    };
    Line::from(vec![
        Span::styled(format!("  {marker} "), Style::default().fg(theme.quota)),
        Span::styled(label, Style::default().fg(theme.muted)),
    ])
}

fn tool_result_lines(lines: &mut Vec<Line<'static>>, text: &str, theme: Theme, width: u16) {
    let total = text.lines().count();
    for (index, text_line) in text.lines().take(TOOL_PREVIEW_LINES).enumerate() {
        let prefix = if index == 0 { "  ⎿ " } else { "    " };
        lines.push(Line::from(vec![
            Span::styled(prefix, Style::default().fg(theme.muted)),
            Span::styled(
                clip(text_line, width.saturating_sub(6) as usize),
                Style::default().fg(theme.muted),
            ),
        ]));
    }
    if total > TOOL_PREVIEW_LINES {
        lines.push(Line::from(Span::styled(
            format!("    … +{} lines", total - TOOL_PREVIEW_LINES),
            Style::default().fg(theme.border),
        )));
    }
}

fn user_attachment_line(
    prefix: &'static str,
    badges: &str,
    width: u16,
    theme: Theme,
) -> Line<'static> {
    let prefix_style = Style::default().fg(theme.muted).bg(theme.panel);
    let badge_style = Style::default()
        .fg(theme.accent2)
        .bg(theme.panel)
        .add_modifier(Modifier::BOLD);
    let mut spans = vec![
        Span::styled(prefix, prefix_style),
        Span::styled(badges.to_string(), badge_style),
    ];

    let used = prefix.chars().count() + badges.chars().count();
    let pad = (width as usize).saturating_sub(used);
    if pad > 0 {
        spans.push(Span::styled(
            " ".repeat(pad),
            Style::default().bg(theme.panel),
        ));
    }

    Line::from(spans)
}

fn user_message_line(
    prefix: &'static str,
    text: &str,
    bold: bool,
    width: u16,
    theme: Theme,
) -> Line<'static> {
    let mut text_style = Style::default().fg(theme.fg).bg(theme.panel);
    if bold {
        text_style = text_style.add_modifier(Modifier::BOLD);
    }

    let prefix_style = Style::default().fg(theme.muted).bg(theme.panel);
    let mut spans = vec![
        Span::styled(prefix, prefix_style),
        Span::styled(text.to_string(), text_style),
    ];

    let used = prefix.chars().count() + text.chars().count();
    let pad = (width as usize).saturating_sub(used);
    if pad > 0 {
        spans.push(Span::styled(
            " ".repeat(pad),
            Style::default().bg(theme.panel),
        ));
    }

    Line::from(spans)
}

const MAX_INPUT_LINES: usize = 8;

/// Width of the prompt prefix (prompt glyph plus a space); continuation rows are indented by it.
const PROMPT_WIDTH: usize = 2;

/// Splits the input into visual rows that fit `width`, reserving one column for the cursor.
fn wrap_input(input: &str, width: u16) -> Vec<String> {
    let avail = (width as usize).saturating_sub(PROMPT_WIDTH + 1).max(1);
    let mut rows = Vec::new();
    for line in input.split('\n') {
        let mut row = String::new();
        let mut used = 0;
        for ch in line.chars() {
            let w = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
            if used + w > avail && !row.is_empty() {
                rows.push(std::mem::take(&mut row));
                used = 0;
            }
            row.push(ch);
            used += w;
        }
        rows.push(row);
    }
    rows
}

fn input_height(app: &App, width: u16) -> u16 {
    wrap_input(&app.input, width)
        .len()
        .clamp(1, MAX_INPUT_LINES) as u16
}

fn input_lines(
    app: &App,
    theme: Theme,
    placeholder: &'static str,
    width: u16,
) -> Vec<Line<'static>> {
    let cursor = if app.cursor_visible() { "▌" } else { " " };
    let claude = app.provider == ProviderId::Claude;
    let prompt = || {
        let style = if claude {
            Style::default().fg(theme.muted)
        } else {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        };
        Span::styled(format!("{} ", theme.prompt), style)
    };

    if app.input.is_empty() {
        let hint = if app.attachments.is_empty() {
            placeholder.to_string()
        } else {
            "add a message or press Enter to send".to_string()
        };
        return vec![Line::from(vec![
            prompt(),
            Span::styled(format!("{cursor} "), Style::default().fg(theme.accent)),
            Span::styled(
                hint,
                Style::default()
                    .fg(theme.muted)
                    .add_modifier(Modifier::ITALIC),
            ),
        ])];
    }

    let all = wrap_input(&app.input, width);
    // Show the tail when the input is taller than the box.
    let skip = all.len().saturating_sub(MAX_INPUT_LINES);
    let last = all.len() - 1;
    let indent = " ".repeat(PROMPT_WIDTH);

    all.into_iter()
        .enumerate()
        .skip(skip)
        .map(|(index, text)| {
            let mut spans = vec![if index == 0 {
                prompt()
            } else {
                Span::raw(indent.clone())
            }];
            spans.push(Span::raw(text));
            if index == last {
                spans.push(Span::styled(cursor, Style::default().fg(theme.accent)));
            }
            Line::from(spans)
        })
        .collect()
}

fn status_line(app: &App, _theme: Theme) -> Line<'static> {
    let path = std::env::current_dir()
        .map(|dir| dir.display().to_string())
        .unwrap_or_else(|_| app.path.clone());
    let bold = |color| Style::default().fg(color).add_modifier(Modifier::BOLD);
    let separator = || Span::styled(" | ", Style::default());

    let mut spans = vec![
        Span::styled(path, bold(Color::LightCyan)),
        separator(),
        Span::styled(model_short(app), bold(Color::LightYellow)),
        separator(),
        Span::styled(format!("effort: {}", app.effort), bold(Color::LightMagenta)),
    ];

    if let Some(context_used) = app.context_used_pct {
        spans.push(separator());
        spans.push(Span::styled(
            format!("ctx: {context_used:.0}% used"),
            bold(Color::LightGreen),
        ));
    }

    let mut rate = String::new();
    if let Some(used) = app.five_hour_used_pct {
        let remaining = (100.0 - used).max(0.0);
        rate.push_str(&format!("5h: {remaining:.0}% left"));

        if let Some(reset) = app.five_hour_resets_at {
            let seconds = reset.saturating_sub(now_secs());
            rate.push_str(&format!(
                " (resets in {}h{}m)",
                seconds / 3600,
                (seconds % 3600) / 60
            ));
        }
    }

    if let Some(used) = app.seven_day_used_pct {
        if !rate.is_empty() {
            rate.push_str(", ");
        }
        rate.push_str(&format!("7d: {:.0}% left", (100.0 - used).max(0.0)));
    }

    if !rate.is_empty() {
        spans.push(separator());
        spans.push(Span::styled(rate, bold(Color::LightBlue)));
    }

    Line::from(spans)
}

fn draw_tool_prompt(frame: &mut Frame, app: &App, call: &ToolCall, theme: Theme) {
    let area = frame.area();
    let height = 12.min(area.height);
    let sheet = Rect::new(
        area.x,
        area.y + area.height.saturating_sub(height),
        area.width,
        height,
    );
    frame.render_widget(Clear, sheet);
    frame.render_widget(Block::default().style(Style::default().bg(theme.bg)), sheet);

    let rule = "─".repeat(sheet.width as usize);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            rule,
            Style::default().fg(theme.border),
        ))),
        Rect::new(sheet.x, sheet.y, sheet.width, 1),
    );

    let inner = Rect::new(
        sheet.x + 2,
        sheet.y + 1,
        sheet.width.saturating_sub(4),
        sheet.height.saturating_sub(2),
    );

    let mut lines = vec![
        Line::from(Span::styled(
            "Permission required",
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!("{} mode wants to use a tool", app.mode()),
            Style::default().fg(theme.muted),
        )),
        Line::from(""),
        Line::from(Span::styled(
            call.summary(),
            Style::default().fg(theme.accent).add_modifier(Modifier::BOLD),
        )),
    ];

    if let ToolCall::WriteFile { content, .. } = call {
        for text_line in content.lines().take(4) {
            lines.push(Line::from(Span::styled(
                format!("  │ {text_line}"),
                Style::default().fg(theme.muted),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("y", Style::default().fg(theme.ok)),
        Span::styled(" / ", Style::default().fg(theme.border)),
        Span::styled("Enter", Style::default().fg(theme.ok)),
        Span::styled(" approve", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("n", Style::default().fg(theme.warn)),
        Span::styled(" / ", Style::default().fg(theme.border)),
        Span::styled("Esc", Style::default().fg(theme.warn)),
        Span::styled(" deny", Style::default().fg(theme.muted)),
    ]));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_theme_picker(frame: &mut Frame, app: &App, picker: &ThemePicker, theme: Theme) {
    let area = frame.area();
    let height = (area.height as u32 * 60 / 100)
        .max(20)
        .min(area.height as u32) as u16;
    let sheet = Rect::new(
        area.x,
        area.y + area.height.saturating_sub(height),
        area.width,
        height,
    );
    frame.render_widget(Clear, sheet);
    frame.render_widget(Block::default().style(Style::default().bg(theme.bg)), sheet);

    let rule = "─".repeat(sheet.width as usize);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            rule,
            Style::default().fg(theme.border),
        ))),
        Rect::new(sheet.x, sheet.y, sheet.width, 1),
    );

    let inner = Rect::new(
        sheet.x + 2,
        sheet.y + 1,
        sheet.width.saturating_sub(4),
        sheet.height.saturating_sub(2),
    );

    let mut lines = vec![
        Line::from(Span::styled(
            "Theme",
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "Choose the text style that looks best with your terminal",
            Style::default().fg(theme.muted),
        )),
        Line::from(""),
    ];

    for (index, (_, name)) in theme::CLAUDE_THEMES.iter().enumerate() {
        let selected = index == picker.selected;
        let current = index == app.theme_choice;
        let cursor = if selected { "› " } else { "  " };
        let check = if current { "✓ " } else { "  " };
        let name_style = if selected {
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        };

        lines.push(Line::from(vec![
            Span::styled(cursor, Style::default().fg(theme.accent)),
            Span::styled(check, Style::default().fg(theme.ok)),
            Span::styled((*name).to_string(), name_style),
        ]));
    }

    lines.push(Line::from(""));
    lines.push(diff_line("1", "function greet() {", None, theme, inner.width));
    lines.push(diff_line(
        "2",
        "  console.log(\"Hello, World!\");",
        Some(false),
        theme,
        inner.width,
    ));
    lines.push(diff_line(
        "2",
        "  console.log(\"Hello, Claude!\");",
        Some(true),
        theme,
        inner.width,
    ));
    lines.push(diff_line("3", "}", None, theme, inner.width));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Syntax theme: Monokai Extended (ctrl+t to disable)",
        Style::default().fg(theme.muted),
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("↑/↓", Style::default().fg(theme.fg)),
        Span::styled(" to navigate", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("Enter", Style::default().fg(theme.accent)),
        Span::styled(" to select", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("Esc", Style::default().fg(theme.accent)),
        Span::styled(" to cancel", Style::default().fg(theme.muted)),
    ]));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn diff_line(
    num: &str,
    text: &str,
    kind: Option<bool>,
    theme: Theme,
    width: u16,
) -> Line<'static> {
    let (bg, marker) = match kind {
        Some(false) => (Color::Rgb(90, 30, 30), "-"),
        Some(true) => (Color::Rgb(26, 74, 40), "+"),
        None => (theme.bg, " "),
    };

    let prefix = format!("{num} {marker} ");
    let used = prefix.chars().count() + text.chars().count();
    let pad = (width as usize).saturating_sub(used);

    let mut spans = vec![
        Span::styled(prefix, Style::default().fg(theme.muted).bg(bg)),
        Span::styled(text.to_string(), Style::default().fg(theme.fg).bg(bg)),
    ];
    if pad > 0 {
        spans.push(Span::styled(" ".repeat(pad), Style::default().bg(bg)));
    }

    Line::from(spans)
}

fn draw_picker(frame: &mut Frame, app: &App, picker: &Picker, theme: Theme) {
    match app.provider {
        ProviderId::Claude => draw_claude_picker(frame, app, picker, theme),
        ProviderId::OpencodeGo => draw_opencode_picker(frame, app, picker, theme),
        ProviderId::Antigravity => draw_antigravity_picker(frame, app, picker, theme),
    }
}

fn draw_claude_picker(frame: &mut Frame, app: &App, picker: &Picker, theme: Theme) {
    let area = frame.area();
    let height = (area.height as u32 * 55 / 100)
        .max(12)
        .min(area.height as u32) as u16;
    let sheet = Rect::new(
        area.x,
        area.y + area.height.saturating_sub(height),
        area.width,
        height,
    );
    frame.render_widget(Clear, sheet);

    let rule = "─".repeat(sheet.width as usize);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            rule,
            Style::default().fg(theme.border),
        ))),
        Rect::new(sheet.x, sheet.y, sheet.width, 1),
    );

    let inner = Rect::new(
        sheet.x + 2,
        sheet.y + 1,
        sheet.width.saturating_sub(4),
        sheet.height.saturating_sub(2),
    );

    let models: Vec<_> = catalog::models_for(app.provider).collect();
    let mut lines = vec![
        Line::from(Span::styled(
            "Select model",
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "Your pick is the default for new sessions. For other models, use --model.",
            Style::default().fg(theme.muted),
        )),
        Line::from(""),
    ];

    for (index, model) in models.iter().enumerate() {
        let selected = index == picker.selected;
        let current = model.id == app.model;
        let prefix = if selected { "> " } else { "  " };
        let name_style = if selected {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        };

        let mut spans = vec![
            Span::styled(prefix, Style::default().fg(theme.accent)),
            Span::styled(format!("{}. ", index + 1), Style::default().fg(theme.muted)),
            Span::styled(format!("{:<18}", model.short), name_style),
            Span::styled(model.blurb, Style::default().fg(theme.muted)),
        ];

        if current {
            spans.push(Span::styled("  ✓", Style::default().fg(theme.ok)));
        }

        lines.push(Line::from(spans));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("● ", Style::default().fg(theme.effort)),
        Span::styled(
            format!("{} effort", capitalize(app.effort)),
            Style::default().fg(theme.effort),
        ),
        Span::styled("  ←/→ to adjust", Style::default().fg(theme.muted)),
    ]));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("↑/↓ navigate", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("s", Style::default().fg(theme.accent)),
        Span::styled(" session only", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("Enter", Style::default().fg(theme.accent)),
        Span::styled(" save", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("Esc", Style::default().fg(theme.accent)),
        Span::styled(" cancel", Style::default().fg(theme.muted)),
    ]));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_opencode_picker(frame: &mut Frame, app: &App, picker: &Picker, theme: Theme) {
    let area = centered_rect(76, 70, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(" OpenCode Go · Select model ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.panel));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .split(inner);

    let search = Line::from(vec![
        Span::styled("Search: ", Style::default().fg(theme.muted)),
        Span::styled(picker.query.clone(), Style::default().fg(theme.fg)),
        Span::styled("▌", Style::default().fg(theme.accent)),
        Span::styled(
            if picker.query.is_empty() {
                "  type to filter"
            } else {
                ""
            },
            Style::default().fg(theme.muted),
        ),
    ]);
    frame.render_widget(Paragraph::new(search), chunks[0]);

    let models = catalog::search_models(app.provider, &picker.query);
    let items: Vec<ListItem> = models
        .iter()
        .map(|model| {
            let current = model.id == app.model;
            let mut spans = vec![
                Span::styled(
                    format!("{:<26}", model.short),
                    Style::default().fg(theme.fg),
                ),
                Span::styled(model.blurb, Style::default().fg(theme.muted)),
            ];
            if current {
                spans.push(Span::styled("  ✓", Style::default().fg(theme.ok)));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let list = List::new(items)
        .highlight_style(
            Style::default()
                .bg(theme.accent)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    let mut state = ListState::default();
    if !models.is_empty() {
        state.select(Some(picker.selected.min(models.len() - 1)));
    }
    frame.render_stateful_widget(list, chunks[1], &mut state);

    let hint = Line::from(vec![
        Span::styled("↑↓ navigate", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("Enter", Style::default().fg(theme.accent)),
        Span::styled(" save", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("s", Style::default().fg(theme.accent)),
        Span::styled(" session", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("Esc", Style::default().fg(theme.accent)),
        Span::styled(" cancel", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("ctrl+o", Style::default().fg(theme.accent)),
        Span::styled(" provider", Style::default().fg(theme.muted)),
    ]);
    frame.render_widget(Paragraph::new(hint), chunks[2]);
}

fn draw_antigravity_picker(frame: &mut Frame, app: &App, picker: &Picker, theme: Theme) {
    let area = frame.area();
    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(theme.bg)), area);

    let inner = Rect::new(
        area.x + 2,
        area.y + 1,
        area.width.saturating_sub(4),
        area.height.saturating_sub(2),
    );

    let mut lines = vec![
        Line::from(Span::styled(">", Style::default().fg(theme.accent))),
        Line::from(Span::styled(
            "─".repeat(inner.width as usize),
            Style::default().fg(theme.border),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Switch Model",
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(vec![
            Span::styled("Search: ", Style::default().fg(theme.muted)),
            Span::styled(picker.query.clone(), Style::default().fg(theme.fg)),
            Span::styled("▌", Style::default().fg(theme.accent)),
        ]),
        Line::from(Span::styled(
            "─".repeat(30.min(inner.width as usize)),
            Style::default().fg(theme.border),
        )),
        Line::from(""),
    ];

    let models = catalog::search_models(app.provider, &picker.query);
    for (index, model) in models.iter().enumerate() {
        let selected = index == picker.selected;
        let current = model.id == app.model;
        let prefix = if selected { "> " } else { "  " };
        let style = if selected {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else if current {
            Style::default().fg(theme.accent2)
        } else {
            Style::default().fg(theme.fg)
        };

        let mut spans = vec![
            Span::styled(prefix, Style::default().fg(theme.accent)),
            Span::styled(model.short, style),
        ];
        if current {
            spans.push(Span::styled(
                "  (current)",
                Style::default().fg(theme.accent2),
            ));
        }
        lines.push(Line::from(spans));
    }

    let effort_index = EFFORTS
        .iter()
        .position(|effort| *effort == app.effort)
        .unwrap_or(1);

    lines.push(Line::from(""));
    let mut slider = vec![Span::styled("Effort ◀ ", Style::default().fg(theme.muted))];
    for (index, _) in EFFORTS.iter().enumerate() {
        let dot = if index <= effort_index { "●" } else { "○" };
        let style = if index == effort_index {
            Style::default()
                .fg(theme.effort)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.muted)
        };
        slider.push(Span::styled(dot, style));
        if index + 1 < EFFORTS.len() {
            slider.push(Span::styled("────", Style::default().fg(theme.border)));
        }
    }
    slider.push(Span::styled(" ▶", Style::default().fg(theme.muted)));
    lines.push(Line::from(slider));

    let mut labels = vec![Span::raw("       ")];
    for (index, effort) in EFFORTS.iter().enumerate() {
        let style = if index == effort_index {
            Style::default()
                .fg(theme.effort)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.muted)
        };
        labels.push(Span::styled(format!("{effort:<8}"), style));
    }
    lines.push(Line::from(labels));
    lines.push(Line::from(Span::styled(
        effort_description(app.effort),
        Style::default().fg(theme.muted),
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("Keyboard: ", Style::default().fg(theme.muted)),
        Span::styled("↑/↓", Style::default().fg(theme.accent)),
        Span::styled(" Navigate  ", Style::default().fg(theme.muted)),
        Span::styled("←/→", Style::default().fg(theme.accent)),
        Span::styled(" Effort  ", Style::default().fg(theme.muted)),
        Span::styled("enter", Style::default().fg(theme.accent)),
        Span::styled(" Select  ", Style::default().fg(theme.muted)),
        Span::styled("esc", Style::default().fg(theme.accent)),
        Span::styled(" Go Back", Style::default().fg(theme.muted)),
    ]));

    frame.render_widget(Paragraph::new(lines), inner);
}

fn draw_command_palette(frame: &mut Frame, app: &App, commands: &CommandPalette, theme: Theme) {
    let area = centered_rect(62, 45, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(" Commands ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.panel));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).split(inner);

    let items: Vec<ListItem> = COMMANDS
        .iter()
        .map(|(name, description)| {
            ListItem::new(Line::from(vec![
                Span::styled(format!("{name:<16}"), Style::default().fg(theme.fg)),
                Span::styled(*description, Style::default().fg(theme.muted)),
            ]))
        })
        .collect();

    let list = List::new(items)
        .highlight_style(
            Style::default()
                .bg(theme.accent)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    let mut state = ListState::default();
    state.select(Some(commands.selected.min(COMMANDS.len() - 1)));
    frame.render_stateful_widget(list, chunks[0], &mut state);

    let status = app.auth_status[app.provider.index()];
    let status_color = if status.is_ready() {
        theme.ok
    } else {
        theme.warn
    };

    let hint = Line::from(vec![
        Span::styled("↑↓ navigate", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("Enter", Style::default().fg(theme.accent)),
        Span::styled(" run", Style::default().fg(theme.muted)),
        Span::styled(" · ", Style::default().fg(theme.border)),
        Span::styled("Esc", Style::default().fg(theme.accent)),
        Span::styled(" close", Style::default().fg(theme.muted)),
        Span::styled(
            format!("   {} / {}", app.provider.slug(), app.model),
            Style::default().fg(theme.muted),
        ),
        Span::styled(
            format!("  auth: {}", status.label()),
            Style::default().fg(status_color),
        ),
    ]);
    frame.render_widget(Paragraph::new(hint), chunks[1]);
}

pub fn model_short(app: &App) -> String {
    catalog::find_model(app.provider, app.model)
        .map(|model| model.short.to_string())
        .unwrap_or_else(|| app.model.to_string())
}

fn mode_text(app: &App) -> String {
    match (app.provider, app.mode()) {
        (ProviderId::Claude, "auto") => "auto mode on".to_string(),
        (ProviderId::Claude, "manual") => "manual mode on".to_string(),
        (ProviderId::Claude, "acceptEdits") => "accept edits on".to_string(),
        (ProviderId::Claude, "plan") => "plan mode on".to_string(),
        (_, mode) => format!("{mode} mode"),
    }
}

fn mode_glyph(mode: &str) -> &'static str {
    match mode {
        "plan" | "manual" => "⏸",
        _ => "⏵⏵",
    }
}

fn mode_color(provider: ProviderId, mode: &str) -> Color {
    match (provider, mode) {
        (ProviderId::Claude, "auto") => Color::Rgb(255, 193, 7),
        (ProviderId::Claude, "manual") => Color::Rgb(153, 153, 153),
        (ProviderId::Claude, "acceptEdits") => Color::Rgb(175, 135, 255),
        (ProviderId::Claude, "plan") => Color::Rgb(72, 150, 140),
        (ProviderId::OpencodeGo, "build") => Color::LightCyan,
        (ProviderId::OpencodeGo, "ask") => Color::LightYellow,
        (ProviderId::OpencodeGo, "plan") => Color::LightBlue,
        (ProviderId::Antigravity, "agent") => Color::LightGreen,
        (ProviderId::Antigravity, "ask") => Color::LightYellow,
        (ProviderId::Antigravity, "plan") => Color::LightBlue,
        _ => Color::Reset,
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

/// The OpenCode footer's usage segment: context tokens, share of the window
/// and money spent this session, e.g. `1.2K (12%) · $0.0031`.
fn usage_summary(app: &App) -> Option<String> {
    let mut parts = Vec::new();

    if let Some(tokens) = app.context_tokens {
        let mut usage = format_number(tokens);
        if let Some(pct) = app.context_used_pct {
            usage.push_str(&format!(" ({pct:.0}%)"));
        }
        parts.push(usage);
    } else if let Some(pct) = app.context_used_pct {
        parts.push(format!("{pct:.0}%"));
    }

    if app.session_cost_usd > 0.0 {
        parts.push(format_money(app.session_cost_usd));
    }

    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// Compact token counts, matching OpenCode's `Locale.number`.
fn format_number(value: u64) -> String {
    if value >= 999_950 {
        format!("{:.1}M", value as f64 / 1_000_000.0)
    } else if value >= 1_000 {
        format!("{:.1}K", value as f64 / 1_000.0)
    } else {
        value.to_string()
    }
}

/// Sub-cent costs need more decimals, so widen the precision as they shrink.
fn format_money(value: f64) -> String {
    if value < 0.0001 {
        format!("${value:.6}")
    } else if value < 0.01 {
        format!("${value:.4}")
    } else if value < 1.0 {
        format!("${value:.3}")
    } else {
        format!("${value:.2}")
    }
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn effort_description(effort: &str) -> &'static str {
    match effort {
        "low" => "Fastest responses with minimal reasoning",
        "medium" => "Balanced speed and reasoning quality for most tasks",
        "high" => "More reasoning for harder tasks",
        "xhigh" => "Maximum reasoning for the hardest tasks",
        _ => "Balanced speed and reasoning quality for most tasks",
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

fn draw_slash_popup(frame: &mut Frame, app: &App, theme: Theme) {
    if app.pending_tool.is_some()
        || app.question.is_some()
        || app.picker.is_some()
        || app.commands.is_some()
        || app.theme_picker.is_some()
    {
        return;
    }
    let matches = app.slash_matches();
    if matches.is_empty() {
        return;
    }

    let screen = frame.area();
    let height = (matches.len().min(8) as u16 + 2).min(app.input_area.y.max(3));
    let width = screen.width.min(72);
    let area = Rect::new(
        app.input_area.x,
        app.input_area.y.saturating_sub(height),
        width.min(screen.width.saturating_sub(app.input_area.x)),
        height,
    );
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.panel));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let selected = app.slash_selected.min(matches.len() - 1);
    let items: Vec<ListItem> = matches
        .iter()
        .enumerate()
        .map(|(index, command)| {
            let (name_color, desc_color) = if index == selected {
                (theme.accent, theme.accent)
            } else {
                (theme.fg, theme.muted)
            };
            let label = match command.arg {
                Some(arg) => format!("{} {arg}", command.name),
                None => command.name.to_string(),
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!("{label:<22}"), Style::default().fg(name_color)),
                Span::styled(command.description, Style::default().fg(desc_color)),
            ]))
        })
        .collect();

    let list = List::new(items)
        .highlight_style(
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    let mut state = ListState::default();
    state.select(Some(selected));
    frame.render_stateful_widget(list, inner, &mut state);
}

#[cfg(test)]
mod footer_tests {
    use super::*;

    #[test]
    fn usage_segment_matches_opencode_format() {
        assert_eq!(format_number(48), "48");
        assert_eq!(format_number(1_200), "1.2K");
        assert_eq!(format_number(1_000_000), "1.0M");
        assert_eq!(format_number(999_950), "1.0M");
        assert_eq!(format_money(0.0000144), "$0.000014");
        assert_eq!(format_money(0.0031), "$0.0031");
        assert_eq!(format_money(0.25), "$0.250");
        assert_eq!(format_money(1.5), "$1.50");
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;
    use crate::app::{ChatMessage, QueuedPrompt};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn screen(app: &mut App) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(40, 20)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..20)
            .map(|y| (0..40).map(|x| buffer[(x, y)].symbol()).collect())
            .collect()
    }

    #[test]
    fn newest_prompt_and_queue_are_visible_in_every_layout() {
        for provider in ProviderId::ALL {
            let mut app = App::new();
            app.screen = Screen::Chat;
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            app.messages = vec![
                ChatMessage {
                    role: Role::System,
                    text: "long wrapping text ".repeat(60),
                    images: Vec::new(),
                    reasoning: String::new(),
                    calls: Vec::new(),
                    native: false,
                    finish_reason: None,
                    at: None,
                    by: None,
                },
                ChatMessage {
                    role: Role::User,
                    text: "newest prompt".into(),
                    images: Vec::new(),
                    reasoning: String::new(),
                    calls: Vec::new(),
                    native: false,
                    finish_reason: None,
                    at: None,
                    by: None,
                },
            ];
            app.queue.push_back(QueuedPrompt {
                text: "second\nthing".into(),
                images: Vec::new(),
                at: "2026-12-10 09:35:12 -03:00".into(),
            });

            let rows = screen(&mut app);
            let find = |needle: &str| rows.iter().position(|row| row.contains(needle));
            let prompt = find("newest prompt").expect("prompt visible");
            let queued = find("queued second thing").expect("queue visible");
            assert!(queued > prompt + 1, "{rows:#?}");
        }
    }

    #[test]
    fn claude_layout_groups_tool_calls_like_claude_code() {
        let message = |role, text: String| ChatMessage {
            role,
            text,
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: None,
            by: None,
        };
        let bash = |command: &str| {
            crate::tools::canonical_block("bash", &serde_json::json!({"command": command}))
        };
        let edit = crate::tools::canonical_block(
            "edit_file",
            &serde_json::json!({"path": "a.rs", "old_string": "x\ny", "new_string": "x\nz"}),
        );
        let mut app = App::new();
        app.screen = Screen::Chat;
        app.provider = ProviderId::Claude;
        app.model = catalog::default_model(ProviderId::Claude).id;
        app.messages = vec![
            message(Role::Assistant, format!("Looking.\n{}\n{}", bash("ls"), bash("nope"))),
            message(Role::Tool, "exit 0\na".into()),
            message(Role::Tool, "exit 127\nnot found".into()),
            // No prose in between, so this one joins the group above.
            message(Role::Assistant, bash("pwd")),
            message(Role::Tool, "exit 0\n/".into()),
            message(Role::Assistant, edit),
            message(Role::Tool, "Replaced 1 occurrence(s) in a.rs.".into()),
            message(Role::Assistant, bash("cargo test")),
        ];
        app.running_tool = Some(crate::tools::ToolCall::Bash { command: "cargo test".into() });

        let (lines, _) = claude_view::transcript_lines(&app, theme::claude_theme(1), 40);
        let text: Vec<String> = lines
            .iter()
            .map(|line| line.to_string().trim_end().to_string())
            .collect();
        let start = text.iter().position(|line| line == "● Looking.").unwrap();
        assert_eq!(
            text[start..],
            [
                "● Looking.",
                "",
                "  Ran 3 shell commands · 1 failed",
                "",
                "● Update(a.rs)",
                "  ⎿  Added 1 line, removed 1 line",
                "       x",
                "     - y",
                "     + z",
                "",
                "● Running 1 shell command…",
                "  ⎿  $ cargo test",
                "",
            ]
        );

        let rows = screen(&mut app);
        assert!(rows.iter().any(|row| row.contains("tokens)")), "{rows:#?}");
    }

    #[test]
    fn staged_and_sent_image_badges_are_visible_in_every_layout() {
        let img = crate::images::load_from_path(std::path::Path::new("assets/logo-pixel.png"), 1)
            .unwrap();
        for provider in ProviderId::ALL {
            let mut app = App::new();
            app.screen = Screen::Chat;
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            app.messages = vec![ChatMessage {
                role: Role::User,
                text: "look at this".into(),
                images: vec![img.clone()],
                reasoning: String::new(),
                calls: Vec::new(),
                native: false,
                finish_reason: None,
                at: None,
                by: None,
            }];
            let mut draft = img.clone();
            draft.id = 2;
            app.attachments = vec![draft];

            let rows = screen(&mut app);
            assert!(
                rows.iter().any(|row| row.contains("[Image #1")),
                "sent image badge missing for {provider:?}: {rows:#?}"
            );
            assert!(
                rows.iter().any(|row| row.contains("[Image #2")),
                "staged image badge missing for {provider:?}: {rows:#?}"
            );
        }
    }
}
