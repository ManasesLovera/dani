use unicode_width::UnicodeWidthStr;
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Padding, Paragraph, Wrap,
};

use crate::app::{
    App, CommandPalette, Picker, Role, SLASH_COMMANDS, Settings, SettingsFocus,
    SettingsSection, SlashCommand, TaskControl, TaskModelPicker, ThemePicker,
};
use crate::catalog::{self, ProviderId};
use crate::claude_view;
use crate::compact::CompactPopup;
use crate::input_box::Input;
use crate::logo;
use crate::markdown::{self, LinkRegion};
use crate::question_view;
use crate::sidebar;
use crate::selection::{self, Region};
use crate::theme::{self, Theme};
use crate::tools::ToolCall;
use crate::usage;

/// Placeholders for glyphs that change with the spinner tick. They share the
/// display width of the real glyph so cached line wrapping stays valid.
pub(crate) const SPINNER_MARKER: &str = "\u{e0b0}";
pub(crate) const BLINK_MARKER: &str = "\u{e0b1}";
/// Most rows the slash command list takes.
const SLASH_ROWS: u16 = 8;
/// Columns before a command name in the slash list, which hold the marker.
const SLASH_INDENT: usize = 4;
const EFFORTS: [&str; 4] = ["low", "medium", "high", "xhigh"];

pub fn draw(frame: &mut Frame, app: &mut App) {
    let theme = theme::active(app.style(), app.active_theme_choice());
    frame.render_widget(
        Block::default().style(Style::default().bg(theme.bg)),
        frame.area(),
    );

    app.screen_area = frame.area();
    app.overlay.set(Rect::default());
    app.mic_area = Rect::default();
    app.jump_area.set(Rect::default());
    if let Some(settings) = &app.settings {
        settings.save_area.set(Rect::default());
        for area in &settings.section_areas {
            area.set(Rect::default());
        }
    }

    if app.open_question().is_some() {
        // The question takes the place of the input, as in each harness.
        question_view::draw(frame, app, theme);
    } else {
        match app.style() {
            ProviderId::Claude => draw_claude_chat(frame, app, theme),
            ProviderId::OpencodeGo => draw_opencode_chat(frame, app, theme),
            ProviderId::Antigravity => draw_antigravity_chat(frame, app, theme),
        }
    }

    draw_slash_popup(frame, app, theme);

    if let Some((chat, who)) = app.approval()
        && let Some(call) = &chat.pending_tool
    {
        if app.style() == ProviderId::Claude {
            claude_view::draw_tool_prompt(frame, app, call, chat.deny_selected, who, theme);
        } else {
            draw_tool_prompt(frame, app, call, who, theme);
        }
    } else if let Some(settings) = &app.settings
        && app.open_question().is_none()
    {
        draw_settings(frame, app, settings, theme);
    } else if let Some(sessions) = &app.sessions {
        crate::session_picker::draw(frame, app, sessions, theme);
    } else if let Some(popup) = &app.compact
        && app.open_question().is_none()
    {
        draw_compact(frame, app, popup, theme);
    } else if let Some(popup) = &app.usage {
        usage::draw(frame, app, popup, theme);
    } else if let Some(theme_picker) = &app.theme_picker {
        draw_theme_picker(frame, app, theme_picker, theme);
    } else if let Some(picker) = &app.picker {
        draw_picker(frame, app, picker, theme);
    } else if let Some(commands) = &app.commands {
        draw_command_palette(frame, app, commands, theme);
    }

    draw_screen_selection(frame, app, theme);
    draw_copy_notice(frame, app, theme);
}

/// A selection anywhere but in the transcript.
fn draw_screen_selection(frame: &mut Frame, app: &mut App, theme: Theme) {
    let Some(mut held) = app.selection.take() else {
        return;
    };
    let Region::Screen(area) = held.region else {
        app.selection = Some(held);
        return;
    };
    if held.visible() {
        let input = (area == app.input_area && !app.input.is_empty()).then(|| {
            let (content, _) = input_content(app);
            (content, prompt_width(app) as u16)
        });
        let text = selection::draw_screen(frame.buffer_mut(), &mut held, area, input, theme.selection);
        match text {
            Some(text) if !text.is_empty() => {
                if std::mem::take(&mut held.copy) {
                    app.copied = Some(text);
                }
            }
            // Nothing there yet; the drag may still reach some text.
            Some(_) if held.dragging => {}
            _ => return,
        }
    }
    app.selection = Some(held);
}

/// OpenCode shows a toast in the corner, Claude Code a line above the input.
/// Antigravity has no notice of its own and gets the line too.
fn draw_copy_notice(frame: &mut Frame, app: &App, theme: Theme) {
    let Some(notice) = app.active_copy_notice() else {
        return;
    };
    let screen = frame.area();
    if app.style() == ProviderId::OpencodeGo {
        let info = Color::Rgb(86, 182, 194);
        let width = (notice.chars().count() as u16 + 6).min(screen.width);
        let x = screen.right().saturating_sub(width + 2).max(screen.x);
        let area = Rect::new(x, screen.y + 2, width, 3).intersection(screen);
        let block = Block::default()
            .borders(Borders::LEFT | Borders::RIGHT)
            .border_type(BorderType::Thick)
            .border_style(Style::default().fg(info))
            .style(Style::default().bg(theme.panel));
        let text = Line::from(Span::styled(format!("  {notice}"), Style::default().fg(theme.fg)));
        frame.render_widget(Clear, area);
        frame.render_widget(Paragraph::new(vec![Line::from(""), text]).block(block), area);
        return;
    }

    let overlay = app.overlay.get();
    let mut y = app.notice_row;
    if (overlay.y..overlay.bottom()).contains(&y) {
        y = overlay.y.saturating_sub(1);
    }
    let notice = clip(notice, screen.width.saturating_sub(4) as usize);
    let width = notice.chars().count() as u16;
    let x = screen.right().saturating_sub(width + 2).max(screen.x);
    let area = Rect::new(x, y, width, 1).intersection(screen);
    let color = if app.style() == ProviderId::Claude { theme.accent2 } else { theme.muted };
    frame.render_widget(Clear, area);
    frame.render_widget(
        Paragraph::new(Span::styled(notice, Style::default().fg(color).bg(theme.bg))),
        area,
    );
}

fn draw_claude_chat(frame: &mut Frame, app: &mut App, theme: Theme) {
    let width = frame.area().width;
    let chat_width = sidebar::chat_width(app, width);
    let spinner = claude_view::spinner_lines(app, theme);
    let queued = queue_lines(app, theme, chat_width);
    let mic_inset = if mic_width(app, width) > 0 { MIC_WIDTH } else { 0 };
    let attached = attachment_lines(app, theme, width.saturating_sub(mic_inset));
    let [transcript, gap, spinner_rows, queue, top_rule, attach_row, input_row, rule, status, mode_row] =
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

    let rows = Rect { height: top_rule.y - transcript.y, ..transcript };
    let [transcript, spinner_rows, queue] =
        [transcript, spinner_rows, queue].map(|area| Rect { width: chat_width, ..area });
    draw_transcript(frame, app, transcript, theme);
    // The row above the input is blank unless prompts are queued there.
    app.notice_row = if queue.height == 0 { top_rule.y.saturating_sub(1) } else { gap.y };
    frame.render_widget(Paragraph::new(spinner), spinner_rows);
    frame.render_widget(Paragraph::new(queued), queue);
    sidebar::draw(frame, app, rows, theme);
    let attach_area = Rect { width: attach_row.width.saturating_sub(mic_inset), ..attach_row };
    frame.render_widget(Paragraph::new(attached), attach_area);

    for area in [top_rule, rule] {
        frame.render_widget(
            Block::default()
                .borders(Borders::TOP)
                .border_style(Style::default().fg(theme.border)),
            area,
        );
    }

    place_input(app, input_row);
    app.prompt_top = top_rule.y;
    let fresh = !app.messages.iter().any(|message| message.role == Role::User);
    let placeholder = if fresh { "Try \"fix typecheck errors\"" } else { "" };
    draw_input(frame, app, theme, placeholder, app.input_area);

    let muted = Style::default().fg(theme.muted);
    let mut status_spans = vec![Span::raw("  ")];
    status_spans.extend(status_line(app, theme).spans);
    frame.render_widget(Paragraph::new(Line::from(status_spans)), status);

    let mode_color = if app.unified {
        // One palette: each provider's mode takes the colour of its Claude peer.
        let peer = match app.mode() {
            "build" | "agent" => "auto",
            "ask" => "manual",
            mode => mode,
        };
        mode_color(ProviderId::Claude, peer)
    } else {
        mode_color(app.provider, app.mode())
    };
    let shell_mode = app.shell_mode();
    let mut mode_spans = if shell_mode {
        vec![
            Span::styled(
                "  ! shell mode",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" · esc exit shell mode", muted),
        ]
    } else {
        vec![
            Span::styled(
                format!("  {} {}", mode_glyph(app.mode()), mode_text(app)),
                Style::default().fg(mode_color),
            ),
            Span::styled(" (shift+tab to cycle) · ! for shell mode", muted),
        ]
    };
    if app.busy() && !shell_mode {
        mode_spans.push(Span::styled(" · esc to interrupt", muted));
    }
    if let Some(summary) = sidebar::summary(app, width) {
        mode_spans.push(Span::styled(format!(" · {summary}"), muted));
    }
    frame.render_widget(Paragraph::new(Line::from(mode_spans)), mode_row);
}

fn draw_opencode_chat(frame: &mut Frame, app: &mut App, theme: Theme) {
    let chat_width = sidebar::chat_width(app, frame.area().width);
    let queued = queue_lines(app, theme, chat_width);
    let panel_width = frame.area().width.saturating_sub(1);
    let attach_inset = if mic_width(app, panel_width) > 0 { MIC_WIDTH } else { 0 };
    let attached = attachment_lines(app, theme, panel_width.saturating_sub(attach_inset));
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
    let rows = Rect { height: panel.y - transcript.y, ..transcript };
    let [transcript, queue] = [transcript, queue].map(|area| Rect { width: chat_width, ..area });
    let chunks = [transcript, gap, panel, path_row, footer];

    draw_transcript(frame, app, chunks[0], theme);
    frame.render_widget(Paragraph::new(queued), queue);
    sidebar::draw(frame, app, rows, theme);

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
        let attach_area = Rect {
            width: inner_chunks[1].width.saturating_sub(attach_inset),
            ..inner_chunks[1]
        };
        frame.render_widget(Paragraph::new(attached), attach_area);
    }

    place_input(app, inner_chunks[2]);
    app.prompt_top = panel.y;
    draw_input(frame, app, theme, "\"fix typecheck errors\"", app.input_area);

    let shell_mode = app.shell_mode();
    let status_spans = if shell_mode {
        vec![Span::styled(
            "Shell",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )]
    } else {
        let model = model_short(app);
        let mode_color = mode_color(app.provider, app.mode());
        vec![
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
        ]
    };
    frame.render_widget(Paragraph::new(Line::from(status_spans)), inner_chunks[4]);

    if !shell_mode {
        let path = Paragraph::new(Line::from(Span::styled(
            app.path.clone(),
            Style::default().fg(theme.path),
        )))
        .alignment(Alignment::Right);
        frame.render_widget(path, chunks[3]);
    }

    if shell_mode {
        let hint = Paragraph::new(Line::from(Span::styled(
            "esc exit shell mode",
            Style::default().fg(theme.muted),
        )));
        frame.render_widget(hint, chunks[4]);
    } else {
        let bottom = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(chunks[4]);

        let left = Paragraph::new(Line::from(vec![
            Span::styled("....... ", Style::default().fg(theme.accent)),
            Span::styled("esc interrupt", Style::default().fg(theme.muted)),
            Span::styled(
                sidebar::summary(app, frame.area().width)
                    .map(|summary| format!("  {summary}"))
                    .unwrap_or_default(),
                Style::default().fg(theme.muted),
            ),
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
}

fn draw_antigravity_chat(frame: &mut Frame, app: &mut App, theme: Theme) {
    let chat_width = sidebar::chat_width(app, frame.area().width);
    let queued = queue_lines(app, theme, chat_width);
    let mic_inset = if mic_width(app, frame.area().width) > 0 { MIC_WIDTH } else { 0 };
    let attached = attachment_lines(app, theme, frame.area().width.saturating_sub(mic_inset));
    let [transcript, gap, queue, hint_row, attach_row, input_row, rule, status_row, hints_row] =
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

    let rows = Rect { height: hint_row.y - transcript.y, ..transcript };
    let [transcript, queue] = [transcript, queue].map(|area| Rect { width: chat_width, ..area });
    draw_transcript(frame, app, transcript, theme);
    frame.render_widget(Paragraph::new(queued), queue);
    sidebar::draw(frame, app, rows, theme);

    app.notice_row = gap.y;
    let shell_mode = app.shell_mode();
    let hint = if shell_mode {
        Paragraph::new(Line::from(vec![
            Span::styled(
                "! ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("shell mode", Style::default().fg(theme.accent)),
        ]))
        .alignment(Alignment::Right)
    } else {
        Paragraph::new(Line::from(vec![
            Span::styled("◐ ", Style::default().fg(theme.effort)),
            Span::styled(app.effort, Style::default().fg(theme.effort)),
            Span::styled(" · /effort", Style::default().fg(theme.muted)),
        ]))
        .alignment(Alignment::Right)
    };
    let hint_area = if attached.is_empty() && mic_inset > 0 {
        Rect { width: hint_row.width.saturating_sub(mic_inset), ..hint_row }
    } else {
        hint_row
    };
    frame.render_widget(hint, hint_area);

    if !attached.is_empty() {
        let attach_area = Rect {
            width: attach_row.width.saturating_sub(mic_inset),
            ..attach_row
        };
        frame.render_widget(Paragraph::new(attached), attach_area);
    }

    frame.render_widget(
        Block::default()
            .borders(Borders::TOP)
            .border_style(Style::default().fg(theme.border)),
        rule,
    );

    place_input(app, input_row);
    app.prompt_top = if app.mic_area.is_empty() {
        attach_row.y
    } else {
        attach_row.y.min(app.mic_area.y)
    };
    draw_input(frame, app, theme, "\"Ask anything\"", app.input_area);

    frame.render_widget(Paragraph::new(antigravity_status(app, theme)), status_row);

    let hints = if shell_mode {
        Paragraph::new(Line::from(vec![
            Span::styled("esc ", Style::default().fg(theme.accent)),
            Span::styled("exit shell mode", Style::default().fg(theme.muted)),
        ]))
    } else {
        Paragraph::new(Line::from(vec![
            Span::styled("shift+tab ", Style::default().fg(theme.accent)),
            Span::styled("mode  ·  ", Style::default().fg(theme.muted)),
            Span::styled("ctrl+o ", Style::default().fg(theme.accent)),
            Span::styled("provider  ·  ", Style::default().fg(theme.muted)),
            Span::styled("ctrl+p ", Style::default().fg(theme.accent)),
            Span::styled("commands", Style::default().fg(theme.muted)),
            Span::styled(
                sidebar::summary(app, frame.area().width)
                    .map(|summary| format!("  ·  {summary}"))
                    .unwrap_or_default(),
                Style::default().fg(theme.muted),
            ),
        ]))
    };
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

const HEADER_GAP: u16 = 3;
const CLAUDE_HEADER_WIDTH: u16 = 11;

/// Columns the logo mark occupies before the header text on its three rows.
fn header_logo_width(app: &App) -> u16 {
    if app.unified {
        // No logo, only the indent.
        return claude_view::UNIFIED_INDENT.len() as u16;
    }
    match app.provider {
        ProviderId::Claude => CLAUDE_HEADER_WIDTH,
        ProviderId::OpencodeGo | ProviderId::Antigravity => {
            logo::HEADER_MARK_W as u16 + HEADER_GAP
        }
    }
}

/// The OpenCode Go and Antigravity chat headers: their compact mark beside
/// dani's version, model and project path.
fn chat_header(app: &App, theme: Theme) -> Vec<Line<'static>> {
    let mark = match app.provider {
        ProviderId::OpencodeGo => logo::opencode_header_mark(theme.accent),
        ProviderId::Antigravity => logo::antigravity_header_mark(),
        ProviderId::Claude => return Vec::new(),
    };
    let muted = Style::default().fg(theme.muted);
    let info = [
        Line::from(vec![
            Span::styled(
                "dani",
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled(concat!(" v", env!("CARGO_PKG_VERSION")), muted),
        ]),
        Line::from(Span::styled(
            format!("{} · {}", model_short(app), app.provider.label()),
            muted,
        )),
        Line::from(Span::styled(app.path.clone(), muted)),
    ];
    let mut lines = vec![Line::from("")];
    for (mut row, text) in mark.into_iter().zip(info) {
        row.spans.push(Span::raw(" ".repeat(HEADER_GAP as usize)));
        row.spans.extend(text.spans);
        lines.push(row);
    }
    lines.push(Line::from(""));
    lines
}

pub fn provider_lines(app: &App, theme: Theme, width: u16) -> (Vec<Line<'static>>, Vec<LinkRegion>) {
    if app.style() == ProviderId::Claude {
        let (mut lines, links) = claude_view::transcript_lines(app, theme, width);
        let from = lines.len();
        compacting_line(app, theme, &mut lines);
        patch_dynamic_lines(&mut lines[from..], app.spinner(), blink_glyph(app.tick));
        (lines, links)
    } else {
        let (mut lines, links) = provider_lines_marked(app, theme, width);
        patch_dynamic_lines(&mut lines, app.spinner(), blink_glyph(app.tick));
        (lines, links)
    }
}

fn provider_lines_marked(
    app: &App,
    theme: Theme,
    width: u16,
) -> (Vec<Line<'static>>, Vec<LinkRegion>) {
    let (mut lines, links) = if app.style() == ProviderId::Claude {
        claude_view::transcript_lines_marked(app, theme, width)
    } else {
        transcript_lines(app, theme, width)
    };
    compacting_line(app, theme, &mut lines);
    (lines, links)
}

fn compacting_line(app: &App, theme: Theme, lines: &mut Vec<Line<'static>>) {
    let Some(job) = &app.compacting else {
        return;
    };
    lines.push(Line::from(vec![
        Span::styled(SPINNER_MARKER, Style::default().fg(theme.quota)),
        Span::styled(
            format!(
                " Compacting with {} ({})… (esc to cancel)",
                job.model.short,
                job.model.provider.label()
            ),
            Style::default().fg(theme.muted),
        ),
    ]));
}

pub(crate) fn blink_glyph(tick: u64) -> &'static str {
    if tick / 12 % 2 == 0 { "●" } else { " " }
}

pub(crate) fn patch_dynamic_lines(lines: &mut [Line<'static>], spinner: &str, blink: &str) {
    for line in lines {
        for span in &mut line.spans {
            let content = span.content.as_ref();
            if !content.contains(SPINNER_MARKER) && !content.contains(BLINK_MARKER) {
                continue;
            }
            let patched = if content.contains(SPINNER_MARKER) {
                content.replace(SPINNER_MARKER, spinner)
            } else {
                content.to_string()
            };
            let patched = if patched.contains(BLINK_MARKER) {
                patched.replace(BLINK_MARKER, blink)
            } else {
                patched
            };
            span.content = patched.into();
        }
    }
}

/// Wide enough that prose never wraps, to see where the real line breaks are.
const UNWRAPPED: u16 = 8000;

/// Highlights a transcript selection, and reads its text once released.
fn draw_transcript_selection(
    frame: &mut Frame,
    app: &mut App,
    area: Rect,
    lines: Option<&[Line<'static>]>,
    theme: Theme,
    header: Option<selection::Header>,
) {
    let Some(mut held) = app.selection.take() else {
        return;
    };
    if held.region == Region::Transcript {
        // Another width wraps the text into other rows.
        if !held.fits(area.width) {
            return;
        }
        if held.dragging {
            // The text may have moved under the pointer.
            held.focus = app.position(held.region, held.pointer);
        }
        if held.visible() {
            let range = selection::draw_transcript(
                frame.buffer_mut(),
                &mut held,
                area,
                app.transcript_top,
                header,
                theme.selection,
            );
            if let Some(lines) = lines {
                held.copy = false;
                let (wide, _) = provider_lines(app, theme, UNWRAPPED);
                let text = selection::transcript_text(
                    lines,
                    &wide,
                    area.width,
                    header.map(|header| header.width),
                    range,
                );
                if text.trim().is_empty() {
                    return;
                }
                app.copied = Some(text);
            }
        }
    }
    app.selection = Some(held);
}

/// Identity of the inputs the transcript drawing depends on. Spinner and
/// blink glyphs are placeholders patched in place each frame, so ticking alone
/// never invalidates the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptKey {
    provider: ProviderId,
    theme: Theme,
    width: u16,
    fingerprint: u64,
}

#[derive(Clone)]
pub struct CachedLink {
    /// Transcript row where the link's line starts.
    pub row: usize,
    pub start: u16,
    pub end: u16,
    pub url: String,
}

pub struct TranscriptCache {
    pub key: TranscriptKey,
    pub lines: Vec<Line<'static>>,
    /// Wrapped row count of each line.
    pub counts: Vec<usize>,
    /// Transcript row where each line starts.
    pub row_starts: Vec<usize>,
    pub links: Vec<CachedLink>,
    pub rows: usize,
}

fn hash_bytes(hash: &mut u64, bytes: &[u8]) {
    // Whole words at a time: fingerprints walk every line and message on each
    // frame, so a byte loop is the wrong shape.
    let mut words = bytes.chunks_exact(8);
    for word in &mut words {
        *hash ^= u64::from_le_bytes(word.try_into().unwrap());
        *hash = hash.wrapping_mul(0x100000001b3).rotate_left(29);
    }
    for &byte in words.remainder() {
        *hash ^= byte as u64;
        *hash = hash.wrapping_mul(0x100000001b3);
    }
}

fn hash_str(hash: &mut u64, text: &str) {
    hash_bytes(hash, text.as_bytes());
    hash_bytes(hash, &[0xff]);
}

/// Hashes the start of a possibly large string plus its length, hashing the
/// same part the tool summary shows, without allocating that summary.
fn hash_preview(hash: &mut u64, text: &str) {
    hash_bytes(hash, &(text.len() as u64).to_le_bytes());
    hash_bytes(hash, &text.as_bytes()[..text.len().min(64)]);
}

fn hash_opt_str(hash: &mut u64, value: Option<&str>) {
    match value {
        Some(text) => {
            hash_bytes(hash, &[1]);
            hash_str(hash, text);
        }
        None => hash_bytes(hash, &[0]),
    }
}

fn hash_opt_usize(hash: &mut u64, value: Option<usize>) {
    match value {
        Some(number) => {
            hash_bytes(hash, &[1]);
            hash_bytes(hash, &(number as u64).to_le_bytes());
        }
        None => hash_bytes(hash, &[0]),
    }
}

fn hash_tool_call(hash: &mut u64, call: &ToolCall) {
    hash_str(hash, call.name());
    match call {
        ToolCall::Bash { command } => hash_str(hash, command),
        ToolCall::ReadFile { path, offset, limit } => {
            hash_str(hash, path);
            hash_opt_usize(hash, *offset);
            hash_opt_usize(hash, *limit);
        }
        ToolCall::WriteFile { path, content } => {
            hash_str(hash, path);
            hash_bytes(hash, &(content.len() as u64).to_le_bytes());
        }
        ToolCall::EditFile { path, old_string, new_string, replace_all } => {
            hash_str(hash, path);
            hash_preview(hash, old_string);
            hash_preview(hash, new_string);
            hash_bytes(hash, &[*replace_all as u8]);
        }
        ToolCall::SearchWeb { query, num_results } => {
            hash_str(hash, query);
            hash_bytes(hash, &(*num_results as u64).to_le_bytes());
        }
        ToolCall::FetchWeb { url } => hash_str(hash, url),
        ToolCall::Glob { pattern, path } => {
            hash_str(hash, pattern);
            hash_opt_str(hash, path.as_deref());
        }
        ToolCall::Grep { pattern, path, glob, ignore_case } => {
            hash_str(hash, pattern);
            hash_opt_str(hash, path.as_deref());
            hash_opt_str(hash, glob.as_deref());
            hash_bytes(hash, &[*ignore_case as u8]);
        }
        ToolCall::LoadSkill { name, query } => {
            hash_opt_str(hash, name.as_deref());
            hash_opt_str(hash, query.as_deref());
        }
        ToolCall::SecurityScan { path, min_severity, record } => {
            hash_opt_str(hash, path.as_deref());
            hash_opt_str(hash, min_severity.as_deref());
            hash_bytes(hash, &[u8::from(*record)]);
        }
        ToolCall::SecretScan { source, path, range, include_tests, record } => {
            hash_opt_str(hash, source.as_deref());
            hash_opt_str(hash, path.as_deref());
            hash_opt_str(hash, range.as_deref());
            hash_bytes(hash, &[u8::from(*include_tests), u8::from(*record)]);
        }
        ToolCall::AskUser { questions } => {
            hash_bytes(hash, &(questions.len() as u64).to_le_bytes());
            for question in questions {
                hash_str(hash, &question.header);
                hash_str(hash, &question.text);
                hash_bytes(hash, &[question.multi as u8]);
                hash_bytes(hash, &(question.options.len() as u64).to_le_bytes());
                for option in &question.options {
                    hash_str(hash, &option.label);
                    hash_str(hash, &option.description);
                }
            }
        }
        ToolCall::CheckTools { scenario, tools } => {
            hash_opt_str(hash, scenario.as_deref());
            hash_bytes(hash, &(tools.len() as u64).to_le_bytes());
            for tool in tools {
                hash_str(hash, tool);
            }
        }
        ToolCall::SpawnAgent { agent, title, prompt, model } => {
            hash_str(hash, agent);
            hash_str(hash, title);
            hash_bytes(hash, &(prompt.len() as u64).to_le_bytes());
            hash_opt_str(hash, model.as_deref());
        }
        ToolCall::CreateTasks { tasks } => {
            hash_bytes(hash, &(tasks.len() as u64).to_le_bytes());
            for task in tasks {
                hash_str(hash, &task.title);
                hash_bytes(hash, &(task.prompt.len() as u64).to_le_bytes());
                hash_bytes(hash, &(task.steps.len() as u64).to_le_bytes());
                for step in &task.steps {
                    hash_str(hash, step);
                }
                hash_opt_str(hash, task.after.as_deref());
            }
        }
        ToolCall::MessageAgent { task, agent, message, interrupt } => {
            hash_bytes(hash, &(*task as u64).to_le_bytes());
            hash_opt_str(hash, agent.as_deref());
            hash_bytes(hash, &(message.len() as u64).to_le_bytes());
            hash_bytes(hash, &[*interrupt as u8]);
        }
        ToolCall::SetTaskModel { task, agent, model } => {
            hash_bytes(hash, &(*task as u64).to_le_bytes());
            hash_opt_str(hash, agent.as_deref());
            hash_str(hash, model);
        }
        ToolCall::EditTask { task, steps, start } => {
            hash_bytes(hash, &(*task as u64).to_le_bytes());
            hash_bytes(hash, &(steps.len() as u64).to_le_bytes());
            for step in steps {
                hash_str(hash, step);
            }
            hash_opt_str(hash, start.as_deref());
        }
        ToolCall::ListTasks => {}
        ToolCall::StopTask { task } => hash_bytes(hash, &(*task as u64).to_le_bytes()),
        ToolCall::DeleteTask { tasks } => {
            hash_bytes(hash, &(tasks.len() as u64).to_le_bytes());
            for &id in tasks {
                hash_bytes(hash, &(id as u64).to_le_bytes());
            }
        }
        ToolCall::FindingSave {
            id,
            title,
            vuln_class,
            target,
            endpoint,
            parameter,
            severity,
            status,
            description,
            evidence,
            poc,
            details,
        } => {
            hash_str(hash, &format!("{details:?}"));
            hash_opt_str(hash, id.as_deref());
            hash_str(hash, title);
            hash_str(hash, vuln_class);
            hash_str(hash, target);
            hash_opt_str(hash, endpoint.as_deref());
            hash_opt_str(hash, parameter.as_deref());
            hash_opt_str(hash, severity.as_deref());
            hash_opt_str(hash, status.as_deref());
            hash_bytes(hash, &(description.len() as u64).to_le_bytes());
            hash_bytes(hash, &description.as_bytes()[..description.len().min(64)]);
            hash_opt_str(hash, evidence.as_deref());
            hash_opt_str(hash, poc.as_deref());
        }
        ToolCall::FindingList { status, vuln_class, target, limit } => {
            hash_opt_str(hash, status.as_deref());
            hash_opt_str(hash, vuln_class.as_deref());
            hash_opt_str(hash, target.as_deref());
            hash_opt_usize(hash, *limit);
        }
        ToolCall::CoverageMark { target, endpoint, parameter, vuln_class, status, note } => {
            hash_str(hash, target);
            hash_opt_str(hash, endpoint.as_deref());
            hash_opt_str(hash, parameter.as_deref());
            hash_str(hash, vuln_class);
            hash_opt_str(hash, status.as_deref());
            hash_opt_str(hash, note.as_deref());
        }
        ToolCall::CoverageList { target, endpoint, parameter, vuln_class, status, limit } => {
            hash_opt_str(hash, target.as_deref());
            hash_opt_str(hash, endpoint.as_deref());
            hash_opt_str(hash, parameter.as_deref());
            hash_opt_str(hash, vuln_class.as_deref());
            hash_opt_str(hash, status.as_deref());
            hash_opt_usize(hash, *limit);
        }
        ToolCall::EngagementNote { note } => hash_preview(hash, note),
        ToolCall::BudgetStatus => {}
        ToolCall::CoverageClaim { target, endpoint, parameter, vuln_class, owner } => {
            hash_str(hash, target);
            hash_opt_str(hash, endpoint.as_deref());
            hash_opt_str(hash, parameter.as_deref());
            hash_str(hash, vuln_class);
            hash_str(hash, owner);
        }
        ToolCall::SpawnCyberWorkers { workers } => {
            for worker in workers {
                hash_str(hash, &worker.vuln_class);
                hash_str(hash, &worker.target);
            }
        }
        ToolCall::StopCyberWorkers { task } => hash_opt_usize(hash, *task),
        ToolCall::ValidateFinding { id } => hash_str(hash, id),
        ToolCall::TriageSave { input } => hash_str(hash, &format!("{input:?}")),
        ToolCall::TriageFindings { spec } => hash_str(hash, &format!("{spec:?}")),
        ToolCall::LoadTest {
            url,
            method,
            rate_per_second,
            concurrency,
            duration_secs,
            jitter_ms,
        } => {
            hash_str(hash, url);
            hash_opt_str(hash, method.as_deref());
            hash_bytes(hash, &rate_per_second.unwrap_or(0.0).to_bits().to_le_bytes());
            hash_bytes(hash, &(concurrency.unwrap_or(0) as u64).to_le_bytes());
            hash_bytes(hash, &duration_secs.unwrap_or(0).to_le_bytes());
            hash_bytes(hash, &jitter_ms.unwrap_or(0).to_le_bytes());
        }
        ToolCall::WriteReport { format } => hash_opt_str(hash, format.as_deref()),
        ToolCall::SuppressionPropose { finding, rule, path, target, reason, expires_at, author } => {
            hash_opt_str(hash, finding.as_deref());
            hash_opt_str(hash, rule.as_deref());
            hash_opt_str(hash, path.as_deref());
            hash_opt_str(hash, target.as_deref());
            hash_preview(hash, reason);
            hash_opt_str(hash, expires_at.as_deref());
            hash_str(hash, author);
        }
        ToolCall::SuppressionAdd { finding, rule, path, target, reason, expires_at } => {
            hash_opt_str(hash, finding.as_deref());
            hash_opt_str(hash, rule.as_deref());
            hash_opt_str(hash, path.as_deref());
            hash_opt_str(hash, target.as_deref());
            hash_preview(hash, reason);
            hash_opt_str(hash, expires_at.as_deref());
        }
        ToolCall::SuppressionAccept { id, expires_at } => {
            hash_str(hash, id);
            hash_opt_str(hash, expires_at.as_deref());
        }
        ToolCall::SuppressionReject { id } | ToolCall::SuppressionRevoke { id } => {
            hash_str(hash, id);
        }
        ToolCall::SuppressionList { status, finding, limit } => {
            hash_opt_str(hash, status.as_deref());
            hash_opt_str(hash, finding.as_deref());
            hash_opt_usize(hash, *limit);
        }
    }
}

fn messages_fingerprint(app: &App) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    hash_str(&mut hash, &app.model);
    hash_str(&mut hash, &app.path);
    hash_bytes(
        &mut hash,
        &[
            app.unified as u8,
            app.provider.index() as u8,
            app.streaming as u8,
            app.running_tool.is_some() as u8,
            app.pending_tool.is_some() as u8,
            app.question.is_some() as u8,
            app.compacting.is_some() as u8,
        ],
    );
    for message in &app.messages {
        hash_bytes(&mut hash, &[message.role as u8, message.native as u8]);
        hash_str(&mut hash, &message.text);
        hash_str(&mut hash, &message.reasoning);
        hash_bytes(&mut hash, &(message.calls.len() as u64).to_le_bytes());
        for block in &message.calls {
            hash_str(&mut hash, &block.name);
            if let Ok(call) = &block.call {
                hash_tool_call(&mut hash, call);
            }
        }
        hash_bytes(&mut hash, &(message.images.len() as u64).to_le_bytes());
        for image in &message.images {
            hash_bytes(&mut hash, &(image.id as u64).to_le_bytes());
            hash_str(&mut hash, &image.label);
            hash_bytes(&mut hash, &(image.bytes.len() as u64).to_le_bytes());
            let dimensions = image.dimensions.unwrap_or_default();
            hash_bytes(&mut hash, &dimensions.0.to_le_bytes());
            hash_bytes(&mut hash, &dimensions.1.to_le_bytes());
        }
    }
    hash
}

fn transcript_key(app: &App, theme: Theme, width: u16) -> TranscriptKey {
    TranscriptKey {
        provider: app.style(),
        theme,
        width,
        fingerprint: messages_fingerprint(app),
    }
}

fn line_fingerprint(line: &Line<'_>) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for span in &line.spans {
        hash_str(&mut hash, &span.content);
    }
    hash
}

/// Wrapped row count per line, reusing known counts for unchanged lines.
fn count_rows(app: &App, lines: &[Line<'static>], width: u16) -> Vec<usize> {
    let mut cache = app.line_rows.borrow_mut();
    if cache.len() > 100_000 {
        cache.clear();
    }
    let mut counts = Vec::with_capacity(lines.len());
    for line in lines {
        let key = (width, line_fingerprint(line));
        let count = match cache.get(&key) {
            Some(&count) => count,
            None => {
                let count = Paragraph::new(line.clone())
                    .wrap(Wrap { trim: false })
                    .line_count(width);
                cache.insert(key, count);
                count
            }
        };
        counts.push(count);
    }
    counts
}

pub fn draw_transcript(frame: &mut Frame, app: &mut App, area: Rect, theme: Theme) {
    let key = transcript_key(app, theme, area.width);
    let cached = app
        .transcript_cache
        .borrow()
        .as_ref()
        .is_some_and(|cache| cache.key == key);
    if !cached {
        let (lines, links) = provider_lines_marked(app, theme, area.width);
        // Scrolling counts screen rows, and a long line wraps into several.
        // Count them the way the paragraph wraps, or the newest lines end up
        // off screen. A streaming reply only changes its tail, so rows of the
        // unchanged line prefix are reused without hashing every line again.
        let counts = {
            let previous = app.transcript_cache.borrow();
            // Row counts depend on the width as well as the line, and a line
            // that compares equal still wraps differently at another width.
            let old = previous.as_ref().filter(|old| old.key.width == area.width);
            let shared = old.map_or(0, |old| {
                old.lines.iter().zip(&lines).take_while(|(a, b)| a == b).count()
            });
            let mut counts = match old {
                Some(old) if shared > 0 => old.counts[..shared].to_vec(),
                _ => Vec::with_capacity(lines.len()),
            };
            counts.extend(count_rows(app, &lines[shared..], area.width));
            counts
        };
        let mut row_starts = Vec::with_capacity(lines.len());
        let mut rows = 0usize;
        let mut cached_links = Vec::with_capacity(links.len());
        let mut next_link = 0usize;
        for (index, count) in counts.iter().enumerate() {
            while let Some(link) = links.get(next_link)
                && link.line == index
            {
                cached_links.push(CachedLink {
                    row: rows,
                    start: link.start,
                    end: link.end,
                    url: link.url.clone(),
                });
                next_link += 1;
            }
            row_starts.push(rows);
            rows += count;
        }
        *app.transcript_cache.borrow_mut() = Some(TranscriptCache {
            key,
            lines,
            counts,
            row_starts,
            links: cached_links,
            rows,
        });
    }

    let rows = {
        let cache = app.transcript_cache.borrow();
        cache.as_ref().expect("cache filled above").rows
    };
    let max_scroll = rows.saturating_sub(area.height as usize) as u16;
    app.scroll = app.scroll.min(max_scroll);
    let scroll = max_scroll - app.scroll;
    let header = if app.agent.is_none() {
        let cache = app.transcript_cache.borrow();
        cache.as_ref().and_then(|cache| {
            let rows = cache.row_starts.get(1..=3)?;
            Some(selection::Header {
                width: header_logo_width(app),
                rows: [rows[0], rows[1], rows[2]],
            })
        })
    } else {
        None
    };

    let copying = app
        .selection
        .as_ref()
        .is_some_and(|held| held.copy && held.region == Region::Transcript);

    // Only the lines that can land on screen are copied into the widget.
    let (mut visible_lines, local_scroll, links, mut kept) = {
        let cache = app.transcript_cache.borrow();
        let cache = cache.as_ref().expect("cache filled above");
        // An empty transcript (after /clear) has no first line.
        let first = cache
            .row_starts
            .partition_point(|&row| row <= scroll as usize)
            .saturating_sub(1);
        let end_row = scroll as usize + area.height as usize;
        let last = cache
            .row_starts
            .partition_point(|&row| row <= end_row)
            .min(cache.lines.len());
        let kept = copying.then(|| cache.lines.clone());
        // Only links that land on screen are cloned; a long transcript can
        // hold hundreds of them, and a frame needs a handful at most.
        let end_row = scroll as usize + area.height as usize;
        let links: Vec<CachedLink> = cache
            .links
            .iter()
            .filter(|link| link.row >= scroll as usize && link.row < end_row)
            .cloned()
            .collect();
        (
            cache.lines[first..last].to_vec(),
            scroll as usize - cache.row_starts.get(first).copied().unwrap_or(0),
            links,
            kept,
        )
    };
    let spinner = app.spinner();
    let blink = blink_glyph(app.tick);
    patch_dynamic_lines(&mut visible_lines, spinner, blink);
    if let Some(lines) = kept.as_mut() {
        patch_dynamic_lines(lines, spinner, blink);
    }

    let transcript = Paragraph::new(visible_lines)
        .wrap(Wrap { trim: false })
        .scroll((local_scroll as u16, 0));
    frame.render_widget(transcript, area);

    app.transcript_area = area;
    app.transcript_top = scroll as usize;
    draw_transcript_selection(frame, app, area, kept.as_deref(), theme, header);

    let visible: Vec<(u16, u16, u16, &str)> = links
        .iter()
        .filter_map(|link| {
            let row = link.row.checked_sub(scroll as usize)?;
            (row < area.height as usize)
                .then(|| (area.y + row as u16, link.start, link.end, link.url.as_str()))
        })
        .collect();
    markdown::apply_links(frame.buffer_mut(), area, &visible);
    draw_jump_to_bottom(frame, app, area, theme);
}

/// Rows of a button with a full box border.
const BUTTON_ROWS: u16 = 3;

/// Columns a button takes: the label, a space on each side and the outline.
fn button_width(label: &str) -> u16 {
    label.chars().count() as u16 + 4
}

/// An outlined button filling `area`: a rounded box when it has the rows for
/// one, otherwise `[ label ]` on a single row.
fn draw_button(frame: &mut Frame, area: Rect, label: &str, modifier: Modifier, theme: Theme) {
    let base = Style::default().bg(theme.bg);
    let outline = base.fg(theme.accent);
    let text = Span::styled(
        format!(" {label} "),
        base.fg(theme.fg).add_modifier(Modifier::BOLD | modifier),
    );
    let button = if area.height >= BUTTON_ROWS {
        Paragraph::new(text).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(outline),
        )
    } else {
        let bracket = outline.add_modifier(Modifier::BOLD);
        Paragraph::new(Line::from(vec![
            Span::styled("[", bracket),
            text,
            Span::styled("]", bracket),
        ]))
    };
    frame.render_widget(Clear, area);
    frame.render_widget(button.style(base), area);
}

const JUMP_TO_BOTTOM: &str = "Jump to bottom (alt+g) ↓";

/// A clickable Claude Code style pill over the bottom of the transcript while
/// scrolled up. `alt+g` and clicking it jump to the bottom.
fn draw_jump_to_bottom(frame: &mut Frame, app: &App, area: Rect, theme: Theme) {
    app.jump_area.set(Rect::default());
    if app.scroll == 0 || area.height == 0 {
        return;
    }
    let width = button_width(JUMP_TO_BOTTOM);
    if area.width < width {
        return;
    }
    let x = area.x + (area.width - width) / 2;
    // The box may cover at most half of a short transcript.
    let height = if area.height >= 2 * BUTTON_ROWS { BUTTON_ROWS } else { 1 };
    let pill = Rect::new(x, area.bottom() - height, width, height);
    app.jump_area.set(pill);
    draw_button(frame, pill, JUMP_TO_BOTTOM, Modifier::empty(), theme);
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
        let mut spans = Vec::new();
        let mut used = 0usize;
        if max_width >= 2 {
            spans.push(Span::raw("  "));
            used = 2;
        } else if max_width == 1 {
            spans.push(Span::raw(" "));
            used = 1;
        }
        let badge_style = || {
            Style::default()
                .fg(theme.accent2)
                .bg(theme.panel)
                .add_modifier(Modifier::BOLD)
        };

        for (index, img) in app.attachments.iter().enumerate() {
            let badge = img.badge();
            let sep = usize::from(index > 0);
            let needed = sep + badge.chars().count();
            if used + needed > max_width {
                let room = max_width.saturating_sub(used);
                if index > 0 {
                    if room > 0 {
                        let more = format!(" +{} more", app.attachments.len() - index);
                        let text = clip(&more, room);
                        used += text.chars().count();
                        spans.push(Span::styled(text, Style::default().fg(theme.muted)));
                    }
                } else if room > 0 {
                    let text = clip(&badge, room);
                    used += text.chars().count();
                    spans.push(Span::styled(text, badge_style()));
                }
                break;
            }
            if index > 0 {
                spans.push(Span::raw(" "));
            }
            spans.push(Span::styled(badge, badge_style()));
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
            let text = if max_width >= 2 {
                format!("  {}", clip(notice, max_width - 2))
            } else {
                clip(notice, max_width)
            };
            lines.push(Line::from(Span::styled(text, Style::default().fg(color))));
        }
    }

    lines
}

const TOOL_PREVIEW_LINES: usize = 3;

fn clip(text: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut clipped: String = text.chars().take(max - 1).collect();
    clipped.push('…');
    clipped
}

fn transcript_lines(app: &App, theme: Theme, width: u16) -> (Vec<Line<'static>>, Vec<LinkRegion>) {
    let mut lines = if app.agent.is_some() {
        Vec::new()
    } else {
        chat_header(app, theme)
    };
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
                                format!("{} ", SPINNER_MARKER)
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
                let (parsed, broken) = app.parsed_reply(index, message);
                let (prose, calls, partial): (std::borrow::Cow<'_, str>, &[crate::tools::Block], bool) =
                    match (&parsed, broken) {
                        (Some(reply), _) => {
                            (std::borrow::Cow::Borrowed(reply.text.as_str()), &reply.calls, false)
                        }
                        (None, Some(at)) => (
                            std::borrow::Cow::Borrowed(message.text[..at].trim_end()),
                            &[],
                            true,
                        ),
                        (None, None) => (
                            std::borrow::Cow::Borrowed(message.text.as_str()),
                            &[],
                            false,
                        ),
                    };

                // "Interrupted." is appended by dani, not written by the model.
                let trimmed = prose.trim_end();
                let (body, interrupted) = match trimmed.strip_suffix("Interrupted.") {
                    Some(rest) if rest.is_empty() || rest.ends_with('\n') => (rest, true),
                    _ => (trimmed, false),
                };

                let columns = width.saturating_sub(2) as usize;
                let rendered = if is_last && app.streaming {
                    markdown::render_streaming(body, theme, columns)
                } else {
                    markdown::render(body, theme, columns)
                };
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
                                (SPINNER_MARKER, theme.quota)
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
            Role::Notice => lines.push(notice_line(&message.text, theme)),
            Role::Shell => shell_lines(&mut lines, message, theme, width),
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
                SPINNER_MARKER,
                Style::default()
                    .fg(theme.quota)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" generating…", Style::default().fg(theme.muted)),
        ]));
    }

    (lines, links)
}

/// How a task ended. The reports below the first line are for the model.
pub fn notice_line(text: &str, theme: Theme) -> Line<'static> {
    let text = text.lines().next().unwrap_or_default();
    let color = if text.ends_with(" finished") { theme.ok } else { theme.warn };
    Line::from(vec![
        Span::styled("● ", Style::default().fg(color)),
        Span::styled(text.to_string(), Style::default().fg(theme.fg)),
    ])
}

/// A `!` command with all of its output, as the user asked to see it.
pub fn shell_lines(
    lines: &mut Vec<Line<'static>>,
    message: &crate::app::ChatMessage,
    theme: Theme,
    width: u16,
) {
    for (index, line) in message.shell_command().lines().enumerate() {
        let prefix = if index == 0 { "! " } else { "  " };
        lines.push(user_message_line(prefix, line, index == 0, width, theme));
    }
    let (output, first) = match message.text.strip_prefix("exit 0\n") {
        Some(output) => (output, theme.muted),
        None if message.text.is_empty() => ("running…", theme.muted),
        // The exit status of a failed command stands out.
        None => (message.text.as_str(), theme.warn),
    };
    for (index, line) in output.lines().enumerate() {
        let (prefix, color) = if index == 0 { ("  ⎿ ", first) } else { ("    ", theme.muted) };
        lines.push(Line::from(vec![
            Span::styled(prefix, Style::default().fg(theme.muted)),
            // Tabs are not drawn, which would glue columns together.
            Span::styled(line.replace('\t', "    "), Style::default().fg(color)),
        ]));
    }
}

/// A tool call that is still streaming (or malformed): never show the raw
/// markup, only that something is happening.
fn unreadable_call_line(app: &App, is_last: bool, theme: Theme) -> Line<'static> {
    let (marker, label) = if is_last && app.streaming {
        (SPINNER_MARKER, "preparing tool call…")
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

/// Width of the prompt prefix for the draft. OpenCode has no marker in shell mode.
fn prompt_width(app: &App) -> usize {
    if app.shell_mode() && app.style() == ProviderId::OpencodeGo {
        0
    } else {
        PROMPT_WIDTH
    }
}

/// The editable text of the draft and the cursor inside it. In shell mode the
/// leading `!` is the mode marker, drawn by the prompt instead of the text.
fn input_content(app: &App) -> (&str, usize) {
    if app.shell_mode() {
        (&app.input.as_str()[1..], app.input.cursor().saturating_sub(1))
    } else {
        (app.input.as_str(), app.input.cursor())
    }
}

/// The hint shown while in shell mode with no command typed yet.
fn shell_placeholder(provider: ProviderId) -> &'static str {
    if provider == ProviderId::Claude {
        "Try \"how does app.rs work?\""
    } else {
        "Run a command… \"ls -la\""
    }
}

/// Splits the input into visual rows that fit `width`, reserving one column for the cursor.
/// Also returns the visual row and cell column of `cursor`, a byte index into `input`.
fn layout_input(
    input: &str,
    width: u16,
    cursor: usize,
    prompt: usize,
) -> (Vec<String>, usize, usize) {
    let avail = (width as usize).saturating_sub(prompt + 1).max(1);
    let mut rows = Vec::new();
    let mut row = String::new();
    let mut used = 0usize;
    let mut at = 0usize;
    let mut cursor_at = None;
    for ch in input.chars() {
        if ch == '\n' {
            if at == cursor && cursor_at.is_none() {
                cursor_at = Some((rows.len(), used));
            }
            rows.push(std::mem::take(&mut row));
            used = 0;
            at += ch.len_utf8();
            continue;
        }
        let w = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > avail && !row.is_empty() {
            rows.push(std::mem::take(&mut row));
            used = 0;
        }
        if at == cursor && cursor_at.is_none() {
            cursor_at = Some((rows.len(), used));
        }
        row.push(ch);
        used += w;
        at += ch.len_utf8();
    }
    rows.push(row);
    let (cursor_row, cursor_col) = cursor_at.unwrap_or_else(|| {
        let last = rows.len() - 1;
        let col = rows[last]
            .chars()
            .map(|ch| unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0))
            .sum();
        (last, col)
    });
    (rows, cursor_row, cursor_col)
}

fn wrap_input(input: &str, width: u16, prompt: usize) -> Vec<String> {
    layout_input(input, width, 0, prompt).0
}

fn input_height(app: &App, width: u16) -> u16 {
    let (content, _) = input_content(app);
    let width = width - mic_width(app, width);
    wrap_input(content, width, prompt_width(app))
        .len()
        .clamp(1, MAX_INPUT_LINES) as u16
}

/// Columns of the mic itself, which is what can be clicked.
const MIC_ICON_W: u16 = 4;
/// Terminal rows the icon takes, ending on the first prompt row.
const MIC_ICON_H: u16 = 2;
/// Columns on each side of the mic for its sound waves, kept in every state.
const MIC_ARC_W: u16 = 1;
const MIC_GAP_W: u16 = 1;
/// Columns at the right of the prompt kept for the mic.
const MIC_WIDTH: u16 = MIC_GAP_W + MIC_ARC_W + MIC_ICON_W + MIC_ARC_W;

fn mic_width(app: &App, width: u16) -> u16 {
    if app.screen_area.height >= MIC_ICON_H + 2 && width >= MIC_WIDTH * 2 {
        MIC_WIDTH
    } else {
        0
    }
}

/// The icon's cells, or None when its two rows do not fit around the input
/// row inside the frame.
fn mic_icon_area(app: &App, area: Rect, mic: u16) -> Option<Rect> {
    if mic == 0 || area.height == 0 {
        return None;
    }
    let screen = app.screen_area;
    let x = area.right().checked_sub(MIC_ICON_W + MIC_ARC_W)?;
    let y = area.y.checked_sub(1)?;
    if x < screen.x + MIC_ARC_W
        || x + MIC_ICON_W + MIC_ARC_W > screen.right()
        || y < screen.y
        || y + MIC_ICON_H > screen.bottom()
    {
        return None;
    }
    Some(Rect { x, y, width: MIC_ICON_W, height: MIC_ICON_H })
}

/// Splits the prompt's rows between the text and the mic. The clickable mic is
/// only the icon's cells, not the sound waves beside it.
fn place_input(app: &mut App, area: Rect) {
    let mic = mic_width(app, area.width);
    let icon = mic_icon_area(app, area, mic);
    let reserved = if icon.is_some() { mic } else { 0 };
    app.input_area = Rect { width: area.width - reserved, ..area };
    app.mic_area = icon.unwrap_or_default();
}

/// A rounded capsule standing in its cradle. Light line-drawing characters keep
/// every stroke thin and joined, and need no special font.
const MIC: [&str; MIC_ICON_H as usize] = [" ╭╮ ", "╰┴┴╯"];
/// The same, slashed from bottom-left to top-right through its middle.
const MIC_MUTED: [&str; MIC_ICON_H as usize] = [" ╭╱ ", "╰╱┴╯"];
/// Ticks the sound waves take to brighten and fade.
const MIC_PULSE: u64 = 32;

/// `amount` of the way from one RGB colour to another.
fn mix(from: (u8, u8, u8), to: (u8, u8, u8), amount: f32) -> Color {
    let channel = |a: u8, b: u8| (f32::from(a) + (f32::from(b) - f32::from(a)) * amount) as u8;
    Color::Rgb(channel(from.0, to.0), channel(from.1, to.1), channel(from.2, to.2))
}

/// The mic: neutral when idle, green between pulsing waves while listening,
/// slashed without a key, and still beside a countdown before a send.
fn draw_mic(frame: &mut Frame, app: &App, theme: Theme) {
    if app.mic_area.is_empty() {
        return;
    }
    // Darker on light themes, to stand out from the background.
    let light = theme::is_light(theme.bg);
    let (green, faint, red) = if light {
        ((24, 128, 66), (176, 208, 188), Color::Rgb(205, 40, 40))
    } else {
        ((96, 198, 128), (44, 84, 62), Color::Rgb(255, 75, 62))
    };

    let listening = app.voice.as_ref().is_some_and(crate::voice::Voice::listening);
    let sending = app.voice.as_ref().and_then(crate::voice::Voice::sending_in);
    let muted = !app.voice_ready;
    let green_body = Color::Rgb(green.0, green.1, green.2);
    let body = if muted {
        match theme.muted {
            Color::Rgb(r, g, b) => {
                let toward = if light { (255, 255, 255) } else { (0, 0, 0) };
                mix((r, g, b), toward, 0.4)
            }
            _ if light => Color::Gray,
            _ => Color::DarkGray,
        }
    } else if listening || sending.is_some() {
        green_body
    } else {
        theme.muted
    };

    let background = if app.style() == ProviderId::OpencodeGo {
        theme.panel
    } else {
        theme.bg
    };
    let icon = app.mic_area;
    let buffer = frame.buffer_mut();
    // Also clears the rule that some prompts draw behind the mic.
    let area = Rect {
        x: icon.x - MIC_ARC_W,
        width: MIC_ARC_W + MIC_ICON_W + MIC_ARC_W,
        ..icon
    };
    for at in area.positions() {
        buffer[at].reset();
        buffer[at].set_fg(theme.fg).set_bg(background);
    }
    let sprite = if muted { MIC_MUTED } else { MIC };
    for (y, row) in (icon.y..).zip(sprite) {
        for (x, glyph) in (icon.x..).zip(row.chars()) {
            let color = if glyph == '╱' { red } else { body };
            buffer[(x, y)].set_char(glyph).set_fg(color);
        }
    }
    // A pending send holds the mic still, so that only the countdown changes.
    if listening && !muted && sending.is_none() {
        let phase = app.tick % MIC_PULSE;
        let level = 1.0 - phase.abs_diff(MIC_PULSE / 2) as f32 / (MIC_PULSE / 2) as f32;
        let color = mix(faint, green, level);
        buffer[(icon.x - MIC_ARC_W, icon.y)].set_char('(').set_fg(color);
        buffer[(icon.right(), icon.y)].set_char(')').set_fg(color);
    }

    // Beside the capsule, in the columns that the gap, the left wave and the
    // icon's own margin keep free.
    let label = match sending {
        _ if muted => return,
        Some(seconds) => format!("⏎{seconds}s"),
        None if !listening && app.voice.is_some() => " ⋯".to_string(),
        None => return,
    };
    let color = if sending.is_some() { green_body } else { theme.muted };
    let at = (app.input_area.right(), icon.y);
    buffer.set_string(at.0, at.1, label, Style::default().fg(color));
}

/// Draws the prompt and places the terminal cursor where typing continues.
fn draw_input(
    frame: &mut Frame,
    app: &App,
    theme: Theme,
    placeholder: &'static str,
    area: Rect,
) {
    let (lines, (cursor_x, cursor_y)) = input_lines(app, theme, placeholder, area.width);
    frame.render_widget(Paragraph::new(lines), area);
    if !app.mic_area.is_empty() {
        draw_mic(frame, app, theme);
    }
    if app.cursor_visible() && area.width > 0 && area.height > 0 {
        frame.set_cursor_position((
            (area.x + cursor_x).min(area.right() - 1),
            (area.y + cursor_y).min(area.bottom() - 1),
        ));
    }
}

fn input_lines(
    app: &App,
    theme: Theme,
    placeholder: &'static str,
    width: u16,
) -> (Vec<Line<'static>>, (u16, u16)) {
    let claude = app.style() == ProviderId::Claude;
    let shell = app.shell_mode();
    let prompt_width = prompt_width(app);
    let prompt = || -> Option<Span<'static>> {
        // OpenCode shows no marker while typing a shell command.
        if shell && app.style() == ProviderId::OpencodeGo {
            return None;
        }
        let glyph = if shell { "!" } else { theme.prompt };
        let style = if claude {
            Style::default().fg(theme.muted)
        } else {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        };
        Some(Span::styled(format!("{glyph} "), style))
    };

    let (content, cursor) = input_content(app);
    if content.is_empty() {
        let hint = if shell {
            shell_placeholder(app.style()).to_string()
        } else if let Some((id, worker)) = app.message_target() {
            format!("message {worker} about task {id}")
        } else if app.attachments.is_empty() {
            placeholder.to_string()
        } else {
            "add a message or press Enter to send".to_string()
        };
        let mut spans = Vec::new();
        if let Some(span) = prompt() {
            spans.push(span);
        }
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            hint,
            Style::default()
                .fg(theme.muted)
                .add_modifier(Modifier::ITALIC),
        ));
        return (vec![Line::from(spans)], (prompt_width as u16, 0));
    }

    let (all, cursor_row, cursor_col) = layout_input(content, width, cursor, prompt_width);
    // Show the tail, or the window around the cursor while editing earlier rows.
    let tail = all.len().saturating_sub(MAX_INPUT_LINES);
    let skip = if cursor_row < tail { cursor_row } else { tail };
    let indent = " ".repeat(prompt_width);

    let lines = all
        .into_iter()
        .enumerate()
        .skip(skip)
        .map(|(index, text)| {
            let mut spans = Vec::new();
            if index == 0 {
                if let Some(span) = prompt() {
                    spans.push(span);
                }
            } else if prompt_width > 0 {
                spans.push(Span::raw(indent.clone()));
            }
            spans.push(Span::raw(text));
            Line::from(spans)
        })
        .collect();
    let cursor = (
        prompt_width as u16 + cursor_col as u16,
        cursor_row.saturating_sub(skip) as u16,
    );
    (lines, cursor)
}

/// Cyber budget and kill-switch status shared by the status line and the
/// sidebar.
pub fn cyber_status(app: &App) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(status) = app.chat.budget_status() {
        parts.push(status);
    }
    let root = &app.chat.cyber_state_root;
    if (app.chat.is_cyber_profile() || !parts.is_empty())
        && (crate::governor::global_stop_active(root)
            || crate::governor::engagement_stop_active(root, &app.chat.cwd))
    {
        parts.push("KILL SWITCH ON".to_string());
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn status_line(app: &App, _theme: Theme) -> Line<'static> {
    let path = {
        let cwd = crate::app::cwd();
        if cwd.as_os_str().is_empty() {
            app.path.clone()
        } else {
            cwd.display().to_string()
        }
    };
    let bold = |color| Style::default().fg(color).add_modifier(Modifier::BOLD);
    let separator = || Span::styled(" | ", Style::default());

    let mut spans = vec![
        Span::styled(path, bold(Color::LightCyan)),
        separator(),
        Span::styled(model_short(app), bold(Color::LightYellow)),
        separator(),
        Span::styled(format!("effort: {}", app.effort), bold(Color::LightMagenta)),
    ];

    // Unified mode draws this line for every provider, and these figures stay
    // behind when the model changes: Antigravity never reports its context, and
    // only Claude reports rate limits.
    if let Some(context_used) = app.context_used_pct
        && app.provider != ProviderId::Antigravity
    {
        spans.push(separator());
        spans.push(Span::styled(
            format!("ctx: {context_used:.0}% used"),
            bold(Color::LightGreen),
        ));
    }

    let mut rate = String::new();
    let limited = app.provider == ProviderId::Claude;
    if let Some(used) = app.five_hour_used_pct.filter(|_| limited) {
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

    if let Some(used) = app.seven_day_used_pct.filter(|_| limited) {
        if !rate.is_empty() {
            rate.push_str(", ");
        }
        rate.push_str(&format!("7d: {:.0}% left", (100.0 - used).max(0.0)));
    }

    if !rate.is_empty() {
        spans.push(separator());
        spans.push(Span::styled(rate, bold(Color::LightBlue)));
    }

    if let Some(cyber) = cyber_status(app) {
        spans.push(separator());
        spans.push(Span::styled(cyber, bold(Color::LightRed)));
    }

    Line::from(spans)
}

fn draw_tool_prompt(
    frame: &mut Frame,
    app: &App,
    call: &ToolCall,
    who: Option<String>,
    theme: Theme,
) {
    let area = frame.area();
    let height = 12.min(area.height);
    let sheet = Rect::new(
        area.x,
        area.y + area.height.saturating_sub(height),
        area.width,
        height,
    );
    frame.render_widget(Clear, sheet);
    app.overlay.set(sheet);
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
            match who {
                Some(who) => format!("{who} wants to use a tool"),
                None => format!("{} mode wants to use a tool", app.mode()),
            },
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
    app.overlay.set(sheet);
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

    for (index, (_, name)) in theme::THEMES.iter().enumerate() {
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
    if app.unified {
        return draw_unified_picker(frame, app, picker, theme);
    }
    match app.provider {
        ProviderId::Claude => draw_claude_picker(frame, app, picker, theme),
        ProviderId::OpencodeGo => draw_opencode_picker(frame, app, picker, theme),
        ProviderId::Antigravity => draw_antigravity_picker(frame, app, picker, theme),
    }
}

/// The one list of every provider's models, in the Claude Code sheet.
fn draw_unified_picker(frame: &mut Frame, app: &App, picker: &Picker, theme: Theme) {
    let area = frame.area();
    let height = (area.height as u32 * 70 / 100)
        .max(12)
        .min(area.height as u32) as u16;
    let sheet = Rect::new(area.x, area.bottom() - height, area.width, height);
    frame.render_widget(Clear, sheet);
    app.overlay.set(sheet);
    frame.render_widget(
        Block::default()
            .borders(Borders::TOP)
            .border_style(Style::default().fg(theme.border))
            .style(Style::default().bg(theme.bg)),
        sheet,
    );
    let inner = Rect::new(
        sheet.x + 2.min(sheet.width),
        sheet.y + 1.min(sheet.height),
        sheet.width.saturating_sub(4),
        sheet.height.saturating_sub(1),
    );

    let muted = Style::default().fg(theme.muted);
    let mut lines = vec![
        Line::from(Span::styled(
            "Select model",
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(vec![
            Span::styled("Search: ", muted),
            Span::styled(picker.query.clone(), Style::default().fg(theme.fg)),
            Span::styled("▏", Style::default().fg(theme.accent)),
        ]),
        Line::from(""),
    ];

    let models = app.picker_models();
    // Three rows above the list and four below; scroll to keep the pick in view.
    let room = (inner.height as usize).saturating_sub(lines.len() + 4).max(1);
    let first = (picker.selected + 1).saturating_sub(room);
    if models.is_empty() {
        lines.push(Line::from(Span::styled("  No models match", muted)));
    }
    for (index, model) in models.iter().enumerate().skip(first).take(room) {
        let selected = index == picker.selected;
        let name_style = if selected {
            Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        };
        let mut spans = vec![
            Span::styled(if selected { "> " } else { "  " }, Style::default().fg(theme.accent)),
            Span::styled(format!("{:<38}", catalog::unified_label(model)), name_style),
        ];
        if model.provider == app.provider && model.id == app.model {
            spans.push(Span::styled("✓ ", Style::default().fg(theme.ok)));
        }
        if !app.auth_status[model.provider.index()].is_ready() {
            spans.push(Span::styled("not signed in · ", Style::default().fg(theme.warn)));
        }
        spans.push(Span::styled(model.blurb, muted));
        lines.push(Line::from(spans));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("● ", Style::default().fg(theme.effort)),
        Span::styled(
            format!("{} effort", capitalize(app.effort)),
            Style::default().fg(theme.effort),
        ),
        Span::styled("  ←/→ to adjust", muted),
    ]));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "type to filter · ↑/↓ navigate · Enter save · Tab session only · Esc cancel",
        muted,
    )));

    // No wrapping: each model keeps to one row.
    frame.render_widget(Paragraph::new(lines), inner);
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
    app.overlay.set(sheet);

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
    app.overlay.set(area);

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
                .fg(theme.highlight_fg())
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
    app.overlay.set(area);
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

/// The `/compact` popup, framed as each harness frames its model picker.
fn draw_compact(frame: &mut Frame, app: &App, popup: &CompactPopup, theme: Theme) {
    let screen = frame.area();
    let inner = match app.style() {
        ProviderId::Claude => {
            let height = screen.height.min(20);
            let sheet = Rect::new(screen.x, screen.bottom() - height, screen.width, height);
            frame.render_widget(Clear, sheet);
            app.overlay.set(sheet);
            let block = Block::default()
                .borders(Borders::TOP)
                .border_style(Style::default().fg(theme.border))
                .padding(Padding::horizontal(2));
            let inner = block.inner(sheet);
            frame.render_widget(block, sheet);
            inner
        }
        ProviderId::OpencodeGo => {
            let width = screen.width.min(80);
            let height = screen.height.min(22);
            let area = Rect::new(
                screen.x + (screen.width - width) / 2,
                screen.y + (screen.height - height) / 2,
                width,
                height,
            );
            frame.render_widget(Clear, area);
            app.overlay.set(area);
            let block = Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .title(" OpenCode Go · Compact ")
                .border_style(Style::default().fg(theme.border))
                .style(Style::default().bg(theme.panel));
            let inner = block.inner(area);
            frame.render_widget(block, area);
            inner
        }
        ProviderId::Antigravity => {
            frame.render_widget(Clear, screen);
            app.overlay.set(screen);
            frame.render_widget(Block::default().style(Style::default().bg(theme.bg)), screen);
            Block::default().padding(Padding::new(2, 2, 1, 1)).inner(screen)
        }
    };

    let [title, search, list, label, field, error, hint] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(inner);
    let muted = Style::default().fg(theme.muted);
    let fg = Style::default().fg(theme.fg);
    let accent = Style::default().fg(theme.accent);

    frame.render_widget(
        Paragraph::new(Span::styled("Compact conversation with", fg.add_modifier(Modifier::BOLD))),
        title,
    );
    frame.render_widget(
        Paragraph::new(field_line(
            "Search: ",
            &popup.query,
            search.width,
            !popup.editing_instructions,
            "type to filter",
            theme,
        )),
        search,
    );

    let models = popup.models();
    let selected = popup.selected.min(models.len().saturating_sub(1));
    let rows = list.height.max(1) as usize;
    let offset = popup.offset.get().clamp((selected + 1).saturating_sub(rows), selected);
    popup.offset.set(offset);
    popup.list_area.set(list);
    let mut lines: Vec<Line> = models
        .iter()
        .enumerate()
        .skip(offset)
        .take(rows)
        .map(|(index, model)| {
            let style = if index == selected { accent.add_modifier(Modifier::BOLD) } else { fg };
            let mut spans = vec![
                Span::styled(if index == selected { "> " } else { "  " }, accent),
                Span::styled(format!("{:<13}{}", model.provider.label(), model.short), style),
            ];
            if model.provider == app.provider && model.id == app.model {
                spans.push(Span::styled("  ✓", Style::default().fg(theme.ok)));
            }
            if !app.auth_status[model.provider.index()].is_ready() {
                spans.push(Span::styled("  missing auth", Style::default().fg(theme.warn)));
            }
            Line::from(spans)
        })
        .collect();
    if lines.is_empty() {
        lines.push(Line::from(Span::styled("  No matching models", muted)));
    }
    frame.render_widget(Paragraph::new(lines), list);

    frame.render_widget(
        Paragraph::new(Span::styled("Additional instructions (optional)", muted)),
        label,
    );
    popup.input_area.set(field);
    frame.render_widget(
        Paragraph::new(field_line(
            "› ",
            &popup.instructions,
            field.width,
            popup.editing_instructions,
            "what the summary should keep or focus on",
            theme,
        )),
        field,
    );
    if let Some(message) = &popup.error {
        frame.render_widget(
            Paragraph::new(Span::styled(message.clone(), Style::default().fg(theme.warn))),
            error,
        );
    }
    frame.render_widget(
        Paragraph::new(Span::styled("↑↓ model · tab field · enter compact · esc cancel", muted)),
        hint,
    );
}

/// A one-line text field, scrolled so that its cursor stays in view.
fn field_line(
    prefix: &'static str,
    input: &Input,
    width: u16,
    focused: bool,
    placeholder: &'static str,
    theme: Theme,
) -> Line<'static> {
    let text = input.as_str();
    let cursor = input.cursor();
    let room = (width as usize).saturating_sub(prefix.width() + 1);
    let mut start = 0;
    while text[start..cursor].width() > room {
        start += text[start..].chars().next().map_or(1, char::len_utf8);
    }
    let style = Style::default().fg(theme.fg);
    let mut spans = vec![
        Span::styled(prefix, Style::default().fg(theme.accent)),
        Span::styled(text[start..cursor].to_string(), style),
    ];
    let mut rest = text[cursor..].chars();
    if focused {
        let under = rest.next().unwrap_or(' ').to_string();
        spans.push(Span::styled(under, style.add_modifier(Modifier::REVERSED)));
    }
    spans.push(Span::styled(rest.as_str().to_string(), style));
    if text.is_empty() {
        spans.push(Span::styled(placeholder, Style::default().fg(theme.muted)));
    }
    Line::from(spans)
}

/// Rows of the settings popup, border included.
const SETTINGS_ROWS: u16 = 22;
const SAVE: &str = "[ Save ]";

/// The Save button in every settings section: a bracketed label on the panel
/// background, in the same text colour as the rest of the popup, underlined
/// while selected.
fn draw_save_button(
    frame: &mut Frame,
    settings: &Settings,
    area: Rect,
    selected: bool,
    theme: Theme,
) {
    let button = Rect {
        width: (SAVE.chars().count() as u16).min(area.width),
        ..area
    };
    settings.save_area.set(button);
    let mut style = Style::default().fg(theme.fg).bg(theme.panel).add_modifier(Modifier::BOLD);
    if selected {
        style = style.add_modifier(Modifier::UNDERLINED);
    }
    frame.render_widget(Paragraph::new(Line::from(Span::styled(SAVE, style))), button);
}

fn draw_settings(frame: &mut Frame, app: &App, settings: &Settings, theme: Theme) {
    let screen = frame.area();
    let width = screen.width.min(88);
    let height = screen.height.min(SETTINGS_ROWS);
    let area = Rect::new(
        screen.x + (screen.width - width) / 2,
        screen.y + (screen.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, area);
    app.overlay.set(area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(" Settings ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.panel));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    // Left sidebar with the sections, right pane with the selected one.
    let sidebar_width = (inner.width / 3).clamp(10, 26).min(inner.width);
    let columns =
        Layout::horizontal([Constraint::Length(sidebar_width), Constraint::Min(0)]).split(inner);
    let sidebar_block = Block::default()
        .borders(Borders::RIGHT)
        .border_style(Style::default().fg(theme.border));
    let sidebar = sidebar_block.inner(columns[0]);
    frame.render_widget(sidebar_block, columns[0]);
    let pane = columns[1];

    for (index, section) in SettingsSection::ALL.iter().enumerate() {
        if index as u16 >= sidebar.height {
            break;
        }
        let row = Rect::new(sidebar.x, sidebar.y + index as u16, sidebar.width, 1);
        settings.section_areas[index].set(row);
        let selected = *section == settings.section;
        let marker = if selected { "› " } else { "  " };
        let style = if selected && settings.focus == SettingsFocus::Sidebar {
            Style::default()
                .fg(theme.highlight_fg())
                .bg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else if selected {
            Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(format!("{marker}{}", section.title()), style))),
            row,
        );
    }

    match settings.section {
        SettingsSection::Tasks => draw_task_settings(frame, settings, pane, theme),
        SettingsSection::OpenRouter => draw_openrouter_settings(frame, settings, pane, theme),
        SettingsSection::Interface => draw_interface_settings(frame, settings, pane, theme),
    }
}

fn draw_interface_settings(frame: &mut Frame, settings: &Settings, pane: Rect, theme: Theme) {
    if pane.width < 2 || pane.height == 0 {
        return;
    }
    let inner = Rect {
        x: pane.x + 1,
        width: pane.width - 1,
        ..pane
    };
    let muted = Style::default().fg(theme.muted);
    let chunks = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(2),
    ])
    .split(inner);

    let focused = settings.focus == SettingsFocus::Pane;
    let toggle = !settings.interface_save;
    let label_style = if toggle && focused {
        Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.fg)
    };
    let mut lines = vec![
        Line::from(Span::styled(
            settings.section.title(),
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(settings.section.description(), muted)),
        Line::from(""),
        Line::from(vec![
            Span::styled(if toggle { "› " } else { "  " }, Style::default().fg(theme.accent)),
            Span::styled("Unified provider mode", label_style),
        ]),
        Line::from(vec![
            Span::raw("    "),
            Span::styled(
                if settings.unified { "On" } else { "Off" },
                if toggle { Style::default().fg(theme.accent2) } else { muted },
            ),
        ]),
        Line::from(Span::styled("    One interface and model list for all providers", muted)),
    ];
    if let Some(result) = &settings.result {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(result.clone(), Style::default().fg(theme.accent2))));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);

    draw_save_button(
        frame,
        settings,
        chunks[1],
        focused && settings.interface_save,
        theme,
    );
    let keys = if focused { "↑/↓ select · enter change" } else { "↑/↓ section · → pane" };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(keys, muted)),
            Line::from(Span::styled("ctrl+s save · esc cancel", muted)),
        ]),
        chunks[2],
    );
}

fn draw_openrouter_settings(frame: &mut Frame, settings: &Settings, pane: Rect, theme: Theme) {
    if pane.width == 0 || pane.height == 0 {
        return;
    }
    // One bullet per character, scrolled so that the cursor stays in view.
    let count = settings.input.chars().count();
    let cursor = settings.input[..settings.input.cursor()].chars().count();
    let room = (pane.width as usize).saturating_sub(3).max(1);
    let start = (cursor + 1).saturating_sub(room);
    let bullets = |from: usize, to: usize| "•".repeat(to.saturating_sub(from));
    let end = count.min(start + room);
    let field = Line::from(vec![
        Span::styled("› ", Style::default().fg(theme.accent)),
        Span::styled(bullets(start, cursor), Style::default().fg(theme.fg)),
        Span::styled(
            if cursor < count { "•" } else { " " },
            Style::default().fg(theme.fg).add_modifier(Modifier::REVERSED),
        ),
        Span::styled(bullets(cursor + 1, end), Style::default().fg(theme.fg)),
    ]);

    let muted = Style::default().fg(theme.muted);
    let path = settings
        .path
        .as_deref()
        .map_or_else(|| "no config directory".to_string(), crate::display_path);
    let chunks = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(2),
    ])
    .split(pane);
    let lines = vec![
        Line::from(Span::styled(
            "OpenRouter API key",
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(format!("In use: {}", settings.source), muted)),
        Line::from(Span::styled(format!("File: {path}"), muted)),
        Line::from(""),
        field,
        Line::from(""),
        Line::from(Span::styled(
            settings.result.clone().unwrap_or_default(),
            Style::default().fg(theme.accent2),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }),
        chunks[0],
    );

    draw_save_button(frame, settings, chunks[1], false, theme);
    let hints = vec![
        Line::from(Span::styled("enter save · tab sidebar · esc cancel", muted)),
        Line::from(Span::styled("ctrl+u clear · ctrl+t test", muted)),
    ];
    frame.render_widget(Paragraph::new(hints), chunks[2]);
}

fn draw_task_settings(frame: &mut Frame, settings: &Settings, pane: Rect, theme: Theme) {
    if pane.width == 0 || pane.height == 0 {
        return;
    }
    if let Some(picker) = &settings.task_picker {
        draw_task_model_picker(frame, settings, picker, pane, theme);
        return;
    }
    if pane.width < 2 {
        return;
    }
    let inner = Rect {
        x: pane.x + 1,
        width: pane.width - 1,
        ..pane
    };
    let muted = Style::default().fg(theme.muted);
    let chunks = Layout::vertical([
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(2),
    ])
    .split(inner);

    let mut lines = vec![
        Line::from(Span::styled(
            settings.section.title(),
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(settings.section.description(), muted)),
        Line::from(""),
    ];
    // Line ranges of every control, so the selected one can be scrolled into
    // view on short terminals.
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(TaskControl::ALL.len());
    for (index, control) in TaskControl::ALL.iter().enumerate() {
        if *control == TaskControl::Save {
            ranges.push((0, 0));
            continue;
        }
        let start = lines.len();
        let selected = index == settings.task_control;
        let marker = if selected { "› " } else { "  " };
        let label_style = if selected && settings.focus == SettingsFocus::Pane {
            Style::default().fg(theme.accent).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        };
        lines.push(Line::from(vec![
            Span::styled(marker, Style::default().fg(theme.accent)),
            Span::styled(control.label(), label_style),
        ]));
        let value_style = if selected { Style::default().fg(theme.accent2) } else { muted };
        lines.push(Line::from(vec![
            Span::styled("    ", muted),
            Span::styled(settings.tasks.value(*control), value_style),
        ]));
        ranges.push((start, lines.len()));
    }
    if let Some(result) = &settings.result {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(result.clone(), Style::default().fg(theme.accent2))));
    }

    let viewport = chunks[0].height as usize;
    let measure = |count: usize| -> usize {
        Paragraph::new(lines[..count].to_vec())
            .wrap(Wrap { trim: false })
            .line_count(chunks[0].width)
    };
    let total = measure(lines.len());
    let selected = settings.task_control.min(TaskControl::ALL.len().saturating_sub(1));
    let scroll = if TaskControl::ALL.get(selected) == Some(&TaskControl::Save) {
        total.saturating_sub(viewport)
    } else {
        let (start, end) = ranges.get(selected).copied().unwrap_or((0, 0));
        let start_row = measure(start);
        let end_row = measure(end);
        let mut scroll = end_row.saturating_sub(viewport);
        if start_row < scroll {
            scroll = start_row;
        }
        scroll
    }
    .min(total.saturating_sub(viewport));
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll.min(u16::MAX as usize) as u16, 0)),
        chunks[0],
    );

    let save_selected =
        settings.focus == SettingsFocus::Pane && settings.current_task_control() == TaskControl::Save;
    draw_save_button(frame, settings, chunks[1], save_selected, theme);
    let hints = if settings.focus == SettingsFocus::Sidebar {
        vec![
            Line::from(Span::styled("↑/↓ section · → pane", muted)),
            Line::from(Span::styled("ctrl+s save · esc cancel", muted)),
        ]
    } else {
        vec![
            Line::from(Span::styled("↑/↓ select · enter change", muted)),
            Line::from(Span::styled("ctrl+s save · esc cancel", muted)),
        ]
    };
    frame.render_widget(Paragraph::new(hints), chunks[2]);
}

fn draw_task_model_picker(
    frame: &mut Frame,
    settings: &Settings,
    picker: &TaskModelPicker,
    pane: Rect,
    theme: Theme,
) {
    if pane.width < 3 || pane.height < 3 {
        return;
    }
    frame.render_widget(Clear, pane);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(format!(" {} ", picker.control.label()))
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.panel));
    let inner = block.inner(pane);
    frame.render_widget(block, pane);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let muted = Style::default().fg(theme.muted);
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .split(inner);
    let search = Line::from(vec![
        Span::styled("Search: ", muted),
        Span::styled(picker.query.clone(), Style::default().fg(theme.fg)),
        Span::styled("▌", Style::default().fg(theme.accent)),
    ]);
    frame.render_widget(Paragraph::new(search), chunks[0]);

    let entries = picker.entries();
    let current = settings.tasks.model(picker.control);
    let items: Vec<ListItem> = entries
        .iter()
        .map(|entry| match entry {
            None => ListItem::new(Line::from(Span::styled(
                "default (provider default)",
                Style::default().fg(theme.fg),
            ))),
            Some(model) => {
                let is_current = current.is_some_and(|current| {
                    current.provider == model.provider && current.id == model.id
                });
                let mut spans = vec![
                    Span::styled(
                        format!("{}/{}", model.provider.slug(), model.id),
                        Style::default().fg(theme.fg),
                    ),
                    Span::styled(format!("  {}", model.blurb), muted),
                ];
                if is_current {
                    spans.push(Span::styled("  ✓", Style::default().fg(theme.ok)));
                }
                ListItem::new(Line::from(spans))
            }
        })
        .collect();
    let list = List::new(items)
        .highlight_style(
            Style::default()
                .bg(theme.accent)
                .fg(theme.highlight_fg())
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    let mut state = ListState::default();
    if !entries.is_empty() {
        state.select(Some(picker.selected.min(entries.len() - 1)));
    }
    frame.render_stateful_widget(list, chunks[1], &mut state);

    let hint = Line::from(Span::styled("type to filter · enter pick · esc back", muted));
    frame.render_widget(Paragraph::new(hint), chunks[2]);
}

fn draw_command_palette(frame: &mut Frame, app: &App, commands: &CommandPalette, theme: Theme) {
    let area = centered_rect(62, 45, frame.area());
    frame.render_widget(Clear, area);
    app.overlay.set(area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(" Commands ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.panel));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).split(inner);

    let palette = app.palette();
    let items: Vec<ListItem> = palette
        .iter()
        .map(|(_, name, description)| {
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
                .fg(theme.highlight_fg())
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");

    let mut state = ListState::default();
    state.select(Some(commands.selected.min(palette.len() - 1)));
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
    if app.approval().is_some()
        || app.open_question().is_some()
        || app.picker.is_some()
        || app.commands.is_some()
        || app.theme_picker.is_some()
        || app.settings.is_some()
        || app.sessions.is_some()
        || app.compact.is_some()
    {
        return;
    }
    let matches = app.slash_matches();
    if matches.is_empty() {
        return;
    }

    let screen = frame.area();
    let width = screen.width as usize;
    let max_rows = app.prompt_top.min(SLASH_ROWS) as usize;
    let selected = app.slash_selected.min(matches.len() - 1);
    let items: Vec<Vec<Line>> = matches
        .iter()
        .enumerate()
        .map(|(index, command)| {
            let selected = index == selected;
            if app.unified && command.name == "/model" {
                let unified = SlashCommand {
                    description: "Choose a model from any provider",
                    ..**command
                };
                return slash_item(&unified, selected, width, theme);
            }
            slash_item(command, selected, width, theme)
        })
        .collect();

    // Whole commands only, scrolled just far enough to reach the selected one.
    let mut start = 0;
    let mut rows: usize = items[..=selected].iter().map(Vec::len).sum();
    while rows > max_rows && start < selected {
        rows -= items[start].len();
        start += 1;
    }
    let mut end = selected + 1;
    while end < items.len() && rows + items[end].len() <= max_rows {
        rows += items[end].len();
        end += 1;
    }
    let height = rows.min(max_rows) as u16;
    let area = Rect::new(screen.x, app.prompt_top - height, screen.width, height);
    frame.render_widget(Clear, area);
    app.overlay.set(area);

    let lines: Vec<Line> = items.into_iter().take(end).skip(start).flatten().collect();
    frame.render_widget(Paragraph::new(lines).style(Style::default().bg(theme.bg)), area);
}

/// One command of the slash list: its name, and its description in a second
/// column of up to two rows. Too narrow a screen leaves only the name.
fn slash_item(
    command: &SlashCommand,
    selected: bool,
    width: usize,
    theme: Theme,
) -> Vec<Line<'static>> {
    let longest = SLASH_COMMANDS.iter().map(|c| c.name.len()).max().unwrap_or(0);
    let column = (width * 2 / 5).max(SLASH_INDENT + longest + 2);
    let room = width.saturating_sub(column + 1);
    let described = room >= 12;

    let name_room = if described { column - 2 } else { width }.saturating_sub(SLASH_INDENT);
    let label = match command.arg {
        Some(arg) if command.name.len() + 1 + arg.len() <= name_room => {
            format!("{} {arg}", command.name)
        }
        _ => command.name.to_string(),
    };
    let marker = if selected { "  ❯ " } else { "    " };
    let style = Style::default().fg(if selected { theme.accent2 } else { theme.muted });
    let name = format!("{marker}{label}");
    if !described {
        return vec![Line::styled(name, style)];
    }
    claude_view::wrap(command.description, room, room, 2)
        .iter()
        .enumerate()
        .map(|(row, text)| {
            let left = if row == 0 { name.as_str() } else { "" };
            Line::styled(format!("{left:<column$}{}", text.trim()), style)
        })
        .collect()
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
        screen_at(app, 40, 20)
    }

    fn screen_at(app: &mut App, width: u16, height: u16) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..height)
            .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
            .collect()
    }

    use crate::input::{InputEvent, MouseInput, MouseKind};

    fn chat(provider: ProviderId, text: &str) -> App {
        let mut app = App::new();
        app.provider = provider;
        app.messages = vec![ChatMessage {
            role: Role::Assistant,
            text: text.into(),
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: None,
            by: None,
            untrusted_nonce: None,
        }];
        app
    }

    #[test]
    fn claude_approval_sheet_shows_the_load_test_bounds() {
        let mut app = App::new();
        app.provider = ProviderId::Claude;
        app.chat.pending_tool = Some(ToolCall::LoadTest {
            url: "http://127.0.0.1:8080/limited".into(),
            method: Some("HEAD".into()),
            rate_per_second: Some(20.0),
            concurrency: Some(2),
            duration_secs: Some(5),
            jitter_ms: Some(25),
        });
        let text = screen_at(&mut app, 120, 24).join("\n");
        for needle in [
            "Tool use",
            "load_test: HEAD http://127.0.0.1:8080/limited",
            "20/s",
            "concurrency 2",
            "5s",
            "jitter 25ms",
        ] {
            assert!(text.contains(needle), "{needle}:\n{text}");
        }
    }

    #[test]
    fn unified_mode_draws_the_claude_view_without_the_logo_for_every_provider() {
        for provider in ProviderId::ALL {
            let mut app = App::new();
            app.unified = true;
            app.select_model(catalog::default_model(provider), false);
            let label = catalog::unified_label(catalog::default_model(provider));
            let shown = screen(&mut app).join("\n");
            assert!(shown.contains(&label), "{provider:?}: {shown}");
            assert!(shown.contains("❯"), "{provider:?}: {shown}");
            assert!(shown.contains("shift+tab to cycle"), "{provider:?}: {shown}");
            assert!(!shown.contains('▛') && !shown.contains('▝'), "{provider:?}: {shown}");

            app.unified = false;
            app.provider = ProviderId::Claude;
            app.model = catalog::default_model(ProviderId::Claude).id;
            let shown = screen(&mut app).join("\n");
            assert!(shown.contains('▛') && shown.contains("· Claude"), "{shown}");
        }
    }

    #[test]
    fn unified_status_line_drops_figures_of_another_provider() {
        let mut app = chat(ProviderId::Claude, "hi");
        app.unified = true;
        app.context_used_pct = Some(30.0);
        app.five_hour_used_pct = Some(60.0);
        app.seven_day_used_pct = Some(20.0);
        let mut status = |provider| {
            app.select_model(catalog::default_model(provider), false);
            screen_at(&mut app, 200, 20).join("\n")
        };
        let shown = status(ProviderId::Claude);
        assert!(shown.contains("5h: 40% left") && shown.contains("7d: 80% left"), "{shown}");
        for provider in [ProviderId::OpencodeGo, ProviderId::Antigravity] {
            let shown = status(provider);
            assert!(!shown.contains("5h:") && !shown.contains("7d:"), "{shown}");
        }
        assert!(!status(ProviderId::Antigravity).contains("ctx:"));
    }

    #[test]
    fn the_unified_picker_lists_every_provider_and_filters() {
        use crossterm::event::{KeyCode, KeyEvent};
        let mut app = chat(ProviderId::OpencodeGo, "hi");
        app.unified = true;
        for c in "/model".chars() {
            app.handle_key(KeyEvent::from(KeyCode::Char(c)));
        }
        app.handle_key(KeyEvent::from(KeyCode::Enter));
        let shown = screen_at(&mut app, 100, 30).join("\n");
        assert!(shown.contains("> opencode-go/deepseek-v4.1-flash"), "{shown}");
        for c in "sonnet".chars() {
            app.handle_key(KeyEvent::from(KeyCode::Char(c)));
        }
        let rows = screen_at(&mut app, 100, 30);
        let at = |needle: &str| rows.iter().position(|row| row.contains(needle));
        let newest = at("> anthropic/sonnet-5.6").expect("newest Sonnet first");
        assert_eq!(at("antigravity/sonnet-5.5"), Some(newest + 1));
        assert!(!rows[newest..].iter().any(|row| row.contains("opencode-go/")), "{rows:?}");
        // A short screen scrolls the list to the pick instead of cutting it off.
        app.picker = Some(Picker { selected: catalog::MODELS.len() - 1, query: String::new() });
        let last = catalog::unified_label(catalog::MODELS.last().unwrap());
        let shown = screen_at(&mut app, 80, 14).join("\n");
        assert!(shown.contains(&format!("> {last}")), "{shown}");
    }

    #[test]
    fn startup_opens_the_chat_view_for_every_provider() {
        for provider in ProviderId::ALL {
            let mut app = App::new();
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            let rows = screen_at(&mut app, 80, 24);
            let shown = rows.join("\n");
            assert!(!shown.contains("any key"), "{provider:?}: {shown}");
            assert!(!app.input_area.is_empty(), "{provider:?}");
            let placeholder = match provider {
                ProviderId::Claude => "Try \"fix typecheck errors\"",
                ProviderId::OpencodeGo => "\"fix typecheck errors\"",
                ProviderId::Antigravity => "\"Ask anything\"",
            };
            assert!(shown.contains(placeholder), "{provider:?}: {shown}");
        }
    }

    fn mouse(app: &mut App, kind: MouseKind, x: u16, y: u16) {
        app.handle_input(InputEvent::Mouse(MouseInput { kind, x, y }));
    }

    fn find(rows: &[String], needle: &str) -> (u16, u16) {
        rows.iter()
            .enumerate()
            .find_map(|(y, row)| {
                let at = row.find(needle)?;
                Some((row[..at].chars().count() as u16, y as u16))
            })
            .unwrap_or_else(|| panic!("{needle} not in {rows:#?}"))
    }

    fn drag(app: &mut App, from: (u16, u16), to: (u16, u16)) -> Option<String> {
        mouse(app, MouseKind::Down, from.0, from.1);
        mouse(app, MouseKind::Drag, to.0, to.1);
        screen(app);
        assert!(app.copied.is_none(), "copied before the release");
        mouse(app, MouseKind::Up, to.0, to.1);
        screen(app);
        app.copied.take()
    }

    #[test]
    fn releasing_a_drag_copies_without_wraps_or_gutter() {
        for provider in ProviderId::ALL {
            let mut app = chat(
                provider,
                "alpha beta gamma delta epsilon zeta eta theta iota\n\n- omega last",
            );
            let rows = screen(&mut app);
            let from = (0, find(&rows, "alpha").1);
            let (x, y) = find(&rows, "omega");
            let text = drag(&mut app, from, (x + 4, y)).unwrap();
            let (first, rest) = text.split_once('\n').unwrap();
            assert_eq!(first, "alpha beta gamma delta epsilon zeta eta theta iota");
            assert!(rest.ends_with("omega"), "{text:?}");

            app.copy_done(&text, true);
            let shown = screen(&mut app).join("\n").to_lowercase();
            assert!(shown.contains("copied"), "{shown}");
            // Only OpenCode drops the highlight, the others wait for a key.
            assert_eq!(app.selection.is_none(), provider == ProviderId::OpencodeGo);
            app.handle_input(InputEvent::Paste("x".into()));
            assert!(app.selection.is_none());
        }
    }

    #[test]
    fn a_click_copies_nothing_and_a_double_click_copies_a_word() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "open src/main.rs, please");
            let (x, y) = find(&screen(&mut app), "main");
            let mut click = || {
                mouse(&mut app, MouseKind::Down, x, y);
                mouse(&mut app, MouseKind::Up, x, y);
                screen(&mut app);
                app.copied.take()
            };
            assert_eq!(click(), None);
            let (second, third) = (click(), click());
            if provider == ProviderId::OpencodeGo {
                assert_eq!((second, third), (None, None));
            } else {
                assert_eq!(second.as_deref(), Some("src/main.rs"));
                assert_eq!(third.as_deref(), Some("open src/main.rs, please"));
            }
        }
    }

    #[test]
    fn opencode_and_antigravity_chats_open_with_their_header() {
        for provider in [ProviderId::OpencodeGo, ProviderId::Antigravity] {
            let mut app = App::new();
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            app.path = "~/dev/dani".into();
            let theme = theme::active(provider, app.theme_choice);
            let (lines, _) = provider_lines(&app, theme, 80);
            assert!(lines[1].to_string().contains("dani v"), "{provider:?}: {:?}", lines[1]);
            let model = catalog::default_model(provider).short;
            let model_line = format!("{model} · {}", provider.label());
            assert!(
                lines[2].to_string().contains(&model_line),
                "{provider:?}: {:?}",
                lines[2]
            );
            assert!(lines[3].to_string().contains("~/dev/dani"), "{provider:?}: {:?}", lines[3]);

            let painted: Vec<Color> = lines[1..=3]
                .iter()
                .flat_map(|line| line.spans.iter())
                .filter(|span| matches!(span.content.as_ref(), "▀" | "▄"))
                .filter_map(|span| span.style.fg)
                .collect();
            assert!(painted.len() > 10, "{provider:?}: header mark missing");
            if provider == ProviderId::OpencodeGo {
                assert!(painted.iter().all(|&color| color == theme.accent), "{painted:?}");
            } else {
                let rgb = |color: Color| match color {
                    Color::Rgb(r, g, b) => (r, g, b),
                    _ => panic!("rainbow cell without RGB: {color:?}"),
                };
                let cells: Vec<_> = painted.into_iter().map(rgb).collect();
                assert!(cells.iter().any(|&(r, g, b)| g > r.saturating_add(30) && g > b.saturating_add(40)), "green missing");
                assert!(cells.iter().any(|&(r, g, b)| r > 180 && g < 150 && b < 120), "red missing");
                assert!(cells.iter().any(|&(r, _, b)| b > r.saturating_add(40) && b > 120), "blue missing");
            }
        }
    }

    #[test]
    fn copying_wrapped_header_lines_joins_them_without_breaks() {
        let long_path = "/home/mlovera/dev/worktrees/dani/a-long-header-path-that-wraps";
        let long_model = "a-very-long-model-name-for-wrapping-test";
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.model = long_model.into();
            app.path = long_path.into();
            let rows = screen(&mut app);
            let (mx, my) = find(&rows, long_model);
            let (_, py) = find(&rows, "/home/mlovera");
            assert!(py > my, "{provider:?}: path should follow the model line: {rows:#?}");

            let expected_model = format!("{long_model} · {}", provider.label());
            let model = drag(&mut app, (mx, my), (39, py - 1)).unwrap();
            assert_eq!(model, expected_model, "{provider:?}: {model:?}");

            let rows = screen(&mut app);
            let (px, py) = find(&rows, "/home/mlovera");
            let blank = rows[py as usize..]
                .iter()
                .position(|row| row.trim().is_empty())
                .expect("blank line after the header");
            let last = py + blank as u16 - 1;
            let path = drag(&mut app, (px, py), (39, last)).unwrap();
            assert_eq!(path, long_path, "{provider:?}: {path:?}");
        }
    }

    #[test]
    fn copying_the_whole_wrapped_header_has_no_blank_lines() {
        let long_path = "/home/mlovera/dev/worktrees/dani/a-long-header-path-that-wraps";
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.model = catalog::default_model(provider).id;
            app.path = long_path.into();
            let rows = screen(&mut app);
            let (x, y) = find(&rows, "dani v");
            let (_, path_y) = find(&rows, "/home/mlovera");
            let blank = rows[path_y as usize..]
                .iter()
                .position(|row| row.trim().is_empty())
                .expect("blank line after the header");
            let last = path_y + blank as u16 - 1;
            let text = drag(&mut app, (x, y), (39, last)).unwrap();
            let expected = format!(
                "dani v{}\n{} · {}\n{long_path}",
                env!("CARGO_PKG_VERSION"),
                model_short(&app),
                provider.label(),
            );
            assert_eq!(text, expected, "{provider:?}: {rows:#?}");

            // Real blank lines below the header stay in copied text.
            let rows = screen(&mut app);
            let (_, hi_y) = find(&rows, "hi");
            let text = drag(&mut app, (x, y), (39, hi_y)).unwrap();
            assert!(text.starts_with(&format!("{expected}\n\n")), "{provider:?}: {text:?}");
            assert!(text.ends_with("\n\nhi"), "{provider:?}: {text:?}");
        }
    }

    #[test]
    fn selecting_a_header_line_skips_the_logo() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.path = "~/dev/dani".into();
            let rows = screen(&mut app);
            assert!(rows.iter().any(|row| row.contains("dani v")), "{provider:?}: {rows:#?}");

            let (x, y) = find(&rows, "dani v");
            let title = drag(&mut app, (x, y), (39, y)).unwrap();
            assert_eq!(
                title,
                format!("dani v{}", env!("CARGO_PKG_VERSION")),
                "{provider:?}: {title:?}"
            );

            let rows = screen(&mut app);
            let (x, y) = find(&rows, "~/dev/dani");
            let path = drag(&mut app, (x, y), (39, y)).unwrap();
            assert_eq!(path, "~/dev/dani", "{provider:?}: {path:?}");
        }
    }

    #[test]
    fn selection_stays_on_its_text_while_scrolling() {
        let text: Vec<String> = (0..60).map(|n| format!("- item{n:02}")).collect();
        for provider in ProviderId::ALL {
            let mut app = chat(provider, &text.join("\n"));
            let (x, y) = find(&screen(&mut app), "item59");
            mouse(&mut app, MouseKind::Down, x + 5, y);
            mouse(&mut app, MouseKind::Drag, x, 0);
            for _ in 0..30 {
                screen(&mut app);
                app.drag_scroll();
            }
            let rows = screen(&mut app);
            let top = rows[0].trim().trim_start_matches(|ch: char| !ch.is_alphabetic()).to_string();
            mouse(&mut app, MouseKind::Up, x, 0);
            screen(&mut app);
            let copied = app.copied.take().unwrap();
            assert!(copied.starts_with(&top), "{top}: {copied}");
            assert!(copied.ends_with("item59"), "{copied}");
            assert!(copied.lines().count() > 40, "{copied}");
        }
    }

    #[test]
    fn input_and_popups_can_be_copied() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            let input = "abcdefghij klmnopqrst uvwxyz 0123456789 end";
            app.input = input.into();
            screen(&mut app);
            let area = app.input_area;
            let end = (area.right() - 1, area.bottom() - 1);
            assert_eq!(drag(&mut app, (area.x, area.y), end).as_deref(), Some(input));

            app.input = "/mod".into();
            let rows = screen(&mut app);
            let (x, y) = find(&rows, "/model");
            let copied = drag(&mut app, (x, y), (39, y)).unwrap();
            assert!(copied.starts_with("/model") && !copied.contains('│'), "{copied}");
        }
    }

    fn slash_screen(app: &mut App, width: u16, height: u16) -> (Vec<String>, ratatui::buffer::Buffer) {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let rows = (0..height)
            .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect::<String>())
            .map(|row| row.trim_end().to_string())
            .collect();
        (rows, buffer)
    }

    #[test]
    fn slash_list_is_two_plain_columns_above_the_prompt() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.input = "/mod".into();
            app.slash_selected = 1;
            let theme = theme::active(provider, app.theme_choice);
            let (rows, buffer) = slash_screen(&mut app, 100, 20);
            let top = app.prompt_top;
            assert_eq!(app.overlay.get(), Rect::new(0, top - 2, 100, 2), "{provider:?}");
            let row = |name: &str, text: &str| format!("{name:<40}{text}");
            assert_eq!(
                rows[top as usize - 2..top as usize],
                [
                    row("    /model [name]", "Choose a model for the current provider"),
                    row("  ❯ /mode", "Change the provider agent mode"),
                ]
            );
            for (y, color) in [(top - 2, theme.muted), (top - 1, theme.accent2)] {
                for x in [4, 40] {
                    assert_eq!((buffer[(x, y)].fg, buffer[(x, y)].bg), (color, theme.bg));
                }
            }
            assert_eq!(buffer[(2, top - 1)].fg, theme.accent2);
            if provider == ProviderId::Claude {
                assert!(rows[top as usize].starts_with("───"), "{rows:#?}");
                assert!(rows[top as usize + 1].starts_with("❯ /mod"), "{rows:#?}");
            }
        }
    }

    #[test]
    fn slash_descriptions_wrap_to_two_rows_and_end_with_an_ellipsis() {
        let theme = theme::active(ProviderId::Claude, 1);
        let item = |description, width| -> Vec<String> {
            let command = SlashCommand { name: "/review", arg: Some("[pr]"), description };
            slash_item(&command, false, width, theme).iter().map(Line::to_string).collect()
        };
        assert_eq!(item("Short", 50), [format!("{:<20}Short", "    /review [pr]")]);

        let long = item("Review the current diff for bugs and then clean up whatever is left", 50);
        assert_eq!(long.len(), 2);
        assert!(long[1].starts_with(&" ".repeat(20)) && long[1].ends_with('…'), "{long:?}");
        assert!(long.iter().all(|row| row.chars().count() < 50), "{long:?}");

        // No room for the argument, then none for the description either.
        assert_eq!(item("Short", 34), [format!("{:<15}Short", "    /review")]);
        assert_eq!(item("Short", 20), ["    /review [pr]"]);
    }

    #[test]
    fn slash_list_keeps_the_selected_command_whole_while_scrolling() {
        for provider in ProviderId::ALL {
            for (width, height) in [(100, 20), (40, 20), (40, 10), (20, 12), (8, 8)] {
                let mut app = chat(provider, "hi");
                app.input = "/".into();
                let theme = theme::active(provider, app.theme_choice);
                for command in &SLASH_COMMANDS {
                    let (_, buffer) = slash_screen(&mut app, width, height);
                    let area = app.overlay.get();
                    assert_eq!(area.bottom(), app.prompt_top);
                    assert!(area.height <= SLASH_ROWS);
                    let lit: Vec<String> = (area.y..area.bottom())
                        .filter(|&y| buffer[(4, y)].fg == theme.accent2)
                        .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
                        .collect();
                    let item = slash_item(command, true, width as usize, theme);
                    let name: String = command.name.chars().take(width as usize - 4).collect();
                    assert!(lit[0].starts_with(&format!("  ❯ {name}")), "{lit:?}");
                    assert_eq!(lit.len(), item.len().min(area.height as usize), "{lit:?}");
                    app.handle_input(InputEvent::Key(crossterm::event::KeyCode::Down.into()));
                }
                assert_eq!(app.slash_selected, 0);
            }
        }
    }

    #[test]
    fn settings_popup_never_shows_the_key() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            let env = Some("sk-or-v1-testsecret0000wxyz".to_string());
            let mut settings = Settings::new(None, env);
            settings.section = SettingsSection::OpenRouter;
            settings.focus = SettingsFocus::Pane;
            settings.input = "sk-or-v1-testdraft".into();
            app.settings = Some(settings);
            let rows = screen_at(&mut app, 80, 24).join("\n");
            assert!(rows.contains("env (sk-or-v1-…wxyz)"), "{rows}");
            assert!(rows.contains(&"•".repeat(18)), "{rows}");
            assert!(rows.contains("[ Save ]"), "{rows}");
            assert!(!rows.contains("secret") && !rows.contains("draft"), "{rows}");
        }
    }

    #[test]
    fn settings_popup_keeps_wrapped_file_and_result_visible() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            let mut settings = Settings::new(
                Some(std::path::PathBuf::from(
                    "/home/someone/very/long/path/to/config/credentials.toml",
                )),
                None,
            );
            settings.section = SettingsSection::OpenRouter;
            settings.focus = SettingsFocus::Pane;
            settings.input = "sk-or-v1-testdraft".into();
            settings.result =
                Some("Could not save the OpenRouter key: invalid TOML file".to_string());
            app.settings = Some(settings);
            let rows = screen_at(&mut app, 80, 24).join("\n");
            assert!(rows.contains("[ Save ]"), "{provider:?}: {rows}");
            assert!(rows.contains("Could not save"), "{provider:?}: {rows}");
            assert!(rows.contains("invalid TOML"), "{provider:?}: {rows}");
        }
    }

    #[test]
    fn settings_task_section_lists_options_and_survives_tiny_terminals() {
        let mut app = chat(ProviderId::Claude, "hi");
        let settings =
            Settings::with_config(None, None, None, crate::config::TaskSettings::default());
        app.settings = Some(settings);
        let rows = screen_at(&mut app, 90, 24).join("\n");
        for text in [
            "Task settings",
            "OpenRouter API key",
            "Default model for general",
            "Default model for coder",
            "Default model for reviewer",
            "default (provider default)",
            "Auto squash merge after reviewer approval",
            "Auto clean worktree after PR is merged",
            "Off",
            "[ Save ]",
        ] {
            assert!(rows.contains(text), "missing {text:?}:\n{rows}");
        }
        assert!(app.overlay.get().width > 0 && app.overlay.get().height > 0);

        // On a short terminal the selected control scrolls into view.
        {
            let settings = app.settings.as_mut().unwrap();
            settings.task_control = 4;
            settings.focus = SettingsFocus::Pane;
            settings.tasks.auto_clean_worktree = true;
            let rows = screen_at(&mut app, 60, 12).join("\n");
            assert!(rows.contains("Auto clean worktree"), "{rows}");
            assert!(rows.contains("On"), "{rows}");
            assert!(!rows.contains("[ Save ]") || rows.contains("ctrl+s save"), "{rows}");
        }
        app.settings.as_mut().unwrap().open_task_picker(TaskControl::CoderModel);
        for (width, height) in [(1, 1), (8, 4), (20, 6), (40, 12), (40, 20), (90, 24)] {
            let _ = screen_at(&mut app, width, height);
        }
    }

    #[test]
    fn jump_to_bottom_pill_shows_only_while_scrolled_up() {
        let text: Vec<String> = (0..60).map(|n| format!("- item{n:02}")).collect();
        for provider in ProviderId::ALL {
            let mut app = chat(provider, &text.join("\n"));
            let rows = screen(&mut app);
            assert!(
                !rows.iter().any(|row| row.contains("Jump to bottom")),
                "{provider:?}: {rows:#?}"
            );
            assert_eq!(app.jump_area.get(), Rect::default(), "{provider:?}");

            app.scroll = 10;
            let rows = screen(&mut app);
            let pill = rows
                .iter()
                .position(|row| row.contains("Jump to bottom (alt+g) ↓"))
                .unwrap_or_else(|| panic!("{provider:?}: {rows:#?}"));
            // Near the bottom of the transcript, not over the input or footer.
            assert!(pill >= 10 && pill < 20, "{provider:?}: {pill}\n{rows:#?}");
            let area = app.jump_area.get();
            assert_eq!(area.y as usize + 1, pill, "{provider:?}");
            assert!(area.width > 0 && area.height == 3, "{provider:?}: {area:?}");

            app.scroll = 0;
            let rows = screen(&mut app);
            assert!(
                !rows.iter().any(|row| row.contains("Jump to bottom")),
                "{provider:?}: {rows:#?}"
            );
            assert_eq!(app.jump_area.get(), Rect::default(), "{provider:?}");
        }
    }

    #[test]
    fn clicking_the_jump_to_bottom_pill_jumps_and_clears_selection() {
        let text: Vec<String> = (0..60).map(|n| format!("- item{n:02}")).collect();
        for provider in ProviderId::ALL {
            for streaming in [false, true] {
                let mut app = chat(provider, &text.join("\n"));
                app.input = "draft".into();
                app.scroll = 10;
                app.streaming = streaming;
                let rows = screen(&mut app);
                let pill = app.jump_area.get();
                assert!(!pill.is_empty(), "{provider:?}: {rows:#?}");

                // Clicking transcript text starts a selection as before.
                let (x, y) = find(&rows, "item");
                assert!(!pill.contains((x, y).into()), "{provider:?}");
                mouse(&mut app, MouseKind::Down, x, y);
                assert!(app.selection.is_some(), "{provider:?}");
                assert_eq!(app.scroll, 10, "{provider:?}");

                // Clicking the pill jumps, clears that selection and starts
                // no new one.
                let (px, py) = (pill.x + 1, pill.y);
                mouse(&mut app, MouseKind::Down, px, py);
                assert_eq!(app.scroll, 0, "{provider:?} streaming={streaming}");
                assert!(app.selection.is_none(), "{provider:?} streaming={streaming}");
                assert_eq!(app.input, "draft", "{provider:?}");
                assert_eq!(app.streaming, streaming, "{provider:?}");
                assert!(app.queue.is_empty(), "{provider:?}");
                mouse(&mut app, MouseKind::Up, px, py);
                assert!(app.selection.is_none(), "{provider:?}");

                let rows = screen(&mut app);
                assert_eq!(app.jump_area.get(), Rect::default(), "{provider:?}");
                assert!(
                    !rows.iter().any(|row| row.contains("Jump to bottom")),
                    "{provider:?}: {rows:#?}"
                );
            }
        }
    }

    #[test]
    fn clicking_the_pill_under_an_overlay_does_not_jump() {
        let text: Vec<String> = (0..60).map(|n| format!("- item{n:02}")).collect();
        for provider in ProviderId::ALL {
            let mut app = chat(provider, &text.join("\n"));
            app.scroll = 10;
            screen(&mut app);
            app.settings = Some(Settings::new(None, None));
            slash_screen(&mut app, 40, 20);
            let pill = app.jump_area.get();
            let overlay = app.overlay.get();
            let (px, py) = (pill.x + pill.width / 2, pill.y);
            assert!(!pill.is_empty(), "{provider:?}");
            assert!(
                overlay.contains((px, py).into()),
                "{provider:?}: overlay {overlay:?} pill {pill:?}"
            );

            mouse(&mut app, MouseKind::Down, px, py);
            assert_eq!(app.scroll, 10, "{provider:?}");
            assert!(app.settings.is_some(), "{provider:?}");
        }
    }

    #[test]
    fn jump_area_is_cleared_when_the_pill_is_not_drawn() {
        let text: Vec<String> = (0..60).map(|n| format!("- item{n:02}")).collect();
        for provider in ProviderId::ALL {
            let mut app = chat(provider, &text.join("\n"));
            app.scroll = 10;
            screen(&mut app);
            assert!(!app.jump_area.get().is_empty(), "{provider:?}");

            // Back at the bottom the pill is gone.
            app.scroll = 0;
            screen(&mut app);
            assert_eq!(app.jump_area.get(), Rect::default(), "{provider:?}");

            // Too narrow for the label.
            app.scroll = 10;
            let mut terminal = Terminal::new(TestBackend::new(20, 20)).unwrap();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            assert!(app.scroll > 0, "{provider:?}");
            assert_eq!(app.jump_area.get(), Rect::default(), "{provider:?}");

            // Short transcripts clamp scroll to zero and hide the pill too.
            let mut app = chat(provider, "hi");
            app.scroll = 10;
            screen(&mut app);
            assert_eq!(app.scroll, 0, "{provider:?}");
            assert_eq!(app.jump_area.get(), Rect::default(), "{provider:?}");
        }
    }

    #[test]
    fn jump_to_bottom_pill_looks_like_a_button() {
        let text: Vec<String> = (0..60).map(|n| format!("- item{n:02}")).collect();
        for provider in ProviderId::ALL {
            let mut app = chat(provider, &text.join("\n"));
            app.scroll = 10;
            let theme = theme::active(provider, app.active_theme_choice());
            let (_, buffer) = slash_screen(&mut app, 40, 20);
            let pill = app.jump_area.get();
            assert!(!pill.is_empty(), "{provider:?}");
            assert_eq!(pill.height, 3, "{provider:?}");
            assert_outlined(&buffer, pill, JUMP_TO_BOTTOM, theme);

            // One row on a short transcript, still outlined.
            let (_, buffer) = slash_screen(&mut app, 40, 9);
            let pill = app.jump_area.get();
            assert_eq!(pill.height, 1, "{provider:?}");
            assert_outlined(&buffer, pill, JUMP_TO_BOTTOM, theme);
        }
    }

    /// `area` holds exactly the button: accent outline at its edges, readable
    /// label inside, all on the theme background.
    fn assert_outlined(buffer: &ratatui::buffer::Buffer, area: Rect, label: &str, theme: Theme) {
        let boxed = area.height == 3;
        let y = area.y + area.height / 2;
        let row: String = (area.x..area.right()).map(|x| buffer[(x, y)].symbol()).collect();
        let expected = if boxed { format!("│ {label} │") } else { format!("[ {label} ]") };
        assert_eq!(row, expected);
        for at in area.positions() {
            assert_eq!(buffer[at].bg, theme.bg, "{at:?}");
        }
        let first = &buffer[(area.x, area.y)];
        let last = &buffer[(area.right() - 1, area.bottom() - 1)];
        assert_eq!((first.fg, last.fg), (theme.accent, theme.accent));
        if boxed {
            assert_eq!((first.symbol(), last.symbol()), ("╭", "╯"));
        }
        let text = &buffer[(area.x + 2, y)];
        assert_eq!(text.fg, theme.fg);
        assert!(text.modifier.contains(Modifier::BOLD));
    }

    #[test]
    fn settings_save_button_is_a_plain_label_in_every_section() {
        for provider in ProviderId::ALL {
            for section in SettingsSection::ALL {
                let mut app = chat(provider, "hi");
                let theme = theme::active(provider, app.active_theme_choice());
                let mut settings = Settings::new(None, None);
                settings.section = section;
                app.settings = Some(settings);
                for height in [24, 16] {
                    let (_, buffer) = slash_screen(&mut app, 90, height);
                    let save = app.settings.as_ref().unwrap().save_area.get();
                    assert_eq!(save.height, 1, "{provider:?}");
                    let row: String = (save.x..save.right())
                        .map(|x| buffer[(x, save.y)].symbol())
                        .collect();
                    assert_eq!(row, SAVE, "{provider:?} {section:?}");
                    for at in save.positions() {
                        assert_eq!(buffer[at].bg, theme.panel, "{provider:?} {at:?}");
                    }
                    let text = &buffer[(save.x + 2, save.y)];
                    assert_eq!(text.fg, theme.fg, "{provider:?} {section:?}");
                    assert!(text.modifier.contains(Modifier::BOLD));
                }
            }
        }
    }

    #[test]
    fn newest_prompt_and_queue_are_visible_in_every_layout() {
        for provider in ProviderId::ALL {
            let mut app = App::new();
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
                    untrusted_nonce: None,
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
                    untrusted_nonce: None,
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
    fn input_cursor_is_drawn_at_the_text_position_in_every_layout() {
        for provider in ProviderId::ALL {
            let mut terminal = Terminal::new(TestBackend::new(24, 20)).unwrap();
            let mut app = chat(provider, "hi");

            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let area = app.input_area;
            assert_eq!(
                terminal.backend().cursor_position(),
                (area.x + 2, area.y).into(),
                "{provider:?}"
            );

            app.input = "abc\ndef".into();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let area = app.input_area;
            assert_eq!(
                terminal.backend().cursor_position(),
                (area.x + 5, area.y + 1).into(),
                "{provider:?}"
            );

            app.input.home();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            assert_eq!(
                terminal.backend().cursor_position(),
                (area.x + 2, area.y + 1).into(),
                "{provider:?}"
            );

            // A row longer than the box soft-wraps and the cursor follows it.
            let avail = (area.width as usize).saturating_sub(3).max(1);
            app.input = "x".repeat(avail + 2).into();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let area = app.input_area;
            assert_eq!(
                terminal.backend().cursor_position(),
                (area.x + 4, area.y + 1).into(),
                "{provider:?}"
            );

            // Just before the character that wraps, the cursor starts the next row.
            app.input.home();
            for _ in 0..avail {
                app.input.right();
            }
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            assert_eq!(
                terminal.backend().cursor_position(),
                (area.x + 2, area.y + 1).into(),
                "{provider:?}"
            );
        }
    }

    #[test]
    fn the_mic_sits_right_of_the_text_in_every_layout() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.voice_ready = true;
            app.input = "x".repeat(150).into();
            let mut terminal = Terminal::new(TestBackend::new(40, 20)).unwrap();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let (text, mic) = (app.input_area, app.mic_area);
            let full_right = app.screen_area.right();
            assert_eq!(text.right() + MIC_WIDTH, full_right, "{provider:?}");
            assert_eq!((mic.width, mic.height), (MIC_ICON_W, MIC_ICON_H), "{provider:?}");
            assert_eq!(mic.y, text.y - 1, "{provider:?}");
            assert_eq!(mic.right() + MIC_ARC_W, full_right, "{provider:?}");
            let buffer = terminal.backend().buffer();
            // Every typed character is still on screen, none under the mic or its animation strip.
            let typed = |area: Rect| {
                area.positions().filter(|&at| buffer[at].symbol() == "x").count()
            };
            assert_eq!(typed(text), 150, "{provider:?}");
            assert_eq!(typed(mic), 0, "{provider:?}");
            let strip = Rect { width: MIC_WIDTH, height: text.height, ..Rect { x: text.right(), ..text } };
            assert_eq!(typed(strip), 0, "{provider:?}");
        }
    }

    /// The cells of the mic and its waves, row by row, read off the screen.
    fn mic_cells(app: &mut App) -> [Vec<ratatui::buffer::Cell>; 2] {
        let mut terminal = Terminal::new(TestBackend::new(40, 20)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        let mic = app.mic_area;
        [mic.y, mic.y + 1].map(|y| {
            (mic.x - MIC_ARC_W..mic.right() + MIC_ARC_W).map(|x| buffer[(x, y)].clone()).collect()
        })
    }

    fn glyphs(cells: &[ratatui::buffer::Cell]) -> String {
        cells.iter().map(|cell| cell.symbol()).collect()
    }

    const MIC_RED: Color = Color::Rgb(255, 75, 62);

    #[test]
    fn the_mic_draws_each_state_on_every_theme() {
        for provider in ProviderId::ALL {
            for choice in 0..theme::THEMES.len() {
                for (ready, listening) in [(true, false), (true, true), (false, false)] {
                    let mut app = chat(provider, "hi");
                    app.theme_choice = choice;
                    app.voice_ready = ready;
                    app.voice = listening.then(crate::voice::Voice::idle);
                    app.tick = MIC_PULSE / 2;
                    let theme = theme::active(provider, choice);
                    let background =
                        if provider == ProviderId::OpencodeGo { theme.panel } else { theme.bg };
                    let [top, bottom] = mic_cells(&mut app);
                    let label = format!("{provider:?} {choice} {ready} {listening}");
                    let expected = match (ready, listening) {
                        (true, false) => ["  ╭╮  ", " ╰┴┴╯ "],
                        (true, true) => ["( ╭╮ )", " ╰┴┴╯ "],
                        _ => ["  ╭╱  ", " ╰╱┴╯ "],
                    };
                    assert_eq!([glyphs(&top), glyphs(&bottom)], expected, "{label}");
                    // One flat colour for the whole mic, apart from the slash.
                    let body = top[2].fg;
                    assert_ne!(body, background, "{label}");
                    for cell in [&bottom[1], &bottom[3], &bottom[4]] {
                        assert_eq!(cell.fg, body, "{label}");
                    }
                    if ready {
                        assert_eq!((top[3].fg, bottom[2].fg), (body, body), "{label}");
                    } else {
                        assert_ne!(body, theme.muted, "{label}: not dimmed");
                        assert_eq!(top[3].fg, bottom[2].fg, "{label}");
                        assert!(matches!(top[3].fg, Color::Rgb(r, g, _) if r > 3 * g), "{label}");
                    }
                    if listening {
                        for color in [body, top[0].fg, top[5].fg] {
                            let Color::Rgb(r, g, b) = color else { panic!("{label}") };
                            assert!(g > r && g > b, "{label}: not green");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_waves_pulse_smoothly() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.voice_ready = true;
            app.voice = Some(crate::voice::Voice::idle());
            let frames: Vec<i32> = (0..=MIC_PULSE)
                .map(|tick| {
                    app.tick = tick;
                    let [top, _] = mic_cells(&mut app);
                    assert_eq!(top[0].fg, top[5].fg, "{provider:?}");
                    match top[0].fg {
                        Color::Rgb(_, g, _) => i32::from(g),
                        other => panic!("{other:?}"),
                    }
                })
                .collect();
            assert!(frames.windows(2).all(|w| (w[1] - w[0]).abs() <= 12), "{provider:?}: {frames:?}");
            assert_eq!(frames.first(), frames.last(), "{provider:?}");
            assert!(frames[MIC_PULSE as usize / 2] > frames[0] + 60, "{provider:?}: {frames:?}");
        }
    }

    #[test]
    fn the_layout_is_the_same_in_every_mic_state() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.input = "x".repeat(60).into();
            screen(&mut app);
            let muted = (app.input_area, app.mic_area, app.transcript_area);
            assert!(!app.mic_area.is_empty(), "{provider:?}");
            app.voice_ready = true;
            screen(&mut app);
            assert_eq!((app.input_area, app.mic_area, app.transcript_area), muted, "{provider:?}");
            app.voice = Some(crate::voice::Voice::idle());
            screen(&mut app);
            assert_eq!((app.input_area, app.mic_area, app.transcript_area), muted, "{provider:?}");
            app.toggle_voice();
            assert!(screen(&mut app).concat().contains('⋯'), "{provider:?}");
            assert_eq!((app.input_area, app.mic_area, app.transcript_area), muted, "{provider:?}");
        }
    }

    #[test]
    fn clicking_the_muted_mic_points_to_settings_without_recording() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            assert!(mic_cells(&mut app).concat().iter().any(|cell| cell.fg == MIC_RED), "{provider:?}");
            let at = app.mic_area;
            mouse(&mut app, MouseKind::Down, at.x + MIC_ICON_W / 2, at.y + 1);
            assert!(app.voice.is_none(), "{provider:?}");
            assert!(app.active_notice().is_some_and(|notice| notice.contains("/settings")), "{provider:?}");
        }
    }

    #[test]
    fn clicking_the_mic_stops_listening_and_it_animates_meanwhile() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.voice_ready = true;
            app.voice = Some(crate::voice::Voice::idle());
            let first = screen(&mut app).concat();
            app.tick += 4;
            assert_eq!(first, screen(&mut app).concat(), "{provider:?}: only colours change");
            let at = app.mic_area;
            // The waves beside the icon is not part of the button.
            mouse(&mut app, MouseKind::Down, at.x - 1, at.y + 1);
            assert!(app.voice.as_ref().is_some_and(crate::voice::Voice::listening), "{provider:?}");
            mouse(&mut app, MouseKind::Down, at.x + MIC_ICON_W / 2, at.y + 1);
            assert!(!app.voice.as_ref().is_some_and(crate::voice::Voice::listening), "{provider:?}");
        }
    }

    #[test]
    fn the_mic_keeps_working_on_narrow_terminals() {
        for provider in ProviderId::ALL {
            let first = match provider {
                ProviderId::OpencodeGo => 15,
                _ => 14,
            };
            for width in [2, 8, 12, first - 1, first, first + 4, 40] {
                let mut app = chat(provider, "hi");
                app.voice_ready = true;
                app.input = "a long enough draft to wrap on narrow screens".into();
                let mut terminal = Terminal::new(TestBackend::new(width, 12)).unwrap();
                terminal.draw(|frame| draw(frame, &mut app)).unwrap();
                let area = app.input_area;
                assert!(area.width > 0, "{provider:?} width {width}");
                let shown = !app.mic_area.is_empty();
                assert_eq!(shown, width >= first, "{provider:?} width {width}");
                if shown {
                    assert_eq!(app.mic_area.width, MIC_ICON_W, "{provider:?} width {width}");
                    assert_eq!(app.mic_area.height, MIC_ICON_H, "{provider:?} width {width}");
                    assert_eq!(app.mic_area.right() + MIC_ARC_W, app.screen_area.right(), "{provider:?} width {width}");
                    let frame_width = app.screen_area.width
                        - u16::from(provider == ProviderId::OpencodeGo);
                    assert_eq!(area.width + MIC_WIDTH, frame_width, "{provider:?} width {width}");
                }
                let cursor = terminal.backend().cursor_position();
                assert!(
                    cursor.x >= area.x && cursor.x < area.right() && cursor.y >= area.y && cursor.y < area.bottom(),
                    "{provider:?} width {width}: {cursor:?} outside {area:?}"
                );
            }
        }
    }

    #[test]
    fn the_slash_popup_leaves_the_mic_intact() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.voice_ready = true;
            app.input = "/mod".into();
            let mut terminal = Terminal::new(TestBackend::new(40, 20)).unwrap();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let mic = app.mic_area;
            assert!(!mic.is_empty(), "{provider:?}");
            let overlay = app.overlay.get();
            assert!(!overlay.is_empty(), "{provider:?}: slash popup did not open");
            assert!(
                overlay.y + overlay.height <= mic.y || overlay.y >= mic.y + mic.height,
                "{provider:?}: overlay {overlay:?} covers mic {mic:?}"
            );
            let buffer = terminal.backend().buffer();
            let head: String = (mic.x..mic.right()).map(|x| buffer[(x, mic.y)].symbol()).collect();
            assert_eq!(head, MIC[0], "{provider:?}");
        }
    }

    #[test]
    fn notices_and_attachments_stay_clear_of_the_mic() {
        let img = crate::images::load_from_path(std::path::Path::new("assets/logo-pixel.png"), 1)
            .unwrap();
        for provider in ProviderId::ALL {
            for notice in [true, false] {
                let mut app = chat(provider, "hi");
                app.voice_ready = true;
                app.input = String::new().into();
                if notice {
                    app.set_notice("install arecord (alsa-utils) or pw-record (pipewire)".into());
                } else {
                    let mut draft = img.clone();
                    draft.id = 2;
                    draft.label = "a-very-long-attachment-name-that-reaches-the-right-edge.png".into();
                    app.attachments = vec![draft];
                }
                let mut terminal = Terminal::new(TestBackend::new(40, 20)).unwrap();
                terminal.draw(|frame| draw(frame, &mut app)).unwrap();
                let mic = app.mic_area;
                assert!(!mic.is_empty(), "{provider:?} notice={notice}");
                let buffer = terminal.backend().buffer();
                let row = |dy: u16| -> String {
                    (mic.x..mic.right()).map(|x| buffer[(x, mic.y + dy)].symbol()).collect()
                };
                assert_eq!(row(0), MIC[0], "{provider:?} notice={notice}");
                assert_eq!(row(1), MIC[1], "{provider:?} notice={notice}");
                let shown: String = (0..20u16)
                    .flat_map(|y| (0..40u16).map(move |x| (x, y)))
                    .map(|(x, y)| buffer[(x, y)].symbol())
                    .collect();
                if notice {
                    assert!(shown.contains("install arecord"), "{provider:?}: notice missing");
                } else {
                    assert!(shown.contains("[Image #2"), "{provider:?}: badge missing");
                }
            }
        }
    }

    #[test]
    fn attachment_lines_fit_the_width() {
        let img = crate::images::load_from_path(std::path::Path::new("assets/logo-pixel.png"), 1)
            .unwrap();
        let theme = theme::active(ProviderId::Claude, 0);
        for with_attachments in [false, true] {
            let mut app = chat(ProviderId::Claude, "hi");
            app.input = String::new().into();
            if with_attachments {
                app.attachments = (1..=8)
                    .map(|id| {
                        let mut draft = img.clone();
                        draft.id = id;
                        draft.label = "a-very-long-label-for-width-testing.png".into();
                        draft
                    })
                    .collect();
            } else {
                app.set_notice("install arecord (alsa-utils) or pw-record (pipewire)".into());
            }
            for width in 0..=60u16 {
                for line in attachment_lines(&app, theme, width) {
                    assert!(line.width() <= width as usize, "width {width}: {line:?}");
                }
            }
        }
    }

    #[test]
    fn the_mic_hides_when_its_rows_do_not_fit_in_a_short_terminal() {
        for provider in ProviderId::ALL {
            for long in [false, true] {
                for height in [1, 2, 3, 4, 5, 6, 12] {
                    let mut app = chat(provider, "hi");
                    app.voice_ready = true;
                    if long {
                        app.input = "x".repeat(200).into();
                    }
                    let mut terminal = Terminal::new(TestBackend::new(40, height)).unwrap();
                    terminal.draw(|frame| draw(frame, &mut app)).unwrap();
                    let mic = app.mic_area;
                    let frame_width = app.screen_area.width
                        - u16::from(provider == ProviderId::OpencodeGo);
                    if mic.is_empty() {
                        assert_eq!(
                            app.input_area.width, frame_width,
                            "{provider:?} h={height} long={long}"
                        );
                    } else {
                        assert!(
                            mic.x >= app.screen_area.x
                                && mic.right() <= app.screen_area.right()
                                && mic.y >= app.screen_area.y
                                && mic.bottom() <= app.screen_area.bottom(),
                            "{provider:?} h={height} long={long}: mic {mic:?} outside {:?}",
                            app.screen_area
                        );
                        assert_eq!(
                            app.input_area.width + MIC_WIDTH, frame_width,
                            "{provider:?} h={height} long={long}"
                        );
                        let buffer = terminal.backend().buffer();
                        let head: String =
                            (mic.x..mic.right()).map(|x| buffer[(x, mic.y)].symbol()).collect();
                        assert_eq!(head, MIC[0], "{provider:?} h={height} long={long}");
                    }
                }
            }
        }
    }

    #[test]
    fn the_mic_width_is_part_of_the_input_wrap_and_cursor() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            let mut terminal = Terminal::new(TestBackend::new(40, 20)).unwrap();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let full = app.screen_area.right() - app.input_area.x;

            app.voice_ready = true;
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let area = app.input_area;
            assert_eq!(area.width, full - MIC_WIDTH, "{provider:?}");
            let avail = (area.width as usize).saturating_sub(3);

            app.input = "x".repeat(avail).into();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let area = app.input_area;
            assert_eq!(area.height, 1, "{provider:?}");
            assert_eq!(
                terminal.backend().cursor_position(),
                (area.x + area.width - 1, area.y).into(),
                "{provider:?}"
            );

            app.input = "x".repeat(avail + 1).into();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let area = app.input_area;
            assert_eq!(area.height, 2, "{provider:?}");
            assert_eq!(
                terminal.backend().cursor_position(),
                (area.x + 3, area.y + 1).into(),
                "{provider:?}"
            );
            let buffer = terminal.backend().buffer();
            let mic = app.mic_area;
            assert!(
                mic.positions().all(|pos| buffer[pos].symbol() != "x"),
                "{provider:?}: text under the mic"
            );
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
            untrusted_nonce: None,
        };
        let bash = |command: &str| {
            crate::tools::canonical_block("bash", &serde_json::json!({"command": command}))
        };
        let edit = crate::tools::canonical_block(
            "edit_file",
            &serde_json::json!({"path": "a.rs", "old_string": "x\ny", "new_string": "x\nz"}),
        );
        let mut app = App::new();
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

        let (lines, _) =
            claude_view::transcript_lines(&app, theme::active(ProviderId::Claude, 1), 40);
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
    fn shell_commands_and_their_output_are_visible_in_every_layout() {
        for provider in ProviderId::ALL {
            let mut app = App::new();
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            app.messages.clear();
            app.run_shell("true");
            app.chat.stop();
            let shows = |rows: &[String], text: &str| rows.iter().any(|row| row.contains(text));

            let rows = screen(&mut app);
            assert!(shows(&rows, "! true") && shows(&rows, "running…"), "{rows:#?}");

            app.messages[0].text = "exit 0\none\ntwo\nthree\nfour".into();
            let rows = screen(&mut app);
            assert!(shows(&rows, "⎿ one") && shows(&rows, "four"), "{rows:#?}");
            assert!(!shows(&rows, "exit 0"), "{rows:#?}");

            app.messages[0].text = "exit 2\nbad".into();
            let rows = screen(&mut app);
            assert!(shows(&rows, "⎿ exit 2") && shows(&rows, "bad"), "{rows:#?}");
        }
    }

    #[test]
    fn staged_and_sent_image_badges_are_visible_in_every_layout() {
        let img = crate::images::load_from_path(std::path::Path::new("assets/logo-pixel.png"), 1)
            .unwrap();
        for provider in ProviderId::ALL {
            let mut app = App::new();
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
                untrusted_nonce: None,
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

    #[test]
    fn spinner_ticks_reuse_the_transcript_cache_and_animate_in_place() {
        for provider in ProviderId::ALL {
            let mut app = App::new();
            app.provider = provider;
            app.model = catalog::default_model(provider).id;
            app.messages = vec![ChatMessage {
                role: Role::Assistant,
                text: String::new(),
                images: Vec::new(),
                reasoning: String::new(),
                calls: Vec::new(),
                native: false,
                finish_reason: None,
                at: None,
                by: None,
                untrusted_nonce: None,
            }];
            app.streaming = true;
            app.tick = 0;
            let _ = screen(&mut app);
            let key_before = app.transcript_cache.borrow().as_ref().unwrap().key;
            app.tick = 2;
            let _ = screen(&mut app);
            let key_after = app.transcript_cache.borrow().as_ref().unwrap().key;
            assert_eq!(key_before, key_after, "{provider:?} cache invalidated on a tick");
        }

        let mut app = App::new();
        app.provider = ProviderId::OpencodeGo;
        app.model = catalog::default_model(ProviderId::OpencodeGo).id;
        app.messages = vec![ChatMessage {
            role: Role::Assistant,
            text: String::new(),
            images: Vec::new(),
            reasoning: String::new(),
            calls: Vec::new(),
            native: false,
            finish_reason: None,
            at: None,
            by: None,
            untrusted_nonce: None,
        }];
        app.streaming = true;
        app.tick = 0;
        let first = screen(&mut app);
        app.tick = 2;
        let second = screen(&mut app);
        assert!(first.iter().any(|row| row.contains("⠋")), "{first:#?}");
        assert!(second.iter().any(|row| row.contains("⠙")), "{second:#?}");

        let before_text = app.transcript_cache.borrow().as_ref().unwrap().key;
        app.messages[0].text = "new text".to_string();
        let _ = screen(&mut app);
        let after_text = app.transcript_cache.borrow().as_ref().unwrap().key;
        assert_ne!(before_text, after_text);
    }

    #[test]
    fn streaming_rebuild_reuses_row_counts_and_matches_a_cold_pass() {
        for provider in ProviderId::ALL {
            let mut app = chat(
                provider,
                "first line\n\nsecond line that is long enough to wrap around forty columns",
            );
            app.streaming = true;
            let _ = screen(&mut app);
            app.messages
                .last_mut()
                .unwrap()
                .text
                .push_str("\n\nappended paragraph with more words to wrap");
            let _ = screen(&mut app);
            let (lines, counts, rows) = {
                let cache = app.transcript_cache.borrow();
                let cache = cache.as_ref().unwrap();
                (cache.lines.clone(), cache.counts.clone(), cache.rows)
            };
            assert_eq!(counts.iter().sum::<usize>(), rows);

            // The reused prefix must match what a cold pass computes.
            app.transcript_cache.replace(None);
            app.line_rows.borrow_mut().clear();
            let _ = screen(&mut app);
            let cache = app.transcript_cache.borrow();
            let cache = cache.as_ref().unwrap();
            assert_eq!(cache.lines, lines, "{provider:?}");
            assert_eq!(cache.counts, counts, "{provider:?}");
            assert_eq!(cache.rows, rows, "{provider:?}");
        }
    }

    #[test]
    fn row_counts_are_recounted_when_the_transcript_width_changes() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "one line\n\nbottom marker line");
            app.path = "/home/mlovera/very/long/project/path/that/wraps/in/narrow/terminals/dani".into();
            let render = |app: &mut App, width: u16, height: u16| {
                let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
                terminal.draw(|frame| draw(frame, app)).unwrap();
            };
            let cache_state = |app: &App| {
                let cache = app.transcript_cache.borrow();
                let cache = cache.as_ref().unwrap();
                (cache.counts.clone(), cache.rows)
            };

            // Warm at a wide width, then narrow the terminal: header lines
            // compare equal but wrap differently, so their counts must be
            // recomputed.
            render(&mut app, 100, 12);
            let wide = cache_state(&app);
            render(&mut app, 36, 12);
            let narrow = cache_state(&app);
            assert_ne!(wide, narrow, "{provider:?}");
            app.transcript_cache.replace(None);
            app.line_rows.borrow_mut().clear();
            render(&mut app, 36, 12);
            assert_eq!(narrow, cache_state(&app), "{provider:?}");

            // And back to wide.
            render(&mut app, 100, 12);
            let wide_again = cache_state(&app);
            app.transcript_cache.replace(None);
            app.line_rows.borrow_mut().clear();
            render(&mut app, 100, 12);
            assert_eq!(wide_again, cache_state(&app), "{provider:?}");
            assert_eq!(wide, wide_again, "{provider:?}");
        }
    }

    #[test]
    fn theme_picker_previews_its_highlight_in_the_whole_ui() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.theme_choice = 1;
            let (_, committed) = slash_screen(&mut app, 100, 30);

            app.theme_picker = Some(ThemePicker { selected: 2 });
            let (rows, preview) = slash_screen(&mut app, 100, 30);
            let theme = theme::active(provider, 2);
            assert_eq!(preview[(0, 0)].bg, theme.bg, "{provider:?}");
            assert_ne!(preview[(0, 0)].bg, committed[(0, 0)].bg, "{provider:?}");
            // The chat above the picker sheet uses the previewed theme too.
            assert!(
                (0..10).any(|y| (0..100).any(|x| preview[(x, y)].fg != committed[(x, y)].fg)),
                "{provider:?}: transcript did not change with the preview"
            );

            // The cursor marks the highlighted row; the check marks the saved one.
            let saved = rows
                .iter()
                .find(|row| row.contains("Dark mode") && !row.contains("colorblind") && !row.contains("ANSI"))
                .unwrap();
            assert!(saved.contains('✓'), "{provider:?}: {rows:#?}");
            let selected = rows
                .iter()
                .find(|row| row.contains("Light mode") && !row.contains("colorblind") && !row.contains("ANSI"))
                .unwrap();
            assert!(selected.contains('›') && !selected.contains('✓'), "{provider:?}: {rows:#?}");

            app.handle_key(crossterm::event::KeyEvent::from(crossterm::event::KeyCode::Esc));
            let (_, restored) = slash_screen(&mut app, 100, 30);
            assert_eq!(restored[(0, 0)].bg, committed[(0, 0)].bg, "{provider:?}");
        }
    }

    #[test]
    fn shell_mode_styles_the_input_differently_per_provider() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.input = "!".into();
            let (rows, _) = slash_screen(&mut app, 100, 20);
            let all = rows.join("\n");
            match provider {
                ProviderId::Claude => {
                    let row = rows
                        .iter()
                        .find(|row| row.contains("how does app.rs work?"))
                        .unwrap_or_else(|| panic!("{rows:#?}"));
                    assert!(row.trim_start().starts_with("! "), "{row:?}");
                    assert!(all.contains("esc exit shell mode"), "{rows:#?}");
                    assert!(!all.contains('❯'), "{rows:#?}");
                }
                ProviderId::OpencodeGo => {
                    assert!(all.contains("Run a command… \"ls -la\""), "{rows:#?}");
                    assert!(rows.iter().any(|row| row.contains("Shell")), "{rows:#?}");
                    assert!(all.contains("esc exit shell mode"), "{rows:#?}");
                    assert!(!all.contains("shell mode ·"), "{rows:#?}");
                }
                ProviderId::Antigravity => {
                    let row = rows
                        .iter()
                        .find(|row| row.contains("Run a command"))
                        .unwrap_or_else(|| panic!("{rows:#?}"));
                    assert!(row.trim_start().starts_with("! "), "{row:?}");
                    assert!(all.contains("esc exit shell mode"), "{rows:#?}");
                    assert!(!all.contains('✦'), "{rows:#?}");
                }
            }
        }
    }

    #[test]
    fn normal_input_keeps_its_usual_prompt_and_hints() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            let (rows, _) = slash_screen(&mut app, 100, 20);
            let all = rows.join("\n");
            assert!(!all.contains("Run a command"), "{provider:?}: {rows:#?}");
            assert!(!all.contains("esc exit shell mode"), "{provider:?}: {rows:#?}");
            assert!(!all.contains("! shell mode"), "{provider:?}: {rows:#?}");
            match provider {
                ProviderId::Claude => {
                    assert!(rows.iter().any(|row| row.contains("❯")), "{rows:#?}");
                    assert!(all.contains("! for shell mode"), "{rows:#?}");
                }
                ProviderId::OpencodeGo => {
                    assert!(rows.iter().any(|row| row.contains(">  ")), "{rows:#?}");
                    assert!(!rows.iter().any(|row| row.trim_start() == "Shell"), "{rows:#?}");
                }
                ProviderId::Antigravity => {
                    assert!(all.contains('✦'), "{rows:#?}");
                    assert!(all.contains("/effort"), "{rows:#?}");
                }
            }
        }
    }

    #[test]
    fn shell_prompt_markers_are_styled_per_provider() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.input = "!".into();
            let (_, buffer) = slash_screen(&mut app, 40, 20);
            let area = app.input_area;
            let first = &buffer[(area.x, area.y)];
            let theme = theme::active(provider, app.theme_choice);
            match provider {
                ProviderId::Claude => {
                    assert_eq!(first.symbol(), "!");
                    assert_eq!(first.fg, theme.muted);
                }
                ProviderId::OpencodeGo => {
                    // No marker: the placeholder's padding starts the row.
                    assert_eq!(first.symbol(), " ");
                }
                ProviderId::Antigravity => {
                    assert_eq!(first.symbol(), "!");
                    assert_eq!(first.fg, theme.accent);
                    assert!(first.modifier.contains(Modifier::BOLD));
                }
            }
        }
    }

    #[test]
    fn shell_mode_cursor_stays_in_the_input_for_commands_and_multiline_paste() {
        for provider in ProviderId::ALL {
            let mut terminal = Terminal::new(TestBackend::new(40, 20)).unwrap();
            let mut app = chat(provider, "hi");
            app.input = "!ls -la".into();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let area = app.input_area;
            let rows: Vec<String> = (area.y..area.bottom())
                .map(|y| (0..40).map(|x| terminal.backend().buffer()[(x, y)].symbol()).collect())
                .collect();
            let row = rows.join("\n");
            let marker = if provider == ProviderId::OpencodeGo { 0 } else { 2 };
            if provider == ProviderId::OpencodeGo {
                assert!(row.contains("ls -la") && !row.contains("> "), "{row:?}");
            } else {
                assert!(row.contains("! ls -la"), "{row:?}");
            }
            assert_eq!(
                terminal.backend().cursor_position(),
                (area.x + marker + 6, area.y).into(),
                "{provider:?}"
            );

            app.input = "!".into();
            app.handle_paste("one\ntwo".to_string());
            assert!(app.shell_mode());
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            let area = app.input_area;
            assert_eq!(area.height, 2, "{provider:?}");
            assert_eq!(
                terminal.backend().cursor_position(),
                (area.x + marker + 3, area.y + 1).into(),
                "{provider:?}"
            );
        }
    }

    #[test]
    fn shell_input_can_be_copied_without_the_marker() {
        for provider in ProviderId::ALL {
            let mut app = chat(provider, "hi");
            app.input = "!ls -la".into();
            screen(&mut app);
            let area = app.input_area;
            let copied = drag(&mut app, (area.x, area.y), (area.right() - 1, area.y)).unwrap();
            assert!(copied.ends_with("ls -la"), "{provider:?}: {copied:?}");
            assert!(!copied.contains('!'), "{provider:?}: {copied:?}");
        }
    }

    #[test]
    fn shell_mode_renders_on_small_widths() {
        for provider in ProviderId::ALL {
            for width in [2, 4, 8, 12] {
                let mut app = chat(provider, "hi");
                app.input = "!echo a multiline\nsecond".into();
                let mut terminal = Terminal::new(TestBackend::new(width, 12)).unwrap();
                terminal.draw(|frame| draw(frame, &mut app)).unwrap();
                let area = app.input_area;
                assert!(area.height > 0, "{provider:?} width {width}");
                let cursor = terminal.backend().cursor_position();
                assert!(
                    cursor.y >= area.y && cursor.y < area.bottom(),
                    "{provider:?} width {width}: {cursor:?} outside {area:?}"
                );
            }
        }
    }
}
