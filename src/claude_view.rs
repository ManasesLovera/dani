//! The transcript, spinner and approval sheet drawn the way Claude Code does.

use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block as Panel, Clear, Paragraph};
use unicode_width::UnicodeWidthChar;

use crate::app::{App, ChatMessage, INTRO_HELP, INTRO_STATUS, Role};
use crate::catalog;
use crate::markdown::{self, LinkRegion};
use crate::question_view;
use crate::theme::Theme;
use crate::tools::{Block, ToolCall};
use crate::ui;

pub const GUTTER: &str = "  ⎿  ";
pub const INDENT: &str = "     ";
const OUTPUT_LINES: usize = 3;
const DIFF_LINES: usize = 40;
const WRITE_LINES: usize = 10;
const DETAIL_ROWS: usize = 2;
/// Indent of the logo-less header of unified provider mode.
pub(crate) const UNIFIED_INDENT: &str = "  ";

const VERBS: [&str; 12] = [
    "Pondering", "Cooking", "Brewing", "Tinkering", "Noodling", "Simmering", "Computing",
    "Musing", "Crafting", "Percolating", "Working", "Conjuring",
];

const TIPS: [&str; 5] = [
    "Press Enter while dani is working to queue your next message.",
    "Use Shift+Tab to cycle between permission modes.",
    "Press Ctrl+V to attach an image from the clipboard.",
    "Use /effort to trade speed for deeper thinking.",
    "Press Ctrl+O to continue this chat with another provider.",
];

enum CallState<'a> {
    /// Not started yet.
    Waiting,
    Running,
    Done(&'a str),
}

/// The working indicator that sits above the input; empty while idle.
pub fn spinner_lines(app: &App, theme: Theme) -> Vec<Line<'static>> {
    // Compaction has its own line in the transcript.
    if !app.busy() || app.compacting.is_some() {
        return Vec::new();
    }
    const FRAMES: [&str; 10] = ["·", "✢", "✳", "✶", "✻", "✽", "✻", "✶", "✳", "✢"];
    let glyph = FRAMES[(app.tick as usize / 3) % FRAMES.len()];
    // One verb and tip per turn.
    let turn = app
        .messages
        .iter()
        .filter(|message| message.role == Role::User)
        .count();
    let elapsed = app.turn_started.map(|at| at.elapsed()).unwrap_or_default();
    let tokens = match app.output_tokens() {
        count if count < 1000 => count.to_string(),
        count => format!("{:.1}k", count as f64 / 1000.0),
    };
    let muted = Style::default().fg(theme.muted);

    vec![
        Line::from(vec![
            Span::styled(
                format!("{glyph} {}… ", VERBS[turn % VERBS.len()]),
                Style::default().fg(theme.accent),
            ),
            Span::styled(format!("({} · ↓ {tokens} tokens)", duration(elapsed)), muted),
        ]),
        Line::from(Span::styled(
            format!("{GUTTER}Tip: {}", tip(app.unified, turn)),
            muted,
        )),
        Line::from(""),
    ]
}

fn tip(unified: bool, turn: usize) -> &'static str {
    let index = turn % TIPS.len();
    // The last tip is about switching providers, which unified mode has no
    // separate step for.
    if unified && index == TIPS.len() - 1 {
        "Press Ctrl+O to pick a model from any provider."
    } else {
        TIPS[index]
    }
}

fn duration(elapsed: Duration) -> String {
    match elapsed.as_secs() {
        secs if secs < 60 => format!("{secs}s"),
        secs => format!("{}m {}s", secs / 60, secs % 60),
    }
}

fn header(app: &App, theme: Theme) -> Vec<Line<'static>> {
    let body = Style::default().fg(theme.accent);
    // Pure black: terminal themes often draw ANSI black as grey.
    let filled = body.bg(Color::Rgb(0, 0, 0));
    let muted = Style::default().fg(theme.muted);
    let title = [
        Span::styled("dani", Style::default().fg(theme.fg).add_modifier(Modifier::BOLD)),
        Span::styled(concat!(" v", env!("CARGO_PKG_VERSION")), muted),
    ];
    // Three rows either way: the transcript treats them as the header when
    // copying.
    let [first, second, third] = if app.unified {
        let model = catalog::find_model(app.provider, app.model)
            .map_or_else(|| app.model.to_string(), catalog::unified_label);
        [
            [Span::raw(UNIFIED_INDENT)].into_iter().chain(title).collect::<Vec<_>>(),
            vec![Span::raw(UNIFIED_INDENT), Span::styled(model, muted)],
            vec![Span::raw(UNIFIED_INDENT), Span::styled(app.path.clone(), muted)],
        ]
    } else {
        [
            [
                Span::styled(" ▐", body),
                // The gaps in these glyphs are the eyes.
                Span::styled("▛███▛█", filled),
                Span::raw("   "),
            ]
            .into_iter()
            .chain(title)
            .collect(),
            vec![
                Span::styled("▝▜", body),
                Span::styled("█████", filled),
                Span::styled("█▀  ", body),
                Span::styled(format!("{} · Claude", ui::model_short(app)), muted),
            ],
            vec![
                Span::styled(" ▝▝   ▝▝   ", body),
                Span::styled(app.path.clone(), muted),
            ],
        ]
    };
    vec![
        Line::from(""),
        Line::from(first),
        Line::from(second),
        Line::from(third),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Type a message to start. ", Style::default().fg(theme.fg)),
            Span::styled("/model", Style::default().fg(theme.path)),
            Span::styled(" to switch, ", Style::default().fg(theme.fg)),
            Span::styled("/help", Style::default().fg(theme.path)),
            Span::styled(" for shortcuts", Style::default().fg(theme.fg)),
        ]),
        Line::from(""),
    ]
}

pub fn transcript_lines(
    app: &App,
    theme: Theme,
    width: u16,
) -> (Vec<Line<'static>>, Vec<LinkRegion>) {
    let (mut lines, links) = transcript_lines_marked(app, theme, width);
    ui::patch_dynamic_lines(&mut lines, app.spinner(), ui::blink_glyph(app.tick));
    (lines, links)
}

pub(crate) fn transcript_lines_marked(
    app: &App,
    theme: Theme,
    width: u16,
) -> (Vec<Line<'static>>, Vec<LinkRegion>) {
    let mut lines = if app.agent.is_some() { Vec::new() } else { header(app, theme) };
    let mut links = Vec::new();
    let mut group = Group::default();
    let last = app
        .messages
        .iter()
        .rposition(|message| message.role == Role::Assistant);

    for (index, message) in app.messages.iter().enumerate() {
        match message.role {
            // Drawn with the reply that made the call.
            Role::Tool => {}
            Role::System if message.text == INTRO_STATUS => {}
            Role::Assistant if message.text == INTRO_HELP => {}
            Role::System => {
                group.flush(&mut lines, app.tick, theme, width);
                for line in message.text.lines() {
                    lines.push(Line::from(Span::styled(
                        format!("  {line}"),
                        Style::default().fg(theme.muted),
                    )));
                }
                lines.push(Line::from(""));
            }
            Role::Notice => {
                group.flush(&mut lines, app.tick, theme, width);
                lines.push(ui::notice_line(&message.text, theme));
                lines.push(Line::from(""));
            }
            Role::Shell => {
                group.flush(&mut lines, app.tick, theme, width);
                ui::shell_lines(&mut lines, message, theme, width);
                lines.push(Line::from(""));
            }
            Role::User => {
                group.flush(&mut lines, app.tick, theme, width);
                user_message(&mut lines, message, theme, width);
            }
            Role::Assistant => {
                let active = last == Some(index) && app.awaiting() && app.shell.is_none();
                let results: Vec<&str> = app.messages[index + 1..]
                    .iter()
                    .take_while(|next| !matches!(next.role, Role::User | Role::Assistant))
                    .filter(|next| next.role == Role::Tool)
                    .map(|next| next.text.as_str())
                    .collect();
                let mut view = View { lines: &mut lines, links: &mut links, group: &mut group };
                reply(&mut view, app, index, message, &results, active, theme, width);
            }
        }
    }
    group.flush(&mut lines, app.tick, theme, width);

    (lines, links)
}

struct View<'v, 'a> {
    lines: &'v mut Vec<Line<'static>>,
    links: &'v mut Vec<LinkRegion>,
    group: &'v mut Group<'a>,
}

fn reply<'a>(
    view: &mut View<'_, 'a>,
    app: &App,
    index: usize,
    message: &'a ChatMessage,
    results: &[&'a str],
    active: bool,
    theme: Theme,
    width: u16,
) {
    let streaming = active && app.streaming;
    let (parsed, broken_at) = app.parsed_reply(index, message);
    let (prose, calls, broken): (&str, &[Block], bool) = match (&parsed, broken_at) {
        (Some(reply), _) => (&reply.text, &reply.calls, false),
        (None, Some(at)) => (&message.text[..at], &[], true),
        (None, None) => (&message.text, &[], false),
    };

    // "Interrupted." is appended by dani, not written by the model.
    let prose = prose.trim_end();
    let (body, interrupted) = match prose.strip_suffix("Interrupted.") {
        Some(rest) if rest.is_empty() || rest.ends_with('\n') => (rest, true),
        _ => (prose, false),
    };

    if !body.trim().is_empty() {
        view.group.flush(view.lines, app.tick, theme, width);
        let columns = width.saturating_sub(2) as usize;
        let rendered = if streaming {
            markdown::render_streaming(body, theme, columns)
        } else {
            markdown::render(body, theme, columns)
        };
        let base = view.lines.len();
        for (nth, mut line) in rendered.lines.into_iter().enumerate() {
            let prefix = if nth == 0 { "● " } else { "  " };
            line.spans
                .insert(0, Span::styled(prefix, Style::default().fg(Color::White)));
            view.lines.push(line);
        }
        view.links.extend(rendered.links.into_iter().map(|link| LinkRegion {
            line: base + link.line,
            start: link.start + 2,
            end: link.end + 2,
            url: link.url,
        }));
        view.lines.push(Line::from(""));
    }

    let mut stopped = interrupted;
    for (nth, block) in calls.iter().enumerate() {
        let state = match results.get(nth) {
            Some(&"Interrupted.") => {
                stopped = true;
                continue;
            }
            Some(text) => CallState::Done(text),
            None if active && app.running_tool.is_some() && nth == results.len() => {
                CallState::Running
            }
            None if active => CallState::Waiting,
            // Abandoned by an interrupt.
            None => continue,
        };
        match &block.call {
            // The last block of a live reply is usually unfinished.
            Err(_) if streaming => {}
            Ok(ToolCall::AskUser { questions }) => {
                view.group.flush(view.lines, app.tick, theme, width);
                if let CallState::Done(result) = state {
                    question_view::claude_result(view.lines, questions, result, theme, width);
                }
            }
            Ok(call)
                if !call.for_board()
                    && !matches!(call, ToolCall::WriteFile { .. } | ToolCall::EditFile { .. }) =>
            {
                view.group.add(call.clone(), state);
            }
            _ => {
                view.group.flush(view.lines, app.tick, theme, width);
                tool_call(view.lines, &block, state, app.tick, theme, width);
                view.lines.push(Line::from(""));
            }
        }
    }

    if broken && !streaming {
        view.group.flush(view.lines, app.tick, theme, width);
        view.lines.push(Line::from(vec![
            Span::styled("● ", Style::default().fg(theme.warn)),
            Span::styled("Unreadable tool call", Style::default().fg(theme.muted)),
        ]));
        view.lines.push(Line::from(""));
    }
    if stopped {
        view.group.flush(view.lines, app.tick, theme, width);
        view.lines.push(Line::from(vec![
            Span::styled(GUTTER, Style::default().fg(theme.muted)),
            Span::styled("Interrupted", Style::default().fg(theme.warn)),
            Span::styled(
                " · What should Claude do instead?",
                Style::default().fg(theme.muted),
            ),
        ]));
        view.lines.push(Line::from(""));
    }
}

fn user_message(lines: &mut Vec<Line<'static>>, message: &ChatMessage, theme: Theme, width: u16) {
    // Light themes have a dark text colour of their own.
    let fg = if theme.fg == Color::Reset { Color::White } else { theme.fg };
    let text = Style::default().fg(fg).bg(theme.panel);
    let room = (width as usize).saturating_sub(2).max(1);

    let badges: Vec<String> = message.images.iter().map(|img| img.badge()).collect();
    let mut rows = Vec::new();
    if !badges.is_empty() {
        rows.extend(wrap(&badges.join(" "), room, room, usize::MAX));
    }
    for line in message.text.lines() {
        rows.extend(wrap(line, room, room, usize::MAX));
    }
    for (index, mut row) in rows.into_iter().enumerate() {
        let pad = room.saturating_sub(row.chars().map(char_width).sum());
        row.extend(std::iter::repeat_n(' ', pad));
        lines.push(Line::from(vec![
            Span::styled(
                if index == 0 { "❯ " } else { "  " },
                Style::default().fg(theme.muted).bg(theme.panel),
            ),
            Span::styled(row, text),
        ]));
    }
    for badge in badges {
        lines.push(Line::from(vec![
            Span::styled(GUTTER, Style::default().fg(theme.muted)),
            Span::styled(badge, Style::default().add_modifier(Modifier::UNDERLINED)),
        ]));
    }
    lines.push(Line::from(""));
}

/// Consecutive calls that only look around or run commands, which Claude Code
/// folds into one line such as "Read 2 files, ran 1 shell command".
#[derive(Default)]
struct Group<'a> {
    calls: Vec<(ToolCall, CallState<'a>)>,
}

impl<'a> Group<'a> {
    fn add(&mut self, call: ToolCall, state: CallState<'a>) {
        self.calls.push((call, state));
    }

    fn flush(&mut self, lines: &mut Vec<Line<'static>>, _tick: u64, theme: Theme, width: u16) {
        let calls = std::mem::take(&mut self.calls);
        if calls.is_empty() {
            return;
        }
        // The call to show under the line: the running one, or else the next.
        let current = calls
            .iter()
            .find(|(_, state)| !matches!(state, CallState::Done(_)))
            .map(|(call, _)| call);
        let failed = calls
            .iter()
            .filter(|(call, state)| matches!(state, CallState::Done(text) if failed(call, text)))
            .count();

        let count = |wanted: fn(&ToolCall) -> bool| calls.iter().filter(|(call, _)| wanted(call)).count();
        let files: std::collections::HashSet<&str> = calls
            .iter()
            .filter_map(|(call, _)| match call {
                ToolCall::ReadFile { path, .. } => Some(path.as_str()),
                _ => None,
            })
            .collect();
        let parts = [
            (
                ["Searched for", "Searching for"],
                count(|call| matches!(call, ToolCall::Glob { .. } | ToolCall::Grep { .. })),
                "pattern",
            ),
            (["Read", "Reading"], files.len(), "file"),
            (
                ["Made", "Making"],
                count(|call| matches!(call, ToolCall::SearchWeb { .. })),
                "web search",
            ),
            (
                ["Fetched", "Fetching"],
                count(|call| matches!(call, ToolCall::FetchWeb { .. })),
                "page",
            ),
            (
                ["Ran", "Running"],
                count(|call| matches!(call, ToolCall::Bash { .. })),
                "shell command",
            ),
        ];

        let color = if current.is_some() { theme.fg } else { theme.muted };
        let style = Style::default().fg(color);
        let dot = if current.is_some() {
            format!("{} ", ui::BLINK_MARKER)
        } else {
            "  ".to_string()
        };
        let mut spans = vec![Span::styled(dot, Style::default().fg(theme.muted))];
        for (verbs, total, noun) in parts.into_iter().filter(|(_, total, _)| *total > 0) {
            let verb = verbs[usize::from(current.is_some())];
            let verb = if spans.len() == 1 {
                verb.to_string()
            } else {
                format!(", {}", verb.to_lowercase())
            };
            let plural = if total == 1 { "" } else if noun.ends_with("ch") { "es" } else { "s" };
            spans.push(Span::styled(format!("{verb} "), style));
            spans.push(Span::styled(
                total.to_string(),
                style.add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(format!(" {noun}{plural}"), style));
        }
        if current.is_some() {
            spans.push(Span::styled("…", style));
        }
        if failed > 0 {
            spans.push(Span::styled(" · ", Style::default().fg(theme.muted)));
            spans.push(Span::styled(
                format!("{failed} failed"),
                Style::default().fg(theme.warn),
            ));
        }
        lines.push(Line::from(spans));

        if let Some(call) = current {
            let detail = match call {
                ToolCall::Bash { .. } => format!("$ {}", detail(call)),
                _ => detail(call),
            };
            let room = (width as usize).saturating_sub(INDENT.len());
            for (index, row) in wrap(&detail, room, room, DETAIL_ROWS).into_iter().enumerate() {
                let prefix = if index == 0 { GUTTER } else { INDENT };
                lines.push(Line::from(Span::styled(
                    format!("{prefix}{row}"),
                    Style::default().fg(theme.muted),
                )));
            }
        }
        lines.push(Line::from(""));
    }
}

/// Draws an edit, a write or a rejected call as `● Name(path)` with its result.
fn tool_call(
    lines: &mut Vec<Line<'static>>,
    block: &Block,
    state: CallState,
    _tick: u64,
    theme: Theme,
    width: u16,
) {
    let (name, path) = match &block.call {
        Ok(call @ ToolCall::EditFile { .. }) => ("Update", detail(call)),
        Ok(call @ ToolCall::WriteFile { .. }) => ("Write", detail(call)),
        Ok(call @ ToolCall::SpawnAgent { .. }) => ("Agent", detail(call)),
        Ok(call @ ToolCall::CreateTasks { .. }) => ("Tasks", detail(call)),
        Ok(call @ ToolCall::MessageAgent { .. }) => ("Message", detail(call)),
        Ok(call @ ToolCall::SetTaskModel { .. }) => ("Model", detail(call)),
        Ok(call @ ToolCall::EditTask { .. }) => ("Edit task", detail(call)),
        Ok(ToolCall::ListTasks) => ("List tasks", String::new()),
        Ok(call @ ToolCall::CheckTools { .. }) => ("Check tools", detail(call)),
        Ok(call @ ToolCall::StopTask { .. }) => ("Stop", detail(call)),
        Ok(call @ ToolCall::DeleteTask { .. }) => ("Delete", detail(call)),
        _ => (block.name.as_str(), String::new()),
    };
    let error = match (&state, &block.call) {
        (CallState::Done(text), Ok(call)) => failed(call, text),
        (CallState::Done(_), Err(_)) => true,
        _ => false,
    };
    let (dot, color) = match state {
        CallState::Running => (format!("{} ", ui::BLINK_MARKER), theme.muted),
        CallState::Waiting => ("● ".to_string(), theme.muted),
        CallState::Done(_) if error => ("● ".to_string(), theme.warn),
        CallState::Done(_) => ("● ".to_string(), theme.ok),
    };
    let path = if path.is_empty() { path } else { format!("({path})") };
    lines.push(Line::from(vec![
        Span::styled(dot, Style::default().fg(color)),
        Span::styled(
            name.to_string(),
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        ),
        Span::styled(path, Style::default().fg(theme.fg)),
    ]));

    let CallState::Done(result) = state else {
        return;
    };
    match &block.call {
        _ if error => output(lines, result, theme.warn, theme, width),
        Ok(ToolCall::WriteFile { path, content }) => {
            let total = plural(content.lines().count(), "line");
            let summary = format!("Wrote {total} to {}", short_path(path));
            output(lines, &summary, theme.fg, theme, width);
            write_preview(lines, content, WRITE_LINES, theme, width);
        }
        Ok(ToolCall::EditFile { old_string, new_string, .. }) => {
            let diff = diff(old_string, new_string);
            let tally = |sign| diff.iter().filter(|(kind, _)| *kind == sign).count();
            let summary = match (tally('+'), tally('-')) {
                (added, 0) => format!("Added {}", plural(added, "line")),
                (0, removed) => format!("Removed {}", plural(removed, "line")),
                (added, removed) => format!(
                    "Added {}, removed {}",
                    plural(added, "line"),
                    plural(removed, "line")
                ),
            };
            output(lines, &summary, theme.fg, theme, width);
            diff_rows(lines, &diff, DIFF_LINES, theme, width);
        }
        Ok(call) if call.for_board() => output(lines, result, theme.muted, theme, width),
        _ => {}
    }
}

/// What a call works on, in one string.
fn detail(call: &ToolCall) -> String {
    match call {
        ToolCall::Bash { command } => command.trim().to_string(),
        ToolCall::ReadFile { path, .. }
        | ToolCall::WriteFile { path, .. }
        | ToolCall::EditFile { path, .. } => short_path(path),
        ToolCall::SearchWeb { query, .. } => format!("\"{query}\""),
        ToolCall::FetchWeb { url } => url.clone(),
        ToolCall::Glob { pattern, path } => search_args(pattern, path, &None),
        ToolCall::Grep { pattern, path, glob, .. } => search_args(pattern, path, glob),
        ToolCall::LoadSkill { name, query } => match (name, query) {
            (Some(name), _) => name.clone(),
            (None, Some(query)) => format!("search \"{query}\""),
            (None, None) => call.summary(),
        },
        ToolCall::SecurityScan { path, .. } | ToolCall::SecretScan { path, .. } => {
            short_path(path.as_deref().unwrap_or("."))
        }
        ToolCall::AskUser { .. } | ToolCall::ListTasks => call.summary(),
        ToolCall::CheckTools { scenario, tools } => {
            let mut parts = Vec::new();
            if let Some(scenario) = scenario {
                parts.push(format!("scenario {scenario}"));
            }
            if !tools.is_empty() {
                parts.push(tools.join(", "));
            }
            parts.join(" · ")
        }
        ToolCall::SpawnAgent { agent, title, model, .. } => {
            let model = model.as_ref().map(|model| format!(" · {model}")).unwrap_or_default();
            format!("{title} · {agent}{model}")
        }
        ToolCall::CreateTasks { tasks } => {
            tasks.iter().map(|task| task.title.as_str()).collect::<Vec<_>>().join(", ")
        }
        ToolCall::MessageAgent { task, .. } | ToolCall::StopTask { task } => format!("task {task}"),
        ToolCall::SetTaskModel { task, agent, model } => match agent {
            Some(agent) => format!("task {task} · {agent} · {model}"),
            None => format!("task {task} · {model}"),
        },
        ToolCall::EditTask { task, steps, .. } => {
            format!("task {task} · {}", steps.join(" → "))
        }
        ToolCall::DeleteTask { tasks } => {
            let ids: Vec<String> = tasks.iter().map(usize::to_string).collect();
            format!("task {}", ids.join(", "))
        }
        ToolCall::FindingSave { id, title, .. } => match id {
            Some(id) => format!("{id} · {title}"),
            None => title.clone(),
        },
        ToolCall::FindingList { .. }
        | ToolCall::CoverageList { .. }
        | ToolCall::BudgetStatus
        | ToolCall::CoverageClaim { .. }
        | ToolCall::SpawnCyberWorkers { .. }
        | ToolCall::StopCyberWorkers { .. } => {
            call.summary()
        }
        ToolCall::CoverageMark { target, vuln_class, .. } => {
            format!("{target} · {vuln_class}")
        }
        ToolCall::EngagementNote { .. } => call.summary(),
        ToolCall::ValidateFinding { id } => id.clone(),
        ToolCall::TriageSave { input } => format!("{} · {}", input.id, input.verdict),
        ToolCall::TriageFindings { .. } => call.summary(),
        // The approval sheet renders `detail` as the subject, so show the
        // full method and explicit bounds exactly as the other providers do.
        ToolCall::LoadTest { .. } => call.summary(),
        ToolCall::WriteReport { format } => match format {
            Some(format) => format.clone(),
            None => "markdown + sarif".to_string(),
        },
        ToolCall::SuppressionPropose { .. }
        | ToolCall::SuppressionAdd { .. }
        | ToolCall::SuppressionAccept { .. }
        | ToolCall::SuppressionReject { .. }
        | ToolCall::SuppressionList { .. }
        | ToolCall::SuppressionRevoke { .. } => call.summary(),
    }
}

fn search_args(pattern: &str, path: &Option<String>, glob: &Option<String>) -> String {
    let mut text = format!("pattern: \"{pattern}\"");
    if let Some(path) = path {
        text.push_str(&format!(", path: \"{}\"", short_path(path)));
    }
    if let Some(glob) = glob {
        text.push_str(&format!(", glob: \"{glob}\""));
    }
    text
}

/// Paths inside the working directory are shown relative to it.
fn short_path(path: &str) -> String {
    std::path::Path::new(path)
        .strip_prefix(crate::app::cwd())
        .ok()
        .map(|rest| rest.display().to_string())
        .filter(|rest| !rest.is_empty())
        .unwrap_or_else(|| path.to_string())
}

/// Whether a result reports that the call did not succeed.
fn failed(call: &ToolCall, text: &str) -> bool {
    let starts = |prefixes: &[&str]| prefixes.iter().any(|prefix| text.starts_with(prefix));
    let never_ran = text == "Tool stopped unexpectedly."
        || text == format!("User denied {}.", call.name())
        || text.starts_with(&format!("Tool {} is blocked in ", call.name()));

    never_ran
        || match call {
            ToolCall::Bash { .. } => !text.starts_with("exit 0\n"),
            ToolCall::ReadFile { path, .. } => {
                text.starts_with(&format!("Error reading {path}: "))
                    || (text.starts_with("Error: offset ") && text.contains("is past the end"))
            }
            ToolCall::WriteFile { .. } | ToolCall::EditFile { .. } => starts(&["Error"]),
            ToolCall::Glob { .. } | ToolCall::Grep { .. } => {
                starts(&["Invalid glob ", "Invalid regex "])
            }
            ToolCall::SearchWeb { .. } => starts(&[
                "Error building ", "Exa request failed", "Exa returned HTTP", "Exa error",
                "Invalid Exa response", "Could not read Exa",
            ]),
            ToolCall::FetchWeb { url } => {
                starts(&["Error building ", "Fetch failed for "])
                    || text.starts_with(&format!("Could not read {url}: "))
                    || (text.starts_with("HTTP ") && text.contains(&format!(" for {url}: ")))
            }
            ToolCall::AskUser { .. } => false,
            ToolCall::FindingSave { .. }
            | ToolCall::FindingList { .. }
            | ToolCall::CoverageMark { .. }
            | ToolCall::CoverageList { .. }
            | ToolCall::EngagementNote { .. }
            | ToolCall::BudgetStatus
            | ToolCall::CoverageClaim { .. }
            | ToolCall::WriteReport { .. }
            | ToolCall::SuppressionPropose { .. }
            | ToolCall::SuppressionAdd { .. }
            | ToolCall::SuppressionAccept { .. }
            | ToolCall::SuppressionReject { .. }
            | ToolCall::SuppressionList { .. }
            | ToolCall::SuppressionRevoke { .. } => starts(&["Engagement state error", "Error: "]),
            ToolCall::TriageSave { .. } | ToolCall::TriageFindings { .. } => starts(&["Error: "]),
            // Only the first line is dani's; later ones quote target output.
            ToolCall::ValidateFinding { .. } => !text.lines().next().is_some_and(|line| {
                line.starts_with("Validation V-") && line.contains(": passed; status ")
            }),
            _ => starts(&["Error: "]),
        }
}

fn plural(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// Result text under the `⎿` elbow, cut to a few lines.
fn output(lines: &mut Vec<Line<'static>>, text: &str, color: Color, theme: Theme, width: u16) {
    let total = text.lines().count();
    let room = (width as usize).saturating_sub(INDENT.len());
    for (index, line) in text.lines().take(OUTPUT_LINES).enumerate() {
        lines.push(Line::from(vec![
            Span::styled(
                if index == 0 { GUTTER } else { INDENT },
                Style::default().fg(theme.muted),
            ),
            Span::styled(fit(line, room), Style::default().fg(color)),
        ]));
    }
    more(lines, total.saturating_sub(OUTPUT_LINES), theme);
}

fn more(lines: &mut Vec<Line<'static>>, hidden: usize, theme: Theme) {
    if hidden > 0 {
        lines.push(Line::from(Span::styled(
            format!("{INDENT}… +{}", plural(hidden, "line")),
            Style::default().fg(theme.muted),
        )));
    }
}

fn write_preview(
    lines: &mut Vec<Line<'static>>,
    content: &str,
    max: usize,
    theme: Theme,
    width: u16,
) {
    let total = content.lines().count();
    let room = (width as usize).saturating_sub(INDENT.len() + 5);
    for (index, line) in content.lines().take(max).enumerate() {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{INDENT}{:>4} ", index + 1),
                Style::default().fg(theme.muted),
            ),
            Span::styled(fit(line, room), Style::default().fg(theme.fg)),
        ]));
    }
    more(lines, total.saturating_sub(max), theme);
}

/// Line diff of an edit: the shared start and end are context (' '), and what
/// lies between is removed ('-') and added ('+').
fn diff<'a>(old: &'a str, new: &'a str) -> Vec<(char, &'a str)> {
    let old: Vec<&str> = old.lines().collect();
    let new: Vec<&str> = new.lines().collect();
    let head = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let tail = old[head..]
        .iter()
        .rev()
        .zip(new[head..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();

    let mut rows: Vec<(char, &str)> = old[..head].iter().map(|line| (' ', *line)).collect();
    rows.extend(old[head..old.len() - tail].iter().map(|line| ('-', *line)));
    rows.extend(new[head..new.len() - tail].iter().map(|line| ('+', *line)));
    rows.extend(old[old.len() - tail..].iter().map(|line| (' ', *line)));
    rows
}

fn diff_rows(
    lines: &mut Vec<Line<'static>>,
    diff: &[(char, &str)],
    max: usize,
    theme: Theme,
    width: u16,
) {
    let light = matches!(theme.bg, Color::White | Color::Rgb(200.., _, _));
    let room = (width as usize).saturating_sub(INDENT.len() + 2);
    for (sign, text) in diff.iter().take(max) {
        let bg = match (sign, light) {
            ('+', false) => Color::Rgb(26, 74, 40),
            ('-', false) => Color::Rgb(90, 30, 30),
            ('+', true) => Color::Rgb(190, 235, 195),
            ('-', true) => Color::Rgb(250, 205, 205),
            _ => theme.bg,
        };
        let mut text = fit(text, room);
        let pad = room.saturating_sub(text.chars().map(char_width).sum());
        text.push_str(&" ".repeat(pad));
        lines.push(Line::from(vec![
            Span::raw(INDENT),
            Span::styled(format!("{sign} {text}"), Style::default().fg(theme.fg).bg(bg)),
        ]));
    }
    more(lines, diff.len().saturating_sub(max), theme);
}

fn char_width(ch: char) -> usize {
    ch.width().unwrap_or(0)
}

/// Clips to `room` columns. Tabs become spaces and control characters go,
/// since the terminal buffer cannot hold either.
pub fn fit(text: &str, room: usize) -> String {
    let mut clean = String::with_capacity(text.len());
    let mut width = 0usize;
    for ch in text.chars() {
        if ch == '\t' {
            clean.push_str("    ");
            width += 4;
        } else if !ch.is_control() {
            clean.push(ch);
            width += char_width(ch);
        }
    }
    if width <= room {
        return clean;
    }
    let mut out = String::with_capacity(clean.len().min(room) + 1);
    let mut used = 1;
    for ch in clean.chars() {
        used += char_width(ch);
        if used > room {
            break;
        }
        out.push(ch);
    }
    out.push('…');
    out
}

/// Splits `text` into rows, at spaces where possible. The first row has `first`
/// columns and the others `rest`; an ellipsis replaces what goes past `max` rows.
pub fn wrap(text: &str, first: usize, rest: usize, max: usize) -> Vec<String> {
    let mut rows = vec![String::new()];
    let mut room = first.max(1);
    let mut column = 0;
    for ch in expand_tabs(text) {
        let size = char_width(ch);
        if ch == '\n' || column + size > room {
            if rows.len() == max {
                let row = rows.last_mut().unwrap();
                while column + 1 > room {
                    let Some(popped) = row.pop() else { break };
                    column = column.saturating_sub(char_width(popped));
                }
                row.push('…');
                break;
            }
            let row = rows.last_mut().unwrap();
            let carried = match row.rfind(' ') {
                Some(at) if ch != '\n' && ch != ' ' && !row[..at].trim().is_empty() => {
                    row.split_off(at + 1)
                }
                _ => String::new(),
            };
            column = carried.chars().map(char_width).sum();
            rows.push(carried);
            room = rest.max(1);
        }
        if !ch.is_control() {
            rows.last_mut().unwrap().push(ch);
            column += size;
        }
    }
    rows
}

/// Characters of `text` with tabs expanded to four spaces, without copying it.
fn expand_tabs(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars().flat_map(|ch| {
        let mut buf = [' '; 4];
        let len = if ch == '\t' {
            4
        } else {
            buf[0] = ch;
            1
        };
        buf.into_iter().take(len)
    })
}

pub fn draw_tool_prompt(
    frame: &mut Frame,
    app: &App,
    call: &ToolCall,
    deny_selected: bool,
    who: Option<String>,
    theme: Theme,
) {
    let area = frame.area();
    let width = area.width.saturating_sub(2);
    let fg = Style::default().fg(theme.fg);
    let muted = Style::default().fg(theme.muted);

    let (heading, question) = match call {
        ToolCall::Bash { .. } => ("Bash command", "Do you want to proceed?".to_string()),
        ToolCall::WriteFile { path, .. } => {
            ("Write file", format!("Do you want to write {}?", short_path(path)))
        }
        ToolCall::EditFile { path, .. } => {
            ("Edit file", format!("Do you want to make this edit to {}?", short_path(path)))
        }
        _ => ("Tool use", "Do you want to proceed?".to_string()),
    };

    // Rule, heading, two blanks, question, two options, blank and key hint.
    let room = (area.height as usize).saturating_sub(9).max(1);
    let room_wide = (width as usize).saturating_sub(2);
    let mut body = Vec::new();
    let subject = detail(call);
    // An approval must show what will run, so only the screen height cuts it.
    for row in wrap(&subject, room_wide, room_wide, usize::MAX) {
        body.push(Line::from(Span::styled(format!("  {row}"), fg)));
    }
    match call {
        ToolCall::WriteFile { content, .. } => {
            write_preview(&mut body, content, WRITE_LINES, theme, width)
        }
        ToolCall::EditFile { old_string, new_string, .. } => {
            diff_rows(&mut body, &diff(old_string, new_string), DIFF_LINES, theme, width)
        }
        _ => {}
    }
    if body.len() > room {
        let hidden = body.len() - (room - 1);
        body.truncate(room - 1);
        more(&mut body, hidden, theme);
    }

    let option = |label: &str, selected: bool| {
        let (cursor, color) = if selected { ("❯", theme.quota) } else { (" ", theme.fg) };
        Line::from(Span::styled(
            format!("{cursor} {label}"),
            Style::default().fg(color),
        ))
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                heading,
                Style::default().fg(theme.quota).add_modifier(Modifier::BOLD),
            ),
            Span::styled(who.map(|who| format!("  {who}")).unwrap_or_default(), muted),
        ]),
        Line::from(""),
    ];
    lines.append(&mut body);
    lines.extend([
        Line::from(""),
        Line::from(Span::styled(question, fg)),
        option("1. Yes", !deny_selected),
        option("2. No", deny_selected),
        Line::from(""),
        Line::from(Span::styled("Esc to cancel", muted)),
    ]);

    let height = (lines.len() as u16 + 1).min(area.height);
    let sheet = Rect::new(area.x, area.y + area.height - height, area.width, height);
    frame.render_widget(Clear, sheet);
    app.overlay.set(sheet);
    frame.render_widget(Panel::default().style(Style::default().bg(theme.bg)), sheet);
    frame.render_widget(
        Paragraph::new(Span::styled(
            "─".repeat(sheet.width as usize),
            Style::default().fg(theme.quota),
        )),
        Rect::new(sheet.x, sheet.y, sheet.width, 1.min(height)),
    );
    let inner = Rect::new(sheet.x + 1, sheet.y + 1, width, height.saturating_sub(1));
    frame.render_widget(Paragraph::new(lines), inner);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_test_approval_sheet_shows_the_method_and_bounds() {
        let call = ToolCall::LoadTest {
            url: "http://127.0.0.1:8080/limited".into(),
            method: Some("HEAD".into()),
            rate_per_second: Some(20.0),
            concurrency: Some(2),
            duration_secs: Some(5),
            jitter_ms: Some(25),
        };
        let text = detail(&call);
        assert_eq!(text, call.summary());
        for needle in [
            "HEAD",
            "http://127.0.0.1:8080/limited",
            "20/s",
            "concurrency 2",
            "5s",
            "jitter 25ms",
        ] {
            assert!(text.contains(needle), "{needle}: {text}");
        }
        // Omitted bounds still show the defaults the user approves.
        let defaults = ToolCall::LoadTest {
            url: "https://a.test/".into(),
            method: None,
            rate_per_second: None,
            concurrency: None,
            duration_secs: None,
            jitter_ms: None,
        };
        let text = detail(&defaults);
        assert_eq!(text, defaults.summary());
        for needle in ["GET", "5/s", "concurrency 2", "10s", "jitter 0ms"] {
            assert!(text.contains(needle), "{needle}: {text}");
        }
    }

    #[test]
    fn target_output_cannot_pass_off_a_failed_validation() {
        let call = ToolCall::ValidateFinding { id: "F-001".into() };
        let spoof = "Validation V-1 of F-001: failed; status confirmed\nx: passed; status validated";
        assert!(failed(&call, spoof));
        assert!(!failed(&call, "Validation V-1 of F-001: passed; status validated\nx"));
    }

    #[test]
    fn long_text_wraps_at_words_and_is_cut_to_the_limit() {
        assert_eq!(wrap("one two three", 8, 8, 9), ["one two ", "three"]);
        assert_eq!(wrap("abcdefghij", 4, 4, 9), ["abcd", "efgh", "ij"]);
        assert_eq!(wrap("abcdefghij", 4, 4, 2), ["abcd", "efg…"]);
        assert_eq!(wrap("a\nb\nc", 9, 9, 2), ["a", "b…"]);
    }

    #[test]
    fn tabs_expand_and_controls_are_dropped() {
        assert_eq!(fit("a\tb", 8), "a    b");
        assert_eq!(fit("abcd\tef", 5), "abcd…");
        assert_eq!(fit("ab\u{7}cd", 8), "abcd");
        assert_eq!(wrap("a\tb", 8, 8, 9), ["a    b"]);
        assert_eq!(wrap("ab\tcd", 4, 4, 9), ["ab  ", "  cd"]);
    }

    #[test]
    fn edits_keep_shared_lines_as_context() {
        assert_eq!(
            diff("a\nb\nc", "a\nx\ny\nc"),
            [(' ', "a"), ('-', "b"), ('+', "x"), ('+', "y"), (' ', "c")]
        );
        assert_eq!(diff("a\na", "a"), [(' ', "a"), ('-', "a")]);
    }

    #[test]
    fn failures_are_told_apart_from_output_that_mentions_errors() {
        let bash = ToolCall::Bash { command: "x".into() };
        assert!(!failed(&bash, "exit 0\nError: just a log line"));
        assert!(failed(&bash, "exit 1\n(no output)"));
        assert!(failed(&bash, "User denied bash."));

        let read = ToolCall::ReadFile { path: "a".into(), offset: None, limit: None };
        assert!(!failed(&read, "Error handling guide"));
        assert!(failed(&read, "Error reading a: missing"));
    }
}
