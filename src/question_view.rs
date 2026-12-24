//! Questions drawn the way each harness draws its own: Claude Code's "Ask"
//! sheet, OpenCode's panel and Antigravity's numbered list.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};
use unicode_width::UnicodeWidthStr;

use crate::app::App;
use crate::catalog::ProviderId;
use crate::claude_view::{GUTTER, INDENT, fit, wrap};
use crate::question::{Prompt, Question, read_answers};
use crate::sidebar;
use crate::theme::Theme;
use crate::ui;

// OpenCode's own accents, which dani's palette only approximates.
const OPENCODE_BAR: Color = Color::Rgb(157, 124, 216);
const OPENCODE_ON_BAR: Color = Color::Rgb(10, 10, 10);
const OPENCODE_ACTIVE: Color = Color::Rgb(92, 156, 245);
const OPENCODE_PICKED: Color = Color::Rgb(127, 216, 143);
const OPENCODE_MISSING: Color = Color::Rgb(224, 108, 117);

/// Transcript rows kept above a question that is taller than the screen.
const MIN_TRANSCRIPT: usize = 3;

type Lines = Vec<Line<'static>>;

/// A question ready to draw. Only the body scrolls, to keep `focus` in view.
#[derive(Default)]
struct Sheet {
    head: Lines,
    body: Lines,
    foot: Lines,
    focus: (usize, usize),
}

impl Sheet {
    fn into_lines(self, height: usize) -> Lines {
        let room = height.saturating_sub(self.head.len() + self.foot.len()).max(1);
        let (start, end) = self.focus;
        let offset = if self.body.len() <= room {
            0
        } else {
            end.saturating_sub(room).min(start)
        };
        let body = self.body.into_iter().skip(offset).take(room);
        self.head.into_iter().chain(body).chain(self.foot).collect()
    }
}

pub fn draw(frame: &mut Frame, app: &mut App, theme: Theme) {
    let Some((prompt, who)) = app.open_question() else {
        return;
    };
    let area = frame.area();
    let width = area.width as usize;
    let mut sheet = match app.provider {
        ProviderId::Claude => claude(prompt, theme, width),
        ProviderId::OpencodeGo => opencode(prompt, theme, width.saturating_sub(5)),
        ProviderId::Antigravity => {
            let mut sheet = antigravity(prompt, theme, width);
            sheet.foot.push(ui::antigravity_status(app, theme));
            sheet
        }
    };
    if let Some(who) = who {
        let who = format!("  {}", fit(&who, width.saturating_sub(8)));
        sheet.head.insert(0, Line::from(Span::styled(who, fg(theme.muted))));
    }
    let lines = sheet.into_lines((area.height as usize).saturating_sub(MIN_TRANSCRIPT + 1));

    let height = (lines.len() as u16).min(area.height);
    let top = area.height - height;
    let above = Rect::new(area.x, area.y, area.width, top.saturating_sub(1));
    let below = Rect::new(area.x, area.y + top, area.width, height);

    app.notice_row = top.saturating_sub(1);
    let chat = Rect { width: sidebar::chat_width(app, above.width), ..above };
    ui::draw_transcript(frame, app, chat, theme);
    sidebar::draw(frame, app, above, theme);
    frame.render_widget(Clear, below);
    frame.render_widget(Block::default().style(Style::default().bg(theme.bg)), below);
    if app.provider == ProviderId::OpencodeGo {
        let panel = Rect::new(below.x + 2, below.y, below.width.saturating_sub(2), height);
        let block = Block::default()
            .borders(Borders::LEFT)
            .border_type(BorderType::Thick)
            .border_style(Style::default().fg(OPENCODE_BAR))
            .style(Style::default().bg(theme.panel));
        let inner = block.inner(panel);
        frame.render_widget(block, panel);
        frame.render_widget(Paragraph::new(lines), inner);
    } else {
        frame.render_widget(Paragraph::new(lines), below);
    }
}

fn fg(color: Color) -> Style {
    Style::default().fg(color)
}

fn bold(color: Color) -> Style {
    fg(color).add_modifier(Modifier::BOLD)
}

fn wrapped(lines: &mut Lines, text: &str, indent: usize, width: usize, style: Style) {
    let room = width.saturating_sub(indent + 1).max(1);
    for row in wrap(text, room, room, usize::MAX) {
        lines.push(Line::from(vec![
            Span::raw(" ".repeat(indent)),
            Span::styled(row, style),
        ]));
    }
}

/// Adds `text` after `prefix`, with further rows under its first character.
/// `caret` shows where typing goes.
fn row(lines: &mut Lines, prefix: Vec<Span<'static>>, text: &str, style: Style, caret: bool, width: usize) {
    let indent: usize = prefix.iter().map(Span::width).sum();
    let room = width.saturating_sub(indent + 2).max(1);
    let mut rows = wrap(text, room, room, usize::MAX).into_iter().peekable();
    let mut prefix = Some(prefix);
    while let Some(text) = rows.next() {
        let mut spans = prefix
            .take()
            .unwrap_or_else(|| vec![Span::raw(" ".repeat(indent))]);
        spans.push(Span::styled(text, style));
        if caret && rows.peek().is_none() {
            spans.push(Span::styled(" ", style.add_modifier(Modifier::REVERSED)));
        }
        lines.push(Line::from(spans));
    }
}

fn claude(prompt: &Prompt, theme: Theme, width: usize) -> Sheet {
    let plain = fg(theme.fg);
    let muted = fg(theme.muted);
    let selected = fg(theme.quota);
    let lone = prompt.questions.len() == 1;
    let mut sheet = Sheet::default();

    let mut title = vec![Span::raw("  "), Span::styled("Ask ", bold(theme.fg))];
    if lone {
        title.push(Span::styled("· ", muted));
        title.push(Span::styled(prompt.questions[0].header.clone(), plain));
    } else {
        let tabs = prompt.questions.iter().zip(&prompt.answers).map(|(question, answer)| {
            let tick = if answer.given() { " ✔" } else { "" };
            format!(" {}{tick} ", fit(&question.header, 20))
        });
        for (index, label) in tabs.chain([" Submit ".to_string()]).enumerate() {
            if index > 0 {
                title.push(Span::raw(" "));
            }
            let active = index == prompt.tab;
            let style = if active { bold(theme.fg).add_modifier(Modifier::REVERSED) } else { plain };
            title.push(Span::styled(label, style));
        }
    }
    sheet.head = vec![
        Line::from(Span::styled("─".repeat(width), fg(theme.border))),
        Line::from(title),
        Line::from(""),
    ];

    let pointer = |on: bool| Span::styled(if on { "  ❯ " } else { "    " }, selected);
    let hint = if prompt.reviewing() {
        claude_review(&mut sheet, prompt, theme, width);
        let start = sheet.body.len();
        for (index, label) in ["Submit answers", "Cancel"].into_iter().enumerate() {
            let on = prompt.cancel_selected == (index == 1);
            sheet.body.push(Line::from(vec![
                pointer(on),
                Span::styled(format!("{}. ", index + 1), muted),
                Span::styled(label, if on { selected } else { plain }),
            ]));
        }
        sheet.focus = (start, start + 2);
        let back = if lone { "← to go back" } else { "←/→ to switch" };
        format!("↑/↓ to navigate · {back} · enter to select · esc to cancel")
    } else {
        let question = &prompt.questions[prompt.tab];
        let answer = &prompt.answers[prompt.tab];
        let custom = question.options.len();
        wrapped(&mut sheet.body, &question.text, 2, width, plain);

        let prefix = |index: usize, ticked: bool| {
            let mut spans = vec![
                pointer(answer.cursor == index),
                Span::styled(format!("{}. ", index + 1), muted),
            ];
            if question.multi && ticked {
                spans.push(Span::styled("[✔] ", fg(theme.ok)));
            } else if question.multi {
                spans.push(Span::styled("[ ] ", plain));
            }
            spans
        };
        for (index, option) in question.options.iter().enumerate() {
            let start = sheet.body.len();
            let on = answer.cursor == index;
            let style = if on { selected } else { plain };
            let ticked = answer.picked[index];
            row(&mut sheet.body, prefix(index, ticked), &option.label, style, false, width);
            if ticked && !question.multi && let Some(line) = sheet.body.last_mut() {
                line.push_span(Span::styled(" ✔", fg(theme.ok)));
            }
            if !option.description.is_empty() {
                let indent = if question.multi { 11 } else { 7 };
                wrapped(&mut sheet.body, &option.description, indent, width, muted);
            }
            if on {
                sheet.focus = (start, sheet.body.len());
            }
        }

        let start = sheet.body.len();
        let on = answer.cursor == custom;
        let before = prefix(custom, answer.custom_on);
        if answer.custom.is_empty() {
            let mut spans = before;
            let dim = if on { plain.add_modifier(Modifier::DIM) } else { muted };
            if on {
                spans.push(Span::styled("T", dim.add_modifier(Modifier::REVERSED)));
                spans.push(Span::styled("ype something else", dim));
            } else {
                spans.push(Span::styled("Type something else", dim));
            }
            sheet.body.push(Line::from(spans));
        } else {
            row(&mut sheet.body, before, &answer.custom, plain, on, width);
        }
        if question.multi {
            let label = if lone { "Submit" } else { "Next" };
            sheet.body.push(Line::from(vec![
                pointer(answer.cursor > custom),
                Span::raw("   "),
                Span::styled(label, bold(theme.fg)),
            ]));
        }
        if answer.cursor >= custom {
            sheet.focus = (start, sheet.body.len());
        }

        let switch = if lone || answer.cursor >= custom { "" } else { " · ←/→ to switch" };
        let action = match (question.multi, answer.cursor < custom) {
            (true, true) => "space to toggle",
            (true, false) => "enter to confirm",
            (false, true) => "enter to select",
            (false, false) => "enter to submit",
        };
        format!("↑/↓ to navigate{switch} · {action} · esc to cancel")
    };
    sheet.foot = vec![Line::from(""), Line::from(Span::styled(format!("  {hint}"), muted))];
    sheet
}

fn claude_review(sheet: &mut Sheet, prompt: &Prompt, theme: Theme, width: usize) {
    let header = |question: &Question| format!("{}:", fit(&question.header, 20));
    let column = prompt.questions.iter().map(|q| header(q).width()).max().unwrap_or(0) + 2;
    for (index, question) in prompt.questions.iter().enumerate() {
        let label = header(question);
        let pad = " ".repeat(column - label.width());
        let prefix = vec![Span::raw("  "), Span::styled(format!("{label}{pad}"), bold(theme.fg))];
        let (text, color) = match prompt.answer_text(index) {
            Some(text) => (text, theme.fg),
            None => ("Not answered".to_string(), theme.muted),
        };
        row(&mut sheet.body, prefix, &text, fg(color), false, width);
        if let Some(note) = prompt.note(index, ProviderId::Claude) {
            wrapped(&mut sheet.body, &format!("Note: {note}"), column + 2, width, fg(theme.fg));
        }
    }
    sheet.body.push(Line::from(""));
}

/// `width` is the room inside the panel's two-column padding.
fn opencode(prompt: &Prompt, theme: Theme, width: usize) -> Sheet {
    let plain = fg(theme.fg);
    let muted = fg(theme.muted);
    let mut sheet = Sheet { head: vec![Line::from("")], ..Sheet::default() };

    if !prompt.simple() {
        let mut tabs = vec![Span::raw("  ")];
        let given = prompt.answers.iter().map(|answer| answer.given()).chain([false]);
        let labels = prompt
            .questions
            .iter()
            .map(|question| fit(&question.header, 20))
            .chain(["Confirm".to_string()]);
        for (index, (label, given)) in labels.zip(given).enumerate() {
            let style = if index == prompt.tab {
                fg(OPENCODE_ON_BAR).bg(OPENCODE_BAR)
            } else if given {
                plain
            } else {
                muted
            };
            if index > 0 {
                tabs.push(Span::raw(" "));
            }
            tabs.push(Span::styled(format!(" {label} "), style));
        }
        sheet.head.extend([Line::from(tabs), Line::from("")]);
    }

    let mut keys = Vec::new();
    if !prompt.simple() {
        keys.push(("⇆", "tab"));
    }
    if prompt.reviewing() {
        sheet.body.push(Line::from(Span::styled("  Review", plain)));
        for (index, question) in prompt.questions.iter().enumerate() {
            sheet.body.push(Line::from(""));
            let label = Span::styled(format!("{}: ", fit(&question.header, 20)), muted);
            let (text, style) = match prompt.answer_text(index) {
                Some(text) => (text, plain),
                None => ("(not answered)".to_string(), fg(OPENCODE_MISSING)),
            };
            row(&mut sheet.body, vec![Span::raw("  "), label], &text, style, false, width);
        }
        keys.push(("enter", "submit"));
    } else {
        let question = &prompt.questions[prompt.tab];
        let answer = &prompt.answers[prompt.tab];
        let custom = question.options.len();
        let suffix = if question.multi { " (select all that apply)" } else { "" };
        wrapped(&mut sheet.body, &format!("{}{suffix}", question.text), 2, width, plain);
        sheet.body.push(Line::from(""));

        for index in 0..=custom {
            let start = sheet.body.len();
            let on = answer.cursor == index;
            let (label, description, picked) = match question.options.get(index) {
                Some(option) => {
                    (option.label.as_str(), option.description.as_str(), answer.picked[index])
                }
                None => ("Type your own answer", "", answer.custom_on),
            };
            let (number, style) = if on {
                let active = fg(OPENCODE_ACTIVE).bg(theme.border);
                (active, active)
            } else {
                (muted, if picked { fg(OPENCODE_PICKED) } else { plain })
            };
            let label = match (question.multi, picked) {
                (true, true) => format!("[✓] {label}"),
                (true, false) => format!("[ ] {label}"),
                _ => label.to_string(),
            };
            let prefix = vec![
                Span::raw("  "),
                Span::styled(format!("{}. ", index + 1), number),
            ];
            row(&mut sheet.body, prefix, &label, style, false, width);
            if picked && !question.multi && let Some(line) = sheet.body.last_mut() {
                line.push_span(Span::styled(" ✓", fg(OPENCODE_PICKED)));
            }
            if !description.is_empty() {
                wrapped(&mut sheet.body, description, 5, width, muted);
            }
            if index == custom {
                let indent = vec![Span::raw("     ")];
                if prompt.editing && answer.custom.is_empty() {
                    let mut spans = indent;
                    spans.push(Span::styled("T", muted.add_modifier(Modifier::REVERSED)));
                    spans.push(Span::styled("ype your own answer", muted));
                    sheet.body.push(Line::from(spans));
                } else if prompt.editing {
                    row(&mut sheet.body, indent, &answer.custom, plain, true, width);
                } else if !answer.custom.trim().is_empty() {
                    row(&mut sheet.body, indent, &answer.custom, muted, false, width);
                }
            }
            if on {
                sheet.focus = (start, sheet.body.len());
            }
        }
        keys.push(("↑↓", "select"));
        keys.push(match (question.multi, prompt.simple()) {
            (true, _) => ("enter", "toggle"),
            (false, true) => ("enter", "submit"),
            (false, false) => ("enter", "confirm"),
        });
    }
    keys.push(("esc", "dismiss"));

    let mut hint = Vec::new();
    for (key, action) in keys {
        hint.push(Span::styled(format!("  {key} "), plain));
        hint.push(Span::styled(action, muted));
    }
    sheet.foot = vec![Line::from(""), Line::from(hint), Line::from("")];
    sheet
}

fn antigravity(prompt: &Prompt, theme: Theme, width: usize) -> Sheet {
    let plain = fg(theme.fg);
    let gray = fg(Color::DarkGray);
    let total = prompt.questions.len();
    let question = &prompt.questions[prompt.tab];
    let answer = &prompt.answers[prompt.tab];
    let custom = question.options.len();
    let mut sheet = Sheet {
        head: vec![
            Line::from(Span::styled("Question", bold(Color::Yellow))),
            Line::from(Span::styled("─".repeat(width), gray)),
            Line::from(""),
        ],
        ..Sheet::default()
    };

    let title = format!("Question {}/{total}: {}", prompt.tab + 1, question.text);
    wrapped(&mut sheet.body, &title, 0, width, bold(theme.fg));
    sheet.body.push(Line::from(""));
    for index in 0..=custom {
        let start = sheet.body.len();
        let on = answer.cursor == index;
        let label = match question.options.get(index) {
            Some(option) => {
                let tick = match (question.multi, answer.picked[index]) {
                    (true, true) => "[x] ",
                    (true, false) => "[ ] ",
                    _ => "",
                };
                match option.description.as_str() {
                    "" => format!("{tick}{}", option.label),
                    about => format!("{tick}{} ({about})", option.label),
                }
            }
            None if answer.custom_on && !prompt.editing => {
                format!("Write-in... {}", answer.custom.trim())
            }
            None => "Write-in...".to_string(),
        };
        let style = if on { fg(Color::LightBlue) } else { plain };
        let pointer = if on { "> " } else { "  " };
        let prefix = vec![Span::styled(format!("{pointer}{}. ", index + 1), style)];
        row(&mut sheet.body, prefix, &label, style, false, width);
        if on {
            sheet.focus = (start, sheet.body.len());
        }
    }
    if prompt.editing {
        sheet.body.push(Line::from(""));
        sheet.body.push(Line::from(Span::styled("  Your answer:", fg(Color::Gray))));
        row(&mut sheet.body, vec![Span::raw("  ")], &answer.custom, plain, true, width);
        sheet.focus.1 = sheet.body.len();
    }

    let last = prompt.tab + 1 == total;
    let send = match (last, total) {
        (true, 2..) => "Submit All",
        _ if question.multi || prompt.editing => "Submit",
        _ => "Select",
    };
    let mut keys = Vec::new();
    if prompt.editing {
        keys.extend([("enter", send), ("esc", "Back")]);
    } else {
        keys.push(("↑/↓", "Navigate"));
        if prompt.tab > 0 {
            keys.push(("←", "Back"));
        }
        if !last {
            keys.push(("→", "Next"));
        }
        if question.multi && answer.cursor < custom {
            keys.push(("space", "Toggle"));
        }
        keys.push(("enter", if answer.cursor == custom { "Write-in" } else { send }));
        keys.push(("esc", "Skip"));
    }
    let mut hint = vec![Span::raw("  ")];
    for (index, (key, action)) in keys.into_iter().enumerate() {
        if index > 0 {
            hint.push(Span::styled(" · ", gray));
        }
        hint.push(Span::styled(key, bold(Color::LightBlue)));
        hint.push(Span::styled(format!(" {action}"), gray));
    }
    sheet.foot = vec![Line::from(""), Line::from(hint)];
    sheet
}

/// Answered or declined questions in the Claude transcript.
pub fn claude_result(lines: &mut Lines, questions: &[Question], result: &str, theme: Theme, width: u16) {
    let answers = read_answers(questions, result);
    let title = if answers.is_some() {
        "User answered Claude's questions:"
    } else {
        "Declined to answer Claude's questions:"
    };
    lines.push(Line::from(vec![
        Span::styled("● ", fg(theme.muted)),
        Span::styled(title, fg(theme.fg)),
    ]));
    for (index, question) in questions.iter().enumerate() {
        let text = match &answers {
            Some(answers) => {
                format!("{} → {}", question.text, answers[index].unwrap_or("(no answer)"))
            }
            None => {
                let labels: Vec<&str> =
                    question.options.iter().map(|option| option.label.as_str()).collect();
                format!("{} ({})", question.text, labels.join(" / "))
            }
        };
        let elbow = if index == 0 { GUTTER } else { INDENT };
        let prefix = vec![Span::styled(format!("{elbow}· "), fg(theme.muted))];
        row(lines, prefix, &text, fg(theme.muted), false, width as usize);
    }
    lines.push(Line::from(""));
}

/// Asked questions in the OpenCode and Antigravity transcripts; `result` is
/// None while they are still open.
pub fn result(
    lines: &mut Lines,
    style: ProviderId,
    questions: &[Question],
    result: Option<&str>,
    theme: Theme,
    width: u16,
) {
    let width = width as usize;
    let answers = result.and_then(|text| read_answers(questions, text));

    if style == ProviderId::Antigravity {
        for (index, question) in questions.iter().enumerate() {
            let mark = vec![Span::styled("? ", bold(Color::Yellow))];
            row(lines, mark, &question.text, fg(theme.fg), false, width);
            match answers.as_ref().map(|answers| answers[index]) {
                Some(Some(answer)) => {
                    let mark = vec![Span::styled("> ", bold(Color::Blue))];
                    row(lines, mark, answer, bold(Color::Blue), false, width);
                }
                None if result.is_none() => {}
                _ => lines.push(Line::from(Span::styled("(skipped)", fg(Color::Gray)))),
            }
        }
        return;
    }

    let Some(answers) = answers else {
        let plural = if questions.len() == 1 { "" } else { "s" };
        let mut color = fg(theme.muted);
        if result.is_some() {
            color = color.add_modifier(Modifier::CROSSED_OUT);
        }
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(format!("→ Asked {} question{plural}", questions.len()), color),
        ]));
        return;
    };

    let mut rows = vec![Line::from(""), Line::from(Span::styled("  # Questions", fg(theme.muted)))];
    for (question, answer) in questions.iter().zip(answers) {
        rows.push(Line::from(""));
        wrapped(&mut rows, &question.text, 2, width.saturating_sub(3), fg(theme.muted));
        let answer = answer.unwrap_or("(no answer)");
        wrapped(&mut rows, answer, 2, width.saturating_sub(3), fg(theme.fg));
    }
    rows.push(Line::from(""));
    for mut line in rows {
        let pad = width.saturating_sub(3 + line.width());
        line.push_span(Span::raw(" ".repeat(pad)));
        let panel = Style::default().bg(theme.panel);
        let mut spans = vec![Span::raw("  "), Span::styled("┃", panel.fg(theme.bg))];
        spans.extend(line.spans.into_iter().map(|span| {
            let style = span.style.patch(panel);
            span.style(style)
        }));
        lines.push(Line::from(spans));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Screen;
    use crate::catalog;
    use crate::question::tests::{press, sample};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn screen(app: &mut App, width: u16, height: u16) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| ui::draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..height)
            .map(|y| {
                let row: String = (0..width).map(|x| buffer[(x, y)].symbol()).collect();
                row.trim_end().to_string()
            })
            .collect()
    }

    fn app(style: ProviderId, questions: Vec<Question>) -> App {
        let mut app = App::new();
        app.screen = Screen::Chat;
        app.provider = style;
        app.model = catalog::default_model(style).id;
        app.question = Some(Prompt::new(questions));
        app
    }

    /// The last rows of an 80x30 screen after pressing `keys`.
    fn sheet(style: ProviderId, keys: &str, rows: usize) -> Vec<String> {
        let mut app = app(style, sample());
        if !keys.is_empty() {
            press(app.question.as_mut().unwrap(), style, keys);
        }
        screen(&mut app, 80, 30).split_off(30 - rows)
    }

    // The expected rows were copied from the real CLIs.
    #[test]
    fn claude_matches_claude_code() {
        assert_eq!(
            sheet(ProviderId::Claude, "", 11),
            [
                &"─".repeat(80),
                "  Ask  Database   Features   Submit",
                "",
                "  Which database should we use?",
                "  ❯ 1. SQLite",
                "       Embedded, zero setup",
                "    2. Postgres",
                "       Full server, scales well",
                "    3. Type something else",
                "",
                "  ↑/↓ to navigate · ←/→ to switch · enter to select · esc to cancel",
            ]
        );
        assert_eq!(
            sheet(ProviderId::Claude, "enter enter", 11),
            [
                "  Ask  Database ✔   Features ✔   Submit",
                "",
                "  Which features do you want?",
                "  ❯ 1. [✔] Auth",
                "           Login and sessions",
                "    2. [ ] Search",
                "           Full text search",
                "    3. [ ] Type something else",
                "       Next",
                "",
                "  ↑/↓ to navigate · ←/→ to switch · space to toggle · esc to cancel",
            ]
        );
        assert_eq!(
            sheet(ProviderId::Claude, "enter right", 9),
            [
                "  Ask  Database ✔   Features   Submit",
                "",
                "  Database:  SQLite",
                "  Features:  Not answered",
                "",
                "  ❯ 1. Submit answers",
                "    2. Cancel",
                "",
                "  ↑/↓ to navigate · ←/→ to switch · enter to select · esc to cancel",
            ]
        );
    }

    #[test]
    fn opencode_matches_opencode() {
        assert_eq!(
            sheet(ProviderId::OpencodeGo, "", 13),
            [
                "  ┃",
                "  ┃   Database   Features   Confirm",
                "  ┃",
                "  ┃  Which database should we use?",
                "  ┃",
                "  ┃  1. SQLite",
                "  ┃     Embedded, zero setup",
                "  ┃  2. Postgres",
                "  ┃     Full server, scales well",
                "  ┃  3. Type your own answer",
                "  ┃",
                "  ┃  ⇆ tab  ↑↓ select  enter confirm  esc dismiss",
                "  ┃",
            ]
        );
        assert_eq!(
            sheet(ProviderId::OpencodeGo, "enter tab", 11),
            [
                "  ┃   Database   Features   Confirm",
                "  ┃",
                "  ┃  Review",
                "  ┃",
                "  ┃  Database: SQLite",
                "  ┃",
                "  ┃  Features: (not answered)",
                "  ┃",
                "  ┃  ⇆ tab  enter submit  esc dismiss",
                "  ┃",
            ]
            .iter()
            .map(|row| row.to_string())
            .fold(vec!["  ┃".to_string()], |mut rows, row| {
                rows.push(row);
                rows
            })
        );
    }

    #[test]
    fn antigravity_matches_antigravity() {
        let rows = sheet(ProviderId::Antigravity, "", 11);
        assert_eq!(
            rows[..10],
            [
                "Question",
                &"─".repeat(80),
                "",
                "Question 1/2: Which database should we use?",
                "",
                "> 1. SQLite (Embedded, zero setup)",
                "  2. Postgres (Full server, scales well)",
                "  3. Write-in...",
                "",
                "  ↑/↓ Navigate · → Next · enter Select · esc Skip",
            ]
        );
        let rows = sheet(ProviderId::Antigravity, "enter space", 7);
        assert_eq!(
            rows[..6],
            [
                "",
                "> 1. [x] Auth (Login and sessions)",
                "  2. [ ] Search (Full text search)",
                "  3. Write-in...",
                "",
                "  ↑/↓ Navigate · ← Back · space Toggle · enter Submit All · esc Skip",
            ]
        );
    }

    #[test]
    fn the_highlighted_row_stays_visible_on_a_small_screen() {
        for style in ProviderId::ALL {
            let mut questions = sample()[..1].to_vec();
            let option = questions[0].options[0].clone();
            questions[0].options = vec![option; 20];
            questions[0].options[17].label = "Target".into();
            let mut app = app(style, questions);
            app.question.as_mut().unwrap().answers[0].cursor = 17;
            let rows = screen(&mut app, 40, 16);
            assert!(rows.iter().any(|row| row.contains("Target")), "{style:?}: {rows:#?}");
            // Drawing must also survive absurd sizes.
            screen(&mut app, 3, 2);
        }
    }

    #[test]
    fn answers_are_drawn_in_each_transcript() {
        let mut prompt = Prompt::new(sample());
        press(&mut prompt, ProviderId::Antigravity, "enter esc");
        let answered = prompt.result(ProviderId::Antigravity);
        let theme = crate::theme::active(ProviderId::Claude, 1);
        let text = |lines: Lines| -> Vec<String> {
            lines.iter().map(|line| line.to_string().trim_end().to_string()).collect()
        };

        let mut lines = Vec::new();
        claude_result(&mut lines, &prompt.questions, &answered, theme, 80);
        claude_result(&mut lines, &prompt.questions[..1], "declined", theme, 80);
        assert_eq!(
            text(lines),
            [
                "● User answered Claude's questions:",
                "  ⎿  · Which database should we use? → SQLite",
                "     · Which features do you want? → (no answer)",
                "",
                "● Declined to answer Claude's questions:",
                "  ⎿  · Which database should we use? (SQLite / Postgres)",
                "",
            ]
        );

        let mut lines = Vec::new();
        result(&mut lines, ProviderId::Antigravity, &prompt.questions, Some(&answered), theme, 80);
        result(&mut lines, ProviderId::OpencodeGo, &prompt.questions, None, theme, 80);
        assert_eq!(
            text(lines),
            [
                "? Which database should we use?",
                "> SQLite",
                "? Which features do you want?",
                "(skipped)",
                "  → Asked 2 questions",
            ]
        );
    }
}
