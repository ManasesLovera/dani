//! Mouse text selection that copies on release, as OpenCode and Claude Code do.
//!
//! A selection in the transcript is anchored to transcript rows, so it stays on
//! its text while the view scrolls or a reply streams in. Everywhere else it is
//! anchored to the screen and kept inside the box it started in.

use std::io::Write;
use std::process::{Command, Stdio};

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::Line;
use ratatui::widgets::{Paragraph, Widget, Wrap};
use unicode_width::UnicodeWidthStr;

use crate::images;

/// Terminals commonly drop longer OSC 52 payloads.
const MAX_OSC52: usize = 100_000;
/// How far to look for the unwrapped version of a row.
const LOOKAHEAD: usize = 400;

/// Rows of the chat header whose first row starts with a logo mark, and the
/// columns that mark takes, so selections leave it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub width: u16,
    pub rows: [usize; 3],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pos {
    pub row: usize,
    pub col: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Char,
    Word,
    Line,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Region {
    /// Rows count from the top of the transcript.
    Transcript,
    /// Rows are screen rows inside this box.
    Screen(Rect),
}

#[derive(Debug, Clone)]
pub struct Selection {
    pub region: Region,
    pub anchor: Pos,
    pub focus: Pos,
    pub unit: Unit,
    /// The button is still down.
    pub dragging: bool,
    /// Released, and waiting for the next draw to read the text.
    pub copy: bool,
    /// Where the pointer is on screen.
    pub pointer: (u16, u16),
    /// Transcript width the rows were counted at.
    width: u16,
    /// The clicked word, kept for when it scrolls out of view.
    anchor_word: Option<(u16, u16)>,
    /// What was copied from the screen; the highlight goes once it changes.
    copied: Option<String>,
}

impl Selection {
    pub fn new(region: Region, at: Pos, unit: Unit, pointer: (u16, u16), width: u16) -> Self {
        Self {
            region,
            anchor: at,
            focus: at,
            unit,
            dragging: true,
            copy: false,
            pointer,
            width,
            anchor_word: None,
            copied: None,
        }
    }

    /// A plain click selects nothing.
    pub fn visible(&self) -> bool {
        self.unit != Unit::Char || self.anchor != self.focus
    }

    pub fn fits(&self, width: u16) -> bool {
        self.width == width
    }

    /// First and last selected cell, both included.
    fn bounds(&mut self, row_at: impl Fn(usize) -> Option<Row>) -> (Pos, Pos) {
        let (first, last) = (self.anchor.min(self.focus), self.anchor.max(self.focus));
        match self.unit {
            Unit::Char => (first, last),
            Unit::Line => (Pos { col: 0, ..first }, Pos { col: u16::MAX, ..last }),
            Unit::Word => {
                let word = |at: Pos| row_at(at.row).map(|row| row.word(at.col));
                if self.anchor_word.is_none() {
                    self.anchor_word = word(self.anchor);
                }
                let span = |at: Pos, (from, to): (u16, u16)| {
                    (Pos { col: from, ..at }, Pos { col: to, ..at })
                };
                let near = span(self.anchor, self.anchor_word.unwrap_or((self.anchor.col, self.anchor.col)));
                let far = span(self.focus, word(self.focus).unwrap_or((self.focus.col, self.focus.col)));
                (near.0.min(far.0), near.1.max(far.1))
            }
        }
    }
}

struct Cell {
    x: u16,
    width: u16,
    symbol: String,
}

/// One row of cells, with the columns that hold selectable text.
struct Row {
    cells: Vec<Cell>,
    start: u16,
    end: u16,
    /// A header row that held only its logo, so it has nothing to copy.
    logo_only: bool,
}

impl Row {
    fn read(buf: &Buffer, area: Rect, y: u16) -> Self {
        let mut cells = Vec::new();
        let mut x = 0;
        while x < area.width {
            let symbol = buf[(area.x + x, y)].symbol().to_string();
            let width = (symbol.width() as u16).max(1);
            cells.push(Cell { x, width, symbol });
            x += width;
        }
        let mut row = Self { cells, start: 0, end: 0, logo_only: false };
        row.end = row.text_end(blank);
        row
    }

    fn text_end(&self, skip: fn(&str) -> bool) -> u16 {
        self.cells
            .iter()
            .rfind(|cell| !skip(&cell.symbol))
            .map_or(0, |cell| cell.x + cell.width)
    }

    /// Leaves out the markers and indent dani draws before the text.
    fn transcript(mut self, header_width: Option<u16>) -> Self {
        let at = |x: u16| {
            self.cells
                .iter()
                .find(|cell| cell.x == x)
                .map_or(" ", |cell| cell.symbol.as_str())
        };
        self.start = if let Some(width) = header_width {
            self.logo_only = self.end <= width;
            width
        } else if blank(at(0)) && blank(at(1)) && at(2) == "⎿" {
            if blank(at(4)) { 5 } else { 4 }
        } else if blank(at(0)) && blank(at(1)) && marker(at(2)) && blank(at(3)) {
            4
        } else if (blank(at(0)) || marker(at(0))) && blank(at(1)) {
            2
        } else {
            0
        };
        self
    }

    /// Leaves out borders and the space inside them.
    fn boxed(mut self) -> Self {
        let edge = |symbol: &str| blank(symbol) || border(symbol);
        self.end = self.text_end(edge);
        if self.cells.first().is_some_and(|cell| border(&cell.symbol)) {
            self.start = self
                .cells
                .iter()
                .find(|cell| !edge(&cell.symbol))
                .map_or(self.end, |cell| cell.x);
        }
        self
    }

    /// Leaves out the prompt and the drawn cursor.
    fn input(mut self, start: u16) -> Self {
        for cell in &mut self.cells {
            if cell.symbol == "▌" {
                cell.symbol = " ".into();
            }
        }
        self.start = start;
        self.end = self.text_end(blank);
        self
    }

    fn text(&self, from: u16, to: u16) -> String {
        self.cells
            .iter()
            .filter(|cell| cell.x >= self.start && cell.x < self.end)
            .filter(|cell| cell.x <= to && cell.x + cell.width > from)
            .map(|cell| cell.symbol.as_str())
            .collect()
    }

    fn word(&self, col: u16) -> (u16, u16) {
        let Some(at) = self
            .cells
            .iter()
            .position(|cell| (cell.x..cell.x + cell.width).contains(&col))
        else {
            return (col, col);
        };
        let part = |cell: &Cell| {
            cell.x >= self.start
                && cell
                    .symbol
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || "/-+\\~_.".contains(ch))
        };
        let (mut from, mut to) = (at, at);
        if part(&self.cells[at]) {
            while from > 0 && part(&self.cells[from - 1]) {
                from -= 1;
            }
            while to + 1 < self.cells.len() && part(&self.cells[to + 1]) {
                to += 1;
            }
        }
        (self.cells[from].x, self.cells[to].x + self.cells[to].width - 1)
    }

    fn highlight(&self, buf: &mut Buffer, area: Rect, y: u16, cols: (u16, u16), bg: Option<Color>) {
        for cell in &self.cells {
            let inside = cell.x >= self.start.max(cols.0) || cell.x + cell.width > self.start.max(cols.0);
            if !inside || cell.x < self.start || cell.x >= self.end || cell.x > cols.1 {
                continue;
            }
            for x in cell.x..(cell.x + cell.width).min(area.width) {
                let target = &mut buf[(area.x + x, y)];
                let style = match bg {
                    Some(bg) => Style::default().bg(bg),
                    // Swap, as OpenCode does on its transparent text.
                    None => Style::default().bg(target.fg).fg(Color::Rgb(0, 0, 0)),
                };
                target.set_style(style);
            }
        }
    }
}

fn blank(symbol: &str) -> bool {
    symbol.trim().is_empty()
}

fn marker(symbol: &str) -> bool {
    ["●", "❯", ">", "✻", "⏺", "⚠"].contains(&symbol)
        || symbol.chars().all(|ch| ('\u{2800}'..='\u{28FF}').contains(&ch))
}

fn border(symbol: &str) -> bool {
    symbol.chars().all(|ch| ('\u{2500}'..='\u{257F}').contains(&ch))
}

/// The selected columns of `row`.
fn columns(row: usize, first: Pos, last: Pos) -> (u16, u16) {
    (
        if row == first.row { first.col } else { 0 },
        if row == last.row { last.col } else { u16::MAX },
    )
}

/// Highlights the visible part of a transcript selection. `top` is the
/// transcript row on the first screen row. Returns the selected range.
pub fn draw_transcript(
    buf: &mut Buffer,
    selection: &mut Selection,
    area: Rect,
    top: usize,
    header: Option<Header>,
    bg: Option<Color>,
) -> (Pos, Pos) {
    let read = |buf: &Buffer, row: usize| {
        let y = row.checked_sub(top).filter(|y| *y < area.height as usize)?;
        let skip = header
            .filter(|header| header.rows.contains(&row))
            .map(|header| header.width);
        Some(Row::read(buf, area, area.y + y as u16).transcript(skip))
    };
    let (first, last) = selection.bounds(|row| read(buf, row));
    for row in first.row.max(top)..=last.row.min(top + area.height as usize) {
        if let Some(cells) = read(buf, row) {
            let y = area.y + (row - top) as u16;
            cells.highlight(buf, area, y, columns(row, first, last), bg);
        }
    }
    (first, last)
}

/// The text between two transcript positions. `wide` is the same transcript
/// laid out without wrapping, used to undo soft wraps.
pub fn transcript_text(
    lines: &[Line<'static>],
    wide: &[Line<'static>],
    width: u16,
    header_width: Option<u16>,
    (first, last): (Pos, Pos),
) -> String {
    let mut rows = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let paragraph = Paragraph::new(line.clone()).wrap(Wrap { trim: false });
        let area = Rect::new(0, 0, width, paragraph.line_count(width) as u16);
        let mut buf = Buffer::empty(area);
        paragraph.render(area, &mut buf);
        for y in 0..area.height {
            let skip = header_width.filter(|_| (1..=3).contains(&index) && y == 0);
            rows.push(Row::read(&buf, area, y).transcript(skip));
        }
    }
    let wide: Vec<String> = wide
        .iter()
        .enumerate()
        .map(|(index, line)| {
            let text = line.to_string();
            match header_width {
                // The wrapped rows start after the logo, so the unwrapped
                // comparison must drop it too.
                Some(width) if (1..=3).contains(&index) => text.chars().skip(width as usize).collect(),
                _ => text,
            }
        })
        .collect();
    join(&rows, 0, &wide, first, last)
}

/// Highlights a selection outside the transcript and returns its text, or None
/// once the text under it is no longer what was copied.
pub fn draw_screen(
    buf: &mut Buffer,
    selection: &mut Selection,
    area: Rect,
    input: Option<(&str, u16)>,
    bg: Option<Color>,
) -> Option<String> {
    if buf.area.intersection(area) != area {
        return None;
    }
    let read = |buf: &Buffer, y: usize| {
        let row = Row::read(buf, area, y as u16);
        if let Some((_, start)) = input { row.input(start) } else { row.boxed() }
    };
    let (top, bottom) = (area.y as usize, area.bottom() as usize);
    let (first, last) =
        selection.bounds(|row| (top..bottom).contains(&row).then(|| read(buf, row)));
    let rows: Vec<Row> = (top..bottom).map(|y| read(buf, y)).collect();
    let wide: Vec<String> = input
        .map(|(text, _)| text.split('\n').map(str::to_string).collect())
        .unwrap_or_default();
    let text = join(&rows, top, &wide, first, last);
    if selection.copied.as_ref().is_some_and(|copied| *copied != text) {
        return None;
    }
    if selection.copy {
        selection.copied = Some(text.clone());
    }
    for (y, row) in (top..).zip(&rows) {
        if (first.row..=last.row).contains(&y) {
            row.highlight(buf, area, y as u16, columns(y, first, last), bg);
        }
    }
    Some(text)
}

fn join(rows: &[Row], top: usize, wide: &[String], first: Pos, last: Pos) -> String {
    let visible: Vec<usize> = (0..rows.len())
        .filter(|&index| !rows[index].logo_only)
        .collect();
    let full: Vec<String> = visible
        .iter()
        .map(|&index| rows[index].text(0, u16::MAX))
        .collect();
    let mut wraps = vec![None; rows.len()];
    for (index, wrap) in visible.into_iter().zip(soft_wraps(&full, wide)) {
        wraps[index] = wrap;
    }
    let mut out = String::new();
    let mut soft = false;
    for (index, row) in rows.iter().enumerate() {
        if row.logo_only {
            continue;
        }
        let at = top + index;
        if at < first.row || at > last.row {
            continue;
        }
        let (from, to) = columns(at, first, last);
        let text = row.text(from, to);
        out.push_str(if soft { text.trim() } else { text.trim_end() });
        if at < last.row {
            soft = wraps[index].is_some();
            out.push_str(wraps[index].unwrap_or("\n"));
        }
    }
    out.trim_matches('\n').trim_end().to_string()
}

/// For each row, what joins it to the next one if they are a single line that
/// was wrapped to fit, or None at a real line break.
fn soft_wraps(rows: &[String], wide: &[String]) -> Vec<Option<&'static str>> {
    let squeeze = |text: &str| text.split_whitespace().collect::<String>();
    // Markers sit in the gutter, which `rows` leaves out.
    let wide: Vec<(String, Vec<usize>)> = wide
        .iter()
        .map(|line| {
            let body = strip_marker(line);
            let mut text = String::new();
            let mut spaces = Vec::new();
            for ch in body.chars() {
                if ch.is_whitespace() {
                    spaces.push(text.len());
                } else {
                    text.push(ch);
                }
            }
            (text, spaces)
        })
        .filter(|(text, _)| !text.is_empty())
        .collect();
    let rows: Vec<String> = rows.iter().map(|row| squeeze(row)).collect();

    let mut wraps = vec![None; rows.len()];
    let (mut row, mut next) = (0, 0);
    while row < rows.len() {
        let found = (next..wide.len().min(next + LOOKAHEAD))
            .find_map(|at| wrapped_rows(&rows[row..], &wide[at].0).map(|count| (at, count)));
        let Some((at, count)) = found else {
            row += 1;
            continue;
        };
        let mut offset = 0;
        for wrapped in row..row + count - 1 {
            offset += rows[wrapped].len();
            let spaced = wide[at].1.binary_search(&offset).is_ok();
            wraps[wrapped] = Some(if spaced { " " } else { "" });
        }
        row += count;
        next = at + 1;
    }
    wraps
}

/// How many of the first rows make up exactly `line`.
fn wrapped_rows(rows: &[String], line: &str) -> Option<usize> {
    let mut rest = line;
    for (index, row) in rows.iter().enumerate() {
        if row.is_empty() {
            return None;
        }
        rest = rest.strip_prefix(row.as_str())?;
        if rest.is_empty() {
            return Some(index + 1);
        }
    }
    None
}

fn strip_marker(line: &str) -> &str {
    let text = line.trim_start();
    let mut chars = text.chars();
    match chars.next() {
        Some(ch) if chars.as_str().starts_with(' ') => {
            let symbol = ch.to_string();
            if marker(&symbol) || ch == '⎿' { chars.as_str() } else { line }
        }
        _ => line,
    }
}

/// Puts `text` on the clipboard, through the desktop's own tool when there is
/// one and always through the terminal, which also works over SSH. Returns
/// false when only the terminal was asked, as it never confirms.
pub fn copy_to_clipboard(text: &str) -> bool {
    let encoded = images::encode_base64(text.as_bytes());
    if encoded.len() <= MAX_OSC52 {
        let mut out = std::io::stdout();
        let _ = out.write_all(osc52(&encoded, std::env::var_os("TMUX").is_some()).as_bytes());
        let _ = out.flush();
    }

    let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    let mut tools: Vec<&[&str]> = Vec::new();
    if cfg!(target_os = "macos") {
        tools.push(&["pbcopy"]);
    } else {
        if set("WAYLAND_DISPLAY") {
            tools.push(&["wl-copy", "--type", "text/plain"]);
        }
        if set("DISPLAY") {
            tools.push(&["xclip", "-selection", "clipboard"]);
            tools.push(&["xsel", "--clipboard", "--input"]);
        }
    }
    tools.into_iter().any(|tool| pipe_to(tool, text))
}

fn osc52(encoded: &str, tmux: bool) -> String {
    let plain = format!("\x1b]52;c;{encoded}\x07");
    if tmux {
        format!("{plain}\x1bPtmux;\x1b{plain}\x1b\\")
    } else {
        plain
    }
}

fn pipe_to(tool: &[&str], text: &str) -> bool {
    let child = Command::new(tool[0])
        .args(&tool[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return false;
    };
    let written = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(text.as_bytes()).is_ok());
    // These tools leave a copy of themselves behind to serve the text.
    child.wait().is_ok_and(|status| status.success()) && written
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(rows: &[&str]) -> Vec<String> {
        rows.iter().map(|row| row.to_string()).collect()
    }

    #[test]
    fn soft_wraps_are_told_from_real_breaks() {
        let rows = strings(&["one two", "three", "", "a/long/pa", "th", "clipped…", "end"]);
        let wide = strings(&["● one two three", "", "  a/long/path", "  clipped text", "  end"]);
        assert_eq!(
            soft_wraps(&rows, &wide),
            [Some(" "), None, None, Some(""), None, None, None]
        );
    }

    #[test]
    fn osc52_is_also_passed_through_tmux() {
        assert_eq!(osc52("aGk=", false), "\x1b]52;c;aGk=\x07");
        assert_eq!(
            osc52("aGk=", true),
            "\x1b]52;c;aGk=\x07\x1bPtmux;\x1b\x1b]52;c;aGk=\x07\x1b\\"
        );
    }

    #[test]
    fn words_and_wide_characters_are_whole() {
        let area = Rect::new(0, 0, 20, 1);
        let mut buf = Buffer::empty(area);
        buf.set_string(0, 0, "see src/a.rs, 日本", Style::default());
        let row = Row::read(&buf, area, 0);
        let (from, to) = row.word(6);
        assert_eq!(row.text(from, to), "src/a.rs");
        // Column 15 is the second half of the first wide character.
        assert_eq!(row.text(15, 15), "日");
    }
}
