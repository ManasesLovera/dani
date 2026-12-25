//! Markdown rendering for assistant messages, with clickable links.
//!
//! `ratatui-markdown` renders markdown into styled lines but throws link
//! targets away. We therefore tag every link in the source with zero-width
//! marker characters before rendering (zero width, so wrapping and table
//! layout stay correct), then read the markers back out of the rendered lines.
//! That yields the on-screen cell range of each link, which `apply_links`
//! turns into OSC 8 terminal hyperlinks (Ctrl+click in most terminals).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::num::NonZeroU16;
use std::rc::Rc;
use std::sync::LazyLock;

use ratatui::buffer::{Buffer, CellDiffOption};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui_markdown::ThemeConfig;
use ratatui_markdown::markdown::MarkdownRenderer;
use regex::Regex;
use unicode_width::UnicodeWidthChar;

use crate::theme::Theme;

const OPEN: char = '\u{2060}';
const CLOSE: char = '\u{2062}';
const BIT0: char = '\u{200B}';
const BIT1: char = '\u{200C}';
/// Set around inline code, where the renderer pads with a space of its own.
const PAD_AFTER: char = '\u{2063}';
const PAD_BEFORE: char = '\u{2064}';
const ID_BITS: u32 = 16;
/// Stand-ins for characters the inline parser would treat as emphasis.
const UNDERSCORE: char = '\u{E000}';
const ASTERISK: char = '\u{E001}';

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRegion {
    /// Line index within the rendered block.
    pub line: usize,
    /// First column of the link on that line.
    pub start: u16,
    /// One past the last column.
    pub end: u16,
    pub url: String,
}

#[derive(Clone)]
pub struct Rendered {
    pub lines: Vec<Line<'static>>,
    pub links: Vec<LinkRegion>,
}

thread_local! {
    static RENDER_CACHE: RefCell<HashMap<(u64, usize, usize, Theme), Rc<Rendered>>> =
        RefCell::new(HashMap::new());
}

fn fnv(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for &byte in bytes {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Renders markdown, reusing the result for unchanged text at the same width
/// and theme so frames and streaming replies do not re-parse old messages.
pub fn render(text: &str, theme: Theme, width: usize) -> Rendered {
    let key = (fnv(text.as_bytes()), text.len(), width, theme);
    if let Some(found) = RENDER_CACHE.with(|cache| cache.borrow().get(&key).cloned()) {
        return (*found).clone();
    }
    let rendered = Rc::new(render_uncached(text, theme, width));
    RENDER_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.insert(key, rendered.clone());
    });
    (*rendered).clone()
}

/// For the reply still streaming: its text changes every frame, so caching it
/// would only fill the cache with stale prefixes.
pub fn render_uncached(text: &str, theme: Theme, width: usize) -> Rendered {
    let mut urls = Vec::new();
    // Plain prose needs no marker pass: only backticks, links and bare URLs
    // change the text the markdown parser sees.
    let marked: Cow<'_, str> =
        if text.contains('`') || text.contains('[') || text.contains("http") {
            Cow::Owned(mark_links(text, &mut urls))
        } else {
            Cow::Borrowed(text)
        };

    let config = ThemeConfig::new()
        .with_text_color(theme.fg)
        .with_muted_text_color(theme.muted)
        .with_primary_color(theme.accent)
        .with_secondary_color(theme.accent2)
        .with_info_color(theme.path)
        .with_accent_yellow(theme.code)
        .with_border_color(theme.border)
        .with_focused_border_color(theme.accent);
    let renderer = MarkdownRenderer::new(width.max(10));
    let blocks = renderer.parse(&marked);
    let mut lines = renderer.render(&blocks, &config);
    while lines.last().is_some_and(|line| line.width() == 0) {
        lines.pop();
    }

    extract(lines, &mut urls, theme)
}

/// Renders a reply that is still streaming. Complete paragraphs (split at
/// blank lines outside fenced code blocks) are cached, so each chunk only
/// re-parses the tail instead of the whole reply. The parser treats a blank
/// line as a hard block break, so concatenating the rendered pieces yields the
/// same lines and links as rendering the whole text at once.
pub fn render_streaming(text: &str, theme: Theme, width: usize) -> Rendered {
    let splits = streaming_splits(text);
    if splits.is_empty() {
        return render_uncached(text, theme, width);
    }
    let mut lines = Vec::new();
    let mut links = Vec::new();
    let mut start = 0usize;
    for end in splits.iter().chain(std::iter::once(&text.len())) {
        let chunk = &text[start..*end];
        let last = *end == text.len();
        let rendered = if last {
            render_uncached(chunk, theme, width)
        } else {
            render(chunk, theme, width)
        };
        let offset = lines.len();
        lines.extend(rendered.lines);
        links.extend(rendered.links.into_iter().map(|mut link| {
            link.line += offset;
            link
        }));
        start = *end;
    }
    Rendered { lines, links }
}

/// Byte offsets where stable chunks of a streaming reply start: the beginning
/// of a blank line outside a fenced code block, after some content.
fn streaming_splits(text: &str) -> Vec<usize> {
    let mut splits = Vec::new();
    let mut in_code = false;
    let mut has_content = false;
    let mut at = 0usize;
    for line in text.split_inclusive('\n') {
        let start = at;
        at += line.len();
        let body = line.strip_suffix('\n').unwrap_or(line);
        let trimmed = body.trim();
        if in_code {
            if trimmed.starts_with("```") && trimmed[3..].trim().is_empty() {
                in_code = false;
            }
            has_content = true;
            continue;
        }
        if trimmed.starts_with("```") {
            in_code = true;
            has_content = true;
            continue;
        }
        if trimmed.is_empty() {
            if has_content && start > 0 {
                splits.push(start);
            }
            has_content = false;
        } else {
            has_content = true;
        }
    }
    splits
}

/// Only plain web and mail links are ever made clickable. Control characters
/// are rejected so model output can never smuggle terminal escapes into the
/// hyperlink sequence.
pub fn is_safe_url(url: &str) -> bool {
    let scheme_ok = ["http://", "https://", "mailto:"]
        .iter()
        .any(|scheme| url.starts_with(scheme));
    scheme_ok
        && url.len() < 2048
        && !url.chars().any(|ch| ch.is_control() || ch.is_whitespace())
}

// ---------------------------------------------------------------- marking

fn mark_links(src: &str, urls: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(src.len());
    let mut in_fence = false;

    for (index, line) in src.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            out.push_str(line);
        } else if in_fence || !(line.contains('`') || line.contains('[') || line.contains("http")) {
            out.push_str(line);
        } else {
            mark_line(line, urls, &mut out);
        }
    }
    out
}

fn mark_line(line: &str, urls: &mut Vec<String>, out: &mut String) {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut in_code = false;

    while i < chars.len() {
        let ch = chars[i];

        if ch == '`' {
            // Emphasis and table syntax next to the backtick must stay intact.
            let touches_text = |at: Option<&char>| {
                at.is_some_and(|ch| !ch.is_whitespace() && !"`*_~[]|".contains(*ch))
            };
            if in_code {
                out.push('`');
                if touches_text(chars.get(i + 1)) {
                    out.push(PAD_BEFORE);
                }
            } else {
                if i > 0 && touches_text(chars.get(i - 1)) && chars[i + 1..].contains(&'`') {
                    out.push(PAD_AFTER);
                }
                out.push('`');
            }
            in_code = !in_code;
            i += 1;
            continue;
        } else if !in_code && urls.len() < (1 << ID_BITS) - 1 {
            if ch == '['
                && !(i > 0 && chars[i - 1] == '!')
                && let Some((text_end, url_start, url_end)) = markdown_link(&chars, i)
            {
                let text: String = chars[i + 1..text_end].iter().collect();
                let target: String = chars[url_start..url_end].iter().collect();
                let url = target.split_whitespace().next().unwrap_or("").to_string();
                if is_safe_url(&url) {
                    let label = if text.is_empty() { protect(&url) } else { text };
                    push_open(out, urls.len());
                    urls.push(url);
                    out.push_str(&label);
                    out.push(CLOSE);
                    i = url_end + 1;
                    continue;
                }
            }

            if ch == 'h'
                && (i == 0 || !chars[i - 1].is_alphanumeric())
                && let Some(end) = bare_url_end(&chars, i)
            {
                let url: String = chars[i..end].iter().collect();
                if is_safe_url(&url) {
                    push_open(out, urls.len());
                    out.push_str(&protect(&url));
                    out.push(CLOSE);
                    urls.push(url);
                    i = end;
                    continue;
                }
            }
        }

        out.push(ch);
        i += 1;
    }
}

/// For `[text](url)` starting at `open`: (index of `]`, url start, index of `)`).
fn markdown_link(chars: &[char], open: usize) -> Option<(usize, usize, usize)> {
    let mut depth = 0usize;
    let mut close = None;
    for (offset, ch) in chars[open + 1..].iter().enumerate() {
        match ch {
            '[' => depth += 1,
            ']' if depth == 0 => {
                close = Some(open + 1 + offset);
                break;
            }
            ']' => depth -= 1,
            _ => {}
        }
    }
    let close = close?;
    if chars.get(close + 1) != Some(&'(') {
        return None;
    }

    let url_start = close + 2;
    let mut paren = 1usize;
    for (offset, ch) in chars[url_start..].iter().enumerate() {
        match ch {
            '(' => paren += 1,
            ')' => {
                paren -= 1;
                if paren == 0 {
                    return Some((close, url_start, url_start + offset));
                }
            }
            _ => {}
        }
    }
    None
}

fn bare_url_end(chars: &[char], start: usize) -> Option<usize> {
    const HTTP: &[char] = &['h', 't', 't', 'p', ':', '/', '/'];
    const HTTPS: &[char] = &['h', 't', 't', 'p', 's', ':', '/', '/'];
    let rest = chars.get(start..)?;
    if !rest.starts_with(HTTPS) && !rest.starts_with(HTTP) {
        return None;
    }
    let mut end = start;
    while end < chars.len() && !chars[end].is_whitespace() && !"<>\"".contains(chars[end]) {
        end += 1;
    }
    while end > start && ".,;:!?)]}'".contains(chars[end - 1]) {
        end -= 1;
    }
    (end > start + 8).then_some(end)
}

fn push_open(out: &mut String, id: usize) {
    out.push(OPEN);
    for bit in (0..ID_BITS).rev() {
        out.push(if (id >> bit) & 1 == 1 { BIT1 } else { BIT0 });
    }
}

fn protect(url: &str) -> String {
    if !url.contains('_') && !url.contains('*') {
        return url.to_string();
    }
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        match ch {
            '_' => out.push(UNDERSCORE),
            '*' => out.push(ASTERISK),
            other => out.push(other),
        }
    }
    out
}

// ------------------------------------------------------------- extraction

#[derive(Clone, Copy)]
struct Cell {
    ch: char,
    style: Style,
    link: Option<usize>,
}

fn extract(lines: Vec<Line<'static>>, urls: &mut Vec<String>, theme: Theme) -> Rendered {
    let link_style = Style::default()
        .fg(theme.path)
        .add_modifier(Modifier::UNDERLINED);
    static BARE_URL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"https?://[^\s<>"]+"#).expect("valid url regex"));
    let bare = &*BARE_URL;

    let mut out_lines = Vec::with_capacity(lines.len());
    let mut links = Vec::new();
    let mut current: Option<usize> = None;
    let mut reading: Option<(u32, u32)> = None; // (bits so far, value)

    for (line_index, line) in lines.into_iter().enumerate() {
        let mut cells: Vec<Cell> = Vec::new();
        let mut skip_space = false;

        for span in &line.spans {
            for ch in span.content.chars() {
                if let Some((count, value)) = reading {
                    let value = (value << 1) | u32::from(ch == BIT1);
                    if count + 1 == ID_BITS {
                        current = Some(value as usize);
                        reading = None;
                    } else {
                        reading = Some((count + 1, value));
                    }
                    continue;
                }
                if std::mem::take(&mut skip_space) && ch == ' ' {
                    continue;
                }
                match ch {
                    PAD_AFTER => skip_space = true,
                    PAD_BEFORE => {
                        cells.pop_if(|cell| cell.ch == ' ');
                    }
                    OPEN => reading = Some((0, 0)),
                    CLOSE => current = None,
                    BIT0 | BIT1 => {}
                    _ => cells.push(Cell {
                        ch: match ch {
                            UNDERSCORE => '_',
                            ASTERISK => '*',
                            other => other,
                        },
                        style: span.style,
                        link: current.filter(|id| *id < urls.len()),
                    }),
                }
            }
        }

        // Bare URLs the marker pass could not see (inside code spans/blocks).
        let plain: String = if cells.iter().any(|cell| cell.ch == 'h') {
            cells.iter().map(|cell| cell.ch).collect()
        } else {
            String::new()
        };
        if plain.contains("http") {
            for found in bare.find_iter(&plain) {
                let raw = found.as_str();
                let trimmed = raw.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}', '\'']);
                let first = plain[..found.start()].chars().count();
                let last = first + trimmed.chars().count();
                if trimmed.len() > 8
                    && is_safe_url(trimmed)
                    && cells[first..last].iter().all(|cell| cell.link.is_none())
                {
                    urls.push(trimmed.to_string());
                    for cell in &mut cells[first..last] {
                        cell.link = Some(urls.len() - 1);
                    }
                }
            }
        }

        // Link regions: runs of one link id, trimmed of whitespace.
        let mut column = 0u16;
        let mut run: Option<(usize, u16, u16)> = None; // (id, start, end)
        for cell in &cells {
            let width = cell.ch.width().unwrap_or(0) as u16;
            let linked = cell.link.filter(|_| !cell.ch.is_whitespace());
            match (linked, &mut run) {
                (Some(id), Some((run_id, _, end))) if *run_id == id => *end = column + width,
                (Some(id), slot) => {
                    if let Some((run_id, start, end)) = slot.take() {
                        links.push(region(line_index, start, end, &urls[run_id]));
                    }
                    *slot = Some((id, column, column + width));
                }
                (None, slot) if cell.ch.is_whitespace() && slot.is_some() => {}
                (None, slot) => {
                    if let Some((run_id, start, end)) = slot.take() {
                        links.push(region(line_index, start, end, &urls[run_id]));
                    }
                }
            }
            column += width;
        }
        if let Some((run_id, start, end)) = run {
            links.push(region(line_index, start, end, &urls[run_id]));
        }

        // Rebuild spans, grouping neighbours that share a style.
        let mut spans: Vec<Span<'static>> = Vec::new();
        let mut buffer = String::new();
        let mut buffer_style = Style::default();
        for cell in &cells {
            let style = if cell.link.is_some() && !cell.ch.is_whitespace() {
                cell.style.patch(link_style)
            } else {
                cell.style
            };
            if !buffer.is_empty() && style != buffer_style {
                spans.push(Span::styled(std::mem::take(&mut buffer), buffer_style));
            }
            buffer_style = style;
            buffer.push(cell.ch);
        }
        if !buffer.is_empty() {
            spans.push(Span::styled(buffer, buffer_style));
        }

        let mut rebuilt = Line::from(spans);
        rebuilt.style = line.style;
        rebuilt.alignment = line.alignment;
        out_lines.push(rebuilt);
    }

    Rendered {
        lines: out_lines,
        links,
    }
}

fn region(line: usize, start: u16, end: u16, url: &str) -> LinkRegion {
    LinkRegion {
        line,
        start,
        end,
        url: url.to_string(),
    }
}

// ------------------------------------------------------------- hyperlinks

/// Wraps already-drawn cells in OSC 8 hyperlink sequences. `rows` maps a
/// region to its screen row (or `None` when scrolled out of view).
pub fn apply_links(buf: &mut Buffer, area: Rect, links: &[(u16, u16, u16, &str)]) {
    for (id, (row, start, end, url)) in links.iter().enumerate() {
        if !is_safe_url(url) || *row < area.y || *row >= area.y + area.height {
            continue;
        }
        for column in *start..*end {
            let x = area.x + column;
            if x >= area.x + area.width {
                break;
            }
            let cell = &mut buf[(x, *row)];
            let symbol = cell.symbol().to_string();
            if symbol.is_empty() || symbol.starts_with('\x1b') {
                continue;
            }
            // The escape sequences must not count towards the cell's width, or
            // the terminal diff would skip the cells that follow.
            let width = symbol.chars().map(|ch| ch.width().unwrap_or(0)).sum::<usize>().max(1);
            cell.set_symbol(&format!(
                "\x1b]8;id={id};{url}\x1b\\{symbol}\x1b]8;;\x1b\\"
            ))
            .set_diff_option(CellDiffOption::ForcedWidth(
                NonZeroU16::new(width as u16).unwrap_or(NonZeroU16::MIN),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn theme() -> Theme {
        crate::theme::active(crate::catalog::ProviderId::Claude, 0)
    }

    fn plain(lines: &[Line<'static>]) -> Vec<String> {
        lines
            .iter()
            .map(|line| line.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect()
    }

    #[test]
    fn markdown_link_keeps_text_and_records_url() {
        let out = render("see [the docs](https://example.com/a_b) now", theme(), 60);
        let text = plain(&out.lines).join("\n");
        assert!(text.contains("see the docs now"), "{text}");
        assert_eq!(out.links.len(), 1);
        assert_eq!(out.links[0].url, "https://example.com/a_b");
        assert_eq!(out.links[0].end - out.links[0].start, "the docs".len() as u16);
    }

    #[test]
    fn bare_url_with_underscores_survives() {
        let out = render("open https://example.com/a_b_c. ok", theme(), 60);
        let text = plain(&out.lines).join("\n");
        assert!(text.contains("https://example.com/a_b_c."), "{text}");
        assert_eq!(out.links[0].url, "https://example.com/a_b_c");
    }

    #[test]
    fn code_blocks_do_not_become_links_but_urls_in_them_are_clickable() {
        let out = render("```\n[x](https://a.io)\n```", theme(), 60);
        let text = plain(&out.lines).join("\n");
        assert!(text.contains("[x](https://a.io)"), "{text}");
    }

    #[test]
    fn inline_code_is_not_padded() {
        let src = "Edit (`a.rs`), `b`/`c`; then `e` too.";
        let out = render(src, theme(), 60);
        let text = plain(&out.lines).join("\n");
        assert_eq!(text, "Edit (a.rs), b/c; then e too.");
    }

    #[test]
    fn unsafe_schemes_are_not_linked() {
        let out = render("[x](javascript:alert(1)) and [y](file:///etc/passwd)", theme(), 60);
        assert!(out.links.is_empty());
        assert!(!is_safe_url("https://a.io/\x1b]8;;"));
    }

    #[test]
    fn wrapped_link_yields_a_region_per_line() {
        let out = render("[one two three four five six](https://a.io)", theme(), 12);
        assert!(out.links.len() >= 2, "{:?}", out.links);
        assert!(out.links.iter().all(|link| link.url == "https://a.io"));
    }

    #[test]
    fn hyperlink_cells_do_not_corrupt_the_diff() {
        let area = Rect::new(0, 0, 10, 1);
        let mut buf = Buffer::empty(area);
        buf.set_string(0, 0, "abcdefghij", Style::default());
        apply_links(&mut buf, area, &[(0, 1, 4, "https://a.io")]);
        let updates = Buffer::empty(area).diff(&buf);
        assert_eq!(updates.len(), 10, "every cell must be redrawn exactly once");
    }

    #[test]
    fn streaming_markdown_matches_full_render_for_long_messages() {
        let samples = [
            "First paragraph with **bold** and `code`.\n\nSecond [link](https://example.com/a).\n\n- one\n- two\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```rust\nlet x = 1;\n\nlet y = 2;\n```\n\nAfter the fence.\n",
            "Line one\nline two\n\n\n\n### Heading\n\n> quote\n> more\n\nEnd https://example.com/x_y.\n\n\n",
            "Only one paragraph.\n",
            "",
            "\n\nStart with blanks\n\n```\nunclosed fence\n",
        ];
        for sample in samples {
            let full = render_uncached(sample, theme(), 42);
            let full_text = plain(&full.lines);
            assert_eq!(plain(&render_streaming(sample, theme(), 42).lines), full_text);
            assert_eq!(render_streaming(sample, theme(), 42).links, full.links);
            for split in 1..=sample.len() {
                if !sample.is_char_boundary(split) {
                    continue;
                }
                let piece = &sample[..split];
                let streamed = render_streaming(piece, theme(), 42);
                let whole = render_uncached(piece, theme(), 42);
                assert_eq!(plain(&streamed.lines), plain(&whole.lines), "at {split}: {piece:?}");
                assert_eq!(streamed.links, whole.links, "at {split}: {piece:?}");
            }
        }
    }
}
