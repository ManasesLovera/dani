use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Widget};

const W: usize = 64;
const H: usize = 64;
const PALETTE_LEN: usize = 64;
pub const BG: Color = Color::Rgb(7, 4, 14);

const PIXELS: &[u8; W * H] = include_bytes!("../assets/logo.pixels");
const PALETTE: &[u8; PALETTE_LEN * 3] = include_bytes!("../assets/logo.palette");

pub struct Logo;

fn pixel(index: u8) -> Option<Color> {
    if index as usize >= PALETTE_LEN {
        return None;
    }

    let offset = index as usize * 3;
    Some(Color::Rgb(
        PALETTE[offset],
        PALETTE[offset + 1],
        PALETTE[offset + 2],
    ))
}

fn fit_rect(area: Rect) -> Rect {
    if area.width == 0 || area.height == 0 {
        return Rect::new(area.x, area.y, 0, 0);
    }

    let max_side = (area.width as usize).min(area.height as usize * 2).min(W);
    let side = max_side & !1;

    if side == 0 {
        return Rect::new(area.x, area.y, 0, 0);
    }

    let width = side as u16;
    let height = (side / 2) as u16;

    Rect::new(
        area.x + (area.width.saturating_sub(width)) / 2,
        area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    )
}

impl Widget for Logo {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let rect = fit_rect(area);
        if rect.width == 0 || rect.height == 0 {
            return;
        }

        let w = rect.width as usize;
        let h = rect.height as usize;

        for cell_y in 0..h {
            for cell_x in 0..w {
                let source_x = cell_x * W / w;
                let source_top = (cell_y * 2) * H / (h * 2);
                let source_bottom = (cell_y * 2 + 1) * H / (h * 2);

                let top = pixel(PIXELS[source_top * W + source_x]);
                let bottom = pixel(PIXELS[source_bottom * W + source_x]);

                let x = rect.x + cell_x as u16;
                let y = rect.y + cell_y as u16;

                let Some(cell) = buf.cell_mut((x, y)) else {
                    continue;
                };

                match (top, bottom) {
                    (Some(top), Some(bottom)) => {
                        cell.set_symbol("▀");
                        cell.set_fg(top);
                        cell.set_bg(bottom);
                    }
                    (Some(top), None) => {
                        cell.set_symbol("▀");
                        cell.set_fg(top);
                        cell.set_bg(BG);
                    }
                    (None, Some(bottom)) => {
                        cell.set_symbol("▄");
                        cell.set_fg(bottom);
                        cell.set_bg(BG);
                    }
                    (None, None) => {
                        cell.set_symbol(" ");
                        cell.set_bg(BG);
                    }
                }
            }
        }
    }
}

/// The OpenCode wordmark: chunky lowercase letters built from pixel blocks,
/// in light grays with a darker lower-right edge on each letter.
pub struct OpencodeWordmark;

const WORDMARK_WORD: &str = "opencode";
const WORDMARK_GLYPH_W: usize = 5;
const WORDMARK_GLYPH_H: usize = 7;
const WORDMARK_GAP: usize = 1;
const WORDMARK_W: usize = 47;
/// Padded to an even row count so half blocks line up.
const WORDMARK_H: usize = 8;

fn wordmark_glyph(ch: char) -> [&'static str; WORDMARK_GLYPH_H] {
    match ch {
        'o' => [".###.", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."],
        'p' => ["####.", "#...#", "#...#", "#...#", "####.", "#....", "#...."],
        'e' => [".###.", "#...#", "#....", "#####", "#....", "#...#", ".###."],
        'n' => ["####.", "#...#", "#...#", "#...#", "#...#", "#...#", "#...#"],
        'c' => [".###.", "#...#", "#....", "#....", "#....", "#...#", ".###."],
        'd' => ["....#", ".####", "#...#", "#...#", "#...#", "#...#", ".####"],
        _ => [".....", ".....", ".....", ".....", ".....", ".....", "....."],
    }
}

fn wordmark_pixel(x: usize, y: usize) -> Option<Color> {
    if y >= WORDMARK_GLYPH_H {
        return None;
    }
    let step = WORDMARK_GLYPH_W + WORDMARK_GAP;
    let letter = x / step;
    let col = x % step;
    if col >= WORDMARK_GLYPH_W {
        return None;
    }
    let ch = WORDMARK_WORD.chars().nth(letter)?;
    if wordmark_glyph(ch)[y].as_bytes()[col] != b'#' {
        return None;
    }
    let shade = 242 - col * 12 - y * 5;
    Some(Color::Rgb(
        (shade - 8) as u8,
        (shade - 3) as u8,
        (shade + 2) as u8,
    ))
}

impl Widget for OpencodeWordmark {
    fn render(self, area: Rect, buf: &mut Buffer) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        // Below the native grid size the pixel letters would lose columns or
        // rows, so use a plain wordmark instead.
        if area.width < WORDMARK_W as u16 || area.height < (WORDMARK_H / 2) as u16 {
            let y = area.y + area.height.saturating_sub(1) / 2;
            let row = Rect::new(area.x, y, area.width, 1);
            let text = Line::from(Span::styled(
                WORDMARK_WORD,
                Style::default()
                    .fg(Color::Rgb(235, 239, 244))
                    .add_modifier(Modifier::BOLD),
            ));
            Paragraph::new(text)
                .alignment(Alignment::Center)
                .render(row, buf);
            return;
        }
        paint_grid(buf, area, WORDMARK_W, WORDMARK_H, 2.0, wordmark_pixel);
    }
}

/// The Antigravity peak: a triangular mountain with a small notch between two
/// top peaks, filled with a green/yellow to red, purple and blue gradient.
pub struct AntigravityLogo;

const PEAK: usize = 32;

type Rgb = (f32, f32, f32);

fn mix(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    (
        a.0 + (b.0 - a.0) * t,
        a.1 + (b.1 - a.1) * t,
        a.2 + (b.2 - a.2) * t,
    )
}

fn peak_color(u: f32, v: f32) -> Color {
    const TOP_LEFT: Rgb = (120.0, 210.0, 80.0);
    const TOP_RIGHT: Rgb = (245.0, 80.0, 55.0);
    const MID_LEFT: Rgb = (190.0, 120.0, 200.0);
    const MID_RIGHT: Rgb = (140.0, 80.0, 230.0);
    const BOTTOM_LEFT: Rgb = (90.0, 110.0, 245.0);
    const BOTTOM_RIGHT: Rgb = (50.0, 150.0, 255.0);
    let top = mix(TOP_LEFT, TOP_RIGHT, u);
    let mid = mix(MID_LEFT, MID_RIGHT, u);
    let bottom = mix(BOTTOM_LEFT, BOTTOM_RIGHT, u);
    let (r, g, b) = if v <= 0.5 {
        mix(top, mid, v * 2.0)
    } else {
        mix(mid, bottom, (v - 0.5) * 2.0)
    };
    Color::Rgb(r.round() as u8, g.round() as u8, b.round() as u8)
}

fn peak_pixel(x: usize, y: usize) -> Option<Color> {
    let fx = x as f32;
    let fy = y as f32;
    let cx = (PEAK as f32 - 1.0) / 2.0;
    let dx = (fx - cx).abs();
    const PEAK_OFFSET: f32 = 4.5;
    const NOTCH_DEPTH: f32 = 7.0;
    let slope = (PEAK as f32 - 1.0) / (cx - PEAK_OFFSET);
    let top = if dx <= PEAK_OFFSET {
        NOTCH_DEPTH * (1.0 - dx / PEAK_OFFSET)
    } else {
        (dx - PEAK_OFFSET) * slope
    };
    if fy < top {
        return None;
    }
    // Normalise each row across the visible peak so the rainbow runs from
    // green/yellow on the upper left to orange/red on the upper right.
    let edge = (PEAK_OFFSET + fy / slope).min(cx);
    let u = ((fx - cx + edge) / (2.0 * edge)).clamp(0.0, 1.0);
    Some(peak_color(u, fy / (PEAK as f32 - 1.0)))
}

impl Widget for AntigravityLogo {
    fn render(self, area: Rect, buf: &mut Buffer) {
        paint_grid(buf, area, PEAK, PEAK, 2.0, peak_pixel);
    }
}

/// Width in cells of the compact marks drawn in the chat headers.
pub const HEADER_MARK_W: usize = 11;
/// Height of those marks in pixel rows, so they take three terminal rows.
const HEADER_MARK_H: usize = 6;

/// Turns a small pixel grid into half-block lines on the terminal background,
/// merging nothing so every cell keeps an exact one-column width.
fn half_block_lines(
    width: usize,
    height: usize,
    pixel: impl Fn(usize, usize) -> Option<Color>,
) -> Vec<Line<'static>> {
    (0..height / 2)
        .map(|cell_y| {
            let spans = (0..width)
                .map(|x| {
                    let top = pixel(x, cell_y * 2);
                    let bottom = pixel(x, cell_y * 2 + 1);
                    match (top, bottom) {
                        (Some(top), Some(bottom)) => {
                            Span::styled("▀", Style::default().fg(top).bg(bottom))
                        }
                        (Some(top), None) => Span::styled("▀", Style::default().fg(top)),
                        (None, Some(bottom)) => Span::styled("▄", Style::default().fg(bottom)),
                        (None, None) => Span::raw(" "),
                    }
                })
                .collect::<Vec<_>>();
            Line::from(spans)
        })
        .collect()
}

/// Compact OpenCode mark: the first two letters of the splash wordmark, in
/// the same chunky pixel style.
pub fn opencode_header_mark(color: Color) -> Vec<Line<'static>> {
    half_block_lines(HEADER_MARK_W, HEADER_MARK_H, |x, y| {
        let (ch, col) = match x {
            0..=4 => ('o', x),
            6..=10 => ('c', x - 6),
            _ => return None,
        };
        // Drop one of the repeated middle rows of the seven-row glyph.
        let row = [0, 1, 2, 3, 4, 6][y];
        (wordmark_glyph(ch)[row].as_bytes()[col] == b'#').then_some(color)
    })
}

/// Compact Antigravity mark: the splash peak resampled onto the header grid
/// and painted with the same green-yellow to red, purple and blue gradient.
pub fn antigravity_header_mark() -> Vec<Line<'static>> {
    let inside = |x: usize, y: usize| {
        let source_x = x * (PEAK - 1) / (HEADER_MARK_W - 1);
        let source_y = y * (PEAK - 1) / (HEADER_MARK_H - 1);
        peak_pixel(source_x, source_y).is_some()
    };
    let mut pixels = vec![vec![None; HEADER_MARK_W]; HEADER_MARK_H];
    for (y, row) in pixels.iter_mut().enumerate().take(HEADER_MARK_H) {
        if y == 0 {
            continue;
        }
        let Some(first) = (0..HEADER_MARK_W).find(|&x| inside(x, y)) else {
            continue;
        };
        let Some(last) = (0..HEADER_MARK_W).rev().find(|&x| inside(x, y)) else {
            continue;
        };
        let v = (y - 1) as f32 / (HEADER_MARK_H - 2) as f32;
        for (x, cell) in row.iter_mut().enumerate().take(last + 1).skip(first) {
            if !inside(x, y) {
                continue;
            }
            let u = if last > first {
                (x - first) as f32 / (last - first) as f32
            } else {
                0.5
            };
            *cell = Some(peak_color(u, v));
        }
    }
    half_block_lines(HEADER_MARK_W, HEADER_MARK_H, |x, y| pixels[y][x])
}

/// The largest rect inside `area` that fits a pixel grid, keeping square pixels
/// (two grid rows per cell) and scaling by at most `max_scale`.
fn fit_grid(area: Rect, grid_w: usize, grid_h: usize, max_scale: f32) -> Rect {
    if area.width == 0 || area.height == 0 || grid_w == 0 || grid_h == 0 {
        return Rect::new(area.x, area.y, 0, 0);
    }
    let grid_h_cells = (grid_h as f32 / 2.0).max(1.0);
    let scale = (area.width as f32 / grid_w as f32)
        .min(area.height as f32 / grid_h_cells)
        .min(max_scale);
    if scale <= 0.0 {
        return Rect::new(area.x, area.y, 0, 0);
    }
    let width = ((grid_w as f32 * scale).round() as u16).clamp(1, area.width);
    let height = ((grid_h_cells * scale).round() as u16).clamp(1, area.height);
    Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    )
}

fn paint_grid(
    buf: &mut Buffer,
    area: Rect,
    grid_w: usize,
    grid_h: usize,
    max_scale: f32,
    pixel: impl Fn(usize, usize) -> Option<Color>,
) {
    let rect = fit_grid(area, grid_w, grid_h, max_scale);
    if rect.width == 0 || rect.height == 0 {
        return;
    }
    let w = rect.width as usize;
    let h = rect.height as usize;
    for cell_y in 0..h {
        for cell_x in 0..w {
            let source_x = cell_x * grid_w / w;
            let source_top = (cell_y * 2) * grid_h / (h * 2);
            let source_bottom = (cell_y * 2 + 1) * grid_h / (h * 2);
            let top = pixel(source_x, source_top);
            let bottom = pixel(source_x, source_bottom);
            let x = rect.x + cell_x as u16;
            let y = rect.y + cell_y as u16;
            let Some(cell) = buf.cell_mut((x, y)) else {
                continue;
            };
            match (top, bottom) {
                (Some(top), Some(bottom)) => {
                    cell.set_symbol("▀");
                    cell.set_fg(top);
                    cell.set_bg(bottom);
                }
                (Some(top), None) => {
                    cell.set_symbol("▀");
                    cell.set_fg(top);
                    cell.set_bg(BG);
                }
                (None, Some(bottom)) => {
                    cell.set_symbol("▄");
                    cell.set_fg(bottom);
                    cell.set_bg(BG);
                }
                (None, None) => {
                    cell.set_symbol(" ");
                    cell.set_bg(BG);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordmark_has_all_eight_letters_and_empty_gaps() {
        let count = WORDMARK_WORD.chars().count();
        assert_eq!(count, 8);
        let step = WORDMARK_GLYPH_W + WORDMARK_GAP;
        for index in 0..count {
            let x0 = index * step;
            let filled = (0..WORDMARK_GLYPH_H)
                .any(|y| (0..WORDMARK_GLYPH_W).any(|x| wordmark_pixel(x0 + x, y).is_some()));
            assert!(filled, "letter {index}");
            let gap_x = x0 + WORDMARK_GLYPH_W;
            assert!((0..WORDMARK_H).all(|y| wordmark_pixel(gap_x, y).is_none()));
        }
        assert_eq!(WORDMARK_W, count * WORDMARK_GLYPH_W + (count - 1) * WORDMARK_GAP);
    }

    #[test]
    fn wordmark_falls_back_to_text_when_too_small() {
        let mut buffer = Buffer::empty(Rect::new(0, 0, 40, 4));
        OpencodeWordmark.render(Rect::new(0, 0, 40, 4), &mut buffer);
        let shown: String = buffer.content().iter().map(|cell| cell.symbol()).collect();
        assert!(shown.contains("opencode"), "{shown}");

        let mut buffer = Buffer::empty(Rect::new(0, 0, 60, 3));
        OpencodeWordmark.render(Rect::new(0, 0, 60, 3), &mut buffer);
        let shown: String = buffer.content().iter().map(|cell| cell.symbol()).collect();
        assert!(shown.contains("opencode"), "{shown}");
    }

    #[test]
    fn peak_notches_at_the_top() {
        // The middle of the top rows is empty between the two peaks.
        assert!(peak_pixel(PEAK / 2, 0).is_none());
        let row: Vec<bool> = (0..PEAK).map(|x| peak_pixel(x, 0).is_some()).collect();
        assert!(row.iter().filter(|&&inside| inside).count() >= 2, "{row:?}");
    }

    #[test]
    fn chat_header_marks_are_compact_and_keep_the_splash_colours() {
        let accent = Color::Rgb(110, 180, 255);
        let opencode = opencode_header_mark(accent);
        assert_eq!(opencode.len(), 3);
        for line in &opencode {
            assert_eq!(line.width(), HEADER_MARK_W);
        }
        for (y, line) in opencode.iter().enumerate() {
            let painted: Vec<Color> = line
                .spans
                .iter()
                .filter(|span| matches!(span.content.as_ref(), "▀" | "▄"))
                .filter_map(|span| span.style.fg)
                .collect();
            assert!(!painted.is_empty(), "opencode mark row {y} is empty");
            assert!(painted.iter().all(|&color| color == accent));
            // The gap between the two letters stays transparent.
            assert_eq!(line.spans[5].content.as_ref(), " ");
        }

        let antigravity = antigravity_header_mark();
        assert_eq!(antigravity.len(), 3);
        for line in &antigravity {
            assert_eq!(line.width(), HEADER_MARK_W);
        }
        let colors: Vec<(u8, u8, u8)> = antigravity
            .iter()
            .flat_map(|line| line.spans.iter())
            .filter(|span| matches!(span.content.as_ref(), "▀" | "▄"))
            .filter_map(|span| match span.style.fg {
                Some(Color::Rgb(r, g, b)) => Some((r, g, b)),
                _ => None,
            })
            .collect();
        let has = |pred: fn((u8, u8, u8)) -> bool| colors.iter().any(|&color| pred(color));
        assert!(has(|(r, g, b)| g > r.saturating_add(30) && g > b.saturating_add(40)), "green missing");
        assert!(has(|(r, g, b)| r > 180 && g < 150 && b < 120), "red missing");
        assert!(has(|(r, g, b)| r > 100 && b > 140 && b > g.saturating_add(40) && r > g.saturating_add(20)), "purple missing");
        assert!(has(|(r, _, b)| b > r.saturating_add(40) && b > 120), "blue missing");
    }
}
