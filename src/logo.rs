use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::widgets::Widget;

const W: usize = 64;
const H: usize = 64;
const PALETTE_LEN: usize = 24;
const BG: Color = Color::Rgb(7, 4, 14);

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

    let max_side = (area.width as usize)
        .min(area.height as usize * 2)
        .min(W);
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
