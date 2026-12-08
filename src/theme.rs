use ratatui::style::Color;

use crate::catalog::ProviderId;

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub bg: Color,
    pub panel: Color,
    pub fg: Color,
    pub muted: Color,
    pub border: Color,
    pub accent: Color,
    pub accent2: Color,
    pub path: Color,
    pub effort: Color,
    pub quota: Color,
    pub ok: Color,
    pub warn: Color,
    pub prompt: &'static str,
}

const CLAUDE: Theme = Theme {
    bg: Color::Rgb(20, 20, 19),
    panel: Color::Rgb(32, 31, 29),
    fg: Color::Rgb(232, 228, 220),
    muted: Color::Rgb(150, 146, 138),
    border: Color::Rgb(70, 66, 60),
    accent: Color::Rgb(217, 119, 87),
    accent2: Color::Rgb(240, 180, 140),
    path: Color::Rgb(120, 170, 255),
    effort: Color::Rgb(255, 150, 200),
    quota: Color::Rgb(110, 170, 255),
    ok: Color::Rgb(140, 210, 150),
    warn: Color::Rgb(230, 120, 120),
    prompt: ">",
};

const OPENCODE: Theme = Theme {
    bg: Color::Rgb(8, 10, 18),
    panel: Color::Rgb(18, 20, 34),
    fg: Color::Rgb(220, 225, 240),
    muted: Color::Rgb(130, 138, 165),
    border: Color::Rgb(45, 52, 80),
    accent: Color::Rgb(110, 180, 255),
    accent2: Color::Rgb(190, 140, 255),
    path: Color::Rgb(120, 190, 255),
    effort: Color::Rgb(255, 180, 80),
    quota: Color::Rgb(120, 160, 255),
    ok: Color::Rgb(120, 220, 150),
    warn: Color::Rgb(255, 120, 120),
    prompt: ">",
};

const ANTIGRAVITY: Theme = Theme {
    bg: Color::Rgb(10, 15, 16),
    panel: Color::Rgb(18, 26, 28),
    fg: Color::Rgb(220, 238, 238),
    muted: Color::Rgb(135, 160, 165),
    border: Color::Rgb(40, 70, 76),
    accent: Color::Rgb(90, 220, 200),
    accent2: Color::Rgb(100, 180, 255),
    path: Color::Rgb(100, 210, 230),
    effort: Color::Rgb(255, 180, 110),
    quota: Color::Rgb(100, 190, 255),
    ok: Color::Rgb(120, 220, 170),
    warn: Color::Rgb(255, 120, 120),
    prompt: "✦",
};

pub fn for_provider(provider: ProviderId) -> Theme {
    match provider {
        ProviderId::OpencodeGo => OPENCODE,
        ProviderId::Claude => CLAUDE,
        ProviderId::Antigravity => ANTIGRAVITY,
    }
}
