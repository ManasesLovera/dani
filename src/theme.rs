use ratatui::style::Color;

use crate::catalog::ProviderId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    /// Inline code in replies.
    pub code: Color,
    pub ok: Color,
    pub warn: Color,
    /// Behind selected text; None swaps the text and background colours.
    pub selection: Option<Color>,
    pub prompt: &'static str,
}

/// Claude Code's dark palette. Like Claude Code, it leaves the background and
/// plain text to the terminal's own colours.
const CLAUDE: Theme = Theme {
    bg: Color::Reset,
    panel: Color::Rgb(50, 50, 50),
    fg: Color::Reset,
    muted: Color::Rgb(168, 168, 168),
    border: Color::Rgb(136, 136, 136),
    accent: Color::Rgb(215, 119, 87),
    accent2: Color::Rgb(177, 185, 249),
    path: Color::Rgb(177, 185, 249),
    effort: Color::Rgb(255, 150, 200),
    quota: Color::Rgb(177, 185, 249),
    code: Color::Rgb(177, 185, 249),
    ok: Color::Rgb(78, 186, 101),
    warn: Color::Rgb(255, 107, 128),
    selection: Some(Color::Rgb(25, 76, 127)),
    prompt: "❯",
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
    code: Color::Yellow,
    ok: Color::Rgb(120, 220, 150),
    warn: Color::Rgb(255, 120, 120),
    selection: None,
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
    code: Color::Yellow,
    ok: Color::Rgb(120, 220, 170),
    warn: Color::Rgb(255, 120, 120),
    selection: None,
    prompt: "✦",
};

const LIGHT: Theme = Theme {
    bg: Color::Rgb(250, 249, 246),
    panel: Color::Rgb(240, 238, 233),
    fg: Color::Rgb(40, 38, 34),
    muted: Color::Rgb(118, 114, 106),
    border: Color::Rgb(198, 194, 186),
    accent: Color::Rgb(193, 95, 60),
    accent2: Color::Rgb(150, 80, 45),
    path: Color::Rgb(30, 90, 200),
    effort: Color::Rgb(180, 40, 120),
    quota: Color::Rgb(30, 90, 200),
    code: Color::Rgb(87, 105, 247),
    ok: Color::Rgb(30, 130, 60),
    warn: Color::Rgb(190, 50, 50),
    selection: Some(Color::Rgb(180, 213, 255)),
    prompt: ">",
};

const DARK_COLORBLIND: Theme = Theme {
    bg: Color::Rgb(20, 20, 19),
    panel: Color::Rgb(32, 31, 29),
    fg: Color::Rgb(232, 228, 220),
    muted: Color::Rgb(150, 146, 138),
    border: Color::Rgb(70, 66, 60),
    accent: Color::Rgb(86, 156, 214),
    accent2: Color::Rgb(230, 159, 0),
    path: Color::Rgb(120, 170, 255),
    effort: Color::Rgb(255, 150, 200),
    quota: Color::Rgb(110, 170, 255),
    code: Color::Rgb(177, 185, 249),
    ok: Color::Rgb(140, 210, 150),
    warn: Color::Rgb(230, 160, 60),
    selection: Some(Color::Rgb(25, 76, 127)),
    prompt: ">",
};

const LIGHT_COLORBLIND: Theme = Theme {
    bg: Color::Rgb(250, 249, 246),
    panel: Color::Rgb(240, 238, 233),
    fg: Color::Rgb(40, 38, 34),
    muted: Color::Rgb(118, 114, 106),
    border: Color::Rgb(198, 194, 186),
    accent: Color::Rgb(40, 110, 190),
    accent2: Color::Rgb(200, 120, 20),
    path: Color::Rgb(30, 90, 200),
    effort: Color::Rgb(160, 60, 160),
    quota: Color::Rgb(30, 90, 200),
    code: Color::Rgb(87, 105, 247),
    ok: Color::Rgb(30, 130, 60),
    warn: Color::Rgb(190, 120, 20),
    selection: Some(Color::Rgb(180, 213, 255)),
    prompt: ">",
};

const DARK_ANSI: Theme = Theme {
    bg: Color::Black,
    panel: Color::Black,
    fg: Color::White,
    muted: Color::Gray,
    border: Color::DarkGray,
    accent: Color::Yellow,
    accent2: Color::Cyan,
    path: Color::Cyan,
    effort: Color::Magenta,
    quota: Color::Blue,
    code: Color::LightBlue,
    ok: Color::Green,
    warn: Color::Red,
    selection: Some(Color::Blue),
    prompt: ">",
};

const LIGHT_ANSI: Theme = Theme {
    bg: Color::White,
    panel: Color::White,
    fg: Color::Black,
    muted: Color::DarkGray,
    border: Color::Gray,
    accent: Color::Blue,
    accent2: Color::Magenta,
    path: Color::Blue,
    effort: Color::Magenta,
    quota: Color::Blue,
    code: Color::Blue,
    ok: Color::Green,
    warn: Color::Red,
    selection: Some(Color::Cyan),
    prompt: ">",
};

pub const CLAUDE_THEMES: [(&str, &str); 8] = [
    ("auto", "Auto (match terminal)"),
    ("dark", "Dark mode"),
    ("light", "Light mode"),
    ("dark-colorblind", "Dark mode (colorblind-friendly)"),
    ("light-colorblind", "Light mode (colorblind-friendly)"),
    ("dark-ansi", "Dark mode (ANSI colors only)"),
    ("light-ansi", "Light mode (ANSI colors only)"),
    ("custom", "New custom theme…"),
];

pub fn claude_theme(index: usize) -> Theme {
    match index {
        2 => LIGHT,
        3 => DARK_COLORBLIND,
        4 => LIGHT_COLORBLIND,
        5 => DARK_ANSI,
        6 => LIGHT_ANSI,
        _ => CLAUDE,
    }
}

pub fn active(provider: ProviderId, choice: usize) -> Theme {
    match provider {
        ProviderId::Claude => claude_theme(choice),
        ProviderId::OpencodeGo => OPENCODE,
        ProviderId::Antigravity => ANTIGRAVITY,
    }
}
