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

const CLAUDE_LIGHT: Theme = Theme {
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
    prompt: "❯",
};

const CLAUDE_DARK_COLORBLIND: Theme = Theme {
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
    prompt: "❯",
};

const CLAUDE_LIGHT_COLORBLIND: Theme = Theme {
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
    prompt: "❯",
};

const CLAUDE_DARK_ANSI: Theme = Theme {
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
    prompt: "❯",
};

const CLAUDE_LIGHT_ANSI: Theme = Theme {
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
    prompt: "❯",
};

const OPENCODE_LIGHT: Theme = Theme {
    bg: Color::Rgb(248, 250, 255),
    panel: Color::Rgb(236, 241, 252),
    fg: Color::Rgb(26, 31, 48),
    muted: Color::Rgb(104, 112, 138),
    border: Color::Rgb(188, 197, 220),
    accent: Color::Rgb(35, 105, 220),
    accent2: Color::Rgb(140, 80, 210),
    path: Color::Rgb(30, 110, 215),
    effort: Color::Rgb(190, 120, 20),
    quota: Color::Rgb(35, 105, 220),
    code: Color::Rgb(70, 95, 220),
    ok: Color::Rgb(30, 140, 80),
    warn: Color::Rgb(200, 60, 60),
    selection: Some(Color::Rgb(185, 213, 250)),
    prompt: ">",
};

const OPENCODE_DARK_COLORBLIND: Theme = Theme {
    bg: Color::Rgb(12, 14, 22),
    panel: Color::Rgb(24, 27, 38),
    fg: Color::Rgb(230, 232, 238),
    muted: Color::Rgb(148, 154, 168),
    border: Color::Rgb(68, 76, 98),
    accent: Color::Rgb(86, 180, 233),
    accent2: Color::Rgb(204, 121, 167),
    path: Color::Rgb(86, 180, 233),
    effort: Color::Rgb(230, 159, 0),
    quota: Color::Rgb(86, 180, 233),
    code: Color::Rgb(86, 180, 233),
    ok: Color::Rgb(0, 158, 115),
    warn: Color::Rgb(213, 94, 0),
    selection: Some(Color::Rgb(25, 76, 127)),
    prompt: ">",
};

const OPENCODE_LIGHT_COLORBLIND: Theme = Theme {
    bg: Color::Rgb(250, 250, 252),
    panel: Color::Rgb(238, 240, 246),
    fg: Color::Rgb(26, 30, 42),
    muted: Color::Rgb(105, 112, 130),
    border: Color::Rgb(188, 193, 210),
    accent: Color::Rgb(0, 114, 178),
    accent2: Color::Rgb(204, 121, 167),
    path: Color::Rgb(0, 114, 178),
    effort: Color::Rgb(200, 130, 10),
    quota: Color::Rgb(0, 114, 178),
    code: Color::Rgb(40, 90, 200),
    ok: Color::Rgb(0, 145, 105),
    warn: Color::Rgb(200, 80, 10),
    selection: Some(Color::Rgb(185, 215, 250)),
    prompt: ">",
};

const OPENCODE_DARK_ANSI: Theme = Theme {
    bg: Color::Black,
    panel: Color::Black,
    fg: Color::White,
    muted: Color::Gray,
    border: Color::DarkGray,
    accent: Color::Cyan,
    accent2: Color::LightMagenta,
    path: Color::Cyan,
    effort: Color::Yellow,
    quota: Color::Blue,
    code: Color::LightBlue,
    ok: Color::Green,
    warn: Color::Red,
    selection: Some(Color::Blue),
    prompt: ">",
};

const OPENCODE_LIGHT_ANSI: Theme = Theme {
    bg: Color::White,
    panel: Color::White,
    fg: Color::Black,
    muted: Color::DarkGray,
    border: Color::Gray,
    accent: Color::Blue,
    accent2: Color::Magenta,
    path: Color::Blue,
    effort: Color::Yellow,
    quota: Color::Blue,
    code: Color::Blue,
    ok: Color::Green,
    warn: Color::Red,
    selection: Some(Color::Cyan),
    prompt: ">",
};

const ANTIGRAVITY_LIGHT: Theme = Theme {
    bg: Color::Rgb(247, 252, 251),
    panel: Color::Rgb(235, 246, 244),
    fg: Color::Rgb(22, 40, 40),
    muted: Color::Rgb(100, 130, 128),
    border: Color::Rgb(183, 213, 208),
    accent: Color::Rgb(0, 140, 130),
    accent2: Color::Rgb(40, 120, 210),
    path: Color::Rgb(20, 140, 160),
    effort: Color::Rgb(190, 120, 30),
    quota: Color::Rgb(40, 120, 210),
    code: Color::Rgb(60, 95, 215),
    ok: Color::Rgb(30, 145, 100),
    warn: Color::Rgb(200, 60, 60),
    selection: Some(Color::Rgb(185, 230, 224)),
    prompt: "✦",
};

const ANTIGRAVITY_DARK_COLORBLIND: Theme = Theme {
    bg: Color::Rgb(8, 16, 16),
    panel: Color::Rgb(18, 28, 28),
    fg: Color::Rgb(230, 240, 238),
    muted: Color::Rgb(142, 162, 160),
    border: Color::Rgb(58, 92, 94),
    accent: Color::Rgb(0, 158, 115),
    accent2: Color::Rgb(86, 180, 233),
    path: Color::Rgb(86, 180, 233),
    effort: Color::Rgb(230, 159, 0),
    quota: Color::Rgb(86, 180, 233),
    code: Color::Rgb(86, 180, 233),
    ok: Color::Rgb(0, 158, 115),
    warn: Color::Rgb(213, 94, 0),
    selection: Some(Color::Rgb(25, 76, 127)),
    prompt: "✦",
};

const ANTIGRAVITY_LIGHT_COLORBLIND: Theme = Theme {
    bg: Color::Rgb(248, 252, 251),
    panel: Color::Rgb(235, 245, 243),
    fg: Color::Rgb(22, 38, 38),
    muted: Color::Rgb(102, 128, 126),
    border: Color::Rgb(182, 210, 206),
    accent: Color::Rgb(0, 145, 105),
    accent2: Color::Rgb(0, 114, 178),
    path: Color::Rgb(0, 114, 178),
    effort: Color::Rgb(200, 130, 10),
    quota: Color::Rgb(0, 114, 178),
    code: Color::Rgb(0, 114, 178),
    ok: Color::Rgb(0, 145, 105),
    warn: Color::Rgb(200, 80, 10),
    selection: Some(Color::Rgb(185, 225, 222)),
    prompt: "✦",
};

const ANTIGRAVITY_DARK_ANSI: Theme = Theme {
    bg: Color::Black,
    panel: Color::Black,
    fg: Color::White,
    muted: Color::Gray,
    border: Color::DarkGray,
    accent: Color::LightCyan,
    accent2: Color::LightBlue,
    path: Color::LightCyan,
    effort: Color::LightYellow,
    quota: Color::LightBlue,
    code: Color::LightCyan,
    ok: Color::LightGreen,
    warn: Color::LightRed,
    selection: Some(Color::Blue),
    prompt: "✦",
};

const ANTIGRAVITY_LIGHT_ANSI: Theme = Theme {
    bg: Color::White,
    panel: Color::White,
    fg: Color::Black,
    muted: Color::DarkGray,
    border: Color::Gray,
    accent: Color::Green,
    accent2: Color::Blue,
    path: Color::Cyan,
    effort: Color::Yellow,
    quota: Color::Blue,
    code: Color::Blue,
    ok: Color::Green,
    warn: Color::Red,
    selection: Some(Color::Cyan),
    prompt: "✦",
};

pub const THEMES: [(&str, &str); 8] = [
    ("auto", "Auto (match terminal)"),
    ("dark", "Dark mode"),
    ("light", "Light mode"),
    ("dark-colorblind", "Dark mode (colorblind-friendly)"),
    ("light-colorblind", "Light mode (colorblind-friendly)"),
    ("dark-ansi", "Dark mode (ANSI colors only)"),
    ("light-ansi", "Light mode (ANSI colors only)"),
    ("custom", "New custom theme…"),
];

fn claude_theme(index: usize) -> Theme {
    match index {
        2 => CLAUDE_LIGHT,
        3 => CLAUDE_DARK_COLORBLIND,
        4 => CLAUDE_LIGHT_COLORBLIND,
        5 => CLAUDE_DARK_ANSI,
        6 => CLAUDE_LIGHT_ANSI,
        _ => CLAUDE,
    }
}

fn opencode_theme(index: usize) -> Theme {
    match index {
        2 => OPENCODE_LIGHT,
        3 => OPENCODE_DARK_COLORBLIND,
        4 => OPENCODE_LIGHT_COLORBLIND,
        5 => OPENCODE_DARK_ANSI,
        6 => OPENCODE_LIGHT_ANSI,
        _ => OPENCODE,
    }
}

fn antigravity_theme(index: usize) -> Theme {
    match index {
        2 => ANTIGRAVITY_LIGHT,
        3 => ANTIGRAVITY_DARK_COLORBLIND,
        4 => ANTIGRAVITY_LIGHT_COLORBLIND,
        5 => ANTIGRAVITY_DARK_ANSI,
        6 => ANTIGRAVITY_LIGHT_ANSI,
        _ => ANTIGRAVITY,
    }
}

pub fn active(provider: ProviderId, choice: usize) -> Theme {
    match provider {
        ProviderId::Claude => claude_theme(choice),
        ProviderId::OpencodeGo => opencode_theme(choice),
        ProviderId::Antigravity => antigravity_theme(choice),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULTS: [(ProviderId, Theme); 3] = [
        (ProviderId::Claude, CLAUDE),
        (ProviderId::OpencodeGo, OPENCODE),
        (ProviderId::Antigravity, ANTIGRAVITY),
    ];

    #[test]
    fn dark_choice_is_each_provider_default() {
        for (provider, default) in DEFAULTS {
            assert_eq!(active(provider, 1), default, "{provider:?}");
            assert_eq!(active(provider, 0), default, "{provider:?}");
        }
    }

    #[test]
    fn every_variant_differs_from_its_base() {
        for (provider, _) in DEFAULTS {
            let dark = active(provider, 1);
            let light = active(provider, 2);
            let dark_colorblind = active(provider, 3);
            let light_colorblind = active(provider, 4);
            let dark_ansi = active(provider, 5);
            let light_ansi = active(provider, 6);
            assert_ne!(light, dark, "{provider:?}");
            assert_ne!(light_colorblind, dark_colorblind, "{provider:?}");
            assert_ne!(dark_ansi, dark, "{provider:?}");
            assert_ne!(light_ansi, light, "{provider:?}");
            assert_ne!(dark_colorblind, dark, "{provider:?}");
            assert_ne!(light_colorblind, light, "{provider:?}");
            assert_ne!(dark_ansi, dark_colorblind, "{provider:?}");
            assert_ne!(light_ansi, light_colorblind, "{provider:?}");
        }
    }

    #[test]
    fn choice_changes_opencode_and_antigravity() {
        for provider in [ProviderId::OpencodeGo, ProviderId::Antigravity] {
            let themes: Vec<Theme> = (0..7).map(|choice| active(provider, choice)).collect();
            for (i, first) in themes.iter().enumerate() {
                for (j, second) in themes.iter().enumerate() {
                    if i != j && i != 0 && j != 0 {
                        assert_ne!(first, second, "{provider:?} choices {i} and {j}");
                    }
                }
            }
        }
    }

    #[test]
    fn prompts_stay_per_provider() {
        for choice in 0..7 {
            assert_eq!(active(ProviderId::Claude, choice).prompt, "❯");
            assert_eq!(active(ProviderId::OpencodeGo, choice).prompt, ">");
            assert_eq!(active(ProviderId::Antigravity, choice).prompt, "✦");
        }
    }
}
