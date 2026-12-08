#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderId {
    OpencodeGo,
    Claude,
    Antigravity,
}

impl ProviderId {
    pub const ALL: [ProviderId; 3] = [
        ProviderId::OpencodeGo,
        ProviderId::Claude,
        ProviderId::Antigravity,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            ProviderId::OpencodeGo => "opencode-go",
            ProviderId::Claude => "claude",
            ProviderId::Antigravity => "antigravity",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ProviderId::OpencodeGo => "OpenCode Go",
            ProviderId::Claude => "Claude",
            ProviderId::Antigravity => "Antigravity",
        }
    }

    pub fn index(self) -> usize {
        match self {
            ProviderId::OpencodeGo => 0,
            ProviderId::Claude => 1,
            ProviderId::Antigravity => 2,
        }
    }

    pub fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "opencode-go" | "opencode" | "go" => Some(ProviderId::OpencodeGo),
            "claude" | "anthropic" => Some(ProviderId::Claude),
            "antigravity" | "agy" | "google" => Some(ProviderId::Antigravity),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ModelInfo {
    pub provider: ProviderId,
    pub id: &'static str,
    pub name: &'static str,
    pub short: &'static str,
}

pub const MODELS: &[ModelInfo] = &[
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "claude-sonnet-5-5",
        name: "Claude Sonnet 5.5",
        short: "Sonnet 5.5",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "claude-opus-5-5",
        name: "Claude Opus 5.5",
        short: "Opus 5.5",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "claude-haiku-5-5",
        name: "Claude Haiku 5.5",
        short: "Haiku 5.5",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "gemini-4-neon",
        name: "Gemini 4 Neon",
        short: "Gemini 4 Neon",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "gemini-4-carbon",
        name: "Gemini 4 Carbon",
        short: "Gemini 4 Carbon",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "gemini-4-argon",
        name: "Gemini 4 Argon",
        short: "Gemini 4 Argon",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "gemini-4-hydrogen",
        name: "Gemini 4 Hydrogen",
        short: "Gemini 4 Hydrogen",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "glm-5.3",
        name: "GLM 5.3",
        short: "GLM 5.3",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "deepseek-v4.1-flash-1017",
        name: "DeepSeek V4.1 Flash 1017",
        short: "DeepSeek V4.1 Flash",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "kimi-k3.1-pro",
        name: "Kimi K3.1 Pro",
        short: "Kimi K3.1 Pro",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "gpt-6.2-sol",
        name: "GPT 6.2 Sol",
        short: "GPT 6.2 Sol",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-sonnet-5-5",
        name: "Claude Sonnet 5.5",
        short: "Sonnet 5.5",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-opus-5-5",
        name: "Claude Opus 5.5",
        short: "Opus 5.5",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-haiku-5-5",
        name: "Claude Haiku 5.5",
        short: "Haiku 5.5",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-gemini-4-neon",
        name: "Gemini 4 Neon",
        short: "Gemini 4 Neon",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-gemini-4-carbon",
        name: "Gemini 4 Carbon",
        short: "Gemini 4 Carbon",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-gemini-4-argon",
        name: "Gemini 4 Argon",
        short: "Gemini 4 Argon",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-gemini-4-hydrogen",
        name: "Gemini 4 Hydrogen",
        short: "Gemini 4 Hydrogen",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-claude-sonnet-5-5",
        name: "Claude Sonnet 5.5",
        short: "Sonnet 5.5",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-claude-opus-5-5",
        name: "Claude Opus 5.5",
        short: "Opus 5.5",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-claude-haiku-5-5",
        name: "Claude Haiku 5.5",
        short: "Haiku 5.5",
    },
];

pub fn models_for(provider: ProviderId) -> impl Iterator<Item = &'static ModelInfo> {
    MODELS
        .iter()
        .filter(move |model| model.provider == provider)
}

pub fn default_model(provider: ProviderId) -> &'static ModelInfo {
    models_for(provider)
        .next()
        .expect("every provider has at least one model")
}

pub fn find_model(provider: ProviderId, id: &str) -> Option<&'static ModelInfo> {
    MODELS
        .iter()
        .find(|model| model.provider == provider && model.id == id)
}

pub fn models_matching(id: &str) -> impl Iterator<Item = &'static ModelInfo> {
    MODELS.iter().filter(move |model| model.id == id)
}

pub fn print_catalog() {
    for provider in ProviderId::ALL {
        println!(
            "{} ({}) - auth: {}",
            provider.slug(),
            provider.label(),
            crate::auth::status(provider).label()
        );

        for model in models_for(provider) {
            println!("  {:<44} {}", model.id, model.name);
        }

        println!();
    }
}
