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
            "antigravity" | "google" => Some(ProviderId::Antigravity),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ModelInfo {
    pub provider: ProviderId,
    pub id: &'static str,
    pub name: &'static str,
}

pub const MODELS: &[ModelInfo] = &[
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "claude-sonnet-4-6",
        name: "Claude Sonnet 4.6",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "claude-opus-4-6",
        name: "Claude Opus 4.6",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "kimi-k3",
        name: "Kimi K3",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "glm-5.3",
        name: "GLM 5.3",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "deepseek-v4.1-flash",
        name: "DeepSeek V4.1 Flash",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "gemini-3.7-flash",
        name: "Gemini 3.7 Flash",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-sonnet-4-6",
        name: "Claude Sonnet 4.6",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-opus-4-6",
        name: "Claude Opus 4.6",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-haiku-4-5",
        name: "Claude Haiku 4.5",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-gemini-3.1-pro",
        name: "Gemini 3.1 Pro",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-gemini-3.5-flash",
        name: "Gemini 3.5 Flash",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-claude-sonnet-4-6-thinking",
        name: "Claude Sonnet 4.6 Thinking",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-claude-opus-4-6-thinking",
        name: "Claude Opus 4.6 Thinking",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "antigravity-gpt-oss-120b",
        name: "GPT-OSS 120B",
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
