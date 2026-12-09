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

    pub fn modes(self) -> &'static [&'static str] {
        match self {
            ProviderId::OpencodeGo => &["build", "ask"],
            ProviderId::Claude => &[
                "auto",
                "acceptEdits",
                "plan",
                "dontAsk",
                "bypassPermissions",
                "manual",
            ],
            ProviderId::Antigravity => &["agent", "ask", "plan"],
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
    pub blurb: &'static str,
}

pub const MODELS: &[ModelInfo] = &[
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "deepseek-v4.1-flash",
        name: "DeepSeek V4.1 Flash 1017",
        short: "DeepSeek V4.1 Flash 1017",
        blurb: "Fast and low cost",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "glm-5.3",
        name: "GLM 5.3",
        short: "GLM 5.3",
        blurb: "Strong open coding model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "glm-5.4",
        name: "GLM 5.4",
        short: "GLM 5.4",
        blurb: "Newer GLM coding model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "grok-4.7",
        name: "Grok 4.7",
        short: "Grok 4.7",
        blurb: "xAI coding model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "kimi-k3",
        name: "Kimi K3",
        short: "Kimi K3",
        blurb: "Long-context coding",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "kimi-k3.1-pro",
        name: "Kimi K3.1 Pro",
        short: "Kimi K3.1 Pro",
        blurb: "Long-context coding",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "gemini-4-argon",
        name: "Gemini 4 Argon",
        short: "Gemini 4 Argon",
        blurb: "Fast Google model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "gpt-5.6-luna",
        name: "GPT 5.6 Luna",
        short: "GPT 5.6 Luna",
        blurb: "OpenAI efficient model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "gpt-6-luna",
        name: "GPT 6 Luna",
        short: "GPT 6 Luna",
        blurb: "OpenAI fast model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "minimax-m3",
        name: "MiniMax M3",
        short: "MiniMax M3",
        blurb: "Efficient coding model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "qwen3.8-max",
        name: "Qwen3.8 Max",
        short: "Qwen3.8 Max",
        blurb: "Alibaba coding model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "qwen4-max",
        name: "Qwen4 Max",
        short: "Qwen4 Max",
        blurb: "Alibaba flagship",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "step-5",
        name: "Step 5",
        short: "Step 5",
        blurb: "StepFun coding model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "longcat-2.5",
        name: "LongCat 2.5",
        short: "LongCat 2.5",
        blurb: "Long-context model",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-sonnet-5-5",
        name: "Claude Sonnet 5.5",
        short: "Sonnet 5.5",
        blurb: "Most efficient for simpler tasks",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-opus-5-5",
        name: "Claude Opus 5.5",
        short: "Opus 5.5",
        blurb: "For complex work and everyday tasks",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-fable-5-2",
        name: "Claude Fable 5.2",
        short: "Fable 5.2",
        blurb: "For your toughest challenges",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-haiku-5-5",
        name: "Claude Haiku 5.5",
        short: "Haiku 5.5",
        blurb: "Fastest for quick answers",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "gemini-4-neon",
        name: "Gemini 4 Neon",
        short: "Gemini 4 Neon",
        blurb: "Google frontier model",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "gemini-4-carbon",
        name: "Gemini 4 Carbon",
        short: "Gemini 4 Carbon",
        blurb: "Balanced reasoning",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "gemini-4-hydrogen",
        name: "Gemini 4 Hydrogen",
        short: "Gemini 4 Hydrogen",
        blurb: "Efficient tier",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "gemini-pro-orchestrator",
        name: "Orchestrator",
        short: "Orchestrator",
        blurb: "Routes work across models",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "claude-opus-5-5",
        name: "Claude Opus 5.5",
        short: "Opus 5.5",
        blurb: "Anthropic via Antigravity",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "claude-sonnet-5-5",
        name: "Claude Sonnet 5.5",
        short: "Sonnet 5.5",
        blurb: "Anthropic via Antigravity",
    },
];

pub fn models_for(provider: ProviderId) -> impl Iterator<Item = &'static ModelInfo> {
    MODELS
        .iter()
        .filter(move |model| model.provider == provider)
}

pub fn default_model(provider: ProviderId) -> &'static ModelInfo {
    if provider == ProviderId::OpencodeGo
        && let Some(model) = find_model(provider, "deepseek-v4.1-flash")
    {
        return model;
    }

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

pub fn search_models(provider: ProviderId, query: &str) -> Vec<&'static ModelInfo> {
    let query = query.trim().to_lowercase();

    models_for(provider)
        .filter(|model| {
            query.is_empty()
                || model.id.to_lowercase().contains(&query)
                || model.name.to_lowercase().contains(&query)
                || model.short.to_lowercase().contains(&query)
                || model.blurb.to_lowercase().contains(&query)
        })
        .collect()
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
