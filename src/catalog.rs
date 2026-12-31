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
            ProviderId::OpencodeGo => &["build", "ask", "plan"],
            ProviderId::Claude => &["auto", "manual", "acceptEdits", "plan"],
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        name: "DeepSeek V4.1 Flash 1214",
        short: "DeepSeek V4.1 Flash 1214",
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
        id: "glm-5.3-flash",
        name: "GLM 5.3 Flash",
        short: "GLM 5.3 Flash",
        blurb: "Low-cost multimodal GLM",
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
        id: "kimi-k3.2-flash",
        name: "Kimi K3.2 Flash",
        short: "Kimi K3.2 Flash",
        blurb: "Fast, low-cost Kimi",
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
        id: "minimax-m3.1-flash",
        name: "MiniMax M3.1 Flash",
        short: "MiniMax M3.1 Flash",
        blurb: "Fast, low-cost MiniMax",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "minimax-m4",
        name: "MiniMax M4",
        short: "MiniMax M4",
        blurb: "MiniMax flagship",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "mimo-v2.6-flash",
        name: "MiMo V2.6 Flash",
        short: "MiMo V2.6 Flash",
        blurb: "Low-cost Xiaomi model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "mimo-v2.6-pro",
        name: "MiMo V2.6 Pro",
        short: "MiMo V2.6 Pro",
        blurb: "Xiaomi flagship",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "hy4-flash",
        name: "Hy4 Flash",
        short: "Hy4 Flash",
        blurb: "Low-cost Tencent model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "hy4",
        name: "Hy4",
        short: "Hy4",
        blurb: "Tencent flagship",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "muse-ember-1.1",
        name: "Muse Ember 1.1",
        short: "Muse Ember 1.1",
        blurb: "Low-cost Meta model",
    },
    ModelInfo {
        provider: ProviderId::OpencodeGo,
        id: "qwen3.8-flash",
        name: "Qwen3.8 Flash",
        short: "Qwen3.8 Flash",
        blurb: "Low-cost Alibaba model",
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
        id: "claude-sonnet-5-6",
        name: "Claude Sonnet 5.6",
        short: "Sonnet 5.6",
        blurb: "Most efficient for simpler tasks",
    },
    ModelInfo {
        provider: ProviderId::Claude,
        id: "claude-opus-5-6",
        name: "Claude Opus 5.6",
        short: "Opus 5.6",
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
        id: "gemini-helium",
        name: "Gemini Helium",
        short: "Gemini Helium",
        blurb: "Google Gemini model",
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
        name: "Orchestrator (Carbon)",
        short: "Orchestrator (Carbon)",
        blurb: "Routes work across models",
    },
    ModelInfo {
        provider: ProviderId::Antigravity,
        id: "gemini-pro-orchestrator-neon",
        name: "Orchestrator (Neon)",
        short: "Orchestrator (Neon)",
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

/// Price and context window for a model, mirroring the OpenCode model catalog.
#[derive(Debug, Clone, Copy)]
pub struct Pricing {
    /// Total context window in tokens.
    pub context: u64,
    /// USD per million input tokens.
    pub input: f64,
    /// USD per million output tokens.
    pub output: f64,
    /// USD per million cached input tokens.
    pub cache_read: f64,
}

pub const PRICING: &[(&str, Pricing)] = &[
    (
        "deepseek-v4.1-flash",
        Pricing { context: 1_000_000, input: 0.15, output: 0.6, cache_read: 0.003 },
    ),
    (
        "glm-5.3",
        Pricing { context: 1_000_000, input: 1.4, output: 4.4, cache_read: 0.26 },
    ),
    (
        "glm-5.3-flash",
        Pricing { context: 1_000_000, input: 0.15, output: 0.5, cache_read: 0.03 },
    ),
    (
        "glm-5.4",
        Pricing { context: 1_000_000, input: 1.4, output: 4.4, cache_read: 0.26 },
    ),
    (
        "grok-4.7",
        Pricing { context: 500_000, input: 2.0, output: 6.0, cache_read: 0.5 },
    ),
    (
        "kimi-k3",
        Pricing { context: 1_048_576, input: 3.0, output: 15.0, cache_read: 0.3 },
    ),
    (
        "kimi-k3.1-pro",
        Pricing { context: 1_048_576, input: 2.0, output: 10.0, cache_read: 0.2 },
    ),
    (
        "kimi-k3.2-flash",
        Pricing { context: 1_048_576, input: 0.3, output: 1.2, cache_read: 0.006 },
    ),
    (
        "gemini-4-argon",
        Pricing { context: 1_048_576, input: 4.0, output: 20.0, cache_read: 0.2 },
    ),
    (
        "gpt-5.6-luna",
        Pricing { context: 1_050_000, input: 0.2, output: 1.2, cache_read: 0.02 },
    ),
    (
        "gpt-6-luna",
        Pricing { context: 1_050_000, input: 0.1, output: 0.5, cache_read: 0.01 },
    ),
    (
        "minimax-m3",
        Pricing { context: 1_000_000, input: 0.3, output: 1.2, cache_read: 0.06 },
    ),
    (
        "minimax-m3.1-flash",
        Pricing { context: 1_000_000, input: 0.15, output: 0.6, cache_read: 0.015 },
    ),
    (
        "minimax-m4",
        Pricing { context: 1_000_000, input: 0.8, output: 3.1, cache_read: 0.05 },
    ),
    (
        "mimo-v2.6-flash",
        Pricing { context: 1_048_576, input: 0.14, output: 0.28, cache_read: 0.0028 },
    ),
    (
        "mimo-v2.6-pro",
        Pricing { context: 1_048_576, input: 0.435, output: 0.87, cache_read: 0.003625 },
    ),
    (
        "hy4-flash",
        Pricing { context: 1_048_576, input: 0.07, output: 0.281, cache_read: 0.003 },
    ),
    (
        "hy4",
        Pricing { context: 1_048_576, input: 0.834, output: 2.501, cache_read: 0.042 },
    ),
    (
        "muse-ember-1.1",
        Pricing { context: 1_048_576, input: 0.07, output: 0.35, cache_read: 0.002 },
    ),
    (
        "qwen3.8-flash",
        Pricing { context: 1_000_000, input: 0.15, output: 0.47, cache_read: 0.016 },
    ),
    (
        "qwen3.8-max",
        Pricing { context: 1_000_000, input: 2.0, output: 6.0, cache_read: 0.25 },
    ),
    (
        "qwen4-max",
        Pricing { context: 1_000_000, input: 1.5, output: 4.5, cache_read: 0.075 },
    ),
    (
        "step-5",
        Pricing { context: 1_000_000, input: 1.0, output: 2.7, cache_read: 0.1 },
    ),
    (
        "longcat-2.5",
        Pricing { context: 1_000_000, input: 0.3, output: 1.2, cache_read: 0.006 },
    ),
];

/// Pricing for a model, when dani knows what it costs.
pub fn pricing(provider: ProviderId, id: &str) -> Option<Pricing> {
    PRICING
        .iter()
        .find(|(model, _)| *model == id)
        .map(|(_, pricing)| *pricing)
        .filter(|_| provider == ProviderId::OpencodeGo)
}

/// The effort to send for a model: `None` when it takes no effort setting, and
/// `high` in place of `xhigh` where the provider rejects `xhigh`.
pub fn supported_effort<'a>(provider: ProviderId, id: &str, effort: &'a str) -> Option<&'a str> {
    match (provider, id) {
        (ProviderId::Antigravity, "gemini-pro-orchestrator" | "gemini-pro-orchestrator-neon") => {
            None
        }
        (ProviderId::Antigravity, "gemini-4-carbon" | "claude-opus-5-5" | "claude-sonnet-5-5")
        | (ProviderId::OpencodeGo, "mimo-v2.6-pro")
            if effort == "xhigh" =>
        {
            Some("high")
        }
        _ => Some(effort),
    }
}

/// Whether an OpenCode Go model needs its earlier `reasoning_content` sent back
/// with the history. Without it these models re-plan from zero after every
/// tool call. Mirrors the `interleaved` field in OpenCode's model list.
pub fn echoes_reasoning(id: &str) -> bool {
    [
        "deepseek-", "glm-", "kimi-", "mimo-", "hy4", "step-", "longcat-", "minimax-m3.1", "minimax-m4",
    ]
    .iter()
    .any(|prefix| id.starts_with(prefix))
}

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

/// The model background agents use by default when the main chat uses `provider`.
pub fn agent_default_model(provider: ProviderId) -> Option<&'static ModelInfo> {
    match provider {
        ProviderId::Claude => latest_sonnet(),
        ProviderId::OpencodeGo => models_for(provider)
            .find(|model| model.id.contains("1214"))
            .or_else(|| find_model(provider, "deepseek-v4.1-flash")),
        ProviderId::Antigravity => find_model(provider, "gemini-helium"),
    }
}

/// The newest Claude Sonnet in the catalog, by the version in its id.
fn latest_sonnet() -> Option<&'static ModelInfo> {
    let version = |id: &str| -> Option<Vec<u32>> {
        id.strip_prefix("claude-sonnet-")?
            .split('-')
            .map(|part| part.parse().ok())
            .collect()
    };
    models_for(ProviderId::Claude)
        .filter_map(|model| Some((version(model.id)?, model)))
        .max_by(|(left, _), (right, _)| left.cmp(right))
        .map(|(_, model)| model)
}

pub fn find_model(provider: ProviderId, id: &str) -> Option<&'static ModelInfo> {
    MODELS
        .iter()
        .find(|model| model.provider == provider && model.id == id)
}

pub fn models_matching(id: &str) -> impl Iterator<Item = &'static ModelInfo> {
    MODELS.iter().filter(move |model| model.id == id)
}

/// Finds the model a person or another model means: `glm-5.4`,
/// `opencode/deepseek`, `opus 5.6`, or just a provider for its default model.
/// The `main` provider wins when several offer a match.
pub fn resolve(query: &str, main: ProviderId) -> Result<&'static ModelInfo, String> {
    let query = query.trim().to_lowercase();
    if let Some(provider) = ProviderId::from_slug(&query) {
        return Ok(default_model(provider));
    }
    let plain = |text: &str| -> String {
        text.to_lowercase().chars().filter(|ch| ch.is_alphanumeric()).collect()
    };
    let matching = |wanted: &str, provider: Option<ProviderId>| -> Vec<&'static ModelInfo> {
        let words: Vec<String> =
            wanted.split_whitespace().map(plain).filter(|word| !word.is_empty()).collect();
        MODELS
            .iter()
            .filter(|model| provider.is_none_or(|provider| model.provider == provider))
            .filter(|model| {
                let (id, name) = (plain(model.id), plain(model.name));
                !words.is_empty() && words.iter().all(|word| id.contains(word) || name.contains(word))
            })
            .collect()
    };
    let scoped = query
        .split_once(['/', ':', ' '])
        .and_then(|(provider, rest)| Some((ProviderId::from_slug(provider)?, rest.trim())));
    let (provider, wanted) = match scoped {
        Some((provider, "" | "default")) => return Ok(default_model(provider)),
        Some((provider, rest)) => (Some(provider), rest),
        None => (None, query.as_str()),
    };

    let mut found = matching(wanted, provider);
    if found.is_empty() {
        // "claude opus 5.5" may be a model name rather than a provider.
        found = matching(&query, None);
    }
    let exact = |model: &&&ModelInfo| plain(model.id) == plain(wanted) || plain(model.name) == plain(wanted);
    if let Some(model) = found.iter().find(exact) {
        return Ok(model);
    }
    let own: Vec<_> = found.iter().filter(|model| model.provider == main).collect();
    match (found.as_slice(), own.as_slice()) {
        ([only], _) => Ok(only),
        (_, [only]) => Ok(only),
        ([], _) => Err(format!("there is no model {query:?}; available: {}", list(|_| true))),
        (several, _) => {
            let ids: Vec<String> =
                several.iter().map(|model| format!("{}/{}", model.provider.slug(), model.id)).collect();
            Err(format!("{query:?} fits several models, pick one: {}", ids.join(", ")))
        }
    }
}

/// Model ids by provider, on one line.
pub fn list(wanted: impl Fn(ProviderId) -> bool) -> String {
    let groups: Vec<String> = ProviderId::ALL
        .into_iter()
        .filter(|provider| wanted(*provider))
        .map(|provider| {
            let ids: Vec<&str> = models_for(provider).map(|model| model.id).collect();
            format!("{}: {}", provider.slug(), ids.join(", "))
        })
        .collect();
    groups.join("; ")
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

/// Models of every provider matching each word of `query`, grouped by provider.
pub fn search_all_models(query: &str) -> Vec<&'static ModelInfo> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    ProviderId::ALL
        .into_iter()
        .flat_map(models_for)
        .filter(|model| {
            let fields = [
                model.provider.slug(),
                model.provider.label(),
                model.id,
                model.name,
                model.short,
            ]
            .join("\n")
            .to_lowercase();
            words.iter().all(|word| fields.contains(word.as_str()))
        })
        .collect()
}

/// The `provider/model` name a model is listed under in unified provider mode.
/// Only a label: API calls use `id`.
pub fn unified_label(model: &ModelInfo) -> String {
    let id = model.id;
    if let Some(claude) = id.strip_prefix("claude-") {
        let prefix = if model.provider == ProviderId::Claude { "anthropic" } else { "antigravity" };
        return match claude.split_once('-') {
            Some((family, version)) => format!("{prefix}/{family}-{}", version.replace('-', ".")),
            None => format!("{prefix}/{claude}"),
        };
    }
    if model.provider == ProviderId::OpencodeGo {
        return format!("opencode-go/{id}");
    }
    let name = id.strip_prefix("gemini-").unwrap_or(id);
    let name = match name.split_once('-') {
        Some((version, rest)) if version.parse::<u32>().is_ok() => rest,
        _ => name,
    };
    format!("gemini/{name}")
}

/// The models of every provider that match `query`, best first: by match
/// quality, then newer version, then the model's own provider. An empty query
/// lists them all in catalog order.
pub fn rank_models(query: &str) -> Vec<&'static ModelInfo> {
    let words = tokens(query);
    if words.is_empty() {
        return MODELS.iter().collect();
    }
    let mut ranked: Vec<_> = MODELS
        .iter()
        .filter_map(|model| {
            let quality = match_quality(model, &squash(query), &words)?;
            let resold = match model.provider {
                ProviderId::Antigravity => model.id.starts_with("claude-"),
                ProviderId::OpencodeGo => model.id.starts_with("gemini-"),
                ProviderId::Claude => false,
            };
            Some(((quality, std::cmp::Reverse(version(model.id)), resold), model))
        })
        .collect();
    ranked.sort_by(|(left, _), (right, _)| left.cmp(right));
    ranked.into_iter().map(|(_, model)| model).collect()
}

/// Lowercase letters and digits only, so separators never matter.
fn squash(text: &str) -> String {
    text.chars().filter(|ch| ch.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

/// Words and numbers: `Qwen3.8-max` is `qwen`, `3`, `8`, `max`.
fn tokens(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut previous: Option<bool> = None;
    for ch in text.chars().flat_map(char::to_lowercase) {
        if !ch.is_alphanumeric() {
            previous = None;
            continue;
        }
        let digit = ch.is_ascii_digit();
        match found.last_mut() {
            Some(token) if previous == Some(digit) => token.push(ch),
            _ => found.push(ch.to_string()),
        }
        previous = Some(digit);
    }
    found
}

/// The first version number in a model id, compared part by part.
fn version(id: &str) -> Vec<u32> {
    id.split(|ch: char| !ch.is_ascii_digit() && ch != '.' && ch != '-')
        .map(|run| run.split(['.', '-']).filter_map(|part| part.parse().ok()).collect::<Vec<u32>>())
        .find(|parts| !parts.is_empty())
        .unwrap_or_default()
}

/// Label words that name only a provider; `gemini` and `claude` name models too.
const PROVIDER_WORDS: [&str; 4] = ["anthropic", "antigravity", "opencode", "go"];

/// How well a model matches, lower being better; None when a word matches
/// nothing. Zero is the whole name, else the weakest word decides.
fn match_quality(model: &ModelInfo, whole: &str, words: &[String]) -> Option<u8> {
    let label = unified_label(model);
    let short = label.split_once('/').map_or(label.as_str(), |(_, name)| name);
    if [label.as_str(), short, model.id].iter().any(|name| squash(name) == whole) {
        return Some(0);
    }
    // Tokens of the label and provider, then those only the display name has.
    // Each serves one word, so `5.5` does not match `5.6`.
    let mut own = tokens(&label);
    for token in tokens(model.provider.label()) {
        if !own.contains(&token) {
            own.push(token);
        }
    }
    let mut extra = tokens(model.name);
    for token in &own {
        if let Some(at) = extra.iter().position(|other| other == token) {
            extra.remove(at);
        }
    }
    let joined = [squash(&label), squash(model.name)];
    let split = own.len();
    let all: Vec<String> = own.into_iter().chain(extra).collect();
    let mut used = vec![false; all.len()];
    let mut worst = 0;
    for word in words {
        let number = word.chars().all(|ch| ch.is_ascii_digit());
        let found = all
            .iter()
            .enumerate()
            .filter(|(at, _)| !used[*at])
            .filter_map(|(at, token)| {
                let name_only = u8::from(at >= split);
                if token == word {
                    Some((name_only, at))
                } else if token.starts_with(word.as_str()) && (!number || word.len() > 1) {
                    // `op` means Opus before it means OpenCode.
                    let provider = PROVIDER_WORDS.contains(&token.as_str());
                    Some((2 + u8::from(provider || at >= split), at))
                } else {
                    None
                }
            })
            .min();
        let tier = match found {
            Some((tier, at)) => {
                used[at] = true;
                tier
            }
            // Run together, as in `sonnet55`.
            None if word.len() > 1 && joined.iter().any(|text| text.contains(word.as_str())) => 4,
            // Letters left out, as in `snnt`.
            None if !number && word.len() > 2 && all.iter().any(|token| abbreviates(word, token)) => 5,
            None => return None,
        };
        worst = worst.max(tier);
    }
    Some(worst + 1)
}

/// Whether `word` is `token` with letters left out, keeping the first one.
fn abbreviates(word: &str, token: &str) -> bool {
    let mut rest = token.chars();
    word.chars().next() == token.chars().next() && word.chars().all(|ch| rest.any(|other| other == ch))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ranked(query: &str) -> Vec<String> {
        rank_models(query).into_iter().map(unified_label).collect()
    }

    #[test]
    fn unified_labels_name_the_provider_and_are_unique() {
        let labels = ranked("");
        for label in [
            "anthropic/sonnet-5.6",
            "antigravity/opus-5.5",
            "gemini/carbon",
            "gemini/helium",
            "opencode-go/deepseek-v4.1-flash",
            "opencode-go/gemini-4-argon",
        ] {
            assert!(labels.iter().any(|found| found == label), "{label}");
        }
        let unique: std::collections::HashSet<_> = labels.iter().collect();
        assert_eq!(unique.len(), MODELS.len());
    }

    #[test]
    fn ranking_puts_the_best_and_newest_match_first() {
        for (query, first) in [
            ("sonnet", "anthropic/sonnet-5.6"),
            ("Sonnet", "anthropic/sonnet-5.6"),
            ("opus", "anthropic/opus-5.6"),
            ("sonnet 5.5", "antigravity/sonnet-5.5"),
            ("sonnet-5-5", "antigravity/sonnet-5.5"),
            ("sonnet55", "antigravity/sonnet-5.5"),
            ("5.6 sonnet", "anthropic/sonnet-5.6"),
            ("claude", "anthropic/sonnet-5.6"),
            ("snnt", "anthropic/sonnet-5.6"),
            ("carbon", "gemini/carbon"),
            ("gemini 4 carbon", "gemini/carbon"),
            ("deep", "opencode-go/deepseek-v4.1-flash"),
            ("flash deepseek", "opencode-go/deepseek-v4.1-flash"),
            ("glm", "opencode-go/glm-5.4"),
            ("glm 5.3", "opencode-go/glm-5.3"),
        ] {
            assert_eq!(ranked(query).first().map(String::as_str), Some(first), "{query}");
        }
        assert_eq!(ranked("sonnet"), ["anthropic/sonnet-5.6", "antigravity/sonnet-5.5"]);
        assert_eq!(ranked("sonnet 5.5"), ["antigravity/sonnet-5.5"]);
        assert_eq!(ranked("op")[..2], ["anthropic/opus-5.6", "antigravity/opus-5.5"]);
        assert!(ranked("no-such-model").is_empty());
        assert!(ranked("zzz").is_empty());
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert!(version("claude-sonnet-5-10") > version("claude-sonnet-5-9"));
        assert!(version("qwen4-max") > version("qwen3.8-max"));
        assert_eq!(version("deepseek-v4.1-flash"), [4, 1]);
    }

    #[test]
    fn opencode_go_models_and_pricing_match() {
        for model in models_for(ProviderId::OpencodeGo) {
            assert!(pricing(model.provider, model.id).is_some(), "no pricing: {}", model.id);
        }
        for (id, _) in PRICING {
            assert!(find_model(ProviderId::OpencodeGo, id).is_some(), "no model: {id}");
        }
    }

    #[test]
    fn models_are_found_by_how_people_call_them() {
        let id = |query: &str| resolve(query, ProviderId::Claude).map(|model| (model.provider, model.id));
        for query in ["opencode/deepseek", "opencode-go/deepseek-v4.1-flash", "DeepSeek", "opencode deepseek", "go"] {
            assert_eq!(id(query), Ok((ProviderId::OpencodeGo, "deepseek-v4.1-flash")), "{query}");
        }
        // Exact ids win over longer ones that contain them.
        assert_eq!(id("glm-5.3"), Ok((ProviderId::OpencodeGo, "glm-5.3")));
        // The main provider wins, unless another one is named.
        assert_eq!(id("opus"), Ok((ProviderId::Claude, "claude-opus-5-6")));
        assert_eq!(id("antigravity/opus"), Ok((ProviderId::Antigravity, "claude-opus-5-5")));
        assert_eq!(id("claude opus 5.5"), Ok((ProviderId::Antigravity, "claude-opus-5-5")));
        assert!(id("qwen").unwrap_err().contains("opencode-go/qwen4-max"));
        assert!(id("nope").unwrap_err().contains("claude-haiku-5-5"));
        for model in MODELS {
            let query = format!("{}/{}", model.provider.slug(), model.id);
            assert_eq!(id(&query), Ok((model.provider, model.id)));
            assert_eq!(id(model.id), Ok((model.provider, model.id)));
        }
    }

    #[test]
    fn background_agents_have_per_provider_defaults() {
        let claude = agent_default_model(ProviderId::Claude).unwrap();
        assert_eq!((claude.provider, claude.id), (ProviderId::Claude, "claude-sonnet-5-6"));
        let version = |id: &str| -> Vec<u32> {
            id.strip_prefix("claude-sonnet-")
                .unwrap()
                .split('-')
                .map(|part| part.parse().unwrap())
                .collect()
        };
        for model in models_for(ProviderId::Claude).filter(|model| model.id.starts_with("claude-sonnet-")) {
            assert!(version(claude.id) >= version(model.id), "{} is newer than {}", model.id, claude.id);
        }
        let go = agent_default_model(ProviderId::OpencodeGo).unwrap();
        assert_eq!((go.provider, go.id), (ProviderId::OpencodeGo, "deepseek-v4.1-flash"));
        let agy = agent_default_model(ProviderId::Antigravity).unwrap();
        assert_eq!((agy.provider, agy.id), (ProviderId::Antigravity, "gemini-helium"));
    }

    #[test]
    fn effort_is_adapted_to_what_the_model_accepts() {
        let agy = ProviderId::Antigravity;
        assert_eq!(supported_effort(agy, "gemini-pro-orchestrator", "medium"), None);
        assert_eq!(supported_effort(agy, "claude-opus-5-5", "xhigh"), Some("high"));
        assert_eq!(supported_effort(agy, "claude-opus-5-5", "low"), Some("low"));
        assert_eq!(supported_effort(agy, "gemini-4-neon", "xhigh"), Some("xhigh"));
        assert_eq!(
            supported_effort(ProviderId::Claude, "claude-opus-5-6", "xhigh"),
            Some("xhigh")
        );
    }
}
