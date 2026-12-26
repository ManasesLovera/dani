//! Local-only usage and cost accounting (T20): records provider/model turns,
//! prompt/completion/cached tokens when the provider reports them, tool calls
//! and an estimated cost from a bundled model-price table with a fallback.
//!
//! Nothing here talks to the network or uploads telemetry. Entries are
//! appended to `<cwd>/.dani/cyber/<engagement-id>/runs/usage.jsonl` (or
//! `<cwd>/.dani/cyber/runs/usage.jsonl`), beside the T15 audit log, with
//! owner-only permissions.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

use crate::catalog::{self, Pricing, ProviderId};

const LOG_FILE: &str = "usage.jsonl";

/// Fallback price per million tokens when no bundled entry matches.
pub const FALLBACK_PRICE: Pricing = Pricing { context: 0, input: 3.0, output: 15.0, cache_read: 0.30 };

/// Bundled prices for providers whose catalog does not ship a price table.
/// Matched by a substring of the model id, longest match first.
const BUNDLED_PRICES: &[(&str, Pricing)] = &[
    (
        "claude-opus",
        Pricing { context: 200_000, input: 15.0, output: 75.0, cache_read: 1.5 },
    ),
    (
        "claude-sonnet",
        Pricing { context: 200_000, input: 3.0, output: 15.0, cache_read: 0.3 },
    ),
    (
        "claude-haiku",
        Pricing { context: 200_000, input: 0.8, output: 4.0, cache_read: 0.08 },
    ),
    (
        "gemini-pro-orchestrator",
        Pricing { context: 1_000_000, input: 1.25, output: 10.0, cache_read: 0.31 },
    ),
    (
        "gemini-helium",
        Pricing { context: 1_000_000, input: 0.15, output: 0.6, cache_read: 0.0375 },
    ),
    (
        "gemini-4-hydrogen",
        Pricing { context: 1_000_000, input: 0.075, output: 0.3, cache_read: 0.01875 },
    ),
    (
        "gemini-4-carbon",
        Pricing { context: 1_000_000, input: 1.25, output: 10.0, cache_read: 0.31 },
    ),
];

/// The bundled price for a model and whether it is a real catalog entry
/// (`false` means the generic fallback price was used).
pub fn price_for(provider: ProviderId, model: &str) -> (Pricing, bool) {
    if let Some(pricing) = catalog::pricing(provider, model) {
        return (pricing, true);
    }
    let lower = model.to_ascii_lowercase();
    if let Some((_, pricing)) = BUNDLED_PRICES
        .iter()
        .filter(|(needle, _)| lower.contains(needle))
        .max_by_key(|(needle, _)| needle.len())
    {
        return (*pricing, true);
    }
    (FALLBACK_PRICE, false)
}

/// Estimates a turn's cost in USD from the bundled price table. Returns the
/// cost and whether a specific (rather than fallback) price was available.
pub fn estimate_cost(
    provider: ProviderId,
    model: &str,
    prompt_tokens: u64,
    completion_tokens: u64,
    cached_tokens: u64,
) -> (f64, bool) {
    let (pricing, known) = price_for(provider, model);
    let cached = cached_tokens.min(prompt_tokens);
    let billed_input = prompt_tokens.saturating_sub(cached);
    let cost = (billed_input as f64 * pricing.input
        + cached as f64 * pricing.cache_read
        + completion_tokens as f64 * pricing.output)
        / 1_000_000.0;
    (cost, known)
}

/// One line of `runs/usage.jsonl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageEntry {
    /// RFC3339 local timestamp.
    pub ts: String,
    /// `model`, `tool` or `fallback`.
    pub kind: String,
    pub provider: String,
    pub model: String,
    #[serde(default)]
    pub prompt_tokens: Option<u64>,
    #[serde(default)]
    pub completion_tokens: Option<u64>,
    #[serde(default)]
    pub cached_tokens: Option<u64>,
    #[serde(default)]
    pub tool_calls: u64,
    #[serde(default)]
    pub cost_usd: f64,
    /// True when the cost came from the bundled table instead of the provider.
    #[serde(default)]
    pub estimated: bool,
    /// `chat`, `review`, `worker`, ... when known.
    #[serde(default)]
    pub layer: Option<String>,
    /// Tool name, fallback reason or other short note.
    #[serde(default)]
    pub note: Option<String>,
}

impl UsageEntry {
    pub fn model(
        provider: ProviderId,
        model: &str,
        prompt_tokens: Option<u64>,
        completion_tokens: Option<u64>,
        cached_tokens: Option<u64>,
        reported_cost: Option<f64>,
        layer: Option<&str>,
    ) -> Self {
        let prompt = prompt_tokens.unwrap_or(0);
        let completion = completion_tokens.unwrap_or(0);
        let cached = cached_tokens.unwrap_or(0);
        let (estimated_cost, known) = estimate_cost(provider, model, prompt, completion, cached);
        let (cost_usd, estimated) = match reported_cost {
            Some(cost) => (cost, false),
            None if prompt + completion + cached > 0 => (estimated_cost, !known),
            None => (0.0, false),
        };
        Self {
            ts: crate::app::timestamp(),
            kind: "model".to_string(),
            provider: provider.slug().to_string(),
            model: model.to_string(),
            prompt_tokens,
            completion_tokens,
            cached_tokens,
            tool_calls: 0,
            cost_usd,
            estimated,
            layer: layer.map(str::to_string),
            note: None,
        }
    }

    pub fn tool(provider: ProviderId, model: &str, tool: &str, layer: Option<&str>) -> Self {
        Self {
            ts: crate::app::timestamp(),
            kind: "tool".to_string(),
            provider: provider.slug().to_string(),
            model: model.to_string(),
            prompt_tokens: None,
            completion_tokens: None,
            cached_tokens: None,
            tool_calls: 1,
            cost_usd: 0.0,
            estimated: false,
            layer: layer.map(str::to_string),
            note: Some(tool.to_string()),
        }
    }

    pub fn fallback(provider: ProviderId, model: &str, from: &str, reason: &str) -> Self {
        Self {
            ts: crate::app::timestamp(),
            kind: "fallback".to_string(),
            provider: provider.slug().to_string(),
            model: model.to_string(),
            prompt_tokens: None,
            completion_tokens: None,
            cached_tokens: None,
            tool_calls: 0,
            cost_usd: 0.0,
            estimated: false,
            layer: None,
            note: Some(format!("from {from}: {reason}")),
        }
    }
}

fn sanitize_component(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' { ch } else { '-' })
        .take(64)
        .collect()
}

/// The local usage log for `cwd`, beside the T15 audit log.
pub fn log_path(cwd: &Path) -> PathBuf {
    let engagement = crate::scope::Engagement::load_trusted(cwd).ok().flatten();
    let mut dir = cwd.join(".dani").join("cyber");
    if let Some(id) = engagement.and_then(|engagement| engagement.id) {
        dir.push(sanitize_component(&id));
    }
    dir.join("runs").join(LOG_FILE)
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|err| format!("cannot create {}: {err}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())
}

/// Appends one entry to the local usage log under an exclusive lock. The log
/// is never truncated and is never uploaded.
pub fn append(cwd: &Path, entry: &UsageEntry) -> Result<(), String> {
    append_to(&log_path(cwd), entry)
}

/// `append` to a log at `path`.
pub fn append_to(path: &Path, entry: &UsageEntry) -> Result<(), String> {
    crate::scope::refuse_links(path)?;
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let line =
        serde_json::to_string(entry).map_err(|err| format!("cannot encode usage entry: {err}"))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| format!("cannot open {}: {err}", path.display()))?;
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    file.lock()
        .map_err(|err| format!("cannot lock {}: {err}", path.display()))?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.flush())
        .map_err(|err| format!("cannot append {}: {err}", path.display()))
}

/// Reads the local usage log. Malformed lines are skipped.
pub fn read_entries(cwd: &Path) -> Result<Vec<UsageEntry>, String> {
    let path = log_path(cwd);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot read {}: {err}", path.display())),
    };
    Ok(text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect())
}

/// Aggregated usage per provider/model and in total.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub entries: u64,
    pub model_calls: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub tool_calls: u64,
    pub cost_usd: f64,
    pub estimated_entries: u64,
    pub by_model: BTreeMap<String, ModelUsage>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelUsage {
    pub calls: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub tool_calls: u64,
    pub cost_usd: f64,
}

/// Aggregates entries without touching the filesystem.
pub fn summarize_entries(entries: &[UsageEntry]) -> Summary {
    let mut summary = Summary::default();
    for entry in entries {
        summary.entries += 1;
        let prompt = entry.prompt_tokens.unwrap_or(0);
        let completion = entry.completion_tokens.unwrap_or(0);
        let cached = entry.cached_tokens.unwrap_or(0);
        summary.prompt_tokens += prompt;
        summary.completion_tokens += completion;
        summary.cached_tokens += cached;
        summary.tool_calls += entry.tool_calls;
        summary.cost_usd += entry.cost_usd;
        if entry.estimated {
            summary.estimated_entries += 1;
        }
        if entry.kind == "model" {
            summary.model_calls += 1;
        }
        let key = format!("{}/{}", entry.provider, entry.model);
        let model = summary.by_model.entry(key).or_default();
        if entry.kind == "model" {
            model.calls += 1;
        }
        model.prompt_tokens += prompt;
        model.completion_tokens += completion;
        model.cached_tokens += cached;
        model.tool_calls += entry.tool_calls;
        model.cost_usd += entry.cost_usd;
    }
    summary
}

/// Reads and summarizes the local usage log of `cwd`.
pub fn summary(cwd: &Path) -> Result<Summary, String> {
    Ok(summarize_entries(&read_entries(cwd)?))
}

impl Summary {
    /// Human-readable summary for the CLI and reports.
    pub fn render(&self) -> String {
        let mut out = format!(
            "Usage: {} model call(s), {} tool call(s), {} prompt / {} completion / {} cached token(s), estimated cost ${:.6}",
            self.model_calls,
            self.tool_calls,
            self.prompt_tokens,
            self.completion_tokens,
            self.cached_tokens,
            self.cost_usd
        );
        if self.estimated_entries > 0 {
            out.push_str(&format!(
                " ({} entr(y/ies) priced from the bundled fallback table)",
                self.estimated_entries
            ));
        }
        for (key, usage) in &self.by_model {
            out.push_str(&format!(
                "\n  {key}: {} call(s), {} tool call(s), {}/{}/{} tokens, ${:.6}",
                usage.calls,
                usage.tool_calls,
                usage.prompt_tokens,
                usage.completion_tokens,
                usage.cached_tokens,
                usage.cost_usd
            ));
        }
        out
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "dani-accounting-{}-{name}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn estimated_cost_uses_catalog_then_bundled_then_fallback() {
        let (cost, known) =
            estimate_cost(ProviderId::OpencodeGo, "deepseek-v4.1-flash", 1_000_000, 1_000_000, 0);
        assert!(known);
        assert!(cost > 0.0);
        let pricing = catalog::pricing(ProviderId::OpencodeGo, "deepseek-v4.1-flash").unwrap();
        assert!((cost - (pricing.input + pricing.output)).abs() < 1e-6, "{cost}");

        // Cached input is billed at the cheaper cache rate.
        let (full, _) = estimate_cost(ProviderId::Claude, "claude-sonnet-5-6", 1_000_000, 0, 0);
        let (cached, known) =
            estimate_cost(ProviderId::Claude, "claude-sonnet-5-6", 1_000_000, 0, 1_000_000);
        assert!(known);
        assert!(cached < full);
        assert!((cached - 0.30).abs() < 1e-6, "{cached}");

        // Unknown models still get a non-zero fallback estimate.
        let (cost, known) = estimate_cost(ProviderId::Antigravity, "mystery-model", 1_000_000, 1_000_000, 0);
        assert!(!known);
        assert!(cost > 0.0);
    }

    #[test]
    fn usage_entries_round_trip_and_summarize() {
        let root = dir("log");
        let model = UsageEntry::model(
            ProviderId::OpencodeGo,
            "deepseek-v4.1-flash",
            Some(1000),
            Some(200),
            Some(50),
            None,
            Some("chat"),
        );
        let tool = UsageEntry::tool(ProviderId::OpencodeGo, "deepseek-v4.1-flash", "read_file", Some("chat"));
        let fallback = UsageEntry::fallback(
            ProviderId::Antigravity,
            "gemini-helium",
            "deepseek-v4.1-flash",
            "missing credentials",
        );
        append(&root, &model).unwrap();
        append(&root, &tool).unwrap();
        append(&root, &fallback).unwrap();

        let entries = read_entries(&root).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0], model);
        let summary = summary(&root).unwrap();
        assert_eq!(summary.entries, 3);
        assert_eq!(summary.model_calls, 1);
        assert_eq!(summary.tool_calls, 1);
        assert_eq!(summary.prompt_tokens, 1000);
        assert_eq!(summary.completion_tokens, 200);
        assert_eq!(summary.cached_tokens, 50);
        assert!(summary.cost_usd > 0.0);
        let key = "opencode-go/deepseek-v4.1-flash";
        assert_eq!(summary.by_model[key].calls, 1);
        assert_eq!(summary.by_model[key].tool_calls, 1);
        let text = summary.render();
        assert!(text.contains("deepseek-v4.1-flash"), "{text}");
        assert!(text.contains("estimated cost"), "{text}");
    }

    #[test]
    fn reported_cost_wins_over_estimation() {
        let entry = UsageEntry::model(
            ProviderId::OpencodeGo,
            "deepseek-v4.1-flash",
            Some(10),
            Some(10),
            None,
            Some(0.123),
            None,
        );
        assert_eq!(entry.cost_usd, 0.123);
        assert!(!entry.estimated);
        let unknown = UsageEntry::model(
            ProviderId::Antigravity,
            "mystery",
            Some(1_000_000),
            Some(1_000_000),
            None,
            None,
            None,
        );
        assert!(unknown.estimated);
        assert!(unknown.cost_usd > 0.0);
    }

    #[test]
    fn log_is_local_private_and_recovers_from_malformed_lines() {
        let root = dir("local");
        let path = log_path(&root);
        assert!(path.starts_with(&root), "{path:?}");
        assert!(path.ends_with(".dani/cyber/runs/usage.jsonl"), "{path:?}");
        append(
            &root,
            &UsageEntry::tool(ProviderId::Claude, "claude-sonnet-5-6", "bash", None),
        )
        .unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // A corrupt line is skipped, not fatal.
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("not json\n");
        fs::write(&path, text).unwrap();
        let entries = read_entries(&root).unwrap();
        assert_eq!(entries.len(), 1);
    }
}
