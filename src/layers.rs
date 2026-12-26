//! Layer switches, per-hour review caps and model fallback choice (T20),
//! modeled on the security-guidance plugin's independent controls.
//!
//! Every switch is operator-facing and has both a `[layers]` config key and a
//! `DANI_*` environment override. The existing T15 global kill switch
//! (`<state_root>/STOP`) still stops every cyber layer. Review caps count
//! reviews, not tokens, over a rolling hour; an invalid or non-numeric value
//! is ignored (the default applies), and `<= 0` disables review layers.

use std::collections::BTreeMap;
use std::path::Path;

use crate::catalog::{self, ModelInfo, ProviderId};
use crate::config::{Config, LayerSettings, TaskSettings};

/// Default reviews per rolling hour for each review layer.
pub const DEFAULT_MAX_REVIEWS_PER_HOUR: i64 = 20;
/// Rolling window for the review cap.
pub const REVIEW_WINDOW_SECS: u64 = 3600;

pub const LAYER_PATTERN_RULES: &str = "pattern_rules";
pub const LAYER_DIFF_REVIEW: &str = "llm_diff_review";
pub const LAYER_COMMIT_REVIEW: &str = "commit_review";
pub const LAYER_PUSH_REVIEW: &str = "push_review";
pub const LAYER_CYBER_REVIEWS: &str = "cyber_reviews";
pub const LAYER_CYBER_WORKERS: &str = "cyber_workers";

/// Which fallback a failed reviewer/worker step may try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackChoice {
    /// The built-in chain (never Claude; it has no fallback credentials).
    BuiltIn,
    /// Fallback disabled by the operator.
    Disabled,
    /// A configured fallback model.
    Model(&'static ModelInfo),
}

/// Effective layer controls.
#[derive(Debug, Clone, PartialEq)]
pub struct Layers {
    pub pattern_rules: bool,
    pub llm_diff_review: bool,
    pub commit_review: bool,
    pub push_review: bool,
    pub cyber_reviews: bool,
    pub cyber_workers: bool,
    /// A second independent pass per worker shard, unioned by dedupe.
    pub cyber_dual_run: bool,
    /// One more worker after the others, for classes not yet found.
    pub cyber_second_look: bool,
    pub deterministic_only: bool,
    pub max_reviews_per_hour: i64,
    pub fallback: FallbackChoice,
}

impl Default for Layers {
    fn default() -> Self {
        Self {
            pattern_rules: true,
            llm_diff_review: true,
            commit_review: true,
            push_review: true,
            cyber_reviews: true,
            cyber_workers: true,
            cyber_dual_run: false,
            cyber_second_look: false,
            deterministic_only: false,
            max_reviews_per_hour: DEFAULT_MAX_REVIEWS_PER_HOUR,
            fallback: FallbackChoice::BuiltIn,
        }
    }
}

impl Layers {
    /// Layers from a config file, before environment or kill switch.
    pub fn from_config(config: &Config) -> Self {
        let mut layers = Layers::default();
        layers.apply(&config.layers);
        layers
    }

    /// Config plus environment overrides, before the kill switch check.
    pub fn from_config_env(config: &Config) -> Self {
        let mut layers = Self::from_config(config);
        layers.apply_env();
        layers
    }

    /// Effective layers for `cwd`: config, environment and the T15 global
    /// kill switch.
    pub fn load(cwd: &Path) -> Self {
        let state_root = crate::scope::default_state_root();
        Self::load_with(cwd, &crate::config::load(), &state_root)
    }

    /// Explicit config and state root, for tests.
    pub fn load_with(_cwd: &Path, config: &Config, state_root: &Path) -> Self {
        let mut layers = Self::from_config(config);
        layers.apply_env();
        layers.apply_kill_switch(state_root);
        layers
    }

    /// Applies the `[layers]` table.
    pub fn apply(&mut self, settings: &LayerSettings) {
        if let Some(value) = settings.pattern_rules {
            self.pattern_rules = value;
        }
        if let Some(value) = settings.llm_diff_review {
            self.llm_diff_review = value;
        }
        if let Some(value) = settings.commit_review {
            self.commit_review = value;
        }
        if let Some(value) = settings.push_review {
            self.push_review = value;
        }
        if let Some(value) = settings.cyber_reviews {
            self.cyber_reviews = value;
        }
        if let Some(value) = settings.cyber_workers {
            self.cyber_workers = value;
        }
        if let Some(value) = settings.cyber_dual_run {
            self.cyber_dual_run = value;
        }
        if let Some(value) = settings.cyber_second_look {
            self.cyber_second_look = value;
        }
        if let Some(value) = settings.deterministic_only {
            self.deterministic_only = value;
        }
        if let Some(value) = settings.max_reviews_per_hour {
            self.max_reviews_per_hour = value;
        }
        if let Some(value) = &settings.fallback_model {
            self.fallback = parse_fallback(value);
        }
    }

    fn apply_env(&mut self) {
        self.apply_env_with(|key| std::env::var(key).ok());
    }

    /// Applies `DANI_*` layer overrides with a caller-supplied lookup.
    pub fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) {
        let disabled = |key: &str| get(key).as_deref().and_then(parse_switch).unwrap_or(false);
        if disabled("DANI_DISABLE_PATTERN_RULES") {
            self.pattern_rules = false;
        }
        if disabled("DANI_DISABLE_LLM_DIFF_REVIEW") {
            self.llm_diff_review = false;
        }
        if disabled("DANI_DISABLE_LLM_REVIEWS") {
            self.llm_diff_review = false;
            self.commit_review = false;
            self.push_review = false;
            self.cyber_reviews = false;
        }
        if disabled("DANI_DISABLE_COMMIT_REVIEW") {
            self.commit_review = false;
        }
        if disabled("DANI_DISABLE_PUSH_REVIEW") {
            self.push_review = false;
        }
        if disabled("DANI_DISABLE_CYBER_REVIEWS") {
            self.cyber_reviews = false;
        }
        if disabled("DANI_DISABLE_CYBER_WORKERS") {
            self.cyber_workers = false;
        }
        if let Some(value) = get("DANI_CYBER_DUAL_RUN").as_deref().and_then(parse_switch) {
            self.cyber_dual_run = value;
        }
        if let Some(value) = get("DANI_CYBER_SECOND_LOOK").as_deref().and_then(parse_switch) {
            self.cyber_second_look = value;
        }
        if let Some(value) = get("DANI_DETERMINISTIC_ONLY").as_deref().and_then(parse_switch) {
            self.deterministic_only = value;
        }
        if let Some(value) = get("DANI_MAX_REVIEWS_PER_HOUR").as_deref().and_then(parse_cap) {
            self.max_reviews_per_hour = value;
        }
        if let Some(value) = get("DANI_FALLBACK_MODEL") {
            self.fallback = parse_fallback(&value);
        }
    }

    /// The existing T15 global kill switch stops every layer.
    pub fn apply_kill_switch(&mut self, state_root: &Path) {
        if crate::governor::global_stop_active(state_root) {
            self.pattern_rules = false;
            self.llm_diff_review = false;
            self.commit_review = false;
            self.push_review = false;
            self.cyber_reviews = false;
            self.cyber_workers = false;
        }
    }

    pub fn any_llm_layer(&self) -> bool {
        self.llm_diff_review
            || self.commit_review
            || self.push_review
            || self.cyber_reviews
            || self.cyber_workers
    }

    /// Whether the layer's own switch is on. `deterministic_only` disables
    /// every LLM-dependent layer (diff/commit/push review, cyber reviews and
    /// cyber workers) while keeping deterministic pattern rules on.
    pub fn layer_enabled(&self, layer: &str) -> bool {
        match layer {
            LAYER_PATTERN_RULES => self.pattern_rules,
            LAYER_DIFF_REVIEW => self.llm_diff_review && !self.deterministic_only,
            LAYER_COMMIT_REVIEW => self.commit_review && !self.deterministic_only,
            LAYER_PUSH_REVIEW => self.push_review && !self.deterministic_only,
            LAYER_CYBER_REVIEWS => self.cyber_reviews && !self.deterministic_only,
            LAYER_CYBER_WORKERS => self.cyber_workers && !self.deterministic_only,
            _ => true,
        }
    }

    /// Deterministic T19 secret feedback on edits, commits and pushes. It
    /// stays on in deterministic-only mode unless its own switch is off.
    pub fn secret_feedback_enabled(&self, push: bool) -> bool {
        if push {
            self.push_review
        } else {
            self.commit_review
        }
    }

    /// Whether deterministic-only mode applies: no model credentials, LLM
    /// layers all disabled, or the explicit switch.
    pub fn deterministic_only_with(&self, ready: impl Fn(ProviderId) -> bool) -> bool {
        self.deterministic_only
            || !self.any_llm_layer()
            || !ProviderId::ALL.into_iter().any(ready)
    }

    /// Why deterministic-only mode applies, if it does.
    pub fn deterministic_reason(&self) -> Option<&'static str> {
        self.deterministic_reason_with(|provider| crate::auth::status(provider).is_ready())
    }

    pub fn deterministic_reason_with(
        &self,
        ready: impl Fn(ProviderId) -> bool,
    ) -> Option<&'static str> {
        if !self.deterministic_only_with(&ready) {
            return None;
        }
        if self.deterministic_only {
            Some("LLM layers are switched off")
        } else if !self.any_llm_layer() {
            Some("every LLM layer is switched off")
        } else if !ProviderId::ALL.into_iter().any(ready) {
            Some("no model credentials are configured")
        } else {
            None
        }
    }

    /// Whether `layer` is enabled and still under its hourly review cap.
    /// Only review layers consume the cap (counting reviews, not tokens or
    /// cost); non-review switches just return their own state.
    pub fn allow_review(&self, caps: &mut ReviewCaps, layer: &str, now_secs: u64) -> bool {
        if !self.layer_enabled(layer) {
            return false;
        }
        match layer {
            LAYER_DIFF_REVIEW | LAYER_COMMIT_REVIEW | LAYER_PUSH_REVIEW | LAYER_CYBER_REVIEWS => {
                caps.allow(layer, self.max_reviews_per_hour, now_secs)
            }
            _ => true,
        }
    }
}

/// Rolling-hour review counter for one session. Counts reviews, not tokens or
/// cost. Kept in memory: no file, no network, no external telemetry.
#[derive(Debug, Clone, Default)]
pub struct ReviewCaps {
    seen: BTreeMap<String, Vec<u64>>,
}

impl ReviewCaps {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now_secs: u64) {
        let floor = now_secs.saturating_sub(REVIEW_WINDOW_SECS);
        for stamps in self.seen.values_mut() {
            stamps.retain(|at| *at > floor && *at <= now_secs);
        }
        self.seen.retain(|_, stamps| !stamps.is_empty());
    }

    /// Reviews of `layer` counted in the rolling hour ending at `now_secs`.
    #[allow(dead_code)]
    pub fn count(&mut self, layer: &str, now_secs: u64) -> usize {
        self.prune(now_secs);
        self.seen.get(layer).map_or(0, Vec::len)
    }

    /// Records a review of `layer` if it is under `limit`; returns whether it
    /// may run. `limit <= 0` disables the layer without counting.
    pub fn allow(&mut self, layer: &str, limit: i64, now_secs: u64) -> bool {
        if limit <= 0 {
            return false;
        }
        self.prune(now_secs);
        let stamps = self.seen.entry(layer.to_string()).or_default();
        if stamps.len() >= limit as usize {
            return false;
        }
        stamps.push(now_secs);
        true
    }
}

fn parse_switch(value: &str) -> Option<bool> {
    match value.trim() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Parses a per-hour cap; non-numeric values are ignored (None), and `<= 0`
/// is kept so it disables the layer.
pub fn parse_cap(value: &str) -> Option<i64> {
    value.trim().parse::<i64>().ok()
}

/// Parses `fallback_model`: `<provider>/<id>` (or a unique id), `none`/`off`
/// to disable fallback, anything else keeps the built-in chain.
pub fn parse_fallback(value: &str) -> FallbackChoice {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return FallbackChoice::BuiltIn;
    }
    if ["none", "off", "disabled", "false"].contains(&trimmed.to_ascii_lowercase().as_str()) {
        return FallbackChoice::Disabled;
    }
    let model = TaskSettings::parse_model(trimmed).or_else(|| {
        catalog::resolve(trimmed, ProviderId::OpencodeGo)
            .ok()
    });
    match model {
        // Claude is explicitly never a fallback model.
        Some(model) if model.provider != ProviderId::Claude => FallbackChoice::Model(model),
        _ => FallbackChoice::BuiltIn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_env_switches_are_independent() {
        let mut config = Config::default();
        config.layers.pattern_rules = Some(false);
        config.layers.cyber_workers = Some(false);
        config.layers.max_reviews_per_hour = Some(7);
        config.layers.fallback_model = Some("opencode-go/glm-5.3".into());
        let layers = Layers::from_config(&config);
        assert!(!layers.pattern_rules);
        assert!(layers.llm_diff_review);
        assert!(layers.commit_review);
        assert!(layers.push_review);
        assert!(layers.cyber_reviews);
        assert!(!layers.cyber_workers);
        assert_eq!(layers.max_reviews_per_hour, 7);
        assert_eq!(
            layers.fallback,
            FallbackChoice::Model(catalog::find_model(ProviderId::OpencodeGo, "glm-5.3").unwrap())
        );

        let mut union = Layers::default();
        assert!(!union.cyber_dual_run && !union.cyber_second_look, "off by default");
        union.apply_env_with(|key| key.starts_with("DANI_CYBER_").then(|| "1".into()));
        assert!(union.cyber_dual_run && union.cyber_second_look);

        let mut env = Layers::default();
        env.apply_env_with(|key| match key {
            "DANI_DISABLE_LLM_DIFF_REVIEW" => Some("1".into()),
            "DANI_DISABLE_COMMIT_REVIEW" => Some("1".into()),
            "DANI_DISABLE_PUSH_REVIEW" => Some("1".into()),
            "DANI_DISABLE_CYBER_REVIEWS" => Some("1".into()),
            "DANI_DETERMINISTIC_ONLY" => Some("1".into()),
            "DANI_MAX_REVIEWS_PER_HOUR" => Some("not-a-number".into()),
            "DANI_FALLBACK_MODEL" => Some("none".into()),
            _ => None,
        });
        assert!(env.pattern_rules);
        assert!(!env.llm_diff_review);
        assert!(!env.commit_review);
        assert!(!env.push_review);
        assert!(!env.cyber_reviews);
        assert!(env.cyber_workers);
        assert!(env.deterministic_only);
        // A non-numeric cap is ignored, keeping the default.
        assert_eq!(env.max_reviews_per_hour, DEFAULT_MAX_REVIEWS_PER_HOUR);
        assert_eq!(env.fallback, FallbackChoice::Disabled);
    }

    #[test]
    fn deterministic_only_covers_no_credentials_and_disabled_layers() {
        let mut layers = Layers::default();
        assert!(!layers.deterministic_only_with(|_| true));
        assert!(layers.deterministic_only_with(|_| false));
        assert_eq!(layers.deterministic_reason_with(|_| false), Some("no model credentials are configured"));

        let mut config = Config::default();
        config.layers.cyber_workers = Some(false);
        config.layers.llm_diff_review = Some(false);
        config.layers.commit_review = Some(false);
        config.layers.push_review = Some(false);
        config.layers.cyber_reviews = Some(false);
        let off = Layers::from_config(&config);
        assert!(off.deterministic_only_with(|_| true));
        assert!(off.deterministic_reason_with(|_| true).is_some());

        layers.pattern_rules = false;
        // Deterministic pattern rules can be off independently.
        assert!(!layers.layer_enabled(LAYER_PATTERN_RULES));

        // The explicit switch skips every LLM layer even when its switch is on
        // and credentials exist, keeping deterministic pattern rules and T19
        // secret feedback.
        let mut only = Layers::default();
        only.deterministic_only = true;
        for layer in [
            LAYER_DIFF_REVIEW,
            LAYER_COMMIT_REVIEW,
            LAYER_PUSH_REVIEW,
            LAYER_CYBER_REVIEWS,
            LAYER_CYBER_WORKERS,
        ] {
            assert!(!only.layer_enabled(layer), "{layer}");
        }
        assert!(only.layer_enabled(LAYER_PATTERN_RULES));
        assert!(only.secret_feedback_enabled(false));
        assert!(only.secret_feedback_enabled(true));
        only.commit_review = false;
        assert!(!only.secret_feedback_enabled(false));
        only.push_review = false;
        assert!(!only.secret_feedback_enabled(true));
    }

    #[test]
    fn global_kill_switch_disables_every_layer() {
        let dir = std::env::temp_dir().join(format!(
            "dani-layers-kill-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let layers = Layers::load_with(Path::new("."), &Config::default(), &dir);
        assert!(layers.pattern_rules && layers.llm_diff_review);
        crate::governor::set_global_stop(&dir).unwrap();
        let stopped = Layers::load_with(Path::new("."), &Config::default(), &dir);
        assert!(!stopped.pattern_rules);
        assert!(!stopped.llm_diff_review);
        assert!(!stopped.commit_review);
        assert!(!stopped.push_review);
        assert!(!stopped.cyber_reviews);
        assert!(!stopped.cyber_workers);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn review_caps_count_reviews_over_a_rolling_hour_and_ignore_invalid_values() {
        let mut caps = ReviewCaps::new();
        let now = 1_700_000_000u64;
        assert!(caps.allow(LAYER_COMMIT_REVIEW, 2, now));
        assert!(caps.allow(LAYER_COMMIT_REVIEW, 2, now + 10));
        // Third review in the same hour is refused without affecting other layers.
        assert!(!caps.allow(LAYER_COMMIT_REVIEW, 2, now + 20));
        assert_eq!(caps.count(LAYER_COMMIT_REVIEW, now + 20), 2);
        assert!(caps.allow(LAYER_PUSH_REVIEW, 2, now + 20));
        // Once the oldest review leaves the window, a new one is allowed.
        assert!(caps.allow(LAYER_COMMIT_REVIEW, 2, now + REVIEW_WINDOW_SECS + 1));
        // `<= 0` disables the layer and records nothing.
        assert!(!caps.allow(LAYER_DIFF_REVIEW, 0, now));
        assert!(!caps.allow(LAYER_DIFF_REVIEW, -5, now));
        assert_eq!(caps.count(LAYER_DIFF_REVIEW, now), 0);
        // Non-numeric cap values are ignored (default applies).
        assert_eq!(parse_cap("abc"), None);
        assert_eq!(parse_cap(" 12 "), Some(12));
        assert_eq!(parse_cap("0"), Some(0));
    }

    #[test]
    fn layer_allow_honors_switch_and_cap() {
        let mut caps = ReviewCaps::new();
        let now = 1000u64;
        let mut layers = Layers::default();
        layers.max_reviews_per_hour = 1;
        assert!(layers.allow_review(&mut caps, LAYER_DIFF_REVIEW, now));
        assert!(!layers.allow_review(&mut caps, LAYER_DIFF_REVIEW, now + 1));
        layers.llm_diff_review = false;
        assert!(!layers.allow_review(&mut caps, LAYER_DIFF_REVIEW, now + REVIEW_WINDOW_SECS + 2));
        layers.max_reviews_per_hour = 0;
        assert!(!layers.allow_review(&mut caps, LAYER_PUSH_REVIEW, now));
        // Pattern rules and cyber workers are switches, not review caps.
        assert!(layers.allow_review(&mut caps, LAYER_PATTERN_RULES, now));
        assert!(layers.allow_review(&mut caps, LAYER_CYBER_WORKERS, now));
        layers.cyber_workers = false;
        assert!(!layers.allow_review(&mut caps, LAYER_CYBER_WORKERS, now));
    }

    #[test]
    fn fallback_choice_is_validated_and_claude_is_never_a_fallback() {
        assert_eq!(parse_fallback("nope"), FallbackChoice::BuiltIn);
        assert_eq!(parse_fallback("none"), FallbackChoice::Disabled);
        assert_eq!(parse_fallback("off"), FallbackChoice::Disabled);
        assert_eq!(
            parse_fallback("antigravity/gemini-helium"),
            FallbackChoice::Model(
                catalog::find_model(ProviderId::Antigravity, "gemini-helium").unwrap()
            )
        );
        // Claude is explicitly never used as a fallback model.
        assert_eq!(parse_fallback("claude/claude-sonnet-5-6"), FallbackChoice::BuiltIn);
    }
}
