use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::catalog::ProviderId;
use crate::config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStatus {
    Ready,
    Missing,
}

impl AuthStatus {
    pub fn label(self) -> &'static str {
        match self {
            AuthStatus::Ready => "ready",
            AuthStatus::Missing => "missing auth",
        }
    }

    pub fn is_ready(self) -> bool {
        matches!(self, AuthStatus::Ready)
    }
}

pub fn status(provider: ProviderId) -> AuthStatus {
    match provider {
        ProviderId::OpencodeGo => opencode_go_status(),
        ProviderId::Claude => claude_status(),
        ProviderId::Antigravity => antigravity_status(),
    }
}

/// Why a provider cannot be used because its credentials are absent or broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthError {
    pub provider: ProviderId,
    pub message: String,
}

impl AuthError {
    pub fn new(provider: ProviderId) -> Self {
        let message = match provider {
            ProviderId::OpencodeGo => {
                "OpenCode Go API key not found in ~/.local/share/opencode/auth.json"
            }
            ProviderId::Claude => "Claude OAuth token not found in ~/.claude/.credentials.json",
            ProviderId::Antigravity => "Antigravity credentials not found",
        };
        Self { provider, message: message.to_string() }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Checks that the provider has usable credentials.
pub fn check(provider: ProviderId) -> Result<(), AuthError> {
    if status(provider).is_ready() {
        Ok(())
    } else {
        Err(AuthError::new(provider))
    }
}

fn opencode_go_status() -> AuthStatus {
    let Some(auth) = data_home()
        .map(|home| home.join("opencode").join("auth.json"))
        .and_then(read_json)
    else {
        return AuthStatus::Missing;
    };

    let key = auth
        .get("opencode-go")
        .and_then(|entry| entry.get("key"))
        .and_then(Value::as_str);

    if key.is_some_and(|key| !key.is_empty()) {
        AuthStatus::Ready
    } else {
        AuthStatus::Missing
    }
}

/// The access token Claude Code saved after its subscription login.
pub fn claude_access_token() -> Option<String> {
    let credentials = home()
        .map(|home| home.join(".claude").join(".credentials.json"))
        .and_then(read_json)?;

    credentials
        .get("claudeAiOauth")
        .and_then(|entry| entry.get("accessToken"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|token| !token.is_empty())
}

/// Where the OpenRouter key in use comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Env,
    File,
}

/// The OpenRouter key: `OPENROUTER_API_KEY`, else the credentials file.
/// OpenRouter is not a chat provider; live transcripts will use this.
#[allow(dead_code)]
pub fn openrouter_key() -> Option<String> {
    let path = config::credentials_path();
    resolve_openrouter_key(openrouter_env_key(), path.as_deref()).map(|(key, _)| key)
}

pub fn openrouter_env_key() -> Option<String> {
    std::env::var("OPENROUTER_API_KEY").ok()
}

pub fn resolve_openrouter_key(
    env: Option<String>,
    path: Option<&Path>,
) -> Option<(String, KeySource)> {
    env.map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty())
        .map(|key| (key, KeySource::Env))
        .or_else(|| Some((config::load_openrouter_key(path?)?, KeySource::File)))
}

/// A key fit to show: its first 9 and last 4 characters, or only dots when
/// that would give away most of it.
pub fn mask_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() < 20 {
        return "••••••••".to_string();
    }
    let head: String = chars[..9].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

fn claude_status() -> AuthStatus {
    let Some(credentials) = home()
        .map(|home| home.join(".claude").join(".credentials.json"))
        .and_then(read_json)
    else {
        return AuthStatus::Missing;
    };

    let oauth = credentials.get("claudeAiOauth");
    let has_access = oauth
        .and_then(|entry| entry.get("accessToken"))
        .and_then(Value::as_str)
        .is_some_and(|token| !token.is_empty());
    let has_refresh = oauth
        .and_then(|entry| entry.get("refreshToken"))
        .and_then(Value::as_str)
        .is_some_and(|token| !token.is_empty());

    if has_access || has_refresh {
        AuthStatus::Ready
    } else {
        AuthStatus::Missing
    }
}

fn antigravity_status() -> AuthStatus {
    let accounts = config_home()
        .map(|home| home.join("opencode").join("antigravity-accounts.json"))
        .and_then(read_json);

    if let Some(accounts) = accounts {
        let has_account = accounts
            .get("accounts")
            .and_then(Value::as_array)
            .is_some_and(|accounts| {
                accounts.iter().any(|account| {
                    let enabled = account
                        .get("enabled")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let has_refresh = account
                        .get("refreshToken")
                        .and_then(Value::as_str)
                        .is_some_and(|token| !token.is_empty());

                    enabled && has_refresh
                })
            });

        if has_account {
            return AuthStatus::Ready;
        }
    }

    // Older OpenCode setups only have the generic Google OAuth entry.
    let google = data_home()
        .map(|home| home.join("opencode").join("auth.json"))
        .and_then(read_json)
        .and_then(|auth| auth.get("google").cloned());

    let has_google_oauth = google.is_some_and(|entry| {
        entry
            .get("refresh")
            .and_then(Value::as_str)
            .is_some_and(|token| !token.is_empty())
            || entry
                .get("access")
                .and_then(Value::as_str)
                .is_some_and(|token| !token.is_empty())
    });

    if has_google_oauth {
        AuthStatus::Ready
    } else {
        AuthStatus::Missing
    }
}

pub fn opencode_go_key() -> Option<String> {
    data_home()
        .map(|home| home.join("opencode").join("auth.json"))
        .and_then(read_json)
        .and_then(|auth| {
            auth.get("opencode-go")
                .and_then(|entry| entry.get("key"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .filter(|key| !key.is_empty())
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn config_home() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home().map(|home| home.join(".config")))
}

fn data_home() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| home().map(|home| home.join(".local").join("share")))
}

fn read_json(path: PathBuf) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_beats_the_file_and_empty_values_are_unset() {
        let dir = std::env::temp_dir().join(format!("dani-auth-{}", std::process::id()));
        let path = dir.join("credentials.toml");
        config::save_openrouter_key(&path, "sk-or-v1-testfile").unwrap();
        let resolve = |env: &str| resolve_openrouter_key(Some(env.to_string()), Some(&path));

        assert_eq!(resolve(" sk-or-v1-testenv\n"), Some(("sk-or-v1-testenv".into(), KeySource::Env)));
        assert_eq!(resolve("  "), Some(("sk-or-v1-testfile".into(), KeySource::File)));
        config::save_openrouter_key(&path, "").unwrap();
        assert_eq!(resolve(""), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn masking_shows_only_the_ends_of_long_keys() {
        assert_eq!(mask_key("sk-or-v1-test0000000abcd"), "sk-or-v1-…abcd");
        assert_eq!(mask_key("sk-or-v1-test"), "••••••••");
        assert_eq!(mask_key(""), "••••••••");
    }
}
