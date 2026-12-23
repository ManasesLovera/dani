use std::path::PathBuf;

use serde_json::Value;

use crate::catalog::ProviderId;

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
