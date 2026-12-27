//! The dani harness. The `dani` binary is the TUI and CLI; `dani-cyber` reuses
//! the scope, network gate, governor and ledger code from here.

pub mod accounting;
pub mod agents;
pub mod app;
pub mod approval;
pub mod auth;
pub mod baseline;
pub mod catalog;
pub mod claude_view;
pub mod compact;
pub mod config;
pub mod conversation;
pub mod egress;
pub mod engagement;
pub mod finding;
pub mod governor;
pub mod guidance;
pub mod guard;
pub mod guardrails;
pub mod herdr;
pub mod images;
pub mod input;
pub mod input_box;
pub mod layers;
pub mod llm;
pub mod loadtest;
pub mod logo;
pub mod markdown;
pub mod netguard;
pub mod process;
pub mod question;
pub mod question_view;
pub mod ratelimit;
pub mod report;
pub mod rules;
pub mod runlog;
pub mod runner;
pub mod sandbox;
pub mod scope;
pub mod secrets;
pub mod selection;
pub mod session_picker;
pub mod sessions;
pub mod shellparse;
pub mod sidebar;
pub mod skills;
pub mod suppression;
pub mod tasks;
pub mod theme;
pub mod toolchain;
pub mod tools;
pub mod triage;
pub mod ui;
pub mod untrusted;
pub mod usage;
pub mod validate;
pub mod viewer;
pub mod voice;
pub mod workspace;

/// Shortens the home directory prefix to `~` for display.
pub fn display_path(abs: &std::path::Path) -> String {
    if let Some(home) = std::env::var_os("HOME") {
        if let Ok(rest) = abs.strip_prefix(&home) {
            return if rest.as_os_str().is_empty() {
                "~/".to_string()
            } else {
                format!("~/{}", rest.display())
            };
        }
    }
    abs.display().to_string()
}
