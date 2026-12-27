//! The task runner's event log, `runner.log` in the session's state folder.
//! One line per event. It never holds prompts, messages, reports, tool
//! arguments, answers or task titles, and free text is redacted first.

use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const LOG_FILE: &str = "runner.log";
const MAX_BYTES: u64 = 1 << 20;
/// Longest value written for one field.
const MAX_VALUE: usize = 600;

/// Where events go; the default writes nothing.
#[derive(Debug, Clone, Default)]
pub struct RunLog {
    path: Option<PathBuf>,
    /// Only the runner rotates: two processes renaming would race.
    rotate: bool,
}

impl RunLog {
    /// The runner's log in `dir`, rotated when it grows past the limit.
    pub fn runner(dir: &Path) -> Self {
        Self { path: Some(dir.join(LOG_FILE)), rotate: true }
    }

    /// The same file for the TUI, which only appends.
    pub fn client(dir: &Path) -> Self {
        Self { path: Some(dir.join(LOG_FILE)), rotate: false }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Appends one line. A log that cannot be written is ignored.
    pub fn event(&self, name: &str, fields: &[(&str, &str)]) {
        let Some(path) = &self.path else { return };
        let now = jiff::ZonedDateTime::now();
        let mut line = format!(
            "{} pid={} {name}",
            now.strftime("%Y-%m-%d %H:%M:%S %:z"),
            std::process::id()
        );
        for (key, value) in fields {
            line.push(' ');
            line.push_str(key);
            line.push('=');
            push_value(&mut line, value);
        }
        line.push('\n');
        if self.rotate && fs::metadata(path).is_ok_and(|meta| meta.len() >= MAX_BYTES) {
            let _ = fs::rename(path, path.with_extension("log.1"));
        }
        let Ok(mut file) = OpenOptions::new().create(true).append(true).mode(0o600).open(path)
        else {
            return;
        };
        // A file from an older build may be readable by others.
        if file.metadata().is_ok_and(|meta| meta.permissions().mode() & 0o077 != 0) {
            let _ = file.set_permissions(Permissions::from_mode(0o600));
        }
        let _ = file.write_all(line.as_bytes());
    }
}

/// Redacted, on one line, and quoted when it holds spaces or quotes.
fn push_value(line: &mut String, value: &str) {
    let clean = crate::llm::safe_error(&crate::secrets::redact(value), MAX_VALUE);
    let plain = !clean.is_empty()
        && clean.chars().all(|c| !c.is_whitespace() && !matches!(c, '"' | '=' | '\\'));
    if plain {
        line.push_str(&clean);
        return;
    }
    line.push('"');
    for c in clean.chars() {
        if matches!(c, '"' | '\\') {
            line.push('\\');
        }
        line.push(c);
    }
    line.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dani-runlog-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn events_are_single_redacted_private_lines() {
        let dir = temp_dir("format");
        let path = dir.join(LOG_FILE);
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        let log = RunLog::runner(&dir);
        log.event("step_failed", &[("task", "3"), ("error", "bad \"key\"\nfake_event Bearer hunter2")]);
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains(" step_failed task=3 error=\"bad \\\"key\\\""), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        RunLog::default().event("ignored", &[]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_the_runner_rotates_a_full_log() {
        let dir = temp_dir("rotate");
        let path = dir.join(LOG_FILE);
        fs::write(&path, vec![b'x'; MAX_BYTES as usize]).unwrap();
        RunLog::client(&dir).event("one", &[]);
        assert!(!dir.join("runner.log.1").exists());
        RunLog::runner(&dir).event("two", &[]);
        assert!(fs::metadata(dir.join("runner.log.1")).unwrap().len() > MAX_BYTES);
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
