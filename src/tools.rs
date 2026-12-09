use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

const MAX_OUTPUT: usize = 20_000;

#[derive(Debug, Clone)]
pub enum ToolCall {
    Bash { command: String },
    ReadFile { path: String },
    WriteFile { path: String, content: String },
    EditFile {
        path: String,
        old_string: String,
        new_string: String,
        replace_all: bool,
    },
}

impl ToolCall {
    pub fn name(&self) -> &'static str {
        match self {
            ToolCall::Bash { .. } => "bash",
            ToolCall::ReadFile { .. } => "read_file",
            ToolCall::WriteFile { .. } => "write_file",
            ToolCall::EditFile { .. } => "edit_file",
        }
    }

    pub fn summary(&self) -> String {
        match self {
            ToolCall::Bash { command } => format!("bash: {command}"),
            ToolCall::ReadFile { path } => format!("read_file: {path}"),
            ToolCall::WriteFile { path, content } => {
                format!("write_file: {path} ({} bytes)", content.len())
            }
            ToolCall::EditFile {
                path,
                old_string,
                new_string,
                replace_all,
            } => {
                let scope = if *replace_all { "all" } else { "one" };
                format!(
                    "edit_file: {path} (replace {scope}: {:?} → {:?})",
                    brief(old_string),
                    brief(new_string)
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolDecision {
    Allow,
    Confirm,
    Block,
}

pub fn decision(mode: &str, call: &ToolCall) -> ToolDecision {
    let writes = matches!(
        call,
        ToolCall::Bash { .. } | ToolCall::WriteFile { .. } | ToolCall::EditFile { .. }
    );

    match mode {
        "plan" if writes => ToolDecision::Block,
        "manual" if writes => ToolDecision::Confirm,
        "acceptEdits" if matches!(call, ToolCall::Bash { .. }) => ToolDecision::Confirm,
        _ => ToolDecision::Allow,
    }
}

pub struct ParsedCall {
    pub call: ToolCall,
    pub text: String,
}

pub fn parse(text: &str) -> Option<ParsedCall> {
    const OPEN: &str = "<tool_call>";
    const CLOSE: &str = "</tool_call>";

    let start = text.find(OPEN)?;
    let inner_start = start + OPEN.len();
    let rel_end = text[inner_start..].find(CLOSE)?;
    let end = inner_start + rel_end;
    let block_end = end + CLOSE.len();

    let value: Value = serde_json::from_str(text[inner_start..end].trim()).ok()?;
    let name = value.get("name").and_then(Value::as_str)?;
    let args = value
        .get("arguments")
        .or_else(|| value.get("input"))
        .cloned()
        .unwrap_or(Value::Null);

    let call = match name {
        "bash" | "shell" => ToolCall::Bash {
            command: args.get("command").and_then(Value::as_str)?.to_string(),
        },
        "read_file" | "read" => ToolCall::ReadFile {
            path: args.get("path").and_then(Value::as_str)?.to_string(),
        },
        "write_file" | "write" => ToolCall::WriteFile {
            path: args.get("path").and_then(Value::as_str)?.to_string(),
            content: args
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        },
        "edit_file" | "edit" => ToolCall::EditFile {
            path: args.get("path").and_then(Value::as_str)?.to_string(),
            old_string: args
                .get("old_string")
                .or_else(|| args.get("old"))
                .and_then(Value::as_str)?
                .to_string(),
            new_string: args
                .get("new_string")
                .or_else(|| args.get("new"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            replace_all: args
                .get("replace_all")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        },
        _ => return None,
    };

    let mut text = text.to_string();
    text.replace_range(start..block_end, "");

    Some(ParsedCall {
        call,
        text: text.trim_end().to_string(),
    })
}

pub fn execute(call: &ToolCall) -> String {
    match call {
        ToolCall::Bash { command } => run_bash(command),
        ToolCall::ReadFile { path } => run_read(path),
        ToolCall::WriteFile { path, content } => run_write(path, content),
        ToolCall::EditFile {
            path,
            old_string,
            new_string,
            replace_all,
        } => run_edit(path, old_string, new_string, *replace_all),
    }
}

fn run_bash(command: &str) -> String {
    let output = Command::new("timeout")
        .arg("120")
        .arg("sh")
        .arg("-c")
        .arg(command)
        .output();

    let output = match output {
        Ok(output) => output,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match Command::new("sh").arg("-c").arg(command).output() {
                Ok(output) => output,
                Err(err) => return format!("Failed to run command: {err}"),
            }
        }
        Err(err) => return format!("Failed to run command: {err}"),
    };

    let mut text = String::new();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stdout.is_empty() {
        text.push_str(&stdout);
    }
    if !stderr.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&stderr);
    }
    if text.trim().is_empty() {
        text = "(no output)".to_string();
    }
    let code = output
        .status
        .code()
        .map(|code| code.to_string())
        .unwrap_or_else(|| "signal".to_string());
    truncate(format!("exit {code}\n{text}"))
}

fn run_read(path: &str) -> String {
    match fs::read_to_string(path) {
        Ok(text) => truncate(text),
        Err(err) => format!("Error reading {path}: {err}"),
    }
}

fn run_write(path: &str, content: &str) -> String {
    if let Some(parent) = Path::new(path).parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }

    match fs::write(path, content) {
        Ok(()) => format!("Wrote {} bytes to {path}", content.len()),
        Err(err) => format!("Error writing {path}: {err}"),
    }
}

fn run_edit(path: &str, old_string: &str, new_string: &str, replace_all: bool) -> String {
    if old_string.is_empty() {
        return "Error: old_string must not be empty.".to_string();
    }

    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) => return format!("Error reading {path}: {err}"),
    };

    let matches = content.matches(old_string).count();
    if matches == 0 {
        return format!("Error: old_string not found in {path}.");
    }
    if matches > 1 && !replace_all {
        return format!(
            "Error: old_string matches {matches} times in {path}; pass replace_all to replace every occurrence."
        );
    }

    let updated = if replace_all {
        content.replace(old_string, new_string)
    } else {
        content.replacen(old_string, new_string, 1)
    };

    match fs::write(path, &updated) {
        Ok(()) => {
            let replaced = if replace_all { matches } else { 1 };
            format!("Replaced {replaced} occurrence(s) in {path}.")
        }
        Err(err) => format!("Error writing {path}: {err}"),
    }
}

fn truncate(mut text: String) -> String {
    if text.len() > MAX_OUTPUT {
        text.truncate(MAX_OUTPUT);
        text.push_str("\n… (output truncated)");
    }
    text
}

fn brief(text: &str) -> String {
    let line = text.lines().next().unwrap_or("");
    let mut trimmed: String = line.chars().take(60).collect();
    if line.chars().count() > 60 {
        trimmed.push('…');
    }
    trimmed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bash_call_and_strips_block() {
        let text = "Working on it.\n<tool_call>\n{\"name\":\"bash\",\"arguments\":{\"command\":\"ls -la\"}}\n</tool_call>";
        let parsed = parse(text).expect("parses");
        assert_eq!(parsed.text, "Working on it.");
        match parsed.call {
            ToolCall::Bash { command } => assert_eq!(command, "ls -la"),
            _ => panic!("expected bash"),
        }
    }

    #[test]
    fn plan_mode_blocks_writes_but_allows_reads() {
        let bash = ToolCall::Bash {
            command: "rm -rf /tmp/x".into(),
        };
        let read = ToolCall::ReadFile {
            path: "/tmp/x".into(),
        };
        assert_eq!(decision("plan", &bash), ToolDecision::Block);
        assert_eq!(decision("plan", &read), ToolDecision::Allow);
    }

    #[test]
    fn manual_confirms_writes_accept_edits_auto_approves_writes() {
        let write = ToolCall::WriteFile {
            path: "/tmp/x".into(),
            content: "hi".into(),
        };
        assert_eq!(decision("manual", &write), ToolDecision::Confirm);
        assert_eq!(decision("acceptEdits", &write), ToolDecision::Allow);
        assert_eq!(decision("auto", &write), ToolDecision::Allow);
    }

    #[test]
    fn parses_edit_call() {
        let text = "<tool_call>\n{\"name\":\"edit_file\",\"arguments\":{\"path\":\"/tmp/x\",\"old_string\":\"a\",\"new_string\":\"b\"}}\n</tool_call>";
        let parsed = parse(text).expect("parses");
        match parsed.call {
            ToolCall::EditFile {
                path,
                old_string,
                new_string,
                replace_all,
            } => {
                assert_eq!(path, "/tmp/x");
                assert_eq!(old_string, "a");
                assert_eq!(new_string, "b");
                assert!(!replace_all);
            }
            _ => panic!("expected edit_file"),
        }
    }

    #[test]
    fn edit_requires_unique_match_unless_replace_all() {
        let dir = std::env::temp_dir().join(format!("dani-edit-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("sample.txt");
        fs::write(&path, "red red blue").unwrap();
        let path_str = path.to_string_lossy().to_string();

        let non_unique = run_edit(&path_str, "red", "green", false);
        assert!(non_unique.contains("matches 2 times"));

        let replaced = run_edit(&path_str, "red", "green", true);
        assert!(replaced.contains("Replaced 2"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "green green blue");

        let _ = fs::remove_dir_all(&dir);
    }
}
