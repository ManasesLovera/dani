//! Refuses shell commands that would signal or kill dani itself: the TUI, the
//! detached task supervisor, or their ancestors and sessions.
//!
//! The check reads the command text directly rather than trying to run it: it
//! splits compound commands and substitutions, descends into `sh -c`, resolves
//! the PID-looking forms (`$PPID`, `$$`, substitutions), and matches process
//! names against the live dani processes. It is deliberately conservative so
//! that common forms are caught even inside pipelines and quoted scripts.

use std::fs;

/// Shown to the user and to the model when a command is refused.
pub const REFUSED: &str =
    "Refused: dani does not allow commands that signal, kill or terminate dani, its task \
     supervisor, or their ancestors or session.";

struct Protected {
    pids: Vec<u32>,
    names: Vec<String>,
    cmdlines: Vec<String>,
    pgid: u32,
    sid: u32,
}

pub fn check(command: &str) -> Result<(), String> {
    // Scanned on every check: a supervisor may have been started or restarted
    // since the last guarded command.
    let protected = scan_protected();
    let mut problem = None;
    analyze(command, &protected, 0, &mut problem);
    match problem {
        Some(reason) => Err(format!("{REFUSED} ({reason})")),
        None => Ok(()),
    }
}

fn scan_protected() -> Protected {
    let self_pid = std::process::id();
    let mut pids = vec![self_pid];
    // The parent chain: dani was started by a shell and may itself be a child
    // of a terminal or the test harness.
    let mut current = self_pid;
    for _ in 0..64 {
        let Some(parent) = ppid(current) else { break };
        if parent <= 1 || pids.contains(&parent) {
            break;
        }
        pids.push(parent);
        current = parent;
    }
    let pgid = fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|stat| stat.rsplit_once(')').map(|(_, rest)| rest.to_string()))
        .and_then(|rest| rest.split_whitespace().nth(2).and_then(|value| value.parse().ok()))
        .unwrap_or(self_pid);
    let sid = unsafe { libc::getsid(0) };
    let sid = if sid > 0 { sid as u32 } else { self_pid };

    let mut names = vec!["dani".to_string()];
    let mut cmdlines = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(text) = name.to_str() else { continue };
            let Ok(pid) = text.parse::<u32>() else { continue };
            let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
                .unwrap_or_default()
                .split(|byte| *byte == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).to_string())
                .collect::<Vec<_>>()
                .join(" ");
            let is_dani = comm == "dani"
                || comm.starts_with("dani-")
                || cmdline.contains("--task-runner")
                || cmdline.split_whitespace().next().is_some_and(|exe| {
                    std::path::Path::new(exe)
                        .file_name()
                        .is_some_and(|name| name == "dani")
                });
            if is_dani {
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
                if !names.contains(&comm) {
                    names.push(comm.clone());
                }
                if !cmdline.is_empty() && !cmdlines.contains(&cmdline) {
                    cmdlines.push(cmdline);
                }
            }
        }
    }
    if let Ok(comm) = fs::read_to_string("/proc/self/comm") {
        let comm = comm.trim().to_string();
        if !comm.is_empty() && !names.contains(&comm) {
            names.push(comm);
        }
    }
    if let Ok(cmdline) = fs::read("/proc/self/cmdline") {
        let cmdline = cmdline
            .split(|byte| *byte == 0)
            .filter(|part| !part.is_empty())
            .map(|part| String::from_utf8_lossy(part).to_string())
            .collect::<Vec<_>>()
            .join(" ");
        if !cmdline.is_empty() && !cmdlines.contains(&cmdline) {
            cmdlines.push(cmdline);
        }
    }
    Protected { pids, names, cmdlines, pgid, sid }
}

fn ppid(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// Walks the command and its nested commands, setting `problem` on the first
/// dangerous piece.
fn analyze(command: &str, protected: &Protected, depth: usize, problem: &mut Option<String>) {
    if problem.is_some() || depth > 8 {
        return;
    }
    let segments = split_segments(command);
    for (index, segment) in segments.iter().enumerate() {
        if problem.is_some() {
            return;
        }
        let words = strip_redirections(tokenize(segment));
        if words.is_empty() {
            continue;
        }
        // Check command substitutions in every word, both for dangerous
        // commands inside them and for what they produce.
        for word in &words {
            for inner in substitutions(word) {
                analyze(&inner, protected, depth + 1, problem);
                if problem.is_some() {
                    return;
                }
            }
        }
        let mut at = 0;
        while at < words.len() && is_assignment(&words[at]) {
            at += 1;
        }
        if at >= words.len() {
            continue;
        }
        let (command_word, args) = unwrap_words(&words[at..]);
        let base = std::path::Path::new(&command_word)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&command_word)
            .to_string();
        match base.as_str() {
            "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "mksh" => {
                if let Some(script) = shell_script(&args) {
                    analyze(&script, protected, depth + 1, problem);
                } else if index > 0 {
                    // `echo 'kill ...' | sh` style pipelines.
                    let previous = strip_redirections(tokenize(&segments[index - 1]));
                    let (previous_command, previous_args) = unwrap_words(&previous);
                    let previous_base = std::path::Path::new(&previous_command)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or(&previous_command);
                    if matches!(previous_base, "echo" | "printf") {
                        analyze(&previous_args.join(" "), protected, depth + 1, problem);
                    }
                }
            }
            "kill" => {
                check_kill(&args, protected, problem);
            }
            "pkill" | "killall" | "killall5" => {
                check_pkill(&base, &args, protected, problem);
            }
            "eval" => {
                analyze(&args.join(" "), protected, depth + 1, problem);
            }
            "xargs" => {
                let (inner_command, inner_args) = unwrap_words(&args);
                let inner_base = std::path::Path::new(&inner_command)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or(&inner_command)
                    .to_string();
                if matches!(inner_base.as_str(), "kill" | "pkill" | "killall" | "killall5") {
                    let earlier = segments[..index].join(" ");
                    if earlier.contains("dani")
                        || earlier.contains("pgrep")
                        || earlier.contains("pidof")
                        || earlier.contains("ps ")
                        || earlier.contains("ppid")
                        || protected
                            .pids
                            .iter()
                            .any(|pid| earlier.split_whitespace().any(|word| word == pid.to_string()))
                    {
                        *problem = Some("xargs would kill dani processes".to_string());
                    } else if inner_base == "kill" {
                        check_kill(&inner_args, protected, problem);
                    }
                } else if !inner_base.is_empty() {
                    analyze(&format!("{inner_base} {}", inner_args.join(" ")), protected, depth + 1, problem);
                }
            }
            _ => {}
        }
    }
}

fn is_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        && !name.starts_with(|ch: char| ch.is_ascii_digit())
}

/// Whether a word starts a redirection such as `2>/dev/null`, `> /dev/null`
/// or `&>>log`. Returns `Some(true)` when its target is attached to the word
/// and `Some(false)` when the next word is the target.
fn redirection_attached(word: &str) -> Option<bool> {
    let bytes = word.as_bytes();
    let mut index = 0;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index < bytes.len() && bytes[index] == b'&' {
        index += 1;
    }
    if index >= bytes.len() || !matches!(bytes[index], b'<' | b'>') {
        return None;
    }
    let operator = bytes[index];
    index += 1;
    if index < bytes.len() && bytes[index] == operator {
        index += 1;
    }
    if index < bytes.len() && matches!(bytes[index], b'&' | b'|') {
        index += 1;
        while index < bytes.len() && (bytes[index].is_ascii_digit() || bytes[index] == b'-') {
            index += 1;
        }
        return Some(true);
    }
    Some(index < bytes.len())
}

/// Skips wrappers such as `sudo`, `env`, `command`, `exec` and `busybox`.
/// Removes redirection tokens and their separate target words from a simple
/// command, leaving just the command, options and operands.
fn strip_redirections(words: Vec<String>) -> Vec<String> {
    let mut kept = Vec::with_capacity(words.len());
    let mut index = 0;
    while index < words.len() {
        match redirection_attached(&words[index]) {
            Some(true) => index += 1,
            Some(false) => index += 2,
            None => {
                kept.push(words[index].clone());
                index += 1;
            }
        }
    }
    kept
}

fn unwrap_words(words: &[String]) -> (String, Vec<String>) {
    let mut index = 0usize;
    loop {
        // Leading assignments and redirections are not the command word.
        loop {
            while index < words.len() && is_assignment(&words[index]) {
                index += 1;
            }
            match words.get(index).and_then(|word| redirection_attached(word)) {
                Some(attached) => {
                    index += if attached { 1 } else { 2 };
                }
                None => break,
            }
        }
        let Some(word) = words.get(index) else {
            return (String::new(), Vec::new());
        };
        let base = std::path::Path::new(word)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(word);
        match base {
            "{" | "}" | "!" | "if" | "then" | "else" | "elif" | "fi" | "do" | "done"
            | "while" | "until" | "coproc" => {
                index += 1;
            }
            "sudo" | "doas" | "env" | "command" | "builtin" | "exec" | "nohup" | "setsid"
            | "time" | "busybox" | "toybox" => {
                index += 1;
                while index < words.len() && words[index].starts_with('-') {
                    let flag = words[index].clone();
                    index += 1;
                    if matches!(flag.as_str(), "-u" | "-g" | "-p" | "-C" | "-h" | "-U" | "--user" | "--group")
                        && index < words.len()
                    {
                        index += 1;
                    }
                }
            }
            "nice" => {
                index += 1;
                while index < words.len() && words[index].starts_with('-') {
                    let flag = words[index].clone();
                    index += 1;
                    if flag == "-n" && index < words.len() {
                        index += 1;
                    }
                }
            }
            "timeout" => {
                index += 1;
                while index < words.len() && words[index].starts_with('-') {
                    let flag = words[index].clone();
                    index += 1;
                    if matches!(flag.as_str(), "-k" | "-s" | "--kill-after" | "--signal")
                        && index < words.len()
                    {
                        index += 1;
                    }
                }
                // Duration.
                if index < words.len() {
                    index += 1;
                }
            }
            _ => return (word.clone(), words[index + 1..].to_vec()),
        }
    }
}

fn shell_script(args: &[String]) -> Option<String> {
    let mut saw_c = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            index += 1;
            break;
        }
        if arg == "-" {
            break;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            if matches!(arg.as_str(), "-o" | "+o" | "--rcfile" | "--init-file") {
                index += 2;
                continue;
            }
            if !arg.starts_with("--") && arg[1..].contains('c') {
                saw_c = true;
            }
            index += 1;
            continue;
        }
        if arg.starts_with('+') && arg.len() > 1 {
            index += 1;
            continue;
        }
        // First non-option operand is the script when -c was given.
        return if saw_c { Some(arg.clone()) } else { None };
    }
    if saw_c {
        args.get(index).cloned()
    } else {
        None
    }
}

/// Signal specification: None means default TERM.
struct SignalSpec {
    signal: Option<i32>,
    next: usize,
}

fn parse_signal(args: &[String]) -> SignalSpec {
    let index = 0usize;
    if index < args.len() && args[index] == "--" {
        return SignalSpec { signal: None, next: index + 1 };
    }
    if index >= args.len() {
        return SignalSpec { signal: None, next: index };
    }
    let arg = &args[index];
    let signal = if arg == "-s" || arg == "-n" || arg == "--signal" {
        let signal = args.get(index + 1).and_then(|value| parse_signal_name(value));
        return SignalSpec { signal, next: index + 2 };
    } else if let Some(rest) = arg.strip_prefix("--signal=") {
        parse_signal_name(rest)
    } else if let Some(rest) = arg.strip_prefix("-s")
        && !rest.is_empty()
    {
        parse_signal_name(rest)
    } else if let Some(rest) = arg.strip_prefix("-n")
        && !rest.is_empty()
    {
        parse_signal_name(rest)
    } else if let Some(rest) = arg.strip_prefix('-')
        && !rest.is_empty()
        && parse_signal_name(rest).is_some()
    {
        parse_signal_name(rest)
    } else {
        None
    };
    if signal.is_some() {
        SignalSpec { signal, next: index + 1 }
    } else {
        SignalSpec { signal: None, next: index }
    }
}

fn parse_signal_name(value: &str) -> Option<i32> {
    let upper = value.trim().to_ascii_uppercase();
    let upper = upper.strip_prefix("SIG").unwrap_or(&upper);
    match upper {
        "0" => Some(0),
        "1" | "HUP" => Some(1),
        "2" | "INT" => Some(2),
        "3" | "QUIT" => Some(3),
        "9" | "KILL" => Some(9),
        "15" | "TERM" => Some(15),
        "18" | "CONT" => Some(18),
        "19" | "STOP" => Some(19),
        _ => upper.parse().ok(),
    }
}

fn check_kill(args: &[String], protected: &Protected, problem: &mut Option<String>) {
    let spec = parse_signal(args);
    if spec.signal == Some(0) {
        // Signal 0 only probes whether the process exists.
        return;
    }
    let mut index = spec.next;
    if index < args.len() && args[index] == "--" {
        index += 1;
    }
    for target in &args[index..] {
        if is_dangerous_target(target, protected) {
            *problem = Some(format!("kill would target dani ({target})"));
            return;
        }
    }
}

fn is_dangerous_target(target: &str, protected: &Protected) -> bool {
    let target = target.trim();
    if target.is_empty() {
        return false;
    }
    if target == "0" || target == "-1" {
        return true;
    }
    if let Some(rest) = target.strip_prefix('-')
        && rest.chars().all(|ch| ch.is_ascii_digit())
    {
        // Negative targets are process groups or every process.
        return true;
    }
    if target.contains("$PPID") || target.contains("${PPID}") {
        return true;
    }
    if target.contains("$$") || target.contains("${$}") {
        // The shell itself and anything derived from it (ppid, etc.).
        return true;
    }
    if target.contains("dani") && !target.starts_with("$(") && !target.starts_with('`') {
        return true;
    }
    let subs = substitutions(target);
    if !subs.is_empty() {
        for inner in &subs {
            if substitution_is_dangerous(inner, protected) {
                return true;
            }
        }
        // `kill $(cat file)` with nothing dani-related is left alone.
        return false;
    }
    if target.contains("$`") {
        return true;
    }
    // Bare numeric PID.
    let cleaned = target.trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-');
    if let Ok(pid) = cleaned.parse::<i64>() {
        if pid <= 0 {
            return true;
        }
        return protected.pids.contains(&(pid as u32));
    }
    // Unknown variable expansion that could hold a PID from `pgrep` etc.
    if target.starts_with('$') || target.starts_with("${") {
        return target.contains("PPID") || target.contains("DANI") || target.contains("dani");
    }
    false
}

fn substitution_is_dangerous(inner: &str, protected: &Protected) -> bool {
    let text = inner.trim();
    if text.is_empty() {
        return false;
    }
    if text.contains("$PPID") || text.contains("${PPID}") || text.contains("$$") {
        return true;
    }
    let words = tokenize(text);
    if words.is_empty() {
        return false;
    }
    let (command, args) = unwrap_words(&words);
    let base = std::path::Path::new(&command)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(&command)
        .to_string();
    match base.as_str() {
        "pgrep" | "pidof" | "pgrep.exe" => {
            let pattern = match_pattern(&args);
            match &pattern {
                Some(pattern) => matches_protected(pattern, &args, protected),
                None => true,
            }
        }
        "ps" => {
            let all = format!("{} {}", command, args.join(" "));
            all.contains("ppid") || all.contains("dani")
        }
        "echo" | "printf" => {
            let all = args.join(" ");
            all.contains("dani") || protected.pids.iter().any(|pid| all.contains(&pid.to_string()))
        }
        "cat" => {
            let all = args.join(" ");
            all.contains("dani") || all.contains("pid")
        }
        _ => {
            // Direct numeric output or an unknown producer: treat a command
            // that names dani as dangerous.
            text.contains("dani") || protected.pids.iter().any(|pid| text.contains(&pid.to_string()))
        }
    }
}

fn match_pattern(args: &[String]) -> Option<String> {
    for arg in args {
        if !arg.starts_with('-') && !arg.is_empty() {
            return Some(arg.clone());
        }
    }
    None
}

fn matches_protected(pattern: &str, args: &[String], protected: &Protected) -> bool {
    let lower = pattern.to_ascii_lowercase();
    if lower.contains("dani") || pattern.contains("dani") {
        return true;
    }
    let regex = regex::Regex::new(pattern).ok();
    let matches = |text: &str| -> bool {
        if let Some(regex) = &regex {
            if regex.is_match(text) {
                return true;
            }
        }
        text == pattern || text.contains(pattern)
    };
    let full = args.iter().any(|arg| arg == "-f" || arg == "--full");
    for name in &protected.names {
        if matches(name) {
            return true;
        }
    }
    if full {
        for line in &protected.cmdlines {
            if matches(line) {
                return true;
            }
        }
    }
    false
}

fn check_pkill(base: &str, args: &[String], protected: &Protected, problem: &mut Option<String>) {
    if base == "killall5" {
        *problem = Some("killall5 would signal every process".to_string());
        return;
    }
    let mut full = false;
    let mut signal_zero = false;
    let mut pattern: Option<String> = None;
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            index += 1;
            if pattern.is_none()
                && let Some(value) = args.get(index)
            {
                pattern = Some(value.clone());
            }
            break;
        }
        if arg == "-f" || arg == "--full" {
            full = true;
            index += 1;
            continue;
        }
        if arg == "-0" || arg == "--signal=0" {
            signal_zero = true;
            index += 1;
            continue;
        }
        if arg == "-s" || arg == "--signal" || arg == "-g" || arg == "--pgroup" || arg == "-u"
            || arg == "-U" || arg == "-t" || arg == "-P" || arg == "-G" || arg == "--session"
        {
            let value = args.get(index + 1).cloned().unwrap_or_default();
            if signal_zero || parse_signal_name(&value) == Some(0) {
                signal_zero = true;
            }
            if matches!(arg.as_str(), "-g" | "--pgroup" | "-s" | "--session") {
                if let Ok(id) = value.parse::<u32>() {
                    if id == 0 || protected.pgid == id || protected.sid == id {
                        *problem = Some(format!("{arg} would target dani's process group or session"));
                        return;
                    }
                }
                if value == "-1" {
                    *problem = Some("would target every process".to_string());
                    return;
                }
            }
            index += 2;
            continue;
        }
        if arg.starts_with('-') {
            if let Some(rest) = arg.strip_prefix('-')
                && parse_signal_name(rest) == Some(0)
            {
                signal_zero = true;
            }
            if arg == "-x" || arg == "--exact" || arg == "-n" || arg == "-o" || arg == "-v" {
                index += 1;
                continue;
            }
            // Unknown flag: if it takes a value, assume it does not; most
            // pkill flags are boolean.
            index += 1;
            continue;
        }
        if pattern.is_none() {
            pattern = Some(arg.clone());
        }
        index += 1;
    }
    if signal_zero {
        return;
    }
    let Some(pattern) = pattern else {
        return;
    };
    let args_for_match = if full {
        vec!["-f".to_string()]
    } else {
        Vec::new()
    };
    if matches_protected(&pattern, &args_for_match, protected)
        || (!full && matches_protected(&pattern, &["-f".to_string()], protected))
    {
        *problem = Some(format!("pkill/killall pattern {pattern:?} matches dani"));
    }
}

/// Splits a command line on top-level `;`, `&&`, `||`, `|`, `&`, newlines and
/// parentheses, keeping quotes and substitutions intact.
fn split_segments(command: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = command.chars().collect();
    let mut index = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if escaped {
            current.push(ch);
            escaped = false;
            index += 1;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            current.push(ch);
            escaped = true;
            index += 1;
            continue;
        }
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            }
            current.push(ch);
            index += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            current.push(ch);
            index += 1;
            continue;
        }
        if ch == '`' {
            current.push(ch);
            index += 1;
            while index < chars.len() {
                let inner = chars[index];
                current.push(inner);
                index += 1;
                if inner == '\\' && index < chars.len() {
                    current.push(chars[index]);
                    index += 1;
                } else if inner == '`' {
                    break;
                }
            }
            continue;
        }
        if ch == '$' && index + 1 < chars.len() && chars[index + 1] == '(' {
            current.push(ch);
            current.push('(');
            depth += 1;
            index += 2;
            continue;
        }
        if ch == '(' && depth > 0 {
            depth += 1;
            current.push(ch);
            index += 1;
            continue;
        }
        if ch == ')' && depth > 0 {
            depth -= 1;
            current.push(ch);
            index += 1;
            continue;
        }
        let redirection_amp = ch == '&'
            && ((index > 0 && matches!(chars[index - 1], '>' | '<'))
                || (index + 1 < chars.len() && chars[index + 1] == '>'));
        if depth == 0 && !redirection_amp && matches!(ch, ';' | '\n' | '|' | '&' | '(' | ')') {
            if !current.trim().is_empty() {
                segments.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
            // Skip the second char of && or ||.
            if matches!(ch, '&' | '|') && index + 1 < chars.len() && chars[index + 1] == ch {
                index += 1;
            }
            index += 1;
            continue;
        }
        current.push(ch);
        index += 1;
    }
    if !current.trim().is_empty() {
        segments.push(current);
    }
    segments
}

fn tokenize(segment: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let chars: Vec<char> = segment.chars().collect();
    let mut index = 0;
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if let Some(active) = quote {
            if ch == active {
                quote = None;
                index += 1;
                continue;
            }
            if active == '"' && ch == '\\' && index + 1 < chars.len() {
                let next = chars[index + 1];
                if matches!(next, '"' | '\\' | '$' | '`') {
                    current.push(next);
                    index += 2;
                    continue;
                }
            }
            if active == '"' && ch == '$' && index + 1 < chars.len() && chars[index + 1] == '(' {
                current.push(ch);
                current.push('(');
                depth += 1;
                started = true;
                index += 2;
                continue;
            }
            if active == '"' && ch == ')' && depth > 0 {
                current.push(ch);
                depth -= 1;
                index += 1;
                continue;
            }
            current.push(ch);
            index += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            started = true;
            index += 1;
            continue;
        }
        if ch == '\\' && index + 1 < chars.len() {
            current.push(chars[index + 1]);
            started = true;
            index += 2;
            continue;
        }
        if ch == '$' && index + 1 < chars.len() && chars[index + 1] == '(' {
            current.push(ch);
            current.push('(');
            depth += 1;
            started = true;
            index += 2;
            continue;
        }
        if ch == ')' && depth > 0 {
            current.push(ch);
            depth -= 1;
            index += 1;
            continue;
        }
        if ch == '`' {
            current.push(ch);
            started = true;
            index += 1;
            while index < chars.len() {
                let inner = chars[index];
                current.push(inner);
                index += 1;
                if inner == '\\' && index < chars.len() {
                    current.push(chars[index]);
                    index += 1;
                } else if inner == '`' {
                    break;
                }
            }
            continue;
        }
        if ch.is_whitespace() && depth == 0 {
            if started {
                words.push(std::mem::take(&mut current));
                started = false;
            }
            index += 1;
            continue;
        }
        current.push(ch);
        started = true;
        index += 1;
    }
    if started {
        words.push(current);
    }
    words
}

fn substitutions(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '\\' {
            index += 2;
            continue;
        }
        if chars[index] == '$' && index + 1 < chars.len() && chars[index + 1] == '(' {
            // Arithmetic $((...)) is not a command substitution.
            if index + 2 < chars.len() && chars[index + 2] == '(' {
                index += 2;
                continue;
            }
            let mut depth = 1usize;
            let mut inner = String::new();
            index += 2;
            while index < chars.len() && depth > 0 {
                let ch = chars[index];
                if ch == '(' {
                    depth += 1;
                } else if ch == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                inner.push(ch);
                index += 1;
            }
            found.push(inner);
            index += 1;
            continue;
        }
        if chars[index] == '`' {
            let mut inner = String::new();
            index += 1;
            while index < chars.len() && chars[index] != '`' {
                if chars[index] == '\\' && index + 1 < chars.len() {
                    inner.push(chars[index]);
                    index += 1;
                }
                inner.push(chars[index]);
                index += 1;
            }
            found.push(inner);
            index += 1;
            continue;
        }
        index += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked(command: &str) -> bool {
        check(command).is_err()
    }

    #[test]
    fn direct_kills_of_dani_are_refused() {
        let pid = std::process::id();
        let parent = ppid(pid).unwrap_or(pid);
        for command in [
            "kill $PPID".to_string(),
            "kill -9 $PPID".to_string(),
            "kill -TERM ${PPID}".to_string(),
            format!("kill -9 {pid}"),
            format!("kill {parent}"),
            "kill -TERM $(pgrep dani)".to_string(),
            "kill $(pgrep -f dani)".to_string(),
            "kill `pidof dani`".to_string(),
            "pkill dani".to_string(),
            "pkill -f dani".to_string(),
            "killall dani".to_string(),
            "kill 0".to_string(),
            "kill -9 -1".to_string(),
            "kill -9 -- -1".to_string(),
            "kill $(ps -o ppid= -p $$)".to_string(),
            "kill $(ps -o ppid= -p $$ | tr -d ' ')".to_string(),
            "kill `ps -o ppid= -p $$`".to_string(),
            "sh -c 'kill -9 $PPID'".to_string(),
            "bash -c \"kill $PPID\"".to_string(),
            "true && kill $PPID".to_string(),
            "echo hi; kill -9 $PPID".to_string(),
            "x=$(kill $PPID)".to_string(),
            "echo kill $PPID | sh".to_string(),
            "sudo kill -9 $PPID".to_string(),
            "env FOO=1 kill $PPID".to_string(),
            "command kill $PPID".to_string(),
            "pkill -f 'dani' ".to_string(),
            "kill $$".to_string(),
            "eval 'kill -9 $PPID'".to_string(),
            "{ kill $PPID; }".to_string(),
            "if true; then kill -9 $PPID; fi".to_string(),
            "pgrep dani | xargs kill".to_string(),
            "killall5".to_string(),
            "sh -c -- 'pkill dani'".to_string(),
            "sh -c -e 'kill -9 $PPID'".to_string(),
            "bash -lc -- 'kill $PPID'".to_string(),
            "2>/dev/null kill -9 $PPID".to_string(),
            ">/dev/null kill -9 $PPID".to_string(),
            "> /dev/null kill -9 $PPID".to_string(),
            "x=1 2>/dev/null kill -9 $PPID".to_string(),
            "&>/dev/null pkill dani".to_string(),
            "sudo 2>/dev/null kill -9 $PPID".to_string(),
            "pkill 2>/dev/null dani".to_string(),
            "pkill -9 2>/dev/null dani".to_string(),
            "pkill >/dev/null -f dani".to_string(),
            "pkill --signal 9 >/dev/null dani".to_string(),
            "killall -9 2>/dev/null dani".to_string(),
            "env pkill 2>/dev/null dani".to_string(),
            "sudo pkill 2>/dev/null dani".to_string(),
            "sh -c 'pkill 2>/dev/null dani'".to_string(),
            "bash -c -- 'pkill 2>/dev/null dani'".to_string(),
            "kill -9 > /dev/null $PPID".to_string(),
            "kill 2>&1 -9 $PPID".to_string(),
            "kill -9 2>&1 $PPID".to_string(),
            "kill >/dev/null 2>&1 -9 $PPID".to_string(),
            "sh -c 'kill 2>&1 $PPID'".to_string(),
            "pkill 2>&1 dani".to_string(),
            "pkill 2>&1 -f dani".to_string(),
            "pkill &>/dev/null dani".to_string(),
            "pkill >/dev/null 2>&1 dani".to_string(),
            "pkill -9 >/dev/null 2>&1 dani".to_string(),
            "killall >/dev/null 2>&1 dani".to_string(),
        ] {
            assert!(blocked(&command), "should be refused: {command}");
        }
    }

    #[test]
    fn harmless_commands_still_run() {
        for command in [
            "echo kill dani",
            "kill -0 $$",
            "ps aux | grep dani",
            "echo pkill dani",
            "pkill -0 dani",
            "pkill something-else 2>/dev/null",
            "echo hi >/dev/null",
            "kill -0 $PPID",
            "echo $(pgrep dani)",
            "grep -r kill .",
            "ls -la",
        ] {
            assert!(check(command).is_ok(), "should be allowed: {command}: {:?}", check(command));
        }
    }

    #[test]
    fn a_dani_process_started_after_a_check_is_still_protected() {
        // The protected set is rescanned per check, so a runner that appears
        // after an earlier guarded command is still protected.
        assert!(check("ls").is_ok());
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg("sleep 30; true")
            .arg("--task-runner")
            .spawn()
            .unwrap();
        let pid = child.id();
        let error = check(&format!("kill -9 {pid}")).unwrap_err();
        assert!(error.contains("Refused"), "{error}");
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn the_refusal_explains_the_restriction() {
        let error = check("kill $PPID").unwrap_err();
        assert!(error.contains("Refused"), "{error}");
        assert!(error.contains("supervisor") && error.contains("ancestors"), "{error}");
    }
}
