//! Quote- and expansion-aware shell command parsing for the cyber approval
//! engine.
//!
//! This is best-effort defense-in-depth behind the sandbox and the network
//! gate: shell syntax is unbounded, so anything the parser does not understand
//! is reported as an error and the approval engine denies it. It recognizes
//! quotes and escapes, command substitutions, parameter/arithmetic/tilde/glob
//! expansions, compound commands, pipelines, redirections, subshells and the
//! common command wrappers, and computes the effective argv after unwrapping
//! wrappers such as `env`, `sudo`, `timeout`, `xargs` and `sh -c`.

/// One shell word with its quoting and expansion facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// Value after quote removal and backslash unescaping of literal parts.
    /// Dynamic parts keep their source text, so they never equal a literal
    /// argv word from an allow rule.
    pub text: String,
    /// Source text of the word, including quotes.
    pub raw: String,
    /// Parameter, command, arithmetic or brace expansion.
    pub expansion: bool,
    /// Unquoted glob characters (`*`, `?`, `[`).
    pub glob: bool,
    /// A leading/assignment tilde that the shell would expand.
    pub tilde: bool,
    /// Any quoting or escaping was used.
    pub quoted: bool,
    /// Bodies of `$(...)`, `<(...)`, `>(...)` and backtick substitutions.
    pub substitutions: Vec<String>,
}

impl Word {
    /// True when the shell would expand or glob this word.
    pub fn is_dynamic(&self) -> bool {
        self.expansion || self.glob || self.tilde || !self.substitutions.is_empty()
    }
}

/// Redirection operators. The target word follows the operator token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    Input,
    Output,
    Append,
    Clobber,
    ReadWrite,
    DupIn,
    DupOut,
    Both,
    BothAppend,
    HereString,
}

/// One simple command in a pipeline, with redirections separated from argv.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Segment {
    /// argv words after stripping redirections.
    pub words: Vec<Word>,
    /// Target words of redirections, kept so substitutions are analyzed.
    pub redirect_targets: Vec<Word>,
    /// At least one redirection belongs to this command.
    pub has_redirect: bool,
    /// Position in its pipeline (0 is the first command).
    pub pipeline_index: usize,
    /// The pipeline has more than one command.
    pub in_pipeline: bool,
}

/// A parsed command line: pipelines separated by `;`, `&&`, `||`, `&` or
/// newlines, with parentheses recorded as a subshell feature.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    pub pipelines: Vec<Vec<Segment>>,
    pub has_subshell: bool,
    pub has_background: bool,
}

impl Parsed {
    /// Every simple command, in source order.
    pub fn segments(&self) -> impl Iterator<Item = &Segment> {
        self.pipelines.iter().flatten()
    }

    pub fn segment_count(&self) -> usize {
        self.pipelines.iter().map(Vec::len).sum()
    }

    pub fn has_pipeline(&self) -> bool {
        self.pipelines.iter().any(|pipeline| pipeline.len() > 1)
    }
}

/// The effective command after stripping assignments and unwrapping wrappers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Invocation {
    /// Effective argv, with `argv[0]` exactly as written (no path
    /// normalization).
    pub argv: Vec<String>,
    /// Leading `NAME=VALUE` assignments and `env` assignments, raw.
    pub assignments: Vec<String>,
    /// Wrapper names that were unwrapped, outermost first.
    pub wrappers: Vec<String>,
    /// Literal `sh -c` (and similar) script bodies to be parsed recursively.
    pub scripts: Vec<String>,
    /// Any wrapper or leading assignment was present.
    pub wrapped: bool,
    /// Why the wrapper chain cannot be evaluated safely.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(Word),
    Redirect(RedirectKind),
    LParen,
    RParen,
    Sep(Sep),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sep {
    Semi,
    And,
    Or,
    Pipe,
    Amp,
    Newline,
}

#[derive(Default)]
struct WordBuilder {
    raw: String,
    text: String,
    expansion: bool,
    glob: bool,
    tilde: bool,
    quoted: bool,
    substitutions: Vec<String>,
}

impl WordBuilder {
    fn new() -> Self {
        Self::default()
    }

    fn finish(self) -> Word {
        Word {
            text: self.text,
            raw: self.raw,
            expansion: self.expansion,
            glob: self.glob,
            tilde: self.tilde,
            quoted: self.quoted,
            substitutions: self.substitutions,
        }
    }
}

/// Parses a command line into pipelines and simple commands.
pub fn parse(command: &str) -> Result<Parsed, String> {
    let tokens = tokenize(command)?;
    parse_tokens(tokens)
}

/// True when the name before `=` is a valid shell assignment name and is not
/// quoted. Returns the name.
pub fn assignment_name(word: &Word) -> Option<&str> {
    let eq = word.raw.find('=')?;
    let name = &word.raw[..eq];
    if name.is_empty() || name.starts_with(|ch: char| ch.is_ascii_digit()) {
        return None;
    }
    if !name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
        return None;
    }
    Some(name)
}

/// The command word's basename, used only to recognize wrappers, hidden
/// builtins and network tools. Allow rules always match the literal argv.
pub fn command_base(text: &str) -> &str {
    text.rsplit('/').next().unwrap_or(text)
}

fn finish_word(tokens: &mut Vec<Token>, wb: &mut Option<WordBuilder>) {
    if let Some(builder) = wb.take() {
        tokens.push(Token::Word(builder.finish()));
    }
}

fn push_literal(wb: &mut WordBuilder, ch: char) {
    wb.raw.push(ch);
    wb.text.push(ch);
}

fn is_var_start(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '?' | '!' | '#' | '$' | '-' | '*' | '@')
}

fn handle_dollar(chars: &[char], i: usize, wb: &mut WordBuilder) -> Result<usize, String> {
    let len = chars.len();
    if i + 1 >= len {
        push_literal(wb, '$');
        return Ok(i + 1);
    }
    match chars[i + 1] {
        '(' => {
            let (inner, end) = scan_parens(chars, i + 2)?;
            let raw: String = chars[i..end].iter().collect();
            wb.raw.push_str(&raw);
            wb.text.push_str(&raw);
            wb.expansion = true;
            wb.substitutions.push(inner);
            Ok(end)
        }
        '{' => {
            let (inner, end) = scan_braces(chars, i + 2)?;
            let raw: String = chars[i..end].iter().collect();
            wb.raw.push_str(&raw);
            wb.text.push_str(&raw);
            wb.expansion = true;
            collect_substitutions(&inner, &mut wb.substitutions);
            Ok(end)
        }
        '\'' => {
            // ANSI-C quoting. Keep the raw text so it never matches a literal
            // rule, and mark it dynamic.
            let mut j = i + 2;
            while j < len {
                if chars[j] == '\\' && j + 1 < len {
                    j += 2;
                    continue;
                }
                if chars[j] == '\'' {
                    j += 1;
                    let raw: String = chars[i..j].iter().collect();
                    wb.raw.push_str(&raw);
                    wb.text.push_str(&raw);
                    wb.expansion = true;
                    wb.quoted = true;
                    return Ok(j);
                }
                j += 1;
            }
            Err("unterminated $'...' quote".to_string())
        }
        '"' => {
            // Locale translation quote: read like double quotes but mark it
            // dynamic because the translation is unknown.
            wb.raw.push_str("$\"");
            wb.expansion = true;
            wb.quoted = true;
            let mut j = i + 2;
            while j < len {
                match chars[j] {
                    '"' => {
                        wb.raw.push('"');
                        return Ok(j + 1);
                    }
                    '\\' if j + 1 < len
                        && matches!(chars[j + 1], '$' | '`' | '"' | '\\' | '\n') =>
                    {
                        wb.raw.push('\\');
                        wb.raw.push(chars[j + 1]);
                        if chars[j + 1] != '\n' {
                            wb.text.push(chars[j + 1]);
                        }
                        j += 2;
                    }
                    '$' => {
                        j = handle_dollar(chars, j, wb)?;
                    }
                    '`' => {
                        let (inner, end) = scan_backtick(chars, j + 1)?;
                        let raw: String = chars[j..end].iter().collect();
                        wb.raw.push_str(&raw);
                        wb.text.push_str(&raw);
                        wb.expansion = true;
                        wb.substitutions.push(inner);
                        j = end;
                    }
                    ch => {
                        wb.raw.push(ch);
                        wb.text.push(ch);
                        j += 1;
                    }
                }
            }
            Err("unterminated $\"...\" quote".to_string())
        }
        ch if is_var_start(ch) => {
            let mut j = i + 1;
            if ch.is_ascii_digit() {
                j += 1;
            } else if matches!(ch, '?' | '!' | '#' | '$' | '-' | '*' | '@' | '_') {
                j += 1;
            } else {
                while j < len && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
            }
            let raw: String = chars[i..j].iter().collect();
            wb.raw.push_str(&raw);
            wb.text.push_str(&raw);
            wb.expansion = true;
            Ok(j)
        }
        _ => {
            push_literal(wb, '$');
            Ok(i + 1)
        }
    }
}

/// Scans a balanced `(...)` starting at `start` (the index just after the
/// opening parenthesis), honoring quotes, backslashes, backticks and nested
/// parentheses. Returns the inner text and the index after the closing `)`.
fn scan_parens(chars: &[char], start: usize) -> Result<(String, usize), String> {
    let mut depth = 1usize;
    let mut j = start;
    let mut inner = String::new();
    while j < chars.len() {
        match chars[j] {
            '\\' => {
                if j + 1 >= chars.len() {
                    return Err("trailing backslash in command substitution".to_string());
                }
                inner.push(chars[j]);
                inner.push(chars[j + 1]);
                j += 2;
            }
            '\'' => {
                inner.push('\'');
                j += 1;
                while j < chars.len() && chars[j] != '\'' {
                    inner.push(chars[j]);
                    j += 1;
                }
                if j >= chars.len() {
                    return Err("unterminated single quote in command substitution".to_string());
                }
                inner.push('\'');
                j += 1;
            }
            '"' => {
                inner.push('"');
                j += 1;
                while j < chars.len() && chars[j] != '"' {
                    if chars[j] == '\\' && j + 1 < chars.len() {
                        inner.push(chars[j]);
                        inner.push(chars[j + 1]);
                        j += 2;
                        continue;
                    }
                    inner.push(chars[j]);
                    j += 1;
                }
                if j >= chars.len() {
                    return Err("unterminated double quote in command substitution".to_string());
                }
                inner.push('"');
                j += 1;
            }
            '`' => {
                inner.push('`');
                j += 1;
                while j < chars.len() && chars[j] != '`' {
                    if chars[j] == '\\' && j + 1 < chars.len() {
                        inner.push(chars[j]);
                        inner.push(chars[j + 1]);
                        j += 2;
                        continue;
                    }
                    inner.push(chars[j]);
                    j += 1;
                }
                if j >= chars.len() {
                    return Err("unterminated backtick in command substitution".to_string());
                }
                inner.push('`');
                j += 1;
            }
            '(' => {
                depth += 1;
                inner.push('(');
                j += 1;
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((inner, j + 1));
                }
                inner.push(')');
                j += 1;
            }
            ch => {
                inner.push(ch);
                j += 1;
            }
        }
    }
    Err("unterminated command substitution".to_string())
}

/// Scans `${...}` starting just after the opening brace.
fn scan_braces(chars: &[char], start: usize) -> Result<(String, usize), String> {
    let mut depth = 1usize;
    let mut j = start;
    let mut inner = String::new();
    while j < chars.len() {
        match chars[j] {
            '\\' => {
                if j + 1 >= chars.len() {
                    return Err("trailing backslash in parameter expansion".to_string());
                }
                inner.push(chars[j]);
                inner.push(chars[j + 1]);
                j += 2;
            }
            '\'' => {
                inner.push('\'');
                j += 1;
                while j < chars.len() && chars[j] != '\'' {
                    inner.push(chars[j]);
                    j += 1;
                }
                if j >= chars.len() {
                    return Err("unterminated single quote in parameter expansion".to_string());
                }
                inner.push('\'');
                j += 1;
            }
            '"' => {
                inner.push('"');
                j += 1;
                while j < chars.len() && chars[j] != '"' {
                    if chars[j] == '\\' && j + 1 < chars.len() {
                        inner.push(chars[j]);
                        inner.push(chars[j + 1]);
                        j += 2;
                        continue;
                    }
                    inner.push(chars[j]);
                    j += 1;
                }
                if j >= chars.len() {
                    return Err("unterminated double quote in parameter expansion".to_string());
                }
                inner.push('"');
                j += 1;
            }
            '{' => {
                depth += 1;
                inner.push('{');
                j += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((inner, j + 1));
                }
                inner.push('}');
                j += 1;
            }
            ch => {
                inner.push(ch);
                j += 1;
            }
        }
    }
    Err("unterminated parameter expansion".to_string())
}

/// Scans a backtick substitution starting just after the opening backtick.
fn scan_backtick(chars: &[char], start: usize) -> Result<(String, usize), String> {
    let mut j = start;
    let mut inner = String::new();
    while j < chars.len() {
        match chars[j] {
            '`' => return Ok((inner, j + 1)),
            '\\' if j + 1 < chars.len() => {
                let next = chars[j + 1];
                if matches!(next, '`' | '$' | '\\') {
                    inner.push(next);
                } else {
                    inner.push('\\');
                    inner.push(next);
                }
                j += 2;
            }
            ch => {
                inner.push(ch);
                j += 1;
            }
        }
    }
    Err("unterminated backtick substitution".to_string())
}

/// Collects command substitutions inside arithmetic or parameter expansion
/// text by tokenizing it again.
fn collect_substitutions(text: &str, out: &mut Vec<String>) {
    if let Ok(tokens) = tokenize(text) {
        for token in tokens {
            if let Token::Word(word) = token {
                out.extend(word.substitutions);
            }
        }
    }
}

fn tokenize(src: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut tokens = Vec::new();
    let mut wb: Option<WordBuilder> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        // Escaped newline is a line continuation outside single quotes; it is
        // handled in the word branch when a word is open.
        if wb.is_none() && ch == '\\' && i + 1 < chars.len() && chars[i + 1] == '\n' {
            i += 2;
            continue;
        }
        if wb.is_none()
            && ch == '\\'
            && i + 2 < chars.len()
            && chars[i + 1] == '\r'
            && chars[i + 2] == '\n'
        {
            i += 3;
            continue;
        }
        if ch == ' ' || ch == '\t' || ch == '\r' {
            finish_word(&mut tokens, &mut wb);
            i += 1;
            continue;
        }
        if ch == '\n' {
            finish_word(&mut tokens, &mut wb);
            tokens.push(Token::Sep(Sep::Newline));
            i += 1;
            continue;
        }
        if ch == '#' && wb.is_none() {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        match ch {
            ';' => {
                if i + 1 < chars.len() && chars[i + 1] == ';' {
                    return Err("unsupported shell syntax ';;'".to_string());
                }
                finish_word(&mut tokens, &mut wb);
                tokens.push(Token::Sep(Sep::Semi));
                i += 1;
                continue;
            }
            '&' => {
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    finish_word(&mut tokens, &mut wb);
                    tokens.push(Token::Sep(Sep::And));
                    i += 2;
                    continue;
                }
                if i + 1 < chars.len() && chars[i + 1] == '>' {
                    finish_word(&mut tokens, &mut wb);
                    if i + 2 < chars.len() && chars[i + 2] == '>' {
                        tokens.push(Token::Redirect(RedirectKind::BothAppend));
                        i += 3;
                    } else {
                        tokens.push(Token::Redirect(RedirectKind::Both));
                        i += 2;
                    }
                    continue;
                }
                finish_word(&mut tokens, &mut wb);
                tokens.push(Token::Sep(Sep::Amp));
                i += 1;
                continue;
            }
            '|' => {
                finish_word(&mut tokens, &mut wb);
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    tokens.push(Token::Sep(Sep::Or));
                    i += 2;
                } else if i + 1 < chars.len() && chars[i + 1] == '&' {
                    tokens.push(Token::Sep(Sep::Pipe));
                    i += 2;
                } else {
                    tokens.push(Token::Sep(Sep::Pipe));
                    i += 1;
                }
                continue;
            }
            '(' => {
                if wb.is_some() {
                    return Err("unsupported '(' inside a word".to_string());
                }
                tokens.push(Token::LParen);
                i += 1;
                continue;
            }
            ')' => {
                finish_word(&mut tokens, &mut wb);
                tokens.push(Token::RParen);
                i += 1;
                continue;
            }
            '<' | '>' => {
                if i + 1 < chars.len() && chars[i + 1] == '(' {
                    let (inner, end) = scan_parens(&chars, i + 2)?;
                    let builder = wb.get_or_insert_with(WordBuilder::new);
                    let raw: String = chars[i..end].iter().collect();
                    builder.raw.push_str(&raw);
                    builder.text.push_str(&raw);
                    builder.expansion = true;
                    builder.substitutions.push(inner);
                    i = end;
                    continue;
                }
                let is_fd = wb.as_ref().is_some_and(|builder| {
                    !builder.quoted
                        && !builder.expansion
                        && !builder.glob
                        && !builder.tilde
                        && !builder.text.is_empty()
                        && builder.raw == builder.text
                        && builder.text.chars().all(|c| c.is_ascii_digit())
                });
                if is_fd {
                    wb = None;
                } else {
                    finish_word(&mut tokens, &mut wb);
                }
                let kind = if ch == '<' {
                    match chars.get(i + 1) {
                        Some('<') => {
                            if chars.get(i + 2) == Some(&'<') {
                                i += 3;
                                tokens.push(Token::Redirect(RedirectKind::HereString));
                                continue;
                            }
                            return Err("heredocs are not supported".to_string());
                        }
                        Some('>') => {
                            i += 2;
                            tokens.push(Token::Redirect(RedirectKind::ReadWrite));
                            continue;
                        }
                        Some('&') => {
                            i += 2;
                            tokens.push(Token::Redirect(RedirectKind::DupIn));
                            continue;
                        }
                        _ => {
                            i += 1;
                            RedirectKind::Input
                        }
                    }
                } else {
                    match chars.get(i + 1) {
                        Some('>') => {
                            i += 2;
                            tokens.push(Token::Redirect(RedirectKind::Append));
                            continue;
                        }
                        Some('|') => {
                            i += 2;
                            tokens.push(Token::Redirect(RedirectKind::Clobber));
                            continue;
                        }
                        Some('&') => {
                            i += 2;
                            tokens.push(Token::Redirect(RedirectKind::DupOut));
                            continue;
                        }
                        _ => {
                            i += 1;
                            RedirectKind::Output
                        }
                    }
                };
                tokens.push(Token::Redirect(kind));
                continue;
            }
            _ => {}
        }
        let builder = wb.get_or_insert_with(WordBuilder::new);
        match ch {
            '\'' => {
                builder.quoted = true;
                builder.raw.push('\'');
                let mut j = i + 1;
                while j < chars.len() && chars[j] != '\'' {
                    builder.raw.push(chars[j]);
                    builder.text.push(chars[j]);
                    j += 1;
                }
                if j >= chars.len() {
                    return Err("unterminated single quote".to_string());
                }
                builder.raw.push('\'');
                i = j + 1;
            }
            '"' => {
                builder.quoted = true;
                builder.raw.push('"');
                let mut j = i + 1;
                let mut closed = false;
                while j < chars.len() {
                    let ch = chars[j];
                    match ch {
                        '"' => {
                            builder.raw.push('"');
                            j += 1;
                            closed = true;
                            break;
                        }
                        '\\' if j + 1 < chars.len()
                            && matches!(chars[j + 1], '$' | '`' | '"' | '\\' | '\n') =>
                        {
                            builder.raw.push('\\');
                            builder.raw.push(chars[j + 1]);
                            if chars[j + 1] != '\n' {
                                builder.text.push(chars[j + 1]);
                            }
                            j += 2;
                        }
                        '$' => {
                            j = handle_dollar(&chars, j, builder)?;
                        }
                        '`' => {
                            let (inner, end) = scan_backtick(&chars, j + 1)?;
                            let raw: String = chars[j..end].iter().collect();
                            builder.raw.push_str(&raw);
                            builder.text.push_str(&raw);
                            builder.expansion = true;
                            builder.substitutions.push(inner);
                            j = end;
                        }
                        ch => {
                            builder.raw.push(ch);
                            builder.text.push(ch);
                            j += 1;
                        }
                    }
                }
                if !closed {
                    return Err("unterminated double quote".to_string());
                }
                i = j;
            }
            '\\' => {
                if i + 1 >= chars.len() {
                    return Err("trailing backslash".to_string());
                }
                builder.quoted = true;
                let next = chars[i + 1];
                builder.raw.push('\\');
                builder.raw.push(next);
                if next != '\n' {
                    builder.text.push(next);
                }
                i += 2;
            }
            '`' => {
                let (inner, end) = scan_backtick(&chars, i + 1)?;
                let raw: String = chars[i..end].iter().collect();
                builder.raw.push_str(&raw);
                builder.text.push_str(&raw);
                builder.expansion = true;
                builder.quoted = true;
                builder.substitutions.push(inner);
                i = end;
            }
            '$' => {
                i = handle_dollar(&chars, i, builder)?;
            }
            '~' => {
                let expands = builder.text.is_empty()
                    || builder.text.ends_with('=')
                    || builder.text.ends_with(':');
                if expands {
                    builder.tilde = true;
                }
                builder.raw.push('~');
                builder.text.push('~');
                i += 1;
            }
            '*' | '?' | '[' => {
                builder.glob = true;
                builder.raw.push(ch);
                builder.text.push(ch);
                i += 1;
            }
            '{' | '}' => {
                // Brace expansion is possible; treat unquoted braces as
                // dynamic so they never match a literal rule or inherit an
                // allow.
                builder.expansion = true;
                builder.raw.push(ch);
                builder.text.push(ch);
                i += 1;
            }
            ch => {
                builder.raw.push(ch);
                builder.text.push(ch);
                i += 1;
            }
        }
    }
    finish_word(&mut tokens, &mut wb);
    Ok(tokens)
}

fn close_pipeline(pipelines: &mut Vec<Vec<Segment>>, pipeline: &mut Vec<Segment>) {
    if !pipeline.is_empty() {
        if pipeline.len() > 1 {
            for segment in pipeline.iter_mut() {
                segment.in_pipeline = true;
            }
        }
        pipelines.push(std::mem::take(pipeline));
    }
}

fn parse_tokens(tokens: Vec<Token>) -> Result<Parsed, String> {
    let mut pipelines: Vec<Vec<Segment>> = Vec::new();
    let mut pipeline: Vec<Segment> = Vec::new();
    let mut current: Option<Segment> = None;
    let mut expect_redirect = false;
    let mut has_subshell = false;
    let mut has_background = false;
    let mut paren_depth = 0usize;
    let mut expect_after_pipe = false;
    let mut needs_command = false;
    let mut group_closed = false;

    for token in tokens {
        match token {
            Token::Word(word) => {
                expect_after_pipe = false;
                needs_command = false;
                group_closed = false;
                let segment = current.get_or_insert_with(Segment::default);
                if expect_redirect {
                    expect_redirect = false;
                    segment.has_redirect = true;
                    segment.redirect_targets.push(word);
                } else {
                    segment.words.push(word);
                }
            }
            Token::Redirect(_kind) => {
                if expect_redirect {
                    return Err("redirection is missing its target".to_string());
                }
                expect_after_pipe = false;
                needs_command = false;
                group_closed = false;
                let segment = current.get_or_insert_with(Segment::default);
                segment.has_redirect = true;
                expect_redirect = true;
            }
            Token::LParen => {
                if expect_redirect {
                    return Err("redirection is missing its target".to_string());
                }
                if let Some(mut segment) = current.take() {
                    segment.pipeline_index = pipeline.len();
                    pipeline.push(segment);
                }
                close_pipeline(&mut pipelines, &mut pipeline);
                has_subshell = true;
                paren_depth += 1;
                expect_after_pipe = false;
                needs_command = false;
                group_closed = false;
            }
            Token::RParen => {
                if expect_redirect {
                    return Err("redirection is missing its target".to_string());
                }
                if paren_depth == 0 {
                    return Err("unexpected ')'".to_string());
                }
                paren_depth -= 1;
                if let Some(mut segment) = current.take() {
                    segment.pipeline_index = pipeline.len();
                    pipeline.push(segment);
                }
                close_pipeline(&mut pipelines, &mut pipeline);
                has_subshell = true;
                expect_after_pipe = false;
                needs_command = false;
                group_closed = true;
            }
            Token::Sep(sep) => {
                if expect_redirect {
                    return Err("redirection is missing its target".to_string());
                }
                match sep {
                    Sep::Newline => {
                        if let Some(mut segment) = current.take() {
                            segment.pipeline_index = pipeline.len();
                            pipeline.push(segment);
                            close_pipeline(&mut pipelines, &mut pipeline);
                            expect_after_pipe = false;
                        }
                    }
                    Sep::Pipe => {
                        let Some(mut segment) = current.take() else {
                            return Err("unexpected pipe or pipe without a command".to_string());
                        };
                        if segment.words.is_empty() && !segment.has_redirect {
                            return Err("empty pipeline segment".to_string());
                        }
                        segment.pipeline_index = pipeline.len();
                        pipeline.push(segment);
                        expect_after_pipe = true;
                        needs_command = true;
                    }
                    Sep::Semi | Sep::And | Sep::Or | Sep::Amp => {
                        if sep == Sep::Amp {
                            has_background = true;
                        }
                        match current.take() {
                            Some(mut segment) => {
                                segment.pipeline_index = pipeline.len();
                                pipeline.push(segment);
                                close_pipeline(&mut pipelines, &mut pipeline);
                                expect_after_pipe = false;
                                needs_command = matches!(sep, Sep::And | Sep::Or);
                            }
                            None => {
                                if !pipeline.is_empty() {
                                    return Err("unexpected separator after pipe".to_string());
                                }
                                if group_closed {
                                    group_closed = false;
                                    needs_command = matches!(sep, Sep::And | Sep::Or);
                                } else {
                                    return Err("unexpected shell separator".to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if expect_redirect {
        return Err("redirection is missing its target".to_string());
    }
    if paren_depth != 0 {
        return Err("unterminated subshell or group".to_string());
    }
    if expect_after_pipe {
        return Err("pipe without a command".to_string());
    }
    if let Some(mut segment) = current.take() {
        segment.pipeline_index = pipeline.len();
        pipeline.push(segment);
    }
    close_pipeline(&mut pipelines, &mut pipeline);
    if needs_command {
        return Err("command expected after shell separator".to_string());
    }
    Ok(Parsed { pipelines, has_subshell, has_background })
}

fn is_shell_keyword(name: &str) -> bool {
    matches!(
        name,
        "if" | "then"
            | "else"
            | "elif"
            | "fi"
            | "for"
            | "while"
            | "until"
            | "do"
            | "done"
            | "case"
            | "esac"
            | "select"
            | "function"
            | "coproc"
            | "in"
            | "{"
            | "}"
            | "!"
            | "[["
            | "]]"
            | "(("
            | "))"
    )
}

/// Unwraps wrappers and leading assignments to the effective command.
///
/// Anything opaque (unknown wrapper options, shell scripts without a literal
/// `-c` body, `eval`, `su`, control keywords) becomes `problem`.
pub fn unwrap(words: &[Word]) -> Invocation {
    let mut inv = Invocation::default();
    let mut idx = 0usize;
    let mut hops = 0usize;
    while idx < words.len() {
        hops += 1;
        if hops > 32 {
            inv.problem = Some("too many nested wrappers".to_string());
            return inv;
        }
        while idx < words.len() && assignment_name(&words[idx]).is_some() {
            inv.assignments.push(words[idx].raw.clone());
            inv.wrapped = true;
            idx += 1;
        }
        let Some(word) = words.get(idx) else {
            inv.problem = Some("wrapper without a command".to_string());
            return inv;
        };
        let base = command_base(&word.text).to_string();
        match base.as_str() {
            "env" => {
                inv.wrappers.push("env".to_string());
                inv.wrapped = true;
                match parse_env_options(words, idx + 1) {
                    Ok(next) => idx = next,
                    Err(problem) => {
                        inv.problem = Some(problem);
                        return inv;
                    }
                }
            }
            "sudo" => {
                inv.wrappers.push("sudo".to_string());
                inv.wrapped = true;
                match parse_sudo_options(words, idx + 1) {
                    Ok(next) => idx = next,
                    Err(problem) => {
                        inv.problem = Some(problem);
                        return inv;
                    }
                }
            }
            "doas" => {
                inv.wrappers.push("doas".to_string());
                inv.wrapped = true;
                match parse_doas_options(words, idx + 1) {
                    Ok(next) => idx = next,
                    Err(problem) => {
                        inv.problem = Some(problem);
                        return inv;
                    }
                }
            }
            "timeout" => {
                inv.wrappers.push("timeout".to_string());
                inv.wrapped = true;
                match parse_timeout_options(words, idx + 1) {
                    Ok(next) => idx = next,
                    Err(problem) => {
                        inv.problem = Some(problem);
                        return inv;
                    }
                }
            }
            "nice" => {
                inv.wrappers.push("nice".to_string());
                inv.wrapped = true;
                match parse_nice_options(words, idx + 1) {
                    Ok(next) => idx = next,
                    Err(problem) => {
                        inv.problem = Some(problem);
                        return inv;
                    }
                }
            }
            "nohup" | "setsid" | "time" | "command" | "builtin" | "exec" => {
                inv.wrappers.push(base.clone());
                inv.wrapped = true;
                match parse_simple_wrapper(&base, words, idx + 1) {
                    Ok(next) => idx = next,
                    Err(problem) => {
                        inv.problem = Some(problem);
                        return inv;
                    }
                }
            }
            "xargs" => {
                inv.wrappers.push("xargs".to_string());
                inv.wrapped = true;
                match parse_xargs_options(words, idx + 1) {
                    Ok(next) => {
                        if next >= words.len() {
                            inv.argv = vec!["echo".to_string()];
                            return inv;
                        }
                        idx = next;
                    }
                    Err(problem) => {
                        inv.problem = Some(problem);
                        return inv;
                    }
                }
            }
            "busybox" | "toybox" => {
                inv.wrappers.push(base.clone());
                inv.wrapped = true;
                let next = idx + 1;
                match words.get(next) {
                    Some(applet) if !applet.text.starts_with('-') && !applet.text.is_empty() => {
                        idx = next;
                    }
                    _ => {
                        inv.problem =
                            Some(format!("{base} without an applet cannot be inspected"));
                        return inv;
                    }
                }
            }
            "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "mksh" => {
                match parse_shell_script(&base, words, idx + 1) {
                    Ok(script) => {
                        inv.wrappers.push(base);
                        inv.wrapped = true;
                        inv.scripts.push(script);
                    }
                    Err(problem) => inv.problem = Some(problem),
                }
                return inv;
            }
            "eval" => {
                inv.problem =
                    Some("eval cannot be inspected; run the allowlisted command directly".to_string());
                return inv;
            }
            "source" | "." => {
                inv.problem = Some(format!(
                    "{base} cannot be inspected; read files with allowlisted tools instead"
                ));
                return inv;
            }
            "su" => {
                inv.problem = Some("su is not supported by the approval policy".to_string());
                return inv;
            }
            _ => {
                if is_shell_keyword(&base) {
                    inv.problem = Some(format!("shell control syntax {base:?} is not allowed"));
                    return inv;
                }
                inv.argv = words[idx..].iter().map(|word| word.text.clone()).collect();
                if inv.argv.first().is_some_and(|word| word.is_empty()) {
                    inv.problem = Some("empty command word".to_string());
                }
                return inv;
            }
        }
    }
    if inv.problem.is_none() {
        inv.problem = Some("wrapper without a command".to_string());
    }
    inv
}

fn next_value(words: &[Word], idx: usize, option: &str) -> Result<usize, String> {
    if idx + 1 >= words.len() {
        return Err(format!("{option} is missing its value"));
    }
    Ok(idx + 2)
}

fn parse_env_options(words: &[Word], mut idx: usize) -> Result<usize, String> {
    while idx < words.len() {
        let arg = &words[idx].text;
        if arg == "--" {
            return Ok(idx + 1);
        }
        if arg == "-" {
            idx += 1;
            continue;
        }
        if arg == "-S"
            || arg == "--split-string"
            || arg.starts_with("--split-string=")
            || (arg.starts_with("-S") && arg.len() > 2)
        {
            return Err("env -S/--split-string cannot be inspected".to_string());
        }
        if matches!(
            arg.as_str(),
            "-i" | "--ignore-environment" | "-0" | "--null" | "-v" | "--debug"
        ) {
            idx += 1;
            continue;
        }
        if arg == "-u" || arg == "--unset" || arg == "-C" || arg == "--chdir" {
            idx = next_value(words, idx, &format!("env option {arg}"))?;
            continue;
        }
        if arg.starts_with("--unset=")
            || arg.starts_with("--chdir=")
            || ((arg.starts_with("-u") || arg.starts_with("-C")) && arg.len() > 2)
        {
            idx += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("env option {arg:?} is not allowed"));
        }
        break;
    }
    Ok(idx)
}

fn parse_sudo_options(words: &[Word], mut idx: usize) -> Result<usize, String> {
    while idx < words.len() {
        let arg = words[idx].text.clone();
        if arg == "--" {
            return Ok(idx + 1);
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            let (name, has_value) = match arg.split_once('=') {
                Some((name, _)) => (name, true),
                None => (arg.as_str(), false),
            };
            match name {
                "--non-interactive" | "--set-home" | "--reset-timestamp"
                | "--remove-timestamp" | "--background" | "--askpass" | "--stdin"
                | "--preserve-groups" | "--bell" => {
                    if has_value {
                        return Err(format!("sudo option {arg:?} does not take a value"));
                    }
                    idx += 1;
                }
                "--preserve-env" => idx += 1,
                "--user" | "--group" | "--close-from" | "--chdir" | "--prompt"
                | "--role" | "--type" | "--command-timeout" | "--other-user"
                | "--host" => {
                    if has_value {
                        idx += 1;
                    } else {
                        idx = next_value(words, idx, &format!("sudo option {name}"))?;
                    }
                }
                "--login" | "--shell" | "--edit" | "--list" | "--validate" | "--version"
                | "--help" | "--kill" => {
                    return Err(format!("sudo option {name} is not allowed"));
                }
                _ => return Err(format!("sudo option {name:?} is not allowed")),
            }
            continue;
        }
        // Short options, possibly clustered.
        let flags: Vec<char> = arg[1..].chars().collect();
        let mut k = 0usize;
        let mut consumed_next = false;
        while k < flags.len() {
            match flags[k] {
                'i' | 's' | 'e' | 'l' | 'v' | 'V' | 'h' => {
                    return Err(format!("sudo option -{} is not allowed", flags[k]));
                }
                'n' | 'H' | 'E' | 'k' | 'K' | 'b' | 'A' | 'S' | 'N' | 'P' | 'B' => {
                    k += 1;
                }
                c @ ('u' | 'g' | 'C' | 'D' | 'p' | 'r' | 't' | 'T' | 'U') => {
                    if k + 1 < flags.len() {
                        // The rest of the cluster is the value.
                        break;
                    }
                    if idx + 1 >= words.len() {
                        return Err(format!("sudo option -{c} is missing its value"));
                    }
                    consumed_next = true;
                    break;
                }
                c => return Err(format!("sudo option -{c} is not allowed")),
            }
        }
        idx += if consumed_next { 2 } else { 1 };
    }
    Ok(idx)
}

fn parse_doas_options(words: &[Word], mut idx: usize) -> Result<usize, String> {
    while idx < words.len() {
        let arg = words[idx].text.clone();
        if arg == "--" {
            return Ok(idx + 1);
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg == "-u" || arg == "-C" {
            idx = next_value(words, idx, &format!("doas option {arg}"))?;
            continue;
        }
        if (arg.starts_with("-u") || arg.starts_with("-C")) && arg.len() > 2 {
            idx += 1;
            continue;
        }
        if arg == "-n" || arg == "-k" {
            idx += 1;
            continue;
        }
        if arg == "-s" {
            return Err("doas -s (shell) is not allowed".to_string());
        }
        return Err(format!("doas option {arg:?} is not allowed"));
    }
    Ok(idx)
}

fn parse_timeout_options(words: &[Word], mut idx: usize) -> Result<usize, String> {
    while idx < words.len() {
        let arg = words[idx].text.clone();
        if arg == "--" {
            idx += 1;
            break;
        }
        if matches!(
            arg.as_str(),
            "--preserve-status" | "--foreground" | "-v" | "--verbose"
        ) {
            idx += 1;
            continue;
        }
        if matches!(arg.as_str(), "-k" | "--kill-after" | "-s" | "--signal") {
            idx = next_value(words, idx, &format!("timeout option {arg}"))?;
            continue;
        }
        if arg.starts_with("--kill-after=")
            || arg.starts_with("--signal=")
            || ((arg.starts_with("-k") || arg.starts_with("-s")) && arg.len() > 2)
        {
            idx += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            return Err(format!("timeout option {arg:?} is not allowed"));
        }
        break;
    }
    if idx >= words.len() {
        return Err("timeout is missing its duration".to_string());
    }
    idx += 1;
    if idx >= words.len() {
        return Err("timeout is missing its command".to_string());
    }
    Ok(idx)
}

fn parse_nice_options(words: &[Word], mut idx: usize) -> Result<usize, String> {
    while idx < words.len() {
        let arg = words[idx].text.clone();
        if arg == "--" {
            return Ok(idx + 1);
        }
        if arg == "-n" || arg == "--adjustment" {
            idx = next_value(words, idx, &format!("nice option {arg}"))?;
            continue;
        }
        if let Some(rest) = arg.strip_prefix("--adjustment=") {
            if rest.is_empty() {
                return Err("nice option --adjustment is missing its value".to_string());
            }
            idx += 1;
            continue;
        }
        if let Some(rest) = arg.strip_prefix("-n") {
            if !rest.is_empty()
                && rest.chars().all(|c| c.is_ascii_digit() || c == '-' || c == '+')
            {
                idx += 1;
                continue;
            }
        }
        if arg.len() > 1
            && arg.starts_with('-')
            && arg[1..].chars().all(|c| c.is_ascii_digit())
        {
            idx += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            return Err(format!("nice option {arg:?} is not allowed"));
        }
        break;
    }
    Ok(idx)
}

fn parse_simple_wrapper(base: &str, words: &[Word], mut idx: usize) -> Result<usize, String> {
    match base {
        "nohup" => {
            if words.get(idx).is_some_and(|word| word.text == "--") {
                idx += 1;
            } else if words.get(idx).is_some_and(|word| word.text.starts_with('-')) {
                return Err(format!("nohup option {:?} is not allowed", words[idx].text));
            }
            Ok(idx)
        }
        "setsid" => {
            while idx < words.len() {
                let arg = &words[idx].text;
                if matches!(
                    arg.as_str(),
                    "-w" | "--wait" | "-f" | "--fork" | "-c" | "--ctty"
                ) {
                    idx += 1;
                } else if arg == "--" {
                    return Ok(idx + 1);
                } else if arg.starts_with('-') {
                    return Err(format!("setsid option {arg:?} is not allowed"));
                } else {
                    break;
                }
            }
            Ok(idx)
        }
        "time" => {
            if words.get(idx).is_some_and(|word| word.text == "--") {
                idx += 1;
            } else if words.get(idx).is_some_and(|word| word.text == "-p") {
                idx += 1;
            } else if words.get(idx).is_some_and(|word| word.text.starts_with('-')) {
                return Err(format!("time option {:?} is not allowed", words[idx].text));
            }
            Ok(idx)
        }
        "command" => {
            while idx < words.len() {
                let arg = &words[idx].text;
                if arg == "--" {
                    return Ok(idx + 1);
                }
                if arg == "-p" {
                    idx += 1;
                    continue;
                }
                if arg.starts_with('-') {
                    return Err(format!("command option {arg:?} is not allowed"));
                }
                break;
            }
            Ok(idx)
        }
        "builtin" => {
            if words.get(idx).is_some_and(|word| word.text == "--") {
                return Ok(idx + 1);
            }
            if words.get(idx).is_some_and(|word| word.text.starts_with('-')) {
                return Err(format!("builtin option {:?} is not allowed", words[idx].text));
            }
            Ok(idx)
        }
        "exec" => {
            while idx < words.len() {
                let arg = words[idx].text.clone();
                if arg == "--" {
                    return Ok(idx + 1);
                }
                if matches!(arg.as_str(), "-c" | "-l") {
                    idx += 1;
                    continue;
                }
                if arg == "-a" {
                    idx = next_value(words, idx, "exec option -a")?;
                    continue;
                }
                if let Some(rest) = arg.strip_prefix("-a") {
                    if rest.is_empty() {
                        return Err("exec option -a is missing its value".to_string());
                    }
                    idx += 1;
                    continue;
                }
                if arg.starts_with('-') {
                    return Err(format!("exec option {arg:?} is not allowed"));
                }
                break;
            }
            Ok(idx)
        }
        _ => Err(format!("unsupported wrapper {base}")),
    }
}

fn parse_xargs_options(words: &[Word], mut idx: usize) -> Result<usize, String> {
    while idx < words.len() {
        let arg = words[idx].text.clone();
        if arg == "--" {
            return Ok(idx + 1);
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            let (name, has_value) = match arg.split_once('=') {
                Some((name, _)) => (name, true),
                None => (arg.as_str(), false),
            };
            match name {
                "--null" | "--no-run-if-empty" | "--verbose" | "--interactive" | "--exit"
                | "--open-tty" | "--show-limits" => {
                    if has_value {
                        return Err(format!("xargs option {arg:?} takes no value"));
                    }
                    idx += 1;
                }
                "--replace" | "--eof" => idx += 1,
                "--arg-file" | "--delimiter" | "--max-lines" | "--max-args" | "--max-procs"
                | "--max-chars" | "--process-slot-var" => {
                    if has_value {
                        idx += 1;
                    } else {
                        idx = next_value(words, idx, &format!("xargs option {name}"))?;
                    }
                }
                _ => return Err(format!("xargs option {arg:?} is not allowed")),
            }
            continue;
        }
        let flags: Vec<char> = arg[1..].chars().collect();
        let mut k = 0usize;
        let mut consumed_next = false;
        while k < flags.len() {
            match flags[k] {
                '0' | 'r' | 't' | 'p' | 'x' | 'o' => k += 1,
                'e' | 'l' | 'i' => {
                    if k + 1 < flags.len() {
                        break;
                    }
                    k += 1;
                }
                c @ ('I' | 'L' | 'n' | 'P' | 's' | 'a' | 'd' | 'E') => {
                    if k + 1 < flags.len() {
                        break;
                    }
                    if idx + 1 >= words.len() {
                        return Err(format!("xargs option -{c} is missing its value"));
                    }
                    consumed_next = true;
                    break;
                }
                c => return Err(format!("xargs option -{c} is not allowed")),
            }
        }
        idx += if consumed_next { 2 } else { 1 };
    }
    Ok(idx)
}

fn parse_shell_script(base: &str, words: &[Word], mut idx: usize) -> Result<String, String> {
    let mut saw_c = false;
    while idx < words.len() {
        let arg = words[idx].text.clone();
        if arg == "--" {
            idx += 1;
            break;
        }
        if arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            match arg.as_str() {
                "--login" | "--noprofile" | "--norc" | "--posix" | "--restricted"
                | "--noediting" => idx += 1,
                "--rcfile" | "--init-file" => {
                    idx = next_value(words, idx, &format!("shell option {arg}"))?;
                }
                _ => return Err(format!("shell option {arg:?} is not allowed")),
            }
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let flags: Vec<char> = arg[1..].chars().collect();
            let mut k = 0usize;
            let mut consumed_next = false;
            while k < flags.len() {
                match flags[k] {
                    'c' => {
                        saw_c = true;
                        k += 1;
                    }
                    'o' => {
                        if k + 1 < flags.len() {
                            k = flags.len();
                        } else {
                            if idx + 1 >= words.len() {
                                return Err("shell option -o is missing its value".to_string());
                            }
                            consumed_next = true;
                            k += 1;
                        }
                    }
                    'e' | 'u' | 'x' | 'v' | 'f' | 'n' | 'l' | 'i' | 's' | 't' | 'B' | 'C'
                    | 'E' | 'H' | 'P' | 'h' | 'k' | 'p' | 'r' | 'm' | 'b' | 'a' | 'A' => {
                        k += 1;
                    }
                    other => {
                        return Err(format!("shell option -{other} is not allowed"));
                    }
                }
            }
            idx += if consumed_next { 2 } else { 1 };
            continue;
        }
        if arg.starts_with('+') && arg.len() > 1 {
            idx += 1;
            continue;
        }
        break;
    }
    if !saw_c {
        return Err(format!(
            "{base} scripts and interactive shells cannot be inspected; use `{base} -c` with a \
             literal script or run the command directly"
        ));
    }
    let Some(script_word) = words.get(idx) else {
        return Err(format!("{base} -c is missing its script"));
    };
    if script_word.is_dynamic() {
        return Err(format!(
            "{base} -c script is dynamic and cannot be inspected; pass a literal script"
        ));
    }
    Ok(script_word.text.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(command: &str) -> Vec<String> {
        let parsed = parse(command).expect("parses");
        let mut argv = Vec::new();
        for segment in parsed.segments() {
            argv.extend(segment.words.iter().map(|word| word.text.clone()));
        }
        argv
    }

    fn unwrap_from(command: &str) -> Invocation {
        let parsed = parse(command).expect("parses");
        let segment = parsed.segments().next().expect("segment");
        unwrap(&segment.words)
    }

    #[test]
    fn tokenizes_quotes_escapes_and_separators() {
        assert_eq!(words("nmap -sV 203.0.113.10"), ["nmap", "-sV", "203.0.113.10"]);
        assert_eq!(words("echo \"a b\" 'c; d' e\\ f"), ["echo", "a b", "c; d", "e f"]);
        assert_eq!(words("echo \"\""), ["echo", ""]);
        assert_eq!(words("echo ''"), ["echo", ""]);
        assert_eq!(words("echo # comment"), ["echo"]);
        assert_eq!(words("echo a#b"), ["echo", "a#b"]);
        let parsed = parse("echo 'a; b' | cat").unwrap();
        assert_eq!(parsed.pipelines.len(), 1);
        assert_eq!(parsed.pipelines[0].len(), 2);
        assert!(parsed.has_pipeline());
        assert!(!parsed.has_subshell);
    }

    #[test]
    fn marks_expansions_and_substitutions() {
        let parsed = parse("nmap -sV $TARGET").unwrap();
        let segment = parsed.segments().next().unwrap();
        assert!(segment.words[2].expansion);
        assert!(segment.words[2].is_dynamic());

        let parsed = parse("echo \"$(curl -s http://x)\"").unwrap();
        let segment = parsed.segments().next().unwrap();
        assert!(segment.words[1].expansion);
        assert_eq!(segment.words[1].substitutions, ["curl -s http://x"]);

        for (source, check) in [
            ("echo *.txt", (|w: &Word| w.glob) as fn(&Word) -> bool),
            ("echo ~/x", |w: &Word| w.tilde),
            ("echo {a,b}", |w: &Word| w.expansion),
            ("echo `id`", |w: &Word| w.expansion),
        ] {
            let parsed = parse(source).unwrap();
            let segment = parsed.segments().next().unwrap();
            assert!(check(&segment.words[1]), "{source}: {:?}", segment.words[1]);
        }
        // Single quotes disable every expansion.
        let parsed = parse("echo '$HOME' '$(id)' 'a*'").unwrap();
        let segment = parsed.segments().next().unwrap();
        for word in &segment.words[1..] {
            assert!(!word.is_dynamic(), "{word:?}");
        }
    }

    #[test]
    fn splits_redirections_compounds_pipelines_and_subshells() {
        let parsed = parse("nmap -sV a 2>/dev/null > out").unwrap();
        let segment = parsed.segments().next().unwrap();
        assert!(segment.has_redirect);
        assert_eq!(
            segment.words.iter().map(|w| w.text.as_str()).collect::<Vec<_>>(),
            ["nmap", "-sV", "a"]
        );

        let parsed = parse("a; b && c || d & e").unwrap();
        assert_eq!(parsed.pipelines.len(), 5);
        assert!(parsed.has_background);
        assert!(!parsed.has_pipeline());

        let parsed = parse("(a | b); c").unwrap();
        assert!(parsed.has_subshell);
        assert!(parsed.has_pipeline());
        assert_eq!(parsed.segment_count(), 3);
    }

    #[test]
    fn rejects_opaque_or_unterminated_syntax() {
        for source in [
            "echo 'unterminated",
            "echo \"unterminated",
            "echo $(id",
            "echo `id",
            "cat <<EOF\nx\nEOF",
            "a ;; b",
        ] {
            assert!(parse(source).is_err(), "{source}");
        }
        assert!(parse("echo a \\").is_err());
        assert!(parse("(echo a").is_err());
        assert!(parse("echo a)").is_err());
        assert!(parse("echo a |").is_err());
        assert!(parse("; echo a").is_err());
        assert!(parse("echo a &&").is_err());
    }

    #[test]
    fn unwraps_wrappers_and_assignments() {
        let inv = unwrap_from("FOO=bar nmap -sV x");
        assert_eq!(inv.argv, ["nmap", "-sV", "x"]);
        assert_eq!(inv.assignments, ["FOO=bar"]);
        assert!(inv.wrapped);
        assert!(inv.problem.is_none());

        let inv =
            unwrap_from("env -i FOO=bar sudo -n -u root timeout -s KILL 5 nice -n 5 nmap -sV x");
        assert_eq!(inv.argv, ["nmap", "-sV", "x"]);
        assert!(inv.wrappers.contains(&"env".to_string()));
        assert!(inv.wrappers.contains(&"sudo".to_string()));
        assert!(inv.wrappers.contains(&"timeout".to_string()));
        assert!(inv.wrappers.contains(&"nice".to_string()));
        assert!(inv.problem.is_none());

        let inv = unwrap_from("env FOO=1 bash -c 'nmap -sV x'");
        assert_eq!(inv.scripts, ["nmap -sV x"]);
        assert!(inv.problem.is_none());

        let inv = unwrap_from("xargs -n1 nmap -sV");
        assert_eq!(inv.argv, ["nmap", "-sV"]);
        assert!(inv.wrapped);

        let inv = unwrap_from("/usr/bin/env busybox wget -q x");
        assert_eq!(inv.argv, ["wget", "-q", "x"]);
    }

    #[test]
    fn reports_opaque_wrappers_as_problems() {
        for command in [
            "env -S 'nmap x'",
            "sudo -i",
            "sudo -s nmap x",
            "sudo -e /etc/hosts",
            "timeout 5",
            "bash script.sh",
            "bash -c \"$CMD\"",
            "eval nmap x",
            "source script.sh",
            "su root",
            "if true; then nmap x; fi",
            "xargs --unknown nmap",
            "sudo --unknown nmap",
        ] {
            let inv = unwrap_from(command);
            assert!(inv.problem.is_some(), "{command}: {inv:?}");
        }
    }
}
