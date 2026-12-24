//! Questions the model asks the user: their answers and how keys change them.
//!
//! The answers are shared, but keys follow the harness on screen, so the same
//! question can be finished in another provider's view after a switch.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::Value;

use crate::catalog::ProviderId;

const ANSWERED: &str = "User answered your questions:";
pub const DECLINED: &str = "User declined to answer the questions.";
const NO_ANSWER: &str = "(no answer)";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Choice {
    pub label: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Question {
    pub header: String,
    pub text: String,
    pub multi: bool,
    pub options: Vec<Choice>,
}

/// Reads the `questions` argument; None when it cannot be shown.
pub fn from_args(args: &Value) -> Option<Vec<Question>> {
    let list = args.get("questions")?.as_array()?;
    if !(1..=4).contains(&list.len()) {
        return None;
    }
    list.iter()
        .enumerate()
        .map(|(index, item)| {
            let options: Vec<Choice> = item
                .get("options")?
                .as_array()?
                .iter()
                .map(|option| {
                    Some(Choice {
                        label: one_line(option.as_str().or_else(|| option.get("label")?.as_str())?)?,
                        description: option
                            .get("description")
                            .and_then(Value::as_str)
                            .and_then(one_line)
                            .unwrap_or_default(),
                    })
                })
                .collect::<Option<_>>()?;
            if options.is_empty() {
                return None;
            }
            Some(Question {
                header: item
                    .get("header")
                    .and_then(Value::as_str)
                    .and_then(one_line)
                    .unwrap_or_else(|| format!("Q{}", index + 1)),
                text: one_line(item.get("question")?.as_str()?)?,
                multi: item
                    .get("multi_select")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                options,
            })
        })
        .collect()
}

/// Text on a single line, or None when it is blank.
fn one_line(text: &str) -> Option<String> {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let line: String = line.chars().filter(|ch| !ch.is_control()).collect();
    (!line.is_empty()).then_some(line)
}

/// The answers in a tool result, in order (None for a question left open), or
/// None when the result is not a set of answers.
pub fn read_answers<'a>(questions: &[Question], result: &'a str) -> Option<Vec<Option<&'a str>>> {
    let rows = result.strip_prefix(ANSWERED)?;
    let mut rows = rows.lines().skip(1);
    questions
        .iter()
        .map(|question| {
            let answer = rows
                .next()?
                .strip_prefix(&format!("· {} → ", question.text))?;
            Some((answer != NO_ANSWER).then_some(answer))
        })
        .collect()
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Answer {
    pub picked: Vec<bool>,
    /// What was typed on the free-text row.
    pub custom: String,
    /// The typed text is (part of) the answer.
    pub custom_on: bool,
    /// The highlighted row: the options, free text, then Claude's Next row.
    pub cursor: usize,
}

impl Answer {
    pub fn given(&self) -> bool {
        self.custom_on || self.picked.contains(&true)
    }

    fn clear(&mut self) {
        self.picked.fill(false);
        self.custom_on = false;
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Open,
    Submit,
    Cancel,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Prompt {
    pub questions: Vec<Question>,
    pub answers: Vec<Answer>,
    /// The question on screen; one past the last is the review.
    pub tab: usize,
    /// Typing free text, where the view has a separate state for it.
    pub editing: bool,
    /// "Cancel" is highlighted in Claude's review.
    pub cancel_selected: bool,
}

impl Prompt {
    pub fn new(questions: Vec<Question>) -> Self {
        let answers = questions
            .iter()
            .map(|question| Answer {
                picked: vec![false; question.options.len()],
                ..Answer::default()
            })
            .collect();
        Prompt { questions, answers, tab: 0, editing: false, cancel_selected: false }
    }

    pub fn reviewing(&self) -> bool {
        self.tab == self.questions.len()
    }

    /// One question with one answer, which needs no review.
    pub fn simple(&self) -> bool {
        self.questions.len() == 1 && !self.questions[0].multi
    }

    /// The answer as text. Claude keeps text typed next to a picked option as
    /// a note.
    pub fn answer_text(&self, index: usize) -> Option<String> {
        let answer = &self.answers[index];
        let mut parts: Vec<&str> = self.questions[index]
            .options
            .iter()
            .zip(&answer.picked)
            .filter(|(_, picked)| **picked)
            .map(|(option, _)| option.label.as_str())
            .collect();
        if answer.custom_on {
            parts.push(answer.custom.trim());
        }
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    pub fn note(&self, index: usize, style: ProviderId) -> Option<&str> {
        let answer = &self.answers[index];
        let note = answer.custom.trim();
        let kept = style == ProviderId::Claude
            && !self.questions[index].multi
            && answer.picked.contains(&true);
        (kept && !note.is_empty()).then_some(note)
    }

    /// The tool result that carries the answers back to the model.
    pub fn result(&self, style: ProviderId) -> String {
        let mut text = ANSWERED.to_string();
        for (index, question) in self.questions.iter().enumerate() {
            let answer = self.answer_text(index);
            let answer = answer.as_deref().unwrap_or(NO_ANSWER);
            text.push_str(&format!("\n· {} → {answer}", question.text));
            if let Some(note) = self.note(index, style) {
                text.push_str(&format!(" · note: {note}"));
            }
        }
        text
    }

    /// Moves to a state the view of another provider can show.
    pub fn restyle(&mut self, style: ProviderId) {
        self.editing = false;
        let no_review = match style {
            ProviderId::Antigravity => true,
            _ => self.simple(),
        };
        if no_review {
            self.tab = self.tab.min(self.questions.len() - 1);
        }
        for (question, answer) in self.questions.iter().zip(&mut self.answers) {
            answer.cursor = answer.cursor.min(question.options.len());
        }
    }

    pub fn paste(&mut self, text: &str, style: ProviderId) {
        if self.typing(style) {
            let line = text.replace(['\r', '\n', '\t'], " ");
            self.type_text(line.trim(), style);
        }
    }

    pub fn on_custom(&self) -> bool {
        !self.reviewing()
            && self.answers[self.tab].cursor == self.questions[self.tab].options.len()
    }

    /// Keys go into the free text. Claude types straight into the row.
    pub fn typing(&self, style: ProviderId) -> bool {
        self.on_custom() && (self.editing || style == ProviderId::Claude)
    }

    fn type_text(&mut self, text: &str, style: ProviderId) {
        let answer = &mut self.answers[self.tab];
        answer.custom.extend(text.chars().filter(|ch| !ch.is_control()));
        self.sync_custom(style);
    }

    /// Claude ticks the free-text box while you type.
    fn sync_custom(&mut self, style: ProviderId) {
        let answer = &mut self.answers[self.tab];
        let filled = !answer.custom.trim().is_empty();
        if style == ProviderId::Claude && self.questions[self.tab].multi {
            answer.custom_on = filled;
        } else if !filled {
            answer.custom_on = false;
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent, style: ProviderId) -> Outcome {
        // Modified Enter means "newline" or "queue", never "submit".
        let modified = key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        if modified || (key.code == KeyCode::Enter && !key.modifiers.is_empty()) {
            return Outcome::Open;
        }
        if self.typing(style) {
            match key.code {
                KeyCode::Char(ch) => {
                    self.type_text(ch.encode_utf8(&mut [0; 4]), style);
                    return Outcome::Open;
                }
                KeyCode::Backspace => {
                    self.answers[self.tab].custom.pop();
                    self.sync_custom(style);
                    return Outcome::Open;
                }
                _ => {}
            }
        }
        match style {
            ProviderId::Claude => self.claude_key(key.code),
            ProviderId::OpencodeGo => self.opencode_key(key.code),
            ProviderId::Antigravity => self.antigravity_key(key.code),
        }
    }

    fn move_cursor(&mut self, delta: isize, rows: usize) {
        let answer = &mut self.answers[self.tab];
        answer.cursor = (answer.cursor as isize + delta).rem_euclid(rows as isize) as usize;
    }

    /// Picks the only answer of a single-select question.
    fn pick(&mut self, index: usize) {
        let answer = &mut self.answers[self.tab];
        answer.clear();
        answer.picked[index] = true;
    }

    fn toggle(&mut self, index: usize) {
        let picked = &mut self.answers[self.tab].picked[index];
        *picked = !*picked;
    }

    /// Makes the typed text an answer; false when there is none.
    fn use_custom(&mut self) -> bool {
        let multi = self.questions[self.tab].multi;
        let answer = &mut self.answers[self.tab];
        let filled = !answer.custom.trim().is_empty();
        if filled && !multi {
            answer.clear();
        }
        answer.custom_on = filled;
        filled
    }

    /// The option a digit key stands for.
    fn digit(&self, code: KeyCode, rows: usize) -> Option<usize> {
        let KeyCode::Char(ch) = code else { return None };
        let number = ch.to_digit(10)? as usize;
        (1..=rows).contains(&number).then(|| number - 1)
    }

    fn claude_key(&mut self, code: KeyCode) -> Outcome {
        let count = self.questions.len();
        if code == KeyCode::Esc {
            return Outcome::Cancel;
        }
        if self.reviewing() {
            match code {
                KeyCode::Up | KeyCode::Down => self.cancel_selected = !self.cancel_selected,
                KeyCode::Left | KeyCode::BackTab => self.tab -= 1,
                KeyCode::Char('1') => return Outcome::Submit,
                KeyCode::Char('2') => return Outcome::Cancel,
                KeyCode::Enter if self.cancel_selected => return Outcome::Cancel,
                KeyCode::Enter => return Outcome::Submit,
                _ => {}
            }
            return Outcome::Open;
        }

        let multi = self.questions[self.tab].multi;
        let custom = self.questions[self.tab].options.len();
        let rows = custom + 1 + usize::from(multi);
        let typed = self.on_custom() && !self.answers[self.tab].custom.is_empty();
        if let Some(index) = self.digit(code, custom + 1) {
            self.answers[self.tab].cursor = index;
            if index < custom {
                return self.claude_choose(index);
            }
            return Outcome::Open;
        }
        match code {
            KeyCode::Up => self.move_cursor(-1, rows),
            KeyCode::Down => self.move_cursor(1, rows),
            KeyCode::Left if !typed => self.tab = self.tab.saturating_sub(1),
            KeyCode::BackTab => self.tab = self.tab.saturating_sub(1),
            KeyCode::Right if !typed && count > 1 => self.open_tab(self.tab + 1),
            KeyCode::Tab if count > 1 => self.open_tab(self.tab + 1),
            KeyCode::Enter | KeyCode::Char(' ') => {
                let cursor = self.answers[self.tab].cursor;
                if cursor < custom {
                    return self.claude_choose(cursor);
                }
                if code != KeyCode::Enter {
                    return Outcome::Open;
                }
                if cursor > custom {
                    return self.claude_next();
                }
                if multi {
                    self.answers[self.tab].cursor += 1;
                } else if self.use_custom() {
                    return self.claude_next();
                }
            }
            _ => {}
        }
        Outcome::Open
    }

    fn claude_choose(&mut self, index: usize) -> Outcome {
        if self.questions[self.tab].multi {
            self.toggle(index);
            return Outcome::Open;
        }
        self.pick(index);
        self.claude_next()
    }

    /// A lone question is sent as soon as it has an answer.
    fn claude_next(&mut self) -> Outcome {
        if self.questions.len() == 1 && self.answers[0].given() {
            return Outcome::Submit;
        }
        self.open_tab(self.tab + 1);
        Outcome::Open
    }

    fn open_tab(&mut self, tab: usize) {
        self.tab = tab.min(self.questions.len());
        self.cancel_selected = false;
    }

    fn opencode_key(&mut self, code: KeyCode) -> Outcome {
        if self.editing {
            match code {
                KeyCode::Esc => self.editing = false,
                KeyCode::Enter => {
                    self.editing = false;
                    if self.use_custom() && !self.questions[self.tab].multi {
                        return self.opencode_next();
                    }
                }
                _ => {}
            }
            return Outcome::Open;
        }

        let tabs = self.questions.len() + 1;
        match code {
            KeyCode::Esc => return Outcome::Cancel,
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') if !self.simple() => {
                self.tab = (self.tab + 1) % tabs;
                return Outcome::Open;
            }
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') if !self.simple() => {
                self.tab = (self.tab + tabs - 1) % tabs;
                return Outcome::Open;
            }
            KeyCode::Enter if self.reviewing() => return Outcome::Submit,
            _ if self.reviewing() => return Outcome::Open,
            _ => {}
        }

        let rows = self.questions[self.tab].options.len() + 1;
        if let Some(index) = self.digit(code, rows) {
            self.answers[self.tab].cursor = index;
            return self.opencode_choose();
        }
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.move_cursor(-1, rows),
            KeyCode::Down | KeyCode::Char('j') => self.move_cursor(1, rows),
            KeyCode::Enter => return self.opencode_choose(),
            _ => {}
        }
        Outcome::Open
    }

    fn opencode_choose(&mut self) -> Outcome {
        let multi = self.questions[self.tab].multi;
        let cursor = self.answers[self.tab].cursor;
        if self.on_custom() {
            if multi && self.answers[self.tab].custom_on {
                self.answers[self.tab].custom_on = false;
            } else {
                self.editing = true;
            }
        } else if multi {
            self.toggle(cursor);
        } else {
            self.pick(cursor);
            return self.opencode_next();
        }
        Outcome::Open
    }

    fn opencode_next(&mut self) -> Outcome {
        if self.simple() {
            return Outcome::Submit;
        }
        self.tab += 1;
        Outcome::Open
    }

    fn antigravity_key(&mut self, code: KeyCode) -> Outcome {
        if self.editing {
            match code {
                KeyCode::Esc => self.editing = false,
                KeyCode::Enter if self.use_custom() => return self.antigravity_next(),
                KeyCode::Enter => self.editing = false,
                _ => {}
            }
            return Outcome::Open;
        }

        let multi = self.questions[self.tab].multi;
        let custom = self.questions[self.tab].options.len();
        if let Some(index) = self.digit(code, custom + 1) {
            self.answers[self.tab].cursor = index;
            return Outcome::Open;
        }
        let cursor = self.answers[self.tab].cursor;
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.move_cursor(-1, custom + 1),
            KeyCode::Down | KeyCode::Char('j') => self.move_cursor(1, custom + 1),
            KeyCode::Left => self.tab = self.tab.saturating_sub(1),
            KeyCode::Right => self.tab = (self.tab + 1).min(self.questions.len() - 1),
            KeyCode::Char(' ') if multi && cursor < custom => self.toggle(cursor),
            KeyCode::Enter if cursor == custom => self.editing = true,
            KeyCode::Enter => {
                if !multi {
                    self.pick(cursor);
                }
                return self.antigravity_next();
            }
            // Skips this question only.
            KeyCode::Esc => {
                self.answers[self.tab].clear();
                return self.antigravity_next();
            }
            _ => {}
        }
        Outcome::Open
    }

    fn antigravity_next(&mut self) -> Outcome {
        self.editing = false;
        if self.tab + 1 == self.questions.len() {
            return Outcome::Submit;
        }
        self.tab += 1;
        Outcome::Open
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;

    pub fn sample() -> Vec<Question> {
        from_args(&json!({"questions": [
            {"header": "Database", "question": "Which database should we use?", "options": [
                {"label": "SQLite", "description": "Embedded, zero setup"},
                {"label": "Postgres", "description": "Full server, scales well"},
            ]},
            {"header": "Features", "question": "Which features do you want?", "multi_select": true,
             "options": [
                {"label": "Auth", "description": "Login and sessions"},
                {"label": "Search", "description": "Full text search"},
            ]},
        ]}))
        .unwrap()
    }

    /// Presses keys: words are key names, and 'text is typed.
    pub fn press(prompt: &mut Prompt, style: ProviderId, keys: &str) -> Outcome {
        let mut last = Outcome::Open;
        for word in keys.split(' ') {
            let codes: Vec<KeyCode> = match word {
                "enter" => vec![KeyCode::Enter],
                "esc" => vec![KeyCode::Esc],
                "up" => vec![KeyCode::Up],
                "down" => vec![KeyCode::Down],
                "left" => vec![KeyCode::Left],
                "right" => vec![KeyCode::Right],
                "tab" => vec![KeyCode::Tab],
                "space" => vec![KeyCode::Char(' ')],
                text => text.trim_start_matches('\'').chars().map(KeyCode::Char).collect(),
            };
            for code in codes {
                assert_eq!(last, Outcome::Open, "closed before {word}");
                last = prompt.handle_key(KeyEvent::from(code), style);
            }
        }
        last
    }

    #[test]
    fn each_harness_answers_with_its_own_keys() {
        let runs = [
            (ProviderId::Claude, "down enter enter down down 'zz enter enter enter"),
            (ProviderId::OpencodeGo, "down enter enter down down enter 'zz enter tab enter"),
            (ProviderId::Antigravity, "down enter space down down enter 'zz enter"),
        ];
        for (style, keys) in runs {
            let mut prompt = Prompt::new(sample());
            assert_eq!(press(&mut prompt, style, keys), Outcome::Submit, "{style:?}");
            let result = prompt.result(style);
            assert_eq!(
                read_answers(&prompt.questions, &result),
                Some(vec![Some("Postgres"), Some("Auth, zz")]),
                "{style:?}: {result}"
            );
        }
    }

    #[test]
    fn escape_cancels_except_in_antigravity_where_it_skips() {
        for style in [ProviderId::Claude, ProviderId::OpencodeGo] {
            let mut prompt = Prompt::new(sample());
            assert_eq!(press(&mut prompt, style, "esc"), Outcome::Cancel);
        }
        let mut prompt = Prompt::new(sample());
        let style = ProviderId::Antigravity;
        assert_eq!(press(&mut prompt, style, "esc space enter"), Outcome::Submit);
        let result = prompt.result(style);
        assert_eq!(
            read_answers(&prompt.questions, &result),
            Some(vec![None, Some("Auth")])
        );
    }

    #[test]
    fn a_lone_question_is_sent_at_once() {
        for style in ProviderId::ALL {
            let mut prompt = Prompt::new(sample()[..1].to_vec());
            assert_eq!(press(&mut prompt, style, "enter"), Outcome::Submit, "{style:?}");
        }
    }

    #[test]
    fn claude_keeps_text_next_to_an_option_as_a_note() {
        let mut prompt = Prompt::new(sample()[..1].to_vec());
        let style = ProviderId::Claude;
        assert_eq!(press(&mut prompt, style, "down down 'hm up up enter"), Outcome::Submit);
        assert!(prompt.result(style).ends_with("→ SQLite · note: hm"));
    }

    #[test]
    fn switching_harness_keeps_answers_and_a_valid_position() {
        let mut prompt = Prompt::new(sample());
        press(&mut prompt, ProviderId::Claude, "enter enter right");
        assert!(prompt.reviewing());
        prompt.restyle(ProviderId::Antigravity);
        assert_eq!(prompt.tab, 1);
        assert_eq!(press(&mut prompt, ProviderId::Antigravity, "enter"), Outcome::Submit);
        assert_eq!(prompt.answer_text(0).as_deref(), Some("SQLite"));
        assert_eq!(prompt.answer_text(1).as_deref(), Some("Auth"));
    }

    #[test]
    fn unusable_questions_are_rejected() {
        for args in [
            json!({}),
            json!({"questions": []}),
            json!({"questions": [{"question": "A?", "options": []}]}),
            json!({"questions": [{"question": " ", "options": ["x"]}]}),
        ] {
            assert_eq!(from_args(&args), None, "{args}");
        }
        let plain = json!({"questions": [{"question": "A\nB?", "options": ["x", "y"]}]});
        let questions = from_args(&plain).unwrap();
        assert_eq!((questions[0].text.as_str(), questions[0].header.as_str()), ("A B?", "Q1"));
    }
}
