//! The chat prompt text and its editing cursor.

/// Prompt text with a byte-index cursor kept on a character boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Input {
    text: String,
    cursor: usize,
}

impl Input {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
    }

    /// Replaces the text and puts the cursor at the end.
    pub fn set(&mut self, text: impl Into<String>) {
        self.text = text.into();
        self.cursor = self.text.len();
    }

    pub fn insert_char(&mut self, ch: char) {
        self.text.insert(self.cursor, ch);
        self.cursor += ch.len_utf8();
    }

    pub fn insert_str(&mut self, text: &str) {
        self.text.insert_str(self.cursor, text);
        self.cursor += text.len();
    }

    /// Replaces `range`, keeping the cursor on the text it was on; a cursor at
    /// or inside the range ends up after the new text.
    pub fn replace(&mut self, range: std::ops::Range<usize>, text: &str) {
        if self.cursor >= range.end {
            self.cursor = self.cursor - range.len() + text.len();
        } else if self.cursor > range.start {
            self.cursor = range.start + text.len();
        }
        self.text.replace_range(range, text);
    }

    /// Deletes the character before the cursor. False when already at the start.
    pub fn backspace(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        let start = self.previous_boundary(self.cursor);
        self.text.remove(start);
        self.cursor = start;
        true
    }

    /// Deletes the word before the cursor, readline-style: skips trailing
    /// whitespace and the word before it on the current line, never crossing
    /// a newline. False when nothing is deleted.
    pub fn delete_word_backward(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        let (line_start, _) = self.line_bounds(self.cursor);
        let mut start = self.cursor;
        let mut chars = self.text[line_start..self.cursor]
            .char_indices()
            .rev()
            .peekable();
        while let Some(&(index, ch)) = chars.peek() {
            if !ch.is_whitespace() {
                break;
            }
            start = line_start + index;
            chars.next();
        }
        while let Some(&(index, ch)) = chars.peek() {
            if ch.is_whitespace() {
                break;
            }
            start = line_start + index;
            chars.next();
        }
        if start == self.cursor {
            return false;
        }
        self.text.replace_range(start..self.cursor, "");
        self.cursor = start;
        true
    }

    /// Deletes the character after the cursor. False when already at the end.
    pub fn delete(&mut self) -> bool {
        if self.cursor >= self.text.len() {
            return false;
        }
        self.text.remove(self.cursor);
        true
    }

    pub fn left(&mut self) {
        self.cursor = self.previous_boundary(self.cursor);
    }

    pub fn right(&mut self) {
        if let Some(ch) = self.text[self.cursor..].chars().next() {
            self.cursor += ch.len_utf8();
        }
    }

    pub fn home(&mut self) {
        let (start, _) = self.line_bounds(self.cursor);
        self.cursor = start;
    }

    pub fn end(&mut self) {
        let (_, end) = self.line_bounds(self.cursor);
        self.cursor = end;
    }

    pub fn up(&mut self) {
        self.vertical(true);
    }

    pub fn down(&mut self) {
        self.vertical(false);
    }

    /// Moves to the previous or next newline-delimited line, keeping the
    /// character column when it fits and clamping to the shorter line.
    fn vertical(&mut self, up: bool) {
        let (start, end) = self.line_bounds(self.cursor);
        let column = self.text[start..self.cursor].chars().count();
        if up {
            if start == 0 {
                return;
            }
            let previous_end = start - 1;
            let previous_start = self.text[..previous_end]
                .rfind('\n')
                .map(|at| at + 1)
                .unwrap_or(0);
            self.cursor = self.byte_at_column(previous_start, previous_end, column);
        } else {
            if end >= self.text.len() {
                return;
            }
            let next_start = end + 1;
            let next_end = self.text[next_start..]
                .find('\n')
                .map(|at| next_start + at)
                .unwrap_or(self.text.len());
            self.cursor = self.byte_at_column(next_start, next_end, column);
        }
    }

    fn previous_boundary(&self, at: usize) -> usize {
        self.text[..at]
            .char_indices()
            .next_back()
            .map(|(index, _)| index)
            .unwrap_or(0)
    }

    fn line_bounds(&self, at: usize) -> (usize, usize) {
        let start = self.text[..at].rfind('\n').map(|index| index + 1).unwrap_or(0);
        let end = self.text[at..]
            .find('\n')
            .map(|index| at + index)
            .unwrap_or(self.text.len());
        (start, end)
    }

    fn byte_at_column(&self, start: usize, end: usize, column: usize) -> usize {
        let mut byte = start;
        for (count, ch) in self.text[start..end].chars().enumerate() {
            if count == column {
                break;
            }
            byte += ch.len_utf8();
        }
        byte.min(end)
    }
}

impl std::ops::Deref for Input {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl From<String> for Input {
    fn from(text: String) -> Self {
        let cursor = text.len();
        Self { text, cursor }
    }
}

impl From<&str> for Input {
    fn from(text: &str) -> Self {
        Self::from(text.to_string())
    }
}

impl PartialEq<str> for Input {
    fn eq(&self, other: &str) -> bool {
        self.text == other
    }
}

impl PartialEq<&str> for Input {
    fn eq(&self, other: &&str) -> bool {
        self.text == *other
    }
}

impl PartialEq<String> for Input {
    fn eq(&self, other: &String) -> bool {
        self.text == *other
    }
}

#[cfg(test)]
mod tests {
    use super::Input;

    #[test]
    fn left_and_right_move_by_char_and_clamp() {
        let mut input = Input::from("héllo");
        input.left();
        input.left();
        assert_eq!(input.cursor(), 4);
        input.left();
        assert_eq!(input.cursor(), 3);
        input.right();
        assert_eq!(input.cursor(), 4);
        for _ in 0..10 {
            input.left();
        }
        assert_eq!(input.cursor(), 0);
        for _ in 0..10 {
            input.right();
        }
        assert_eq!(input.cursor(), "héllo".len());
    }

    #[test]
    fn insertion_and_deletion_happen_at_the_cursor() {
        let mut input = Input::from("ac");
        input.left();
        input.insert_char('b');
        assert_eq!(input, "abc");
        assert_eq!(input.cursor(), 2);
        assert!(input.backspace());
        assert_eq!(input, "ac");
        assert_eq!(input.cursor(), 1);
        assert!(input.delete());
        assert_eq!(input, "a");
        assert!(!input.delete());
        input.home();
        assert!(!input.backspace());
        input.insert_str("xy\n");
        assert_eq!(input, "xy\na");
        assert_eq!(input.cursor(), 3);
    }

    #[test]
    fn up_and_down_keep_the_column_and_clamp_to_shorter_lines() {
        let mut input = Input::from("longer\nab\nlast");
        input.up();
        assert_eq!(input.cursor(), "longer\n".len() + 2);
        input.up();
        assert_eq!(input.cursor(), 2);
        input.up();
        assert_eq!(input.cursor(), 2);
        input.end();
        input.down();
        assert_eq!(input.cursor(), "longer\nab".len());
        input.down();
        assert_eq!(input.cursor(), 12);
        input.end();
        assert_eq!(input.cursor(), input.as_str().len());
        input.down();
        assert_eq!(input.cursor(), input.as_str().len());
    }

    #[test]
    fn delete_word_removes_only_the_word_before_the_cursor() {
        let mut input = Input::from("one two three");
        assert!(input.delete_word_backward());
        assert_eq!(input, "one two ");
        assert_eq!(input.cursor(), 8);
        assert!(input.delete_word_backward());
        assert_eq!(input, "one ");
        assert_eq!(input.cursor(), 4);
        assert!(input.delete_word_backward());
        assert_eq!(input, "");
        assert_eq!(input.cursor(), 0);
        assert!(!input.delete_word_backward());
        assert_eq!(input, "");
    }

    #[test]
    fn delete_word_skips_trailing_spaces() {
        let mut input = Input::from("one two   ");
        assert!(input.delete_word_backward());
        assert_eq!(input, "one ");
        assert_eq!(input.cursor(), 4);

        let mut spaces = Input::from("   ");
        assert!(spaces.delete_word_backward());
        assert_eq!(spaces, "");
        assert_eq!(spaces.cursor(), 0);
    }

    #[test]
    fn delete_word_in_the_middle_keeps_the_text_after_the_cursor() {
        let mut input = Input::from("alpha beta gamma");
        for _ in 0..5 {
            input.left();
        }
        assert!(input.delete_word_backward());
        assert_eq!(input, "alpha gamma");
        assert_eq!(input.cursor(), 6);

        // A cursor inside a word deletes the part before it.
        let mut partial = Input::from("alpha beta");
        for _ in 0..2 {
            partial.left();
        }
        assert!(partial.delete_word_backward());
        assert_eq!(partial, "alpha ta");
        assert_eq!(partial.cursor(), 6);
    }

    #[test]
    fn delete_word_never_crosses_a_newline() {
        let mut input = Input::from("alpha\nbeta");
        assert!(input.delete_word_backward());
        assert_eq!(input, "alpha\n");
        assert_eq!(input.cursor(), 6);
        // Right after the newline there is no word on the line to delete.
        assert!(!input.delete_word_backward());
        assert_eq!(input, "alpha\n");

        let mut first_line = Input::from("alpha \nbeta");
        for _ in 0..5 {
            first_line.left();
        }
        assert!(first_line.delete_word_backward());
        assert_eq!(first_line, "\nbeta");
        assert_eq!(first_line.cursor(), 0);
    }

    #[test]
    fn delete_word_handles_unicode() {
        let mut input = Input::from("héllo wörld");
        assert!(input.delete_word_backward());
        assert_eq!(input, "héllo ");
        assert_eq!(input.cursor(), "héllo ".len());

        let mut emoji = Input::from("hi 👋🎉");
        assert!(emoji.delete_word_backward());
        assert_eq!(emoji, "hi ");
        assert_eq!(emoji.cursor(), 3);

        let mut nbsp = Input::from("one\u{a0}two");
        assert!(nbsp.delete_word_backward());
        assert_eq!(nbsp, "one\u{a0}");
        assert_eq!(nbsp.cursor(), "one\u{a0}".len());
        assert!(nbsp.delete_word_backward());
        assert_eq!(nbsp, "");
        assert_eq!(nbsp.cursor(), 0);
    }

    #[test]
    fn home_and_end_work_on_the_current_line() {
        let mut input = Input::from("one\ntwo\nthree");
        input.left();
        input.left();
        input.home();
        assert_eq!(input.cursor(), 8);
        input.end();
        assert_eq!(input.cursor(), 13);
        input.up();
        assert_eq!(input.cursor(), 7);
        input.home();
        assert_eq!(input.cursor(), 4);
    }
}
