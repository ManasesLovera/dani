use std::io::{self, Read};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEvent {
    Key(KeyEvent),
    Paste(String),
    Mouse(MouseInput),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseKind {
    Down,
    Drag,
    Up,
    WheelUp,
    WheelDown,
}

/// A mouse report; positions are zero-based screen cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseInput {
    pub kind: MouseKind,
    pub x: u16,
    pub y: u16,
}

pub fn spawn_key_reader() -> Receiver<InputEvent> {
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut parser = Parser::default();
        let mut chunk = [0u8; 4096];

        loop {
            match stdin.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if !parser.feed(&chunk[..n], &tx) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    rx
}

#[derive(Default)]
struct Parser {
    buffer: Vec<u8>,
    in_paste: bool,
    paste_buf: Vec<u8>,
}

impl Parser {
    fn feed(&mut self, bytes: &[u8], tx: &Sender<InputEvent>) -> bool {
        self.buffer.extend_from_slice(bytes);
        self.drain(tx)
    }

    fn drain(&mut self, tx: &Sender<InputEvent>) -> bool {
        loop {
            if self.in_paste {
                if let Some(pos) = find_subslice(&self.buffer, PASTE_END) {
                    self.paste_buf.extend_from_slice(&self.buffer[..pos]);
                    self.buffer.drain(..pos + PASTE_END.len());
                    self.in_paste = false;
                    let text = String::from_utf8_lossy(&self.paste_buf).into_owned();
                    self.paste_buf.clear();
                    if tx.send(InputEvent::Paste(text)).is_err() {
                        return false;
                    }
                    continue;
                }

                // Keep any trailing bytes that could be the prefix of `\x1b[201~`.
                let keep = trailing_prefix_len(&self.buffer, PASTE_END);
                let safe = self.buffer.len() - keep;
                if safe > 0 {
                    self.paste_buf.extend_from_slice(&self.buffer[..safe]);
                    self.buffer.drain(..safe);
                }
                return true;
            }

            if self.buffer.is_empty() {
                return true;
            }

            if self.buffer[0] == 0x1b {
                if self.buffer.len() == 1 {
                    if !emit_key(tx, KeyCode::Esc, KeyModifiers::NONE) {
                        return false;
                    }
                    self.buffer.clear();
                    return true;
                }

                if self.buffer[1] == b'[' {
                    let Some(end) = self
                        .buffer
                        .iter()
                        .skip(2)
                        .position(|byte| (0x40..=0x7e).contains(byte))
                    else {
                        return true;
                    };
                    let end = end + 2;

                    if &self.buffer[..=end] == PASTE_START {
                        self.buffer.drain(..=end);
                        self.in_paste = true;
                        self.paste_buf.clear();
                        continue;
                    }

                    if let Some(mouse) = parse_mouse(&self.buffer[..=end])
                        && tx.send(InputEvent::Mouse(mouse)).is_err()
                    {
                        return false;
                    }

                    if let Some(key) = parse_csi(&self.buffer[..=end])
                        && tx.send(InputEvent::Key(key)).is_err()
                    {
                        return false;
                    }

                    self.buffer.drain(..=end);
                    continue;
                }

                if self.buffer[1] == b'O' {
                    if self.buffer.len() < 3 {
                        return true;
                    }

                    let code = match self.buffer[2] {
                        b'A' => Some(KeyCode::Up),
                        b'B' => Some(KeyCode::Down),
                        b'C' => Some(KeyCode::Right),
                        b'D' => Some(KeyCode::Left),
                        b'H' => Some(KeyCode::Home),
                        b'F' => Some(KeyCode::End),
                        _ => None,
                    };

                    if let Some(code) = code
                        && !emit_key(tx, code, KeyModifiers::NONE)
                    {
                        return false;
                    }

                    self.buffer.drain(..3);
                    continue;
                }

                // Alt+Enter arrives as ESC followed by a carriage return.
                if self.buffer[1] == 0x0d {
                    if !emit_key(tx, KeyCode::Enter, KeyModifiers::ALT) {
                        return false;
                    }
                    self.buffer.drain(..2);
                    continue;
                }

                // Alt+Backspace arrives as ESC followed by DEL or BS.
                if matches!(self.buffer[1], 0x7f | 0x08) {
                    if !emit_key(tx, KeyCode::Backspace, KeyModifiers::ALT) {
                        return false;
                    }
                    self.buffer.drain(..2);
                    continue;
                }

                // Alt+W / Alt+S (scroll), Alt+V (paste) and Alt+G (jump to
                // bottom) arrive as ESC + letter.
                if matches!(
                    self.buffer[1],
                    b'w' | b'W' | b's' | b'S' | b'v' | b'V' | b'g' | b'G'
                ) {
                    let value = self.buffer[1].to_ascii_lowercase() as char;
                    if !emit_key(tx, KeyCode::Char(value), KeyModifiers::ALT) {
                        return false;
                    }
                    self.buffer.drain(..2);
                    continue;
                }

                if !emit_key(tx, KeyCode::Esc, KeyModifiers::NONE) {
                    return false;
                }
                self.buffer.remove(0);
                continue;
            }

            match self.buffer[0] {
                0x03 => {
                    if !emit_key(tx, KeyCode::Char('c'), KeyModifiers::CONTROL) {
                        return false;
                    }
                    self.buffer.remove(0);
                }
                0x10 => {
                    if !emit_key(tx, KeyCode::Char('p'), KeyModifiers::CONTROL) {
                        return false;
                    }
                    self.buffer.remove(0);
                }
                0x0d => {
                    if !emit_key(tx, KeyCode::Enter, KeyModifiers::NONE) {
                        return false;
                    }
                    self.buffer.remove(0);
                }
                // Ctrl+J arrives as a bare line feed; keep it distinct from Enter.
                0x0a => {
                    if !emit_key(tx, KeyCode::Char('j'), KeyModifiers::CONTROL) {
                        return false;
                    }
                    self.buffer.remove(0);
                }
                0x7f => {
                    if !emit_key(tx, KeyCode::Backspace, KeyModifiers::NONE) {
                        return false;
                    }
                    self.buffer.remove(0);
                }
                0x09 => {
                    if !emit_key(tx, KeyCode::Tab, KeyModifiers::NONE) {
                        return false;
                    }
                    self.buffer.remove(0);
                }
                byte if byte < 0x20 => {
                    let value = (byte + 0x60) as char;
                    if !emit_key(tx, KeyCode::Char(value), KeyModifiers::CONTROL) {
                        return false;
                    }
                    self.buffer.remove(0);
                }
                _ => {
                    let Some(len) = utf8_len(self.buffer[0]) else {
                        self.buffer.remove(0);
                        continue;
                    };
                    if self.buffer.len() < len {
                        return true;
                    }

                    if let Ok(text) = std::str::from_utf8(&self.buffer[..len])
                        && let Some(value) = text.chars().next()
                        && !emit_key(tx, KeyCode::Char(value), KeyModifiers::NONE)
                    {
                        return false;
                    }

                    self.buffer.drain(..len);
                }
            }
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn trailing_prefix_len(buf: &[u8], needle: &[u8]) -> usize {
    let max = buf.len().min(needle.len().saturating_sub(1));
    for len in (1..=max).rev() {
        if buf[buf.len() - len..] == needle[..len] {
            return len;
        }
    }
    0
}

/// Mouse reports: ESC [ < button ; x ; y, then M (press, motion or wheel) or
/// m (release). The left button and the wheel (64 up, 65 down) are delivered;
/// positions are zero-based.
fn parse_mouse(sequence: &[u8]) -> Option<MouseInput> {
    let body = std::str::from_utf8(sequence).ok()?.strip_prefix("\x1b[<")?;
    let release = body.ends_with('m');
    let mut fields = body
        .strip_suffix(['M', 'm'])?
        .split(';')
        .map(|field| field.parse::<u16>().ok());
    let (button, x, y) = (fields.next()??, fields.next()??, fields.next()??);
    let (x, y) = (x.checked_sub(1)?, y.checked_sub(1)?);
    // Bits 2 to 4 hold the modifiers and bit 5 marks motion. The wheel keeps
    // its coordinates so the caller can route it by where the pointer is.
    let kind = match (release, button & !0b11100) {
        (false, 64) => MouseKind::WheelUp,
        (false, 65) => MouseKind::WheelDown,
        _ => {
            if button & !0b111100 != 0 {
                return None;
            }
            match (release, button & 32 != 0) {
                (true, _) => MouseKind::Up,
                (false, true) => MouseKind::Drag,
                (false, false) => MouseKind::Down,
            }
        }
    };
    Some(MouseInput { kind, x, y })
}

fn parse_csi(sequence: &[u8]) -> Option<KeyEvent> {
    let final_byte = *sequence.last()?;
    let body = &sequence[2..sequence.len() - 1];

    // SGR mouse reports are handled by `parse_mouse`; never also emit one as
    // a key.
    if body.first() == Some(&b'<') {
        return None;
    }
    let modifiers = parse_modifiers(body);

    let code = match final_byte {
        b'A' => KeyCode::Up,
        b'B' => KeyCode::Down,
        b'C' => KeyCode::Right,
        b'D' => KeyCode::Left,
        b'H' => KeyCode::Home,
        b'F' => KeyCode::End,
        b'Z' => KeyCode::BackTab,
        b'u' => {
            let mut parts = body.split(|byte| *byte == b';');
            let codepoint = parts
                .next()
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|value| value.split(':').next())
                .and_then(|value| value.parse::<u32>().ok())?;

            match codepoint {
                9 => KeyCode::Tab,
                13 => KeyCode::Enter,
                27 => KeyCode::Esc,
                127 => KeyCode::Backspace,
                value => KeyCode::Char(char::from_u32(value)?),
            }
        }
        b'~' => {
            let params: Vec<u16> = body
                .split(|byte| *byte == b';')
                .filter_map(|value| std::str::from_utf8(value).ok())
                .filter_map(|value| value.split(':').next())
                .filter_map(|value| value.parse::<u16>().ok())
                .collect();

            if params.first() == Some(&27) && params.len() >= 3 {
                let keycode = params[2];
                let modifiers = parse_modifiers(format!("27;{}", params[1]).as_bytes());
                let code = match keycode {
                    9 => KeyCode::Tab,
                    13 => KeyCode::Enter,
                    27 => KeyCode::Esc,
                    127 => KeyCode::Backspace,
                    value => KeyCode::Char(char::from_u32(value as u32)?),
                };
                return Some(KeyEvent::new(code, modifiers));
            }

            match params.first().copied()? {
                1 | 7 => KeyCode::Home,
                2 => KeyCode::Insert,
                3 => KeyCode::Delete,
                4 | 8 => KeyCode::End,
                5 => KeyCode::PageUp,
                6 => KeyCode::PageDown,
                _ => return None,
            }
        }
        _ => return None,
    };

    let modifiers = if final_byte == b'Z' && modifiers.is_empty() {
        KeyModifiers::SHIFT
    } else {
        modifiers
    };

    Some(KeyEvent::new(code, modifiers))
}

fn parse_modifiers(body: &[u8]) -> KeyModifiers {
    // CSI modifier parameters are the second parameter: key;modifiers;event.
    // This also covers arrows, Tab/BackTab (Z), kitty keyboard (u), and
    // modifyOtherKeys (~) encodings.
    let Some(value) = body.split(|byte| *byte == b';').nth(1) else {
        return KeyModifiers::NONE;
    };
    let value = value.split(|byte| *byte == b':').next().unwrap_or(value);
    let Ok(value) = std::str::from_utf8(value) else {
        return KeyModifiers::NONE;
    };
    let Ok(value) = value.parse::<u8>() else {
        return KeyModifiers::NONE;
    };

    // The parameter is 1 + a bit mask: shift 1, alt 2, ctrl 4, super 8,
    // hyper 16, meta 32, caps lock 64, num lock 128. Lock keys accompany
    // Ctrl+Enter when Caps Lock or Num Lock is on, so decode the bits rather
    // than matching whole values (69, 133, ...). Modifiers dani does not bind
    // (super, hyper, meta, locks) are ignored.
    let bits = value.saturating_sub(1);
    let mut modifiers = KeyModifiers::NONE;
    if bits & 0b001 != 0 {
        modifiers |= KeyModifiers::SHIFT;
    }
    if bits & 0b010 != 0 {
        modifiers |= KeyModifiers::ALT;
    }
    if bits & 0b100 != 0 {
        modifiers |= KeyModifiers::CONTROL;
    }
    modifiers
}

fn utf8_len(first: u8) -> Option<usize> {
    match first {
        0x00..=0x7f => Some(1),
        0xc0..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf7 => Some(4),
        _ => None,
    }
}

fn emit_key(tx: &Sender<InputEvent>, code: KeyCode, modifiers: KeyModifiers) -> bool {
    tx.send(InputEvent::Key(KeyEvent::new(code, modifiers)))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(chunks: &[&[u8]]) -> Vec<InputEvent> {
        let (tx, rx) = mpsc::channel();
        let mut parser = Parser::default();
        for chunk in chunks {
            parser.feed(chunk, &tx);
        }
        drop(tx);
        rx.iter().collect()
    }

    fn keys(bytes: &[u8]) -> Vec<KeyEvent> {
        events(&[bytes])
            .into_iter()
            .filter_map(|event| match event {
                InputEvent::Key(key) => Some(key),
                InputEvent::Paste(_) | InputEvent::Mouse(_) => None,
            })
            .collect()
    }

    #[test]
    fn ctrl_j_and_shift_enter_are_not_plain_enter() {
        let ctrl_j = keys(b"\n");
        assert_eq!(ctrl_j[0].code, KeyCode::Char('j'));
        assert!(ctrl_j[0].modifiers.contains(KeyModifiers::CONTROL));

        let shift_enter = keys(b"\x1b[13;2u");
        assert_eq!(shift_enter[0].code, KeyCode::Enter);
        assert!(shift_enter[0].modifiers.contains(KeyModifiers::SHIFT));

        let alt_enter = keys(b"\x1b\r");
        assert_eq!(alt_enter.len(), 1);
        assert_eq!(alt_enter[0].code, KeyCode::Enter);
        assert!(alt_enter[0].modifiers.contains(KeyModifiers::ALT));

        let enter = keys(b"\r");
        assert_eq!(enter[0].code, KeyCode::Enter);
        assert!(enter[0].modifiers.is_empty());
    }

    #[test]
    fn alt_w_s_stay_keys_and_mouse_wheel_keeps_its_coordinates() {
        let up = keys(b"\x1bw");
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].code, KeyCode::Char('w'));
        assert!(up[0].modifiers.contains(KeyModifiers::ALT));

        let down = keys(b"\x1bs");
        assert_eq!(down.len(), 1);
        assert_eq!(down[0].code, KeyCode::Char('s'));
        assert!(down[0].modifiers.contains(KeyModifiers::ALT));

        let wheel = |kind, x, y| InputEvent::Mouse(MouseInput { kind, x, y });
        assert_eq!(
            events(&[b"\x1b[<64;10;5M\x1b[<65;10;5M"]),
            [wheel(MouseKind::WheelUp, 9, 4), wheel(MouseKind::WheelDown, 9, 4)]
        );
        // Modifier bits do not hide the wheel.
        assert_eq!(
            events(&[b"\x1b[<68;2;3M\x1b[<81;2;3M"]),
            [wheel(MouseKind::WheelUp, 1, 2), wheel(MouseKind::WheelDown, 1, 2)]
        );
        // Horizontal wheel and wheel releases are ignored.
        assert!(events(&[b"\x1b[<66;10;5M\x1b[<67;10;5M\x1b[<64;10;5m"]).is_empty());

        // Clicks are not keys.
        assert!(keys(b"\x1b[<0;10;5M").is_empty());
        assert!(keys(b"\x1b[<0;10;5m").is_empty());
    }

    #[test]
    fn left_button_reports_are_mouse_events() {
        let mouse = |kind| InputEvent::Mouse(MouseInput { kind, x: 9, y: 4 });
        assert_eq!(
            events(&[b"\x1b[<0;10;5M\x1b[<32;10", b";5M\x1b[<0;10;5m"]),
            [mouse(MouseKind::Down), mouse(MouseKind::Drag), mouse(MouseKind::Up)]
        );
        // Middle, right, and motion without a button.
        assert!(events(&[b"\x1b[<1;10;5M\x1b[<2;10;5M\x1b[<35;10;5M"]).is_empty());
    }

    #[test]
    fn alt_g_is_recognized_plain_and_with_kitty() {
        for bytes in [&b"\x1bg"[..], &b"\x1bG"[..]] {
            let alt_g = keys(bytes);
            assert_eq!(alt_g.len(), 1, "{bytes:?}");
            assert_eq!(alt_g[0].code, KeyCode::Char('g'), "{bytes:?}");
            assert!(alt_g[0].modifiers.contains(KeyModifiers::ALT), "{bytes:?}");
        }

        let kitty_alt_g = keys(b"\x1b[103;3u");
        assert_eq!(kitty_alt_g.len(), 1);
        assert_eq!(kitty_alt_g[0].code, KeyCode::Char('g'));
        assert!(kitty_alt_g[0].modifiers.contains(KeyModifiers::ALT));

        let plain = keys(b"g");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].code, KeyCode::Char('g'));
        assert!(plain[0].modifiers.is_empty());
    }

    #[test]
    fn ctrl_v_and_alt_v_are_recognized() {
        let ctrl_v = keys(&[0x16]);
        assert_eq!(ctrl_v[0].code, KeyCode::Char('v'));
        assert!(ctrl_v[0].modifiers.contains(KeyModifiers::CONTROL));

        let kitty_ctrl_v = keys(b"\x1b[118;5u");
        assert_eq!(kitty_ctrl_v[0].code, KeyCode::Char('v'));
        assert!(kitty_ctrl_v[0].modifiers.contains(KeyModifiers::CONTROL));

        let alt_v = keys(b"\x1bv");
        assert_eq!(alt_v[0].code, KeyCode::Char('v'));
        assert!(alt_v[0].modifiers.contains(KeyModifiers::ALT));
    }

    #[test]
    fn word_delete_keys_parse_distinctly() {
        let ctrl_w = keys(&[0x17]);
        assert_eq!(ctrl_w.len(), 1);
        assert_eq!(ctrl_w[0].code, KeyCode::Char('w'));
        assert_eq!(ctrl_w[0].modifiers, KeyModifiers::CONTROL);

        let kitty_ctrl_w = keys(b"\x1b[119;5u");
        assert_eq!(kitty_ctrl_w[0].code, KeyCode::Char('w'));
        assert_eq!(kitty_ctrl_w[0].modifiers, KeyModifiers::CONTROL);

        for sequence in [&b"\x1b\x7f"[..], &b"\x1b\x08"[..]] {
            let alt_backspace = keys(sequence);
            assert_eq!(alt_backspace.len(), 1, "{sequence:?}");
            assert_eq!(alt_backspace[0].code, KeyCode::Backspace, "{sequence:?}");
            assert_eq!(alt_backspace[0].modifiers, KeyModifiers::ALT, "{sequence:?}");
        }

        let kitty_alt_backspace = keys(b"\x1b[127;3u");
        assert_eq!(kitty_alt_backspace[0].code, KeyCode::Backspace);
        assert_eq!(kitty_alt_backspace[0].modifiers, KeyModifiers::ALT);

        let ctrl_backspace = keys(b"\x1b[127;5u");
        assert_eq!(ctrl_backspace[0].code, KeyCode::Backspace);
        assert_eq!(ctrl_backspace[0].modifiers, KeyModifiers::CONTROL);

        let modify_other = keys(b"\x1b[27;5;127~");
        assert_eq!(modify_other[0].code, KeyCode::Backspace);
        assert_eq!(modify_other[0].modifiers, KeyModifiers::CONTROL);

        // A bare BS stays Ctrl+H for terminals configured with Backspace=^H.
        let ctrl_h = keys(&[0x08]);
        assert_eq!(ctrl_h[0].code, KeyCode::Char('h'));
        assert_eq!(ctrl_h[0].modifiers, KeyModifiers::CONTROL);
    }

    #[test]
    fn bracketed_paste_handles_split_chunks_and_trailing_keys() {
        let evs = events(&[
            b"\x1b[200~/tmp/my ",
            b"image.png\x1b[2",
            b"01~\r",
        ]);
        assert_eq!(
            evs,
            vec![
                InputEvent::Paste("/tmp/my image.png".to_string()),
                InputEvent::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            ]
        );
    }

    #[test]
    fn empty_bracketed_paste_emits_empty_paste_event() {
        let evs = events(&[b"\x1b[200~\x1b[201~"]);
        assert_eq!(evs, vec![InputEvent::Paste(String::new())]);
    }

    #[test]
    fn ctrl_enter_parses_from_kitty_and_modify_other_keys() {
        let kitty = keys(b"\x1b[13;5u");
        assert_eq!(kitty[0].code, KeyCode::Enter);
        assert_eq!(kitty[0].modifiers, KeyModifiers::CONTROL);

        let other = keys(b"\x1b[27;5;13~");
        assert_eq!(other[0].code, KeyCode::Enter);
        assert_eq!(other[0].modifiers, KeyModifiers::CONTROL);

        // Kitty event type suffix does not hide the modifier.
        let typed = keys(b"\x1b[13;5:1u");
        assert_eq!(typed[0].code, KeyCode::Enter);
        assert_eq!(typed[0].modifiers, KeyModifiers::CONTROL);
    }

    #[test]
    fn ctrl_enter_survives_lock_modifiers_event_types_and_alternate_keys() {
        // Caps Lock (64), Num Lock (128), or both (64 + 128) add to the bit
        // mask on top of Ctrl (4), encoded as 1 + modifiers.
        for sequence in [
            &b"\x1b[13;69u"[..],
            &b"\x1b[13;133u"[..],
            &b"\x1b[13;197u"[..],
            &b"\x1b[13;5:2u"[..],
            &b"\x1b[13;5:3u"[..],
            &b"\x1b[13:13;5u"[..],
            &b"\x1b[27;69;13~"[..],
            &b"\x1b[27;5;13~"[..],
        ] {
            let key = &keys(sequence)[0];
            assert_eq!(key.code, KeyCode::Enter, "{sequence:?}");
            assert_eq!(key.modifiers, KeyModifiers::CONTROL, "{sequence:?}");
        }

        // Lock-only modifiers do not turn Enter into Ctrl+Enter.
        let locked = keys(b"\x1b[13;65u");
        assert_eq!(locked[0].modifiers, KeyModifiers::NONE);
    }

    #[test]
    fn plain_enter_stays_unmodified() {
        let kitty = keys(b"\x1b[13u");
        assert_eq!(kitty[0].code, KeyCode::Enter);
        assert_eq!(kitty[0].modifiers, KeyModifiers::NONE);

        let raw = keys(b"\r");
        assert_eq!(raw[0].code, KeyCode::Enter);
        assert_eq!(raw[0].modifiers, KeyModifiers::NONE);
    }
}
