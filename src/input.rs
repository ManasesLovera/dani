use std::io::{self, Read};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

pub fn spawn_key_reader() -> Receiver<KeyEvent> {
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 64];

        loop {
            match stdin.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buffer.extend_from_slice(&chunk[..n]);
                    parse_buffer(&mut buffer, &tx);
                }
                Err(_) => break,
            }
        }
    });

    rx
}

fn parse_buffer(buffer: &mut Vec<u8>, tx: &Sender<KeyEvent>) {
    loop {
        if buffer.is_empty() {
            return;
        }

        if buffer[0] == 0x1b {
            if buffer.len() == 1 {
                if !emit(tx, KeyCode::Esc, KeyModifiers::NONE) {
                    return;
                }
                buffer.clear();
                return;
            }

            if buffer[1] == b'[' {
                let Some(end) = buffer
                    .iter()
                    .skip(2)
                    .position(|byte| (0x40..=0x7e).contains(byte))
                else {
                    return;
                };
                let end = end + 2;

                if let Some(key) = parse_csi(&buffer[..=end])
                    && tx.send(key).is_err()
                {
                    return;
                }

                buffer.drain(..=end);
                continue;
            }

            if buffer[1] == b'O' {
                if buffer.len() < 3 {
                    return;
                }

                let code = match buffer[2] {
                    b'A' => Some(KeyCode::Up),
                    b'B' => Some(KeyCode::Down),
                    b'C' => Some(KeyCode::Right),
                    b'D' => Some(KeyCode::Left),
                    b'H' => Some(KeyCode::Home),
                    b'F' => Some(KeyCode::End),
                    _ => None,
                };

                if let Some(code) = code
                    && !emit(tx, code, KeyModifiers::NONE)
                {
                    return;
                }

                buffer.drain(..3);
                continue;
            }

            // Alt+Enter arrives as ESC followed by a carriage return.
            if buffer[1] == 0x0d {
                if !emit(tx, KeyCode::Enter, KeyModifiers::ALT) {
                    return;
                }
                buffer.drain(..2);
                continue;
            }

            // Alt+W / Alt+S arrive as ESC followed by the letter.
            if matches!(buffer[1], b'w' | b'W' | b's' | b'S') {
                let value = buffer[1].to_ascii_lowercase() as char;
                if !emit(tx, KeyCode::Char(value), KeyModifiers::ALT) {
                    return;
                }
                buffer.drain(..2);
                continue;
            }

            if !emit(tx, KeyCode::Esc, KeyModifiers::NONE) {
                return;
            }
            buffer.remove(0);
            continue;
        }

        match buffer[0] {
            0x03 => {
                if !emit(tx, KeyCode::Char('c'), KeyModifiers::CONTROL) {
                    return;
                }
                buffer.remove(0);
            }
            0x10 => {
                if !emit(tx, KeyCode::Char('p'), KeyModifiers::CONTROL) {
                    return;
                }
                buffer.remove(0);
            }
            0x0d => {
                if !emit(tx, KeyCode::Enter, KeyModifiers::NONE) {
                    return;
                }
                buffer.remove(0);
            }
            // Ctrl+J arrives as a bare line feed; keep it distinct from Enter.
            0x0a => {
                if !emit(tx, KeyCode::Char('j'), KeyModifiers::CONTROL) {
                    return;
                }
                buffer.remove(0);
            }
            0x7f => {
                if !emit(tx, KeyCode::Backspace, KeyModifiers::NONE) {
                    return;
                }
                buffer.remove(0);
            }
            0x09 => {
                if !emit(tx, KeyCode::Tab, KeyModifiers::NONE) {
                    return;
                }
                buffer.remove(0);
            }
            byte if byte < 0x20 => {
                let value = (byte + 0x60) as char;
                if !emit(tx, KeyCode::Char(value), KeyModifiers::CONTROL) {
                    return;
                }
                buffer.remove(0);
            }
            _ => {
                let Some(len) = utf8_len(buffer[0]) else {
                    buffer.remove(0);
                    continue;
                };
                if buffer.len() < len {
                    return;
                }

                if let Ok(text) = std::str::from_utf8(&buffer[..len])
                    && let Some(value) = text.chars().next()
                    && !emit(tx, KeyCode::Char(value), KeyModifiers::NONE)
                {
                    return;
                }

                buffer.drain(..len);
            }
        }
    }
}

fn parse_csi(sequence: &[u8]) -> Option<KeyEvent> {
    let final_byte = *sequence.last()?;
    let body = &sequence[2..sequence.len() - 1];

    // SGR mouse report: ESC [ < button ; x ; y M. The wheel is mapped onto
    // Alt+W (up) / Alt+S (down) so it shares the keyboard scroll path.
    if body.first() == Some(&b'<') {
        if final_byte != b'M' {
            return None;
        }
        let button = std::str::from_utf8(&body[1..])
            .ok()?
            .split(';')
            .next()?
            .parse::<u16>()
            .ok()?;
        return match button & !0b11100 {
            64 => Some(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::ALT)),
            65 => Some(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::ALT)),
            _ => None,
        };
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
    // This also covers arrows, Tab/BackTab (Z), KitK keyboard (u), and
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

    match value {
        2 => KeyModifiers::SHIFT,
        3 => KeyModifiers::ALT,
        4 => KeyModifiers::SHIFT | KeyModifiers::ALT,
        5 => KeyModifiers::CONTROL,
        6 => KeyModifiers::SHIFT | KeyModifiers::CONTROL,
        7 => KeyModifiers::ALT | KeyModifiers::CONTROL,
        8 => KeyModifiers::SHIFT | KeyModifiers::ALT | KeyModifiers::CONTROL,
        _ => KeyModifiers::NONE,
    }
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

fn emit(tx: &Sender<KeyEvent>, code: KeyCode, modifiers: KeyModifiers) -> bool {
    tx.send(KeyEvent::new(code, modifiers)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(bytes: &[u8]) -> Vec<KeyEvent> {
        let (tx, rx) = mpsc::channel();
        let mut buffer = bytes.to_vec();
        parse_buffer(&mut buffer, &tx);
        drop(tx);
        rx.iter().collect()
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
    fn alt_w_s_and_mouse_wheel_map_to_scroll_keys() {
        let up = keys(b"\x1bw");
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].code, KeyCode::Char('w'));
        assert!(up[0].modifiers.contains(KeyModifiers::ALT));

        let down = keys(b"\x1bs");
        assert_eq!(down[0].code, KeyCode::Char('s'));

        let wheel_up = keys(b"\x1b[<64;10;5M");
        assert_eq!(wheel_up[0].code, KeyCode::Char('w'));
        let wheel_down = keys(b"\x1b[<65;10;5M");
        assert_eq!(wheel_down[0].code, KeyCode::Char('s'));

        // Clicks and releases are ignored.
        assert!(keys(b"\x1b[<0;10;5M").is_empty());
        assert!(keys(b"\x1b[<0;10;5m").is_empty());
    }
}
