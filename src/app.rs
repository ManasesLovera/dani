use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Splash,
    Chat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    User,
    Assistant,
    System,
}

pub struct ChatMessage {
    pub role: Role,
    pub text: String,
}

pub struct App {
    pub screen: Screen,
    pub should_quit: bool,
    pub input: String,
    pub messages: Vec<ChatMessage>,
}

impl App {
    pub fn new() -> Self {
        Self {
            screen: Screen::Splash,
            should_quit: false,
            input: String::new(),
            messages: vec![
                ChatMessage {
                    role: Role::System,
                    text: "TUI shell is running. Model providers are not wired up yet.".into(),
                },
                ChatMessage {
                    role: Role::Assistant,
                    text: "Type a message to try the input.\n\nThe next step is connecting OpenCode Go, Claude and Antigravity to this UI.".into(),
                },
            ],
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        match self.screen {
            Screen::Splash => {
                if key.code == KeyCode::Esc {
                    self.should_quit = true;
                } else {
                    self.screen = Screen::Chat;
                }
            }
            Screen::Chat => match key.code {
                KeyCode::Esc => self.should_quit = true,
                KeyCode::Enter => self.send(),
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Char(c) => {
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                    {
                        self.input.push(c);
                    }
                }
                _ => {}
            },
        }
    }

    fn send(&mut self) {
        let text = self.input.trim().to_string();
        if text.is_empty() {
            return;
        }

        self.input.clear();
        self.messages.push(ChatMessage {
            role: Role::User,
            text: text.clone(),
        });
        self.messages.push(ChatMessage {
            role: Role::Assistant,
            text: format!(
                "Echo: {text}\n\nThis is still only the TUI shell. Connect a provider next and this becomes a real agent turn."
            ),
        });
    }
}
