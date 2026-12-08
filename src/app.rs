use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::auth::{self, AuthStatus};
use crate::catalog::{self, ModelInfo, ProviderId};
use crate::config::{self, Config};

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

pub struct Picker {
    pub selected: usize,
}

const EFFORTS: [&str; 3] = ["low", "medium", "high"];

pub struct App {
    pub screen: Screen,
    pub should_quit: bool,
    pub input: String,
    pub messages: Vec<ChatMessage>,
    pub provider: ProviderId,
    pub model: &'static str,
    pub path: String,
    pub effort: &'static str,
    pub auto_mode: bool,
    pub agents: u8,
    pub picker: Option<Picker>,
    pub auth_status: [AuthStatus; 3],
}

impl App {
    pub fn new() -> Self {
        let saved = config::load();
        let saved_provider = saved.provider.as_deref().and_then(ProviderId::from_slug);
        let provider = saved_provider.unwrap_or(ProviderId::OpencodeGo);
        let model = saved
            .model
            .as_deref()
            .and_then(|id| catalog::find_model(provider, id))
            .map(|model| model.id)
            .unwrap_or_else(|| catalog::default_model(provider).id);

        let mut messages = vec![
            ChatMessage {
                role: Role::System,
                text: "TUI shell is running. Provider selection is live; inference is not wired yet."
                    .into(),
            },
            ChatMessage {
                role: Role::Assistant,
                text: "Use /model to choose a provider and model. CLI flags also work: --provider and --model."
                    .into(),
            },
        ];

        if saved.provider.is_some() && saved_provider.is_none() {
            messages.push(ChatMessage {
                role: Role::System,
                text: "Ignoring unknown provider in config.toml.".into(),
            });
        }

        if saved.model.is_some()
            && catalog::find_model(provider, saved.model.as_deref().unwrap()).is_none()
        {
            messages.push(ChatMessage {
                role: Role::System,
                text: "Ignoring unknown model in config.toml.".into(),
            });
        }

        Self {
            screen: Screen::Splash,
            should_quit: false,
            input: String::new(),
            messages,
            provider,
            model,
            path: "~/".to_string(),
            effort: "medium",
            auto_mode: true,
            agents: 0,
            picker: None,
            auth_status: ProviderId::ALL.map(auth::status),
        }
    }

    pub fn apply_cli(&mut self, provider: Option<&str>, model: Option<&str>) -> Result<(), String> {
        let provider = match provider {
            Some(slug) => Some(ProviderId::from_slug(slug).ok_or_else(|| {
                format!("unknown provider '{slug}'. Use one of: opencode-go, claude, antigravity.")
            })?),
            None => None,
        };

        let selected = match (provider, model) {
            (None, None) => return Ok(()),
            (Some(provider), None) => catalog::default_model(provider),
            (Some(provider), Some(id)) => catalog::find_model(provider, id).ok_or_else(|| {
                format!("unknown model '{id}' for provider '{}'.", provider.slug())
            })?,
            (None, Some(id)) => {
                let matches: Vec<_> = catalog::models_matching(id).collect();
                match matches.as_slice() {
                    [] => {
                        return Err(format!("unknown model '{id}'. Use `dani --list-models`."));
                    }
                    [only] => *only,
                    _ => {
                        let providers = matches
                            .iter()
                            .map(|model| model.provider.slug())
                            .collect::<Vec<_>>()
                            .join(", ");
                        return Err(format!(
                            "model '{id}' exists in multiple providers ({providers}); pass --provider."
                        ));
                    }
                }
            }
        };

        self.select_model(selected, false);
        Ok(())
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        if self.picker.is_some() {
            self.handle_picker_key(key);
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
                KeyCode::Enter => self.submit(),
                KeyCode::BackTab => self.auto_mode = !self.auto_mode,
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Char(c)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    self.input.push(c);
                }
                _ => {}
            },
        }
    }

    fn handle_picker_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.picker = None,
            KeyCode::Up | KeyCode::Char('k') => self.move_picker(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_picker(1),
            KeyCode::Enter => self.accept_picker(),
            _ => {}
        }
    }

    fn move_picker(&mut self, delta: isize) {
        let Some(picker) = &mut self.picker else {
            return;
        };

        let len = catalog::MODELS.len() as isize;
        picker.selected = (picker.selected as isize + delta).rem_euclid(len) as usize;
    }

    fn open_picker(&mut self) {
        let selected = catalog::MODELS
            .iter()
            .position(|model| model.provider == self.provider && model.id == self.model)
            .unwrap_or(0);

        self.auth_status = ProviderId::ALL.map(auth::status);
        self.picker = Some(Picker { selected });
    }

    fn accept_picker(&mut self) {
        let Some(picker) = self.picker.take() else {
            return;
        };

        self.select_model(&catalog::MODELS[picker.selected], true);
    }

    fn select_model(&mut self, model: &'static ModelInfo, persist: bool) {
        self.provider = model.provider;
        self.model = model.id;

        let mut text = format!("Selected {} / {}.", model.provider.slug(), model.id);

        if persist {
            let config = Config {
                provider: Some(model.provider.slug().to_string()),
                model: Some(model.id.to_string()),
            };

            match config::save(&config) {
                Ok(()) => text.push_str(" Saved to config.toml."),
                Err(err) => text.push_str(&format!(" Could not save config: {err}")),
            }
        }

        self.system(text);
    }

    fn submit(&mut self) {
        let text = self.input.trim().to_string();
        if text.is_empty() {
            return;
        }

        self.input.clear();

        if text.starts_with('/') {
            self.run_command(&text);
            return;
        }

        self.messages.push(ChatMessage {
            role: Role::User,
            text: text.clone(),
        });
        self.messages.push(ChatMessage {
            role: Role::Assistant,
            text: format!(
                "Echo: {text}\n\nSelection is ready; inference is next. Current model: {} / {}.",
                self.provider.slug(),
                self.model
            ),
        });
    }

    fn run_command(&mut self, text: &str) {
        let mut parts = text.split_whitespace();
        let command = parts.next().unwrap_or("");
        let argument = parts.next();

        match command {
            "/model" | "/models" => self.command_model(argument),
            "/provider" => self.command_provider(argument),
            "/effort" => self.command_effort(argument),
            "/help" => self.system(
                "Commands: /model [provider/model], /provider [id], /effort [low|medium|high], /help, /quit."
                    .to_string(),
            ),
            "/quit" | "/exit" => self.should_quit = true,
            other => self.system(format!("Unknown command {other}. Try /help.")),
        }
    }

    fn command_model(&mut self, argument: Option<&str>) {
        let Some(target) = argument else {
            self.open_picker();
            return;
        };

        let result = if let Some((provider, model)) = target.split_once('/') {
            match ProviderId::from_slug(provider) {
                Some(provider) => catalog::find_model(provider, model).ok_or_else(|| {
                    format!(
                        "unknown model '{model}' for provider '{}'.",
                        provider.slug()
                    )
                }),
                None => Err(format!("unknown provider '{provider}'.")),
            }
        } else {
            let matches: Vec<_> = catalog::models_matching(target).collect();
            match matches.as_slice() {
                [only] => Ok(*only),
                [] => Err(format!("unknown model '{target}'.")),
                _ => Err(format!(
                    "model '{target}' exists in multiple providers; use provider/model."
                )),
            }
        };

        match result {
            Ok(model) => self.select_model(model, true),
            Err(err) => self.system(err),
        }
    }

    fn command_effort(&mut self, argument: Option<&str>) {
        let Some(value) = argument else {
            let index = EFFORTS
                .iter()
                .position(|effort| *effort == self.effort)
                .unwrap_or(1);
            self.effort = EFFORTS[(index + 1) % EFFORTS.len()];
            self.system(format!("Effort set to {}.", self.effort));
            return;
        };

        if let Some(effort) = EFFORTS.iter().find(|effort| **effort == value) {
            self.effort = effort;
            self.system(format!("Effort set to {}.", self.effort));
        } else {
            self.system(format!(
                "Unknown effort '{value}'. Use low, medium or high."
            ));
        }
    }

    fn command_provider(&mut self, argument: Option<&str>) {
        let Some(slug) = argument else {
            self.open_picker();
            return;
        };

        match ProviderId::from_slug(slug) {
            Some(provider) => self.select_model(catalog::default_model(provider), true),
            None => self.system(format!("Unknown provider '{slug}'.")),
        }
    }

    fn system(&mut self, text: String) {
        self.messages.push(ChatMessage {
            role: Role::System,
            text,
        });
    }
}
