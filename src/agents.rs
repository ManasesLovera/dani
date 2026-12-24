//! Agent definitions: the built-in ones and those from Markdown files.

use std::path::{Path, PathBuf};

use crate::catalog::{self, ModelInfo, ProviderId};
use crate::config;

/// Tools an agent may be given. Agents never start other agents, and report
/// back instead of asking the user.
const TOOLS: [&str; 8] = [
    "bash", "read_file", "write_file", "edit_file", "search_web", "fetch_web", "glob", "grep",
];
const READ_ONLY: [&str; 6] = ["bash", "read_file", "search_web", "fetch_web", "glob", "grep"];
const EFFORTS: [&str; 4] = ["low", "medium", "high", "xhigh"];

#[derive(Debug, Clone)]
pub struct AgentDef {
    pub name: String,
    pub description: String,
    pub prompt: String,
    /// None follows the main chat.
    pub model: Option<&'static ModelInfo>,
    pub effort: Option<&'static str>,
    pub tools: Vec<&'static str>,
    /// Works on a git branch and worktree of its own.
    pub worktree: bool,
    /// Judges earlier steps, and can send the task back to them.
    pub review: bool,
}

/// The part of a definition its conversation needs.
#[derive(Debug, Clone)]
pub struct AgentRole {
    pub name: String,
    pub prompt: String,
    pub tools: Vec<&'static str>,
}

fn built_in() -> Vec<AgentDef> {
    let agent = |name: &str, description: &str, prompt: &str, tools: &[&'static str]| AgentDef {
        name: name.to_string(),
        description: description.to_string(),
        prompt: prompt.to_string(),
        model: None,
        effort: None,
        tools: tools.to_vec(),
        worktree: false,
        review: false,
    };
    vec![
        agent(
            "general",
            "research and other work in the current folder",
            "Do the task and report what you found or changed.",
            &TOOLS,
        ),
        AgentDef {
            worktree: true,
            ..agent(
                "coder",
                "writes code on a git branch of its own",
                "Make the change the task asks for, following the conventions of the project. \
             Run the checks that cover it when the permission mode allows. You work in your \
             own git worktree on a branch named conventionally (`type/slug`, such as \
             `fix/login`). Commit your work on that branch using Conventional Commits \
             (`type(scope): summary`, such as `feat(tui): add jump to bottom`); never push, \
             merge or switch branches. Report what changed, what you checked and anything \
             left open.",
                &TOOLS,
            )
        },
        AgentDef {
            review: true,
            ..agent(
                "reviewer",
                "reviews what the previous step did and can send it back",
                "Check that the change does what the task asks and is correct. Read the \
                 surrounding code, not just the diff. Do not change any file. Report real \
                 problems with file and line, most serious first; leave out matters of taste.",
                &READ_ONLY,
            )
        },
    ]
}

/// The built-in agents, then the user's, then the project's; a later one
/// replaces an earlier one of the same name. Also returns what was wrong.
pub fn load(project: &Path, main: ProviderId) -> (Vec<AgentDef>, Vec<String>) {
    let mut agents = built_in();
    let mut problems = Vec::new();
    let user = config::config_path().and_then(|file| Some(file.parent()?.join("agents")));
    for folder in user.into_iter().chain([project.join(".dani").join("agents")]) {
        let mut files: Vec<PathBuf> = std::fs::read_dir(folder)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
            .collect();
        files.sort();
        for file in files {
            let stem = file.file_stem().unwrap_or_default().to_string_lossy().to_string();
            let parsed = std::fs::read_to_string(&file)
                .map_err(|err| err.to_string())
                .and_then(|text| parse(&stem, &text, main, &agents));
            match parsed {
                Ok(agent) => {
                    agents.retain(|known| known.name != agent.name);
                    agents.push(agent);
                }
                Err(problem) => problems.push(format!("Ignoring agent {}: {problem}", file.display())),
            }
        }
    }
    (agents, problems)
}

/// Reads `key: value` lines between `---` markers, then the prompt. Settings
/// left out come from the agent being replaced, or else from `general`.
fn parse(stem: &str, text: &str, main: ProviderId, known: &[AgentDef]) -> Result<AgentDef, String> {
    let text = text.replace("\r\n", "\n");
    let (settings, prompt) = text
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---"))
        .unwrap_or(("", &text));
    let pairs: Vec<(&str, &str)> = settings
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .map(|line| {
            line.split_once(':')
                .map(|(key, value)| (key.trim(), value.trim().trim_matches(['"', '\''])))
                .ok_or_else(|| format!("cannot read the line {line:?}"))
        })
        .collect::<Result<_, _>>()?;
    let get = |wanted: &str| pairs.iter().find(|(key, _)| *key == wanted).map(|(_, value)| *value);

    let name = get("name").unwrap_or(stem).to_string();
    if name.is_empty() || !name.chars().all(|ch| ch.is_alphanumeric() || "-_".contains(ch)) {
        return Err(format!("{name:?} is not a usable name"));
    }
    let base = known.iter().find(|agent| agent.name == name);
    let mut agent = base.cloned().unwrap_or_else(|| AgentDef {
        description: String::new(),
        ..built_in().remove(0)
    });
    agent.name = name;

    let mut provider = None;
    let mut model = None;
    for (key, value) in &pairs {
        let flag = || match *value {
            "true" | "yes" => Ok(true),
            "false" | "no" => Ok(false),
            _ => Err(format!("{key} must be true or false")),
        };
        match *key {
            "name" => {}
            "description" => agent.description = value.to_string(),
            "provider" => {
                provider = Some(
                    ProviderId::from_slug(value).ok_or_else(|| format!("unknown provider {value:?}"))?,
                );
            }
            "model" => model = Some(*value),
            "effort" => {
                let effort = EFFORTS.into_iter().find(|effort| effort == value);
                agent.effort = Some(effort.ok_or_else(|| format!("unknown effort {value:?}"))?);
            }
            "tools" => {
                agent.tools = value
                    .trim_matches(['[', ']'])
                    .split(',')
                    .map(str::trim)
                    .filter(|tool| !tool.is_empty())
                    .map(|tool| {
                        TOOLS
                            .into_iter()
                            .find(|known| *known == tool)
                            .ok_or_else(|| format!("unknown tool {tool:?}"))
                    })
                    .collect::<Result<_, _>>()?;
            }
            "worktree" => agent.worktree = flag()?,
            "review" => agent.review = flag()?,
            _ => return Err(format!("unknown setting {key:?}")),
        }
    }
    if provider.is_some() || model.is_some() {
        agent.model = Some(match (provider, model) {
            (Some(provider), None) => catalog::default_model(provider),
            (Some(provider), Some(id)) => catalog::find_model(provider, id)
                .ok_or_else(|| format!("{} has no model {id:?}", provider.label()))?,
            (None, model) => {
                let id = model.unwrap_or_default();
                catalog::find_model(main, id)
                    .or_else(|| catalog::models_matching(id).next())
                    .ok_or_else(|| format!("unknown model {id:?}"))?
            }
        });
    }
    let prompt = prompt.trim_start_matches('-').trim();
    if !prompt.is_empty() {
        agent.prompt = prompt.to_string();
    }
    Ok(agent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(name: &str, text: &str) -> Result<AgentDef, String> {
        parse(name, text, ProviderId::Claude, &built_in())
    }

    #[test]
    fn a_file_overrides_only_what_it_sets() {
        let agent = read("reviewer", "---\nprovider: opencode-go\neffort: high\n---\n\nBe strict.\n").unwrap();
        assert!(agent.review);
        assert_eq!(agent.model.unwrap().provider, ProviderId::OpencodeGo);
        assert_eq!(agent.effort, Some("high"));
        assert_eq!(agent.prompt, "Be strict.");

        let agent = read("docs", "---\ntools: read_file, edit_file\nworktree: true\n---\nWrite docs.").unwrap();
        assert_eq!(agent.tools, ["read_file", "edit_file"]);
        assert!(agent.worktree && !agent.review && agent.model.is_none());
    }

    #[test]
    fn mistakes_are_reported() {
        for text in [
            "---\ntools: spawn_agent\n---\nx",
            "---\nprovider: nope\n---\nx",
            "---\nmodel: nope\n---\nx",
            "---\nworktree: maybe\n---\nx",
            "---\nmodle: x\n---\nx",
        ] {
            assert!(read("docs", text).is_err(), "{text}");
        }
        assert!(read("a b", "x").is_err());
    }
}
