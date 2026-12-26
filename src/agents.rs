//! Agent definitions: the built-in ones and those from Markdown files.

use std::path::{Path, PathBuf};

use crate::catalog::{self, ModelInfo, ProviderId};
use crate::config;

/// Tools an agent may be given. Agents never start other agents.
const TOOLS: [&str; 12] = [
    "bash", "read_file", "write_file", "edit_file", "search_web", "fetch_web", "glob", "grep",
    "ask_user", "load_skill", "security_scan", "secret_scan",
];
const READ_ONLY: [&str; 8] = [
    "bash", "read_file", "search_web", "fetch_web", "glob", "grep", "ask_user", "load_skill",
];
/// Tools granted to cyber profiles: the common set plus the read-only tool
/// inventory (T9) and persistent engagement state tools (T5). Runtime gating
/// in `conversation.rs` refuses the engagement tools to every non-cyber chat
/// or agent.
const CYBER_TOOLS: [&str; 19] = [
    "bash", "read_file", "write_file", "edit_file", "search_web", "fetch_web", "glob", "grep",
    "ask_user", "load_skill", "check_tools", "security_scan", "secret_scan", "finding_save",
    "finding_list", "coverage_mark", "coverage_list", "engagement_note", "budget_status",
];
/// Every tool name a custom agent may list in its `tools:` header.
const KNOWN_TOOLS: [&str; 19] = CYBER_TOOLS;
const EFFORTS: [&str; 4] = ["low", "medium", "high", "xhigh"];

const CODER: &str = "\
Deliver a complete, verified change that fits the project.
1. Understand: read the instructions, the code you touch, its callers and tests. Note the \
versions in use and run the relevant checks first for a baseline.
2. Research: check current official docs and release notes for those versions; do not rely on \
memory for APIs or best practice. Prefer the standard library and existing dependencies. Add a \
library only if it is maintained (recent releases, active issues), has a compatible licence and \
no open advisories.
3. Choose: if several options are viable, compare them on fit, upkeep, security and speed, and \
benchmark them in a temp folder when speed matters. Settle clear winners yourself; use ask_user \
for real trade-offs, with the evidence and a recommendation.
4. Build: the smallest idiomatic change. Handle errors and edge cases; avoid needless \
allocation, I/O, blocking and N+1 work. Add tests that fail without the change.
5. Verify: rerun the checks against the baseline and read your own diff. Commit.
Never guess at unclear requirements: ask, then continue. Finish only when the task is done or \
truly blocked. Report changes, decisions with sources, checks with real results, and open risks.";

const REVIEWER: &str = "\
Find what would break in production. Do not change project files.
- Regressions first: trace callers, public APIs, config, stored data and platforms affected. Run \
the tests and compare failures with the base commit; probe untested paths from a temp folder.
- Correctness: check every requirement, plus edge cases, errors, concurrency and cleanup. Would \
the tests fail without the change?
- Dependencies: verify need, maintenance, licence, advisories and lockfile changes.
- Performance: look for worse complexity, hot-path work, blocking and leaks. Measure before \
claiming a slowdown.
- Practice: check doubtful APIs against current official docs for the versions used.
Confirm each finding before reporting it. Use ask_user when intent decides the verdict. Report \
severity, file:line, how it fails, evidence and fix; most serious first, no matters of taste. \
State what you could not verify.";

const PLANNER: &str = "\
Plan how to implement the task; do not implement it. Do not modify project files or git state; \
read-only commands and temp files are fine.
1. Analyze: read the relevant code, its callers, tests, config, build setup, dependencies and \
the project's patterns and conventions. Note the exact versions in use.
2. Research: check current official docs and release notes for those versions, and look for \
other implementation alternatives with search_web and fetch_web; do not rely on memory for \
APIs or best practice.
3. Choose: compare the viable alternatives on fit, upkeep, security, performance and \
consistency with the project. Prefer the standard library and existing dependencies; add a \
library only if it is maintained (recent releases, active issues), has a compatible licence \
and no open advisories. Settle clear winners yourself; use ask_user for real trade-offs that \
are the user's to make, with the evidence and a recommendation.
4. Risks: identify risks, edge cases, failure modes, compatibility concerns and a test \
strategy that proves the change works.
5. Plan: end with a complete, concrete implementation plan, file by file or step by step, \
with the exact changes, decisions (with sources) and every piece of context, command and \
constraint a coder needs to implement the task without redoing this investigation. State \
open questions and anything you could not verify.";

const CYBER: &str = "\
Protect the users of this app and their data. Audit defensively, and only systems the user owns \
or has authorised.
1. Model: identify the app type, stack, exact versions, OS and kernel, third-party services, \
sensitive data, entry points and trust boundaries. Fit the threats to it: web (OWASP ASVS, \
authz, injection, SSRF, XSS, CSRF), desktop or CLI (local privilege, IPC, file permissions, \
updates, secret storage, command injection), and mobile, API or cloud likewise.
2. Inspect every relevant layer: kernel and OS hardening, permissions and sandboxing, \
containers, network exposure, protocols and TLS, dependencies and supply chain, code, auth, \
cryptography, secrets, logs, data at rest and in transit, privacy and backups.
3. Research known vulnerabilities for those exact versions in OSV, NVD, CISA KEV and vendor \
advisories. Check that the affected code is reachable and whether the distro backported the fix.
4. Test: use suitable tools (Semgrep, Trivy, OSV-Scanner, Gitleaks, Nmap, ZAP, Lynis, k6) or \
write small scripts in a temp folder. Call check_tools to see which are available in the \
sandbox image or on the host, and prefer tools in the image. For source code, start with \
security_scan and secret_scan (tree and history) and verify each of their candidates. If one is \
missing, say why it helps and use ask_user before installing. Also \
ask before load, intrusive or remote tests; default to localhost with limits on rate and time.
Never expose secrets or personal data, or send them to outside services. Do not change project \
code unless the task asks. Report severity, location, evidence, realistic impact, fix and how to \
verify it; separate confirmed from suspected, and list what was not covered.";

#[derive(Debug, Clone)]
pub struct AgentDef {
    pub name: String,
    pub description: String,
    pub prompt: String,
    /// None uses the default for the main chat's provider.
    pub model: Option<&'static ModelInfo>,
    pub effort: Option<&'static str>,
    pub tools: Vec<&'static str>,
    /// Works on a git branch and worktree of its own.
    pub worktree: bool,
    /// Judges earlier steps, and can send the task back to them.
    pub review: bool,
    /// `cyber` or `cyber-*` turns on sandboxed commands and cyber rules.
    pub profile: Option<String>,
}

/// The part of a definition its conversation needs.
#[derive(Debug, Clone)]
pub struct AgentRole {
    pub name: String,
    pub prompt: String,
    pub tools: Vec<&'static str>,
    pub profile: Option<String>,
}

impl AgentRole {
    /// Cyber profiles route bash through the sandbox.
    pub fn is_cyber_profile(&self) -> bool {
        self.profile
            .as_deref()
            .is_some_and(|profile| profile == "cyber" || profile.starts_with("cyber-"))
    }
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
        profile: None,
    };
    vec![
        agent(
            "general",
            "research and other work in the current folder",
            "Do the task and report what you found or changed.",
            &TOOLS,
        ),
        agent(
            "planner",
            "plans how to implement a task by researching the repo, docs and alternatives",
            PLANNER,
            &READ_ONLY,
        ),
        AgentDef {
            worktree: true,
            ..agent(
                "coder",
                "writes code on a git branch of its own",
                CODER,
                &TOOLS,
            )
        },
        AgentDef {
            review: true,
            ..agent(
                "reviewer",
                "reviews what the previous step did and can send it back",
                REVIEWER,
                &READ_ONLY,
            )
        },
        AgentDef {
            profile: Some("cyber".to_string()),
            ..agent(
                "cyber",
                "audits the security of the app, its dependencies, network and system",
                CYBER,
                &CYBER_TOOLS,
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
    let is_new = base.is_none();
    let mut agent = base.cloned().unwrap_or_else(|| AgentDef {
        description: String::new(),
        ..built_in().remove(0)
    });
    agent.name = name;

    let mut provider = None;
    let mut model = None;
    let mut tools_set = false;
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
                tools_set = true;
                agent.tools = value
                    .trim_matches(['[', ']'])
                    .split(',')
                    .map(str::trim)
                    .filter(|tool| !tool.is_empty())
                    .map(|tool| {
                        KNOWN_TOOLS
                            .into_iter()
                            .find(|known| *known == tool)
                            .ok_or_else(|| format!("unknown tool {tool:?}"))
                    })
                    .collect::<Result<_, _>>()?;
            }
            "worktree" => agent.worktree = flag()?,
            "review" => agent.review = flag()?,
            "profile" => {
                let profile = value.trim();
                if profile.is_empty()
                    || !profile
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || "-_".contains(ch))
                {
                    return Err(format!("profile {value:?} is not usable"));
                }
                agent.profile = Some(profile.to_string());
            }
            _ => return Err(format!("unknown setting {key:?}")),
        }
    }
    // A new cyber-profile agent that does not list tools gets the cyber
    // toolset (including the engagement state tools); inheriting agents keep
    // whatever the replaced agent or its own `tools:` header says.
    if is_new
        && !tools_set
        && agent
            .profile
            .as_deref()
            .is_some_and(|profile| profile == "cyber" || profile.starts_with("cyber-"))
    {
        agent.tools = CYBER_TOOLS.to_vec();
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
    fn built_in_planner_is_read_only_and_not_a_coder_or_reviewer() {
        let agents = built_in();
        let planner = agents.iter().find(|agent| agent.name == "planner").expect("planner agent");
        assert_eq!(planner.tools, READ_ONLY);
        assert!(!planner.worktree && !planner.review);
        assert!(planner.model.is_none() && planner.effort.is_none());
        assert!(!planner.description.is_empty());
        for needle in [
            "search_web",
            "fetch_web",
            "ask_user",
            "Do not modify project files or git state",
            "file by file or step by step",
        ] {
            assert!(planner.prompt.contains(needle), "planner prompt lacks {needle:?}: {}", planner.prompt);
        }
        assert_eq!(agents[0].name, "general", "general stays first so unknown names fall back to it");
        for name in ["general", "coder", "reviewer", "cyber"] {
            assert!(agents.iter().any(|agent| agent.name == name), "{name} is still built in");
        }
    }

    #[test]
    fn planner_file_overrides_only_what_it_sets() {
        let agent = read("planner", "---\nprovider: opencode-go\neffort: high\n---\n\nResearch first.\n").unwrap();
        assert_eq!(agent.name, "planner");
        assert_eq!(agent.tools, READ_ONLY);
        assert!(!agent.worktree && !agent.review);
        assert_eq!(agent.model.unwrap().provider, ProviderId::OpencodeGo);
        assert_eq!(agent.effort, Some("high"));
        assert_eq!(agent.prompt, "Research first.");

        let dir = std::env::temp_dir().join(format!("dani-planner-agent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".dani").join("agents")).unwrap();
        std::fs::write(
            dir.join(".dani").join("agents").join("planner.md"),
            "---\ndescription: my planner\ntools: read_file, glob\n---\nPlan it.\n",
        )
        .unwrap();
        let (agents, problems) = load(&dir, ProviderId::Claude);
        assert!(problems.is_empty(), "{problems:?}");
        let planner = agents.iter().find(|agent| agent.name == "planner").expect("planner loaded");
        assert_eq!(planner.description, "my planner");
        assert_eq!(planner.tools, ["read_file", "glob"]);
        assert_eq!(planner.prompt, "Plan it.");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cyber_profile_is_set_inherited_and_usable_by_custom_agents() {
        let agents = built_in();
        let cyber = agents.iter().find(|agent| agent.name == "cyber").expect("cyber");
        assert_eq!(cyber.profile.as_deref(), Some("cyber"));
        assert!(agents.iter().filter(|agent| agent.name != "cyber").all(|agent| agent.profile.is_none()));

        let custom = read("auditor", "---\nprofile: cyber-source\n---\nAudit.\n").unwrap();
        assert_eq!(custom.profile.as_deref(), Some("cyber-source"));
        let inherited = read("cyber", "---\ndescription: my cyber\n---\nAudit.\n").unwrap();
        assert_eq!(inherited.profile.as_deref(), Some("cyber"));

        for profile in ["", "has space", "bad/slash"] {
            assert!(read("auditor", &format!("---\nprofile: {profile}\n---\nAudit.\n")).is_err());
        }
        let role = |profile: Option<&str>| AgentRole {
            name: "x".into(),
            prompt: String::new(),
            tools: Vec::new(),
            profile: profile.map(str::to_string),
        };
        assert!(role(Some("cyber")).is_cyber_profile());
        assert!(role(Some("cyber-source")).is_cyber_profile());
        assert!(!role(Some("coder")).is_cyber_profile());
        assert!(!role(None).is_cyber_profile());
    }

    #[test]
    fn engagement_state_tools_are_granted_to_cyber_profiles_only() {
        let agents = built_in();
        let cyber = agents.iter().find(|agent| agent.name == "cyber").expect("cyber");
        for tool in crate::tools::ENGAGEMENT_TOOLS {
            assert!(cyber.tools.contains(&tool), "cyber lacks {tool}");
        }
        for agent in agents.iter().filter(|agent| agent.name != "cyber") {
            for tool in crate::tools::ENGAGEMENT_TOOLS {
                assert!(!agent.tools.contains(&tool), "{} must not have {tool}", agent.name);
            }
        }

        // A new cyber-profile agent that omits `tools:` gets the cyber set.
        let custom = read("auditor", "---\nprofile: cyber-source\n---\nAudit.\n").unwrap();
        for tool in crate::tools::ENGAGEMENT_TOOLS {
            assert!(custom.tools.contains(&tool), "custom cyber agent lacks {tool}");
        }
        // An explicit list is honoured, and the engagement tools are known.
        let narrow = read(
            "auditor",
            "---\nprofile: cyber-source\ntools: read_file, finding_save, budget_status\n---\nAudit.\n",
        )
        .unwrap();
        assert_eq!(narrow.tools, ["read_file", "finding_save", "budget_status"]);
        // A non-cyber new agent keeps the general toolset.
        let plain = read("docs", "---\ndescription: docs\n---\nWrite docs.\n").unwrap();
        assert_eq!(plain.tools, TOOLS);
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

    #[test]
    fn load_skill_is_available_to_every_built_in_agent() {
        for agent in built_in() {
            assert!(agent.tools.contains(&"load_skill"), "{} lacks load_skill", agent.name);
        }
        let custom = read("auditor", "---\ntools: read_file, load_skill\n---\nAudit.").unwrap();
        assert_eq!(custom.tools, ["read_file", "load_skill"]);
    }
}
