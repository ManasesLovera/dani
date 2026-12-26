//! Cyber knowledge and skill library (T7): embedded Markdown playbooks.
//!
//! Skills are small, composable Markdown files with `key: value` frontmatter
//! (`name`, `description`, `category`, `tags`, `triggers`) followed by a body,
//! using the same frontmatter format as agent files in `agents.rs`.
//!
//! Built-in skills are embedded with `include_str!` from
//! `assets/cyber/skills/**` and indexed on every load (cheap: embedded strings
//! plus at most two directory reads). User skills in
//! `$XDG_CONFIG_HOME/dani/skills` (`~/.config/dani/skills` by default) and
//! project skills in `<project>/.dani/skills` are flat `<name>.md` files that
//! replace earlier skills of the same name (built-ins, then user, then
//! project), inheriting any setting or body they omit.
//!
//! The model loads a skill on demand with the read-only `load_skill` tool, by
//! exact name or by keyword/tag query, and cyber prompts list the library so
//! the model knows what it can load.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::config;

/// Most characters one `load_skill` result may return.
const MAX_OUTPUT: usize = 20_000;
const TRUNCATED: &str = "\n[skill truncated]";

/// Embedded skills as (path relative to `assets/cyber/skills`, content).
/// A test checks this table lists every Markdown asset exactly once.
const BUILTIN: &[(&str, &str)] = &[
    (
        "playbook/api-testing.md",
        include_str!("../assets/cyber/skills/playbook/api-testing.md"),
    ),
    (
        "playbook/blackbox-web.md",
        include_str!("../assets/cyber/skills/playbook/blackbox-web.md"),
    ),
    (
        "playbook/deployed-app.md",
        include_str!("../assets/cyber/skills/playbook/deployed-app.md"),
    ),
    (
        "playbook/load-testing.md",
        include_str!("../assets/cyber/skills/playbook/load-testing.md"),
    ),
    (
        "playbook/negative-controls.md",
        include_str!("../assets/cyber/skills/playbook/negative-controls.md"),
    ),
    (
        "playbook/recall-first.md",
        include_str!("../assets/cyber/skills/playbook/recall-first.md"),
    ),
    (
        "playbook/source-audit.md",
        include_str!("../assets/cyber/skills/playbook/source-audit.md"),
    ),
    (
        "playbook/triage.md",
        include_str!("../assets/cyber/skills/playbook/triage.md"),
    ),
    ("report/cvss.md", include_str!("../assets/cyber/skills/report/cvss.md")),
    (
        "report/report-template.md",
        include_str!("../assets/cyber/skills/report/report-template.md"),
    ),
    (
        "stack/docker-k8s.md",
        include_str!("../assets/cyber/skills/stack/docker-k8s.md"),
    ),
    ("stack/go.md", include_str!("../assets/cyber/skills/stack/go.md")),
    ("stack/js-ts.md", include_str!("../assets/cyber/skills/stack/js-ts.md")),
    (
        "stack/python.md",
        include_str!("../assets/cyber/skills/stack/python.md"),
    ),
    ("stack/rust.md", include_str!("../assets/cyber/skills/stack/rust.md")),
    ("tool/curl.md", include_str!("../assets/cyber/skills/tool/curl.md")),
    (
        "tool/gitleaks.md",
        include_str!("../assets/cyber/skills/tool/gitleaks.md"),
    ),
    ("tool/nmap.md", include_str!("../assets/cyber/skills/tool/nmap.md")),
    (
        "tool/openssl.md",
        include_str!("../assets/cyber/skills/tool/openssl.md"),
    ),
    (
        "tool/osv-scanner.md",
        include_str!("../assets/cyber/skills/tool/osv-scanner.md"),
    ),
    (
        "tool/semgrep.md",
        include_str!("../assets/cyber/skills/tool/semgrep.md"),
    ),
    ("tool/trivy.md", include_str!("../assets/cyber/skills/tool/trivy.md")),
    (
        "tool/zap-baseline.md",
        include_str!("../assets/cyber/skills/tool/zap-baseline.md"),
    ),
    (
        "vuln/auth-session.md",
        include_str!("../assets/cyber/skills/vuln/auth-session.md"),
    ),
    ("vuln/authz.md", include_str!("../assets/cyber/skills/vuln/authz.md")),
    (
        "vuln/container-os.md",
        include_str!("../assets/cyber/skills/vuln/container-os.md"),
    ),
    ("vuln/csrf.md", include_str!("../assets/cyber/skills/vuln/csrf.md")),
    (
        "vuln/db-exposure.md",
        include_str!("../assets/cyber/skills/vuln/db-exposure.md"),
    ),
    (
        "vuln/dependency-sca.md",
        include_str!("../assets/cyber/skills/vuln/dependency-sca.md"),
    ),
    (
        "vuln/injection-command.md",
        include_str!("../assets/cyber/skills/vuln/injection-command.md"),
    ),
    (
        "vuln/injection-sql.md",
        include_str!("../assets/cyber/skills/vuln/injection-sql.md"),
    ),
    (
        "vuln/injection-template.md",
        include_str!("../assets/cyber/skills/vuln/injection-template.md"),
    ),
    (
        "vuln/path-traversal.md",
        include_str!("../assets/cyber/skills/vuln/path-traversal.md"),
    ),
    (
        "vuln/secrets.md",
        include_str!("../assets/cyber/skills/vuln/secrets.md"),
    ),
    ("vuln/ssrf.md", include_str!("../assets/cyber/skills/vuln/ssrf.md")),
    ("vuln/tls.md", include_str!("../assets/cyber/skills/vuln/tls.md")),
    ("vuln/xss.md", include_str!("../assets/cyber/skills/vuln/xss.md")),
];

/// Where a skill came from; project and user files override built-ins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Builtin,
    User(PathBuf),
    Project(PathBuf),
}

impl Source {
    pub fn label(&self) -> String {
        match self {
            Source::Builtin => "built-in".to_string(),
            Source::User(path) => format!("user {}", path.display()),
            Source::Project(path) => format!("project {}", path.display()),
        }
    }
}

/// One loaded skill.
#[derive(Debug, Clone)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub category: String,
    pub tags: Vec<String>,
    pub triggers: Vec<String>,
    pub body: String,
    pub source: Source,
}

/// All skills indexed for a project, plus any files that could not be parsed.
#[derive(Debug, Clone, Default)]
pub struct Library {
    pub skills: Vec<Skill>,
    pub problems: Vec<String>,
}

impl Library {
    /// Indexes built-in skills, then the user's, then the project's overrides.
    pub fn load(project: &Path) -> Self {
        let mut library = Self::default();
        for (path, text) in BUILTIN {
            let stem = Path::new(path)
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or(path);
            match parse(stem, text, &library.skills, Source::Builtin) {
                Ok(skill) => library.insert(skill),
                Err(problem) => {
                    library.problems.push(format!("Ignoring skill {path}: {problem}"));
                }
            }
        }

        let user = config::config_dir().map(|dir| dir.join("skills"));
        let project_dir = project.join(".dani").join("skills");
        let folders = user
            .into_iter()
            .map(|folder| (folder, false))
            .chain(std::iter::once((project_dir, true)));
        for (folder, is_project) in folders {
            let mut files: Vec<PathBuf> = std::fs::read_dir(folder)
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
                .collect();
            files.sort();
            for file in files {
                let stem = file
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                let source = if is_project {
                    Source::Project(file.clone())
                } else {
                    Source::User(file.clone())
                };
                let parsed = std::fs::read_to_string(&file)
                    .map_err(|err| err.to_string())
                    .and_then(|text| parse(&stem, &text, &library.skills, source));
                match parsed {
                    Ok(skill) => library.insert(skill),
                    Err(problem) => library
                        .problems
                        .push(format!("Ignoring skill {}: {problem}", file.display())),
                }
            }
        }
        library
    }

    /// Looks a skill up by name, ignoring case, a `dir/` prefix and `.md`.
    pub fn get(&self, name: &str) -> Option<&Skill> {
        let wanted = normalize_name(name);
        self.skills.iter().find(|skill| skill.name == wanted)
    }

    /// Replaces an earlier skill of the same name, so later sources win.
    fn insert(&mut self, skill: Skill) {
        self.skills.retain(|known| known.name != skill.name);
        self.skills.push(skill);
    }

    /// Skills matching `query` over name, tags, triggers and description,
    /// best first. Ties sort by name so results are deterministic.
    pub fn search(&self, query: &str) -> Vec<(&Skill, u32)> {
        let query_tokens = tokens(query);
        if query_tokens.is_empty() {
            return Vec::new();
        }
        let phrase = query_tokens.join(" ");
        let contains_phrase = |text: &str| {
            let words = tokens(text).join(" ");
            words
                .strip_prefix(&phrase)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
                || words.contains(&format!(" {phrase} "))
        };
        let mut scored: Vec<(&Skill, u32)> = self
            .skills
            .iter()
            .filter_map(|skill| {
                let mut score = 0u32;
                let name_tokens = tokens(&skill.name);
                let tag_tokens: Vec<String> =
                    skill.tags.iter().flat_map(|tag| tokens(tag)).collect();
                let trigger_tokens: Vec<String> =
                    skill.triggers.iter().flat_map(|trigger| tokens(trigger)).collect();
                let description_tokens = tokens(&skill.description);

                if contains_phrase(&skill.name) {
                    score += 20;
                }
                if contains_phrase(&skill.description) {
                    score += 8;
                }
                if skill.tags.iter().any(|tag| contains_phrase(tag)) {
                    score += 12;
                }
                if skill.triggers.iter().any(|trigger| contains_phrase(trigger)) {
                    score += 10;
                }
                for token in &query_tokens {
                    if name_tokens.contains(token) {
                        score += 6;
                    }
                    if tag_tokens.contains(token) {
                        score += 5;
                    }
                    if trigger_tokens.contains(token) {
                        score += 4;
                    }
                    if description_tokens.contains(token) {
                        score += 3;
                    }
                }
                (score > 0).then_some((skill, score))
            })
            .collect();
        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.name.cmp(&b.0.name)));
        scored
    }

    /// Answers a `load_skill` call: `name` wins when both are given.
    pub fn answer(&self, name: Option<&str>, query: Option<&str>) -> String {
        if let Some(name) = name.map(str::trim).filter(|name| !name.is_empty()) {
            return self.load_named(name);
        }
        if let Some(query) = query.map(str::trim).filter(|query| !query.is_empty()) {
            return self.search_answer(query);
        }
        self.usage()
    }

    fn load_named(&self, raw: &str) -> String {
        let name = normalize_name(raw);
        if let Some(skill) = self.get(&name) {
            return self.render(skill);
        }
        let mut message = format!("Error: no skill named \"{name}\".\n");
        let hits = self.search(&name);
        if hits.is_empty() {
            message.push_str(
                "No close matches. Search with load_skill {\"query\": \"<keywords>\"}, or load \
                 a name from the skill library in the system prompt.\n",
            );
        } else {
            message.push_str("Closest skills:\n");
            for (skill, _) in hits.iter().take(5) {
                message.push_str(&self.roster_line(skill));
                message.push('\n');
            }
            message.push_str(
                "Load one with load_skill {\"name\": \"<name>\"}, or search with {\"query\": \
                 \"<keywords>\"}.\n",
            );
        }
        message
    }

    fn search_answer(&self, query: &str) -> String {
        let hits = self.search(query);
        let Some((top, score)) = hits.first() else {
            return format!("No skill matches query {query:?}. {}", self.usage());
        };
        let second = hits.get(1).map(|(_, score)| *score).unwrap_or(0);
        if hits.len() == 1 || (*score >= 8 && *score >= second.saturating_mul(2)) {
            return self.render(top);
        }
        let mut answer = format!("Several skills match {query:?}. Load one by name:\n");
        for (skill, _) in hits.iter().take(8) {
            answer.push_str(&self.roster_line(skill));
            answer.push('\n');
        }
        answer.push_str("Call load_skill {\"name\": \"<name>\"} to load a skill.\n");
        answer
    }

    fn roster_line(&self, skill: &Skill) -> String {
        format!(
            "- {} ({}) — {} [{}]",
            skill.name,
            skill.category,
            skill.description,
            skill.tags.join(", ")
        )
    }

    fn usage(&self) -> String {
        let mut names: Vec<&str> = self.skills.iter().map(|skill| skill.name.as_str()).collect();
        names.sort_unstable();
        let examples: Vec<&str> = ["authz", "ssrf", "cvss"]
            .into_iter()
            .filter(|name| names.contains(name))
            .collect();
        let examples: Vec<&str> = if examples.is_empty() {
            names.iter().take(3).copied().collect()
        } else {
            examples
        };
        let example = match examples.as_slice() {
            [] => "{\"query\": \"<keywords>\"}".to_string(),
            [one] => format!("{{\"name\": \"{one}\"}}"),
            [one, two, ..] => format!("{{\"name\": \"{one}\"}} or {{\"query\": \"{two}\"}}"),
        };
        format!(
            "Error: load_skill needs a name or a query, for example {example}. Use {{\"query\": \
             \"<keywords>\"}} to search {} skills.",
            self.skills.len()
        )
    }

    fn render(&self, skill: &Skill) -> String {
        let tags = if skill.tags.is_empty() {
            String::new()
        } else {
            format!(" — tags: {}", skill.tags.join(", "))
        };
        let mut text = format!(
            "Skill: {} — category: {} — source: {}{}\n{}\n\n{}\n",
            skill.name,
            skill.category,
            skill.source.label(),
            tags,
            skill.description,
            skill.body
        );
        let related = self.related(skill);
        if !related.is_empty() {
            let names: Vec<&str> = related.iter().map(|other| other.name.as_str()).collect();
            text.push_str(&format!(
                "\nRelated skills (shared tags): {}\n",
                names.join(", ")
            ));
        }
        cap_output(text)
    }

    /// Up to four other skills sharing the most tags with `skill`.
    fn related<'a>(&'a self, skill: &Skill) -> Vec<&'a Skill> {
        let mut scored: Vec<(&Skill, usize)> = self
            .skills
            .iter()
            .filter(|other| other.name != skill.name)
            .filter_map(|other| {
                let shared = other
                    .tags
                    .iter()
                    .filter(|tag| skill.tags.contains(tag))
                    .count();
                (shared > 0).then_some((other, shared))
            })
            .collect();
        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.name.cmp(&b.0.name)));
        scored.into_iter().take(4).map(|(skill, _)| skill).collect()
    }
}

/// Runs the `load_skill` tool in `project`.
pub fn execute(name: Option<&str>, query: Option<&str>, project: &Path) -> String {
    Library::load(project).answer(name, query)
}

/// Deterministic skill hints for cyber prompts: how to load skills plus every
/// skill grouped by category. No clock or randomness, so prompt caches reuse.
pub fn prompt_block(project: &Path) -> String {
    let library = Library::load(project);
    let mut by_category: BTreeMap<&str, Vec<&Skill>> = BTreeMap::new();
    for skill in &library.skills {
        by_category
            .entry(skill.category.as_str())
            .or_default()
            .push(skill);
    }
    let mut block = String::from(
        "Security skill library: load focused playbooks on demand with load_skill \
         {\"name\": \"<name>\"} or search with load_skill {\"query\": \"<keywords>\"}. Skills \
         cover vulnerability classes, stacks, tool syntax, scenario playbooks, negative \
         controls, CVSS and report templates. Project skills in .dani/skills and user skills \
         in ~/.config/dani/skills replace built-in skills of the same name; read them with \
         glob/grep if you need the full text. Load the skills that fit the target before \
         testing, and keep them composable.\nSkills by category:\n",
    );
    for (category, mut skills) in by_category {
        skills.sort_by(|a, b| a.name.cmp(&b.name));
        block.push_str(&format!("{category}:\n"));
        for skill in skills {
            block.push_str(&format!(
                "- {} — {} [{}]\n",
                skill.name,
                skill.description,
                skill.tags.join(", ")
            ));
        }
    }
    block
}

/// Trims whitespace and lowercases a skill name, dropping any directory prefix
/// and a trailing `.md`.
pub fn normalize_name(name: &str) -> String {
    let lowered = name.trim().to_ascii_lowercase();
    let base = lowered.rsplit(['/', '\\']).next().unwrap_or(&lowered);
    base.strip_suffix(".md").unwrap_or(base).trim().to_string()
}

/// Reads `key: value` lines between `---` markers, then the body. Settings and
/// a non-empty body left out come from the skill being replaced.
fn parse(stem: &str, text: &str, known: &[Skill], source: Source) -> Result<Skill, String> {
    let text = text.replace("\r\n", "\n");
    let (settings, body) = text
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---"))
        .unwrap_or(("", &text));
    let pairs: Vec<(&str, &str)> = settings
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.split_once(':')
                .map(|(key, value)| (key.trim(), value.trim().trim_matches(['"', '\''])))
                .ok_or_else(|| format!("cannot read the line {line:?}"))
        })
        .collect::<Result<_, _>>()?;
    let get = |wanted: &str| {
        pairs
            .iter()
            .find(|(key, _)| *key == wanted)
            .map(|(_, value)| *value)
    };

    let name = get("name").unwrap_or(stem).trim().to_ascii_lowercase();
    if name.is_empty() || !name.chars().all(|ch| ch.is_alphanumeric() || "-_".contains(ch)) {
        return Err(format!("{name:?} is not a usable name"));
    }
    let base = known.iter().find(|skill| skill.name == name);
    let mut skill = base.cloned().unwrap_or_else(|| Skill {
        name: name.clone(),
        description: String::new(),
        category: "general".to_string(),
        tags: Vec::new(),
        triggers: Vec::new(),
        body: String::new(),
        source: source.clone(),
    });
    skill.name = name;
    skill.source = source;

    for (key, value) in &pairs {
        match *key {
            "name" => {}
            "description" => skill.description = value.to_string(),
            "category" => {
                let category = value.trim().to_ascii_lowercase();
                if category.is_empty()
                    || !category
                        .chars()
                        .all(|ch| ch.is_alphanumeric() || "-_".contains(ch))
                {
                    return Err(format!("category {value:?} is not usable"));
                }
                skill.category = category;
            }
            "tags" => skill.tags = list(value),
            "triggers" => skill.triggers = list(value),
            _ => return Err(format!("unknown setting {key:?}")),
        }
    }
    let body = body.trim();
    if !body.is_empty() {
        skill.body = body.to_string();
    }
    if skill.description.is_empty() {
        skill.description = first_line(&skill.body).unwrap_or_else(|| skill.name.clone());
    }
    Ok(skill)
}

/// Comma-separated list, allowing optional `[` `]` brackets; trimmed,
/// lowercased and deduplicated in order.
fn list(value: &str) -> Vec<String> {
    let mut items = Vec::new();
    for item in value.trim().trim_matches(['[', ']']).split(',') {
        let item = item
            .trim()
            .trim_matches(['"', '\''])
            .to_ascii_lowercase();
        if !item.is_empty() && !items.contains(&item) {
            items.push(item);
        }
    }
    items
}

/// First non-empty body line without Markdown heading marks, for a skill with
/// no description.
fn first_line(body: &str) -> Option<String> {
    let line = body.lines().map(str::trim).find(|line| !line.is_empty())?;
    let line = line.trim_start_matches('#').trim();
    let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    (!line.is_empty()).then_some(line)
}

fn tokens(text: &str) -> Vec<String> {
    text.split(|ch: char| !ch.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn cap_output(mut text: String) -> String {
    if text.chars().count() <= MAX_OUTPUT {
        return text;
    }
    let keep = MAX_OUTPUT - TRUNCATED.chars().count();
    let mut capped: String = text.chars().take(keep).collect();
    capped.push_str(TRUNCATED);
    text = capped;
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("dani-skills-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn user_skills() -> PathBuf {
        let dir = config::config_dir().expect("test config dir").join("skills");
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn builtin_index_looks_up_by_name_tag_and_query() {
        let project = temp("lookup");
        let library = Library::load(&project);
        assert!(library.problems.is_empty(), "{:?}", library.problems);

        for name in ["authz", "AUTHZ", "vuln/authz.md", " authz.md "] {
            let skill = library.get(name).unwrap_or_else(|| panic!("missing {name:?}"));
            assert_eq!(skill.name, "authz");
            assert_eq!(skill.source, Source::Builtin);
            assert!(skill.body.contains("Authorization and access control"));
        }
        assert!(library.get("definitely-missing").is_none());

        let top = |query: &str| {
            library
                .search(query)
                .first()
                .map(|(skill, _)| skill.name.clone())
        };
        assert_eq!(top("idor").as_deref(), Some("authz"));
        assert_eq!(top("authentication").as_deref(), Some("auth-session"));
        assert_eq!(top("ssrf").as_deref(), Some("ssrf"));
        assert_eq!(top("dependency cve").as_deref(), Some("dependency-sca"));
        assert_eq!(top("sql injection").as_deref(), Some("injection-sql"));
        assert_eq!(top("negative control").as_deref(), Some("negative-controls"));

        // A dominant query loads the skill directly, with source and related
        // skills for composability.
        let loaded = library.answer(None, Some("sql injection"));
        assert!(
            loaded.starts_with("Skill: injection-sql — category: vuln — source: built-in"),
            "{loaded}"
        );
        assert!(loaded.contains("Related skills (shared tags):"), "{loaded}");
        assert!(loaded.contains("injection-command"), "{loaded}");

        // Several equally good hits return a bounded roster instead.
        let roster = library.answer(None, Some("injection"));
        for name in ["injection-sql", "injection-command", "injection-template"] {
            assert!(roster.contains(name), "{roster}");
        }
        assert!(roster.contains("load_skill {\"name\": \"<name>\"}"), "{roster}");
        assert!(roster.lines().count() <= 14, "{roster}");

        // Name wins over query when both are given.
        let named = library.answer(Some("ssrf"), Some("xss"));
        assert!(named.starts_with("Skill: ssrf — "), "{named}");

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn missing_skill_and_empty_lookup_errors_are_actionable() {
        let project = temp("missing");
        let library = Library::load(&project);

        let missing = library.answer(Some("nope-nope"), None);
        assert!(missing.starts_with("Error: no skill named \"nope-nope\""), "{missing}");
        assert!(missing.contains("load_skill"), "{missing}");

        let near = library.answer(Some("auth"), None);
        assert!(near.starts_with("Error: no skill named \"auth\""), "{near}");
        assert!(near.contains("auth-session"), "{near}");
        assert!(near.contains("Closest skills:"), "{near}");

        for answer in [
            library.answer(None, None),
            library.answer(Some("  "), Some("")),
            library.answer(None, Some("zzzz-unknown")),
        ] {
            assert!(answer.contains("load_skill"), "{answer}");
        }
        let usage = library.answer(None, None);
        assert!(usage.starts_with("Error: load_skill needs a name or a query"), "{usage}");
        assert!(usage.contains("\"name\": \"authz\""), "{usage}");
        assert!(usage.contains("search 37 skills"), "{usage}");

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn user_and_project_overrides_win_and_inherit_omitted_fields() {
        let project = temp("overrides");
        let user = user_skills();
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(
            user.join("authz.md"),
            "---\ndescription: user authz override\n---\nUser body.\n",
        )
        .unwrap();

        let library = Library::load(&project);
        assert!(library.problems.is_empty(), "{:?}", library.problems);
        let skill = library.get("authz").unwrap();
        assert_eq!(skill.description, "user authz override");
        assert_eq!(skill.body, "User body.");
        assert_eq!(skill.source, Source::User(user.join("authz.md")));
        // Omitted category, tags and triggers come from the built-in.
        assert_eq!(skill.category, "vuln");
        assert!(skill.tags.contains(&"idor".to_string()), "{:?}", skill.tags);
        assert!(skill.triggers.contains(&"authorization".to_string()));

        let project_skills = project.join(".dani").join("skills");
        std::fs::create_dir_all(&project_skills).unwrap();
        let project_file = project_skills.join("authz.md");
        std::fs::write(
            &project_file,
            "---\ndescription: project authz override\n---\nProject body.\n",
        )
        .unwrap();
        let library = Library::load(&project);
        assert!(library.problems.is_empty(), "{:?}", library.problems);
        let skill = library.get("authz").unwrap();
        assert_eq!(skill.description, "project authz override");
        assert_eq!(skill.body, "Project body.");
        assert_eq!(skill.source, Source::Project(project_file));
        assert!(skill.tags.contains(&"idor".to_string()));

        // A new skill defaults its category, derives its description from the
        // first body line, and normalizes list settings.
        std::fs::write(
            project_skills.join("custom.md"),
            "---\ncategory: custom\ntags: [Custom, custom, Two]\ntriggers: When Needed, when needed\n---\n# Custom heading\n\nBody.\n",
        )
        .unwrap();
        let library = Library::load(&project);
        let custom = library.get("custom").unwrap();
        assert_eq!(custom.description, "Custom heading");
        assert_eq!(custom.category, "custom");
        assert_eq!(custom.tags, ["custom", "two"]);
        assert_eq!(custom.triggers, ["when needed"]);
        assert!(custom.body.contains("Body."));

        // Unparsable files are reported and skipped, not fatal.
        std::fs::write(
            project_skills.join("broken.md"),
            "---\nunknown_key: x\n---\nbody\n",
        )
        .unwrap();
        std::fs::write(project_skills.join("bad name.md"), "body\n").unwrap();
        let library = Library::load(&project);
        assert_eq!(library.problems.len(), 2, "{:?}", library.problems);
        assert!(library.problems.iter().any(|p| p.contains("unknown setting \"unknown_key\"")));
        assert!(library.problems.iter().any(|p| p.contains("not a usable name")));
        assert!(library.get("broken").is_none());
        assert!(library.get("custom").is_some());

        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&user);
    }

    #[test]
    fn oversized_overrides_are_capped_on_a_char_boundary() {
        let project = temp("oversized");
        let dir = project.join(".dani").join("skills");
        std::fs::create_dir_all(&dir).unwrap();
        let body = "é".repeat(30_000);
        std::fs::write(
            dir.join("huge.md"),
            format!("---\ndescription: huge skill\n---\n{body}\n"),
        )
        .unwrap();
        let answer = execute(Some("huge"), None, &project);
        assert!(answer.starts_with("Skill: huge — "), "{}", &answer[..40.min(answer.len())]);
        assert!(answer.contains("[skill truncated]"), "missing truncation marker");
        assert!(answer.chars().count() <= MAX_OUTPUT, "{}", answer.chars().count());
        assert!(answer.chars().count() > MAX_OUTPUT - 100);
        // The body is UTF-8 and cut on a character boundary, so it is valid.
        assert!(answer.is_char_boundary(answer.len()));
        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn prompt_block_is_deterministic_and_grouped_by_category() {
        let project = temp("prompt");
        let first = prompt_block(&project);
        let second = prompt_block(&project);
        assert_eq!(first, second);
        assert!(first.contains("load_skill"), "{first}");
        assert!(first.contains(".dani/skills") && first.contains("~/.config/dani/skills"));
        for (category, next) in [
            ("playbook:", "report:"),
            ("report:", "stack:"),
            ("stack:", "tool:"),
            ("tool:", "vuln:"),
        ] {
            let at = first.find(category).unwrap_or_else(|| panic!("no {category}"));
            let later = first.find(next).unwrap_or_else(|| panic!("no {next}"));
            assert!(at < later, "{category} must come before {next}");
        }
        for needle in [
            "- authz — ",
            "- ssrf — ",
            "- injection-sql — ",
            "- cvss — ",
            "- negative-controls — ",
            "- curl — ",
            "- rust — ",
        ] {
            assert!(first.contains(needle), "prompt lacks {needle:?}");
        }
        assert!(first.find("- api-testing — ").unwrap() < first.find("- blackbox-web — ").unwrap());
        assert!(first.find("- authz — ").unwrap() < first.find("- container-os — ").unwrap());
        assert!(first.chars().count() <= 12_000, "{}", first.chars().count());
        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn embedded_table_matches_assets_and_content_is_sane() {
        fn collect(dir: &Path, root: &Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect(&path, root, out);
                } else if path.extension().is_some_and(|ext| ext == "md") {
                    out.push(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/cyber/skills");
        let mut on_disk = Vec::new();
        collect(&root, &root, &mut on_disk);
        on_disk.sort();
        let mut listed: Vec<String> = BUILTIN.iter().map(|(path, _)| path.to_string()).collect();
        let count = listed.len();
        listed.sort();
        listed.dedup();
        assert_eq!(listed.len(), count, "duplicate entries in BUILTIN");
        assert_eq!(listed, on_disk, "BUILTIN must list every skill asset exactly once");

        let project = temp("sizes");
        let library = Library::load(&project);
        assert!(library.problems.is_empty(), "{:?}", library.problems);
        assert_eq!(library.skills.len(), BUILTIN.len());
        let mut total = 0usize;
        let mut names = std::collections::BTreeSet::new();
        for (path, text) in BUILTIN {
            total += text.chars().count();
            let stem = Path::new(path).file_stem().unwrap().to_str().unwrap();
            let skill = library.get(stem).unwrap_or_else(|| panic!("{path} not indexed"));
            assert!(names.insert(skill.name.clone()), "duplicate name {}", skill.name);
            assert!(!skill.description.is_empty(), "{path} lacks a description");
            assert!(
                skill.description.chars().count() <= 160,
                "{path} description is too long"
            );
            assert!(
                ["vuln", "stack", "tool", "playbook", "report"].contains(&skill.category.as_str()),
                "{path} has unexpected category {:?}",
                skill.category
            );
            assert!(!skill.tags.is_empty(), "{path} needs tags");
            assert!(!skill.triggers.is_empty(), "{path} needs triggers");
            assert!(skill.body.chars().count() >= 300, "{path} body is too small");
            assert!(text.chars().count() <= 6_000, "{path} is too big");
        }
        assert!(total <= 120_000, "library is too big: {total} chars");
        let _ = std::fs::remove_dir_all(&project);
    }
}
