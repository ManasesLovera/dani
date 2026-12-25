use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub theme: Option<String>,
    /// Folder for the git worktrees of agents; `~/dev/worktrees` by default.
    pub worktrees: Option<String>,
}

impl Config {
    pub fn worktree_home(&self) -> PathBuf {
        let folder = self.worktrees.as_deref().unwrap_or("~/dev/worktrees");
        match (folder.strip_prefix("~/"), std::env::var_os("HOME")) {
            (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
            _ => PathBuf::from(folder),
        }
    }
}

pub fn config_path() -> Option<PathBuf> {
    Some(config_dir()?.join("config.toml"))
}

pub fn credentials_path() -> Option<PathBuf> {
    Some(config_dir()?.join("credentials.toml"))
}

#[cfg(not(test))]
pub fn config_dir() -> Option<PathBuf> {
    user_config_dir()
}

/// Tests never see the user's files: each test thread gets an empty directory
/// of its own, so tests do not see each other's either.
#[cfg(test)]
pub fn config_dir() -> Option<PathBuf> {
    thread_local! {
        static DIR: PathBuf = {
            let name = format!(
                "dani-test-config-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            );
            let dir = std::env::temp_dir().join(name);
            // Left over from an earlier process with the same id.
            let _ = fs::remove_dir_all(&dir);
            dir
        };
    }
    Some(DIR.with(PathBuf::clone))
}

pub(crate) fn user_config_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;

    Some(base.join("dani"))
}

pub fn load() -> Config {
    let Some(path) = config_path() else {
        return Config::default();
    };

    fs::read_to_string(path)
        .ok()
        .and_then(|text| toml::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn save(config: &Config) -> io::Result<()> {
    let Some(path) = config_path() else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "could not resolve a config directory",
        ));
    };

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let text = toml::to_string_pretty(config)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    fs::write(path, text)
}

const CREDENTIALS_HEADER: &str = "# dani credentials. Written by /settings; safe to edit by hand.\n\
# OPENROUTER_API_KEY in the environment overrides [openrouter].api_key.\n";

/// Creates an empty credentials file at startup. Failures are ignored, so a
/// read-only home never stops dani.
pub fn ensure_credentials_file() {
    if let Some(path) = credentials_path() {
        let _ = create_credentials(&path);
    }
}

/// Writes the template, owner-only, unless the file already exists.
fn create_credentials(path: &Path) -> io::Result<()> {
    write_new(path, &format!("{CREDENTIALS_HEADER}\n[openrouter]\napi_key = \"\"\n"))
}

fn write_new(path: &Path, text: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(text.as_bytes())
}

/// The key saved in the credentials file; a missing, malformed or empty one
/// counts as unset.
pub fn load_openrouter_key(path: &Path) -> Option<String> {
    let table: toml::Table = fs::read_to_string(path).ok()?.parse().ok()?;
    let key = table.get("openrouter")?.get("api_key")?.as_str()?.trim();
    (!key.is_empty()).then(|| key.to_string())
}

/// Sets `[openrouter].api_key`, keeping the other sections. A file that does
/// not parse is left alone. Errors never quote the file, which holds secrets.
pub fn save_openrouter_key(path: &Path, key: &str) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "credentials.toml is not valid TOML");
    let mut table: toml::Table = match fs::read_to_string(path) {
        Ok(text) => text.parse().map_err(|_| invalid())?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => toml::Table::new(),
        Err(err) => return Err(err),
    };
    table
        .entry("openrouter")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .ok_or_else(invalid)?
        .insert("api_key".into(), key.trim().into());
    let body = toml::to_string(&table).map_err(|_| invalid())?;

    // Replace the file in one step through an owner-only temporary, following
    // a symlink so that it stays one.
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let temp = target.with_extension(format!("toml.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temp);
    let written = write_new(&temp, &format!("{CREDENTIALS_HEADER}\n{body}"))
        .and_then(|()| fs::rename(&temp, &target));
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dani-cred-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir.join("dani").join("credentials.toml")
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn tests_never_resolve_the_users_config_directory() {
        let home = std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config/dani"));
        let real: Vec<PathBuf> = user_config_dir().into_iter().chain(home).collect();
        for path in [config_dir(), config_path(), credentials_path()] {
            let path = path.unwrap();
            assert!(path.starts_with(std::env::temp_dir()), "{path:?}");
            assert!(real.iter().all(|real| !path.starts_with(real)), "{path:?}");
        }
        let other = std::thread::spawn(config_dir).join().unwrap();
        assert_ne!(other, config_dir());
    }

    #[test]
    fn ensure_creates_an_empty_private_file_and_never_overwrites_it() {
        let path = temp("ensure");
        create_credentials(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(CREDENTIALS_HEADER));
        assert!(text.contains("api_key = \"\""));
        assert_eq!(mode(&path), 0o600);
        assert_eq!(load_openrouter_key(&path), None);

        save_openrouter_key(&path, "sk-or-v1-test").unwrap();
        assert!(create_credentials(&path).is_err());
        assert_eq!(load_openrouter_key(&path).as_deref(), Some("sk-or-v1-test"));
    }

    #[test]
    fn missing_and_malformed_files_hold_no_key_and_are_not_clobbered() {
        let path = temp("malformed");
        assert_eq!(load_openrouter_key(&path), None);
        for text in ["", "[openrouter", "openrouter = 1"] {
            write_new(&path, text).unwrap();
            assert_eq!(load_openrouter_key(&path), None);
            fs::remove_file(&path).unwrap();
        }
        write_new(&path, "[openrouter]\napi_key = \"sk-or-v1-test").unwrap();
        let err = save_openrouter_key(&path, "sk-or-v1-testnew").unwrap_err();
        assert!(!err.to_string().contains("sk-or"));
        assert!(fs::read_to_string(&path).unwrap().ends_with("sk-or-v1-test"));
    }

    #[test]
    fn save_keeps_other_sections_and_the_header_and_tightens_the_mode() {
        let path = temp("save");
        write_new(&path, "[other]\ntoken = \"keep\"\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        save_openrouter_key(&path, " sk-or-v1-test ").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(CREDENTIALS_HEADER));
        assert!(text.contains("[other]\ntoken = \"keep\""));
        assert_eq!(load_openrouter_key(&path).as_deref(), Some("sk-or-v1-test"));
        assert_eq!(mode(&path), 0o600);
    }
}
