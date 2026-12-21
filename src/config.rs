//! Settings in ~/.config/rcred/config.yml. Nothing secret goes here.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// tokyonight, catppuccin, gruvbox or nord
    pub theme: String,
    /// Copied secrets leave the clipboard after this long; 0 keeps them.
    pub clipboard_seconds: u64,
    /// `s` in the TUI shows a secret for this long.
    pub reveal_seconds: u64,
    /// The TUI locks after this long without a key press; 0 never locks.
    pub lock_minutes: u64,
    /// Items expiring within this many days count as due.
    pub expiry_days: i64,
    /// Keep the unlock key in the OS keychain, so nothing asks for the password.
    pub keychain: bool,
    /// The project the TUI shows; empty shows all.
    pub project: String,
    /// Your Azure tenant, filled into new service principals.
    pub tenant_id: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            theme: "tokyonight".into(),
            clipboard_seconds: 45,
            reveal_seconds: 15,
            lock_minutes: 10,
            expiry_days: 30,
            keychain: true,
            project: String::new(),
            tenant_id: String::new(),
        }
    }
}

fn dir(own: &str, xdg: &str, fallback: &str) -> Result<PathBuf> {
    let var = |n: &str| {
        std::env::var_os(n)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(p) = var(own) {
        return Ok(std::path::absolute(p)?);
    }
    let base = match var(xdg) {
        Some(p) => p,
        // The same place on macOS and Linux, like rtask and rjira.
        None => dirs::home_dir()
            .context("no home directory")?
            .join(fallback),
    };
    Ok(base.join("rcred"))
}

pub fn data_dir() -> Result<PathBuf> {
    dir("RCRED_DATA_DIR", "XDG_DATA_HOME", ".local/share")
}

pub fn path() -> Result<PathBuf> {
    Ok(dir("RCRED_CONFIG_DIR", "XDG_CONFIG_HOME", ".config")?.join("config.yml"))
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        match std::fs::read_to_string(path) {
            Ok(t) if t.trim().is_empty() => Ok(Config::default()),
            Ok(t) => {
                serde_yaml_ng::from_str(&t).with_context(|| format!("reading {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        // Follows a symlinked config (dotfiles) instead of replacing the link.
        let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
        let dir = path.parent().context("bad config path")?;
        std::fs::create_dir_all(dir)?;
        crate::vault::write_atomic(dir, &path, serde_yaml_ng::to_string(self)?.as_bytes())
    }
}
