//! The vault's git repository, through the `git` command.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use anyhow::{Context, Result, bail};

pub struct Git<'a>(pub &'a Path);

impl Git<'_> {
    fn command(&self) -> Command {
        let mut c = Command::new("git");
        c.arg("-C").arg(self.0);
        // The vault must behave the same whatever the user's git setup is:
        // no hooks, no signing prompts, and no symlinks planted by a remote.
        for kv in [
            "core.hooksPath=/dev/null",
            "commit.gpgsign=false",
            "core.symlinks=false",
            "core.autocrlf=false",
            "core.quotePath=false",
            "gc.auto=0",
        ] {
            c.args(["-c", kv]);
        }
        for k in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_COMMON_DIR",
            "GIT_NAMESPACE",
        ] {
            c.env_remove(k);
        }
        c.env("GIT_EDITOR", "true").env("LC_ALL", "C");
        c.stdin(Stdio::null());
        c
    }

    /// Commits and merges need an author. Uses the user's own; only when there
    /// is none does it fill in a neutral one.
    fn with_author(&self) -> Command {
        let mut c = self.command();
        let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
        let known = set("EMAIL")
            || set("GIT_COMMITTER_EMAIL")
            || self
                .text(&["config", "user.email"])
                .is_ok_and(|e| !e.is_empty());
        if !known {
            for k in ["GIT_AUTHOR", "GIT_COMMITTER"] {
                c.env(format!("{k}_NAME"), "rcred");
                c.env(format!("{k}_EMAIL"), "rcred@localhost");
            }
        }
        c
    }

    pub fn merging(&self) -> Result<bool> {
        self.ok(&["rev-parse", "--quiet", "--verify", "MERGE_HEAD"])
    }

    /// Starts a merge and leaves it uncommitted, with or without conflicts.
    pub fn start_merge(&self, rev: &str) -> Result<()> {
        let out = self
            .with_author()
            .args(["merge", "--quiet", "--no-commit", "--no-ff", rev])
            .output()?;
        // Conflicts also give an error code, so ask whether it really started.
        if !self.merging()? {
            bail!("git merge: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }

    /// Runs git and returns its output whatever the exit code.
    pub fn output(&self, args: &[&str]) -> Result<Output> {
        self.command()
            .args(args)
            .output()
            .context("cannot run git; is it installed?")
    }

    pub fn ok(&self, args: &[&str]) -> Result<bool> {
        Ok(self.output(args)?.status.success())
    }

    pub fn bytes(&self, args: &[&str]) -> Result<Vec<u8>> {
        let out = self.output(args)?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("git {}: {}", args[0], redact(err.trim()));
        }
        Ok(out.stdout)
    }

    pub fn text(&self, args: &[&str]) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.bytes(args)?)
            .trim()
            .to_owned())
    }

    pub fn init(&self) -> Result<()> {
        self.text(&["init", "--quiet", "--initial-branch=main"])?;
        Ok(())
    }

    /// Commits everything in the vault; does nothing when nothing changed.
    pub fn commit(&self, message: &str) -> Result<()> {
        self.text(&["add", "--all", "."])?;
        if !self.merging()? && self.ok(&["diff", "--cached", "--quiet"])? {
            return Ok(());
        }
        let out = self
            .with_author()
            .args(["commit", "--quiet", "--allow-empty", "-m", message])
            .output()?;
        if !out.status.success() {
            bail!(
                "git commit: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    pub fn remote(&self) -> Option<String> {
        self.text(&["remote", "get-url", "origin"]).ok()
    }
}

/// Hides `user:token@` in URLs.
pub fn redact(s: &str) -> String {
    s.split(' ')
        .map(|w| match w.split_once("://") {
            Some((scheme, rest)) => {
                let end = rest.find('/').unwrap_or(rest.len());
                match rest[..end].rfind('@') {
                    Some(at) => format!("{scheme}://***@{}", &rest[at + 1..]),
                    None => w.to_owned(),
                }
            }
            None => w.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    #[test]
    fn urls_lose_their_credentials() {
        assert_eq!(
            super::redact("fatal: 'https://me:tok@ex.com/r.git/' no"),
            "fatal: 'https://***@ex.com/r.git/' no"
        );
        assert_eq!(super::redact("git@host:x/y"), "git@host:x/y");
    }
}
