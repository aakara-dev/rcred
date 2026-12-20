//! Two-way sync with a git remote. Items are merged by decrypting both sides,
//! so a conflict never loses an edit and never needs git knowledge.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};

use super::crypto::{self, Identity};
use super::git::{Git, redact};
use super::item::{Item, Secret};
use super::recipients;
use super::store::{Vault, check_format, mkdir, untrusted, write_atomic};
use crate::date;

const THEIRS: &str = "refs/remotes/origin/main";

#[derive(Debug, Default, Clone, PartialEq)]
pub struct SyncReport {
    pub pulled: bool,
    /// Paths of the copies kept for review.
    pub conflicts: Vec<String>,
}

impl Vault {
    pub fn sync(&mut self) -> Result<SyncReport> {
        let _lock = self.lock()?;
        let repo = self.repo();
        let git = Git(&repo);
        if git.remote().is_none() {
            bail!("no remote yet; set one with: rcred remote URL_OR_FOLDER");
        }
        self.checked_recipients()?;
        // Anything a crash left uncommitted.
        git.commit("save")?;
        let mut report = SyncReport::default();
        for _ in 0..3 {
            if self.fetch()? {
                self.merge(&mut report)?;
            }
            let push = git.output(&["push", "--quiet", "origin", "HEAD:refs/heads/main"])?;
            if push.status.success() {
                return Ok(report);
            }
            let err = redact(String::from_utf8_lossy(&push.stderr).trim());
            // Another machine pushed first: merge again.
            if !err.contains("fetch first") && !err.contains("non-fast-forward") {
                bail!("git push: {err}");
            }
        }
        bail!("the remote keeps changing; try again")
    }

    /// False when the remote has no vault yet.
    fn fetch(&self) -> Result<bool> {
        let repo = self.repo();
        let git = Git(&repo);
        if git
            .text(&["ls-remote", "--heads", "origin", "main"])?
            .is_empty()
        {
            return Ok(false);
        }
        git.text(&[
            "fetch",
            "--quiet",
            "origin",
            &format!("+refs/heads/main:{THEIRS}"),
        ])?;
        Ok(true)
    }

    fn merge(&mut self, report: &mut SyncReport) -> Result<()> {
        let repo = self.repo();
        let git = Git(&repo);
        if git.ok(&["merge-base", "--is-ancestor", THEIRS, "HEAD"])? {
            return Ok(());
        }
        let Ok(base) = git.text(&["merge-base", "HEAD", THEIRS]) else {
            bail!(
                "the remote holds a different vault; to use that one on this machine, \
                 see `rcred init --help`"
            );
        };
        check_format(&git.text(&["show", &format!("{THEIRS}:vault.json")])?)?;
        let list = |rev: &str| {
            git.text(&["show", &format!("{rev}:recipients")])
                .map(|t| recipients::parse(&t))
        };
        let trusted = self.trusted()?;
        let theirs = list(THEIRS)?;
        // A list that differs only because this machine's is newer is fine.
        if theirs != trusted && theirs != list(&base)? {
            bail!(untrusted(&trusted, &theirs));
        }

        report.pulled = true;
        if git.ok(&["merge-base", "--is-ancestor", "HEAD", THEIRS])? {
            git.text(&["merge", "--quiet", "--ff-only", THEIRS])?;
        } else {
            git.start_merge(THEIRS)?;
            if let Err(e) = self.resolve(&trusted, report) {
                let _ = git.text(&["merge", "--abort"]);
                return Err(e.context("sync stopped; nothing was changed"));
            }
            git.commit("sync")?;
        }
        self.reload()?;
        self.split_same_paths(&trusted, report)?;
        if theirs != trusted {
            self.set_recipients_locked(&trusted)?;
        }
        Ok(())
    }

    fn resolve(&self, trusted: &[String], report: &mut SyncReport) -> Result<()> {
        let repo = self.repo();
        let git = Git(&repo);
        let files = git.text(&["diff", "--name-only", "--diff-filter=U"])?;
        for f in files.lines() {
            let dest = repo.join(f);
            if f == "recipients" {
                write_atomic(&self.data, &dest, recipients::format(trusted).as_bytes())?;
                continue;
            }
            let id = f
                .strip_prefix("items/")
                .and_then(|n| n.strip_suffix(".age"))
                .with_context(|| format!("unexpected conflict in {f}"))?;
            let side = |n: u8| git.bytes(&["cat-file", "blob", &format!(":{n}:{f}")]).ok();
            match (side(2), side(3)) {
                (Some(a), Some(b)) => {
                    let (mine, other) = match (self.decode(id, &a), self.decode(id, &b)) {
                        (Ok(x), Ok(y)) => (x, y),
                        // One side is unreadable: keep the good one.
                        (Ok(_), Err(_)) => {
                            write_atomic(&self.data, &dest, &a)?;
                            continue;
                        }
                        (Err(_), Ok(_)) => {
                            write_atomic(&self.data, &dest, &b)?;
                            continue;
                        }
                        (Err(e), Err(_)) => return Err(e),
                    };
                    let (keep, data, lose) = if mine.updated >= other.updated {
                        (&mine, &a, &other)
                    } else {
                        (&other, &b, &mine)
                    };
                    write_atomic(&self.data, &dest, data)?;
                    if !keep.same_content(lose) {
                        self.write_copy(trusted, lose, report)?;
                    }
                }
                // Edited on one side, deleted on the other: the edit wins.
                (Some(x), None) | (None, Some(x)) => write_atomic(&self.data, &dest, &x)?,
                (None, None) => {}
            }
        }
        Ok(())
    }

    /// Stores the losing side of a conflict as a separate, flagged item.
    fn write_copy(&self, keys: &[String], lose: &Item, report: &mut SyncReport) -> Result<()> {
        let id = crypto::random_hex(16);
        let copy = Item {
            path: format!("{} (conflict {} {})", lose.path, date::today(), &id[..4]),
            id,
            conflict: true,
            ..lose.clone()
        };
        self.write_item(keys, &copy)?;
        report.conflicts.push(copy.path);
        Ok(())
    }

    /// Two machines may have added the same path; the older one is renamed.
    fn split_same_paths(&mut self, keys: &[String], report: &mut SyncReport) -> Result<()> {
        let mut clashes: Vec<Item> = Vec::new();
        for i in 0..self.items.len() {
            let a = &self.items[i];
            let beaten = self
                .items
                .iter()
                .any(|b| b.path == a.path && (b.updated, &b.id) > (a.updated, &a.id));
            if beaten {
                clashes.push(a.clone());
            }
        }
        if clashes.is_empty() {
            return Ok(());
        }
        for mut i in clashes {
            i.path = format!("{} (conflict {} {})", i.path, date::today(), &i.id[..4]);
            i.conflict = true;
            self.write_item(keys, &i)?;
            report.conflicts.push(i.path);
        }
        Git(&self.repo()).commit("sync")?;
        self.reload()
    }

    /// Accepts a changed list of keys, from the repo or the remote, if it is
    /// exactly the one the user was shown.
    pub fn accept_recipients(&mut self, set_id: &str) -> Result<()> {
        let _lock = self.lock()?;
        let repo = self.repo();
        let git = Git(&repo);
        let mut candidates = vec![self.proposed()?];
        if let Ok(t) = git.text(&["show", &format!("{THEIRS}:recipients")]) {
            candidates.push(recipients::parse(&t));
        }
        match candidates
            .into_iter()
            .find(|c| recipients::set_id(c) == set_id)
        {
            Some(keys) => self.set_recipients_locked(&keys),
            None => bail!("no pending list of keys called {set_id:?}"),
        }
    }
}

/// A git URL as it is, or a folder as an absolute path.
fn normalise(target: &str) -> Result<(String, bool)> {
    if target.starts_with('-') || target.trim().is_empty() {
        bail!("bad remote {target:?}");
    }
    let is_url = target.contains("://") || (target.contains(':') && !target.starts_with('/'));
    if is_url {
        return Ok((target.to_owned(), false));
    }
    let p = std::path::absolute(target)?;
    let p = p.to_str().context("the folder name is not UTF-8")?;
    Ok((p.to_owned(), true))
}

/// Points `origin` at a git URL, or at a folder (created as a bare repo).
pub fn set_remote(data: &Path, target: &str) -> Result<()> {
    let (target, is_folder) = normalise(target)?;
    let p = Path::new(&target);
    if is_folder && !p.exists() {
        mkdir(p)?;
        Git(p).text(&["init", "--quiet", "--bare", "--initial-branch=main"])?;
    } else if is_folder && !Git(p).ok(&["rev-parse", "--git-dir"])? {
        bail!("{target} exists but is not a git repository");
    }
    let repo = data.join("vault");
    let git = Git(&repo);
    let verb = if git.remote().is_some() {
        "set-url"
    } else {
        "add"
    };
    git.text(&["remote", verb, "origin", &target])?;
    Ok(())
}

/// Sets up this machine from an existing remote and a copy of `identity.age`.
pub fn clone_remote(
    data: &Path,
    remote: &str,
    identity_file: &Path,
    passphrase: &Secret,
) -> Result<Vault> {
    if Vault::exists(data) || data.join("vault").exists() {
        bail!("there is already a vault in {}", data.display());
    }
    let wrapped =
        fs::read(identity_file).with_context(|| format!("reading {}", identity_file.display()))?;
    let identity = Identity::unwrap(&wrapped, passphrase)?;
    let (remote, _) = normalise(remote)?;
    mkdir(data)?;
    let repo = data.join("vault");
    let clone = || -> Result<Vault> {
        mkdir(&repo)?;
        let git = Git(&repo);
        git.init()?;
        git.text(&["remote", "add", "origin", &remote])?;
        git.text(&[
            "fetch",
            "--quiet",
            "origin",
            &format!("+refs/heads/main:{THEIRS}"),
        ])
        .context("reading the remote vault")?;
        git.text(&["reset", "--quiet", "--hard", THEIRS])?;
        let list = recipients::parse(&fs::read_to_string(repo.join("recipients"))?);
        if !list.contains(&identity.public()) {
            bail!("this key does not belong to the vault on that remote");
        }
        Vault::install(data, &identity, &wrapped, &recipients::format(&list))?;
        Vault::open(data, identity.clone())
    };
    clone().inspect_err(|_| {
        // Only what this call created; checked to be absent above.
        let _ = fs::remove_dir_all(&repo);
        let _ = fs::remove_file(data.join("identity.age"));
    })
}
