use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use super::crypto::{self, Identity};
use super::git::Git;
use super::item::{Item, Secret, check_path};
use super::recipients;
use crate::date;

pub const FORMAT: &str = "{\"format\":1}\n";
/// Larger item files are not read; rcred never writes one this big.
const MAX_FILE: u64 = 32 << 20;

pub struct Vault {
    pub(super) data: PathBuf,
    pub(super) identity: Identity,
    /// Sorted by path.
    pub items: Vec<Item>,
    /// Item files that could not be read, for `doctor` and the status bar.
    pub problems: Vec<String>,
}

pub(super) fn mkdir(p: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .with_context(|| format!("creating {}", p.display()))
}

/// Replaces `dest` in one step: temp file in `tmp_dir`, fsync, rename.
pub fn write_atomic(tmp_dir: &Path, dest: &Path, data: &[u8]) -> Result<()> {
    let tmp = tmp_dir.join(format!(".tmp-{}", crypto::random_hex(8)));
    let write = || -> Result<()> {
        create_new(&tmp, data)?;
        fs::rename(&tmp, dest)?;
        // Makes the rename itself survive a power cut.
        if let Some(d) = dest.parent() {
            File::open(d)?.sync_all()?;
        }
        Ok(())
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.context(format!("writing {}", dest.display()))
    })
}

/// Creates a private file; fails if something is already there.
pub fn create_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn is_item_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Vault {
    pub fn exists(data: &Path) -> bool {
        data.join("identity.age").exists()
    }

    /// Creates an empty vault. With `recovery`, items are readable with that key too.
    pub fn create(
        data: &Path,
        identity: Identity,
        passphrase: &Secret,
        recovery: Option<&str>,
    ) -> Result<Vault> {
        if Self::exists(data) || data.join("vault").exists() {
            bail!("there is already a vault in {}", data.display());
        }
        mkdir(data)?;
        mkdir(&data.join("vault/items"))?;
        let mut keys = vec![identity.public()];
        if let Some(r) = recovery {
            crypto::check_recipient(r)?;
            keys.push(r.to_owned());
        }
        let list = recipients::format(&keys);
        let repo = data.join("vault");
        write_atomic(data, &repo.join("vault.json"), FORMAT.as_bytes())?;
        write_atomic(data, &repo.join("recipients"), list.as_bytes())?;
        write_atomic(data, &repo.join(".gitattributes"), b"*.age binary\n")?;
        let git = Git(&repo);
        git.init()?;
        git.commit("create vault")?;
        Self::install(data, &identity, &identity.wrap(passphrase)?, &list)?;
        Self::open(data, identity)
    }

    /// Writes the machine-local files. The key goes last: its presence means
    /// the vault is complete.
    pub(super) fn install(
        data: &Path,
        identity: &Identity,
        wrapped: &[u8],
        trusted: &str,
    ) -> Result<()> {
        write_atomic(data, &data.join("trusted-recipients"), trusted.as_bytes())?;
        write_atomic(
            data,
            &data.join("identity.pub"),
            format!("{}\n", identity.public()).as_bytes(),
        )?;
        write_atomic(data, &data.join("identity.age"), wrapped)
    }

    pub fn public_key(data: &Path) -> Result<String> {
        let p = data.join("identity.pub");
        Ok(fs::read_to_string(&p)
            .with_context(|| format!("reading {}", p.display()))?
            .trim()
            .to_owned())
    }

    pub fn unlock_with_passphrase(data: &Path, passphrase: &Secret) -> Result<Identity> {
        Identity::unwrap(&fs::read(data.join("identity.age"))?, passphrase)
    }

    pub fn open(data: &Path, identity: Identity) -> Result<Vault> {
        let mut v = Vault {
            data: data.to_owned(),
            identity,
            items: Vec::new(),
            problems: Vec::new(),
        };
        v.reload()?;
        Ok(v)
    }

    pub fn repo(&self) -> PathBuf {
        self.data.join("vault")
    }

    pub(super) fn file(&self, id: &str) -> PathBuf {
        self.repo().join("items").join(format!("{id}.age"))
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Re-reads every item from disk.
    pub fn reload(&mut self) -> Result<()> {
        let format =
            fs::read_to_string(self.repo().join("vault.json")).context("reading vault.json")?;
        check_format(&format)?;
        let dir = self.repo().join("items");
        let mut files = Vec::new();
        match fs::read_dir(&dir) {
            Ok(entries) => {
                for e in entries {
                    let p = e?.path();
                    if p.extension().is_some_and(|x| x == "age") {
                        files.push(p);
                    }
                }
            }
            // git does not keep empty folders.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => mkdir(&dir)?,
            Err(e) => return Err(e).context("reading the vault"),
        }
        files.sort();
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        let identity = &self.identity;
        let results: Vec<Result<Item, String>> = std::thread::scope(|s| {
            let jobs: Vec<_> = files
                .chunks(files.len().div_ceil(threads).max(16))
                .map(|c| s.spawn(move || c.iter().map(|p| read_item(identity, p)).collect()))
                .collect();
            jobs.into_iter()
                .flat_map(|j| -> Vec<_> { j.join().expect("reader thread") })
                .collect()
        });
        self.items.clear();
        self.problems.clear();
        for r in results {
            match r {
                Ok(i) => self.items.push(i),
                Err(e) => self.problems.push(e),
            }
        }
        self.sort();
        Ok(())
    }

    fn sort(&mut self) {
        self.items
            .sort_by(|a, b| (&a.path, &a.id).cmp(&(&b.path, &b.id)));
    }

    pub(super) fn decode(&self, id: &str, data: &[u8]) -> Result<Item> {
        decode(&self.identity, id, data)
    }

    pub fn find(&self, path: &str) -> Option<&Item> {
        self.items.iter().find(|i| i.path == path)
    }

    pub fn trusted(&self) -> Result<Vec<String>> {
        Ok(recipients::parse(
            &fs::read_to_string(self.data.join("trusted-recipients"))
                .context("reading trusted-recipients")?,
        ))
    }

    /// The list in the repo, which may have been changed by someone else.
    pub fn proposed(&self) -> Result<Vec<String>> {
        Ok(recipients::parse(
            &fs::read_to_string(self.repo().join("recipients")).context("reading recipients")?,
        ))
    }

    /// The keys to encrypt to, or an error if the repo's list was changed.
    pub(super) fn checked_recipients(&self) -> Result<Vec<String>> {
        let (trusted, proposed) = (self.trusted()?, self.proposed()?);
        if trusted != proposed {
            bail!(untrusted(&trusted, &proposed));
        }
        if !trusted.contains(&self.identity.public()) {
            bail!("trusted-recipients does not include this vault's own key");
        }
        Ok(trusted)
    }

    /// Held for the whole of every change, across processes.
    pub(super) fn lock(&self) -> Result<File> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.data.join("lock"))?;
        f.lock().context("locking the vault")?;
        Ok(f)
    }

    pub(super) fn write_item(&self, keys: &[String], item: &Item) -> Result<()> {
        let json = Zeroizing::new(serde_json::to_vec(item)?);
        if json.len() as u64 > MAX_FILE / 2 {
            bail!("{} is too big for the vault (limit 16 MB)", item.path);
        }
        mkdir(&self.repo().join("items"))?;
        write_atomic(
            &self.data,
            &self.file(&item.id),
            &crypto::encrypt(keys, &json)?,
        )
    }

    /// Commits with an id that undo can refer to even after a sync. The
    /// message is not encrypted, so it never says what changed.
    pub(super) fn commit(&self, what: &str) -> Result<()> {
        Git(&self.repo())
            .commit(&format!("{what}\n\nrcred-id: {}", crypto::random_hex(8)))
            .context("saved, but not recorded in the vault's history")
    }

    pub(super) fn check_free(&self, path: &str, except: &str) -> Result<()> {
        check_path(path)?;
        if self.items.iter().any(|i| i.path == path && i.id != except) {
            bail!("{path} already exists");
        }
        Ok(())
    }

    /// Adds items in one step: either all of them or none.
    pub fn add(&mut self, mut new: Vec<Item>) -> Result<()> {
        let _lock = self.lock()?;
        let keys = self.checked_recipients()?;
        self.reload()?;
        let now = date::now();
        for i in &mut new {
            self.check_free(&i.path, "")?;
            check_expiry(i)?;
            i.id = crypto::random_hex(16);
            i.rev = crypto::random_hex(8);
            i.created = now;
            i.updated = now;
        }
        let mut paths: Vec<&str> = new.iter().map(|i| i.path.as_str()).collect();
        paths.sort();
        if let Some(w) = paths.windows(2).find(|w| w[0] == w[1]) {
            bail!("{} is listed twice", w[0]);
        }
        for i in &new {
            if let Err(e) = self.write_item(&keys, i) {
                for j in &new {
                    let _ = fs::remove_file(self.file(&j.id));
                }
                return Err(e);
            }
        }
        self.items.extend(new);
        self.sort();
        self.commit("add")
    }

    /// Saves an edited item. Fails if it changed since it was loaded.
    pub fn update(&mut self, mut item: Item) -> Result<()> {
        let _lock = self.lock()?;
        let keys = self.checked_recipients()?;
        self.reload()?;
        self.check_free(&item.path, &item.id)?;
        check_expiry(&item)?;
        let Some(at) = self.items.iter().position(|i| i.id == item.id) else {
            bail!("{} was deleted meanwhile", item.path);
        };
        if self.items[at].rev != item.rev {
            bail!(
                "{} was changed meanwhile; reopen it and try again",
                item.path
            );
        }
        item.rev = crypto::random_hex(8);
        item.updated = date::now();
        self.write_item(&keys, &item)?;
        self.items[at] = item;
        self.sort();
        self.commit("update")
    }

    pub fn delete(&mut self, id: &str) -> Result<()> {
        let _lock = self.lock()?;
        self.reload()?;
        fs::remove_file(self.file(id)).context("deleting")?;
        self.items.retain(|i| i.id != id);
        self.commit("delete")
    }

    /// Changes who can read the vault and re-encrypts every item for them.
    pub fn set_recipients(&mut self, keys: &[String]) -> Result<()> {
        let _lock = self.lock()?;
        self.set_recipients_locked(keys)
    }

    pub(super) fn set_recipients_locked(&mut self, keys: &[String]) -> Result<()> {
        if !keys.contains(&self.identity.public()) {
            bail!("the list must include this vault's own key, or you would lock yourself out");
        }
        for k in keys {
            crypto::check_recipient(k)?;
        }
        let list = recipients::format(keys);
        self.reload()?;
        write_atomic(
            &self.data,
            &self.data.join("trusted-recipients"),
            list.as_bytes(),
        )?;
        write_atomic(&self.data, &self.repo().join("recipients"), list.as_bytes())?;
        for i in &self.items {
            self.write_item(keys, i)?;
        }
        // No rcred-id: undo must not go back past this.
        Git(&self.repo()).commit("change recipients")
    }

    /// Reverts the last change; call again to go further back. Returns the
    /// paths that changed.
    pub fn undo(&mut self) -> Result<Vec<String>> {
        let _lock = self.lock()?;
        self.checked_recipients()?;
        self.reload()?;
        let repo = self.repo();
        let git = Git(&repo);
        let log = git.text(&[
            "log",
            "--first-parent",
            "-n",
            "1000",
            "--format=%H%x1f%B%x1e",
        ])?;
        let mut undone = Vec::new();
        let mut target = None;
        for entry in log.split('\x1e') {
            let Some((sha, body)) = entry.trim().split_once('\x1f') else {
                break;
            };
            let tag = |k: &str| {
                body.lines()
                    .find_map(|l| l.strip_prefix(k))
                    .map(|v| v.trim().to_owned())
            };
            if let Some(id) = tag("rcred-undo:") {
                undone.push(id);
            } else if let Some(id) = tag("rcred-id:") {
                if !undone.contains(&id) {
                    target = Some((sha.to_owned(), id));
                    break;
                }
            } else {
                break;
            }
        }
        let Some((sha, id)) = target else {
            bail!("nothing to undo");
        };
        let files = git.text(&[
            "diff-tree",
            "-r",
            "--root",
            "--no-commit-id",
            "--name-only",
            &sha,
            "--",
            "items",
        ])?;
        let blob = |rev: &str, f: &str| {
            git.text(&["rev-parse", "--quiet", "--verify", &format!("{rev}:{f}")])
                .ok()
        };
        let files: Vec<&str> = files.lines().collect();
        if files.iter().any(|f| blob("HEAD", f) != blob(&sha, f)) {
            bail!("cannot undo: the item was changed again since");
        }
        let before = self.items.clone();
        for f in files {
            let dest = repo.join(f);
            match git.bytes(&["cat-file", "blob", &format!("{sha}^:{f}")]) {
                Ok(data) => write_atomic(&self.data, &dest, &data)?,
                Err(_) => fs::remove_file(&dest)?,
            }
        }
        git.commit(&format!("undo\n\nrcred-undo: {id}"))?;
        self.reload()?;
        let mut paths: Vec<String> = before
            .iter()
            .filter(|b| !self.items.contains(b))
            .chain(self.items.iter().filter(|i| !before.contains(i)))
            .map(|i| i.path.clone())
            .collect();
        paths.sort();
        paths.dedup();
        Ok(paths)
    }
}

pub(super) fn untrusted(trusted: &[String], proposed: &[String]) -> String {
    format!(
        "the vault's list of keys was changed outside this machine:\n{}\n\
         If you made this change, run: rcred recipients accept {}\n\
         If not, someone else may be trying to read your secrets. Nothing was written.",
        recipients::describe(trusted, proposed),
        recipients::set_id(proposed)
    )
}

pub(super) fn check_format(text: &str) -> Result<()> {
    let v: serde_json::Value = serde_json::from_str(text).context("bad vault.json")?;
    match v["format"].as_u64() {
        Some(1) => Ok(()),
        Some(n) => bail!("this vault uses format {n}; upgrade rcred"),
        None => bail!("bad vault.json"),
    }
}

fn check_expiry(i: &Item) -> Result<()> {
    match &i.expires {
        Some(d) if date::parse(d).is_none() => bail!("bad expiry date {d:?}: use YYYY-MM-DD"),
        _ => Ok(()),
    }
}

fn read_item(identity: &Identity, p: &Path) -> Result<Item, String> {
    let id = p.file_stem().unwrap_or_default().to_string_lossy();
    let read = || -> Result<Item> {
        let meta = fs::symlink_metadata(p)?;
        if !meta.is_file() || meta.len() > MAX_FILE {
            bail!("not a regular item file");
        }
        decode(identity, &id, &fs::read(p)?)
    };
    read().map_err(|e| format!("{}: {e:#}", id.escape_debug()))
}

fn decode(identity: &Identity, id: &str, data: &[u8]) -> Result<Item> {
    let mut item: Item =
        serde_json::from_slice(&identity.decrypt(data)?).context("damaged item")?;
    crate::kinds::normalize(&mut item);
    // Stops a copied or renamed file from passing as another credential.
    if !is_item_id(id) || item.id != id {
        bail!("the file name does not match the item inside");
    }
    check_path(&item.path)?;
    Ok(item)
}
