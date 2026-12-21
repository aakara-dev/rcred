//! The command line. Secrets are typed at hidden prompts or read from stdin,
//! never taken as arguments, and printed only with `--stdout`.

use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{self, Config};
use crate::vault::git::{Git, redact};
use crate::vault::{self, Identity, Item, Secret, Vault, recipients};
use crate::{
    AddArgs, EditArgs, FileCmd, InitArgs, Meta, RecipientsCmd, RecoveryCmd, RotateArgs, SshCmd,
    clipboard, date, env_run, generate as gen_pw, health, import_csv, import_yaml, keychain as kc,
    kinds, search, tui,
};

/// Plaintext must not end up in a crash dump.
pub fn disable_core_dumps() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // Only the soft limit, so commands started by `rcred run` can raise it.
    // SAFETY: passes valid pointers; failure leaves the default in place.
    unsafe {
        libc::getrlimit(libc::RLIMIT_CORE, &mut lim);
        lim.rlim_cur = 0;
        libc::setrlimit(libc::RLIMIT_CORE, &lim);
    }
}

/// Replaces control characters, so item text cannot drive the terminal.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

// --- Unlocking ---

pub fn ask_secret(prompt: &str) -> Result<Secret> {
    rpassword::prompt_password(prompt)
        .map(Secret::new)
        .map_err(|_| anyhow!("a secret is needed but there is no terminal to ask on"))
}

/// The unlock key from the keychain, if it is there and belongs to this vault.
pub fn keychain_identity(data: &Path, cfg: &Config) -> Result<Option<Identity>> {
    if !cfg.keychain {
        return Ok(None);
    }
    let public = Vault::public_key(data)?;
    let Some(s) = kc::get(&public)? else {
        return Ok(None);
    };
    let id = Identity::parse(s.expose())?;
    Ok((id.public() == public).then_some(id))
}

/// Opens the key file with the master password and refills the keychain.
pub fn password_identity(data: &Path, cfg: &Config, pw: &Secret) -> Result<Identity> {
    let id = Vault::unlock_with_passphrase(data, pw)?;
    if cfg.keychain {
        let _ = kc::set(&id.public(), id.secret());
    }
    Ok(id)
}

fn identity(data: &Path, cfg: &Config) -> Result<Identity> {
    if !Vault::exists(data) {
        bail!("no vault yet; create one with: rcred init");
    }
    match keychain_identity(data, cfg) {
        Ok(Some(id)) => return Ok(id),
        Ok(None) => {}
        Err(e) => eprintln!("rcred: {e:#}; using the master password instead"),
    }
    // Fails at once in scripts and cron instead of waiting for input.
    if fs::File::open("/dev/tty").is_err() {
        bail!(
            "the vault is locked and there is no terminal to ask for the master password; run `rcred list` in a terminal once to unlock it"
        );
    }
    password_identity(data, cfg, &ask_secret("Master password: ")?)
}

struct Ctx {
    data: PathBuf,
    cfg: Config,
    vault: Vault,
}

fn open() -> Result<Ctx> {
    let data = config::data_dir()?;
    let cfg = Config::load(&config::path()?)?;
    let vault = Vault::open(&data, identity(&data, &cfg)?)?;
    if !vault.problems.is_empty() {
        eprintln!(
            "rcred: {} unreadable item(s); see `rcred doctor`",
            vault.problems.len()
        );
    }
    Ok(Ctx { data, cfg, vault })
}

impl Ctx {
    /// Exact path, then alias. Never guesses; suggests instead.
    fn item(&self, name: &str) -> Result<&Item> {
        let name = name.trim_matches('/');
        if let Some(i) = self.vault.find(name) {
            return Ok(i);
        }
        let by_alias: Vec<&Item> = self
            .vault
            .items
            .iter()
            .filter(|i| i.aliases.iter().any(|a| a == name))
            .collect();
        match by_alias[..] {
            [one] => return Ok(one),
            [] => {}
            _ => bail!(
                "the alias {name:?} belongs to several: {}",
                by_alias
                    .iter()
                    .map(|i| i.path.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
        let near = search::rank(&self.vault.items, name);
        if near.is_empty() {
            bail!("no credential called {name:?}");
        }
        let names: Vec<_> = near
            .iter()
            .take(5)
            .map(|i| format!("  {}", i.path))
            .collect();
        bail!(
            "no credential called {name:?}. Similar:\n{}",
            names.join("\n")
        )
    }

    fn copy(&self, value: &Secret, what: &str) -> Result<()> {
        clipboard::copy(&self.data, value, self.cfg.clipboard_seconds)
            .context("not copied (use --stdout to print it)")?;
        match self.cfg.clipboard_seconds {
            0 => eprintln!("copied {what}"),
            n => eprintln!("copied {what}; the clipboard clears in {n}s"),
        }
        Ok(())
    }
}

pub fn ui(start: tui::Start) -> Result<()> {
    if !std::io::stdout().is_terminal() {
        bail!("the TUI needs a terminal; see `rcred --help` for commands");
    }
    let Ctx { data, cfg, vault } = open()?;
    tui::run(data, cfg, vault, start)
}

// --- Setup ---

pub fn init(a: InitArgs) -> Result<()> {
    let data = config::data_dir()?;
    let cfg = Config::load(&config::path()?)?;
    if Vault::exists(&data) {
        bail!("there is already a vault in {}", data.display());
    }
    let interactive = !a.password_stdin;
    let password = |confirm: bool| -> Result<Secret> {
        if a.password_stdin {
            return read_stdin_secret();
        }
        let pw = ask_secret("Master password: ")?;
        if confirm && ask_secret("Again: ")? != pw {
            bail!("the passwords do not match");
        }
        Ok(pw)
    };

    if let (Some(from), Some(file)) = (&a.from, &a.identity) {
        let v = vault::clone_remote(&data, from, file, &password(false)?)?;
        println!("{} credentials ready in {}", v.items.len(), data.display());
        println!(
            "\nThese keys can read the vault. Compare with `rcred recipients` on the other machine:"
        );
        print_keys(&v)?;
        return finish_init(&cfg, &v);
    }

    if interactive {
        println!("Choose a master password (10 characters or more). You will rarely type it:");
        println!("it is for a new machine, or if the keychain entry is lost.\n");
    }
    let pw = password(true)?;
    if pw.expose().chars().count() < 10 {
        bail!("use at least 10 characters");
    }
    let recovery = match &a.recovery {
        Some(f) => Some(f.clone()),
        None if interactive => {
            println!("\nA recovery key opens the vault if the password or this machine is lost.");
            println!("Save it on a USB stick or print it; do not keep it in a synced folder.");
            let f = ask("New file for the recovery key (empty: later)", "")?;
            (!f.is_empty()).then(|| expand(&f))
        }
        None => None,
    };
    let public = recovery
        .as_deref()
        .map(|f| new_recovery_file(&data, f))
        .transpose()?;
    let v = Vault::create(&data, Identity::generate(), &pw, public.as_deref())?;
    println!("\ncreated {}", data.display());
    match recovery {
        Some(f) => println!("recovery key: {} (move it somewhere offline)", f.display()),
        None => println!("no recovery key yet; add one with: rcred recovery new FILE"),
    }
    finish_init(&cfg, &v)
}

fn finish_init(cfg: &Config, v: &Vault) -> Result<()> {
    if cfg.keychain {
        match kc::set(&v.identity().public(), v.identity().secret()) {
            Ok(()) => {
                println!("unlock key saved in the keychain; commands will not ask for the password")
            }
            Err(e) => println!("{e:#}\ncommands will ask for the master password"),
        }
    }
    println!("\nnext: `rcred add web/example`, or `rcred` for the TUI");
    Ok(())
}

fn expand(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), dirs::home_dir()) {
        (Some(rest), Some(h)) => h.join(rest),
        _ => p.into(),
    }
}

/// Writes a new key file and returns its public key.
fn new_recovery_file(data: &Path, file: &Path) -> Result<String> {
    let full = std::path::absolute(file)?;
    let dir = full.parent().and_then(|d| d.canonicalize().ok());
    let dir = dir.with_context(|| format!("no such folder for {}", file.display()))?;
    let s = dir.to_string_lossy();
    if dir.starts_with(data.canonicalize().unwrap_or(data.to_owned()))
        || ["Mobile Documents", "CloudStorage", "Dropbox", "OneDrive"]
            .iter()
            .any(|w| s.contains(w))
    {
        bail!("keep the recovery key out of synced folders and the vault itself");
    }
    let id = Identity::generate();
    let public = id.public();
    let text = Zeroizing::new(format!(
        "# rcred recovery key, created {}\n# Opens every item: age -d -i THIS_FILE ITEM.age\n# public key: {public}\n{}\n",
        date::today(),
        id.secret().expose()
    ));
    vault::create_new(&full, text.as_bytes())?;
    Ok(public)
}

pub fn recovery(c: RecoveryCmd) -> Result<()> {
    let mut ctx = open()?;
    let add = |v: &mut Vault, key: String| -> Result<()> {
        let mut keys = v.trusted()?;
        if keys.contains(&key) {
            bail!("that key can already read the vault");
        }
        keys.push(key);
        v.set_recipients(&keys)
    };
    match c {
        RecoveryCmd::New { file } => {
            let key = new_recovery_file(&ctx.data, &file)?;
            add(&mut ctx.vault, key)?;
            println!(
                "recovery key: {} (move it somewhere offline)",
                file.display()
            );
            println!("check it with: rcred recovery check {:?}", file);
        }
        RecoveryCmd::Add { public_key } => {
            vault::crypto::check_recipient(&public_key)?;
            add(&mut ctx.vault, public_key)?;
            println!("added; every item is now readable with that key");
        }
        RecoveryCmd::Check { file } => {
            let text = Zeroizing::new(
                fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?,
            );
            let key = Identity::parse(&text)?;
            let v = Vault::open(&ctx.data, key)?;
            println!(
                "opens {} of {} items",
                v.items.len(),
                v.items.len() + v.problems.len()
            );
            if !v.problems.is_empty() || !v.trusted()?.contains(&v.identity().public()) {
                bail!(
                    "this key does not open the whole vault; add it with: rcred recovery add PUBLIC_KEY"
                );
            }
        }
    }
    Ok(())
}

fn print_keys(v: &Vault) -> Result<()> {
    let own = v.identity().public();
    for k in v.trusted()? {
        let what = if k == own {
            "this vault's key"
        } else {
            "recovery or other key"
        };
        println!("  {}  {what}", recipients::key_id(&k));
    }
    Ok(())
}

pub fn recipients(c: Option<RecipientsCmd>) -> Result<()> {
    let mut ctx = open()?;
    match c {
        None => {
            print_keys(&ctx.vault)?;
            let (t, p) = (ctx.vault.trusted()?, ctx.vault.proposed()?);
            if t != p {
                println!(
                    "\nchanged outside this machine:\n{}",
                    recipients::describe(&t, &p)
                );
                println!(
                    "to accept: rcred recipients accept {}",
                    recipients::set_id(&p)
                );
            }
        }
        Some(RecipientsCmd::Accept { id }) => {
            ctx.vault.accept_recipients(&id)?;
            println!("accepted; every item is encrypted for these keys:");
            print_keys(&ctx.vault)?;
        }
    }
    Ok(())
}

pub fn keychain(mode: &str) -> Result<()> {
    let path = config::path()?;
    let mut cfg = Config::load(&path)?;
    let data = config::data_dir()?;
    match mode {
        "on" => {
            cfg.keychain = true;
            let id = identity(&data, &cfg)?;
            kc::set(&id.public(), id.secret())?;
            cfg.save(&path)?;
            println!("on: commands do not ask for the master password");
        }
        "off" => {
            cfg.keychain = false;
            cfg.save(&path)?;
            kc::delete(&Vault::public_key(&data)?)?;
            println!("off: every command asks for the master password");
        }
        _ => {
            let held = cfg.keychain && kc::get(&Vault::public_key(&data)?)?.is_some();
            println!(
                "{}",
                match (cfg.keychain, held) {
                    (true, true) => "on",
                    (true, false) =>
                        "on, but locked: the next command asks for the master password",
                    _ => "off",
                }
            );
        }
    }
    Ok(())
}

pub fn lock() -> Result<()> {
    let data = config::data_dir()?;
    // Both are tried even if one fails.
    let key = Vault::public_key(&data).and_then(|p| kc::delete(&p));
    let clip = clipboard::clear();
    key?;
    clip.context("the key is gone, but the clipboard was not cleared")?;
    println!("locked: clipboard cleared, unlock key removed from the keychain");
    Ok(())
}

pub fn doctor() -> Result<()> {
    let mut bad = 0;
    let mut line = |level: &str, what: &str, detail: String| {
        if level == "FAIL" {
            bad += 1;
        }
        println!("  {level:<5} {what:<11} {detail}");
    };
    let cfg_path = config::path()?;
    let cfg = match Config::load(&cfg_path) {
        Ok(c) => {
            line("ok", "config", cfg_path.display().to_string());
            c
        }
        Err(e) => {
            line("FAIL", "config", format!("{e:#}"));
            Config::default()
        }
    };
    match Command::new("git").arg("--version").output() {
        Ok(o) if o.status.success() => line(
            "ok",
            "git",
            String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        ),
        _ => line("FAIL", "git", "not found; install git".into()),
    }
    let data = config::data_dir()?;
    if !Vault::exists(&data) {
        line("FAIL", "vault", "none yet; run: rcred init".into());
        bail!("{bad} problem(s)");
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&data)?.permissions().mode() & 0o777;
        if mode & 0o077 == 0 {
            line("ok", "vault", data.display().to_string());
        } else {
            line(
                "FAIL",
                "vault",
                format!(
                    "{0} is open to others; run: chmod 700 {0:?}",
                    data.display()
                ),
            );
        }
    }
    let held = keychain_identity(&data, &cfg);
    match &held {
        Ok(Some(_)) => line("ok", "unlock", "keychain; no password prompts".into()),
        Ok(None) if cfg.keychain => line(
            "warn",
            "unlock",
            "locked; the next command asks for the master password".into(),
        ),
        Ok(None) => line(
            "ok",
            "unlock",
            "master password every time (keychain off)".into(),
        ),
        Err(e) => line("FAIL", "unlock", format!("{e:#}")),
    }
    let id = match held {
        Ok(Some(id)) => Ok(id),
        _ => identity(&data, &cfg),
    };
    match id.and_then(|id| Vault::open(&data, id)) {
        Ok(v) => {
            if v.problems.is_empty() {
                line("ok", "items", format!("{} readable", v.items.len()));
            } else {
                line("FAIL", "items", format!("{} unreadable:", v.problems.len()));
                for p in &v.problems {
                    println!("        {}", clean(p));
                }
            }
            let (t, p) = (v.trusted()?, v.proposed()?);
            if t != p {
                line(
                    "FAIL",
                    "keys",
                    "the list of keys was changed elsewhere; see: rcred recipients".into(),
                );
            } else if t.len() < 2 {
                line(
                    "warn",
                    "recovery",
                    "no recovery key; add one with: rcred recovery new FILE".into(),
                );
            } else {
                line(
                    "ok",
                    "recovery",
                    "a second key can open the vault; test it with: rcred recovery check FILE"
                        .into(),
                );
            }
        }
        Err(e) => line("FAIL", "items", format!("{e:#}")),
    }
    match Git(&data.join("vault")).remote() {
        Some(r) => line("ok", "sync", redact(&r)),
        None => line("ok", "sync", "no remote; this machine only".into()),
    }
    if bad > 0 {
        bail!("{bad} problem(s)");
    }
    Ok(())
}

// --- Input ---

fn ask(label: &str, default: &str) -> Result<String> {
    if default.is_empty() {
        eprint!("{label}: ");
    } else {
        eprint!("{label} [{default}]: ");
    }
    std::io::stderr().flush()?;
    let mut s = String::new();
    if std::io::stdin().read_line(&mut s)? == 0 {
        bail!("cancelled");
    }
    let s = s.trim();
    Ok(if s.is_empty() { default } else { s }.to_owned())
}

/// Everything on stdin, minus the newline `echo` adds.
fn read_stdin_secret() -> Result<Secret> {
    let mut s = Zeroizing::new(String::new());
    std::io::stdin().take(1 << 20).read_to_string(&mut s)?;
    let t = s.strip_suffix('\n').unwrap_or(&s);
    let t = t.strip_suffix('\r').unwrap_or(t);
    if t.is_empty() {
        bail!("nothing on stdin");
    }
    Ok(Secret::new(t))
}

fn new_secret(label: &str, generate: bool, stdin: bool) -> Result<Secret> {
    if generate {
        return Ok(gen_pw::password(gen_pw::DEFAULT_LEN, true));
    }
    if stdin {
        return read_stdin_secret();
    }
    let s = ask_secret(&format!("{label} (empty: generate): "))?;
    if s.is_empty() {
        eprintln!("generated {} characters", gen_pw::DEFAULT_LEN);
        return Ok(gen_pw::password(gen_pw::DEFAULT_LEN, true));
    }
    if ask_secret("Again: ")? != s {
        bail!("they do not match; nothing saved");
    }
    Ok(s)
}

fn pair(s: &str) -> Result<(&str, &str)> {
    s.split_once('=')
        .filter(|(k, _)| !k.trim().is_empty())
        .with_context(|| {
            format!(
                "expected NAME=VALUE, got {:?}",
                s.split('=').next().unwrap_or("")
            )
        })
}

fn parse_expiry(s: &str) -> Result<String> {
    date::parse_input(s)
        .with_context(|| format!("bad date {s:?}: use YYYY-MM-DD, or days such as 90d"))
}

fn apply_meta(i: &mut Item, m: &Meta) -> Result<()> {
    for f in &m.fields {
        let (k, v) = pair(f)?;
        let hidden = i
            .field(k)
            .map(|f| f.secret)
            .or(kinds::get(&i.kind).spec(k).map(|s| s.secret))
            .unwrap_or_else(|| import_csv::looks_secret(k));
        if hidden {
            bail!(
                "{k} is secret, and arguments end up in shell history; use --stdin, or: rcred edit PATH --secret {k}"
            );
        }
        i.set(k, Secret::new(v), false, date::now());
    }
    if let Some(e) = &m.expires {
        i.expires = Some(parse_expiry(e)?);
    }
    if let Some(n) = &m.name {
        i.name = n.trim().to_owned();
    }
    if let Some(a) = &m.aliases {
        i.aliases = import_csv::list(a);
    }
    i.aliases = vault::item::aliases_for(&i.path, &i.aliases);
    for e in &m.env {
        let (k, v) = pair(e)?;
        if !v.is_empty() {
            env_run::check_env(v)?;
        }
        let f = i
            .fields
            .iter_mut()
            .find(|f| f.name.eq_ignore_ascii_case(k))
            .with_context(|| format!("no field {k:?}"))?;
        f.env = Some(v.to_owned());
    }
    Ok(())
}

// --- Items ---

pub fn add(a: AddArgs) -> Result<()> {
    let kind = kinds::find(&a.kind).with_context(|| {
        format!(
            "unknown kind {:?}; use one of {}",
            a.kind,
            kinds::ids().join(", ")
        )
    })?;
    let Some(path) = &a.path else {
        return ui(tui::Start::New(kind));
    };
    match kind.id {
        "file" => bail!("use: rcred file put FILE {path}"),
        "ssh" => bail!("use: rcred ssh import KEY {path}"),
        _ => {}
    }
    let mut ctx = open()?;
    let mut i = kind.blank();
    i.path = path.trim_matches('/').to_owned();
    vault::item::check_path(&i.path)?;
    if ctx.vault.find(&i.path).is_some() {
        bail!("{} already exists; use rcred edit or rotate", i.path);
    }
    apply_meta(&mut i, &a.meta)?;
    let tenant = ctx.cfg.tenant_id.trim();
    if !tenant.is_empty() && i.field("tenant_id").is_some() && i.value("tenant_id").is_none() {
        i.set("tenant_id", Secret::new(tenant), false, 0);
    }
    // Scripts pass everything as flags; people get asked for the rest.
    let asking = !a.stdin && !a.generate && std::io::stdin().is_terminal();
    if asking {
        for s in kind.fields.iter().filter(|s| !s.secret) {
            if i.value(s.name).is_none() {
                let v = ask(s.name, "")?;
                i.set(s.name, Secret::new(v), false, 0);
            }
        }
    }
    let v = new_secret(kind.primary(), a.generate, a.stdin)?;
    i.set(kind.primary(), v, true, 0);
    if asking && kind.rotates && i.expires.is_none() {
        let e = ask("expires (YYYY-MM-DD or 90d, empty: none)", "")?;
        if !e.is_empty() {
            i.expires = Some(parse_expiry(&e)?);
        }
    }
    let path = i.path.clone();
    ctx.vault.add(vec![i])?;
    println!("added {path}");
    Ok(())
}

pub fn edit(a: EditArgs) -> Result<()> {
    let m = &a.meta;
    let only_path = m.fields.is_empty()
        && m.env.is_empty()
        && a.secret.is_empty()
        && a.remove.is_empty()
        && !a.no_expiry
        && m.expires.is_none()
        && m.name.is_none()
        && m.aliases.is_none();
    if only_path {
        return ui(tui::Start::Edit(a.path));
    }
    let mut ctx = open()?;
    let mut i = ctx.item(&a.path)?.clone();
    for f in &a.remove {
        if i.field(f).is_none() {
            bail!("no field {f:?}");
        }
        i.fields.retain(|x| !x.name.eq_ignore_ascii_case(f));
    }
    for f in &a.secret {
        if i.field(f).is_some_and(|x| !x.secret) {
            bail!("{f} is not a secret field; use -f {f}=VALUE");
        }
        let v = new_secret(f, false, false)?;
        i.set(f, v, true, date::now());
    }
    apply_meta(&mut i, m)?;
    if a.no_expiry {
        i.expires = None;
    }
    let path = i.path.clone();
    ctx.vault.update(i)?;
    println!("updated {path}");
    Ok(())
}

pub fn rotate(a: RotateArgs) -> Result<()> {
    let mut ctx = open()?;
    let mut i = ctx.item(&a.path)?.clone();
    if kinds::is_file(&i) {
        bail!("{} holds a file; delete it and store the new one", i.path);
    }
    let field = match &a.field {
        Some(f) => f.clone(),
        None => i.primary().context("no secret field")?.name.clone(),
    };
    if !i.field(&field).is_some_and(|f| f.secret) {
        bail!("{} has no secret field {field:?}", i.path);
    }
    let v = new_secret(&format!("new {field}"), a.generate, a.stdin)?;
    i.set(&field, v, true, date::now());
    match &a.expires {
        Some(e) => i.expires = Some(parse_expiry(e)?),
        None if i.expires.is_some() => {
            eprintln!(
                "rcred: the expiry date is still {}; change it with --expires 90d",
                i.expires.as_deref().unwrap_or("")
            );
        }
        None => {}
    }
    let path = i.path.clone();
    ctx.vault.update(i)?;
    println!("rotated {field} of {path}; the old value is in its history");
    Ok(())
}

pub fn mv(from: &str, to: &str) -> Result<()> {
    let mut ctx = open()?;
    let mut i = ctx.item(from)?.clone();
    let old = std::mem::replace(&mut i.path, to.trim_matches('/').to_owned());
    i.conflict = false;
    let new = i.path.clone();
    ctx.vault.update(i)?;
    println!("{old} -> {new}");
    Ok(())
}

pub fn rm(path: &str, yes: bool) -> Result<()> {
    let mut ctx = open()?;
    let i = ctx.item(path)?;
    let (id, path) = (i.id.clone(), i.path.clone());
    if !yes && !ask(&format!("delete {path}? (y/N)"), "")?.eq_ignore_ascii_case("y") {
        bail!("not deleted");
    }
    ctx.vault.delete(&id)?;
    println!("deleted {path} (rcred undo brings it back)");
    Ok(())
}

pub fn undo() -> Result<()> {
    let paths = open()?.vault.undo()?;
    println!("undid the last change to {}", paths.join(", "));
    Ok(())
}

fn days_text(i: &Item) -> String {
    match health::days_left(i, date::today_days()) {
        Some(d) if d < 0 => "expired".into(),
        Some(d) => format!("{d}d"),
        None => String::new(),
    }
}

/// Everything but the secrets.
fn to_json(i: &Item) -> serde_json::Value {
    let fields: serde_json::Map<_, _> = i
        .fields
        .iter()
        .filter(|f| !f.secret && !f.value.is_empty())
        .map(|f| (f.name.clone(), f.value.expose().into()))
        .collect();
    let secrets: Vec<_> = i
        .fields
        .iter()
        .filter(|f| f.secret && !f.value.is_empty())
        .map(|f| &f.name)
        .collect();
    let (project, env, alias) = vault::item::split_path(&i.path);
    serde_json::json!({
        "path": i.path, "project": project, "env": env, "alias": alias, "name": i.name,
        "kind": i.kind, "fields": fields, "secret_fields": secrets,
        "aliases": i.aliases, "expires": i.expires,
        "created": i.created, "updated": i.updated,
    })
}

pub fn list(query: &str, project: Option<&str>, json: bool) -> Result<()> {
    let ctx = open()?;
    let mut items = search::rank(&ctx.vault.items, query);
    if let Some(p) = project {
        let p = p.trim().trim_matches('/');
        items.retain(|i| vault::item::project_of(&i.path) == p);
    }
    if json {
        let v: Vec<_> = items.iter().map(|i| to_json(i)).collect();
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }
    let w = items
        .iter()
        .map(|i| i.path.chars().count())
        .max()
        .unwrap_or(0);
    let mut out = std::io::stdout().lock();
    for i in items {
        let user = i.username().map_or("", |f| f.value.expose());
        let row = format!(
            "{:<w$}  {:<13}  {:<7}  {}",
            i.path,
            i.kind,
            days_text(i),
            clean(user)
        );
        // A closed pipe (| head) just ends the listing.
        if writeln!(out, "{}", row.trim_end()).is_err() {
            break;
        }
    }
    Ok(())
}

pub fn show(path: &str, json: bool) -> Result<()> {
    let ctx = open()?;
    let i = ctx.item(path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&to_json(i))?);
        return Ok(());
    }
    println!("{}", i.path);
    let row = |k: &str, v: &str| println!("  {k:<16} {v}");
    if !i.name.is_empty() {
        row("name", &clean(&i.name));
    }
    row("kind", kinds::get(&i.kind).label);
    for f in i.fields.iter().filter(|f| !f.value.is_empty()) {
        let v = if f.secret {
            "••••••••".into()
        } else {
            clean(f.value.expose())
        };
        match kinds::env_name(i, f) {
            Some(e) => row(&f.name, &format!("{v}  ${}", clean(&e))),
            None => row(&f.name, &v),
        }
    }
    if let Some(e) = &i.expires {
        row("expires", &format!("{e} ({})", days_text(i)));
    }
    if !i.aliases.is_empty() {
        row("aliases", &clean(&i.aliases.join(", ")));
    }
    if !i.history.is_empty() {
        row("old values", &i.history.len().to_string());
    }
    Ok(())
}

pub fn get(path: &str, field: Option<&str>, stdout: bool) -> Result<()> {
    let ctx = open()?;
    let i = ctx.item(path)?;
    let f = match field {
        Some(n) => i.field(n).with_context(|| {
            let names: Vec<_> = i.fields.iter().map(|f| f.name.as_str()).collect();
            format!("{} has no field {n:?}; it has {}", i.path, names.join(", "))
        })?,
        None => i
            .primary()
            .with_context(|| format!("{} has no secret", i.path))?,
    };
    if f.value.is_empty() {
        bail!("{} of {} is empty", f.name, i.path);
    }
    if f.name.eq_ignore_ascii_case("content") && i.value("encoding") == Some("base64") {
        bail!(
            "{0} is a binary file; use: rcred file get {0:?} DEST",
            i.path
        );
    }
    let v = env_run::resolve(&f.value)?;
    if stdout {
        let mut out = std::io::stdout().lock();
        out.write_all(v.expose().as_bytes())?;
        if out.is_terminal() {
            out.write_all(b"\n")?;
        }
        return Ok(out.flush()?);
    }
    ctx.copy(&v, &format!("{} of {}", f.name, i.path))
}

pub fn run(paths: &[String], command: &[String]) -> Result<()> {
    let vars = {
        let ctx = open()?;
        let items = paths
            .iter()
            .map(|p| ctx.item(p))
            .collect::<Result<Vec<_>>>()?;
        env_run::vars(&items)?
    };
    let mut c = Command::new(&command[0]);
    c.args(&command[1..]);
    // Set in the child's environment only, so they never show in `ps`.
    c.envs(vars.iter().map(|(k, v)| (k, v.expose())));
    Err(c.exec()).with_context(|| format!("running {}", command[0]))
}

pub fn generate(len: usize, symbols: bool, stdout: bool) -> Result<()> {
    if !(8..=256).contains(&len) {
        bail!("use a length from 8 to 256");
    }
    let pw = gen_pw::password(len, symbols);
    if stdout {
        println!("{}", pw.expose());
        return Ok(());
    }
    let data = config::data_dir()?;
    let cfg = Config::load(&config::path()?)?;
    if !data.exists() {
        bail!("run `rcred init` first, or use --stdout");
    }
    clipboard::copy(&data, &pw, cfg.clipboard_seconds)?;
    eprintln!("copied a {len}-character password");
    Ok(())
}

pub fn expiring(days: Option<i64>) -> Result<()> {
    let ctx = open()?;
    let limit = days.unwrap_or(ctx.cfg.expiry_days);
    let today = date::today_days();
    let mut due: Vec<(i64, &Item)> = ctx
        .vault
        .items
        .iter()
        .filter_map(|i| Some((health::days_left(i, today)?, i)))
        .filter(|(d, _)| *d <= limit)
        .collect();
    due.sort_by_key(|(d, _)| *d);
    for (_, i) in &due {
        println!(
            "{}  {:<8} {}",
            i.expires.as_deref().unwrap_or(""),
            days_text(i),
            i.path
        );
    }
    if due.is_empty() {
        println!("nothing expires within {limit} days");
    }
    Ok(())
}

pub fn audit() -> Result<()> {
    let ctx = open()?;
    let found = health::check(&ctx.vault.items, date::today_days(), ctx.cfg.expiry_days);
    for i in &ctx.vault.items {
        for issue in found.get(&i.id).into_iter().flatten() {
            let mark = if issue.is_serious() { "!" } else { "-" };
            println!("{mark} {}: {issue}", i.path);
        }
    }
    println!(
        "{} of {} credentials need attention",
        found.len(),
        ctx.vault.items.len()
    );
    Ok(())
}

// --- Sync ---

pub fn sync() -> Result<()> {
    let mut ctx = open()?;
    let r = ctx.vault.sync()?;
    println!(
        "{}; {} credentials",
        if r.pulled { "synced" } else { "pushed" },
        ctx.vault.items.len()
    );
    for c in &r.conflicts {
        println!("changed on both machines; the older version is kept as: {c}");
    }
    Ok(())
}

pub fn remote(target: Option<&str>) -> Result<()> {
    let data = config::data_dir()?;
    if !Vault::exists(&data) {
        bail!("no vault yet; create one with: rcred init");
    }
    if let Some(t) = target {
        vault::set_remote(&data, t)?;
    }
    match Git(&data.join("vault")).remote() {
        Some(r) => println!("{}", redact(&r)),
        None => println!("no remote; set one with: rcred remote URL_OR_FOLDER"),
    }
    if target.is_some() {
        println!("next: rcred sync");
    }
    Ok(())
}

// --- Files and SSH ---

const MAX_INPUT: u64 = 4 << 20;

/// Reads a file into an item of kind "file" or "ssh".
pub fn load_file(i: &mut Item, file: &Path) -> Result<()> {
    let ctx = || format!("reading {}", file.display());
    let meta = fs::metadata(file).with_context(ctx)?;
    if !meta.is_file() || meta.len() > MAX_INPUT {
        bail!("{} is not a regular file of at most 4 MB", file.display());
    }
    let data = Zeroizing::new(fs::read(file).with_context(ctx)?);
    let text = std::str::from_utf8(&data).ok();
    if i.kind == "ssh" {
        let t = text.filter(|t| t.contains("PRIVATE KEY-----"));
        let t = t.with_context(|| format!("{} is not a private key", file.display()))?;
        i.set("private_key", Secret::new(t), true, 0);
        let mut public = file.as_os_str().to_owned();
        public.push(".pub");
        if let Ok(p) = fs::read_to_string(public) {
            i.set("public_key", Secret::new(p.trim()), false, 0);
        }
        return Ok(());
    }
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    i.set("filename", Secret::new(name), false, 0);
    let (enc, body) = match text {
        Some(t) => ("text", Secret::new(t)),
        None => ("base64", Secret::new(B64.encode(&*data))),
    };
    i.set("encoding", Secret::new(enc), false, 0);
    i.set("content", body, true, 0);
    Ok(())
}

/// Writes the stored file or key to `dest` (mode 600, never overwriting).
pub fn export_file(i: &Item, dest: &Path) -> Result<()> {
    let name = match i.kind.as_str() {
        "ssh" => "private_key",
        "file" => "content",
        _ => bail!("{} does not hold a file", i.path),
    };
    let body = i.field(name).map(|f| f.value.expose()).unwrap_or("");
    let mut data = if i.value("encoding") == Some("base64") {
        B64.decode(body).context("damaged file content")?
    } else {
        body.as_bytes().to_vec()
    };
    let r = vault::create_new(dest, &data);
    data.zeroize();
    r
}

pub fn ssh_load(i: &Item, ttl: &str) -> Result<()> {
    let key = i
        .value("private_key")
        .with_context(|| format!("{} is not an SSH key", i.path))?;
    let mut child = Command::new("ssh-add")
        .args(["-t", ttl, "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("running ssh-add")?;
    {
        let mut stdin = child.stdin.take().context("ssh-add stdin")?;
        // ssh-add rejects a key without its final newline. A write error
        // means it quit early; its own message below says why.
        let _ = stdin.write_all(key.trim_end().as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "ssh-add: {}",
            clean(String::from_utf8_lossy(&out.stderr).trim())
        );
    }
    Ok(())
}

fn put(kind: &str, file: &Path, path: &str) -> Result<()> {
    let mut ctx = open()?;
    let mut i = kinds::get(kind).blank();
    i.path = path.trim_matches('/').to_owned();
    load_file(&mut i, file)?;
    let path = i.path.clone();
    ctx.vault.add(vec![i])?;
    println!(
        "stored {path}; {} is still on disk, delete it once you no longer need it",
        file.display()
    );
    Ok(())
}

pub fn file(c: FileCmd) -> Result<()> {
    match c {
        FileCmd::Put { file, path } => put("file", &file, &path),
        FileCmd::Get { path, dest } => {
            let ctx = open()?;
            export_file(ctx.item(&path)?, &dest)?;
            println!("wrote {} (readable only by you)", dest.display());
            Ok(())
        }
    }
}

pub fn ssh(c: SshCmd) -> Result<()> {
    match c {
        SshCmd::Import { key, path } => put("ssh", &key, &path),
        SshCmd::Load { path, ttl } => {
            let ctx = open()?;
            let i = ctx.item(&path)?;
            ssh_load(i, &ttl)?;
            println!("loaded {} into ssh-agent for {ttl}", i.path);
            Ok(())
        }
    }
}

pub fn import(file: &Path, overwrite: bool) -> Result<()> {
    let items = import_csv::read(file)?;
    let mut ctx = open()?;
    let (old, new): (Vec<_>, Vec<_>) = items
        .into_iter()
        .partition(|i| ctx.vault.find(&i.path).is_some());
    let added = new.len();
    if added > 0 {
        ctx.vault.add(new)?;
    }
    let mut updated = 0;
    for i in &old {
        if !overwrite {
            println!("skipped {} (exists; --overwrite updates it)", i.path);
            continue;
        }
        let mut cur = ctx.vault.find(&i.path).context("item vanished")?.clone();
        for f in i.fields.iter().filter(|f| !f.value.is_empty()) {
            // The CSV's main column goes to this item's main secret.
            let main = i.primary().is_some_and(|p| p.name == f.name);
            let name = match cur.primary() {
                Some(p) if main => p.name.clone(),
                _ => f.name.clone(),
            };
            cur.set(&name, f.value.clone(), f.secret, date::now());
        }
        if i.expires.is_some() {
            cur.expires = i.expires.clone();
        }
        ctx.vault.update(cur)?;
        updated += 1;
    }
    println!(
        "added {added}, updated {updated}, skipped {}",
        old.len() - updated
    );
    println!(
        "{} still holds these secrets in plain text; delete it",
        file.display()
    );
    Ok(())
}

/// Adds new credentials and updates existing ones from a YAML file. All are
/// checked before anything is written.
pub fn import_yaml(file: &Path, dry_run: bool) -> Result<()> {
    let incoming = import_yaml::read(file)?;
    let mut ctx = open()?;
    let now = date::now();
    let mut new = Vec::new();
    let mut changed = Vec::new();
    let mut same = 0;
    let mut bad = Vec::new();
    for inc in incoming {
        let i = inc.item;
        let Some(cur) = ctx.vault.find(&i.path) else {
            if i.primary().is_none_or(|f| f.value.is_empty()) {
                bad.push(format!(
                    "{}: new, so it needs {}",
                    i.path,
                    kinds::get(&i.kind).primary()
                ));
            }
            new.push(i);
            continue;
        };
        if cur.kind != i.kind {
            bad.push(format!(
                "{}: is {} in the vault, not {}",
                i.path, cur.kind, i.kind
            ));
            continue;
        }
        let mut up = cur.clone();
        let mut what = Vec::new();
        for f in i.fields.iter().filter(|f| !f.value.is_empty()) {
            if up.value(&f.name) != Some(f.value.expose()) {
                what.push(f.name.clone());
                up.set(&f.name, f.value.clone(), f.secret, now);
            }
        }
        if i.expires.is_some() && i.expires != up.expires {
            what.push("expires".into());
            up.expires = i.expires.clone();
        }
        if inc.set_name && i.name != up.name {
            what.push("name".into());
            up.name = i.name.clone();
        }
        if inc.set_aliases && i.aliases != up.aliases {
            what.push("aliases".into());
            up.aliases = i.aliases.clone();
        }
        if what.is_empty() {
            same += 1;
        } else {
            changed.push((up, what));
        }
    }
    if !bad.is_empty() {
        bail!("nothing imported; fix these first:\n  {}", bad.join("\n  "));
    }
    let verb = |now: &str, later: &str| {
        if dry_run {
            later.to_owned()
        } else {
            now.to_owned()
        }
    };
    for i in &new {
        println!("{} {}  ({})", verb("added", "would add"), i.path, i.kind);
    }
    for (i, what) in &changed {
        println!(
            "{} {}  ({})",
            verb("updated", "would update"),
            i.path,
            what.join(", ")
        );
    }
    let (added, updated) = (new.len(), changed.len());
    if !dry_run {
        if !new.is_empty() {
            ctx.vault.add(new)?;
        }
        for (i, _) in changed {
            ctx.vault.update(i)?;
        }
    }
    println!(
        "{}: {added} new, {updated} changed, {same} unchanged",
        if dry_run {
            "dry run, nothing written"
        } else {
            "done"
        }
    );
    if !dry_run && added + updated > 0 {
        println!(
            "{} still holds these secrets in plain text; delete it",
            file.display()
        );
    }
    Ok(())
}
