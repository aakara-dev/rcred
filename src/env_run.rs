//! `rcred run`: secrets as environment variables of one process.

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use crate::kinds;
use crate::vault::{Item, Secret};

/// A value like `keyvault://VAULT/SECRET` is a pointer, fetched when used.
pub const KEYVAULT: &str = "keyvault://";

/// Returns the value itself, or what its Key Vault pointer refers to.
pub fn resolve(value: &Secret) -> Result<Secret> {
    let Some(rest) = value.expose().strip_prefix(KEYVAULT) else {
        return Ok(value.clone());
    };
    let ok = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let (vault, name) = rest
        .split_once('/')
        .filter(|(v, n)| ok(v) && ok(n))
        .context("bad Key Vault pointer: use keyvault://VAULT/SECRET")?;
    let out = Command::new("az")
        .args([
            "keyvault", "secret", "show", "--query", "value", "-o", "tsv",
        ])
        .args(["--vault-name", vault, "--name", name])
        .stdin(Stdio::null())
        .output()
        .context("running az; is the Azure CLI installed?")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!(
            "az could not read {vault}/{name}: {}",
            err.lines().next().unwrap_or("unknown error")
        );
    }
    let text = zeroize::Zeroizing::new(String::from_utf8(out.stdout).context("not text")?);
    // Only the newline az adds; the secret may end in spaces.
    Ok(Secret::new(text.strip_suffix('\n').unwrap_or(&text)))
}

/// Names that would change which code the command runs. An item can come from
/// a synced remote, so these are refused.
fn check_name(name: &str) -> Result<()> {
    let valid = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let risky = name.starts_with("LD_")
        || name.starts_with("DYLD_")
        || [
            "PATH",
            "HOME",
            "SHELL",
            "IFS",
            "ENV",
            "BASH_ENV",
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "PYTHONHOME",
            "NODE_OPTIONS",
            "PERL5LIB",
            "PERL5OPT",
            "RUBYOPT",
            "RUBYLIB",
            "JAVA_TOOL_OPTIONS",
            "GIT_SSH_COMMAND",
            "EDITOR",
            "VISUAL",
            "PAGER",
        ]
        .contains(&name);
    if !valid || risky {
        bail!("{name:?} cannot be used as a variable for secrets");
    }
    Ok(())
}

pub fn check_env(name: &str) -> Result<()> {
    check_name(name)
}

/// Variables for a set of items. Two items must not fight over one name.
pub fn vars(items: &[&Item]) -> Result<BTreeMap<String, Secret>> {
    let mut out: BTreeMap<String, Secret> = BTreeMap::new();
    for i in items {
        let before = out.len();
        for f in i.fields.iter().filter(|f| !f.value.is_empty()) {
            let Some(name) = kinds::env_name(i, f) else {
                continue;
            };
            check_name(&name).with_context(|| format!("{}, field {}", i.path, f.name))?;
            if out.contains_key(&name) {
                bail!("{name} is set twice; the second time by {}", i.path);
            }
            out.insert(name, resolve(&f.value)?);
        }
        if out.len() == before {
            bail!(
                "{} has no variables; set one with: rcred edit {:?} --env FIELD=VAR",
                i.path,
                i.path
            );
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(engine: &str) -> Item {
        let mut i = kinds::get("database").blank();
        i.path = "db/x".into();
        i.set("engine", Secret::new(engine), false, 0);
        i.set("username", Secret::new("u"), false, 0);
        i.set("password", Secret::new("p w$"), true, 0);
        i
    }

    #[test]
    fn names_follow_the_engine() {
        let keys = |e| vars(&[&db(e)]).unwrap().into_keys().collect::<Vec<_>>();
        assert_eq!(keys("Postgres"), ["PGPASSWORD", "PGUSER"]);
        assert_eq!(keys("oracle"), ["DB_PASSWORD", "DB_USER"]);
        assert_eq!(vars(&[&db("pg")]).unwrap()["PGPASSWORD"].expose(), "p w$");
    }

    #[test]
    fn clashes_and_code_loading_names_are_refused() {
        let a = db("pg");
        assert!(vars(&[&a, &a]).is_err());
        for bad in [
            "PATH",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "A B",
            "1A",
            "",
        ] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        let mut i = db("pg");
        i.fields[4].env = Some("BASH_ENV".into());
        assert!(vars(&[&i]).is_err());
    }

    #[test]
    fn pointer_syntax() {
        assert_eq!(resolve(&Secret::new("plain")).unwrap().expose(), "plain");
        for bad in [
            "keyvault://",
            "keyvault://v",
            "keyvault://v/--x y",
            "keyvault:///n",
        ] {
            assert!(resolve(&Secret::new(bad)).is_err(), "{bad}");
        }
    }
}
