//! Imports a plaintext CSV: `path` and `password` (or `secret`) columns, plus
//! optional `kind`, `name`, `aliases`, `expires`; any other column becomes a
//! field.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::date;
use crate::env_run;
use crate::kinds;
use crate::vault::item::check_path;
use crate::vault::{Item, Secret};

pub fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Into::into)
        .collect()
}

/// Column names whose values should be hidden.
pub fn looks_secret(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "passphrase",
        "access_key",
        "private_key",
        "api_key",
    ]
    .iter()
    .any(|w| n.contains(w))
}

/// Parses the whole file first: any bad row stops the import, so a half-read
/// file never ends up in the vault.
pub fn read(path: &Path) -> Result<Vec<Item>> {
    let mut r = csv::ReaderBuilder::new()
        .flexible(false)
        .from_path(path)
        .with_context(|| format!("reading {}", path.display()))?;
    let head: Vec<String> = r
        .headers()?
        .iter()
        .map(|h| h.trim_start_matches('\u{feff}').trim().to_owned())
        .collect();
    let col = |n: &str| head.iter().position(|h| h.eq_ignore_ascii_case(n));
    let path_col = col("path").context("the CSV has no `path` column")?;
    let main_col = col("password")
        .or_else(|| col("secret"))
        .context("the CSV has no `password` (or `secret`) column")?;

    let mut items = Vec::new();
    let mut seen: HashMap<String, u64> = HashMap::new();
    let mut bad = Vec::new();
    for row in r.records() {
        // The csv error names the line and column count, not the contents.
        let row = row?;
        let line = row.position().map_or(0, |p| p.line());
        match item(&head, &row, path_col, main_col) {
            Ok(i) => {
                if let Some(first) = seen.insert(i.path.clone(), line) {
                    bad.push(format!("line {line}: {} is also on line {first}", i.path));
                }
                items.push(i);
            }
            Err(e) => bad.push(format!("line {line}: {e:#}")),
        }
    }
    if !bad.is_empty() {
        bail!("nothing imported; fix these first:\n  {}", bad.join("\n  "));
    }
    Ok(items)
}

fn item(
    head: &[String],
    row: &csv::StringRecord,
    path_col: usize,
    main_col: usize,
) -> Result<Item> {
    let get = |n: usize| row.get(n).unwrap_or("");
    let by_name = |n: &str| head.iter().position(|h| h.eq_ignore_ascii_case(n)).map(get);
    let kind = match by_name("kind").map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => kinds::find(k).with_context(|| {
            format!("unknown kind {k:?}; use one of {}", kinds::ids().join(", "))
        })?,
        None => kinds::get("custom"),
    };
    let mut i = kind.blank();
    i.path = get(path_col).trim().trim_matches('/').to_owned();
    check_path(&i.path)?;
    if get(main_col).is_empty() {
        bail!("no secret for {}", i.path);
    }
    i.set(kind.primary(), Secret::new(get(main_col)), true, 0);
    for (n, name) in head.iter().enumerate() {
        let v = get(n);
        if n == path_col || n == main_col || name.is_empty() || v.trim().is_empty() {
            continue;
        }
        match name.to_lowercase().as_str() {
            "kind" => {}
            "name" => i.name = v.trim().to_owned(),
            "aliases" => i.aliases = list(v),
            "expires" => {
                i.expires = Some(
                    date::parse_input(v.trim())
                        .with_context(|| format!("bad expiry date {v:?}: use YYYY-MM-DD"))?,
                );
            }
            _ => {
                let hide = kind.spec(name).map_or(looks_secret(name), |s| s.secret);
                i.set(name, Secret::new(v.trim()), hide, 0);
                // ALL_CAPS columns were environment variables in `cred`.
                if name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                {
                    env_run::check_env(name)?;
                    if let Some(f) = i.fields.last_mut() {
                        f.env = Some(name.clone());
                    }
                }
            }
        }
    }
    i.aliases = crate::vault::item::aliases_for(&i.path, &i.aliases);
    Ok(i)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str) -> Result<Vec<Item>> {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), text).unwrap();
        read(f.path())
    }

    #[test]
    fn reads_paths_with_spaces_and_hides_secret_columns() {
        let v = run(
            "\u{feff}path,password,kind,username,aliases,expires,backup_token,PGHOST\n\
             web/my site,\"a,b \",web,ada,\"x, y\",2027-01-01,tok,db1\n",
        )
        .unwrap();
        let i = &v[0];
        assert_eq!(i.path, "web/my site");
        assert_eq!(i.value("password"), Some("a,b "));
        // The path's last part comes first: the path is built from it.
        assert_eq!(i.aliases, ["my site", "x", "y"]);
        assert!(i.field("backup_token").unwrap().secret);
        assert_eq!(i.field("PGHOST").unwrap().env.as_deref(), Some("PGHOST"));
    }

    #[test]
    fn duplicates_and_bad_rows_stop_everything_without_leaking() {
        let e = run("path,password\na,TOPSECRET\na,OTHERSECRET\n,x\nb,\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("line 3: a is also on line 2"), "{e}");
        assert!(e.contains("line 4") && e.contains("line 5"), "{e}");
        assert!(!e.contains("SECRET"));
        let e = format!(
            "{:#}",
            run("path,password\na,TOPSECRET,extra\n").unwrap_err()
        );
        assert!(!e.contains("TOPSECRET"), "{e}");
    }
}
