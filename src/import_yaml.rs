//! Imports many credentials from one YAML file; see examples/import.yaml.
//!
//! The whole file is read and checked first, so a typo or a missing secret
//! imports nothing. Errors name the entry and the field, never a value.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_yaml_ng::{Mapping, Value};

use crate::date;
use crate::import_csv::looks_secret;
use crate::kinds;
use crate::vault::item::{aliases_for, path_for};
use crate::vault::{Item, Secret};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// Defaults for every entry.
    #[serde(default)]
    project: String,
    #[serde(default)]
    env: String,
    items: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    kind: String,
    project: Option<String>,
    env: Option<String>,
    /// Names the path; `aliases` adds more.
    alias: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    name: Option<String>,
    expires: Option<Value>,
    #[serde(default)]
    fields: Mapping,
}

/// One credential from the file, and what it says to change.
#[derive(Debug)]
pub struct Incoming {
    pub item: Item,
    pub set_name: bool,
    pub set_aliases: bool,
}

pub fn read(path: &Path) -> Result<Vec<Incoming>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse(&text)
}

pub fn parse(text: &str) -> Result<Vec<Incoming>> {
    // serde_yaml_ng's messages give the line and the expected shape, not
    // the text found there.
    let file: File = serde_yaml_ng::from_str(text).context("not a valid import file")?;
    let mut out = Vec::new();
    let mut bad = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (n, e) in file.items.iter().enumerate() {
        let what = format!(
            "item {} ({})",
            n + 1,
            e.alias
                .as_deref()
                .or(e.aliases.first().map(String::as_str))
                .unwrap_or("no alias")
        );
        match entry(&file, e) {
            Ok(inc) => {
                if let Some(first) = seen.insert(inc.item.path.clone(), n + 1) {
                    bad.push(format!("{what}: {} is also item {first}", inc.item.path));
                }
                out.push(inc);
            }
            Err(err) => bad.push(format!("{what}: {err:#}")),
        }
    }
    if !bad.is_empty() {
        bail!("nothing imported; fix these first:\n  {}", bad.join("\n  "));
    }
    Ok(out)
}

fn entry(file: &File, e: &Entry) -> Result<Incoming> {
    let kind = kinds::find(e.kind.trim()).with_context(|| {
        format!(
            "unknown kind {:?}; use one of {}",
            e.kind,
            kinds::ids().join(", ")
        )
    })?;
    if kind.id == "file" {
        bail!("files come from disk: rcred file put FILE PATH");
    }
    let mut aliases: Vec<String> = e
        .alias
        .iter()
        .chain(&e.aliases)
        .map(|a| a.trim().to_owned())
        .collect();
    aliases.retain(|a| !a.is_empty());
    aliases.dedup();
    let project = e.project.as_deref().unwrap_or(&file.project);
    let env = e.env.as_deref().unwrap_or(&file.env);
    let mut i = kind.blank();
    i.path = path_for(project, env, &aliases)?;
    i.aliases = aliases_for(&i.path, &aliases);
    if let Some(n) = &e.name {
        i.name = n.trim().to_owned();
    }
    if let Some(v) = &e.expires {
        let s = scalar(v).context("expires")?;
        i.expires = Some(
            date::parse_input(s.trim())
                .with_context(|| format!("bad expires {s:?}: use YYYY-MM-DD or 90d"))?,
        );
    }
    for (k, v) in &e.fields {
        let Value::String(k) = k else {
            bail!("field names must be text");
        };
        let (name, secret) = match kind.spec(k) {
            Some(s) => (s.name.to_owned(), s.secret),
            None => {
                let up = k.trim().to_uppercase();
                if up.is_empty() || !up.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    bail!("field {k:?}: use letters, digits and _, e.g. SAS_TOKEN");
                }
                let secret = looks_secret(&up);
                (up, secret)
            }
        };
        let v = scalar(v).with_context(|| format!("field {name}"))?;
        // Multi-line values (keys) keep their lines; others lose stray spaces.
        let v = if v.contains('\n') {
            v
        } else {
            v.trim().to_owned()
        };
        i.set(&name, Secret::new(v), secret, 0);
    }
    Ok(Incoming {
        item: i,
        set_name: e.name.is_some(),
        set_aliases: e.alias.is_some() || !e.aliases.is_empty(),
    })
}

/// A YAML value as text; ports and dates may be written without quotes.
fn scalar(v: &Value) -> Result<String> {
    Ok(match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        _ => bail!("must be a single value, not a list or map"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_file_reads() {
        let v = parse(include_str!("../examples/import.yaml")).unwrap();
        assert!(v.len() >= 8);
        let sp = &v[0].item;
        assert_eq!(sp.kind, "azure-sp");
        assert_eq!(sp.path, "ingest/dev/sp-deployer");
        assert!(sp.field("CLIENT_SECRET").unwrap().secret);
        // Every kind's main secret is filled in.
        for i in v.iter().map(|i| &i.item) {
            assert!(
                i.primary().is_some_and(|f| !f.value.is_empty()),
                "{}",
                i.path
            );
        }
    }

    #[test]
    fn defaults_spelling_and_extra_fields() {
        let v = parse(
            "project: core\nenv: prod\nitems:\n\
             - kind: databricks\n  alias: etl\n  name: ETL SP\n  expires: 90d\n  \
             fields: {client_id: abc, token: SECRETVALUE, workspace_name: core-ws}\n\
             - kind: database\n  env: dev\n  alias: pg\n  \
             fields: {PORT: 5432, PASSWORD: pw, api_key: k}\n",
        )
        .unwrap();
        let dbx = &v[0].item;
        assert_eq!(dbx.path, "core/prod/etl");
        assert_eq!(dbx.name, "ETL SP");
        assert!(dbx.expires.is_some());
        // Known fields take the kind's spelling; others are upper-cased.
        assert_eq!(dbx.fields[0].name, "CLIENT_ID");
        assert_eq!(dbx.value("TOKEN"), Some("SECRETVALUE"));
        assert!(!dbx.field("WORKSPACE_NAME").unwrap().secret);
        let pg = &v[1].item;
        assert_eq!(pg.path, "core/dev/pg");
        assert_eq!(pg.value("PORT"), Some("5432"));
        assert!(pg.field("API_KEY").unwrap().secret, "looks secret");
    }

    #[test]
    fn mistakes_stop_everything_without_leaking() {
        let e = parse(
            "items:\n\
             - {kind: nope, alias: a, fields: {TOKEN: TOPSECRET1}}\n\
             - {kind: api, fields: {TOKEN: TOPSECRET2}}\n\
             - {kind: api, alias: x, fields: {TOKEN: TOPSECRET3}}\n\
             - {kind: api, alias: x, fields: {TOKEN: TOPSECRET4}}\n\
             - {kind: file, alias: f}\n\
             - {kind: api, alias: b, expires: someday, fields: {TOKEN: TOPSECRET5}}\n",
        )
        .unwrap_err();
        let e = format!("{e:#}");
        for want in [
            "unknown kind",
            "give it an alias",
            "also item 3",
            "file put",
            "bad expires",
        ] {
            assert!(e.contains(want), "{want} missing in {e}");
        }
        assert!(!e.contains("TOPSECRET"), "{e}");
        let e = format!(
            "{:#}",
            parse("items:\n- {kind: api, alias: a, tags: [x]}\n").unwrap_err()
        );
        assert!(e.contains("tags"), "{e}");
    }
}
