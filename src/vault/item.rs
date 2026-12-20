//! What one credential looks like once decrypted.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// Text that is wiped from memory on drop and never shows up in `{:?}`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(Zeroizing::new(s.into()))
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Secret::new)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    /// Wrapped even for non-secret fields, so nothing leaks through Debug.
    pub value: Secret,
    #[serde(default)]
    pub secret: bool,
    /// Variable name for `rcred run`; overrides the kind's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
}

/// A secret value that was replaced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OldValue {
    pub field: String,
    pub value: Secret,
    pub replaced: i64,
}

/// Old values kept per item.
const HISTORY: usize = 10;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Item {
    pub id: String,
    /// Changes on every save, so a stale editor cannot overwrite a newer copy.
    pub rev: String,
    pub path: String,
    pub kind: String,
    pub fields: Vec<Field>,
    pub tags: Vec<String>,
    pub aliases: Vec<String>,
    /// YYYY-MM-DD
    pub expires: Option<String>,
    pub notes: Secret,
    pub created: i64,
    pub updated: i64,
    pub history: Vec<OldValue>,
    /// This is the losing side of a sync conflict, kept for review.
    pub conflict: bool,
}

impl Item {
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.field(name)
            .map(|f| f.value.expose())
            .filter(|v| !v.is_empty())
    }

    /// The secret that `y` and `rcred get PATH` copy.
    pub fn primary(&self) -> Option<&Field> {
        self.fields
            .iter()
            .find(|f| f.secret && !f.value.is_empty())
            .or_else(|| self.fields.iter().find(|f| f.secret))
    }

    pub fn username(&self) -> Option<&Field> {
        ["username", "client_id", "account"]
            .iter()
            .find_map(|n| self.field(n).filter(|f| !f.secret && !f.value.is_empty()))
    }

    /// Sets a field, adding it if needed. Replaced secrets go to the history.
    pub fn set(&mut self, name: &str, value: Secret, secret: bool, now: i64) {
        match self.fields.iter_mut().find(|f| f.name == name) {
            Some(f) => {
                if f.value == value {
                    return;
                }
                let old = std::mem::replace(&mut f.value, value);
                if f.secret && !old.is_empty() {
                    self.history.insert(
                        0,
                        OldValue {
                            field: name.to_owned(),
                            value: old,
                            replaced: now,
                        },
                    );
                    self.history.truncate(HISTORY);
                }
            }
            None => self.fields.push(Field {
                name: name.to_owned(),
                value,
                secret,
                env: None,
            }),
        }
    }

    /// Same credential, ignoring bookkeeping that differs between machines.
    pub fn same_content(&self, other: &Item) -> bool {
        let strip = |i: &Item| Item {
            rev: String::new(),
            updated: 0,
            ..i.clone()
        };
        strip(self) == strip(other)
    }
}

/// Paths are `/`-separated, with no empty parts or control characters.
pub fn check_path(path: &str) -> anyhow::Result<()> {
    if path.is_empty() {
        anyhow::bail!("the path is empty");
    }
    if path.chars().any(char::is_control) {
        anyhow::bail!("the path has control characters");
    }
    if path != path.trim() || path.split('/').any(|p| p.trim().is_empty()) {
        anyhow::bail!(
            "bad path {path:?}: use parts separated by single slashes, e.g. azure/dev/app"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_values() {
        let mut i = Item::default();
        i.set("password", Secret::new("hunter2"), true, 1);
        i.set("password", Secret::new("hunter3"), true, 2);
        i.notes = Secret::new("hunter4");
        let s = format!("{i:?}");
        assert!(s.contains("<redacted>") && !s.contains("hunter"), "{s}");
    }

    #[test]
    fn replacing_a_secret_keeps_the_old_one() {
        let mut i = Item::default();
        i.set("password", Secret::new("a"), true, 1);
        i.set("password", Secret::new("a"), true, 2);
        assert!(i.history.is_empty(), "same value is not a change");
        i.set("password", Secret::new("b"), true, 3);
        assert_eq!(i.history[0].value.expose(), "a");
        i.set("user", Secret::new("x"), false, 4);
        i.set("user", Secret::new("y"), false, 5);
        assert_eq!(i.history.len(), 1, "only secrets are kept");
    }

    #[test]
    fn paths() {
        assert!(check_path("azure/dev/my app").is_ok());
        for bad in ["", "/a", "a/", "a//b", " a", "a\nb", "a\x1b[2J"] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
    }
}
