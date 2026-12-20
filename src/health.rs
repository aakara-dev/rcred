//! Finds credentials that need attention.

use std::collections::{BTreeMap, HashMap};

use crate::date;
use crate::kinds;
use crate::vault::Item;

#[derive(Debug, Clone, PartialEq)]
pub enum Issue {
    Expired(i64),
    Due(i64),
    Weak,
    Reused(Vec<String>),
    NoExpiry,
    Conflict,
}

impl std::fmt::Display for Issue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Issue::Expired(d) => write!(f, "expired {d}d ago"),
            Issue::Due(0) => write!(f, "expires today"),
            Issue::Due(d) => write!(f, "expires in {d}d"),
            Issue::Weak => write!(f, "weak secret"),
            Issue::Reused(p) => write!(f, "same secret as {}", p.join(", ")),
            Issue::NoExpiry => write!(f, "no expiry date"),
            Issue::Conflict => write!(f, "copy from a sync conflict: keep one, delete the other"),
        }
    }
}

impl Issue {
    pub fn is_serious(&self) -> bool {
        !matches!(self, Issue::NoExpiry | Issue::Due(_))
    }
}

/// Days until expiry; negative once past.
pub fn days_left(item: &Item, today: i64) -> Option<i64> {
    Some(date::parse(item.expires.as_deref()?)? - today)
}

/// Issues by item id; items without any are left out.
pub fn check(items: &[Item], today: i64, due_days: i64) -> BTreeMap<String, Vec<Issue>> {
    let mut users: HashMap<&str, Vec<&Item>> = HashMap::new();
    let main = |i: &Item| !kinds::is_file(i) && i.kind != "note";
    for i in items.iter().filter(|i| main(i) && !i.conflict) {
        for f in i.fields.iter().filter(|f| f.secret) {
            let v = f.value.expose();
            let list = users.entry(v).or_default();
            if !v.is_empty() && !list.iter().any(|x| x.id == i.id) {
                list.push(i);
            }
        }
    }
    let mut out = BTreeMap::new();
    for i in items {
        let mut v = Vec::new();
        if i.conflict {
            v.push(Issue::Conflict);
        }
        match days_left(i, today) {
            Some(d) if d < 0 => v.push(Issue::Expired(-d)),
            Some(d) if d <= due_days => v.push(Issue::Due(d)),
            None if kinds::get(&i.kind).rotates => v.push(Issue::NoExpiry),
            _ => {}
        }
        if main(i) {
            if i.primary().is_some_and(|f| weak(f.value.expose())) {
                v.push(Issue::Weak);
            }
            let mut same: Vec<String> = i
                .fields
                .iter()
                .filter(|f| f.secret)
                .filter_map(|f| users.get(f.value.expose()))
                .flatten()
                .filter(|o| o.id != i.id)
                .map(|o| o.path.clone())
                .collect();
            same.sort();
            same.dedup();
            if !same.is_empty() && !i.conflict {
                v.push(Issue::Reused(same));
            }
        }
        if !v.is_empty() {
            out.insert(i.id.clone(), v);
        }
    }
    out
}

/// Rough: too short, or short with a single kind of character.
fn weak(s: &str) -> bool {
    if s.is_empty() || s.starts_with(crate::env_run::KEYVAULT) {
        return false;
    }
    let class = |f: fn(&char) -> bool| usize::from(s.chars().any(|c| f(&c)));
    let classes = class(char::is_ascii_lowercase)
        + class(char::is_ascii_uppercase)
        + class(char::is_ascii_digit)
        + class(|c| !c.is_ascii_alphanumeric());
    let n = s.chars().count();
    n < 12 || (classes < 2 && n < 20)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Secret;

    fn item(id: &str, kind: &str, secret: &str, expires: Option<&str>) -> Item {
        let k = kinds::get(kind);
        let mut i = k.blank();
        i.id = id.into();
        i.path = format!("p/{id}");
        i.expires = expires.map(Into::into);
        i.set(k.primary(), Secret::new(secret), true, 0);
        i
    }

    #[test]
    fn finds_each_issue() {
        let today = date::parse("2027-01-10").unwrap();
        let items = [
            item("a", "api", "Good-secret-12345", Some("2027-01-01")),
            item("b", "api", "Other-secret-1234", Some("2027-01-20")),
            item("c", "web", "Good-secret-12345", None),
            item("d", "web", "short", None),
            item("e", "database", "keyvault://kv/x", None),
            item("f", "web", "Fine-secret-98765", None),
        ];
        let h = check(&items, today, 30);
        assert_eq!(
            h["a"],
            [Issue::Expired(9), Issue::Reused(vec!["p/c".into()])]
        );
        assert_eq!(h["b"], [Issue::Due(10)]);
        assert_eq!(h["c"], [Issue::Reused(vec!["p/a".into()])]);
        assert_eq!(h["d"], [Issue::Weak]);
        assert_eq!(h["e"], [Issue::NoExpiry]);
        assert!(!h.contains_key("f"));
    }
}
