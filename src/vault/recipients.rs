//! Which public keys items are encrypted to.
//!
//! The list in the synced repo is only a proposal: anyone who can write to the
//! sync folder could add their own key there. rcred encrypts to the local
//! `trusted-recipients` and stops when the two differ, until the user accepts.

use super::crypto;

pub fn parse(text: &str) -> Vec<String> {
    let mut v: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    v.sort();
    v.dedup();
    v
}

pub fn format(keys: &[String]) -> String {
    parse(&keys.join("\n")).join("\n") + "\n"
}

/// Short name for one key, e.g. `3f9a-11c2-88d0-4b7e`.
pub fn key_id(key: &str) -> String {
    let h = crypto::sha256(key.as_bytes());
    [&h[..4], &h[4..8], &h[8..12], &h[12..16]].join("-")
}

/// Short name for a whole list, used to accept exactly the list that was shown.
pub fn set_id(keys: &[String]) -> String {
    key_id(&format(keys))
}

/// Describes how `new` differs from `trusted`, one line per key.
pub fn describe(trusted: &[String], new: &[String]) -> String {
    let added = new.iter().filter(|k| !trusted.contains(k));
    let removed = trusted.iter().filter(|k| !new.contains(k));
    added
        .map(|k| format!("  + {}", key_id(k)))
        .chain(removed.map(|k| format!("  - {}", key_id(k))))
        .collect::<Vec<_>>()
        .join("\n")
}
