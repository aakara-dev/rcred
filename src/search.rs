//! Finding items by anything except their secrets.

use crate::kinds;
use crate::vault::Item;

/// Ranks an item against space-separated words; None if any word is missing.
pub fn score(item: &Item, query: &str) -> Option<i32> {
    let path = item.path.to_lowercase();
    let name = path.rsplit('/').next().unwrap_or(&path).to_owned();
    let mut other: Vec<String> = item
        .tags
        .iter()
        .chain(&item.aliases)
        .map(|s| s.to_lowercase())
        .collect();
    other.push(kinds::get(&item.kind).label.to_lowercase());
    other.push(item.kind.clone());
    other.extend(
        item.fields
            .iter()
            .filter(|f| !f.secret)
            .map(|f| f.value.expose().to_lowercase()),
    );
    let mut total = 0;
    for w in query.to_lowercase().split_whitespace() {
        total += if item.aliases.iter().any(|a| a.eq_ignore_ascii_case(w)) || name == w {
            100
        } else if name.contains(w) {
            60
        } else if path.contains(w) {
            40
        } else if other.iter().any(|o| o.contains(w)) {
            20
        } else if in_order(&path, w) {
            5
        } else {
            return None;
        };
    }
    Some(total)
}

/// All letters of `w` appear in `text` in order, e.g. "adsp" in "azure/dev/sp".
fn in_order(text: &str, w: &str) -> bool {
    let mut t = text.chars();
    w.chars().all(|c| t.any(|x| x == c))
}

/// Best matches first; keeps path order among equals.
pub fn rank<'a>(items: &'a [Item], query: &str) -> Vec<&'a Item> {
    let mut v: Vec<(i32, &Item)> = items
        .iter()
        .filter_map(|i| Some((score(i, query)?, i)))
        .collect();
    v.sort_by_key(|(s, _)| -s);
    v.into_iter().map(|(_, i)| i).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Secret;

    #[test]
    fn ranks_and_never_matches_secrets() {
        let mk = |p: &str, alias: &str| {
            let mut i = kinds::get("web").blank();
            i.path = p.into();
            i.aliases = vec![alias.into()];
            i.set("username", Secret::new("ada"), false, 0);
            i.set("password", Secret::new("topsecret"), true, 0);
            i
        };
        let items = [
            mk("azure/dbx/a", "x"),
            mk("web/dbx", "y"),
            mk("web/z", "dbx"),
        ];
        let got: Vec<_> = rank(&items, "dbx").iter().map(|i| i.path.clone()).collect();
        assert_eq!(got, ["web/dbx", "web/z", "azure/dbx/a"]);
        assert_eq!(rank(&items, "ada").len(), 3);
        assert_eq!(rank(&items, "topsecret").len(), 0);
        assert_eq!(rank(&items, "azx").len(), 1, "letters in order");
        assert_eq!(rank(&items, "").len(), 3);
    }
}
