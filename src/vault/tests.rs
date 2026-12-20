use std::fs;
use std::path::Path;

use tempfile::TempDir;

use super::git::Git;
use super::*;

fn item(path: &str, secret: &str) -> Item {
    let mut i = Item {
        path: path.into(),
        kind: "web".into(),
        ..Default::default()
    };
    i.set("password", Secret::new(secret), true, 0);
    i
}

fn vault(dir: &Path) -> Vault {
    Vault::create(dir, Identity::generate(), &Secret::new("pw"), None).unwrap()
}

/// Same key on a second machine, synced through a bare repo.
fn two_machines(t: &TempDir) -> (Vault, Vault) {
    let remote = t.path().join("remote.git");
    let mut a = vault(&t.path().join("a"));
    a.add(vec![item("web/x", "one")]).unwrap();
    set_remote(&t.path().join("a"), remote.to_str().unwrap()).unwrap();
    a.sync().unwrap();
    let b = clone_remote(
        &t.path().join("b"),
        remote.to_str().unwrap(),
        &t.path().join("a/identity.age"),
        &Secret::new("pw"),
    )
    .unwrap();
    (a, b)
}

fn secret(v: &Vault, path: &str) -> String {
    let i = v.find(path).unwrap_or_else(|| panic!("no {path}"));
    i.value("password").unwrap().to_owned()
}

fn change(v: &mut Vault, path: &str, to: &str) {
    let mut i = v.find(path).unwrap().clone();
    i.set("password", Secret::new(to), true, 9);
    v.update(i).unwrap();
}

#[test]
fn add_update_delete_survive_reopening() {
    let t = TempDir::new().unwrap();
    let mut v = vault(t.path());
    v.add(vec![item("web/a b", "s1"), item("web/c", "s2")])
        .unwrap();
    change(&mut v, "web/a b", "s3");
    let gone = v.find("web/c").unwrap().id.clone();
    v.delete(&gone).unwrap();
    let id = Vault::unlock_with_passphrase(t.path(), &Secret::new("pw")).unwrap();
    let v = Vault::open(t.path(), id).unwrap();
    assert_eq!(v.items.len(), 1);
    assert_eq!(secret(&v, "web/a b"), "s3");
    assert_eq!(v.items[0].history[0].value.expose(), "s1");
}

#[test]
fn nothing_readable_on_disk() {
    let t = TempDir::new().unwrap();
    let mut v = vault(t.path());
    let mut i = item("azure/prod/MARKERpath", "MARKERsecret");
    i.notes = Secret::new("MARKERnote");
    i.tags = vec!["MARKERtag".into()];
    v.add(vec![i]).unwrap();
    change(&mut v, "azure/prod/MARKERpath", "MARKERnew");
    v.undo().unwrap();
    let out = std::process::Command::new("grep")
        .args(["-r", "-a", "-l", "MARKER"])
        .arg(t.path())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let log = Git(&v.repo()).text(&["log", "-p", "--text"]).unwrap();
    assert!(!log.contains("MARKER"));
}

#[test]
fn files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let t = TempDir::new().unwrap();
    let d = t.path().join("rcred");
    let mut v = vault(&d);
    v.add(vec![item("a", "s")]).unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&d), 0o700);
    assert_eq!(mode(&d.join("identity.age")), 0o600);
    assert_eq!(mode(&v.file(&v.items[0].id)), 0o600);
}

#[test]
fn duplicates_and_stale_edits_are_refused() {
    let t = TempDir::new().unwrap();
    let mut v = vault(t.path());
    v.add(vec![item("a", "1"), item("b", "2")]).unwrap();
    assert!(v.add(vec![item("a", "x")]).is_err());
    assert!(v.add(vec![item("n", "x"), item("n", "y")]).is_err());
    assert!(v.find("n").is_none());
    let mut b = v.find("b").unwrap().clone();
    b.path = "a".into();
    assert!(v.update(b).is_err(), "rename onto another item");
    let stale = v.find("a").unwrap().clone();
    change(&mut v, "a", "new");
    assert!(
        v.update(stale)
            .unwrap_err()
            .to_string()
            .contains("changed meanwhile")
    );
    assert_eq!(secret(&v, "a"), "new");
}

#[test]
fn another_process_is_not_overwritten() {
    let t = TempDir::new().unwrap();
    let mut a = vault(t.path());
    a.add(vec![item("x", "1")]).unwrap();
    let mut b = Vault::open(t.path(), a.identity().clone()).unwrap();
    change(&mut b, "x", "2");
    let stale = a.find("x").unwrap().clone();
    assert!(a.update(stale).is_err());
    assert!(b.add(vec![item("y", "1")]).is_ok());
    assert!(a.add(vec![item("y", "1")]).is_err(), "sees b's item");
}

#[test]
fn undo_steps_back_and_stops() {
    let t = TempDir::new().unwrap();
    let mut v = vault(t.path());
    v.add(vec![item("a", "1")]).unwrap();
    change(&mut v, "a", "2");
    let id = v.find("a").unwrap().id.clone();
    v.delete(&id).unwrap();
    assert_eq!(v.undo().unwrap(), ["a"]);
    assert_eq!(secret(&v, "a"), "2");
    v.undo().unwrap();
    assert_eq!(secret(&v, "a"), "1");
    // A new change after undoing can itself be undone.
    change(&mut v, "a", "3");
    v.undo().unwrap();
    assert_eq!(secret(&v, "a"), "1");
    v.undo().unwrap();
    assert!(v.items.is_empty());
    assert_eq!(v.undo().unwrap_err().to_string(), "nothing to undo");
}

#[test]
fn swapped_or_damaged_files_are_reported_not_used() {
    let t = TempDir::new().unwrap();
    let mut v = vault(t.path());
    v.add(vec![item("a", "1"), item("b", "2"), item("c", "3")])
        .unwrap();
    let f = |v: &Vault, p: &str| v.file(&v.find(p).unwrap().id);
    fs::copy(f(&v, "a"), f(&v, "b")).unwrap();
    fs::write(f(&v, "c"), b"junk").unwrap();
    v.reload().unwrap();
    assert_eq!(v.items.len(), 1);
    assert_eq!(v.problems.len(), 2);
}

#[test]
fn planted_key_blocks_writes() {
    let t = TempDir::new().unwrap();
    let mut v = vault(t.path());
    v.add(vec![item("a", "1")]).unwrap();
    let evil = Identity::generate().public();
    let list = recipients::format(&[v.identity().public(), evil.clone()]);
    fs::write(v.repo().join("recipients"), &list).unwrap();
    let e = v.add(vec![item("b", "2")]).unwrap_err().to_string();
    assert!(e.contains("rcred recipients accept"), "{e}");
    assert!(v.find("b").is_none());
    assert!(v.accept_recipients("0000").is_err());
    v.accept_recipients(&recipients::set_id(&recipients::parse(&list)))
        .unwrap();
    v.add(vec![item("b", "2")]).unwrap();
}

#[test]
fn recovery_key_reads_old_and_new_items() {
    let t = TempDir::new().unwrap();
    let mut v = vault(t.path());
    v.add(vec![item("a", "1")]).unwrap();
    let rec = Identity::generate();
    v.set_recipients(&[v.identity().public(), rec.public()])
        .unwrap();
    v.add(vec![item("b", "2")]).unwrap();
    for i in &v.items {
        rec.decrypt(&fs::read(v.file(&i.id)).unwrap()).unwrap();
    }
    assert!(v.set_recipients(&[rec.public()]).is_err(), "locks self out");
    v.undo().unwrap();
    assert!(v.undo().is_err(), "undo stops at the key change");
}

#[test]
fn sync_merges_separate_edits() {
    let t = TempDir::new().unwrap();
    let (mut a, mut b) = two_machines(&t);
    a.add(vec![item("from-a", "1")]).unwrap();
    b.add(vec![item("from-b", "2")]).unwrap();
    a.sync().unwrap();
    assert!(b.sync().unwrap().conflicts.is_empty());
    a.sync().unwrap();
    for v in [&a, &b] {
        assert_eq!(v.items.len(), 3);
    }
    let head = |v: &Vault| Git(&v.repo()).text(&["rev-parse", "HEAD"]).unwrap();
    let h = head(&a);
    b.sync().unwrap();
    a.sync().unwrap();
    assert_eq!((head(&a), head(&b)), (h.clone(), h), "settles");
}

#[test]
fn sync_keeps_both_sides_of_a_conflict() {
    let t = TempDir::new().unwrap();
    let (mut a, mut b) = two_machines(&t);
    change(&mut a, "web/x", "from-a");
    change(&mut b, "web/x", "from-b");
    a.sync().unwrap();
    let r = b.sync().unwrap();
    assert_eq!(r.conflicts.len(), 1);
    a.sync().unwrap();
    for v in [&a, &b] {
        let mut got: Vec<_> = v
            .items
            .iter()
            .map(|i| i.value("password").unwrap())
            .collect();
        got.sort();
        assert_eq!(got, ["from-a", "from-b"]);
        assert_eq!(v.items.iter().filter(|i| i.conflict).count(), 1);
    }
}

#[test]
fn sync_edit_beats_delete_and_same_path_splits() {
    let t = TempDir::new().unwrap();
    let (mut a, mut b) = two_machines(&t);
    let id = a.find("web/x").unwrap().id.clone();
    a.delete(&id).unwrap();
    change(&mut b, "web/x", "edited");
    a.add(vec![item("dup", "a")]).unwrap();
    b.add(vec![item("dup", "b")]).unwrap();
    a.sync().unwrap();
    assert_eq!(b.sync().unwrap().conflicts.len(), 1);
    a.sync().unwrap();
    assert_eq!(secret(&a, "web/x"), "edited");
    assert_eq!(a.items.len(), 3);
    assert_eq!(a.items, b.items);
}

#[test]
fn sync_refuses_a_key_planted_on_the_remote() {
    let t = TempDir::new().unwrap();
    let (mut a, mut b) = two_machines(&t);
    let keys = vec![a.identity().public(), Identity::generate().public()];
    a.set_recipients(&keys).unwrap();
    a.sync().unwrap();
    b.add(vec![item("later", "2")]).unwrap();
    let e = b.sync().unwrap_err().to_string();
    assert!(e.contains("accept"), "{e}");
    assert_eq!(b.trusted().unwrap().len(), 1);
    b.accept_recipients(&recipients::set_id(&keys)).unwrap();
    assert!(b.sync().unwrap().conflicts.is_empty());
    a.sync().unwrap();
    assert_eq!(a.items, b.items);
    assert_eq!(a.items.len(), 2);
}

#[test]
fn new_recovery_key_covers_items_pulled_from_an_older_machine() {
    let t = TempDir::new().unwrap();
    let (mut a, mut b) = two_machines(&t);
    b.add(vec![item("old-style", "2")]).unwrap();
    b.sync().unwrap();
    let rec = Identity::generate();
    a.set_recipients(&[a.identity().public(), rec.public()])
        .unwrap();
    a.sync().unwrap();
    assert_eq!(a.items.len(), 2);
    for i in &a.items {
        rec.decrypt(&fs::read(a.file(&i.id)).unwrap()).unwrap();
    }
}

#[test]
fn different_vaults_do_not_mix() {
    let t = TempDir::new().unwrap();
    let (_a, _b) = two_machines(&t);
    let mut c = vault(&t.path().join("c"));
    set_remote(
        &t.path().join("c"),
        t.path().join("remote.git").to_str().unwrap(),
    )
    .unwrap();
    assert!(
        c.sync()
            .unwrap_err()
            .to_string()
            .contains("different vault")
    );
    let wrong = clone_remote(
        &t.path().join("d"),
        t.path().join("remote.git").to_str().unwrap(),
        &t.path().join("c/identity.age"),
        &Secret::new("pw"),
    );
    assert!(wrong.is_err());
    assert!(!t.path().join("d/vault").exists());
}
