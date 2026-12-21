use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::app::{App, Effect, Popup, Scope};
use crate::config::Config;
use crate::kinds;
use crate::vault::{Item, Secret};

fn item(id: &str, kind: &str, path: &str) -> Item {
    let k = kinds::get(kind);
    let mut i = k.blank();
    i.id = id.into();
    i.path = path.into();
    for f in k.fields {
        let v = if f.secret {
            format!("MARKER-{id}-Aa1")
        } else {
            format!("{}-{id}", f.name)
        };
        i.set(f.name, Secret::new(v), f.secret, 0);
    }
    i
}

fn app() -> App {
    let mut a = App::new(Config::default(), Instant::now());
    let mut sp = item("1", "azure-sp", "azure/uat/deployer");
    sp.set("client_secret", Secret::new("MARKER-new-Aa1"), true, 5);
    sp.expires = Some("2020-01-01".into());
    let mut web = item("3", "web", "web/jira");
    web.set("url", Secret::new("https://jira.example.com"), false, 0);
    a.set_items(
        vec![
            sp,
            item("2", "databricks", "dbx/prod/pat"),
            web,
            item("4", "note", "zz/note"),
        ],
        0,
    );
    a
}

fn press(a: &mut App, keys: &str) {
    for c in keys.chars() {
        a.key(KeyEvent::from(KeyCode::Char(c)));
    }
}
fn code(a: &mut App, c: KeyCode) {
    a.key(KeyEvent::from(c));
}
fn ctrl(a: &mut App, c: char) {
    a.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
}

fn screen_at(a: &mut App, w: u16, h: u16) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| a.render(f)).unwrap();
    let b = t.backend().buffer().clone();
    (0..h)
        .map(|y| (0..w).map(|x| b[(x, y)].symbol()).collect::<String>() + "\n")
        .collect()
}
fn screen(a: &mut App) -> String {
    screen_at(a, 140, 34)
}

#[test]
fn list_shows_items_and_counts_but_no_secret() {
    let mut a = app();
    let s = screen(&mut a);
    for want in [
        "azure/uat/deployer",
        "dbx/prod/pat",
        "Databricks",
        "expired",
        "CLIENT_ID-1",
        "••••",
        "y copy",
    ] {
        assert!(s.contains(want), "{want} missing in\n{s}");
    }
    assert!(!s.contains("MARKER"));
}

#[test]
fn no_screen_shows_a_secret_unless_revealed() {
    for open in [
        "", "l", "?", " ", ":", "n", "f", "e", "R", "D", "/a", "lf", "le", "nj", "S", "u",
    ] {
        let mut a = app();
        press(&mut a, open);
        for (w, h) in [(140, 34), (90, 24), (40, 8), (5, 2), (1, 1)] {
            let s = screen_at(&mut a, w, h);
            assert!(!s.contains("MARKER"), "after {open:?}:\n{s}");
        }
    }
    let mut a = app();
    ctrl(&mut a, 'k');
    press(&mut a, "MARKER");
    let s = screen(&mut a);
    assert!(
        s.contains("no matches"),
        "search must not look inside secrets:\n{s}"
    );
}

#[test]
fn reveal_hides_after_the_timeout_and_on_moving() {
    let mut a = app();
    screen(&mut a);
    press(&mut a, "s");
    assert!(screen(&mut a).contains("MARKER-new-Aa1"));
    assert!(
        !screen(&mut a).contains("MARKER-1"),
        "old value stays hidden"
    );
    let t = a.now;
    a.tick(t + Duration::from_secs(14));
    assert!(screen(&mut a).contains("MARKER"));
    a.tick(t + Duration::from_secs(15));
    assert!(!screen(&mut a).contains("MARKER"));
    press(&mut a, "sj");
    assert!(!screen(&mut a).contains("MARKER"));
    press(&mut a, "ss");
    assert!(!screen(&mut a).contains("MARKER"));
}

#[test]
fn reveal_works_without_a_preview_pane() {
    let mut a = app();
    screen_at(&mut a, 80, 20);
    press(&mut a, "s");
    assert!(screen_at(&mut a, 80, 20).contains("MARKER-new-Aa1"));
}

#[test]
fn copy_keys() {
    let copied = |keys: &str| {
        let mut a = app();
        press(&mut a, keys);
        match a.take_effects().pop() {
            Some(Effect::Copy { value, what }) => (what, value.expose().to_owned()),
            e => panic!("{keys}: {e:?}"),
        }
    };
    assert_eq!(
        copied("y"),
        ("CLIENT_SECRET".into(), "MARKER-new-Aa1".into())
    );
    assert_eq!(copied("Y").0, "CLIENT_ID");
    assert_eq!(copied("ly").0, "CLIENT_SECRET");
    assert_eq!(copied("ljy").0, "TENANT_ID");
    let mut a = app();
    press(&mut a, "fG");
    for _ in 0..9 {
        press(&mut a, "j");
    }
    code(&mut a, KeyCode::Enter);
    match &a.take_effects()[..] {
        [Effect::Copy { what, value }] => {
            assert_eq!(what, "old CLIENT_SECRET");
            assert_eq!(value.expose(), "MARKER-1-Aa1");
        }
        e => panic!("{e:?}"),
    }
}

#[test]
fn clipboard_countdown() {
    let mut a = app();
    a.copied("token".into(), Ok(()));
    assert!(screen(&mut a).contains("clears in 45s"));
    let t = a.now;
    a.tick(t + Duration::from_secs(45));
    assert!(!screen(&mut a).contains("clears in"));
}

#[test]
fn locks_when_idle_and_forgets_everything() {
    let mut a = app();
    press(&mut a, "s");
    let t = a.now;
    a.tick(t + Duration::from_secs(599));
    assert!(!a.locked);
    a.tick(t + Duration::from_secs(600));
    assert!(a.locked && a.items.is_empty() && a.reveal.is_none());
    assert_eq!(a.take_effects(), [Effect::Lock]);
    let s = screen(&mut a);
    assert!(s.contains("press any key") && !s.contains("azure"), "{s}");
    press(&mut a, "x");
    assert_eq!(a.take_effects(), [Effect::Unlock(None)]);
    // No keychain entry: asks for the password, hidden.
    a.unlocked(Ok(false));
    press(&mut a, "hunter2");
    assert!(!screen(&mut a).contains("hunter2"));
    code(&mut a, KeyCode::Enter);
    assert_eq!(
        a.take_effects(),
        [Effect::Unlock(Some(Secret::new("hunter2")))]
    );
    a.unlocked(Err("wrong master password".into()));
    assert!(screen(&mut a).contains("wrong master password"));
    a.unlocked(Ok(true));
    assert!(!a.locked);
}

#[test]
fn lock_key_works_with_a_form_open() {
    let mut a = app();
    press(&mut a, "ex");
    ctrl(&mut a, 'l');
    assert!(a.locked && a.popup.is_none());
    assert!(screen(&mut a).contains("form was discarded"));
}

fn save(a: &mut App) -> (Item, bool) {
    ctrl(a, 's');
    match a.take_effects().pop() {
        Some(Effect::Save {
            item,
            new,
            file: None,
        }) => (*item, new),
        e => panic!("{e:?}"),
    }
}

#[test]
fn new_item_form() {
    let mut a = app();
    press(&mut a, ":new web");
    code(&mut a, KeyCode::Enter);
    // project, env (left empty), aliases, name (left empty)
    press(&mut a, "web");
    code(&mut a, KeyCode::Tab);
    code(&mut a, KeyCode::Tab);
    press(&mut a, "new");
    code(&mut a, KeyCode::Tab);
    code(&mut a, KeyCode::Tab);
    press(&mut a, "ada");
    ctrl(&mut a, 's');
    assert!(a.take_effects().is_empty(), "a secret is required");
    assert!(screen(&mut a).contains("PASSWORD is empty"));
    code(&mut a, KeyCode::Tab);
    a.paste("pa ss\n");
    let s = screen(&mut a);
    assert!(!s.contains("pa ss") && s.contains("•••••"), "{s}");
    let (i, new) = save(&mut a);
    assert!(new);
    assert_eq!(
        (i.path.as_str(), i.value("username"), i.value("password")),
        ("web/new", Some("ada"), Some("pa ss"))
    );
    // A failed save keeps the form and what was typed.
    a.saved(Err("web/new already exists".into()));
    assert!(screen(&mut a).contains("already exists"));
    assert_eq!(save(&mut a).0.value("password"), Some("pa ss"));
    a.saved(Ok("web/new".into()));
    assert!(a.popup.is_none());
}

#[test]
fn edit_keeps_the_secret_unless_replaced() {
    let mut a = app();
    press(&mut a, "e");
    code(&mut a, KeyCode::Tab);
    code(&mut a, KeyCode::Tab);
    press(&mut a, "2");
    let (i, new) = save(&mut a);
    assert!(!new);
    assert_eq!(i.path, "azure/uat/deployer2");
    assert_eq!(i.value("client_secret"), Some("MARKER-new-Aa1"));
    assert_eq!(i.history.len(), 1);

    let mut a = app();
    press(&mut a, "e");
    for _ in 0..5 {
        code(&mut a, KeyCode::Tab);
    }
    ctrl(&mut a, 'g');
    let (i, _) = save(&mut a);
    assert_eq!(i.value("client_secret").unwrap().len(), 32);
    assert_eq!(i.history.len(), 2);
}

#[test]
fn form_adds_fields_and_guards_typing() {
    let mut a = app();
    press(&mut a, "e");
    ctrl(&mut a, 'n');
    press(&mut a, "pin*");
    code(&mut a, KeyCode::Enter);
    press(&mut a, "4321");
    assert!(!screen(&mut a).contains("4321"));
    code(&mut a, KeyCode::Esc);
    assert!(a.popup.is_some(), "first esc only warns");
    let (i, _) = save(&mut a);
    assert!(i.field("pin").unwrap().secret);
    let mut a = app();
    press(&mut a, "ex");
    code(&mut a, KeyCode::Esc);
    code(&mut a, KeyCode::Esc);
    assert!(a.popup.is_none());
    let mut a = app();
    press(&mut a, "e");
    code(&mut a, KeyCode::Esc);
    assert!(a.popup.is_none(), "nothing typed: closes at once");
}

#[test]
fn old_tags_and_notes_are_kept_but_not_shown() {
    let mut a = app();
    let mut items = a.items.clone();
    items[0].tags = vec!["TAGGED".into()];
    items[0].notes = Secret::new("NOTED");
    a.set_items(items, 0);
    press(&mut a, "l");
    let s = screen(&mut a);
    assert!(!s.contains("TAGGED") && !s.contains("NOTED"), "{s}");
    press(&mut a, "e");
    assert!(!screen(&mut a).contains("NOTED"));
    let (i, _) = save(&mut a);
    assert_eq!((i.tags[0].as_str(), i.notes.expose()), ("TAGGED", "NOTED"));
}

#[test]
fn rotate_and_delete() {
    let mut a = app();
    press(&mut a, "R");
    code(&mut a, KeyCode::Enter);
    match a.take_effects().pop() {
        Some(Effect::Save {
            item, new: false, ..
        }) => {
            assert_eq!(item.value("client_secret").unwrap().len(), 32);
            assert_eq!(item.history[0].value.expose(), "MARKER-new-Aa1");
        }
        e => panic!("{e:?}"),
    }
    press(&mut a, "Dn");
    assert!(a.take_effects().is_empty());
    press(&mut a, "Dy");
    assert_eq!(a.take_effects(), [Effect::Delete("1".into())]);
}

#[test]
fn scopes_filter_search_and_commands() {
    let mut a = app();
    code(&mut a, KeyCode::Tab);
    assert_ne!(a.scope, Scope::All);
    assert_eq!(a.visible().len(), 1);
    code(&mut a, KeyCode::BackTab);
    press(&mut a, "/dbx");
    assert_eq!(a.visible().len(), 1);
    code(&mut a, KeyCode::Enter);
    press(&mut a, "y");
    assert!(matches!(&a.take_effects()[..], [Effect::Copy { what, .. }] if what == "TOKEN"));
    code(&mut a, KeyCode::Esc);
    assert_eq!(a.visible().len(), 4);
    press(&mut a, ":health");
    code(&mut a, KeyCode::Enter);
    assert_eq!(a.selected().unwrap().path, "azure/uat/deployer");
    ctrl(&mut a, 'k');
    press(&mut a, "jira");
    code(&mut a, KeyCode::Enter);
    assert_eq!(
        (a.scope, a.selected().unwrap().path.as_str()),
        (Scope::All, "web/jira")
    );
    press(&mut a, "o");
    assert_eq!(
        a.take_effects(),
        [Effect::Open("https://jira.example.com".into())]
    );
    press(&mut a, ":nope");
    code(&mut a, KeyCode::Enter);
    assert!(a.toast.as_ref().unwrap().err);
}

#[test]
fn only_web_links_open() {
    let mut a = app();
    let mut i = a.items[2].clone();
    i.set(
        "url",
        Secret::new("file:///Applications/Calculator.app"),
        false,
        0,
    );
    a.set_items(vec![i], 0);
    press(&mut a, "o");
    assert!(a.take_effects().is_empty());
}

#[test]
fn selection_survives_a_reload() {
    let mut a = app();
    press(&mut a, "jj");
    let mut items = a.items.clone();
    items.insert(0, item("0", "web", "aaa"));
    a.set_items(items, 0);
    assert_eq!(a.selected().unwrap().path, "web/jira");
    press(&mut a, "l");
    let rest: Vec<_> = a.items.iter().filter(|i| i.id != "3").cloned().collect();
    a.set_items(rest, 0);
    assert!(a.detail.is_none(), "its item is gone");
    a.set_items(vec![], 0);
    screen(&mut a);
    press(&mut a, "yYfseRDoxLljk");
}

#[test]
fn sync_blocks_changes_until_done() {
    let mut a = app();
    a.busy = Some("syncing");
    press(&mut a, "e");
    assert!(a.popup.is_none());
    press(&mut a, "Dy");
    assert!(a.take_effects().is_empty());
}

#[test]
fn files_are_picked_by_path() {
    let mut a = app();
    press(&mut a, ":new file");
    code(&mut a, KeyCode::Enter);
    press(&mut a, "k8s");
    code(&mut a, KeyCode::Tab);
    code(&mut a, KeyCode::Tab);
    press(&mut a, "dev");
    code(&mut a, KeyCode::Tab);
    code(&mut a, KeyCode::Tab);
    press(&mut a, "/tmp/x");
    ctrl(&mut a, 's');
    assert!(
        matches!(a.take_effects().pop(), Some(Effect::Save { file: Some(f), .. }) if f.ends_with("x"))
    );
    assert!(matches!(a.popup, Some(Popup::Form(_))));
}

#[test]
fn control_characters_are_not_drawn() {
    let mut a = app();
    let mut i = a.items[2].clone();
    i.set("username", Secret::new("a\x1b]52;c;x\x07b"), false, 0);
    a.set_items(vec![i], 0);
    press(&mut a, "l");
    let s = screen(&mut a);
    assert!(!s.contains('\x1b') && !s.contains('\x07'));
}

#[test]
fn a_popup_hides_the_revealed_secret() {
    for keys in ["n", "e", "?", "f", "D", " "] {
        let mut a = app();
        screen(&mut a);
        press(&mut a, "s");
        press(&mut a, keys);
        assert!(a.reveal.is_none(), "{keys}");
        assert!(!screen(&mut a).contains("MARKER"), "{keys}");
    }
}

#[test]
fn copying_a_revealed_secret_is_confirmed() {
    let mut a = app();
    screen(&mut a);
    press(&mut a, "sy");
    a.copied("client_secret".into(), Ok(()));
    let s = screen(&mut a);
    assert!(
        s.contains("copied client_secret") && s.contains("hides in"),
        "{s}"
    );
}

fn picked(a: &mut App) -> Vec<String> {
    match &a.popup {
        Some(Popup::Pick { rows, .. }) => rows.iter().map(|r| r.label.clone()).collect(),
        _ => panic!("no picker"),
    }
}

#[test]
fn projects_scope_the_list_and_are_remembered() {
    let mut a = app();
    press(&mut a, "P");
    assert_eq!(
        picked(&mut a),
        ["all projects", "azure", "dbx", "web", "zz"]
    );
    // Down to "dbx".
    press(&mut a, "jj");
    code(&mut a, KeyCode::Enter);
    assert_eq!(a.cfg.project, "dbx");
    assert!(a.take_effects().contains(&Effect::SaveConfig));
    assert_eq!(a.visible().len(), 1);
    let s = screen(&mut a);
    assert!(
        s.contains(" dbx ") && !s.contains("azure/uat/deployer"),
        "{s}"
    );
    // Sidebar counts follow the project.
    assert!(a.scopes().iter().all(|(_, n)| *n <= 1));

    press(&mut a, ":project azure");
    code(&mut a, KeyCode::Enter);
    assert_eq!(a.visible()[0].path, "azure/uat/deployer");
    press(&mut a, ":project nope");
    code(&mut a, KeyCode::Enter);
    assert_eq!(a.cfg.project, "azure");
    press(&mut a, ":project all");
    code(&mut a, KeyCode::Enter);
    assert_eq!(a.visible().len(), 4);
}

#[test]
fn new_items_start_in_the_current_project() {
    let cfg = Config {
        project: "azure".into(),
        tenant_id: "tenant-x".into(),
        ..Config::default()
    };
    let mut a = App::new(cfg, Instant::now());
    a.set_items(app().items.clone(), 0);
    press(&mut a, ":new azure-sp");
    code(&mut a, KeyCode::Enter);
    // The only env in "azure" is filled in, so typing goes to the alias.
    press(&mut a, "sp-new");
    code(&mut a, KeyCode::Tab);
    press(&mut a, "Ingest SP");
    code(&mut a, KeyCode::Tab);
    press(&mut a, "cid");
    code(&mut a, KeyCode::Tab);
    a.paste("s3cret");
    let (i, _) = save(&mut a);
    assert_eq!(i.path, "azure/uat/sp-new");
    assert_eq!(
        (i.name.as_str(), &i.aliases[..]),
        ("Ingest SP", &["sp-new".to_owned()][..])
    );
    assert_eq!(i.value("tenant_id"), Some("tenant-x"));
    assert_eq!(i.value("client_id"), Some("cid"));
}

#[test]
fn saving_into_another_project_follows_it() {
    let mut a = app();
    press(&mut a, ":project web");
    code(&mut a, KeyCode::Enter);
    let mut items = a.items.clone();
    items.push(item("9", "web", "ops/prod/vpn"));
    a.set_items(items, 0);
    a.saved(Ok("ops/prod/vpn".into()));
    assert_eq!(a.cfg.project, "ops");
    assert_eq!(a.selected().unwrap().path, "ops/prod/vpn");
}
