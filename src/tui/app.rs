//! What the UI shows and how keys change it. Nothing here touches the disk,
//! the clipboard or the clock: keys queue `Effect`s, and time comes in
//! through `tick`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::edit::TextEdit;
use super::theme;
use crate::config::Config;
use crate::health::{self, Issue};
use crate::kinds::{self, KINDS, Kind};
use crate::vault::item::{check_path, join_path, project_of, split_path};
use crate::vault::{Item, Secret};
use crate::{date, env_run, generate, import_csv, search};

/// Work for the runner.
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    /// Adds or updates; `file` is read into the item first.
    Save {
        item: Box<Item>,
        new: bool,
        file: Option<PathBuf>,
    },
    Delete(String),
    Undo,
    Copy {
        value: Secret,
        what: String,
    },
    Open(String),
    Sync,
    Reload,
    Export {
        id: String,
        dest: PathBuf,
    },
    SshLoad(String),
    SaveConfig,
    /// Forget everything decrypted.
    Lock,
    /// With the keychain, or the typed password.
    Unlock(Option<Secret>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Scope {
    All,
    Kind(usize),
    Expiring,
    Health,
}

impl Scope {
    pub fn label(self) -> &'static str {
        match self {
            Scope::All => "All",
            Scope::Kind(n) => KINDS[n].label,
            Scope::Expiring => "Expiring",
            Scope::Health => "Needs attention",
        }
    }
}

pub enum RowKind {
    Project,
    Env,
    Name,
    Field {
        name: String,
        secret: bool,
        had: bool,
    },
    File,
    Tags,
    Aliases,
    Expires,
    Notes,
}

pub struct Row {
    pub kind: RowKind,
    pub edit: TextEdit,
    /// A secret being shown while typing (ctrl+r).
    pub shown: bool,
}

impl Row {
    fn new(kind: RowKind, text: &str) -> Self {
        Row {
            kind,
            edit: TextEdit::new(text),
            shown: false,
        }
    }

    pub fn label(&self) -> String {
        match &self.kind {
            RowKind::Project => "project".into(),
            RowKind::Env => "env".into(),
            RowKind::Name => "name".into(),
            RowKind::Field { name, .. } => name.clone(),
            RowKind::File => "file to store".into(),
            RowKind::Tags => "tags".into(),
            RowKind::Aliases => "aliases".into(),
            RowKind::Expires => "expires".into(),
            RowKind::Notes => "notes".into(),
        }
    }

    pub fn hint(&self) -> &'static str {
        match &self.kind {
            RowKind::Project => "e.g. ingest",
            RowKind::Env => "dev, uat, prod (optional)",
            RowKind::Name => "e.g. sp-deployer",
            RowKind::Field {
                secret: true,
                had: true,
                ..
            } => "unchanged · type to replace · ctrl+g generate",
            RowKind::Field { secret: true, .. } => "ctrl+g generate · ctrl+r show",
            RowKind::Field { name, .. } if name == "engine" => {
                "postgres, mysql, oracle, sqlserver, …"
            }
            RowKind::Field { .. } => "",
            RowKind::File => "~/path/to/file",
            RowKind::Tags | RowKind::Aliases => "comma-separated",
            RowKind::Expires => "YYYY-MM-DD or 90d",
            RowKind::Notes => "",
        }
    }
}

pub struct Form {
    pub title: String,
    pub item: Item,
    pub new: bool,
    pub rows: Vec<Row>,
    pub cur: usize,
    pub error: Option<String>,
    /// Name of a field being added (ctrl+n).
    pub adding: Option<TextEdit>,
    dirty: bool,
    discard: bool,
    pub saving: bool,
}

impl Form {
    fn open(item: Item, new: bool) -> Form {
        let kind = kinds::get(&item.kind);
        let file = kinds::is_file(&item);
        let (project, env, name) = split_path(&item.path);
        let mut rows = vec![
            Row::new(RowKind::Project, &project),
            Row::new(RowKind::Env, &env),
            Row::new(RowKind::Name, &name),
        ];
        if file && new {
            rows.push(Row::new(RowKind::File, ""));
        }
        for f in &item.fields {
            // File contents come from disk, not from typing.
            if file && kind.spec(&f.name).is_some() && f.name != "passphrase" {
                continue;
            }
            let field = RowKind::Field {
                name: f.name.clone(),
                secret: f.secret,
                had: f.secret && !f.value.is_empty(),
            };
            let mut r = Row::new(field, if f.secret { "" } else { f.value.expose() });
            r.edit.multiline = kind.spec(&f.name).is_some_and(|s| s.multiline);
            rows.push(r);
        }
        rows.push(Row::new(
            RowKind::Expires,
            item.expires.as_deref().unwrap_or(""),
        ));
        rows.push(Row::new(RowKind::Tags, &item.tags.join(", ")));
        rows.push(Row::new(RowKind::Aliases, &item.aliases.join(", ")));
        let mut notes = Row::new(RowKind::Notes, item.notes.expose());
        notes.edit.multiline = true;
        rows.push(notes);
        Form {
            title: if new {
                format!("new · {}", kind.label)
            } else {
                format!("edit {}", item.path)
            },
            item,
            new,
            rows,
            cur: 0,
            error: None,
            adding: None,
            dirty: false,
            discard: false,
            saving: false,
        }
    }

    /// The item as filled in, plus the file to store if there is one.
    fn finish(&self) -> Result<(Item, Option<PathBuf>), String> {
        let mut i = self.item.clone();
        let now = date::now();
        let mut file = None;
        let part = |k: fn(&RowKind) -> bool| {
            self.rows
                .iter()
                .find(|r| k(&r.kind))
                .map(|r| r.edit.text())
                .unwrap_or_default()
        };
        let name = part(|k| matches!(k, RowKind::Name));
        if name.trim().is_empty() {
            return Err("name it, e.g. sp-deployer".into());
        }
        i.path = join_path(
            part(|k| matches!(k, RowKind::Project)),
            part(|k| matches!(k, RowKind::Env)),
            name,
        );
        check_path(&i.path).map_err(|e| e.to_string())?;
        for r in &self.rows {
            let t = r.edit.text();
            match &r.kind {
                RowKind::Project | RowKind::Env | RowKind::Name => {}
                RowKind::File => {
                    if t.trim().is_empty() {
                        return Err("name the file to store".into());
                    }
                    file = Some(expand(t.trim()));
                }
                RowKind::Field {
                    secret: true, name, ..
                } => {
                    if !t.is_empty() {
                        i.set(name, r.edit.secret(), true, now);
                    }
                }
                RowKind::Field { name, .. } => i.set(name, Secret::new(t.trim()), false, now),
                RowKind::Tags => i.tags = import_csv::list(t),
                RowKind::Aliases => i.aliases = import_csv::list(t),
                RowKind::Expires => {
                    i.expires = match t.trim() {
                        "" => None,
                        d => Some(date::parse_input(d).ok_or("expires: use YYYY-MM-DD or 90d")?),
                    }
                }
                RowKind::Notes => i.notes = r.edit.secret(),
            }
        }
        if self.new && file.is_none() && i.primary().is_none_or(|f| f.value.is_empty()) {
            return Err(format!(
                "{} is empty (ctrl+g generates one)",
                kinds::get(&i.kind).primary()
            ));
        }
        Ok((i, file))
    }
}

pub fn expand(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), dirs::home_dir()) {
        (Some(rest), Some(h)) => h.join(rest),
        _ => p.into(),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    New(&'static str),
    CopyField(String),
    CopyOld(usize),
    Theme(&'static str),
    /// Shows one project; empty shows all.
    Project(String),
    Scope(Scope),
    Edit,
    Rotate,
    Undo,
    Sync,
    Lock,
    Help,
    Quit,
    PickKind,
    PickTheme,
    PickProject,
    Search,
}

pub struct PickRow {
    pub label: String,
    pub detail: String,
    pub action: Action,
}

pub enum InputFor {
    Rotate { id: String, field: String },
    Export { id: String },
}

pub enum Popup {
    Help,
    /// Key, text and action; opened with space.
    Leader,
    Command(TextEdit),
    Search {
        edit: TextEdit,
        cursor: usize,
    },
    Pick {
        title: String,
        rows: Vec<PickRow>,
        cursor: usize,
    },
    Form(Box<Form>),
    Input {
        title: String,
        hint: &'static str,
        edit: TextEdit,
        masked: bool,
        what: InputFor,
    },
    Confirm {
        text: String,
        effect: Effect,
    },
}

pub const LEADER: &[(char, &str, Action)] = &[
    ('/', "search everything", Action::Search),
    ('a', "all credentials", Action::Scope(Scope::All)),
    ('e', "expiring", Action::Scope(Scope::Expiring)),
    ('h', "needs attention", Action::Scope(Scope::Health)),
    ('n', "new credential", Action::PickKind),
    ('p', "switch project", Action::PickProject),
    ('s', "sync", Action::Sync),
    ('u', "undo last change", Action::Undo),
    ('t', "theme", Action::PickTheme),
    ('l', "lock", Action::Lock),
    ('?', "all keys", Action::Help),
    ('q', "quit", Action::Quit),
];

pub struct Toast {
    pub text: String,
    pub err: bool,
    until: Instant,
}

/// The one secret currently on screen.
pub struct Reveal {
    pub id: String,
    pub field: String,
    pub until: Instant,
}

pub struct Detail {
    pub id: String,
    pub cursor: usize,
    pub scroll: u16,
}

pub struct App {
    pub cfg: Config,
    pub items: Vec<Item>,
    pub problems: usize,
    pub health: BTreeMap<String, Vec<Issue>>,
    pub today: i64,
    pub scope: Scope,
    pub filter: TextEdit,
    pub filtering: bool,
    pub cursor: usize,
    pub offset: usize,
    pub detail: Option<Detail>,
    pub preview: bool,
    /// Set while drawing: whether the preview pane fits.
    pub preview_shown: bool,
    pub popup: Option<Popup>,
    pub reveal: Option<Reveal>,
    pub clip: Option<(String, Instant)>,
    pub toast: Option<Toast>,
    pub locked: bool,
    /// Password box on the lock screen, when the keychain cannot unlock.
    pub password: Option<TextEdit>,
    pub lock_error: Option<String>,
    /// Background work, shown in the status bar; changes wait for it.
    pub busy: Option<&'static str>,
    pub quit: bool,
    pub page_rows: usize,
    pub now: Instant,
    last_key: Instant,
    g_pending: bool,
    effects: Vec<Effect>,
}

impl App {
    pub fn new(cfg: Config, now: Instant) -> App {
        theme::set(&cfg.theme);
        App {
            cfg,
            items: Vec::new(),
            problems: 0,
            health: BTreeMap::new(),
            today: date::today_days(),
            scope: Scope::All,
            filter: TextEdit::new(""),
            filtering: false,
            cursor: 0,
            offset: 0,
            detail: None,
            preview: true,
            preview_shown: false,
            popup: None,
            reveal: None,
            clip: None,
            toast: None,
            locked: false,
            password: None,
            lock_error: None,
            busy: None,
            quit: false,
            page_rows: 10,
            now,
            last_key: now,
            g_pending: false,
            effects: Vec::new(),
        }
    }

    pub fn take_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.effects)
    }

    // --- Results from the runner ---

    /// Shows a fresh copy of the vault, keeping the selection.
    pub fn set_items(&mut self, items: Vec<Item>, problems: usize) {
        let keep = self.selected().map(|i| i.id.clone());
        self.items = items;
        self.problems = problems;
        self.refresh();
        if let Some(id) = keep {
            self.select(&id);
        }
        if self
            .detail
            .as_ref()
            .is_some_and(|d| !self.items.iter().any(|i| i.id == d.id))
        {
            self.detail = None;
        }
        self.clamp();
    }

    fn refresh(&mut self) {
        self.today = date::today_days();
        self.health = health::check(&self.items, self.today, self.cfg.expiry_days);
    }

    fn select(&mut self, id: &str) {
        if let Some(n) = self.visible().iter().position(|i| i.id == id) {
            self.cursor = n;
        }
    }

    pub fn saved(&mut self, r: Result<String, String>) {
        match r {
            Ok(path) => {
                if let Some(Popup::Form(f)) = &self.popup {
                    let verb = if f.new { "added" } else { "updated" };
                    self.toast(format!("{verb} {path}"));
                    self.popup = None;
                } else {
                    self.toast(format!("updated {path}"));
                }
                if let Some(id) = self
                    .items
                    .iter()
                    .find(|i| i.path == path)
                    .map(|i| i.id.clone())
                {
                    if !self.visible().iter().any(|i| i.id == id) {
                        self.scope = Scope::All;
                        self.filter = TextEdit::new("");
                        let p = project_of(&path).to_owned();
                        if !self.cfg.project.is_empty() && p != self.cfg.project {
                            self.act(Action::Project(p));
                        }
                    }
                    self.select(&id);
                }
            }
            Err(e) => match &mut self.popup {
                Some(Popup::Form(f)) => {
                    f.saving = false;
                    f.error = Some(e);
                }
                _ => self.toast_err(e),
            },
        }
    }

    pub fn copied(&mut self, what: String, r: Result<(), String>) {
        match r {
            Ok(()) => {
                let secs = self.cfg.clipboard_seconds;
                let until = self.now + Duration::from_secs(if secs == 0 { 3 } else { secs });
                self.clip = Some((what, until));
                self.toast = None;
            }
            Err(e) => self.toast_err(e),
        }
    }

    pub fn toast(&mut self, text: impl Into<String>) {
        self.toast = Some(Toast {
            text: text.into(),
            err: false,
            until: self.now + Duration::from_secs(4),
        });
    }

    pub fn toast_err(&mut self, text: impl Into<String>) {
        self.toast = Some(Toast {
            text: text.into(),
            err: true,
            until: self.now + Duration::from_secs(8),
        });
    }

    pub fn unlocked(&mut self, r: Result<bool, String>) {
        match r {
            Ok(true) => {
                self.locked = false;
                self.password = None;
                self.lock_error = None;
            }
            Ok(false) => self.password = Some(TextEdit::new("")),
            Err(e) => {
                self.password = Some(TextEdit::new(""));
                self.lock_error = Some(e);
            }
        }
    }

    fn lock(&mut self) {
        let lost = matches!(&self.popup, Some(Popup::Form(f)) if f.dirty);
        self.locked = true;
        self.items.clear();
        self.health.clear();
        self.popup = None;
        self.reveal = None;
        self.detail = None;
        self.toast = None;
        self.password = None;
        self.lock_error = lost.then(|| "the open form was discarded".into());
        self.effects.push(Effect::Lock);
    }

    pub fn tick(&mut self, now: Instant) {
        self.now = now;
        if self.reveal.as_ref().is_some_and(|r| now >= r.until) {
            self.reveal = None;
        }
        if self.toast.as_ref().is_some_and(|t| now >= t.until) {
            self.toast = None;
        }
        if self.clip.as_ref().is_some_and(|(_, t)| now >= *t) {
            self.clip = None;
        }
        let idle = Duration::from_secs(self.cfg.lock_minutes * 60);
        if !self.locked && !idle.is_zero() && now.duration_since(self.last_key) >= idle {
            self.lock();
        }
        if !self.locked && date::today_days() != self.today {
            self.refresh();
        }
    }

    // --- What is selected ---

    /// In the current project, or any project when none is chosen.
    pub fn in_project(&self, i: &Item) -> bool {
        self.cfg.project.is_empty() || project_of(&i.path) == self.cfg.project
    }

    /// Projects in use with their item counts, by name.
    pub fn projects(&self) -> Vec<(String, usize)> {
        let mut m: BTreeMap<&str, usize> = BTreeMap::new();
        for i in &self.items {
            *m.entry(project_of(&i.path)).or_default() += 1;
        }
        m.into_iter()
            .filter(|(p, _)| !p.is_empty())
            .map(|(p, n)| (p.to_owned(), n))
            .collect()
    }

    pub fn in_scope(&self, i: &Item, s: Scope) -> bool {
        self.in_project(i)
            && match s {
                Scope::All => true,
                Scope::Kind(n) => kinds::get(&i.kind).id == KINDS[n].id,
                Scope::Expiring => {
                    health::days_left(i, self.today).is_some_and(|d| d <= self.cfg.expiry_days)
                }
                Scope::Health => self
                    .health
                    .get(&i.id)
                    .is_some_and(|v| v.iter().any(Issue::is_serious)),
            }
    }

    pub fn visible(&self) -> Vec<&Item> {
        let mut v: Vec<&Item> = self
            .items
            .iter()
            .filter(|i| self.in_scope(i, self.scope))
            .filter(|i| search::score(i, self.filter.text()).is_some())
            .collect();
        if self.scope == Scope::Expiring {
            v.sort_by_key(|i| health::days_left(i, self.today));
        }
        v
    }

    /// Entries of the sidebar: All, every kind in use, then the two reports.
    pub fn scopes(&self) -> Vec<(Scope, usize)> {
        let count = |s| self.items.iter().filter(|i| self.in_scope(i, s)).count();
        let mut v = vec![(Scope::All, count(Scope::All))];
        v.extend(
            (0..KINDS.len())
                .map(|n| (Scope::Kind(n), count(Scope::Kind(n))))
                .filter(|(s, n)| *n > 0 || *s == self.scope),
        );
        v.push((Scope::Expiring, count(Scope::Expiring)));
        v.push((Scope::Health, count(Scope::Health)));
        v
    }

    pub fn selected(&self) -> Option<&Item> {
        match &self.detail {
            Some(d) => self.items.iter().find(|i| i.id == d.id),
            None => self.visible().get(self.cursor).copied(),
        }
    }

    /// Name of the field that `y` and `s` act on.
    fn target_field(&self) -> Option<String> {
        let i = self.selected()?;
        match &self.detail {
            Some(d) => filled(i).get(d.cursor).map(|f| f.name.clone()),
            None => i
                .primary()
                .filter(|f| !f.value.is_empty())
                .map(|f| f.name.clone()),
        }
    }

    pub fn is_revealed(&self, i: &Item, field: &str) -> bool {
        self.reveal
            .as_ref()
            .is_some_and(|r| r.id == i.id && r.field == field)
    }

    fn clamp(&mut self) {
        let n = match self.detail {
            Some(_) => self.selected().map_or(0, |i| filled(i).len()),
            None => self.visible().len(),
        };
        let c = match &mut self.detail {
            Some(d) => &mut d.cursor,
            None => &mut self.cursor,
        };
        *c = (*c).min(n.saturating_sub(1));
    }

    fn move_by(&mut self, by: isize) {
        let c = match &mut self.detail {
            Some(d) => &mut d.cursor,
            None => &mut self.cursor,
        };
        *c = c.saturating_add_signed(by);
        self.clamp();
    }

    // --- Keys ---

    pub fn paste(&mut self, s: &str) {
        self.last_key = self.now;
        if self.locked {
            if let Some(p) = &mut self.password {
                p.insert(s);
            }
            return;
        }
        match &mut self.popup {
            Some(Popup::Form(f)) => {
                f.dirty = true;
                match &mut f.adding {
                    Some(e) => e.insert(s),
                    None => f.rows[f.cur].edit.insert(s),
                }
            }
            Some(Popup::Command(edit) | Popup::Search { edit, .. } | Popup::Input { edit, .. }) => {
                edit.insert(s)
            }
            None if self.filtering => {
                self.filter.insert(s);
                self.clamp();
            }
            _ => {}
        }
    }

    pub fn key(&mut self, k: KeyEvent) {
        self.last_key = self.now;
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && k.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.locked {
            return self.key_locked(k);
        }
        if ctrl && k.code == KeyCode::Char('l') {
            return self.lock();
        }
        if self.popup.is_some() {
            self.key_popup(k);
        } else if self.filtering {
            self.key_filter(k);
        } else {
            self.key_main(k);
        }
        // A revealed secret goes away as soon as something else is selected
        // or opened on top of it.
        let still = self.reveal.as_ref().is_some_and(|r| {
            self.popup.is_none()
                && self.selected().is_some_and(|i| i.id == r.id)
                && self.target_field().as_deref() == Some(&r.field)
        });
        if !still {
            self.reveal = None;
        }
    }

    fn key_locked(&mut self, k: KeyEvent) {
        let Some(p) = &mut self.password else {
            if k.code == KeyCode::Char('q') {
                self.quit = true;
            } else {
                self.effects.push(Effect::Unlock(None));
            }
            return;
        };
        match k.code {
            KeyCode::Enter if !p.is_empty() => {
                self.effects.push(Effect::Unlock(Some(p.secret())));
                self.lock_error = None;
            }
            KeyCode::Esc => self.password = None,
            _ => {
                p.key(k);
            }
        }
    }

    fn key_filter(&mut self, k: KeyEvent) {
        match k.code {
            KeyCode::Enter => self.filtering = false,
            KeyCode::Esc => {
                self.filtering = false;
                self.filter = TextEdit::new("");
            }
            KeyCode::Down => self.move_by(1),
            KeyCode::Up => self.move_by(-1),
            _ => {
                if self.filter.key(k) {
                    self.cursor = 0;
                }
            }
        }
        self.clamp();
    }

    fn key_main(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let g = std::mem::take(&mut self.g_pending);
        let half = (self.page_rows / 2).max(1) as isize;
        match k.code {
            KeyCode::Char('d') if ctrl => self.move_by(half),
            KeyCode::Char('u') if ctrl => self.move_by(-half),
            KeyCode::Char('k') if ctrl => self.act(Action::Search),
            KeyCode::Char('r') if ctrl => self.effects.push(Effect::Reload),
            KeyCode::Char(_) if ctrl => {}
            KeyCode::Char('j') | KeyCode::Down => self.move_by(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_by(-1),
            KeyCode::PageDown => self.move_by(half * 2),
            KeyCode::PageUp => self.move_by(-half * 2),
            KeyCode::Char('g') if g => self.move_by(isize::MIN),
            KeyCode::Char('g') => self.g_pending = true,
            KeyCode::Home => self.move_by(isize::MIN),
            KeyCode::Char('G') | KeyCode::End => self.move_by(isize::MAX),
            KeyCode::Tab => self.cycle(1),
            KeyCode::BackTab => self.cycle(-1),
            KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right if self.detail.is_none() => {
                self.open_detail();
            }
            KeyCode::Esc | KeyCode::Char('h' | 'q') | KeyCode::Left => {
                if self.detail.take().is_some() {
                } else if !self.filter.is_empty() {
                    self.filter = TextEdit::new("");
                    self.clamp();
                } else if k.code == KeyCode::Char('q') {
                    self.quit = true;
                } else if self.scope != Scope::All {
                    self.act(Action::Scope(Scope::All));
                }
            }
            KeyCode::Char('/') => {
                self.detail = None;
                self.filtering = true;
            }
            KeyCode::Char('p') => self.preview = !self.preview,
            KeyCode::Char('?') => self.popup = Some(Popup::Help),
            KeyCode::Char(' ') => self.popup = Some(Popup::Leader),
            KeyCode::Char(':') => self.popup = Some(Popup::Command(TextEdit::new(""))),
            KeyCode::Char('n') => self.act(Action::PickKind),
            KeyCode::Char('u') => self.act(Action::Undo),
            KeyCode::Char('S') => self.act(Action::Sync),
            KeyCode::Char('P') => self.act(Action::PickProject),
            KeyCode::Char('y') => {
                if let Some(f) = self.target_field() {
                    self.act(Action::CopyField(f));
                } else {
                    self.toast_err("nothing to copy");
                }
            }
            KeyCode::Char('Y') => match self.selected().and_then(Item::username) {
                Some(f) => {
                    let n = f.name.clone();
                    self.act(Action::CopyField(n));
                }
                None => self.toast_err("no username"),
            },
            KeyCode::Char('f') => self.pick_field(),
            KeyCode::Char('s') => self.toggle_reveal(),
            KeyCode::Char('e') => self.act(Action::Edit),
            KeyCode::Char('R') => self.act(Action::Rotate),
            KeyCode::Char('D') => {
                if let Some(i) = self.selected() {
                    self.popup = Some(Popup::Confirm {
                        text: format!("Delete {}? (undo brings it back)", i.path),
                        effect: Effect::Delete(i.id.clone()),
                    });
                }
            }
            KeyCode::Char('o') => match self.selected().map(url) {
                Some(Some(u)) => self.effects.push(Effect::Open(u)),
                Some(None) => self.toast_err("no http(s) URL on this item"),
                None => {}
            },
            KeyCode::Char('x') => match self.selected() {
                Some(i) if kinds::is_file(i) => {
                    self.popup = Some(Popup::Input {
                        title: format!("write {} to", i.path),
                        hint: "a new file, e.g. ~/.kube/config-dev",
                        edit: TextEdit::new(""),
                        masked: false,
                        what: InputFor::Export { id: i.id.clone() },
                    });
                }
                _ => self.toast_err("only files and SSH keys can be written to disk"),
            },
            KeyCode::Char('L') => match self.selected() {
                Some(i) if i.kind == "ssh" => {
                    let e = Effect::SshLoad(i.id.clone());
                    self.effects.push(e);
                }
                _ => self.toast_err("not an SSH key"),
            },
            _ => {}
        }
    }

    fn cycle(&mut self, by: isize) {
        let all = self.scopes();
        let at = all.iter().position(|(s, _)| *s == self.scope).unwrap_or(0) as isize;
        let next = (at + by).rem_euclid(all.len() as isize) as usize;
        self.act(Action::Scope(all[next].0));
    }

    fn open_detail(&mut self) {
        let Some(i) = self.selected() else { return };
        // Start on the main secret, so enter then y does the expected thing.
        let cursor = i
            .primary()
            .and_then(|p| filled(i).iter().position(|f| f.name == p.name))
            .unwrap_or(0);
        self.detail = Some(Detail {
            id: i.id.clone(),
            cursor,
            scroll: 0,
        });
    }

    fn toggle_reveal(&mut self) {
        if self.reveal.take().is_some() {
            return;
        }
        if self.detail.is_none() && !self.preview_shown {
            self.open_detail();
        }
        let (Some(i), Some(field)) = (self.selected(), self.target_field()) else {
            return;
        };
        if !i.field(&field).is_some_and(|f| f.secret) {
            return;
        }
        self.reveal = Some(Reveal {
            id: i.id.clone(),
            field,
            until: self.now + Duration::from_secs(self.cfg.reveal_seconds.max(1)),
        });
    }

    fn pick_field(&mut self) {
        let Some(i) = self.selected() else { return };
        let mut rows: Vec<PickRow> = filled(i)
            .iter()
            .map(|f| PickRow {
                label: f.name.clone(),
                detail: if f.secret {
                    "••••••••".into()
                } else {
                    one_line(f.value.expose())
                },
                action: Action::CopyField(f.name.clone()),
            })
            .collect();
        rows.extend(i.history.iter().enumerate().map(|(n, o)| PickRow {
            label: format!("old {}", o.field),
            detail: format!(
                "replaced {}",
                date::format_days(o.replaced.div_euclid(86400))
            ),
            action: Action::CopyOld(n),
        }));
        self.popup = Some(Popup::Pick {
            title: "copy a field".into(),
            rows,
            cursor: 0,
        });
    }

    fn act(&mut self, a: Action) {
        let blocked = matches!(
            a,
            Action::Undo
                | Action::Sync
                | Action::Edit
                | Action::Rotate
                | Action::PickKind
                | Action::New(_)
        );
        if let (Some(b), true) = (self.busy, blocked) {
            return self.toast_err(format!("{b}; try again in a moment"));
        }
        match a {
            Action::Scope(s) => {
                self.scope = s;
                self.detail = None;
                self.cursor = 0;
                self.offset = 0;
            }
            Action::Search => {
                self.popup = Some(Popup::Search {
                    edit: TextEdit::new(""),
                    cursor: 0,
                })
            }
            Action::PickKind => {
                let rows = KINDS
                    .iter()
                    .map(|k| PickRow {
                        label: format!("{} {}", k.icon, k.label),
                        detail: k.id.into(),
                        action: Action::New(k.id),
                    })
                    .collect();
                let cursor = match self.scope {
                    Scope::Kind(n) => n,
                    _ => 0,
                };
                self.popup = Some(Popup::Pick {
                    title: "new credential".into(),
                    rows,
                    cursor,
                });
            }
            Action::New(k) => self.new_item(kinds::get(k)),
            Action::Edit => {
                if let Some(i) = self.selected() {
                    self.popup = Some(Popup::Form(Box::new(Form::open(i.clone(), false))));
                }
            }
            Action::Rotate => {
                let Some(i) = self.selected() else { return };
                if kinds::is_file(i) {
                    return self.toast_err("delete this and store the new file instead");
                }
                let field = self
                    .target_field()
                    .filter(|f| i.field(f).is_some_and(|f| f.secret))
                    .or(i.primary().map(|f| f.name.clone()));
                let Some(field) = field else {
                    return self.toast_err("no secret to rotate");
                };
                self.popup = Some(Popup::Input {
                    title: format!("new {field} for {}", i.path),
                    hint: "empty: generate one",
                    edit: TextEdit::new(""),
                    masked: true,
                    what: InputFor::Rotate {
                        id: i.id.clone(),
                        field,
                    },
                });
            }
            Action::CopyField(name) => {
                let Some((i, f)) = self.selected().and_then(|i| Some((i, i.field(&name)?))) else {
                    return;
                };
                if name == "content" && i.value("encoding") == Some("base64") {
                    return self.toast_err("a binary file; x writes it to disk");
                }
                let e = Effect::Copy {
                    value: f.value.clone(),
                    what: name,
                };
                self.effects.push(e);
            }
            Action::CopyOld(n) => {
                if let Some(o) = self.selected().and_then(|i| i.history.get(n)) {
                    let e = Effect::Copy {
                        value: o.value.clone(),
                        what: format!("old {}", o.field),
                    };
                    self.effects.push(e);
                }
            }
            Action::PickTheme => {
                let rows = theme::names()
                    .into_iter()
                    .map(|n| PickRow {
                        label: n.into(),
                        detail: String::new(),
                        action: Action::Theme(n),
                    })
                    .collect();
                self.popup = Some(Popup::Pick {
                    title: "theme".into(),
                    rows,
                    cursor: 0,
                });
            }
            Action::Theme(n) => {
                if theme::set(n) {
                    self.cfg.theme = n.into();
                    self.effects.push(Effect::SaveConfig);
                }
            }
            Action::PickProject => {
                let all = PickRow {
                    label: "all projects".into(),
                    detail: self.items.len().to_string(),
                    action: Action::Project(String::new()),
                };
                let rows: Vec<PickRow> = std::iter::once(all)
                    .chain(self.projects().into_iter().map(|(p, n)| PickRow {
                        label: p.clone(),
                        detail: n.to_string(),
                        action: Action::Project(p),
                    }))
                    .collect();
                let cursor = rows
                    .iter()
                    .position(|r| r.action == Action::Project(self.cfg.project.clone()))
                    .unwrap_or(0);
                self.popup = Some(Popup::Pick {
                    title: "project".into(),
                    rows,
                    cursor,
                });
            }
            Action::Project(p) => {
                if p != self.cfg.project {
                    self.cfg.project = p;
                    self.effects.push(Effect::SaveConfig);
                }
                self.detail = None;
                self.cursor = 0;
                self.offset = 0;
                self.clamp();
            }
            Action::Undo => self.effects.push(Effect::Undo),
            Action::Sync => self.effects.push(Effect::Sync),
            Action::Lock => self.lock(),
            Action::Help => self.popup = Some(Popup::Help),
            Action::Quit => self.quit = true,
        }
    }

    /// The form starts in the current project, in its env when the project
    /// has only one, and with the configured tenant.
    pub fn new_item(&mut self, kind: &Kind) {
        let mut item = kind.blank();
        if !self.cfg.tenant_id.is_empty() && item.field("tenant_id").is_some() {
            item.set(
                "tenant_id",
                Secret::new(self.cfg.tenant_id.trim()),
                false,
                0,
            );
        }
        let mut f = Form::open(item, true);
        let project = self.cfg.project.clone();
        if !project.is_empty() {
            let envs: std::collections::BTreeSet<String> = self
                .items
                .iter()
                .filter(|i| project_of(&i.path) == project)
                .map(|i| split_path(&i.path).1)
                .collect();
            let env = match envs.len() {
                1 => envs.into_iter().next().unwrap_or_default(),
                _ => String::new(),
            };
            for r in &mut f.rows {
                match r.kind {
                    RowKind::Project => r.edit = TextEdit::new(&project),
                    RowKind::Env => r.edit = TextEdit::new(&env),
                    _ => {}
                }
            }
            // Typing starts at the first part still to fill in.
            let next = if env.is_empty() { 1 } else { 2 };
            f.cur = f
                .rows
                .iter()
                .position(|r| match next {
                    1 => matches!(r.kind, RowKind::Env),
                    _ => matches!(r.kind, RowKind::Name),
                })
                .unwrap_or(0);
        }
        self.popup = Some(Popup::Form(Box::new(f)));
    }

    /// Opens the edit form for a path or alias.
    pub fn edit_path(&mut self, name: &str) -> bool {
        let found = self.items.iter().find(|i| i.path == name).or_else(|| {
            self.items
                .iter()
                .find(|i| i.aliases.iter().any(|a| a == name))
        });
        let Some(id) = found.map(|i| i.id.clone()) else {
            return false;
        };
        self.select(&id);
        self.act(Action::Edit);
        true
    }

    fn key_popup(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let Some(mut p) = self.popup.take() else {
            return;
        };
        let up = k.code == KeyCode::Up || (ctrl && k.code == KeyCode::Char('p'));
        let down = k.code == KeyCode::Down || (ctrl && k.code == KeyCode::Char('n'));
        match &mut p {
            Popup::Help => {}
            Popup::Leader => {
                if let KeyCode::Char(c) = k.code
                    && let Some((_, _, a)) = LEADER.iter().find(|(x, _, _)| *x == c)
                {
                    self.act(a.clone());
                }
            }
            Popup::Command(e) => match k.code {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    let line = e.text().to_owned();
                    self.command(&line);
                }
                KeyCode::Backspace if e.is_empty() => {}
                _ => {
                    e.key(k);
                    self.popup = Some(p);
                }
            },
            Popup::Search { edit, cursor } => {
                let hits = search::rank(&self.items, edit.text());
                match k.code {
                    KeyCode::Esc => return,
                    KeyCode::Enter => {
                        let hit = hits.get(*cursor).map(|i| i.id.clone());
                        if let Some(id) = hit {
                            self.act(Action::Scope(Scope::All));
                            self.filter = TextEdit::new("");
                            self.select(&id);
                        }
                        return;
                    }
                    _ if down => *cursor = (*cursor + 1).min(hits.len().saturating_sub(1)),
                    _ if up => *cursor = cursor.saturating_sub(1),
                    _ => {
                        if edit.key(k) {
                            *cursor = 0;
                        }
                    }
                }
                self.popup = Some(p);
            }
            Popup::Pick { rows, cursor, .. } => match k.code {
                KeyCode::Esc | KeyCode::Char('q' | 'h') => {}
                KeyCode::Enter | KeyCode::Char('l') => {
                    if let Some(r) = rows.get(*cursor) {
                        self.act(r.action.clone());
                    }
                }
                _ => {
                    if down || k.code == KeyCode::Char('j') {
                        *cursor = (*cursor + 1).min(rows.len().saturating_sub(1));
                    } else if up || k.code == KeyCode::Char('k') {
                        *cursor = cursor.saturating_sub(1);
                    }
                    self.popup = Some(p);
                }
            },
            Popup::Confirm { effect, .. } => match k.code {
                KeyCode::Char('y' | 'Y') => {
                    if let Some(b) = self.busy {
                        return self.toast_err(format!("{b}; try again in a moment"));
                    }
                    self.effects.push(effect.clone());
                }
                KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => {}
                _ => self.popup = Some(p),
            },
            Popup::Input { edit, what, .. } => match k.code {
                KeyCode::Esc => {}
                KeyCode::Enter => match what {
                    InputFor::Rotate { id, field } => {
                        let value = if edit.is_empty() {
                            generate::password(generate::DEFAULT_LEN, true)
                        } else {
                            edit.secret()
                        };
                        if let Some(i) = self.items.iter().find(|i| i.id == *id) {
                            let mut i = i.clone();
                            i.set(field, value, true, date::now());
                            self.effects.push(Effect::Save {
                                item: Box::new(i),
                                new: false,
                                file: None,
                            });
                        }
                    }
                    InputFor::Export { id } if !edit.text().trim().is_empty() => {
                        self.effects.push(Effect::Export {
                            id: id.clone(),
                            dest: expand(edit.text().trim()),
                        });
                    }
                    InputFor::Export { .. } => self.popup = Some(p),
                },
                _ => {
                    edit.key(k);
                    self.popup = Some(p);
                }
            },
            Popup::Form(f) => {
                if self.key_form(f, k) {
                    self.popup = Some(p);
                }
            }
        }
    }

    /// False closes the form.
    fn key_form(&mut self, f: &mut Form, k: KeyEvent) -> bool {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if f.saving {
            return true;
        }
        if let Some(e) = &mut f.adding {
            match k.code {
                KeyCode::Esc => f.adding = None,
                KeyCode::Enter => {
                    let t = e.text().trim();
                    let (name, starred) =
                        t.strip_suffix('*').map_or((t, false), |n| (n.trim(), true));
                    let taken = f.rows.iter().any(|r| r.label() == name);
                    if name.is_empty() || taken {
                        f.error = Some(
                            if taken {
                                "that field exists"
                            } else {
                                "name the field"
                            }
                            .into(),
                        );
                        return true;
                    }
                    let at = f
                        .rows
                        .iter()
                        .position(|r| matches!(r.kind, RowKind::Expires))
                        .unwrap_or(f.rows.len());
                    let kind = RowKind::Field {
                        name: name.into(),
                        secret: starred || import_csv::looks_secret(name),
                        had: false,
                    };
                    f.rows.insert(at, Row::new(kind, ""));
                    f.cur = at;
                    f.adding = None;
                    f.error = None;
                }
                _ => {
                    e.key(k);
                }
            }
            return true;
        }
        let last = f.rows.len() - 1;
        let discard = std::mem::take(&mut f.discard);
        let row = &mut f.rows[f.cur];
        match k.code {
            KeyCode::Esc => {
                if !f.dirty || discard {
                    return false;
                }
                f.discard = true;
                f.error = Some("not saved yet: esc again discards, ctrl+s saves".into());
                return true;
            }
            KeyCode::Char('s') if ctrl => {
                if let Some(b) = self.busy {
                    f.error = Some(format!("{b}; try again in a moment"));
                    return true;
                }
                match f.finish() {
                    Ok((item, file)) => {
                        f.saving = true;
                        f.error = None;
                        self.effects.push(Effect::Save {
                            item: Box::new(item),
                            new: f.new,
                            file,
                        });
                    }
                    Err(e) => f.error = Some(e),
                }
            }
            KeyCode::Char('g') if ctrl => {
                if matches!(row.kind, RowKind::Field { secret: true, .. }) {
                    row.edit =
                        TextEdit::new(generate::password(generate::DEFAULT_LEN, true).expose());
                    f.dirty = true;
                }
            }
            KeyCode::Char('r') if ctrl => row.shown = !row.shown,
            KeyCode::Char('n') if ctrl => f.adding = Some(TextEdit::new("")),
            KeyCode::Tab => f.cur = if f.cur == last { 0 } else { f.cur + 1 },
            KeyCode::BackTab => f.cur = if f.cur == 0 { last } else { f.cur - 1 },
            KeyCode::Down if !row.edit.multiline => f.cur = (f.cur + 1).min(last),
            KeyCode::Up => f.cur = f.cur.saturating_sub(1),
            KeyCode::Enter if !row.edit.multiline => f.cur = (f.cur + 1).min(last),
            _ => {
                if row.edit.key(k) {
                    f.dirty = true;
                    f.error = None;
                }
            }
        }
        true
    }

    fn command(&mut self, line: &str) {
        let (cmd, arg) = line.trim().split_once(' ').unwrap_or((line.trim(), ""));
        let arg = arg.trim();
        match cmd {
            "" => {}
            "q" | "quit" => self.act(Action::Quit),
            "all" => self.act(Action::Scope(Scope::All)),
            "expiring" => self.act(Action::Scope(Scope::Expiring)),
            "health" | "audit" => self.act(Action::Scope(Scope::Health)),
            "new" | "add" => match kinds::find(arg) {
                Some(k) => self.act(Action::New(k.id)),
                None if arg.is_empty() => self.act(Action::PickKind),
                None => self.toast_err(format!("unknown kind; use {}", kinds::ids().join(" "))),
            },
            "sync" => self.act(Action::Sync),
            "undo" => self.act(Action::Undo),
            "lock" => self.act(Action::Lock),
            "help" => self.act(Action::Help),
            "project" | "projects" => match arg {
                "" => self.act(Action::PickProject),
                "all" | "-" => self.act(Action::Project(String::new())),
                p if self.projects().iter().any(|(n, _)| n == p) => {
                    self.act(Action::Project(p.to_owned()));
                }
                p => self.toast_err(format!("no project {}", crate::commands::clean(p))),
            },
            "theme" => match theme::names().into_iter().find(|n| *n == arg) {
                Some(n) => self.act(Action::Theme(n)),
                None => self.act(Action::PickTheme),
            },
            c => match KINDS.iter().position(|k| k.id == c) {
                Some(n) => self.act(Action::Scope(Scope::Kind(n))),
                None => self.toast_err(format!("unknown command :{}", crate::commands::clean(c))),
            },
        }
    }
}

/// Fields worth showing.
pub fn filled(i: &Item) -> Vec<&crate::vault::Field> {
    i.fields.iter().filter(|f| !f.value.is_empty()).collect()
}

/// Only web links: an item from a synced vault must not open files or apps.
fn url(i: &Item) -> Option<String> {
    let u = i.value("url").or_else(|| i.value("host"))?.trim();
    let l = u.to_lowercase();
    (l.starts_with("https://") || l.starts_with("http://")).then(|| u.to_owned())
}

pub fn one_line(s: &str) -> String {
    crate::commands::clean(s)
}

/// True for values that are pointers rather than secrets themselves.
pub fn is_pointer(s: &Secret) -> bool {
    s.expose().starts_with(env_run::KEYVAULT)
}
