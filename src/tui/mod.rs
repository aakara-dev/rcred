//! Terminal UI. `App` is pure state; this file runs its effects.

mod app;
mod edit;
mod render;
mod theme;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Result, bail};
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyEventKind,
};
use ratatui::crossterm::execute;

use app::{App, Effect};

use crate::config::{self, Config};
use crate::kinds::Kind;
use crate::vault::{Secret, SyncReport, Vault};
use crate::{clipboard, commands, env_run};

pub enum Start {
    List,
    New(&'static Kind),
    Edit(String),
}

/// Results of work done on a thread.
enum Msg {
    Copied(String, Result<(), String>),
    Synced(Result<SyncReport, String>),
}

pub fn run(data: PathBuf, cfg: Config, vault: Vault, start: Start) -> Result<()> {
    let mut app = App::new(cfg, Instant::now());
    app.set_items(vault.items.clone(), vault.problems.len());
    match start {
        Start::List => {}
        Start::New(k) => app.new_item(k),
        Start::Edit(p) => {
            if !app.edit_path(p.trim_matches('/')) {
                bail!("no credential called {p:?}");
            }
        }
    }
    let mut terminal = ratatui::try_init()?;
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    let (tx, rx) = mpsc::channel();
    let mut runner = Runner {
        stamp: stamp(&data),
        data,
        vault: Some(vault),
        tx,
    };
    let res = event_loop(&mut terminal, &mut app, &mut runner, &rx);
    let _ = execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    res
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut App,
    runner: &mut Runner,
    rx: &mpsc::Receiver<Msg>,
) -> Result<()> {
    let mut checked = Instant::now();
    loop {
        for e in app.take_effects() {
            runner.run(app, e);
        }
        while let Ok(m) = rx.try_recv() {
            runner.handle(app, m);
        }
        // Picks up changes made by the CLI or another window.
        if checked.elapsed() > Duration::from_secs(2) {
            checked = Instant::now();
            if app.busy.is_none() && runner.vault.is_some() && stamp(&runner.data) != runner.stamp {
                runner.reload(app);
            }
        }
        terminal.draw(|f| app.render(f))?;
        if app.quit {
            return Ok(());
        }
        // Short enough for the countdowns, long enough to stay idle.
        if event::poll(Duration::from_millis(200))? {
            app.tick(Instant::now());
            match event::read()? {
                Event::Key(k) if k.kind == KeyEventKind::Press => app.key(k),
                Event::Paste(s) => app.paste(&zeroize::Zeroizing::new(s)),
                _ => {}
            }
        } else {
            app.tick(Instant::now());
        }
    }
}

/// Changes whenever an item file is added, replaced or removed.
fn stamp(data: &Path) -> Option<SystemTime> {
    std::fs::metadata(data.join("vault/items"))
        .ok()?
        .modified()
        .ok()
}

struct Runner {
    data: PathBuf,
    /// None while locked.
    vault: Option<Vault>,
    stamp: Option<SystemTime>,
    tx: mpsc::Sender<Msg>,
}

fn text(e: anyhow::Error) -> String {
    format!("{e:#}").replace('\n', " ")
}

impl Runner {
    fn show(&mut self, app: &mut App) {
        self.stamp = stamp(&self.data);
        if let Some(v) = &self.vault {
            app.set_items(v.items.clone(), v.problems.len());
        }
    }

    fn reload(&mut self, app: &mut App) {
        let r = self.vault.as_mut().map(Vault::reload);
        self.show(app);
        if let Some(Err(e)) = r {
            app.toast_err(text(e));
        }
    }

    fn run(&mut self, app: &mut App, effect: Effect) {
        if let Effect::Unlock(pw) = effect {
            let r = self.unlock(&app.cfg, pw);
            let opened = matches!(r, Ok(true));
            app.unlocked(r.map_err(text));
            if opened {
                self.show(app);
            }
            return;
        }
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        match effect {
            Effect::Unlock(_) => {}
            Effect::Lock => self.vault = None,
            Effect::Save {
                mut item,
                new,
                file,
            } => {
                let path = item.path.clone();
                let r = match &file {
                    Some(f) => commands::load_file(&mut item, f),
                    None => Ok(()),
                }
                .and_then(|_| {
                    if new {
                        vault.add(vec![*item])
                    } else {
                        vault.update(*item)
                    }
                });
                self.show(app);
                app.saved(r.map(|_| path).map_err(text));
            }
            Effect::Delete(id) => {
                let r = vault.delete(&id);
                self.show(app);
                match r {
                    Ok(()) => app.toast("deleted · u brings it back"),
                    Err(e) => app.toast_err(text(e)),
                }
            }
            Effect::Undo => {
                let r = vault.undo();
                self.show(app);
                match r {
                    Ok(p) => app.toast(format!("undid the change to {}", p.join(", "))),
                    Err(e) => app.toast_err(text(e)),
                }
            }
            Effect::Copy { value, what } => {
                let (data, secs, tx) = (
                    self.data.clone(),
                    app.cfg.clipboard_seconds,
                    self.tx.clone(),
                );
                if app::is_pointer(&value) {
                    app.toast("asking Key Vault…");
                }
                // On a thread: a Key Vault lookup takes seconds.
                std::thread::spawn(move || {
                    let r = env_run::resolve(&value).and_then(|v| clipboard::copy(&data, &v, secs));
                    let _ = tx.send(Msg::Copied(what, r.map_err(text)));
                });
            }
            Effect::Open(url) => {
                if let Err(e) = open::that_detached(&url) {
                    app.toast_err(format!("cannot open the browser: {e}"));
                }
            }
            Effect::Reload => {
                self.reload(app);
                app.toast("reloaded");
            }
            Effect::Export { id, dest } => {
                let Some(i) = vault.items.iter().find(|i| i.id == id) else {
                    return;
                };
                match commands::export_file(i, &dest) {
                    Ok(()) => app.toast(format!("wrote {}", dest.display())),
                    Err(e) => app.toast_err(text(e)),
                }
            }
            Effect::SshLoad(id) => {
                let Some(i) = vault.items.iter().find(|i| i.id == id) else {
                    return;
                };
                if i.value("passphrase").is_some() {
                    return app.toast_err(format!(
                        "this key has a passphrase; run: rcred ssh load {}",
                        i.path
                    ));
                }
                match commands::ssh_load(i, "8h") {
                    Ok(()) => app.toast("loaded into ssh-agent for 8h"),
                    Err(e) => app.toast_err(text(e)),
                }
            }
            Effect::SaveConfig => {
                if let Err(e) = config::path().and_then(|p| app.cfg.save(&p)) {
                    app.toast_err(text(e));
                }
            }
            Effect::Sync => {
                app.busy = Some("syncing");
                let (data, id, tx) = (self.data.clone(), vault.identity().clone(), self.tx.clone());
                std::thread::spawn(move || {
                    let r = Vault::open(&data, id).and_then(|mut v| v.sync());
                    let _ = tx.send(Msg::Synced(r.map_err(text)));
                });
            }
        }
    }

    /// False when a password is needed.
    fn unlock(&mut self, cfg: &Config, pw: Option<Secret>) -> Result<bool> {
        let id = match pw {
            Some(pw) => commands::password_identity(&self.data, cfg, &pw)?,
            None => match commands::keychain_identity(&self.data, cfg)? {
                Some(id) => id,
                None => return Ok(false),
            },
        };
        self.vault = Some(Vault::open(&self.data, id)?);
        Ok(true)
    }

    fn handle(&mut self, app: &mut App, m: Msg) {
        match m {
            Msg::Copied(what, r) => app.copied(what, r),
            Msg::Synced(r) => {
                app.busy = None;
                self.reload(app);
                match r {
                    Ok(r) if r.conflicts.is_empty() => app.toast("synced"),
                    Ok(r) => app.toast_err(format!(
                        "synced; {} changed on both machines, see :health",
                        r.conflicts.len()
                    )),
                    Err(e) => app.toast_err(e),
                }
            }
        }
    }
}
