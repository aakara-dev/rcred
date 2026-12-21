# rcred: local credential manager (Rust TUI + CLI)

## Context

This repo holds `cred`, about 450 lines of bash over gopass, fzf, age and uv. You want it
rebuilt as **rcred**: a TUI-first app like rtask and rjira, managing web, API, Azure,
Databricks, application and database secrets locally, installed with
`brew install aakara-dev/tap/rcred`.

Template: **`aakara-dev/rjira`** (Rust, v0.3.0). `~/rjira` is a checkout of the old Go `jt`; ignore it.

Confirmed by you: built-in age vault, no master password prompt in daily use (Keychain by default), start fresh (no gopass import),
rename `aaa` to `rcred`. Anything marked **[my call]** is still my assumption.

## How data is stored

Nothing readable touches disk. rcred does its own encryption with the `age` crate,
so gopass, fzf and uv are no longer needed.

```text
~/.config/rcred/config.yml          theme, timeouts, keychain on/off. No secrets.
~/.local/share/rcred/
  identity.age                      your private key, encrypted with your master passphrase. Never synced.
  identity.pub                      its public key, which also names the Keychain entry.
  trusted-recipients                public keys this Mac agrees to encrypt to. Never synced.
  vault/                            git repo; this is all that syncs
    vault.json                      format version
    .git/config                     holds the sync remote
    recipients                      public keys: yours + offline recovery key
    items/<random-id>.age           one encrypted file per credential
```

- Each item is encrypted JSON: id, path, kind, fields (each marked secret or not), tags, aliases,
  expiry, notes, created/updated, and previous secret values with dates.
- File names are random ids. Today's tool exposes names like `azure/prod/...` in git; rcred does not.
- No index file. Items are decrypted into memory at unlock and searched there, which also removes the
  old index merge conflicts.
- Directories are 0700 and files 0600. Writes go to a temp file, then fsync and rename, under a file lock.
- Every change is a local git commit with a neutral message ("update item"), giving history and undo.
- Keys are age's post-quantum hybrid type (the default since age 1.3; classic keys are deprecated upstream).
- The standard `age` CLI (1.3 or newer) can decrypt everything, so you are never locked into rcred.

**Unlock: no master password prompt in daily use.** `rcred init` asks you to set the passphrase once and
stores the unlock key in the macOS Keychain (Secret Service on Linux). After that `rcred get`, `run`,
`show` and the TUI open without asking.

- The passphrase is needed again only on a new machine, if the Keychain entry is gone, or after `rcred lock`.
  It is asked once, then the key goes back into the Keychain.
- With no Keychain entry and no terminal (scripts, cron), rcred exits with a clear error; it never hangs on a prompt.
- After 10 idle minutes, or on `ctrl+l`, the TUI drops decrypted data and blanks. Any key reopens it through the Keychain.
- `rcred lock` clears the clipboard and removes the Keychain entry. `rcred keychain off` is the opt-out: always ask.
- macOS itself may show its own "allow access" dialog after a `brew upgrade`, because the binary changed. "Always Allow" settles it.

**Trade-off:** while you are logged in to your Mac, a program running as you may be able to get the key.

**Cannot be protected:** malware running as you, or a lost passphrase with no
recovery key. `init` offers to create a recovery key, and `doctor` warns until one exists.

## How you view and copy

```text
 rcred  All (42)  /dbx                              y copy · Y username · f field · s show · ? all keys
 All                42 │ ▌◆ azure/uat/sp-dbx-deployer      12d │ azure/uat/sp-dbx-deployer
 Web                11 │  ◆ dbx/dev/ws-ingest/pat     expired │ Kind       Azure service principal
 API tokens          8 │  ◆ dbx/prod/ws-core/pat          80d │ client_id  1111-2222-...
 Azure               9 │                                       │ tenant_id  3333-4444-...
 Databricks          5 │                                       │ secret     ••••••••••••
 Databases           6 │                                       │ expires    2027-01-01  (12d)
 Apps / services     3 │                                       │ tags       uat, cicd
 copied secret · clears in 41s
```

**View:** secrets are always masked. `s` shows the selected item's secret for 15 s, then re-masks it;
moving away, opening a popup or locking hides it at once. Lists and search never show or match secret values.

**Copy:**
- `y` copies the main secret, `Y` the username, `f` picks any field. Values are never printed.
- The clipboard clears after 45 s, only if it still holds that value. A small helper process does this,
  so it works after a CLI command or after quitting the TUI. It gets the value over stdin, never in its arguments:
  on Linux the clipboard only lasts as long as the process that set it.
- On macOS, copies are flagged as concealed so clipboard managers that respect the flag skip them.
- Linux clipboard is best effort (needs X11 or Wayland).

**Other keys**, same feel as rjira: `j/k gg G` move, `/` filter, `ctrl+k` fuzzy search, `space` menu,
`:` commands, `p` preview, `tab` kind, `enter` details, `n` new, `e` edit, `R` rotate, `D` delete
(asks first), `o` open URL, `u` undo, `?` help. Themes are rjira's four.

## Features

**Paths** read as `project/env/alias`: the first alias names the path, and `name` is a label only. Tags and
notes were dropped (old values stay in the item, unshown). The project is the first part; the TUI scopes to one project
(`P`, remembered in config). Subscriptions and workspaces are fields, not path levels, because a project
has several of each. The single Azure tenant is a config default (`tenant_id`) filled into new SPs.

**Kinds** (form templates): web login, API token, Azure service principal, Azure storage key, Databricks
token (CLIENT_ID, TOKEN, HOST), database, app/service account, SSH key, file (kubeconfig, pem, pfx), secure note, custom.
Field names are upper case (CLIENT_SECRET, TOKEN, SAS_TOKEN, ACCESS_KEY) and match in any case; older
lower-case names are renamed when an item is read. `rcred import yaml` loads many items of any kind at
once (examples/import.yaml), updating ones that exist.

**Kept from `cred`:** env injection (`run`), live `keyvault://vault/secret` pointers through `az`, expiry
list, audit, git sync to iCloud/OneDrive/any remote, recovery key, CSV import, file and SSH storage, ssh-agent load.

**New:** the TUI; several secret fields per item; password generator; rotate with old values kept;
undo; health view (expired, due, weak, reused, no expiry); `doctor`; `--json` metadata output with
secrets omitted.

**CLI**
```text
rcred                               open the TUI
rcred init | doctor | lock | keychain on|off
rcred add | edit | rotate | mv | rm | undo
rcred list [query] [--json]         metadata only
rcred show PATH                     masked
rcred get PATH [FIELD] [--stdout]   copies; --stdout is the only way to print a secret
rcred run PATH... -- CMD            secrets as env vars for that process only
rcred gen | expiring | audit | sync | remote
rcred recovery add|check
rcred file put|get ; rcred ssh import|load
rcred import csv FILE
rcred completions SHELL
```
There is no flag to pass a secret as an argument; secrets come from a hidden prompt or stdin.

**Not in v1:** gopass import, TOTP codes, browser autofill, team sharing, Touch ID, Windows.

## Old bugs the rewrite must not repeat (each gets a test)

- `cred_import.py:26` splits gopass output on whitespace, so a path containing a space looks new and is
  overwritten by the unconditional `--force`. Duplicate paths within one CSV overwrite each other too.
- `bin/cred` `cmd_run` execs `env KEY=value ...`, briefly exposing secrets in the process list. Use `Command::env`.
- `bin/cred` `prompt` uses `read -i`, which macOS's built-in bash 3.2 lacks, so `cred add` fails without Homebrew bash.
- A mistyped subcommand silently opens the picker. clap will reject it.

## Security rules for the code

- Secret types zeroize on drop, and their `Debug` prints `<redacted>`. Core dumps are disabled.
- If synced `recipients` differs from local `trusted-recipients`, rcred refuses to encrypt until you
  approve the change. Otherwise anyone who can write to the sync folder could add their own key.
- The id inside each item must match its file name. age does not prove who wrote a file, so someone with
  write access to the remote could still plant an item; the README will say so.
- Sync conflict on one item: keep both, mark the copy as a conflict, never drop either.
- Notes are edited inside the TUI, not `$EDITOR`, so no plaintext temp files.

## Code layout

```text
Cargo.toml  LICENSE  README.md
src/main.rs commands.rs config.rs
src/vault/{mod,crypto,item,store,sync,git,recipients,tests}.rs
src/{kinds,clipboard,keychain,env_run,health,generate,search,date}.rs
src/import_csv.rs
src/tui/{mod,app,edit,render,theme,tests}.rs
tests/cli.rs
.github/workflows/{ci,release}.yml   scripts/{release-mac,update-tap}.sh
```

Reuse from `aakara-dev/rjira`: the pure-state App with `Effect`s (`src/tui/mod.rs`), `theme.rs`, the
`TestBackend` approach in `src/tui/tests.rs`, both workflows, both scripts, release profile and
Rust 1.89 minimum. Same crates (clap, ratatui, arboard, keyring, open, serde) plus `age`, `zeroize`. Git is called as a command.

## Steps

1. Write this design to `docs/design.md`. Scaffold the crate; confirm the `age`, `arboard` and `keyring` APIs.
2. Vault: crypto, items, atomic store, recipients, git history. Tests first.
3. Core CLI: init, Keychain unlock, add, list, show, get, edit, rm, undo, gen, clipboard helper, doctor.
4. TUI: list, preview, details, forms, search, menu, commands, help, reveal and copy timers, auto-lock.
5. Remaining features: run, Key Vault pointers, files, SSH, health, rotate, sync, recovery, CSV import.
6. Replace the old files: remove `bin/ lib/ templates/ zsh/ install.sh` (still in git history) and rewrite
   the README. Leave `export-credential-inventory.sh` as is; it is a separate Azure tool.
7. Packaging: workflows, scripts, completions, formula dry run.
8. **Each needs your separate OK:** commit; rename `aakara-dev/aaa` to `rcred` and update `origin`
   (keeps history, stays public); push; tag `v0.1.0`; update the tap. The formula matches
   rjira's: Apple Silicon Mac plus Linux, no Intel Mac **[my call]**.

## Verification

- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`.
- All tests use a temporary home and fake secrets, never your real Keychain entries or iCloud.
- Recovery: create a vault, then decrypt every item with only the `age` CLI and the recovery key.
- Leak check: store a known marker value, run every command and render every TUI screen, then search the
  vault, config, git objects, logs and captured output. It may appear only for `get --stdout` and an active reveal.
- Clipboard on this Mac: copy, confirm it clears at 45 s, and confirm a newer clipboard value is left alone.
- Two clones of one vault: edit the same item in both, sync, confirm neither edit is lost.
- After `init`, `get`, `run`, `show` and the TUI never ask for the passphrase; with the key missing and no
  terminal they fail fast. Automated tests use a fake key store; the real Keychain is checked by hand with a
  throwaway vault and its entry removed afterwards.
- A changed `recipients` file blocks writes until approved.
- Drive the real TUI in a terminal, including resize, auto-lock, and quitting while a secret is shown.
- `DRY_RUN=1 scripts/update-tap.sh`; after release, `brew install aakara-dev/tap/rcred && brew test rcred`.
