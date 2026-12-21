# rcred

A keyboard-driven **local credential manager** for the terminal: passwords,
API tokens, Azure, Databricks, databases, SSH keys and files in one encrypted
vault. One Rust binary, a k9s-style TUI plus a CLI for scripts. No account and
no server.

```text
                     │ All (5)                                        │ ◆ azure/uat/sp-dbx-deployer
 All               5 │▌◆ azure/uat/sp-dbx-deployer                12d │
 Web               1 │ ◈ dbx/dev/ws-ingest/pat              ! expired │  kind            Azure SP
 Azure SP          1 │ ◈ dbx/prod/ws-core/pat               !     80d │  client_id       1111-2222
 Databricks        2 │ ▣ onprem/prod/pg-dwh01                         │  client_secret   ••••••••••••
 Databases         1 │ ◍ web/jira                           !         │  tenant_id       3333-4444
 Expiring          2 │                                                │  expires         2027-01-01  12d
 Needs attention   3 │                                                │  tags            uat, cicd
 rcred  All                            copied client_secret · clears in 41s
```

## Install

```sh
brew install aakara-dev/tap/rcred      # Apple Silicon Mac, or Linux (ARM, x86_64)
rcred --version                        # expected: rcred 0.2.0
```

From source: `cargo install --locked --git https://github.com/aakara-dev/rcred`
(Rust 1.89+). `git` must be installed; the vault keeps its history in it.

## Set up

```sh
rcred init        # choose a master password, optionally create a recovery key
rcred doctor      # checks the vault, keychain, recovery key and sync
rcred             # open the TUI
```

You choose the master password once. The unlock key then lives in the macOS
Keychain (Secret Service on Linux), so **commands and the TUI do not ask for
it**. You need the password again on a new machine, after `rcred lock`, or if
the keychain entry is gone.

After a `brew upgrade`, macOS may ask whether rcred may use its Keychain entry,
because the program changed. Choose *Always Allow*.

## The TUI

| Key | Does |
|---|---|
| `y` / `Y` | copy the secret / the username |
| `f` | copy any field, or an old value |
| `s` | show the secret for 15 seconds |
| `enter` | details; `j`/`k` pick a field, then `y` or `s` |
| `n` `e` `R` | new, edit, rotate the secret |
| `D` / `u` | delete (asks first) / undo the last change |
| `o` | open the URL |
| `x` / `L` | write a stored file to disk / load an SSH key into ssh-agent |
| `/` · `ctrl+k` | filter this list · search everything |
| `tab` | next category |
| `P` | switch project, like k9s namespaces; remembered between runs |
| `p` | preview pane (110+ columns) |
| `S` / `ctrl+r` | sync / reload |
| `space` · `:` | menu · commands (`:azure-sp`, `:expiring`, `:health`, `:new web`, `:project ingest`, `:theme nord`) |
| `ctrl+l` | lock |
| `?` | all keys |

In a form: `tab` next field, `ctrl+g` generate, `ctrl+r` show, `ctrl+n` add a
field (end its name with `*` to keep it secret), `ctrl+s` save.

The TUI locks after 10 minutes without a key press; any key opens it again.

## The CLI

```sh
rcred add web/jira -f username=ada -f url=https://jira.example.com   # asks for the password
rcred add dbx/dev/pat -k databricks --generate --expires 90d
echo "$TOKEN" | rcred add api/github -k api --stdin
rcred list dbx                      # fuzzy search; --json for scripts
rcred show azure/dev/deployer       # secrets masked
rcred get azure/dev/deployer        # copies the main secret
rcred get azure/dev/deployer tenant_id
rcred get api/github --stdout       # prints it: the only way to see one in the CLI
rcred rotate dbx/dev/pat --expires 90d
rcred edit dbx/dev/pat --tags etl   # with no flags, opens the form
rcred undo
rcred expiring; rcred audit         # due, expired, weak, reused, undated
rcred gen 24
```

Secrets are never accepted as arguments, because those end up in shell history.
Items can be named by path or by alias.

### Projects

A path reads as `project/env/name`: `ingest/dev/sp-deployer` is the
`sp-deployer` credential of project `ingest` in `dev`. The env is optional
(`ingest/sp-deployer`). The TUI form asks for the three parts separately,
and `P` shows one project at a time; new items start in it.

```sh
rcred add ingest/dev/sp-deployer -k azure-sp -f client_id=1111-2222 --expires 365d
rcred list --project ingest          # or -p ingest; --json adds project, env, name
```

Subscriptions and Databricks workspaces are fields of a credential
(`subscription_id`, `host`), not part of the path: one project has several.
With one Azure tenant, set `tenant_id` in the settings and new service
principals get it filled in.

Kinds (`-k`) and their fields:

| Kind | Fields |
|---|---|
| `azure-sp` | client_id, client_secret, tenant_id, subscription_id |
| `databricks` | sp_id, pat, host |
| `azure-storage` | account, access_key, subscription_id, resource_group |
| `web` | username, password, url |
| `api` | username, token, url, scopes |
| `database` | engine, host, port, database, username, password |
| `service` | username, password, domain, used_by, url |
| `ssh`, `file`, `note`, `custom` | key, file, note, or username + secret |

Every kind also has expires, tags, aliases and notes. `ctrl+n` in the form
adds any other field.

### Run a command with secrets

```sh
rcred run azure/dev/deployer -- terraform plan       # ARM_CLIENT_ID, ARM_CLIENT_SECRET, ...
rcred run dbx/dev/pat onprem/pg -- ./load.sh         # several at once
rcred edit api/github --env token=GITHUB_TOKEN       # choose the variable
```

`rcred show PATH` lists the variables. Databases with `engine=postgres` or
`mysql` use the names those tools expect (`PGPASSWORD`, `MYSQL_PWD`, ...).

A value of the form `keyvault://VAULT/SECRET` is a pointer: it is fetched with
`az` when used, so the secret itself stays in Key Vault.

### Files and SSH keys

```sh
rcred file put ~/.kube/config-dev k8s/dev
rcred file get k8s/dev ~/.kube/config-dev            # mode 600, never overwrites
rcred ssh import ~/.ssh/id_ed25519 ssh/work
rcred ssh load ssh/work --ttl 8h                     # never written to disk
```

### Import a CSV

`path` and `password` columns are required; `kind`, `tags`, `aliases`,
`expires` and `notes` are optional, and other columns become fields.

```sh
rcred import csv secrets.csv && rm secrets.csv
```

If any row is wrong, nothing is imported and every problem is listed.

## Sync between machines

```sh
rcred remote "$HOME/Library/Mobile Documents/com~apple~CloudDocs/rcred.git"   # or a git URL
rcred sync
```

On the other machine, copy `~/.local/share/rcred/identity.age` over (USB or
`scp`, not the synced folder), then:

```sh
rcred init --from "$HOME/Library/Mobile Documents/com~apple~CloudDocs/rcred.git" --identity identity.age
```

Changes to different credentials merge by themselves. If both machines changed
the same one, the newer stays and the older is kept beside it as
`PATH (conflict ...)`.

## Recovery key

Without the password or a recovery key, a lost keychain entry means a lost
vault. Nobody can reset it.

```sh
rcred recovery new /Volumes/USB/rcred-recovery.txt
rcred recovery check /Volumes/USB/rcred-recovery.txt     # expected: opens N of N items
```

Items are ordinary [age](https://age-encryption.org) files, so the key works
without rcred (age 1.3 or newer):

```sh
age -d -i rcred-recovery.txt ~/.local/share/rcred/vault/items/ID.age
```

## Settings

`~/.config/rcred/config.yml`; every line is optional:

```yaml
theme: tokyonight        # catppuccin, gruvbox, nord
clipboard_seconds: 45    # 0 never clears
reveal_seconds: 15
lock_minutes: 10         # 0 never locks
expiry_days: 30
keychain: true           # or use: rcred keychain on|off
project: ""              # the project the TUI shows; set with P
tenant_id: ""            # filled into new azure-sp items
```

## Security

**Stored** in `~/.local/share/rcred`, readable only by you:

| | |
|---|---|
| `vault/items/*.age` | one encrypted file per credential, with a random name |
| `vault/recipients` | public keys that can read the vault |
| `identity.age` | your private key, encrypted with the master password; never synced |

Names, tags and notes are encrypted too. A synced folder shows only how many
credentials there are, their rough size, and when they change.

**Protected against:** a leaked sync folder, secrets in shell history,
process lists and scrollback, a forgotten clipboard, and someone adding their
own key to the synced vault (rcred stops and asks).

**Not protected against:**

- Programs running as you. While you are logged in, they may be able to get the
  unlock key or read the clipboard. `rcred keychain off` narrows this, at the
  cost of typing the password for every command.
- Someone with write access to the remote replacing or adding items. They
  cannot read yours, but encryption does not prove who wrote one.
- Deleted and rotated secrets stay, encrypted, in the vault's git history.
  Revoke a leaked credential at its source.
- Clipboard managers that ignore the standard "do not record" mark, and
  Universal Clipboard, which may copy to your other Apple devices.

## If something is wrong

| Message | Do |
|---|---|
| `the vault is locked and there is no terminal` | run `rcred list` in a terminal once |
| `list of keys was changed outside this machine` | if you added that key, run the `accept` command shown; if not, stop syncing and check who can write to the remote |
| `unreadable item(s)` | `rcred doctor` names them; they were damaged, or added with another key |
| `no clipboard` (SSH, headless) | `rcred get PATH --stdout` |

## Also in this repo

`export-credential-inventory.sh` is a separate read-only script that lists
credential metadata for an Azure subscription, for planning a rotation.

rcred replaces `cred`, the gopass-based script that used to live here; it is in
the git history before v0.1.0.

## Development

```sh
cargo test          # throwaway home, fake keychain and clipboard
cargo clippy --all-targets -- -D warnings
git tag v0.1.0 && git push origin v0.1.0    # CI drafts the release and builds Linux
scripts/release-mac.sh v0.1.0               # adds the Mac build
scripts/update-tap.sh v0.1.0                # updates the Homebrew formula
```
