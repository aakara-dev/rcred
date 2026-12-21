# rcred

A keyboard-driven **local credential manager** for the terminal: passwords,
API tokens, Azure, Databricks, databases, SSH keys and files in one encrypted
vault. One Rust binary, a k9s-style TUI plus a CLI for scripts. No account and
no server.

```text
                     │ All (5)                                        │ ◆ ingest/uat/sp-deployer
 All               5 │▌◆ ingest/uat/sp-deployer                   12d │
 Web               1 │ ◈ ingest/dev/sp-etl                  ! expired │  name            Ingest deployer SP
 Azure SP          1 │ ◈ core/prod/sp-etl                   !     80d │  kind            Azure SP
 Databricks        2 │ ▣ core/prod/pg-dwh                             │  CLIENT_ID       1111-2222
 Databases         1 │ ◍ tools/jira                         !         │  CLIENT_SECRET   ••••••••••••
 Expiring          2 │                                                │  TENANT_ID       3333-4444
 Needs attention   3 │                                                │  expires         2027-01-01  12d
 rcred  All                            copied CLIENT_SECRET · clears in 41s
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
rcred add tools/jira -f USERNAME=ada -f URL=https://jira.example.com  # asks for the password
rcred add core/prod/sp-etl -k databricks --generate --expires 90d
echo "$TOKEN" | rcred add tools/github -k api --name "GitHub CI bot" --stdin
rcred list etl                      # fuzzy search; --json for scripts
rcred show ingest/dev/sp-deployer   # secrets masked
rcred get ingest/dev/sp-deployer    # copies the main secret
rcred get ingest/dev/sp-deployer TENANT_ID   # field names match in any case
rcred get github --stdout           # by alias; prints it: the only way to see one in the CLI
rcred rotate core/prod/sp-etl --expires 90d
rcred edit core/prod/sp-etl --aliases etl   # with no flags, opens the form
rcred undo
rcred expiring; rcred audit         # due, expired, weak, reused, undated
rcred gen 24
```

Secrets are never accepted as arguments, because those end up in shell history.
Items can be named by path or by alias.

### Projects

A path reads as `project/env/alias`: `ingest/dev/sp-deployer` is the
credential with alias `sp-deployer` in project `ingest`, env `dev`. The env
is optional (`ingest/sp-deployer`). The form asks for project, env, aliases
(the first one names the path) and an optional **name**, a label such as
"Ingest deployer SP". `P` shows one project at a time; new items start in it.

```sh
rcred add ingest/dev/sp-deployer -k azure-sp -f CLIENT_ID=1111-2222 --expires 365d
rcred list --project ingest          # or -p ingest; --json adds project, env, alias
```

An alias also finds the item on its own (`rcred get sp-deployer`). When the
same alias is in several envs, rcred lists them instead of guessing.

Subscriptions and Databricks workspaces are fields of a credential
(`SUBSCRIPTION_ID`, `HOST`), not part of the path: one project has several.
With one Azure tenant, set `tenant_id` in the settings and new service
principals get it filled in.

Kinds (`-k`) and their fields:

| Kind | Fields (secret in bold) | `rcred run` sets |
|---|---|---|
| `azure-sp` | CLIENT_ID, **CLIENT_SECRET**, TENANT_ID, SUBSCRIPTION_ID | ARM_CLIENT_ID, ARM_CLIENT_SECRET, ARM_TENANT_ID, ARM_SUBSCRIPTION_ID |
| `databricks` | CLIENT_ID, **TOKEN**, HOST | DATABRICKS_TOKEN, DATABRICKS_HOST |
| `azure-storage` | ACCOUNT, **ACCESS_KEY**, **SAS_TOKEN**, SUBSCRIPTION_ID, RESOURCE_GROUP | AZURE_STORAGE_ACCOUNT, AZURE_STORAGE_KEY, AZURE_STORAGE_SAS_TOKEN |
| `api` | USERNAME, **TOKEN**, URL, SCOPES | API_TOKEN, API_URL |
| `web` | USERNAME, **PASSWORD**, URL | WEB_USERNAME, WEB_PASSWORD |
| `database` | ENGINE, HOST, PORT, DATABASE, USERNAME, **PASSWORD** | PG\*, MYSQL\_\* or DB\_\* |
| `service` | USERNAME, **PASSWORD**, DOMAIN, USED_BY, URL | SVC_USERNAME, SVC_PASSWORD |
| `ssh` | **PRIVATE_KEY**, **PASSPHRASE**, PUBLIC_KEY | SSH_PASSPHRASE |
| `file`, `note`, `custom` | **CONTENT**, **NOTE**, or USERNAME + **SECRET** | SECRET |

Every kind also has expires and aliases. `ctrl+n` in the form adds any other
field. A Databricks CLIENT_ID sets no variable: next to a token the
databricks CLI refuses to pick a sign-in method. Items from older versions
keep working: their lower-case fields (and a Databricks `pat`) take these
names when read.

### Run a command with secrets

```sh
rcred run azure/dev/deployer -- terraform plan       # ARM_CLIENT_ID, ARM_CLIENT_SECRET, ...
rcred run core/prod/sp-etl core/prod/pg-dwh -- ./load.sh   # several at once
rcred edit tools/github --env TOKEN=GITHUB_TOKEN     # choose the variable
```

`rcred show PATH` lists the variables. Databases with `ENGINE=postgres` or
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

### Import many at once (YAML)

[`examples/import.yaml`](examples/import.yaml) shows every kind. In short:

```yaml
project: ingest            # defaults for the items below
env: dev
items:
  - kind: azure-sp
    alias: sp-deployer     # path: ingest/dev/sp-deployer
    name: Ingest deployer SP
    expires: 2027-06-30
    fields:
      CLIENT_ID: 00000000-0000-0000-0000-000000000001
      CLIENT_SECRET: replace-me
  - kind: databricks
    env: prod              # overrides the default
    alias: sp-etl
    fields: {CLIENT_ID: 0000-0003, TOKEN: replace-me, HOST: https://adb-0.azuredatabricks.net}
```

```sh
rcred import yaml secrets.yaml --dry-run   # what would be added or changed
rcred import yaml secrets.yaml && rm secrets.yaml
```

The whole file is checked first: if anything is wrong, nothing is imported
and every problem is listed, without values. Items that exist are updated:
changed secrets move to the old values, and `rcred undo` reverts each change.
Running the same file again changes nothing.

### Import a CSV

`path` and `password` columns are required; `kind`, `name`, `aliases` and
`expires` are optional, and other columns become fields.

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

Paths, names and aliases are encrypted too. A synced folder shows only how many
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
