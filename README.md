# cred

Fuzzy, clipboard-first CLI credential manager for macOS, built on
[gopass](https://github.com/gopasspw/gopass) (age encryption) + [fzf](https://github.com/junegunn/fzf).

- Secrets are encrypted with [age](https://age-encryption.org). The store is a git repo of `.age` files.
- Synced through a **bare git repo** in iCloud Drive (or OneDrive, or a USB stick).
- `cred` → type part of a name/alias → Enter → password is on the clipboard for 45 s. Nothing is printed.

## Install

```bash
./install.sh                                   # iCloud remote (default)
CRED_REMOTE="$HOME/Library/CloudStorage/OneDrive-<Corp>/cred-store.git" ./install.sh
```

Then add to `~/.zshrc`:

```zsh
source ~/work/cred-manager/zsh/cred.zsh        # completion + Ctrl-X Ctrl-P picker
```

`install.sh` is idempotent. It installs `gopass fzf age` via brew, creates the age store (asks for a
passphrase) or clones it if the remote already has data, applies the gopass config, sets `origin`,
and links `cred` into `~/.local/bin`.

## Daily use

| Command | What it does |
|---|---|
| `cred` / `cred sp dbx uat` | Fuzzy picker (query optional; a single match is picked automatically) |
| &nbsp;&nbsp;`Enter` | copy password |
| &nbsp;&nbsp;`Ctrl-U` | copy username |
| &nbsp;&nbsp;`Ctrl-F` | choose a field (client_id, tenant_id, …) and copy it |
| &nbsp;&nbsp;`Ctrl-O` | open `url` in the browser |
| &nbsp;&nbsp;`Ctrl-/` | toggle metadata preview (password is never shown) |
| `cred get <path> [field]` | copy without the picker (for scripts/aliases) |
| `cred ls <query>` | print matching paths |
| `cred add [sp\|storage\|db\|pat\|web\|svc]` | create from a template; empty secret = generate 32 chars |
| `cred edit / mv / rm` | gopass passthroughs + reindex |
| `cred run <path> -- <cmd>` | run a command with the secret as env vars (see below) |
| `cred expiring [days]` | rotation due within N days (default 30) |
| `cred audit` | weak/duplicate passwords + entries missing `expires:` |
| `cred sync` | pull --rebase + push; re-encrypts if recipients changed |
| `cred remote [path]` | show or switch remote (iCloud → OneDrive) |
| `cred lock` | clear clipboard, lock the age agent |
| `cred import file.csv` | one-time migration from plaintext |
| `cred file-put <file> <path>` / `file-get <path> <dest>` | store / restore any file (kubeconfig, .pem, .pfx, keytab) |
| `cred ssh-import <key> <path>` / `ssh-load <path> [ttl]` | store an SSH key pair / load it into ssh-agent |

Search matches the path **and** `aliases`, `username`, `subscription`, `env`, `tags`,
`description` — so `cred deployer` finds `sp-dbx-deployer` even if you forgot the path, and old
names can live in `aliases`.

## Naming convention

```
<platform>/<env>/<scope>/<resource>/<kind>

azure/prod/sub-data-platform/sa-rawlake01/access-key
azure/uat/sub-analytics/sp-dbx-deployer/client-secret
aws/dev/dbx-ws-ingest/pat
onprem/prod/oracle-fin01/svc_etl
web/jira/aakara
```

Paths are **not encrypted** (they are file names in git). Don't put secrets or anything sensitive
in a path.

## Secret format

Line 1 is the secret; the rest is `key: value` metadata:

```yaml
<client secret>
username: sp-dbx-deployer
client_id: 1111-...
tenant_id: 2222-...
subscription: sub-analytics
aliases: deployer, dbx-cicd, old: sp-dbx-ci
expires: 2027-03-31
url: https://portal.azure.com
ARM_CLIENT_ID: 1111-...
ARM_TENANT_ID: 2222-...
env_password: ARM_CLIENT_SECRET
```

### `cred run`

Every `ALL_CAPS` key becomes an env var for the child process only; `env_password` names the var
that receives line 1. Values of the form `keyvault://<vault>/<secret>` are fetched live with
`az keyvault secret show`, so for secrets that must stay in Key Vault you store a pointer, not a copy.

```bash
cred run azure/uat/sub-analytics/sp-dbx-deployer/client-secret -- terraform plan
cred run onprem/prod/pg-dwh01/svc_etl -- psql
```

## SSH keys and other files

```bash
cred ssh-import ~/.ssh/id_ed25519_work ssh/work/id_ed25519   # stores key + .pub
cred ssh-load ssh/work/id_ed25519 8h                        # into ssh-agent, never written to disk
cred file-get ssh/work/id_ed25519 ~/.ssh/id_ed25519_work     # restore on a new Mac (mode 600)
cred file-put ~/.kube/config-aks-prod k8s/prod/aks-01/kubeconfig
```

File secrets can't be copied to the clipboard and are hidden in the picker preview. The source file
is left in place: delete it (`rm -P`) once you rely on `ssh-load`.

## Import existing lists

CSV with a header row; `path` and `password` are required, every other column becomes metadata:

```csv
path,password,username,aliases,expires,url
azure/dev/sub-x/sa-foo/access-key,<REDACTED>,safoo,"foo lake",2027-01-01,
```

```bash
cred import secrets.csv && rm -P secrets.csv
```

## Recovery key (do this on day one)

Your age identity (`~/.config/gopass/age/identities`) is protected by your passphrase. Lose the
laptop or forget the passphrase and the store is unreadable. Add a second, offline recipient:

```bash
age-keygen -o /Volumes/<USB>/cred-recovery.txt
cred recovery-add "$(age-keygen -y /Volumes/<USB>/cred-recovery.txt)"
cred recovery-check /Volumes/<USB>/cred-recovery.txt   # must report "fails on 0"
```

Also copy `~/.config/gopass/age/identities` to the USB. Print the recovery key on paper as a
second copy. **Never** put either file in iCloud/OneDrive next to the store.

The recovery key needs nothing but the `age` binary:
`age -d -i cred-recovery.txt <store>/azure/.../client-secret.age`.

## New Mac

```bash
brew install gopass fzf age
mkdir -p ~/.config/gopass/age
cp /Volumes/<USB>/identities ~/.config/gopass/age/identities
git clone <this repo> ~/work/cred-manager && ~/work/cred-manager/install.sh   # clones the store
```

## Switch iCloud → OneDrive

```bash
cred remote "$HOME/Library/CloudStorage/OneDrive-<Corp>/cred-store.git"
```

Creates the bare repo if needed, repoints `origin`, pushes full history. Run the same command on
every other Mac. The old iCloud copy can be deleted afterwards.

## Hardening checklist

- [ ] Recovery key created, `recovery-check` passes, USB + paper stored separately.
- [ ] Finder → right-click `cred-store.git` → **Keep Downloaded** (stops iCloud evicting files).
- [ ] Clipboard manager (Raycast, Maccy, Paste…) set to ignore concealed items / the terminal, or
      copied secrets end up in its history despite the 45 s clear.
- [ ] Strong passphrase on the age identity. `age.agent-enabled` caches it per session; `cred lock`
      when stepping away.
- [ ] `expires:` on every rotating secret; check `cred expiring` weekly.
- [ ] **Check your company's policy.** Prod service principals and shared service accounts often
      must live in Key Vault / CyberArk. Store `keyvault://` pointers for those. OneDrive for
      Business is usually a better home for work data than personal iCloud.

## Security model

| Threat | Mitigation |
|---|---|
| Cloud provider / stolen sync folder | Only age ciphertext + path names leave the Mac |
| Shoulder surfing, terminal scrollback, shell history | Values are never printed; `show.safecontent=true` |
| Clipboard lingering | Cleared after 45 s; `cred lock` clears immediately |
| Secrets in env files / `.bashrc` | `cred run` scopes env vars to one process |
| Laptop loss / forgotten passphrase | Offline age recovery recipient |
| Bad edit / accidental delete | Git history: `gopass history <path>`, `gopass show -r <rev> <path>` |
| Two Macs editing at once | `cred sync` rebases; index conflicts auto-resolve, real ones abort for review |
