#!/usr/bin/env bash
# -*- coding: utf-8 -*-
# =============================================================================
# @File           :   install.sh
# @Date           :   Sep 23, 2026 02:06:35
# @Author         :   Aakara
# @MailTo         :   aakara.dev@gmail.com
# @Project        :   cred-manager
# =============================================================================

# Idempotent bootstrap for cred: gopass (age) store, git remote, config, CLI links.
#
# Env overrides:
#   CRED_REMOTE     bare git repo used as origin (default: iCloud Drive)
#   CRED_BIN_DIR    where to link `cred` (default: ~/.local/bin)
#   CRED_CONFIG_DIR where to link templates (default: ~/.config/cred)
#   GOPASS_HOMEDIR  honoured by gopass itself (used for sandbox testing)
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ICLOUD="${HOME}/Library/Mobile Documents/com~apple~CloudDocs"
CRED_REMOTE="${CRED_REMOTE:-${ICLOUD}/cred-store.git}"
CRED_BIN_DIR="${CRED_BIN_DIR:-${HOME}/.local/bin}"
CRED_CONFIG_DIR="${CRED_CONFIG_DIR:-${HOME}/.config/cred}"

log() { printf '==> %s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }

install_deps() {
  local -a missing=()
  local pkg
  for pkg in gopass fzf age git; do
    command -v "${pkg}" >/dev/null 2>&1 || missing+=("${pkg}")
  done
  if ((${#missing[@]})); then
    command -v brew >/dev/null 2>&1 || {
      warn "Homebrew not found; install: ${missing[*]}"
      exit 1
    }
    log "brew install ${missing[*]}"
    brew install "${missing[@]}"
  else
    log "dependencies present"
  fi
}

store_exists() {
  gopass config mounts.path >/dev/null 2>&1 &&
    [[ -d "$(store_dir)/.git" ]]
}

store_dir() {
  local p
  p="$(gopass config mounts.path 2>/dev/null)"
  printf '%s' "${p/#\~/${GOPASS_HOMEDIR:-${HOME}}}"
}

init_store() {
  if store_exists; then
    log "store exists at $(store_dir)"
    return
  fi
  if [[ -d "${CRED_REMOTE}" ]] && git --git-dir="${CRED_REMOTE}" rev-parse --verify -q HEAD >/dev/null; then
    log "remote has data: cloning ${CRED_REMOTE} (new machine)"
    log "your age identity must already be in ~/.config/gopass/age/identities"
    gopass clone --crypto age "${CRED_REMOTE}"
  else
    log "creating new age store (you will be asked for a passphrase)"
    gopass setup --crypto age --storage gitfs
  fi
}

configure() {
  local kv
  for kv in \
    "core.autoclip=false" \
    "core.cliptimeout=45" \
    "core.autosync=true" \
    "core.autopush=true" \
    "core.notifications=true" \
    "show.safecontent=true" \
    "age.agent-enabled=true"; do
    gopass config "${kv%%=*}" "${kv#*=}" >/dev/null
  done
  log "gopass config applied"
}

setup_remote() {
  if [[ ! -d "${CRED_REMOTE}" ]]; then
    mkdir -p "$(dirname "${CRED_REMOTE}")"
    git init --quiet --bare "${CRED_REMOTE}"
    log "created bare remote ${CRED_REMOTE}"
  fi
  local current
  current="$(git -C "$(store_dir)" remote get-url origin 2>/dev/null || true)"
  if [[ -z "${current}" ]]; then
    git -C "$(store_dir)" remote add origin "${CRED_REMOTE}"
    log "origin -> ${CRED_REMOTE}"
  elif [[ "${current}" != "${CRED_REMOTE}" ]]; then
    warn "origin is ${current}; leaving it. Switch with: cred remote '${CRED_REMOTE}'"
    return
  else
    log "origin already ${CRED_REMOTE}"
  fi
  git -C "$(store_dir)" push --quiet -u origin HEAD || warn "initial push failed; run: cred sync"
}

link_cli() {
  mkdir -p "${CRED_BIN_DIR}" "${CRED_CONFIG_DIR}"
  ln -sfn "${REPO}/bin/cred" "${CRED_BIN_DIR}/cred"
  ln -sfn "${REPO}/templates" "${CRED_CONFIG_DIR}/templates"
  log "linked ${CRED_BIN_DIR}/cred and ${CRED_CONFIG_DIR}/templates"
  case ":${PATH}:" in
    *":${CRED_BIN_DIR}:"*) ;;
    *) warn "${CRED_BIN_DIR} is not on PATH" ;;
  esac
}

main() {
  [[ "$(uname -s)" == "Darwin" ]] || warn "tested on macOS only"
  install_deps
  init_store
  configure
  setup_remote
  link_cli
  "${REPO}/bin/cred" reindex
  cat <<EOF

Done. Next steps:
  1. Add to ~/.zshrc:   source "${REPO}/zsh/cred.zsh"
  2. Create an OFFLINE recovery key (store on USB/paper, NOT in iCloud/OneDrive):
       age-keygen -o /Volumes/<USB>/cred-recovery.txt
       cred recovery-add "\$(age-keygen -y /Volumes/<USB>/cred-recovery.txt)"
       cred recovery-check /Volumes/<USB>/cred-recovery.txt
  3. Back up ~/.config/gopass/age/identities to the same USB.
  4. In Finder, right-click ${CRED_REMOTE} -> "Keep Downloaded".
EOF
}

main "$@"
