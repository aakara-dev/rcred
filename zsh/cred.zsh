#!/usr/bin/env bash
# -*- coding: utf-8 -*-
# =============================================================================
# @File           :   cred.zsh
# @Date           :   Sep 23, 2026 02:06:35
# @Author         :   Aakara
# @MailTo         :   aakara.dev@gmail.com
# @Project        :   zsh
# =============================================================================

# cred zsh integration: completion + Ctrl-X Ctrl-P picker widget.
# Source from ~/.zshrc:  source /path/to/cred-manager/zsh/cred.zsh

_cred() {
  local -a subcmds
  subcmds=(
    'get:copy password or field' 'ls:list matching paths' 'add:create from template'
    'edit:edit a secret' 'mv:move a secret' 'rm:delete a secret' 'run:run with env vars'
    'expiring:secrets due for rotation' 'audit:audit store' 'reindex:rebuild index'
    'sync:git pull/push' 'remote:show or switch remote' 'recovery-add:add recovery key'
    'lock:clear clipboard, lock agent' 'import:import csv' 'help:usage'
    'file-put:store a file' 'file-get:restore a file' 'ssh-import:store ssh key'
    'ssh-load:load ssh key into agent' 'recovery-check:verify recovery key'
  )
  if (( CURRENT == 2 )); then
    _describe 'command' subcmds
    return
  fi
  case "${words[2]}" in
    get|edit|mv|rm|run|file-get|ssh-load)
      (( CURRENT == 3 )) && compadd -- ${(f)"$(gopass ls --flat 2>/dev/null)"}
      ;;
    add)
      (( CURRENT == 3 )) && compadd -- sp storage db pat web svc
      ;;
    import|remote|file-put|ssh-import|recovery-check)
      _files
      ;;
  esac
}
compdef _cred cred

_cred_widget() {
  cred </dev/tty
  zle reset-prompt
}
zle -N _cred_widget
bindkey '^X^P' _cred_widget

