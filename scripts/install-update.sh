#!/usr/bin/env bash
# Installs a CSR update that the runner staged in <update dir> (run as root by csr-update@<network>.service).
#
# The staged files belong to the unprivileged csr user, so they are untrusted: they are read as that
# user into a root-only work directory, and the INSTALLED binary (/usr/local/bin/csr, trusted) checks
# the copies (`csr update verify`: release signature, SHA-256, newer version) before they are
# installed. The previous binary is kept as /usr/local/bin/csr.prev for a rollback.
# No network access. Messages go to stdout/stderr, i.e. the journal (journalctl -u 'csr-update@*').
set -euo pipefail

# Every file operation inside the update directory runs as this fixed account, never as an account taken from
# the directory: the csr account can change what a path there points to, so root does not act on those paths.
CSR_USER=csr
BIN=/usr/local/bin/csr
PREV=/usr/local/bin/csr.prev
WORK_BASE=/run
FILES=(csr.new SHA256SUMS SHA256SUMS.sig ready.json)
# Upper limits of the staged files (the runner downloads at most 64 MiB for the binary).
MAX_BIN=$((64 * 1024 * 1024))
MAX_SMALL=$((64 * 1024))
DIR=""
WORK=""

log() { echo "csr-update: $*" >&2; }
as_csr() { runuser -u "$CSR_USER" -- "$@"; }

reject() {
  log "update rejected: $*"
  as_csr mkdir -p "$DIR/rejected"
  for f in "${FILES[@]}"; do
    as_csr mv -f "$DIR/$f" "$DIR/rejected/$f" 2>/dev/null || true
  done
  log "staged files moved to $DIR/rejected/"
  exit 1
}

copy_staged() { # copy_staged NAME: reads $DIR/NAME as csr into the work directory, within its size limit
  local max=$MAX_SMALL size
  [ "$1" = csr.new ] && max=$MAX_BIN
  as_csr head -c "$((max + 1))" -- "$DIR/$1" > "$WORK/$1" || reject "cannot read $1"
  size="$(stat -c %s -- "$WORK/$1")"
  [ "$size" -le "$max" ] || reject "$1 is larger than $max bytes"
}

main() {
  DIR="${1:?usage: install-update.sh <update dir>}"
  [ -d "$DIR" ] && [ ! -L "$DIR" ] || { log "$DIR is not a directory"; exit 1; }
  [ "$(stat -c %U -- "$DIR")" = "$CSR_USER" ] || { log "$DIR is not owned by $CSR_USER; nothing done"; exit 1; }

  [ -e "$DIR/ready.json" ] || { log "nothing staged in $DIR"; exit 0; }

  WORK="$(mktemp -d "$WORK_BASE/csr-update.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
  for f in "${FILES[@]}"; do
    copy_staged "$f"
  done

  if ! OUT="$("$BIN" update verify --dir "$WORK" --json 2>&1)"; then
    reject "verification by the installed binary failed: $OUT"
  fi
  log "verified: $OUT"

  cp -p "$BIN" "$PREV"
  install -m 0755 -o root -g root "$WORK/csr.new" "$BIN.installing"
  mv -f "$BIN.installing" "$BIN"
  for f in "${FILES[@]}"; do
    as_csr rm -f "$DIR/$f"
  done

  if NEW="$(as_csr "$BIN" --version 2>&1)"; then
    log "installed $NEW (previous binary kept as $PREV)"
  else
    log "the new binary does not run ($NEW); restoring $PREV"
    install -m 0755 -o root -g root "$PREV" "$BIN.installing"
    mv -f "$BIN.installing" "$BIN"
  fi
  # One binary serves every instance (csr@testnet, csr@mainnet, or an old single csr.service).
  systemctl try-restart csr.service 'csr@*.service'
  log "csr instances restarted"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
