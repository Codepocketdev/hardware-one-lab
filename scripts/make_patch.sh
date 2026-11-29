#!/bin/bash
# Rebuild 04-cashu.patch so that patches 01-04 reproduce the tested firmware source.
# Reads the working tree; writes ~/04-cashu.patch.new; does not touch the repo or the patches folder.
set -uo pipefail
SRC="${SRC:-$HOME/trezor-firmware}"
PATCHES="${PATCHES:-$HOME/hardware-one-lab/patches}"
OUT="${OUT:-$HOME/04-cashu.patch.new}"
FILES="legacy/firmware/fsm_msg_common.h legacy/firmware/layout2.c legacy/firmware/trezor.c"
BASE=/tmp/tz-base
CHECK=/tmp/tz-check
GIT="git -c user.name=lab -c user.email=lab@localhost"

cd "$SRC" || exit 1
git worktree remove --force $BASE 2>/dev/null; git worktree remove --force $CHECK 2>/dev/null
rm -rf $BASE $CHECK; git worktree prune
git worktree add --detach $BASE HEAD >/dev/null || exit 1

cd $BASE
for p in 01-clock 02-nostr-signer 03-mode-toggle; do
  if git apply --check "$PATCHES/$p.patch" 2>/dev/null && git apply "$PATCHES/$p.patch"; then
    echo "applied $p to clean upstream"
  else
    echo "STOP: $p does not apply to clean upstream; the patches folder is out of date"; exit 1
  fi
done
git add -A && $GIT commit -q -m baseline-01-03
for f in $FILES; do cp "$SRC/$f" "$f"; done
git diff > "$OUT"
echo; echo "== new 04 patch: $OUT"; git diff --stat | cat
echo; echo "== old 04 patch for comparison"; git apply --stat "$PATCHES/04-cashu.patch" | cat

cd "$SRC"
git worktree add --detach $CHECK HEAD >/dev/null || exit 1
cd $CHECK
ok=1
for p in "$PATCHES/01-clock.patch" "$PATCHES/02-nostr-signer.patch" "$PATCHES/03-mode-toggle.patch" "$OUT"; do
  if git apply --check "$p" 2>/dev/null && git apply "$p"; then :; else echo "VERIFY FAILED applying $p"; ok=0; break; fi
done
if [ $ok = 1 ]; then
  for f in $FILES; do
    if cmp -s "$f" "$SRC/$f"; then echo "same as tested tree: $f"; else echo "DIFFERENT: $f"; ok=0; fi
  done
fi
cd "$SRC"; git worktree remove --force $BASE; git worktree remove --force $CHECK; git worktree prune
[ $ok = 1 ] && echo "VERIFIED: 01-03 plus the new 04 reproduce your tested source" || echo "NOT VERIFIED"
