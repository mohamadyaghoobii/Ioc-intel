#!/usr/bin/env bash
set -euo pipefail

BASE=/opt/threatintel/unified-ioc
OUT=/var/www/threatintel/unified-ioc/feeds
LOG=/var/log/unified-ioc/update.log

mkdir -p "$OUT"

date -u +"%Y-%m-%dT%H:%M:%SZ START" >> "$LOG"

if [ -d "$BASE/repo/.git" ]; then
  cd "$BASE/repo"
  git pull --rebase >> "$LOG" 2>&1 || true
else
  mkdir -p "$BASE/repo"
fi

python3 "$BASE/app/build_feeds.py" --out "$OUT" >> "$LOG" 2>&1

cd "$BASE/repo"
rsync -a --delete "$OUT"/ "$BASE/repo/feeds/" >> "$LOG" 2>&1
git add -A >> "$LOG" 2>&1
git commit -m "auto: update feeds $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$LOG" 2>&1 || true
git push >> "$LOG" 2>&1 || true

date -u +"%Y-%m-%dT%H:%M:%SZ DONE" >> "$LOG"
