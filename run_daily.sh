#!/bin/sh
# Daily runner for cron or launchd. Commits first, then scans the whole mirror again,
# and pushes only when that scan is clean. Prints file names and pattern names, never values.
#
#   BACKUP_CONFIG=~/.config/scrubbed-backup/config.json ./run_daily.sh
#
# Exit codes: 0 ok, 1 stopped before commit, 2 setup problem, 3 leftovers (not pushed), 4 push failed.
cd "$(dirname "$0")" || exit 2
CONFIG="${BACKUP_CONFIG:-$HOME/.config/scrubbed-backup/config.json}"
PYTHON="${PYTHON:-python3}"
[ -f "$CONFIG" ] || { echo "No config at $CONFIG (copy config.example.json)."; exit 2; }

echo "== $(date '+%Y-%m-%d %H:%M') backup"
"$PYTHON" backup.py --config "$CONFIG" --no-push || exit $?
"$PYTHON" backup.py --config "$CONFIG" --push-only
