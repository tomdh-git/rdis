#!/bin/bash
# run-part.sh SCRIPT ROOT TIME: runs the bootstrap for at most TIME, and says in $GITHUB_OUTPUT whether it is done.

set -uo pipefail
# The long steps print nothing of their own, so this counts what they have finished.
count() { find "$1" -maxdepth 1 -regextype posix-extended -regex ".*/$2" 2> /dev/null | wc -l; }
progress() {
  local work=$1/rattle/build/stage1/bootstrap.work marks=$1/rattle/build/ci
  echo "[$(date -u +%T)] MIR batches $(count "$work" 'Mir[0-9]+'), surveys $(count "$work" 'Survey[^.]*'), pieces $(count "$work" 'Piece[0-9]+'), stage 2 files $(count "$marks" 'stage2\..*')." \
    "load $(cut -d' ' -f1 /proc/loadavg), $(free -m | awk '/Mem/ { m = $7 } /Swap/ { print "free " m " MB, swap used " $3 " MB" }'), disk free $(df -h --output=avail / | tail -1 | tr -d ' ')"
}
while sleep "${REPORT_EVERY:-300}"; do progress "$2"; done &
watch=$!
timeout --kill-after=60 "$3" bash "$1" "$2"
status=$?
kill $watch
case $status in
  0) echo "done=true" >> "$GITHUB_OUTPUT" ;;
  124 | 137) echo "done=false" >> "$GITHUB_OUTPUT"; echo "Out of time, so the next part goes on from here." ;;
  *) exit $status ;;
esac
