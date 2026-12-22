#!/bin/bash
# run-part.sh SCRIPT ROOT TIME: runs the bootstrap for at most TIME, and says in $GITHUB_OUTPUT whether it is done.

set -uo pipefail
while sleep 300; do
  echo "[$(date -u +%T)] $(free -m | awk '/Mem/ { m = $7 } /Swap/ { print "free " m " MB, swap used " $3 " MB" }'), disk free $(df -h --output=avail / | tail -1)"
done &
watch=$!
timeout --kill-after=60 "$3" bash "$1" "$2"
status=$?
kill $watch
case $status in
  0) echo "done=true" >> "$GITHUB_OUTPUT" ;;
  124 | 137) echo "done=false" >> "$GITHUB_OUTPUT"; echo "Out of time, so the next part goes on from here." ;;
  *) exit $status ;;
esac
