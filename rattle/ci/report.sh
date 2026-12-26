#!/bin/bash
# report.sh FILE TITLE: puts a log's end where it can be read without signing in to GitHub, as notes on the run.
# GitHub keeps ten of each kind for a step, of about 4 KB each.
log=$(sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g' "$1" | grep -vE '^(Loading|Analyzing|\[[0-9,]+ / |INFO|Computing|Starting local)' | grep -vE '^ *(ranges(-[a-z0-9-]+)?|target|target-width|wide_words|this-call) : ' | tail -c "${3:-90000}")
part=0
while [ -n "$log" ] && [ $part -lt 30 ]; do
  kind=(error warning notice)
  piece=${log:0:3000}
  log=${log:3000}
  piece=${piece//'%'/%25} piece=${piece//$'\r'/} piece=${piece//$'\n'/%0A}
  echo "::${kind[part / 10]} title=$2 $(printf %02d $part)::$piece"
  part=$((part + 1))
done
