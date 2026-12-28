#!/bin/sh
# Starts the built programs once: a recording of the simulator, then its summary.
#
#   scripts/test-programs.sh <directory with the programs>
set -eu
programs=$(cd "${1:?directory with the programs}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$programs/courier-record" sim downlink --out "$work/rec"
"$programs/courier-inspect" summary "$work"/rec/*.courier.jsonl | tee "$work/summary"
grep -Eq "^problems +0$" "$work/summary"
echo "PASS"
