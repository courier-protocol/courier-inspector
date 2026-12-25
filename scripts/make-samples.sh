#!/bin/bash
# Writes the sample recordings from the simulator. The same source gives the same files.
#
# scripts/make-samples.sh           replaces samples/sim, samples/sim-no-keylog and
#                                   samples/damaged
# scripts/make-samples.sh --check   writes to a temporary directory and compares
#
# The key logs hold keys that the simulator derives from a public seed. They protect nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

check=false
case "${1:-}" in
    "") ;;
    --check) check=true ;;
    *) echo "usage: scripts/make-samples.sh [--check]" >&2; exit 2 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
record() { cargo run --quiet --package courier-record "$@"; }

for s in first-contact offline-gateway downlink no-consent lossy-link two-gateways key-update; do
    # The warning about the key log goes to the standard error stream.
    record --features keylog -- sim "$s" --out "$tmp/sim/$s" --keylog 2>"$tmp/err" ||
        { cat "$tmp/err" >&2; exit 1; }
done
# A build without the feature `keylog`.
record -- sim first-contact --out "$tmp/sim-no-keylog/first-contact"

# A file whose writer was stopped in the middle of a record, and a file with a damaged line.
whole=$tmp/sim/first-contact/gw-0.courier.jsonl
mkdir "$tmp/damaged"
awk 'NR < 21 { print; next } { printf "%s", substr($0, 1, 40); exit }' "$whole" \
    >"$tmp/damaged/cut-end.courier.jsonl"
awk 'NR == 12 { print substr($0, 1, 30); next } { print }' "$whole" \
    >"$tmp/damaged/bad-line.courier.jsonl"
rm -f "$tmp/err"
# git does not store the mode 0600.
find "$tmp" -type f -exec chmod 644 {} +

if $check; then
    for d in sim sim-no-keylog damaged; do diff -r "$tmp/$d" "samples/$d"; done
    echo "the samples are up to date"
else
    for d in sim sim-no-keylog damaged; do
        rm -rf "samples/$d"
        cp -R "$tmp/$d" "samples/$d"
    done
fi
