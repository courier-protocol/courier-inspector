#!/bin/bash
# Checks that the key log writer is only in builds that ask for it.
#
# 1. No default feature set of this repository and no core program has the feature `keylog`.
# 2. A release build with the feature fails, also if the environment switches the debug
#    assertions on.
# 3. The programs without the feature contain no code of the key log writer. The same search
#    finds each name in a build with the feature, so a renamed function does not pass unnoticed.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }

# A program name on macOS and Linux. `nm` lists the functions, `strings` the texts.
content() { nm "$1"; strings -a "$1"; }
functions=(KeyLogWriter context_set with_key_log key_log_warning)
texts=("writes SECRET KEYS to" "Courier key log, version 1. SECRET" "wrote the keys of context set")

echo "1. features"
# One line per crate with its resolved features. `--edges features` is not used: it does not
# show a feature that the command line switches on.
features() { cargo tree --quiet --edges normal --prefix none --format '{p} [{f}]' "$@"; }
has_keylog='\[(.*,)?keylog(,.*)?\]'
none() {
    ! grep -qE "$has_keylog" <<<"$2" || fail "$1 has the feature keylog"
}
for c in courier-capture courier-record courier-decode courier-inspect; do
    none "$c" "$(features --package "$c")"
done
none "courier-record with live" "$(features --package courier-record --features live)"
none "a core program" "$(cd ../courier && features --package courier-demo)"
found=$(features --package courier-record --features keylog | grep -E "$has_keylog" |
    cut -d ' ' -f 1 | sort -u | tr '\n' ' ')
[ "$found" = "courier-capture courier-record courier-server " ] ||
    fail "with the feature, the search finds: $found"

echo "2. release build with the feature"
for assertions in false true; do
    if out=$(CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=$assertions \
        cargo build --release --package courier-record --features keylog 2>&1); then
        fail "the release build with the feature succeeded, debug assertions $assertions"
    fi
    grep -q 'the feature `keylog` is for test builds' <<<"$out" || fail "another error: $out"
done

echo "3. content of the programs"
target=$(cargo metadata --no-deps --format-version 1 | sed 's/.*"target_directory":"\([^"]*\)".*/\1/')
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cargo build --quiet --package courier-record --features live,keylog
content "$target/debug/courier-record" >"$tmp/with"
for w in "${functions[@]}" "${texts[@]}"; do
    grep -qF "$w" "$tmp/with" || fail "\"$w\" is not in the build with the feature"
done
without() {
    content "$1" >"$tmp/without"
    grep -qF "$2" "$tmp/without" || fail "the search does not work for $1"
    for w in "${functions[@]}" "${texts[@]}"; do
        ! grep -qF "$w" "$tmp/without" || fail "\"$w\" is in $1"
    done
    echo "   clean: ${1##*/target/}"
}
cargo build --quiet --package courier-record --features live
without "$target/debug/courier-record" ServerTap
cargo build --quiet --release --package courier-record --features live
without "$target/release/courier-record" "courier-record: records a Courier gateway"
(cd ../courier && cargo build --quiet --package courier-demo --bin courier-server)
core=$(cd ../courier && cargo metadata --no-deps --format-version 1 |
    sed 's/.*"target_directory":"\([^"]*\)".*/\1/')
without "$core/debug/courier-server" handle_sync
echo "pass"
