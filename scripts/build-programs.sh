#!/bin/sh
# Builds the programs of a release: courier-inspect, and courier-record with the features sim and
# live. A release build with the feature keylog fails, see check-keylog.sh.
#
#   scripts/build-programs.sh <output directory> [rust target...]
#
# Default: the target of this computer. With more than one target (macOS) the result is one
# universal program.
set -eu
cd "$(dirname "$0")/.."
out=${1:?output directory}
shift
[ $# -gt 0 ] || set -- "$(rustc -vV | sed -n 's/^host: //p')"
mkdir -p "$out"
for t in "$@"; do
    cargo build --release --locked --target "$t" -p courier-inspect
    cargo build --release --locked --target "$t" -p courier-record --features live
done
dir=${CARGO_TARGET_DIR:-target}
for p in courier-inspect courier-record; do
    if [ $# -eq 1 ]; then
        cp "$dir/$1/release/$p" "$out/$p"
    else
        files=
        for t in "$@"; do files="$files $dir/$t/release/$p"; done
        # shellcheck disable=SC2086
        lipo -create $files -output "$out/$p"
    fi
done
ls -l "$out"
