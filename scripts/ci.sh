#!/bin/bash
# The checks of this repository. The workflow ci.yml calls the same script, one step per job.
#
#   scripts/ci.sh [step...]        default: all steps
#
#   refs      the reference to the core is a released version
#   lint      format and clippy
#   test      all tests, with and without the features keylog and live
#   samples   the simulator writes the same sample recordings again
#   keylog    the writer of the key log is only in test builds
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -gt 0 ] || set -- refs lint test samples keylog
for step in "$@"; do
    echo "--- $step"
    case $step in
    refs) scripts/check-refs.sh ;;
    lint)
        cargo fmt --all -- --check
        cargo clippy --locked --workspace --all-targets -- -D warnings
        cargo clippy --locked -p courier-record --all-targets --features keylog,live -- -D warnings
        ;;
    test)
        cargo test --locked --workspace
        cargo test --locked --workspace --features courier-record/keylog,courier-record/live
        ;;
    samples) scripts/make-samples.sh --check ;;
    keylog) scripts/check-keylog.sh ;;
    *)
        echo "unknown step $step" >&2
        exit 2
        ;;
    esac
done
echo "PASS $*"
