#!/bin/sh
# Makes the files of a release from the programs of build-programs.sh:
#
#   scripts/package-release.sh <programs> <output directory>
#
#   courier-inspector-<version>-<system>.tar.gz     programs, samples, licences
#   courier-inspector-<version>-source.tar.gz       all files of this commit
#   courier-inspector-<version>-<program>.cdx.json  SBOM (CycloneDX) of one program
#   SHA256SUMS, NOTES.md
#
# <programs> has one directory programs-<system> for each system. Needs cargo-cyclonedx,
# cargo-about and the core beside this repository.
set -eu
cd "$(dirname "$0")/.."
programs=$(cd "${1:?directory with the programs}" && pwd)
mkdir -p "${2:?output directory}"
out=$(cd "$2" && pwd)
version=$(scripts/release.sh version)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cargo about generate --locked --workspace --features courier-record/live about.hbs \
    >"$work/THIRD-PARTY.txt"
parent=$(cd .. && pwd)
for crate in courier-inspect courier-record; do
    features=
    [ $crate = courier-inspect ] || features="--features live"
    # shellcheck disable=SC2086
    cargo cyclonedx --quiet --manifest-path "crates/$crate/Cargo.toml" --format json \
        --spec-version 1.5 --no-build-deps --override-filename release-sbom \
        --target x86_64-unknown-linux-gnu $features
    # Without the directory of the build.
    sed "s|file://$parent|file:///src|g" "crates/$crate/release-sbom.json" \
        >"$out/courier-inspector-$version-$crate.cdx.json"
    find crates -name release-sbom.json -delete
done

for dir in "$programs"/programs-*; do
    name=courier-inspector-$version-${dir##*/programs-}
    mkdir "$work/$name"
    cp "$dir"/* LICENSE "$work/THIRD-PARTY.txt" "$work/$name/"
    cp -R samples "$work/$name/"
    chmod 755 "$work/$name"/courier-*
    cat >"$work/$name/README.txt" <<T
Courier Inspector $version. Alpha software.

First command:
  ./courier-inspect list samples/sim/first-contact/*.courier.jsonl \\
      --keys samples/sim/first-contact/keys.txt

Documentation: https://github.com/courier-protocol/courier-inspector/tree/v$version
Linux: courier-record needs glibc 2.36 or later and libdbus-1.
T
    tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "$out/$name.tar.gz" "$name"
done
git archive --prefix="courier-inspector-$version/" \
    -o "$out/courier-inspector-$version-source.tar.gz" HEAD
(cd "$out" && sha256sum courier-* >SHA256SUMS)
scripts/release.sh notes "v$version" >"$out/NOTES.md"
cat "$out/SHA256SUMS"
