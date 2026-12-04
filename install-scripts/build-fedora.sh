#!/usr/bin/env bash
# Requires Rust, a C++ compiler and Qt 6 development tools (qt6-qtbase-devel on Fedora).
# Run build/sigil with sq 1.5 or later installed, or set PGP_TOOL_BUILD_SQ to bundle it.
set -euo pipefail

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$project"

if [[ -n ${PGP_TOOL_BUILD_SQ:-} ]]; then
    "$PGP_TOOL_BUILD_SQ" --cli-version 1.5.0 version
fi

cargo build --release --locked --target-dir "$project/target"

output="$project/build"
mkdir -p -- "$output"
staged_app=$(mktemp "$output/.sigil.XXXXXX")
staged_sq=''
cleanup(){
    if [[ -n $staged_app ]]; then
        rm -f -- "$staged_app"
    fi
    if [[ -n $staged_sq ]]; then
        rm -f -- "$staged_sq"
    fi
}
trap cleanup EXIT

install -m 0755 -- "$project/target/release/sigil" "$staged_app"
if [[ -n ${PGP_TOOL_BUILD_SQ:-} ]]; then
    staged_sq=$(mktemp "$output/.sq.XXXXXX")
    install -m 0755 -- "$PGP_TOOL_BUILD_SQ" "$staged_sq"
    mv -fT -- "$staged_sq" "$output/sq"
    staged_sq=''
fi
mv -fT -- "$staged_app" "$output/sigil"
staged_app=''
printf 'Fedora build ready at %s\n' "$output/sigil"
