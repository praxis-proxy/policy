#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors
#
# Install the pinned Verus release under target/verus-tools, or in the folder
# named by VERUS_TOOLS. Verus needs its own Rust toolchain. That goes in the
# same folder, so the developer's rustup is left alone.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tools="${VERUS_TOOLS:-$root/target/verus-tools}"

# These two, the `vstd` version in verus.lock, and the one in ../dispatch-checker change together.
release="0.2026.12.20.7c69201"
rust="1.100.1"

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)
    platform="arm64-macos"
    sha256="2b4d17369c8e8e19d20455cda8ac057685c0f0735483ea964f99f4c7ba56627c"
    ;;
  Linux-x86_64)
    platform="x86-linux"
    sha256="eadaef1792343e7bb8c220d63411d228d898085f5a66bca79e15754cf443b365"
    ;;
  *)
    echo "error: no pinned Verus checksum for $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

digest() { # file
  if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}

mkdir -p "$tools/rustup"
if [ "$(cat "$tools/verus/.release" 2> /dev/null)" != "$release" ]; then
  zip="$tools/verus.zip"
  curl --fail --silent --show-error --location --output "$zip" \
    "https://github.com/verus-lang/verus/releases/download/release/$release/verus-$release-$platform.zip"
  if [ "$(digest "$zip")" != "$sha256" ]; then
    echo "error: checksum mismatch for $zip" >&2
    exit 1
  fi
  rm -rf "$tools/verus" "$tools/verus-$platform"
  unzip -q "$zip" -d "$tools"
  mv "$tools/verus-$platform" "$tools/verus"
  echo "$release" > "$tools/verus/.release"
  rm "$zip"
fi

RUSTUP_HOME="$tools/rustup" rustup toolchain install "$rust" \
  --profile minimal --component rustc-dev,llvm-tools,rust-src --no-self-update
echo "$rust" > "$tools/rust-version"
