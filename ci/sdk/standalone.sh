#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# CI job `sdk-standalone` (SDK-CRATE-DESIGN §2): busbar-plugin-sdk builds and tests alone. The crate directory is
# copied out of the engine tree into a fresh directory, with no workspace, no git, no lock and no other engine
# source around it, then built and tested on each feature set a consumer can choose. If this passes, moving the
# sdk to its own repository or a registry is a manifest change only. CI runs it; it is never run on a laptop.
#
# Usage: ci/sdk/standalone.sh [engine root]   (default: the repository holding this script)
set -euo pipefail

root=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
sdk="$root/crates/busbar-plugin-sdk"
test -f "$sdk/Cargo.toml" || { echo "sdk-standalone: no $sdk/Cargo.toml" >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/sdk-standalone.XXXXXX")
trap 'rm -rf "$work"' EXIT
cp -R "$sdk" "$work/busbar-plugin-sdk"
# A build output the checkout may hold is not part of the crate.
rm -rf "$work/busbar-plugin-sdk/target"
cd "$work/busbar-plugin-sdk"

# Alone means alone: nothing above the copy is a manifest, and the copy is no git work tree.
for dir in "$work" "$(dirname "$work")"; do
  if [ -e "$dir/Cargo.toml" ]; then
    echo "sdk-standalone: $dir/Cargo.toml would be a workspace around the copy" >&2
    exit 1
  fi
done
if git -C . rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "sdk-standalone: the copy is inside a git work tree" >&2
  exit 1
fi
# The manifest names no engine crate, no path outside the copy and no workspace row (unsafe.yaml's rule too).
if grep -nE '^[[:space:]]*busbar-[a-z0-9-]+[[:space:]]*=|path[[:space:]]*=[[:space:]]*"\.\.|workspace[[:space:]]*=[[:space:]]*true' Cargo.toml; then
  echo "sdk-standalone: Cargo.toml reaches outside the crate" >&2
  exit 1
fi

# The engine's pinned toolchain, as the environment a consumer would set (no toolchain file is copied).
channel=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$root/rust-toolchain.toml")
if [ -n "$channel" ]; then
  export RUSTUP_TOOLCHAIN="$channel"
fi
export CARGO_TARGET_DIR="$work/target"
cargo generate-lockfile
cargo build --lib
cargo test --no-default-features
cargo test --features host
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
echo "sdk-standalone: busbar-plugin-sdk builds and tests alone"
