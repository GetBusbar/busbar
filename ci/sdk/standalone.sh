#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# CI job `sdk-standalone` (SDK-CRATE-DESIGN §2, §10): busbar-plugin-sdk and busbar-ffi, the one unsafe crate it
# depends on, build and test alone. The two crate directories are copied side by side out of the engine tree into a
# fresh directory, with no workspace, no git, no lock and no other engine source around them, then built and tested
# on each feature set a consumer can choose. If this passes, moving the pair to its own repository or a registry is
# a manifest change only. CI runs it; it is never run on a laptop.
#
# Usage: ci/sdk/standalone.sh [engine root]   (default: the repository holding this script)
set -euo pipefail

root=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
for crate in busbar-ffi busbar-plugin-sdk; do
  test -f "$root/crates/$crate/Cargo.toml" || { echo "sdk-standalone: no crates/$crate/Cargo.toml" >&2; exit 1; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/sdk-standalone.XXXXXX")
trap 'rm -rf "$work"' EXIT
for crate in busbar-ffi busbar-plugin-sdk; do
  cp -R "$root/crates/$crate" "$work/$crate"
  # A build output the checkout may hold is not part of the crate.
  rm -rf "$work/$crate/target"
done

# Alone means alone: nothing above the copies is a manifest, and they are no git work tree.
for dir in "$work" "$(dirname "$work")"; do
  if [ -e "$dir/Cargo.toml" ]; then
    echo "sdk-standalone: $dir/Cargo.toml would be a workspace around the copies" >&2
    exit 1
  fi
done
if git -C "$work" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "sdk-standalone: the copies are inside a git work tree" >&2
  exit 1
fi
# busbar-ffi names no engine crate, no path and no workspace row; the sdk names busbar-ffi beside it and nothing
# else of the engine (unsafe.yaml's rule too).
reach='^[[:space:]]*busbar-[a-z0-9-]+[[:space:]]*=|path[[:space:]]*=[[:space:]]*"\.\.|workspace[[:space:]]*=[[:space:]]*true'
if grep -nE "$reach" "$work/busbar-ffi/Cargo.toml"; then
  echo "sdk-standalone: busbar-ffi/Cargo.toml reaches outside the crate" >&2
  exit 1
fi
if grep -nE "$reach" "$work/busbar-plugin-sdk/Cargo.toml" \
  | grep -vE '^[0-9]+:busbar-ffi = \{ path = "\.\./busbar-ffi", version = "=[^"]+" \}$'; then
  echo "sdk-standalone: busbar-plugin-sdk/Cargo.toml reaches outside the pair" >&2
  exit 1
fi

# A dependency the engine forks (sonic-rs under `json`, hyper and its http/h2 under `memio`) resolves to the fork only
# through the consuming root's `[patch.crates-io]` (busbar-plugin-sdk/Cargo.toml says so): the copied sdk is that
# root here, so it carries the engine root's patch rows, exactly as a consuming workspace does. Rows it does not
# use are cargo's "unused patch" notice, nothing more. A path row (a vendored third_party crate) is the engine's
# tree, never the pair's, and none of it is the sdk's: only the git rows are carried.
patches=$(awk '/^\[patch\.crates-io\]/{on=1; print; next} /^\[/{on=0} on && /git *=/' "$root/Cargo.toml")
if [ -z "$patches" ]; then
  echo "sdk-standalone: the engine root has no [patch.crates-io] to consume" >&2
  exit 1
fi
printf '\n%s\n' "$patches" >> "$work/busbar-plugin-sdk/Cargo.toml"

# The engine's pinned toolchain, as the environment a consumer would set (no toolchain file is copied).
channel=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$root/rust-toolchain.toml")
if [ -n "$channel" ]; then
  export RUSTUP_TOOLCHAIN="$channel"
fi
export CARGO_TARGET_DIR="$work/target"
for crate in busbar-ffi busbar-plugin-sdk; do
  cd "$work/$crate"
  cargo generate-lockfile
  cargo build --lib
  cargo test --no-default-features
  cargo test --features host
  cargo test --all-features
  cargo clippy --all-targets --all-features -- -D warnings
done
echo "sdk-standalone: busbar-ffi and busbar-plugin-sdk build and test alone"
