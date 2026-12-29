#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# THE SIZE RATCHET (D11): ratchet.sh <release busbar ELF> [<out dir>]
# Writes <out>/size-table.tsv (ci/size/size-table.pl) and compares it with the committed
# ci/size/baseline-<arch>.tsv: a crate or first-party family that grew past tolerance, or a new
# family over 256 KiB, fails. No baseline for this arch yet: the table is the artifact to commit.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
bin=$1
out=${2:-ci-reports/size}
mkdir -p "$out"
perl "$here/size-table.pl" table "$bin" "$here/../.." > "$out/size-table.tsv"
arch=$(awk -F'\t' '$1 == "arch" { print $2 }' "$out/size-table.tsv")
base="$here/baseline-$arch.tsv"
[ -f "$base" ] || { echo "size ratchet: no $base yet; commit $out/size-table.tsv as it"; exit 0; }
rc=0
perl "$here/size-table.pl" compare "$base" "$out/size-table.tsv" > "$out/size-compare.txt" || rc=$?
cat "$out/size-compare.txt"
exit "$rc"
