#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# Self-test of the size ratchet's compare step (no binary, no objdump): a table equal to its baseline is
# green; a table whose crate grew past tolerance and that holds a new 300 KB family is reported and exits 1.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
st="$here/size-table.pl"
fx="$here/fixtures"
perl "$st" compare "$fx/base.tsv" "$fx/base.tsv" > /dev/null || { echo "size selftest: an unchanged table must pass"; exit 1; }
rc=0; out=$(perl "$st" compare "$fx/base.tsv" "$fx/grown.tsv") || rc=$?
[ "$rc" = 1 ] || { echo "size selftest: a grown table must exit 1, exited $rc"; exit 1; }
for want in 'GREW	crate	bb:busbar-kernel' 'GREW	total	text' 'NEW	family	crates/busbar/src/b.rs::g'; do
  printf '%s\n' "$out" | grep -qF "$want" || { echo "size selftest: the report lacks: $want"; printf '%s\n' "$out"; exit 1; }
done
echo "size selftest: ok"
