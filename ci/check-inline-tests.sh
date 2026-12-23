#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# Down-only ratchet enforcing that all new Rust unit tests live in dedicated
# side test files (*_tests.rs, *_test.rs, tests.rs, test_*.rs, or */tests/*),
# never inline inside production .rs files under crates/.
#
# Usage: sh ci/check-inline-tests.sh [repo-root]

set -eu

if [ "${1:-}" != "" ]; then
    ROOT="$1"
else
    SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
fi

BASELINE="$ROOT/ci/inline-tests.tsv"
if [ ! -f "$BASELINE" ]; then
    printf 'inline-tests: missing baseline %s\n' "$BASELINE" >&2
    exit 1
fi

ACTUAL_TMP=$(mktemp)
BASE_TMP=$(mktemp)
trap 'rm -f "$ACTUAL_TMP" "$BASE_TMP"' EXIT INT TERM

# Down-only baseline monotonicity against merge base (when reachable in git).
BASE_REF="${INLINE_TESTS_BASE_REF:-${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}}"
if [ -n "$BASE_REF" ] && git -C "$ROOT" cat-file -e "$BASE_REF:ci/inline-tests.tsv" 2>/dev/null; then
    git -C "$ROOT" show "$BASE_REF:ci/inline-tests.tsv" > "$BASE_TMP"
    awk -F '\t' '
        NR == FNR {
            if ($0 ~ /^[[:space:]]*$/ || $0 ~ /^#/) next
            old[$1] = $2 + 0
            next
        }
        {
            if ($0 ~ /^[[:space:]]*$/ || $0 ~ /^#/) next
            if (!($1 in old)) {
                printf "inline-tests: baseline added new row for %s (%d); ratchet is down-only\n", $1, $2 + 0 > "/dev/stderr"
                err = 1
            } else if (($2 + 0) > old[$1]) {
                printf "inline-tests: baseline raised %s from %d to %d; ratchet is down-only\n", $1, old[$1], $2 + 0 > "/dev/stderr"
                err = 1
            }
        }
        END { exit err ? 1 : 0 }
    ' "$BASE_TMP" "$BASELINE"
fi

(
    cd "$ROOT"
    if [ -d crates ]; then
        find crates -type f -name '*.rs' \
            ! -path '*/tests/*' \
            ! -path '*/benches/*' \
            ! -path '*/examples/*' \
            ! -path '*/target/*' \
            ! -name 'tests.rs' \
            ! -name '*_tests.rs' \
            ! -name '*_test.rs' \
            ! -name 'test_*.rs' \
            | LC_ALL=C sort \
            | while IFS= read -r f; do
                n=$(awk '
                    /^[[:space:]]*#\[[[:space:]]*(tokio::)?test([[:space:]]*\([^)]*\))?[[:space:]]*\]/ { c++ }
                    /^[[:space:]]*#\[[[:space:]]*cfg_attr[[:space:]]*\([^)]*,[[:space:]]*(tokio::)?test([[:space:]]*\([^)]*\))?[[:space:]]*\)[[:space:]]*\]/ { c++ }
                    END { print c + 0 }
                ' "$f")
                if [ "$n" -gt 0 ]; then
                    printf '%s\t%s\n' "$f" "$n"
                fi
            done
    fi
) > "$ACTUAL_TMP"

awk -F '\t' '
    NR == FNR {
        if ($0 ~ /^[[:space:]]*$/ || $0 ~ /^#/) next
        if (NF != 2 || $2 !~ /^[0-9]+$/ || ($2 + 0) <= 0) {
            printf "inline-tests: malformed baseline row at line %d: %s\n", FNR, $0 > "/dev/stderr"
            err = 1
            next
        }
        if ($1 in base) {
            printf "inline-tests: duplicate baseline row for %s\n", $1 > "/dev/stderr"
            err = 1
            next
        }
        base[$1] = $2 + 0
        next
    }
    {
        actual[$1] = $2 + 0
        if (!($1 in base)) {
            printf "inline-tests: %s has %d inline test(s) (put new tests in a side *_tests.rs file)\n", $1, $2 + 0 > "/dev/stderr"
            err = 1
        } else if (($2 + 0) > base[$1]) {
            printf "inline-tests: %s grew from %d to %d inline tests (put new tests in a side *_tests.rs file)\n", $1, base[$1], $2 + 0 > "/dev/stderr"
            err = 1
        } else if (($2 + 0) < base[$1]) {
            printf "inline-tests: %s shrank from %d to %d inline tests (ratchet ci/inline-tests.tsv down to %d)\n", $1, base[$1], $2 + 0, $2 + 0 > "/dev/stderr"
            err = 1
        }
    }
    END {
        for (p in base) {
            if (!(p in actual)) {
                printf "inline-tests: stale baseline row for %s (was %d, now 0; remove it from ci/inline-tests.tsv)\n", p, base[p] > "/dev/stderr"
                err = 1
            }
        }
        exit err ? 1 : 0
    }
' "$BASELINE" "$ACTUAL_TMP"
