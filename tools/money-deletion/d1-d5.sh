#!/usr/bin/env bash
# M10 DEL: the MECHANICAL half of the custody-pipeline deletion D1..D5 (MONEY-COLD-PATH-DELETION.md
# section 2, MONEY-COLD-PATH-BUILD.md section 2). PREPARED, NOT RUN. Run by the PM after the SWITCH
# and UNWIRE have landed, one step per commit, in the order UNWIRE -> {D1 || D3} -> D2 -> D5 -> D4.
#
# What it does per step: `git rm` of whole files, removal of the `mod` lines (with their attributes)
# and `use` re-exports that name them, line-pattern removals in ci allow lists, and, where a step
# removes the last emitter of a diagnostic, the catalogue entry flipped to RETIRED (number kept,
# never reused). What it does NOT do: the hunk edits inside kept files (it prints them as MANUAL),
# any build, any commit. Afterwards: `cargo fmt --all`, the MANUAL list, commit, push; CI proves
# "same results minus the deleted tests" (rustc -D warnings names cascade-dead private items).
#
# Usage: tools/money-deletion/d1-d5.sh <engine worktree> <D1|D2|D3|D4|D5>
# Paths and the patterns it removes were checked against origin/dev a6bf788039 (every whole file,
# every `mod`/`use` line, the ci allow line and the three catalogue entries exist there). The MANUAL
# line ranges are the manifest's (origin/dev cd2d046b9d): re-read each at the run.
# Files owned by the deletion doctor's manifest (triage/DEL-SELECTED-SESSION.md) are never removed
# here: a step that would orphan one refuses until that manifest's step 2 has landed.
set -euo pipefail

WT=${1:?usage: d1-d5.sh <engine worktree> <D1..D5>}
STEP=${2:?usage: d1-d5.sh <engine worktree> <D1..D5>}
K=crates/busbar-kernel/src
R=crates/busbar/src/root
MANUAL=()
REMOVED=0

die() { echo "d1-d5: $*" >&2; exit 1; }
manual() { MANUAL+=("$*"); }
have() { [ -e "$WT/$1" ]; }

# Remove one whole file; count its lines.
rm_file() {
    local path=$1
    have "$path" || die "$STEP: $path is not there (already removed, or moved: re-read the manifest)"
    local n
    n=$(wc -l < "$WT/$path" | tr -d ' ')
    REMOVED=$((REMOVED + n))
    printf '  rm %6d  %s\n' "$n" "$path"
    git -C "$WT" rm -q -- "$path"
}

# Remove `mod NAME;` from FILE with the doc comments and attributes directly above it. Exactly one.
drop_mod() {
    local file=$1 name=$2
    have "$file" || die "$STEP: $file is not there"
    MOD="$name" perl -0pi -e '
        my $n = s/(?:^[ \t]*\/\/\/[^\n]*\n)*(?:^[ \t]*#\[[^\n]*\]\n)*^[ \t]*(?:pub(?:\([a-z]+\))? )?mod \Q$ENV{MOD}\E;\n//mg;
        $n == 1 or die "expected one `mod $ENV{MOD};`, found $n\n";
    ' "$WT/$file" || die "$STEP: $file: mod $name"
    printf '  mod      %s: mod %s\n' "$file" "$name"
}

# Remove every `use NAME::..;` re-export from FILE with the comments and attributes directly above.
drop_use() {
    local file=$1 name=$2
    MOD="$name" perl -0pi -e '
        my $n = s/(?:^[ \t]*\/\/[^\n]*\n)*(?:^[ \t]*#\[[^\n]*\]\n)*^[ \t]*(?:pub(?:\([a-z]+\))? )?use \Q$ENV{MOD}\E::[^;]*;\n//mg;
        $n >= 1 or die "expected a `use $ENV{MOD}::..`, found none\n";
    ' "$WT/$file" || die "$STEP: $file: use $name"
    printf '  use      %s: use %s::..\n' "$file" "$name"
}

# Remove the lines of FILE that contain TEXT (a fixed string). At least one.
drop_lines() {
    local file=$1 text=$2
    TEXT="$text" perl -ni -e 'BEGIN{$n=0} if (index($_, $ENV{TEXT}) >= 0) { $n++; next } print; END{ $n >= 1 or die "no line names $ENV{TEXT}\n" }' "$WT/$file" \
        || die "$STEP: $file: no line names $text"
    printf '  line     %s: %s\n' "$file" "$text"
}

# A file of the selected-session manifest must be gone before a step orphans it.
selected_gone() {
    for path in "$@"; do
        have "$path" && die "$STEP: $path is DEL-SELECTED-SESSION's and still present: land its step 2 first (or rule)"
    done
    return 0
}

# A production caller of NAME left outside the given paths: the step is not dead code yet.
dead() {
    local name=$1; shift
    local excludes=()
    for path in "$@"; do excludes+=(":(exclude)$path"); done
    local hits
    hits=$(git -C "$WT" grep -n -w "$name" -- crates "${excludes[@]}" | grep -v '/tests/\|_tests\.rs:\|tests\.rs:' || true)
    [ -z "$hits" ] || die "$STEP: \`$name\` still has a caller outside the files this step removes (UNWIRE/SW first):
$hits"
}

# Flip one catalogue entry to RETIRED: number kept, never reused (designer ruling (4)).
retire() {
    local name=$1 code=$2 title=$3 body=$4 remedy=$5
    NAME="$name" CODE="$code" TITLE="$title" BODY="$body" REMEDY="$remedy" perl -0pi -e '
        my $doc = "    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.\n";
        my $n = s{(?:^[ \t]*///[^\n]*\n)+(^[ \t]*\Q$ENV{NAME}\E = \Q$ENV{CODE}\E, [^\n]*?)false,\n[ \t]*"[^"]*",\n[ \t]*"[^"]*",\n[ \t]*"[^"]*";}
                 {$doc${1}true,\n        "$ENV{TITLE} — RETIRED",\n        "RETIRED. $ENV{BODY}",\n        "$ENV{REMEDY}";}m;
        $n == 1 or die "entry $ENV{NAME} = $ENV{CODE} (live) not found\n";
    ' "$WT/$K/diagnostics/mod.rs" || die "$STEP: retire $code"
    printf '  retire   BUSBAR-%s %s\n' "$code" "$name"
    manual "regenerate docs/errors/1.6/BUSBAR-$code.md, docs/diagnostics.json, docs/diagnostics.md (UPDATE_DIAGNOSTICS=1 catalogue_tests, in CI)"
}

step_d1() {
    echo "D1: operator verbs + root wiring"
    have "$R/boot.rs" && grep -q 'attach_unit_checkpoint_sink\|attach_recovery_sink' "$WT/$R/boot.rs" \
        && die "D1: boot.rs still attaches a custody sink (SW/UNWIRE first)"
    dead unit_checkpoint_sink "$R/durability/"
    dead usage_recovery_sink "$R/durability/"
    rm_file crates/busbar-core-admin/src/recovery.rs
    drop_mod crates/busbar-core-admin/src/lib.rs recovery
    rm_file "$R/durability/unit_checkpoint_tests.rs"
    rm_file "$R/durability/unit_checkpoint.rs"
    rm_file "$R/durability/unit_checkpoint_audit.rs"
    rm_file "$R/durability/usage_recovery.rs"
    drop_mod "$R/durability/mod.rs" unit_checkpoint
    drop_mod "$R/durability/mod.rs" unit_checkpoint_audit
    drop_mod "$R/durability/mod.rs" usage_recovery
    drop_use "$R/durability/mod.rs" unit_checkpoint
    drop_use "$R/durability/mod.rs" unit_checkpoint_audit
    drop_use "$R/durability/mod.rs" usage_recovery
    rm_file "$R/units_admin/tests/ledger_recovery_actual.rs"
    drop_mod "$R/units_admin/mod.rs" ledger_recovery_actual
    drop_lines ci/serde-json-w3.allow "crates/busbar/src/root/durability/unit_checkpoint_tests.rs"
    manual "core-admin verb.rs: RecoveryList/RecoveryResolve (verb.rs:116-117, 388-389); v1/json/mod.rs:104-105 routes; v1/json/kernel_verbs.rs:1088-1123 two VerbDoc arms; v1/contract/taxonomy.rs:94,170,225-227,363-366 (Cond::RecoveryConflict + two route rows); v1/json/contract_metadata.rs:106 ends_with(\"/ledger/recovery\")"
    manual "kernel audit/auditlog.rs:485-486 recovery action names; root boot.rs:1880-1894 attach calls if UNWIRE left any"
    manual "crates/busbar-kernel/tests/arch/lints.json:44 UnitCheckpointAudit (loses its only impl)"
    manual "admin API revision 23 -> 24 (core-admin v1/contract/mod.rs:302, contract/tests/api_revision.rs:12 digest row, docs/admin-api.md:366-385 row 'Only in 1.6 pre-release builds'); regenerate dist/default/openapi.json(.gz); docs/admin-api.md 455-456, 465-651 recovery section"
    manual "tests that name the routes: tests/admin_application/{admin_served_surface.rs:659-660,1264, every_write_audited.rs:124-128, admin_response_consistency.rs:218}; testing/shadow-oracle cells.json PostLedgerRecovery*; fixtures/admin-bodies.json:26,2060-2110; fixtures/ledger-recovery-positive-proof.json (whole)"
    manual "mixed root tests: tests/shutdown.rs:228-501, shutdown_drain.rs, plane_node.rs, listener_native_auth.rs (re-pointed at the flip; drop the custody hunks only)"
}

step_d2() {
    echo "D2: off-path driver + unit book"
    have crates/busbar-core-admin/src/recovery.rs && die "D2: D1 first"
    selected_gone "$K/governance/tests/unit_checkpoint_selected_tests.rs"
    dead StoreUnitCheckpoints "$K/off_path/governance/unit_checkpoint_store.rs" "$K/off_path/governance/unit_checkpoint_fixture.rs"
    rm_file "$K/off_path/governance/unit_checkpoint_fixture.rs"
    rm_file "$K/off_path/governance/unit_checkpoint_store.rs"
    drop_mod "$K/off_path/governance/mod.rs" unit_checkpoint_store
    rm_file "$K/governance/unit_checkpoint/book.rs"
    rm_file "$K/governance/unit_checkpoint/ordinary_completion.rs"
    drop_mod "$K/governance/unit_checkpoint.rs" book
    drop_mod "$K/governance/unit_checkpoint.rs" ordinary_completion
    rm_file "$K/governance/tests/unit_checkpoint_book_tests.rs"
    drop_mod "$K/governance/unit_checkpoint.rs" book_tests
    rm_file "$K/governance/tests/unit_checkpoint_cost_tests.rs"
    rm_file "$K/governance/tests/unit_checkpoint_race_tests.rs"
    drop_mod "$K/governance/mod.rs" unit_checkpoint_race_tests
    rm_file "$K/governance/tests/unit_checkpoint_laneless.rs"
    drop_mod "$K/governance/tests/limits_tests.rs" unit_checkpoint_laneless
    manual "governance/unit_checkpoint/terminal_completion.rs is DEL-SELECTED's (whole file there)"
    manual "off_path/governance/unit_checkpoint.rs: delete 21-539, 574-605 (540-573 die with book.rs); governance/unit_checkpoint.rs: 14-15, 19-27, 29-35, 37-61, 192-232, 234-1049, 1050-1062, 1064-1102 (KEEP 1-13, 30, 63-185)"
    manual "governance/unit_checkpoint_counts.rs: 10-22, 24-236, 237-270, 662-673 (KEEP 271-294, 349-556, 644-661, 674-713; 295-348 + 557-643 per UNWIRE's selected settle / DEL-SELECTED)"
    manual "governance/mod.rs:62-63, 66, 974, 2467-2469; state.rs:206-208, 231; off_path/governance/mod.rs:20-21; off_path/governance/runtime.rs:443-683 (KEEP legacy_usage_counts/whole); cold/governance/runtime.rs:47-55; cold/governance/selected_policy.rs:47-51; crates/busbar-kernel/tests/arch/lints.json:97"
    manual "drain.rs: MAX_PENDING_CHECKPOINTS (:24), CUSTODY_FULL_GATE (:179), cap branch 340-360, set_cap 424-430; mod.rs:787 CustodyFull; ingress/mod.rs:147-150, 205-208; root port_mount.rs:630; drain_tests.rs:60-75, 280-350"
    manual "ci/owed/LEDGER.tsv:70 F-6: re-point to busbar-kernel governance::batch::ported::ported_laneless::a_restart_charges_the_committed_prefix_exactly_once_as_a_fresh_node (+ C3 crash tests); ci/owed/cut/RESIDUE.tsv:210 (book.rs); ci/size baseline rows naming unit_checkpoint.rs (doctor's ratchet)"
    manual "gauges busbar_unit_checkpoints_terminal{,_oldest_age_seconds}: snapshot/mod.rs:307-312, snapshot/money.rs:98-100, catalogue.rs:433,440, golden metric_catalogue_tests.rs:122-123, metrics_tests.rs:1421, docs/observability.md:146-147,266-267 (designer: gate = flusher stall; delete with the book)"
    manual "partly: governance/tests/tests.rs (checkpoint refs), unit_reserve_tests, limits_tests:1842, large_flush_cases.rs:1087, plane_driver/tests/{request_registration_tests,money_tests,checkpoint_change_tests}, host_measurement/tests.rs:42-111, persistence/tests/journal_cut_tests.rs:555-577, persistence/journal_tests.rs:553,1875"
}

step_d3() {
    echo "D3: flights"
    dead FeeDebtObserver "$K/governance/fee_debt.rs"
    rm_file "$K/governance/metering_flush.rs"
    drop_mod "$K/governance/mod.rs" metering_flush
    rm_file "$K/governance/tests/fee_debt_tests.rs"
    rm_file "$K/governance/fee_debt.rs"
    drop_mod "$K/governance/mod.rs" fee_debt
    rm_file "$K/governance/tests/metering_flush_custody.rs"
    drop_mod "$K/governance/mod.rs" metering_flush_custody_tests
    rm_file "$K/governance/tests/exact_debt_recovery_math_tests.rs"
    drop_mod "$K/governance/exact_debt.rs" recovery_math_tests
    rm_file "$K/governance/tests/exact_debt_async_flush_ownership_tests.rs"
    drop_mod "$K/governance/exact_debt.rs" async_flush_ownership_tests
    rm_file "$K/governance/tests/budget_flusher_recovery_cases.rs"
    drop_mod "$K/governance/tests/large_flush_cases.rs" budget_flusher_recovery_cases
    rm_file "$K/governance/tests/ordinary_flush_unknown_cases.rs"
    drop_mod "$K/governance/tests/tests.rs" ordinary_flush_unknown_cases
    retire METERING_FLUSH_PARTIAL_FAILURE 8008 \
        "Metering flush: some keys failed to persist this tick (retained for retry)" \
        "Nothing emits this code: metering rows are committed by the cold-path batch, in the same candidate as the audit lines that carry them; there is no separate metering flush that can partly fail." \
        "Nothing emits this code. See BUSBAR-2060."
    retire BUDGET_FLUSH_PARTIAL_FAILURE 8011 \
        "Budget flush: some buckets failed to persist this tick (re-marked dirty for retry)" \
        "Nothing emits this code: budget counts are committed by the cold-path batch as each node's own rows, in the same candidate as the audit lines that carry them; there is no separate budget flush that can partly fail." \
        "Nothing emits this code. See BUSBAR-2060."
    manual "exact_debt.rs: delete 541-570, 576-579, 632-1180 (KEEP 1-539 delta types, 571-631 BudgetFlushRunner -> governance/flush_runner.rs); runtime.rs:355-442 (exact_debt_flush_* helpers; KEEP 185-354)"
    manual "governance/mod.rs:51, 57, 222-262 (BudgetCell flight fields: rustc names the dead set), 985-991, 1897; state.rs:227, 2551-2680 (the 8011 emitters: flush body), 1575-1626 (observer admission, after UNWIRE); mod.rs:2405 (8011 emitter)"
    manual "fee_debt pub items: crates/busbar-kernel/tests/arch/lints.json:39 (ASSOCIATION_CANDIDATES/FeeDebtAssociate), appbuild.rs, root boot_app.rs, door_steps.rs; budget_cell_tests.rs:234 (metering_chunk)"
}

step_d5() {
    echo "D5: partitions + kept types out to governance/selected/"
    have "$K/off_path/governance/unit_checkpoint_store.rs" && die "D5: D2 first"
    selected_gone "$K/governance/tests/unit_checkpoint_selected_tests.rs" "$K/governance/unit_checkpoint/terminal_completion.rs"
    have "$K/governance/selected" && die "D5: governance/selected/ already exists"
    mkdir -p "$WT/$K/governance/selected/partitions"
    git -C "$WT" mv "$K/governance/unit_checkpoint/partitions.rs" "$K/governance/selected/partitions.rs"
    git -C "$WT" mv "$K/governance/unit_checkpoint/partitions/decode.rs" "$K/governance/selected/partitions/decode.rs"
    git -C "$WT" mv "$K/governance/unit_checkpoint/partitions/fee.rs" "$K/governance/selected/partitions/fee.rs"
    echo "  mv       governance/unit_checkpoint/partitions{,/decode,/fee}.rs -> governance/selected/"
    rm_file "$K/governance/tests/unit_checkpoint_size_tests.rs"
    manual "unit_checkpoint_size_tests.rs was declared by the selected suite (gone); keep its non-selected size checks only if DEL-SELECTED ported them"
    manual "write governance/selected/mod.rs from governance/unit_checkpoint.rs 1-185 (UnitCheckpoint, UnitTarget, AuditFacts, validate, budget_era, era) + 'pub mod partitions;'; then git rm governance/unit_checkpoint.rs; governance/mod.rs: 'pub mod unit_checkpoint;' -> 'pub mod selected;'"
    manual "drop UnitCheckpoint.terminal (RecoveryEvent) and partitions.rs:14, sealed_size/check_sealed_size (keep check_size); D5 precedes or joins D4"
    manual "rewrite UnitTarget's path in governance/batch/tests/ported_host.rs too"
    manual "rewrite paths: plane_driver/money.rs:18,486,501, money/native_*.rs, selected_view.rs:5, host_measurement.rs:6, root selected_report.rs:5 (whichever DEL-SELECTED left)"
}

step_d4() {
    echo "D4: recovery heads/events + correction custody"
    have "$K/governance/tests/fee_debt_tests.rs" && die "D4: D3 first"
    have "$K/governance/selected/partitions.rs" || die "D4: D5 first (or join D4+D5 in one commit: the terminal field)"
    dead attach_recovery_sink "$K/governance/recovery.rs" "$K/off_path/governance/recovery.rs" "$K/off_path/governance/persistence/recovery.rs"
    dead resume_correction_verdicts "$K/off_path/governance/ledger_correction.rs" "$K/governance/mod.rs"
    rm_file "$K/off_path/governance/persistence/recovery_import.rs"
    rm_file "$K/off_path/governance/persistence/persist_prefix_fold_tests.rs"
    rm_file "$K/off_path/governance/persistence/checkpoint_final_fold_tests.rs"
    rm_file "$K/off_path/governance/persistence/usage_origin_final_fold_tests.rs"
    rm_file "$K/off_path/governance/persistence/recovery_tests.rs"
    rm_file "$K/off_path/governance/persistence/recovery.rs"
    drop_mod "$K/off_path/governance/persistence.rs" recovery
    rm_file "$K/governance/tests/recovery_tests.rs"
    rm_file "$K/governance/recovery.rs"
    drop_mod "$K/governance/mod.rs" recovery
    rm_file "$K/governance/tests/raw_recovery_tests.rs"
    rm_file "$K/governance/raw_recovery.rs"
    drop_mod "$K/governance/mod.rs" raw_recovery
    rm_file "$K/off_path/governance/raw_recovery.rs"
    drop_mod "$K/off_path/governance/mod.rs" raw_recovery
    rm_file "$K/off_path/governance/recovery.rs"
    drop_mod "$K/off_path/governance/mod.rs" recovery
    rm_file "$K/governance/tests/ledger_correction_custody_bytes.rs"
    rm_file "$K/governance/tests/ledger_correction_fee_split_tests.rs"
    rm_file "$K/off_path/governance/ledger_correction_recovery.rs"
    rm_file "$K/governance/tests/ledger_correction_tests.rs"
    rm_file "$K/off_path/governance/ledger_correction.rs"
    drop_mod "$K/off_path/governance/mod.rs" ledger_correction
    rm_file "$K/governance/tests/ledger_correction_cases.rs"
    drop_mod "$K/governance/tests/limits_tests.rs" ledger_correction_cases
    rm_file "$K/governance/tests/metering_recovery_live_append_tests.rs"
    drop_mod "$K/governance/mod.rs" metering_recovery_live_append_tests
    rm_file crates/busbar/src/tests/kernel_application/recovery_flusher_actual.rs
    drop_mod crates/busbar/src/tests/distribution.rs kernel_application_recovery_flusher_actual
    retire UNIT_FLUSH_BATCH_REDUCED 8031 \
        "A unit checkpoint flush batch was refused whole; smaller batches were used" \
        "Nothing emits this code: the unit checkpoint and recovery custody pipeline was removed before 1.6.0 shipped; a finished unit's money rides the cold-path batch beside its audit line, which splits a large tick into consecutive appends by the store's declared bound." \
        "Nothing emits this code. See BUSBAR-2060."
    manual "correction_candidate_tests.rs the_candidate_matches_todays_path_for_a_table_of_cases calls adjust_usage_exact_async: delete it with its comparison target (C2X's file); its expected rows, refusal variants and metering stay frozen in governance/batch/tests/ported_corrections.rs the_c1_table_s_rows_are_frozen; delete ported_corrections.rs todays_path_produces_the_frozen_table (it calls GovState::correct_usage, deleted here)"
    manual "ledger_correction.rs delete: designer (3) condition: C1/C2X carry retry-once, reused-id refused, key-delete settles corrections, with tests; freeze the C1 equivalence golden from the OLD path first (designer (5))"
    manual "governance/mod.rs:56, 59, 972, 2385-2410; state.rs:221, 2561-2570; off_path/governance/mod.rs:9, 12-13; off_path/governance/ledger.rs:5-33; runtime.rs:6-184; persistence/journal/foreign.rs confirm_original, replay_after; recovery_hooks.rs historical_replay_after, confirm_original_record (cascade: rustc names them)"
    manual "crates/busbar-kernel/tests/arch/lints.json:43, 96 (recovery.rs once_dyn/attach); keep :48 recovery_api::Store; snapshot/mod.rs:281-286, catalogue.rs:468,475, golden metric_catalogue_tests.rs:102-103, docs/observability.md:168-169,246-247, admin-api.md:518 (busbar_recovery_adoption_held_*)"
    manual "diagnostics texts (not retired, rewritten): 8030 drops custody_full (2088-2089), 9019/9020 (2076, 2082), 1011 'recovery adoption'; docs/migration-1.6.md:92, 100-102 -> the 9029 remedy; configuration.md 2196-2206"
}

[ -d "$WT/.git" ] || [ -f "$WT/.git" ] || die "$WT is not a git worktree"
case "$STEP" in
    D1) step_d1 ;;
    D2) step_d2 ;;
    D3) step_d3 ;;
    D4) step_d4 ;;
    D5) step_d5 ;;
    *) die "unknown step $STEP (D1..D5)" ;;
esac
echo "$STEP: $REMOVED lines in whole files removed"
echo "$STEP: MANUAL (hunks in kept files; the manifest gives each line range at origin/dev 23acf32501):"
for line in "${MANUAL[@]}"; do echo "  - $line"; done
echo "$STEP: next: cargo fmt --all; do the MANUAL edits; commit; push; CI."
