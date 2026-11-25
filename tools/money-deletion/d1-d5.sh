#!/usr/bin/env bash
# M10 DEL: the MECHANICAL half of the custody-pipeline deletion D1..D5 (MONEY-COLD-PATH-DELETION.md
# section 2, MONEY-COLD-PATH-BUILD.md section 2). PREPARED, NOT RUN. Run by the PM after the SWITCH
# and UNWIRE have landed, one step per commit, in the order UNWIRE -> {D1 || D3} -> D2 -> D5 -> D4.
#
# Usage: tools/money-deletion/d1-d5.sh <engine worktree> <D1|D2|D3|D4|D5|CHECK> [--check] [--no-manual]
#   CHECK      the test-parity guard alone (read-only): every test fn of every file this script
#              deletes whole (+ DEL-SEL2's unit_checkpoint_{selected,cost,size}_tests.rs) has a row in parity.tsv, every
#              named port is a test in the tree, no row is still PORT?. Every step runs it first.
#              Tests cut from kept files (MANUAL, DEL-SEL2) are rows of parity-partial.tsv, checked by
#              crates/busbar-kernel/tests/money_deletion_parity.rs in CI.
#   --check    run every check of the step and change nothing (a dry run).
#   --no-manual  the mechanical half only (by name), without the recorded MANUAL hunks below: how
#              tools/money-deletion/manual/<step>.patch is regenerated.
#
# What a step does: `git rm` of whole files, removal of the `mod` lines (with their attributes) and
# `use` re-exports that name them, line-pattern removals in ci allow lists, the deletion of every
# item it names `del` (found BY NAME: its doc comments and attributes through its closing brace),
# and, where a step removes the last emitter of a diagnostic, the catalogue entry flipped to RETIRED
# (number kept, never reused). The hunk edits inside kept items are listed as MANUAL, each anchored
# by the NAME of the fn / item / field (or a fixed text for non-Rust files), never by a line range.
#
# REPLAY (DEL6R): the MANUAL hunks of a step, as one nurse wrote them on money/DEL6R, are recorded in
# tools/money-deletion/manual/<step>.patch: the diff from this script's own result (--no-manual) to
# that step's commit. After the by-name half the step stages its result and applies the patch with
# `git apply --3way` (a 3-way merge against the recorded preimage blobs, so a different base merges
# like a cherry-pick). A clean apply leaves the step complete in the index: `cargo fmt --all`,
# re-read the MANUAL list, commit. A conflict is NOT rolled back: the step exits 3 with the
# by-name half applied and conflict markers in the files it names; resolve them by the MANUAL
# list, then commit. Every check still runs first against the tree as it is, so a name that moved
# on the new base refuses the step before anything is written.
# Afterwards: `cargo fmt --all`, the MANUAL list, commit, push; CI proves "same results minus the
# deleted tests" (rustc -D warnings names the cascade-dead private items and unused imports).
#
# Refusals (nothing is written): a dirty worktree; the parity guard failing; a step out of order or
# not yet dead (a production caller of the step's root symbol outside the files it removes); a file
# of the selected-session manifest (triage/DEL-SELECTED-SESSION.md) it would orphan; any edit that
# would not apply exactly; a MANUAL item named for deletion that is absent or that still has a
# NON-TEST caller outside what the step removes (the files it deletes, the items it names, and the
# items it cuts inside); a MANUAL item named KEEP that is absent or inside an item named for deletion;
# an item named GONE (another manifest's) that is still present; a MANUAL text anchor that is absent;
# a retired diagnostic that is still emitted outside the step's files.
# All or nothing: every check runs before the first write, and a failure after it puts the worktree
# back to HEAD (`git reset --hard` + `git clean -fd`: safe, the worktree was clean when it started).
set -euo pipefail

WT=${1:?usage: d1-d5.sh <engine worktree> <D1..D5|CHECK> [--check] [--no-manual]}
STEP=${2:?usage: d1-d5.sh <engine worktree> <D1..D5|CHECK> [--check] [--no-manual]}
DRY=0
REPLAY=1
for arg in "${@:3}"; do
    case "$arg" in
        --check) DRY=1 ;;
        --no-manual) REPLAY=0 ;;
        *) echo "d1-d5: unknown option $arg" >&2; exit 1 ;;
    esac
done
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
K=crates/busbar-kernel/src
R=crates/busbar/src/root
TABLE=tools/money-deletion/parity.tsv
# Deleted whole by DEL-SELECTED step 2 (money/DEL-SEL2), not here: their tests need a row all the same.
PARITY_EXTRA="$K/governance/tests/unit_checkpoint_selected_tests.rs $K/governance/tests/unit_checkpoint_cost_tests.rs $K/governance/tests/unit_checkpoint_size_tests.rs"
PHASE=check
MANUAL=()
SPEC=""
REMOVED=0

die() { echo "d1-d5: $*" >&2; exit 1; }
have() { [ -e "$WT/$1" ]; }

# ---- the test-parity guard (designer 1A-SWITCH DEL-2 BLOCKER A) ---------------------------------
# The same check as crates/busbar-kernel/tests/money_deletion_parity.rs.
parity() {
    [ -f "$WT/$TABLE" ] || die "parity: $TABLE is not in the worktree"
    SELF="$SELF" WT="$WT" TABLE="$TABLE" PARTIAL="tools/money-deletion/parity-partial.tsv" EXTRA="$PARITY_EXTRA" perl -e '
        use strict; use warnings;
        my ($wt, $self) = ($ENV{WT}, $ENV{SELF});
        sub slurp { my $f = shift; open(my $h, "<", $f) or return undef; local $/; my $t = <$h>; return $t }
        sub tests { my $t = shift; my @out; my $armed = 0;
            for my $l (split /\n/, $t) { my $s = $l; $s =~ s/^\s+//;
                if ($s =~ /^#\[test\]/ || $s =~ /^#\[tokio::test/) { $armed = 1; next }
                next unless $armed; next if $s eq "" || $s =~ /^#\[/ || $s =~ m{^//};
                push @out, $1 if $s =~ /\bfn ([A-Za-z0-9_]+)/; $armed = 0 }
            return @out }
        my @deleted;
        for my $l (split /\n/, slurp($self)) { next unless $l =~ /^\s*rm_file\s+(\S+)/; my $p = $1; $p =~ s/"//g;
            $p =~ s{^\$K/}{crates/busbar-kernel/src/}; $p =~ s{^\$R/}{crates/busbar/src/root/};
            next if $p eq "" || $p =~ /\$/; push @deleted, $p }
        die "parity: read ".scalar(@deleted)." rm_file paths from the script\n" if @deleted < 30;
        for my $x (split / /, $ENV{EXTRA}) { $x =~ s{^\$K/}{crates/busbar-kernel/src/}; push @deleted, $x } my %deleted = map { $_ => 1 } @deleted;
        my (%rows, @faults, $n);
        # A test of a deleted file may hold its row in parity-partial.tsv instead (a test retired by
        # a ruling that another nurse deletes before the run): it then needs no row here.
        my %partial;
        for my $l (split /\n/, slurp("$wt/$ENV{PARTIAL}") // "") { next if $l =~ /^#/; my @c = split /\t/, $l;
            $partial{"$c[0]\t$c[2]"} = 1 if @c >= 4 }
        for my $l (split /\n/, slurp("$wt/$ENV{TABLE}")) { $n++;
            next if $l =~ /^\s*$/ || $l =~ /^#/; my @c = split /\t/, $l;
            if (@c < 4) { push @faults, "$ENV{TABLE}:$n: want <old file> <line> <fn> <verdict> [note]"; next }
            push @faults, "$ENV{TABLE}:$n: a second row for $c[0]::$c[2]" if exists $rows{"$c[0]\t$c[2]"};
            $rows{"$c[0]\t$c[2]"} = $c[3] }
        my %present;
        for my $p (@deleted) { my $t = slurp("$wt/$p"); next unless defined $t;
            for my $f (tests($t)) { $present{"$p\t$f"} = 1; push @faults, "no row: ${p}::$f" unless exists $rows{"$p\t$f"} || $partial{"$p\t$f"} } }
        my %ports;
        for my $k (sort keys %rows) { my ($old, $name) = split /\t/, $k; my $v = $rows{$k};
            if (!$deleted{$old}) { push @faults, "row for a file the deletion does not remove: ${old}::$name" }
            elsif (-e "$wt/$old" && !$present{$k}) { push @faults, "row for a test that is not in $old: $name" }
            if ($v =~ /^ported (\S+)/) { my $t = $1;
                my ($file, $port) = $t =~ /^(.*)::([A-Za-z0-9_]+)$/ or do { push @faults, "${old}::$name: ported names no <file>::<fn>"; next };
                if ($deleted{$file}) { push @faults, "${old}::$name: its port $file is deleted too"; next }
                $ports{$file} //= { map { $_ => 1 } tests(slurp("$wt/$file") // "") };
                push @faults, "${old}::$name: port ${file}::$port is not a test in the tree ($v)" unless $ports{$file}{$port};
            } elsif ($v =~ /^retired: mechanism (.*)$/) {
                push @faults, "${old}::$name: retired without the mechanism it tested" unless $1 =~ /\S/;
            } else { push @faults, "${old}::$name: not ported nor retired: $v" } }
        if (@faults) { print STDERR "d1-d5: parity ($ENV{TABLE}): ".scalar(@faults)." fault(s):\n"; print STDERR "  $_\n" for @faults; exit 1 }
        print "parity: ".scalar(keys %rows)." rows, every deleted test has one, every port exists\n";
    ' || die "parity guard failed: the deletion is refused until every deleted test is ported or retired by name"
}

# ---- mechanical edits: each checks first (PHASE=check), then writes (PHASE=apply) -----------------

# Remove one whole file; count its lines.
rm_file() {
    local path=$1
    have "$path" || die "$STEP: $path is not there (already removed, or moved: re-read the manifest)"
    if [ "$PHASE" = check ]; then printf 'RM\t%s\n' "$path" >> "$SPEC"; return 0; fi
    local n
    n=$(wc -l < "$WT/$path" | tr -d ' ')
    REMOVED=$((REMOVED + n))
    printf '  rm %6d  %s\n' "$n" "$path"
    git -C "$WT" rm -q -- "$path"
}

# Run a perl substitution over FILE: count only in the check phase, in place in the apply phase.
# The perl text sets $n to the number of matches and dies unless it is what it wants.
edit() {
    local file=$1 prog=$2
    have "$file" || die "$STEP: $file is not there"
    if [ "$PHASE" = check ]; then
        perl -0ne "$prog" "$WT/$file" > /dev/null
    else
        perl -0pi -e "$prog" "$WT/$file"
    fi
}

# Remove `mod NAME;` from FILE with the doc comments and attributes directly above it. Exactly one.
drop_mod() {
    local file=$1 name=$2
    MOD="$name" edit "$file" '
        my $n = s/(?:^[ \t]*\/\/\/[^\n]*\n)*(?:^[ \t]*#\[[^\n]*\]\n)*^[ \t]*(?:pub(?:\([a-z]+\))? )?mod \Q$ENV{MOD}\E;\n//mg;
        $n == 1 or die "expected one `mod $ENV{MOD};`, found $n\n";
    ' || die "$STEP: $file: mod $name"
    [ "$PHASE" = apply ] && printf '  mod      %s: mod %s\n' "$file" "$name"
    return 0
}

# Remove every `use NAME::..;` re-export from FILE with the comments and attributes directly above.
drop_use() {
    local file=$1 name=$2
    MOD="$name" edit "$file" '
        my $n = s/(?:^[ \t]*\/\/[^\n]*\n)*(?:^[ \t]*#\[[^\n]*\]\n)*^[ \t]*(?:pub(?:\([a-z]+\))? )?use \Q$ENV{MOD}\E::[^;]*;\n//mg;
        $n >= 1 or die "expected a `use $ENV{MOD}::..`, found none\n";
    ' || die "$STEP: $file: use $name"
    [ "$PHASE" = apply ] && printf '  use      %s: use %s::..\n' "$file" "$name"
    return 0
}

# Remove the lines of FILE that contain TEXT (a fixed string). At least one.
drop_lines() {
    local file=$1 text=$2
    TEXT="$text" edit "$file" '
        my $n = s/^[^\n]*\Q$ENV{TEXT}\E[^\n]*\n//mg;
        $n >= 1 or die "no line names $ENV{TEXT}\n";
    ' || die "$STEP: $file: no line names $text"
    [ "$PHASE" = apply ] && printf '  line     %s: %s\n' "$file" "$text"
    return 0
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
    [ "$PHASE" = check ] || return 0
    local name=$1; shift
    local excludes=()
    for path in "$@"; do excludes+=(":(exclude)$path"); done
    local hits
    hits=$(git -C "$WT" grep -n -w "$name" -- crates "${excludes[@]}" | grep -v '/tests/\|_tests\.rs:\|tests\.rs:' || true)
    [ -z "$hits" ] || die "$STEP: \`$name\` still has a caller outside the files this step removes (UNWIRE/SW first):
$hits"
}

# Flip one catalogue entry to RETIRED: number kept, never reused (designer ruling (4)). Refused while
# NAME is still emitted outside the files this step removes (the emitters go in the same commit).
retire() {
    local name=$1 code=$2 title=$3 body=$4 remedy=$5
    if [ "$PHASE" = check ]; then printf 'EMIT\t%s\n' "$name" >> "$SPEC"; fi
    NAME="$name" CODE="$code" TITLE="$title" BODY="$body" REMEDY="$remedy" edit "$K/diagnostics/mod.rs" '
        my $doc = "    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.\n";
        my $n = s{(?:^[ \t]*///[^\n]*\n)+(^[ \t]*\Q$ENV{NAME}\E = \Q$ENV{CODE}\E, [^\n]*?)false,\n[ \t]*"[^"]*",\n[ \t]*"[^"]*",\n[ \t]*"[^"]*";}
                 {$doc${1}true,\n        "$ENV{TITLE} — RETIRED",\n        "RETIRED. $ENV{BODY}",\n        "$ENV{REMEDY}";}m;
        $n == 1 or die "entry $ENV{NAME} = $ENV{CODE} (live) not found\n";
    ' || die "$STEP: retire $code"
    # DEL6R: the four generated pages follow by the generator's own shapes (a retired entry as
    # BUSBAR-8009 / 8010 already read), so the step is complete without a regeneration run.
    CODE="$code" TITLE="$title" BODY="$body" REMEDY="$remedy" edit docs/diagnostics.json '
        my $n = s{(\{\n    "code": "BUSBAR-\Q$ENV{CODE}\E",\n(?:    "[a-z]+": [^\n]*\n)*?    "title": )"[^\n]*",\n((?:    "[a-z]+": [^\n]*\n)*?    "summary": )"[^\n]*",\n    "action": "[^\n]*",\n(    "since": "[^"]*",\n)    "retired": false\n}
                 {$1"$ENV{TITLE} — RETIRED",\n$2"RETIRED. $ENV{BODY}",\n    "action": "$ENV{REMEDY}",\n$3    "retired": true\n};
        $n == 1 or die "docs/diagnostics.json: live BUSBAR-$ENV{CODE} not found\n";
    ' || die "$STEP: retire $code (docs/diagnostics.json)"
    CODE="$code" TITLE="$title" BODY="$body" REMEDY="$remedy" edit docs/diagnostics.md '
        my $n = s{(### BUSBAR-\Q$ENV{CODE}\E — )[^\n]*\n((?:- [^\n]*\n|\n)*?\n)[^\n]*\n\n\*\*What to do:\*\* [^\n]*\n}
                 {$1$ENV{TITLE} — RETIRED *(retired)*\n$2RETIRED. $ENV{BODY}\n\n**What to do:** $ENV{REMEDY}\n};
        $n == 1 or die "docs/diagnostics.md: live BUSBAR-$ENV{CODE} not found\n";
    ' || die "$STEP: retire $code (docs/diagnostics.md)"
    CODE="$code" TITLE="$title" edit docs/errors/1.6/index.md '
        my $n = s{(\| \[BUSBAR-\Q$ENV{CODE}\E\]\([^)]*\) \| )[^|\n]*?( \| [^|\n]* \|\n)}{$1$ENV{TITLE} — RETIRED *(retired)*$2};
        $n == 1 or die "docs/errors/1.6/index.md: BUSBAR-$ENV{CODE} row not found\n";
    ' || die "$STEP: retire $code (docs/errors/1.6/index.md)"
    CODE="$code" TITLE="$title" BODY="$body" REMEDY="$remedy" edit "docs/errors/1.6/BUSBAR-$code.md" '
        my $n = s{^(title: "BUSBAR-\Q$ENV{CODE}\E: )[^\n]*"\n}{$1$ENV{TITLE} — RETIRED"\n}m;
        $n += s{(\*\*Area:\*\*[^\n]*\n\n)(## What it means\n\n)[^\n]*\n\n## How to fix it\n\n[^\n]*\n}
               {$1> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.\n\n$2RETIRED. $ENV{BODY}\n\n## How to fix it\n\n$ENV{REMEDY}\n};
        $n == 2 or die "docs/errors/1.6/BUSBAR-$ENV{CODE}.md: live page not found\n";
    ' || die "$STEP: retire $code (docs/errors/1.6/BUSBAR-$code.md)"
    if [ "$PHASE" = apply ]; then
        printf '  retire   BUSBAR-%s %s\n' "$code" "$name"
        MANUAL+=("BUSBAR-$code retired in the catalogue and its four generated pages (diagnostics.json, diagnostics.md, errors index, its page); CI's catalogue_tests confirm them")
    fi
}

# ---- MANUAL entries, anchored by NAME (checked in the check phase, printed in the apply phase) -----
# del FILE NAME..             delete these items (fn/const/static/struct/enum/type/trait/mod) of FILE.
#                             Each is defined exactly once in FILE and has no non-test caller left.
# cut FILE ITEM "what" [NAME..]  an edit inside the kept item ITEM of FILE (a field, an arm, a call);
#                             the NAMEs it removes are not callers of a `del` item.
# keep FILE NAME "why"        a live item the step must not touch (present; inside no `del` item).
# keep_text FILE "text" "why" the same for an anchor that has no name (an impl header).
# gone FILE NAME "owner"      another manifest's item: must already be absent.
# at FILE "text" "what"       an edit in a file anchored by a fixed text that must be present.
# note "what"                 an instruction with no anchor (regenerations).
spec() { [ "$PHASE" = check ] && printf '%s\n' "$1" >> "$SPEC"; return 0; }
del() {
    local file=$1; shift
    for name in "$@"; do
        spec "DEL	$file	$name"
        [ "$PHASE" = apply ] && printf '%s\t%s\n' "$file" "$name" >> "$DELS"
    done
    if [ "$PHASE" = apply ]; then MANUAL+=("(deleted by name in $file: $*)")
    else MANUAL+=("delete in $file: $* (done by name at apply)"); fi
    return 0
}
cut() {
    local file=$1 item=$2 what=$3; shift 3
    spec "CUT	$file	$item	$*"
    MANUAL+=("in $file, inside \`$item\`: $what")
}
keep() { spec "KEEP	$1	$2"; MANUAL+=("KEEP $1 \`$2\`: $3"); }
keep_text() { spec "KEEPTEXT	$1	$2"; MANUAL+=("KEEP $1 \`$2\`: $3"); }
gone() { spec "GONE	$1	$2"; MANUAL+=("(already gone: $1 \`$2\`, $3)"); }
at() { spec "AT	$1	$2"; MANUAL+=("$1 [at \"$2\"]: $3"); }
note() { MANUAL+=("$1"); }

# The by-name item finder shared by the check and the `del` apply (perl, prepended to both).
PERL_ITEMS='
        use strict; use warnings;
        our $wt = $ENV{WT}; our %text;
        sub lines { my $f = shift; return $text{$f} if exists $text{$f};
            open(my $h, "<", "$wt/$f") or return $text{$f} = undef; my @l = <$h>; chomp @l; return $text{$f} = \@l }
        # The definition lines of item NAME in FILE (0-based).
        sub defs { my ($f, $name) = @_; my $l = lines($f) or return ();
            # An impl header (`impl Default for Backlog`): the line that begins with it.
            if ($name =~ /^impl /) { return grep { ($l->[$_] =~ s/^\s+//r) =~ /^\Q$name\E\b/ } 0..$#$l }
            my $re = qr/^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:default|async|const|unsafe|extern\s+"[^"]*")\s+)*(?:fn|struct|enum|const|static|type|trait|mod|union)\s+\Q$name\E\b/;
            return grep { $l->[$_] =~ $re } 0..$#$l }
        # The span of the item defined at line I: its doc comments and attributes, to its closing brace
        # or its semicolon (strings, chars and comments skipped).
        sub span { my ($f, $i) = @_; my $L = lines($f); my $s = $i;
            $s-- while $s > 0 && $L->[$s-1] =~ m{^\s*(?:///|//[^!]|//$|#\[)};
            my ($depth, $paren, $opened, $in, $raw, $blk) = (0, 0, 0, 0, -1, 0);
            for my $j ($i .. $#$L) { my @c = split //, $L->[$j]; my $n = @c;
                for (my $k = 0; $k < $n; $k++) { my $ch = $c[$k]; my $nx = $k + 1 < $n ? $c[$k+1] : "";
                    if ($blk) { if ($ch eq "*" && $nx eq "/") { $blk--; $k++ } elsif ($ch eq "/" && $nx eq "*") { $blk++; $k++ } next }
                    if ($in) {
                        if ($raw >= 0) { if ($ch eq "\"") { my $h = 0; $h++ while $k+1+$h < $n && $c[$k+1+$h] eq "#";
                                if ($h >= $raw) { $in = 0; $k += $raw; $raw = -1 } } next }
                        if ($ch eq "\\") { $k++; next } $in = 0 if $ch eq "\""; next }
                    last if $ch eq "/" && $nx eq "/";
                    if ($ch eq "/" && $nx eq "*") { $blk = 1; $k++; next }
                    if ($ch eq "r" && ($nx eq "\"" || $nx eq "#") && ($k == 0 || $c[$k-1] !~ /\w/)) {
                        my $h = 0; $h++ while $k+1+$h < $n && $c[$k+1+$h] eq "#";
                        if ($k+1+$h < $n && $c[$k+1+$h] eq "\"") { $in = 1; $raw = $h; $k += 1 + $h; next } }
                    if ($ch eq "\"") { $in = 1; $raw = -1; next }
                    if ($ch eq "\x27") { if ($nx eq "\\") { my $e = index($L->[$j], "\x27", $k + 3); $k = $e if $e > 0; next }
                        $k += 2 if $k + 2 < $n && $c[$k+2] eq "\x27"; next }
                    if ($ch eq "(" || $ch eq "[") { $paren++ } elsif ($ch eq ")" || $ch eq "]") { $paren-- }
                    elsif ($ch eq "{") { $depth++; $opened = 1 }
                    elsif ($ch eq "}") { $depth--; return ($s, $j) if $opened && $depth == 0 }
                    elsif ($ch eq ";" && !$opened && $depth == 0 && $paren == 0) { return ($s, $j) } } }
            return ($s, $#$L) }
        sub is_test_path { my $f = shift; return $f =~ m{/tests/|_tests?\.rs$|/tests\.rs$|/test_support|/benches/|^fuzz/} }
'

# Delete every `del` item (by name: one definition in its file, its doc comments and attributes
# through its closing brace or semicolon), the spans of one file merged and cut bottom-up.
apply_dels() {
    [ -s "$DELS" ] || return 0
    WT="$WT" DELS="$DELS" perl -e "$PERL_ITEMS"'
        my %by; open(my $s, "<", $ENV{DELS}) or die; while (my $l = <$s>) { chomp $l; my ($f, $n) = split /\t/, $l; push @{$by{$f}}, $n }
        for my $f (sort keys %by) { my $L = lines($f) or die "del: $f is not there\n"; my @sp;
            for my $n (@{$by{$f}}) { my @d = defs($f, $n);
                @d == 1 or die "del: `$n` is defined ".scalar(@d)." times in $f\n";
                my ($s, $e) = span($f, $d[0]);
                # One blank line after it goes too when one stands before it.
                $e++ if $e + 1 <= $#$L && $L->[$e+1] =~ /^\s*$/ && ($s == 0 || $L->[$s-1] =~ /^\s*$/);
                push @sp, [$s, $e] }
            my @merged; for my $sp (sort { $a->[0] <=> $b->[0] } @sp) {
                if (@merged && $sp->[0] <= $merged[-1][1] + 1) { $merged[-1][1] = $sp->[1] if $sp->[1] > $merged[-1][1] }
                else { push @merged, [@$sp] } }
            my @l = @$L; splice(@l, $_->[0], $_->[1] - $_->[0] + 1) for reverse @merged;
            open(my $h, ">", "$wt/$f") or die "del: $f: $!\n"; print $h map { "$_\n" } @l; close $h;
            printf "  del      %s: %s\n", $f, join(" ", @{$by{$f}}) }
    ' || die "$STEP: a by-name deletion failed"
}

# The check of every MANUAL entry and every retired diagnostic, against the worktree as it is.
check_spec() {
    WT="$WT" SPEC="$SPEC" STEP="$STEP" perl -e "$PERL_ITEMS"'
        my $step = $ENV{STEP};
        my (%rm, @del, @cut, @keep, @keeptext, @gone, @at, @emit, @faults);
        open(my $s, "<", $ENV{SPEC}) or die; while (my $l = <$s>) { chomp $l; my @c = split /\t/, $l;
            if ($c[0] eq "RM") { $rm{$c[1]} = 1 } elsif ($c[0] eq "DEL") { push @del, [@c[1,2]] }
            elsif ($c[0] eq "CUT") { push @cut, [$c[1], $c[2], [split / /, $c[3] // ""]] }
            elsif ($c[0] eq "KEEP") { push @keep, [@c[1,2]] } elsif ($c[0] eq "KEEPTEXT") { push @keeptext, [@c[1,2]] }
            elsif ($c[0] eq "GONE") { push @gone, [@c[1,2]] } elsif ($c[0] eq "AT") { push @at, [@c[1,2]] }
            elsif ($c[0] eq "EMIT") { push @emit, $c[1] } }
        # Lines of FILE inside a #[cfg(test)] item.
        my %testspans;
        sub in_cfg_test { my ($f, $line) = @_;
            $testspans{$f} //= do { my $L = lines($f) // []; my @sp;
                for my $i (0..$#$L) { next unless $L->[$i] =~ /^\s*#\[cfg\(test\)\]/; my $j = $i + 1;
                    $j++ while $j <= $#$L && $L->[$j] =~ m{^\s*(?:#\[|//)}; push @sp, [span($f, $j)] if $j <= $#$L }
                \@sp };
            for my $sp (@{$testspans{$f}}) { return 1 if $line >= $sp->[0] && $line <= $sp->[1] } return 0 }
        my (@spans, %delname);
        for my $d (@del) { my ($f, $name) = @$d; $delname{$name} = 1;
            if (!lines($f)) { push @faults, "del: $f is not there"; next }
            my @d = defs($f, $name);
            if (@d != 1) { push @faults, "del: `$name` is defined ".scalar(@d)." times in $f (want exactly one: re-read the manifest)"; next }
            push @spans, [$f, span($f, $d[0]), $name] }
        my %cutspan;
        for my $c (@cut) { my ($f, $item, $names) = @$c;
            if (!lines($f)) { push @faults, "cut: $f is not there"; next }
            my @d = defs($f, $item);
            if (@d != 1) { push @faults, "cut: `$item` is defined ".scalar(@d)." times in $f (want exactly one)"; next }
            my @sp = span($f, $d[0]); push @{$cutspan{$_}}, [$f, @sp] for @$names }
        for my $k (@keep) { my ($f, $name) = @$k; my @d = defs($f, $name);
            if (@d < 1) { push @faults, "keep: `$name` is not in $f (re-read: a live item went missing)"; next }
            for my $sp (@spans) { push @faults, "keep: `$name` ($f) lies inside `$sp->[3]`, named for deletion" if $sp->[0] eq $f && $d[0] >= $sp->[1] && $d[0] <= $sp->[2] }
            push @faults, "keep: `$name` is also named for deletion" if $delname{$name} }
        for my $k (@keeptext) { my ($f, $t) = @$k; my $L = lines($f);
            push @faults, "keep: \"$t\" is not in $f" unless $L && grep { index($_, $t) >= 0 } @$L }
        for my $g (@gone) { my ($f, $name) = @$g; my @d = defs($f, $name);
            push @faults, "gone: `$name` is still in $f (its owner has not landed: land it first)" if @d }
        for my $a (@at) { my ($f, $t) = @$a; my $L = lines($f);
            if (!$L) { push @faults, "at: $f is not there"; next }
            push @faults, "at: \"$t\" is not in $f (done already, or moved: re-read and re-anchor)" unless grep { index($_, $t) >= 0 } @$L }
        # A line of a `use` statement (an import is no caller: it goes with the item), and a line of an
        # `impl` block of the item itself (its own impl goes with it).
        sub in_use { my ($f, $i) = @_; my $L = lines($f) or return 0;
            for (my $j = $i; $j >= 0; $j--) { my $t = $L->[$j];
                return 1 if $t =~ /^\s*(?:pub(?:\s*\([^)]*\))?\s+)?use\s/;
                return 0 if $j < $i && ($t =~ /;\s*$/ || ($t =~ /[{}]\s*$/ && $t !~ /::\{\s*$/)) }
            return 0 }
        sub in_impl_of { my ($f, $i, $name) = @_; my $L = lines($f) or return 0;
            for my $j (0..$#$L) { next unless $L->[$j] =~ /^\s*impl\b[^{]*\b\Q$name\E\b/;
                my ($s, $e) = span($f, $j); return 1 if $i >= $j && $i <= $e }
            return 0 }
        # Callers: every non-test use of a `del` name outside the files this step removes, the items it
        # deletes, and the items it cuts inside.
        for my $d (@del) { my ($f0, $name) = @$d;
            my @hits = `git -C "$wt" grep -n -w -F -e "$name" -- "*.rs"`;
            for my $h (@hits) { chomp $h; my ($f, $n, $body) = $h =~ /^([^:]+):(\d+):(.*)$/ or next; my $i = $n - 1;
                next if $rm{$f} || is_test_path($f) || $body =~ m{^\s*//};
                next if grep { $_->[0] eq $f && $i >= $_->[1] && $i <= $_->[2] } @spans;
                next if grep { $_->[0] eq $f && $i >= $_->[1] && $i <= $_->[2] } @{$cutspan{$name} // []};
                next if in_cfg_test($f, $i);
                next if in_use($f, $i) || in_impl_of($f, $i, $name);
                push @faults, "del: `$name` ($f0) still has a non-test caller: $f:$n: ".substr($body =~ s/^\s+//r, 0, 120) } }
        for my $name (@emit) {
            my @hits = `git -C "$wt" grep -n -w -F -e "$name" -- "*.rs"`;
            for my $h (@hits) { chomp $h; my ($f, $n, $body) = $h =~ /^([^:]+):(\d+):(.*)$/ or next;
                next if $rm{$f} || is_test_path($f) || $f =~ m{/diagnostics/mod\.rs$} || $body =~ m{^\s*//};
                push @faults, "retire: $name is still emitted at $f:$n" } }
        if (@faults) { print STDERR "d1-d5: $step: ".scalar(@faults)." MANUAL/retire fault(s):\n"; print STDERR "  $_\n" for @faults; exit 1 }
    ' || die "$STEP: refused (nothing written)"
}

# ---- the steps -----------------------------------------------------------------------------------

step_d1() {
    echo "D1: root custody sinks + the recovery route's tests"
    have "$R/boot.rs" && grep -q 'attach_unit_checkpoint_sink\|attach_recovery_sink' "$WT/$R/boot.rs" \
        && die "D1: boot.rs still attaches a custody sink (SW/UNWIRE first)"
    dead unit_checkpoint_sink "$R/durability/"
    dead usage_recovery_sink "$R/durability/"
    # crates/busbar-core-admin/src/recovery.rs, its `mod recovery;`, the RecoveryList/Resolve verbs,
    # routes, taxonomy rows, audit action names, openapi and ADMIN_API_REVISION 24 went with THE
    # SWITCH (ba4a30325f, E5): nothing of them is left for D1.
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
    # DEL6: moved here from D4: it attaches usage_recovery_sink, deleted by this step.
    rm_file crates/busbar/src/tests/kernel_application/recovery_flusher_actual.rs
    drop_mod crates/busbar/src/tests/distribution.rs kernel_application_recovery_flusher_actual
    drop_lines ci/serde-json-w3.allow "crates/busbar/src/tests/kernel_application/recovery_flusher_actual.rs"
    drop_lines ci/serde-json-w3.allow "crates/busbar/src/root/durability/unit_checkpoint_tests.rs"
    at crates/busbar/src/tests/admin_application/admin_response_consistency.rs '/ledger/recovery/list' \
        "drop the probe of the removed route (removed by THE SWITCH E5)"
    at testing/shadow-oracle/cells.json 'PostLedgerRecoveryList' "drop the six admin.ops|PostLedgerRecovery{List,Resolve}|* cells"
    at testing/shadow-oracle/fixtures/admin-bodies.json 'PostLedgerRecoveryResolve' \
        "drop the op name and its body entry (its notes name fixtures/ledger-recovery-positive-proof.json, already absent)"
    cut "$R/tests/shutdown.rs" attach_sinks "drop the custody sinks (usage_recovery_sink, unit_checkpoint_sink: deleted here)"
    cut "$R/tests/shutdown.rs" checkpoint_sink "drop it with unit_checkpoint_sink (and its callers in the file: rustc names them)"
    cut "$R/tests/shutdown.rs" unit "drop the RunningAudit capture (unit_checkpoint_audit.rs is deleted here)"
    cut "$R/plane_node.rs" checkpoint_facts_serialize_to_the_running_audit_record_bytes \
        "a test that compares with RunningAudit (deleted here): delete it, or DEL-SELECTED's step 2 already did"
    cut "$R/plane_node.rs" the_captured_selected_identity_is_the_bytes_its_record_reads_back \
        "a test that compares with SelectedAuditIdentity (deleted here): delete it"
    # DEL6R: the two root drain tests built on the Fixture helpers deleted above (attach_sinks, unit,
    # checkpoint_sink) go in the same step (parity-partial.tsv rows).
    del "$R/tests/shutdown_drain.rs" a_held_unit_select_detaches_the_money_driver_and_exits_70 \
        a_held_unit_delete_preserves_signed_audit_and_detaches_the_money_driver
    at "$R/tests/shutdown_drain.rs" "(a), (b) and (c) run here over the store-backed unit checkpoint" \
        "re-word the module doc: the unit checkpoint variants went with the root custody sinks"
    selected_gone "$R/selected_report.rs" "$R/selected_report_tests.rs"
}

step_d2() {
    echo "D2: off-path driver + unit book"
    have "$R/durability/unit_checkpoint.rs" && die "D2: D1 first"
    selected_gone "$K/governance/tests/unit_checkpoint_selected_tests.rs"
    dead StoreUnitCheckpoints "$K/off_path/governance/unit_checkpoint_store.rs" "$K/off_path/governance/unit_checkpoint_fixture.rs" \
        "$K/governance/unit_checkpoint.rs" "$K/off_path/governance/unit_checkpoint.rs"  # DEL6: their users are this step's del items (checked below)
    rm_file "$K/off_path/governance/unit_checkpoint_fixture.rs"
    rm_file "$K/off_path/governance/unit_checkpoint_store.rs"
    drop_mod "$K/off_path/governance/mod.rs" unit_checkpoint_store
    rm_file "$K/governance/unit_checkpoint/book.rs"
    rm_file "$K/governance/unit_checkpoint/ordinary_completion.rs"
    drop_mod "$K/governance/unit_checkpoint.rs" book
    drop_mod "$K/governance/unit_checkpoint.rs" ordinary_completion
    rm_file "$K/governance/tests/unit_checkpoint_book_tests.rs"
    drop_mod "$K/governance/unit_checkpoint.rs" book_tests
    rm_file "$K/governance/tests/unit_checkpoint_race_tests.rs"
    drop_mod "$K/governance/mod.rs" unit_checkpoint_race_tests
    rm_file "$K/governance/tests/unit_checkpoint_laneless.rs"
    drop_mod "$K/governance/tests/limits_tests.rs" unit_checkpoint_laneless

    gone "$K/governance/unit_checkpoint.rs" SelectedTransfer "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint.rs" activate_selected_checkpoint "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint.rs" commit_selected_checkpoint "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint.rs" stage_selected_checkpoint "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint.rs" finish_selected_checkpoint "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint.rs" take_selected_terminal_snapshot "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint_counts.rs" validate_selected_terminal "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint_counts.rs" apply_selected_checkpoint_counts "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint_counts.rs" selected_meter_counts "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint.rs" InitialActivation "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint.rs" give_back_entry_hold "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint.rs" unit_checkpoint_count "DEL-SELECTED step 2 (its only callers were the selected suite's)"
    selected_gone "$K/governance/tests/unit_checkpoint_cost_tests.rs" "$K/governance/unit_checkpoint/terminal_completion.rs"
    del "$K/off_path/governance/unit_checkpoint.rs" replay_unit_checkpoints flush_unit_batch unselected_unit_terminal \
        refresh_recovered_unit_targets same_checkpoint_cell
    note "off_path/governance/unit_checkpoint.rs then holds imports and the PendingGuard impl that dies with book.rs: git rm it and its \`mod unit_checkpoint;\` in off_path/governance/mod.rs"
    del "$K/governance/unit_checkpoint.rs" UNIT_FLUSH_BATCH LAST_RUNNING_REVISION UnitCheckpointBook \
        attach_unit_checkpoint_sink unresolved_unit_target unit_checkpoint_states \
        unit_checkpoint_pending note_unit_audit unit_checkpoint_audit_hint unit_checkpoint_audit_seq oldest_unit_audit_seq \
        unit_audit_misses unit_checkpoints_enabled stage_unit_checkpoint finish_unit_checkpoint finish_unit_checkpoint_then \
        flush_unit_checkpoints flush_unit_checkpoints_until unit_flush_item UnitFlushItem hold_unit_checkpoint_book \
        reference_unresolved_unit_target unit_checkpoint_visits unit_checkpoint_book check_unit_checkpoint_book
    note "governance/unit_checkpoint.rs cascade (rustc names it): fn error, UnitRemoval, the book re-exports (UnitAuditMiss, UnitCustody)"
    keep "$K/governance/unit_checkpoint.rs" UnitTarget "kept type: D5 moves it to governance/selected/"
    keep "$K/governance/unit_checkpoint.rs" UnitCheckpoint "kept type (validate, budget_era, era): D5 moves it to governance/selected/"
    keep "$K/governance/unit_checkpoint.rs" UnitCheckpointRecord "UnitCheckpoint's reader (refuses a stored selected \`partitions\` by name): moves with it"
    keep "$K/governance/unit_checkpoint.rs" AuditFacts "kept type: D5 moves it to governance/selected/"
    keep "$K/governance/unit_checkpoint.rs" partitions "kept module: D5 moves it to governance/selected/"
    del "$K/governance/unit_checkpoint_counts.rs" unit_terminal_events apply_unit_checkpoint_live apply_unit_checkpoint_live_then
    note "governance/unit_checkpoint_counts.rs cascade (rustc names it): fn initial, the recovery imports"
    keep "$K/governance/unit_checkpoint_counts.rs" accrue_measured_terminal \
        "THE COLD PATH'S HOST-MEASUREMENT BILLING (host_measurement.rs released): never delete it here"
    keep "$K/governance/unit_checkpoint_counts.rs" measured_meter "the host measurement's metering row (accrue_measured_terminal)"
    keep "$K/governance/unit_checkpoint_counts.rs" accrue_lanes_targets "every accrual's cells and seam report"
    keep "$K/governance/unit_checkpoint_counts.rs" accrue_count_targets_then "the ordinary accrual"
    keep "$K/governance/unit_checkpoint_counts.rs" CountTarget "the accrual's target trait"
    keep_text "$K/governance/unit_checkpoint_counts.rs" "impl CountTarget for super::unit_checkpoint::UnitTarget" \
        "accrue_measured_terminal accrues to snapshot.targets (Vec<UnitTarget>): the impl is live"
    del "$K/off_path/governance/runtime.rs" unit_checkpoint_book_flush_order unit_checkpoint_book_all \
        unit_checkpoint_counts_events unit_checkpoint_counts_shards unit_checkpoint_counts_in_flight \
        unit_checkpoint_store_find_audit unit_checkpoint_store_prefix unit_checkpoint_store_encode unit_checkpoint_store_replayed
    keep "$K/off_path/governance/runtime.rs" unit_checkpoint_counts_usage_units "measured_meter (the host measurement's metering row) calls it"
    keep "$K/off_path/governance/runtime.rs" legacy_usage_counts "manifest KEEP"
    keep "$K/off_path/governance/runtime.rs" legacy_usage_whole "manifest KEEP"
    gone "$K/off_path/governance/runtime.rs" unit_checkpoint_selected_events "DEL-SELECTED step 2"
    del "$K/cold/governance/runtime.rs" unit_checkpoint_store_error
    cut "$K/governance/mod.rs" GovState "drop the field \`unit_checkpoints\` (UnitCheckpointBook)" UnitCheckpointBook
    cut "$K/governance/state.rs" from_identity_cache "drop \`unit_checkpoints\` (the book and its field init); AdmissionGate::over(unit_checkpoints.terminal_counter()) takes its counter from what UNWIRE left (drain.rs)" UnitCheckpointBook
    keep "$K/off_path/governance/runtime.rs" unit_checkpoint_validate "UnitCheckpoint::validate (kept) calls it"
    at "$K/governance/mod.rs" "pub use crate::off_path::governance::unit_checkpoint_store;" "drop the re-export (the module is deleted here)"
    at crates/busbar-kernel/tests/arch/lints.json '"crates/busbar-kernel/src/governance/unit_checkpoint.rs": {"attach"' \
        "drop the row: attach_unit_checkpoint_sink is deleted here"
    del "$K/governance/drain.rs" MAX_PENDING_CHECKPOINTS CUSTODY_FULL_GATE set_cap
    cut "$K/governance/drain.rs" "impl Default for Backlog" "drop the cap field's init (MAX_PENDING_CHECKPOINTS) and the cap field" MAX_PENDING_CHECKPOINTS
    cut "$K/governance/mod.rs" LimitBlocked "drop the variant CustodyFull (no custody backlog gate after UNWIRE SW-E1)"
    cut "$K/ingress/mod.rs" "impl std::fmt::Display for RefusalText" "drop the LimitBlocked::CustodyFull arm"
    cut "$K/ingress/mod.rs" limit_refusal "drop the LimitBlocked::CustodyFull arm"
    cut "$R/port_mount.rs" blocked_client "drop the LimitBlocked::CustodyFull arm"
    cut "$K/governance/tests/drain_tests.rs" the_terminal_backlog_cap_refuses_and_clears "delete the test (the cap is gone)"
    cut "$K/governance/tests/drain_tests.rs" the_cap_is_at_least_one "delete the test (the cap is gone)"
    cut "$K/governance/tests/drain_tests.rs" every_refusal_at_the_custody_cap_is_counted_under_its_own_gate \
        "delete the test and its CustodyFullCount recorder (the gate is gone)"
    at crates/busbar-kernel/tests/arch/no_custody_callers.rs '"MAX_PENDING_CHECKPOINTS"' \
        "KEEP the deny-list rows (UNW-10): a row is never relaxed, it guards that the names do not come back"
    at ci/owed/LEDGER.tsv "book_tests::a_replayed_unit_is_counted_once_across_flush_passes_and_its" \
        "F-6: re-point to the port parity.tsv names for unit_checkpoint_book_tests a_replayed_unit_is_counted_once_across_flush_passes_and_its_settlement"
    at ci/owed/cut/RESIDUE.tsv "crates/busbar-kernel/src/governance/unit_checkpoint/book.rs" "drop the row (book.rs is deleted here)"
    at ci/size/baseline-aarch64.tsv "off_path/governance/unit_checkpoint.rs::unselected_unit_terminal" \
        "rows naming deleted fns (unselected_unit_terminal, persist_rows): the doctor's ratchet, re-baselined by the doctor"
    at "$K/snapshot/mod.rs" 'UNIT_CHECKPOINTS_TERMINAL' \
        "gauges busbar_unit_checkpoints_terminal{,_oldest_age_seconds} (designer: gate = flusher stall; delete with the book): here, snapshot/money.rs, catalogue.rs, metrics_tests.rs"
    at "$K/tests/metric_catalogue_tests.rs" 'busbar_unit_checkpoints_terminal' "drop the two golden rows"
    at docs/observability.md 'busbar_unit_checkpoints_terminal' "drop the gauge rows (both tables)"
    at docs/configuration.md 'busbar_unit_checkpoints_terminal' "drop the sentence naming the gauge"
    # DEL6R: the tests that call the deleted book API, by name (parity-partial.tsv rows for each
    # deleted or renamed test; behaviour tests keep their name and lose only the custody attach).
    del "$K/governance/tests/unit_reserve_tests.rs" \
        an_admission_racing_a_failed_terminal_checkpoint_does_not_admit_on_the_short_window \
        a_retry_does_not_grow_its_hold_on_a_window_a_failed_terminal_checkpoint_left_short \
        terminal_checkpoint custody_gov fill_unrelated_class
    del "$K/host_measurement/tests.rs" host_measurement_bounded_revisions_are_atomic_and_cancellation_retains_counts \
        host_measurement_empty_terminal_frees_capacity_and_undeclared_origin_is_refused UnusedRecovery
    cut "$K/host_measurement/tests.rs" binding "delete it and the UnusedRecovery impl with the two tests (ported: switch_flip_tests ported_a_cold_host_measurement_*)"
    del "$K/governance/tests/tests.rs" flusher_observes_halt_between_batches
    cut "$K/governance/tests/tests.rs" exhausted_terminal_checkpoint_records_custody \
        "rename to exhausted_terminal_checkpoint_touches_the_cell_and_adds_no_lane_row: the cold accrual (accrue_count_targets_then), no custody assertions"
    cut "$K/governance/tests/tests.rs" exhausted_unit_checkpoint_adds_no_lane_row "apply through accrue_count_targets_then"
    del "$K/governance/tests/drain_tests.rs" the_backlog_age_is_the_oldest_noted_arrival_and_zero_when_empty
    del "$K/governance/drain.rs" observe_next_release
    cut "$K/governance/drain.rs" AdmissionGate "drop the cfg(test) release_observer field, its init and GateHold's drop call (its one caller is deleted here)"
    cut "$K/plane_driver/tests/checkpoint_change_tests.rs" checkpoint_staged_on_change_only \
        "keep the budget half as an_unchanged_piece_is_still_cut_once_another_unit_drains_the_shared_budget; drop the staging half and the Recovery double"
    del "$K/plane_driver/tests/money_tests.rs" the_live_count_falls_only_after_the_terminal_stage HeldRecovery
    cut "$K/plane_driver/tests/money_tests.rs" a_laneless_failed_unit_checkpoint_leaves_the_key_and_group_priced \
        "drop the two attach calls and the unit_checkpoints_enabled assert (the behaviour stays)"
    del "$K/plane_driver/tests/request_registration_tests.rs" ordinary_receipt_waits_for_the_original_r_acknowledgement \
        a_stale_flush_cannot_confirm_a_changed_ordinary_entry native_fee_join_waits_for_the_original_fee_store_operation \
        a_refunded_native_fee_settles_through_the_original_flusher KeptRecovery
    cut "$K/plane_driver/tests/request_registration_tests.rs" ordinary_rig_owned \
        "drop the custody attach and the rig's sink; the remaining ordinary tests drive drive_ordinary_terminal_cold (the unread reason read from the one tail, the receipt from mark_tail_committed)"
    cut "$K/plane_driver/tests/native_ordinary_cold_tests.rs" the_cold_ordinary_terminal_emits_one_tail_equal_to_what_today_s_checkpoint_commits \
        "rename to the_cold_ordinary_terminal_emits_one_unit_end_tail_per_disposition: drop the differential half (Drive::Today, summed_cells, committed_meters)"
    cut "$K/plane_driver/tests/native_ordinary_cold_tests.rs" the_cold_ordinary_receipt_is_the_batch_commit_not_the_transfer \
        "drop the today half (a custody transfer's receipt)"
    del "$K/persistence/tests/journal_cut_tests.rs" checkpoint_audit_lookup_restarts_when_its_prefix_is_cut retained_audit_line
    cut "$K/off_path/governance/persistence/custody_leftover_tests.rs" checkpoint_at "the key inline (family + node), as the scan reads it"
    cut "$K/plane_driver/money/native_ordinary.rs" NativeOrdinaryTerminalSlot "drop the reservation and TerminalReceipt::Custody; checkpoint_confirmed = tail_committed"
    cut "$K/plane_driver/money/native_admission.rs" NativeAdmissionError "drop the variant Custody (no constructor left)"
    at crates/busbar/src/root/tests/listener_native_auth.rs 'oldest_unit_audit_seq' "the notary starts with no floor, as at boot (main.rs)"
    at crates/busbar/src/tests/native_admin_fixture.rs 'oldest_unit_audit_seq' "the notary starts with no floor, as at boot (main.rs)"
    at crates/busbar/src/tests/native_listener_fixture.rs 'oldest_unit_audit_seq' "the notary starts with no floor, as at boot (main.rs)"
    at crates/busbar/src/tests/native_retained_memory.rs 'flush_unit_checkpoints' "drop the unit checkpoint pass from the settle loop"
    note "tests that call the deleted book API (rustc names them): governance/tests/tests.rs, unit_reserve_tests, limits_tests, large_flush_cases.rs, plane_driver/tests/{request_registration_tests,money_tests,checkpoint_change_tests}, host_measurement/tests.rs, persistence/tests/journal_cut_tests.rs, persistence/journal_tests.rs, root tests/shutdown_drain.rs (finish_unit_checkpoint)"
}

step_d3() {
    echo "D3: flights"
    # DEL6 (money shift 5): FeeDebtObserver is an OLD-PATH arm, not the cold path's, so D3 removes
    # its callers in this same commit (not UNWIRE). Evidence: fee_debt.rs:4-11 (the budget flusher's
    # flights, deleted here, are its only executor); FeeDebtObserver::status (fee_debt.rs ~575-590)
    # is Complete once prepared ("no flush capture ever arrives"); the retire join that read it is
    # cfg(test) (root plane_node/native.rs MoneyJoin, ~465): the cold join is SW-A3's; the release
    # and refund write their money tail unconditionally (state.rs release_request_observed /
    # refund_charge_observed: seam::add before the marker) and the observer only adds markers
    # (fee_marker, fee_refund_marker) and fee_obligations, whose cell retention the cold path holds
    # with LiveAdmissions (governance/mod.rs `live`). Without the observer every admission goes
    # through try_admit_estimated / _counted / _estimated_as, the same admit_checked call with
    # observer None. The callers are cut here and not before: alone, the unwire would leave
    # fee_debt.rs's observer API dead under -D warnings.
    cut "$K/governance/state.rs" admit_checked "drop the observer parameter and the fee_marker call; the five callers pass no observer" fee_marker
    cut "$K/governance/state.rs" refund_charge_observed "fold into refund_charge without the observer (keep the mutation and its seam::add exactly)" fee_refund_marker
    cut "$K/governance/state.rs" release_request_observed "fold into release_request without the observer (keep the mutation and its seam::add exactly: SEG3/NET2's owed release rides the same tail)" fee_refund_marker
    del "$K/governance/state.rs" fee_marker fee_refund_marker release_fee_obligation
    cut "$K/governance/state.rs" with_fee_debt_owner "delete it with FeeDebtAssociate; appbuild.rs build_app_native: the rules.fee_debt_owner() match goes (see the appbuild.rs at)"
    cut "$K/plane_driver/money.rs" FeeAccount "drop the field \`observer\`"
    at "$K/plane_driver/money.rs" "self.account.observer.as_deref()" \
        "FeeParticipation's drop: release_request / refund_charge (same order, same grouped tail)"
    at "$K/plane_driver/money.rs" "observer: None," "drop the FeeAccount field init"
    cut "$K/plane_driver/money/native_admission.rs" PendingAdmission "drop the field \`observer\`; its drop calls refund_charge / release_request"
    cut "$K/plane_driver/money/native_admission.rs" admit_existing_with "the observed admission goes (below)" try_admit_observed_as
    at "$K/plane_driver/money/native_admission.rs" "FeeDebtObserver::reserve" \
        "admit_existing: no observer; the ordinary route takes the None arms (try_admit_estimated / _counted / _estimated_as: the same admit_checked as before with observer None)"
    at "$K/plane_driver/money/native_admission.rs" "pending.observer = observer;" "drop it"
    at "$K/plane_driver/money/native_admission.rs" "state.fee.clone_from(&open.fee.account.observer);" "drop it"
    at "$K/plane_driver/money/native_admission.rs" "observer: pending.observer.clone()," "drop the FeeAccount field init"
    at "$K/plane_driver/money/native_admission.rs" "impl From<crate::governance::fee_debt::FeeDebtRefusal> for NativeAdmissionError" "drop the impl"
    cut "$K/plane_driver/money/native_ordinary.rs" OrdinaryState "drop the field \`fee\` (and its init)"
    at "$K/plane_driver/money/native_ordinary.rs" "removed.fee.account.observer.as_deref()," \
        "both owner-end releases: release_request (unchanged order and tail)"
    del "$K/plane_driver/money/native_ordinary.rs" fee_join_complete fee_status offer_fee_capture fee_observer
    cut "$R/plane_node/native.rs" associate "delete the whole \`impl FeeDebtAssociate for Node\` and fee_debt_owner (and the plane_node.rs re-export)" offer_fee_capture
    at "$K/governance/raw_recovery.rs" "pub(crate) async fn resolve_fee_transfers" \
        "delete GovState::resolve_fee_transfers (it takes a FeeDebtObserver; raw_recovery.rs goes whole at D4, after D3); PortBilling's no-op of the same name stays"
    gone "$K/plane_driver/tests/request_registration_tests.rs" native_fee_join_waits_for_the_original_fee_store_operation "D2 (it drives the custody terminal)"
    gone "$K/plane_driver/tests/request_registration_tests.rs" a_refunded_native_fee_settles_through_the_original_flusher "D2 (it drives the custody terminal)"
    cut "$K/plane_driver/tests/request_registration_tests.rs" ordinary_rig_owned "drop the fee owner parameter (with_fee_debt_owner is deleted here)"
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
    # DEL6R: its parent goes whole too: every test of large_flush_cases.rs drives the shared-row
    # budget flush (flights, chunks, the final runner), a no-op since THE SWITCH C3 (parity.tsv rows;
    # its :744/:749 rows are parity-partial.tsv's, 1A-switch 20:11 ruling (3)).
    rm_file "$K/governance/tests/large_flush_cases.rs"
    drop_mod "$K/governance/tests/limits_tests.rs" large_flush_cases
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
    del "$K/governance/exact_debt.rs" FlightDebt BudgetFlushFlight BudgetDeleteGuard hold_budget_flush_deletion \
        budget_bucket_deleting capture_budget_flushes capture_budget_flush capture_fee_no_write drive_budget_flush_flight \
        resume_budget_flushes resume_budget_flush_list settle_budget_flights_for_delete_async budget_fee_obligated \
        settle_budget_flush_for_delete_async
    note "governance/exact_debt.rs cascade (rustc names it): Chunk, debt_has_negative, ACTIVE_FLUSH_RUNNERS if BudgetFlushRun no longer needs it"
    keep "$K/governance/exact_debt.rs" BudgetFlushRunner "kept (manifest: -> governance/flush_runner.rs)"
    keep "$K/governance/exact_debt.rs" ExactUsageDelta "kept delta type"
    del "$K/off_path/governance/runtime.rs" exact_debt_flush_windows exact_debt_unpark ExactDebtFlights \
        exact_debt_resume_flights exact_debt_settle_bucket_flights
    keep "$K/off_path/governance/runtime.rs" exact_debt_lanes_zero "manifest KEEP (the delta helpers)"
    cut "$K/governance/mod.rs" BudgetCell "drop the flight fields (fee_incarnation, fee_sequence, fee_captured, fee_obligations, fee_deferred; rustc names the dead set)"
    cut "$K/governance/mod.rs" GovState "drop the fields budget_flushes and fee_debt (FeeDebtProducer); keep budget_flush_runner" BudgetFlushFlight
    cut "$K/governance/mod.rs" PendingMetering "drop the field \`flight\` (metering_flush::MeteringWrite)"
    cut "$K/governance/state.rs" from_identity_cache "drop the budget_flushes and fee_debt field inits"
    del "$K/governance/state.rs" try_admit_observed try_admit_observed_as
    at crates/busbar-kernel/tests/arch/lints.json '"FeeDebtAssociate"' "drop the fee_debt.rs row (ASSOCIATION_CANDIDATES/FeeDebtAssociate)"
    at "$K/appbuild.rs" 'FeeDebtAssociate' "drop the fee_debt association wiring"
    at "$R/boot_app.rs" 'FeeDebtAssociate' "drop the fee_debt association wiring"
    at "$R/off_path/door_steps.rs" 'FeeDebtAssociate' "drop the fee_debt association wiring"
    at "$R/plane_node/native.rs" 'FeeDebtAssociate' "drop the fee_debt association wiring"
    at "$K/governance/batch/tail.rs" 'metering_chunk' "the doc names metering_chunk (metering_flush.rs, deleted here): re-word"
    # DEL6R: what the flights and the observer leave dead, and the tests of them, by name
    # (parity-partial.tsv rows).
    del "$K/off_path/governance/state.rs" metering_flush_open metering_flush_take_unretained metering_flush_fresh_cells \
        state_flush_walk
    del "$K/governance/mod.rs" coalesced_unreported
    cut "$K/governance/mod.rs" PendingMetering "drop the field \`flight\` (MeteringWrite), its init, and its part of totals()"
    cut "$K/governance/mod.rs" roll "a roll no longer carries the fee_* observer fields"
    cut "$K/off_path/governance/state.rs" has_unsettled_persistence "no budget_flushes / metering flight term"
    cut "$K/off_path/governance/state.rs" state_sweep_budget_shard "no fee_obligations term"
    cut "$K/off_path/governance/state.rs" pending_cells "the shards alone (no flight)"
    at "$K/off_path/governance/drain.rs" '"budget_flight"' "drop the budget_flight and metering_flight in_doubt items"
    at "$K/governance/drain.rs" 'self.budget_flushes' "drain_remaining: budget_flights 0 (no flight after D3)"
    at "$K/governance/identity_runtime.rs" 'cell.fee_obligations != 0' "drop the term"
    cut "$K/plane_driver/money/native_ordinary.rs" NativeOrdinaryTerminalSlot "drop the field \`source\` and its accessor (it funded the observer)"
    at "$K/governance/exact_debt.rs" 'static ACTIVE_FLUSH_RUNNERS' "BudgetFlushRunner keeps is_running only (nothing enters it); Chunk, BudgetFlushRun, try_enter/enter, the BudgetDeleteGuard drop and debt_has_negative go"
    at "$K/appbuild.rs" 'fn fee_debt_owner(' "drop RootRules::fee_debt_owner and the GovState build's match"
    at "$R/plane_node/native.rs" 'pub(crate) fn fee_debt_owner()' "drop it with the FeeDebtAssociate impl; drop the plane_node.rs re-export"
    at crates/busbar/src/tests/admin_application/config_document_patch.rs 'fn fee_debt_owner(' "drop the test RootRules forward"
    at crates/busbar/src/tests/admin_application/config_key_transactions.rs 'fn fee_debt_owner(' "drop the two test RootRules forwards"
    at "$R/plane_node/native.rs" 'pub(super) struct MoneyJoin' "delete the custody MoneyJoin and its impl (test-only since SW-A3; the cold join stays)"
    del "$R/plane_node/native_retire_tests.rs" an_admitted_entry_with_its_checkpoint_and_fee_receipts_retires \
        an_admitted_entry_missing_either_receipt_stays_installed an_entry_that_was_never_admitted_has_no_money_join
    del "$K/governance/tests/budget_cell_tests.rs" metering_chunk_preserves_full_count_range
    del "$K/tests/telemetry_exited_banks_tests.rs" the_metering_tick_takes_every_unretained_cell_and_keeps_the_retained_ones
    cut "$K/governance/tests/tests.rs" scans_fail_after_the_tombstone "read deleting_budget_buckets directly (budget_bucket_deleting is deleted); the BudgetCell literals lose the fee_* fields"
    note "KEPT, NEEDS a ruling: GovState::deleting_budget_buckets has had no writer since UNWIRE (hold_budget_flush_deletion lost its caller); its readers (exit check, drain line, budget_shard_flush_tests, tests.rs scans_fail_after_the_tombstone) read an always-empty set. PortBilling::resolve_fee_transfers (a no-op) keeps its two root callers (their await counters are asserted by root tests): the arch UNW-17 row names it."
    note "tests that call fee_debt / the flights (rustc names them): plane_driver/tests/request_registration_tests.rs, root tests admin_application/config_document_patch.rs, config_key_transactions.rs, governance/tests/budget_cell_tests.rs (metering_chunk), crates/busbar-kernel/tests/arch/no_custody_callers.rs"
}

step_d5() {
    echo "D5: partitions + kept types out to governance/selected/"
    have "$K/off_path/governance/unit_checkpoint_store.rs" && die "D5: D2 first"
    selected_gone "$K/governance/tests/unit_checkpoint_selected_tests.rs" "$K/governance/unit_checkpoint/terminal_completion.rs"
    have "$K/governance/selected" && die "D5: governance/selected/ already exists"
    have "$K/governance/unit_checkpoint/partitions.rs" || die "D5: governance/unit_checkpoint/partitions.rs is not there"
    selected_gone "$K/governance/unit_checkpoint/partitions/decode.rs" "$K/governance/tests/unit_checkpoint_size_tests.rs"
    have "$K/governance/unit_checkpoint/partitions/fee.rs" || die "D5: partitions/fee.rs is not there"
    if [ "$PHASE" = apply ]; then
        mkdir -p "$WT/$K/governance/selected/partitions"
        git -C "$WT" mv "$K/governance/unit_checkpoint/partitions.rs" "$K/governance/selected/partitions.rs"
        git -C "$WT" mv "$K/governance/unit_checkpoint/partitions/fee.rs" "$K/governance/selected/partitions/fee.rs"
        echo "  mv       governance/unit_checkpoint/partitions{,/fee}.rs -> governance/selected/"
    fi
    note "partitions.rs keeps its record_tests mod (#[path = \"../tests/unit_checkpoint_record_tests.rs\"], relative to its own directory: unchanged from governance/selected/)"
    keep "$K/governance/unit_checkpoint.rs" UnitTarget "write governance/selected/mod.rs from it"
    keep "$K/governance/unit_checkpoint.rs" UnitCheckpoint "write governance/selected/mod.rs from it (with validate, budget_era, era)"
    keep "$K/governance/unit_checkpoint.rs" UnitCheckpointRecord "move it and UnitCheckpoint's Deserialize impl with UnitCheckpoint"
    keep "$K/governance/unit_checkpoint.rs" AuditFacts "write governance/selected/mod.rs from it"
    note "write governance/selected/mod.rs from governance/unit_checkpoint.rs's UnitTarget, AuditFacts, UnitCheckpoint (validate, budget_era, era) + 'pub mod partitions;'; then git rm governance/unit_checkpoint.rs; governance/mod.rs: 'pub mod unit_checkpoint;' -> 'pub mod selected;'"
    cut "$K/governance/unit_checkpoint.rs" UnitCheckpoint "drop the field \`terminal\` (RecoveryEvent); D5 precedes or joins D4"
    gone "$K/governance/unit_checkpoint/partitions.rs" sealed_size "DEL-SELECTED step 2"
    gone "$K/governance/unit_checkpoint/partitions.rs" check_sealed_size "DEL-SELECTED step 2"
    at "$K/governance/batch/tests/ported_host.rs" 'governance::unit_checkpoint::' "rewrite UnitTarget's path to governance::selected"
    # DEL6R: by name, what the move touches (the record reader keeps reading a stored `terminal`
    # and ignores it: no reader of a stored checkpoint replays custody any more).
    cut "$K/governance/unit_checkpoint.rs" UnitCheckpointRecord "read a stored \`terminal\` as ignored (serde IgnoredAny, default), as \`partitions\` is"
    cut "$K/off_path/governance/runtime.rs" unit_checkpoint_validate "drop the terminal-operations check (the field is gone)"
    at "$K/host_measurement.rs" 'unit_checkpoint::{UnitCheckpoint, UnitTarget}' "path to governance::selected; the literal loses \`terminal\`"
    at "$K/governance/unit_checkpoint_counts.rs" 'super::unit_checkpoint::' "paths to super::selected"
    at "$K/plane_driver/money.rs" 'governance::unit_checkpoint::' "paths to governance::selected"
    at "$K/plane_driver/money/native_ordinary.rs" 'governance::unit_checkpoint::partitions::FeeResult' "path to governance::selected"
    at "$K/governance/tests/tests.rs" 'super::unit_checkpoint::UnitCheckpoint' "paths to super::selected; the literal loses \`terminal\`"
    at "$K/governance/tests/switch_flip_tests.rs" 'governance::unit_checkpoint::UnitTarget' "path to governance::selected"
    at "$K/governance/tests/unit_checkpoint_record_tests.rs" 'governance::unit_checkpoint::UnitCheckpoint' "path to governance::selected"
    at "$K/plane_driver/money/native_admission_tests.rs" 'governance::unit_checkpoint::partitions::FeeResult' "path to governance::selected"
    note "rewrite paths governance::unit_checkpoint -> governance::selected: plane_driver/money.rs, money/native_admission.rs, money/native_ordinary.rs, host_measurement.rs, the tests that build a UnitCheckpoint (rustc names them)"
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
    retire UNIT_FLUSH_BATCH_REDUCED 8031 \
        "A unit checkpoint flush batch was refused whole; smaller batches were used" \
        "Nothing emits this code: the unit checkpoint and recovery custody pipeline was removed before 1.6.0 shipped; a finished unit's money rides the cold-path batch beside its audit line, which splits a large tick into consecutive appends by the store's declared bound." \
        "Nothing emits this code. See BUSBAR-2060."
    cut "$K/governance/tests/correction_candidate_tests.rs" the_candidate_matches_todays_path_for_a_table_of_cases \
        "delete the test: it compares with GovState::adjust_usage_exact_async's custody path (C2X's file); its rows stay frozen in ported_corrections::the_c1_table_s_rows_are_frozen"
    cut "$K/governance/batch/tests/ported_corrections.rs" todays_path_produces_the_frozen_table \
        "delete the test (it calls GovState::correct_usage, deleted here); the_c1_table_s_rows_are_frozen keeps the table"
    note "ledger_correction.rs delete: designer (3) condition: C1/C2X carry retry-once, reused-id refused, key-delete settles corrections, with tests; freeze the C1 equivalence golden from the OLD path first (designer (5))"
    cut "$K/governance/mod.rs" GovState "drop the field \`recovery_book\` (recovery::RecoveryBook)"
    cut "$K/governance/state.rs" from_identity_cache "drop the recovery_book field init"
    at "$K/off_path/governance/ledger.rs" "use crate::governance::recovery::RecoveryChild;" \
        "drop the import (governance/recovery.rs is deleted here) and what used RecoveryChild in ledger.rs (rustc names it)"
    keep "$K/off_path/governance/ledger.rs" adjustment_slot "the cold correction (correction_candidate.rs) and ported_corrections.rs use it (designer CHANGE 8)"
    keep "$K/off_path/governance/ledger.rs" metering_lane "the admin usage view and the corrections read it"
    gone "$K/off_path/governance/runtime.rs" recovery_any_unsettled "THE SWITCH (E4: the exit check reads no recovery head)"
    gone "$K/off_path/governance/runtime.rs" recovery_custody_counts "THE SWITCH (E4)"
    del "$K/off_path/governance/runtime.rs" recovery_summarize_chains \
        raw_recovery_same_child raw_recovery_child_matches_template raw_recovery_identify_handoffs raw_recovery_stamp_origin
    at "$K/persistence/journal/foreign.rs" "fn confirm_original" \
        "confirm_original / replay_after: only the deleted recovery calls them (rustc names the dead set, with recovery_hooks.rs historical_replay_after, confirm_original_record)"
    at crates/busbar-kernel/tests/arch/lints.json '"RecoverySink"' "drop the off_path/governance/recovery.rs row (keep persistence/recovery_api.rs Store)"
    at crates/busbar-kernel/tests/arch/lints.json '"crates/busbar-kernel/src/governance/recovery.rs": {"once_dyn"' "drop the row"
    at "$K/snapshot/mod.rs" 'RECOVERY_ADOPTION_HELD_OPERATIONS' \
        "busbar_recovery_adoption_held_{total,operations}: drop here, catalogue.rs, the golden metric_catalogue_tests.rs rows, docs/observability.md, docs/admin-api.md"
    at "$K/diagnostics/mod.rs" 'For custody_full' "8030 GOVERNED_ADMISSION_PAUSED: rewrite without custody_full (the gate is gone)"
    at "$K/diagnostics/mod.rs" 'SHUTDOWN_DRAIN_INCOMPLETE = 9019' "rewrite 9019's text (no recovery custody at stop)"
    at "$K/diagnostics/mod.rs" 'SHUTDOWN_SPEND_UNPERSISTED = 9020' "rewrite 9020's text (no recovery custody at stop)"
    at "$K/diagnostics/mod.rs" 'STORE_COMMIT_FENCED_IN_DOUBT = 1011' "rewrite 1011's text (no recovery adoption)"
    note "docs/migration-1.6.md (the recovery paragraphs) -> the 9029 remedy; docs/configuration.md recovery settings"
    note "tests that attach a recovery sink (rustc names them): root units_admin/tests/adjust_staging_tests.rs (attach_recovery_sink), root tests/shutdown.rs"
}

# ---- main ----------------------------------------------------------------------------------------

[ -d "$WT/.git" ] || [ -f "$WT/.git" ] || die "$WT is not a git worktree"
case "$STEP" in D1|D2|D3|D4|D5|CHECK) ;; *) die "unknown step $STEP (D1..D5, CHECK)" ;; esac
parity
[ "$STEP" = CHECK ] && exit 0
if [ "$DRY" = 0 ] && [ -n "$(git -C "$WT" status --porcelain)" ]; then
    die "$STEP: the worktree is not clean (commit or stash first: a failed step is rolled back to HEAD)"
fi

run_step() {
    case "$STEP" in
        D1) step_d1 ;; D2) step_d2 ;; D3) step_d3 ;; D4) step_d4 ;; D5) step_d5 ;;
    esac
}

# Phase 1: every check, nothing written.
SPEC=$(mktemp "${TMPDIR:-/tmp}/d1-d5-spec.XXXXXX")
trap 'rm -f "$SPEC"' EXIT
PHASE=check
run_step
check_spec
echo "$STEP: every check passed"
if [ "$DRY" = 1 ]; then
    echo "$STEP: --check: nothing written. MANUAL (by name):"
    for line in "${MANUAL[@]}"; do echo "  - $line"; done
    exit 0
fi

# Phase 2: write. A failure after the first write puts the worktree back to HEAD (except a replay
# conflict, below, which is left for resolution).
rollback() {
    echo "d1-d5: $STEP failed after its first write: putting $WT back to HEAD" >&2
    git -C "$WT" reset -q --hard HEAD
    git -C "$WT" clean -fdq
}
KEEP_TREE=0
DELS=$(mktemp "${TMPDIR:-/tmp}/d1-d5-dels.XXXXXX")
trap 'status=$?; rm -f "$SPEC" "$DELS"; if [ $status -ne 0 ] && [ "$KEEP_TREE" = 0 ]; then rollback; fi' EXIT
MANUAL=()
PHASE=apply
run_step
apply_dels
echo "$STEP: $REMOVED lines in whole files removed"
PATCH="$WT/tools/money-deletion/manual/$STEP.patch"
if [ "$REPLAY" = 1 ] && [ -f "$PATCH" ]; then
    git -C "$WT" add -A -- . ':(exclude)tools/money-deletion'
    if git -C "$WT" apply --3way --whitespace=nowarn "$PATCH"; then
        echo "$STEP: REPLAYED the recorded MANUAL hunks (tools/money-deletion/manual/$STEP.patch): the step is in the index"
        echo "$STEP: re-read the MANUAL list below against the result, then: cargo fmt --all; commit."
    else
        KEEP_TREE=1
        echo "d1-d5: $STEP: the recorded MANUAL hunks did not merge cleanly; the by-name half is applied" >&2
        echo "d1-d5: $STEP: resolve the conflicts (git diff --name-only --diff-filter=U) by the MANUAL list below, then commit" >&2
        for line in "${MANUAL[@]}"; do echo "  - $line" >&2; done
        exit 3
    fi
else
    echo "$STEP: MANUAL (hunks in kept files, each anchored by name; re-read each before editing):"
fi
for line in "${MANUAL[@]}"; do echo "  - $line"; done
[ "$REPLAY" = 1 ] && [ -f "$PATCH" ] || echo "$STEP: next: cargo fmt --all; do the MANUAL edits; commit; push; CI."
