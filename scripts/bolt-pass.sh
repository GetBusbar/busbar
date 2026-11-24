#!/usr/bin/env bash
# bolt-pass.sh — post-link binary layout optimization (LLVM BOLT) for a busbar release binary.
#
# WHAT THIS IS. PGO (scripts/pgo-build.sh) decides layout from compiler instrumentation; BOLT
# re-lays-out the LINKED binary from a sampled hardware profile, which sees what the compiler
# cannot: the final inlined, linked code at its real addresses. Measured on an aarch64 (Graviton)
# host against the emit-relocs release binary, this exact recipe delivered +38% req/s on the
# benchmark mix (92,046 vs 66,723 req/s, zero failed requests) with iTLB-load-misses down 83%.
#
# THE DIVISION OF LABOUR, STATED HONESTLY. GitHub-hosted runners expose no usable PMU, so
# `perf record` cannot sample there. The RECORDING half of this pass therefore runs on real
# hardware (the EC2 benchmark host): plain cycles sampling — Graviton has no LBR, and SPE branch
# stacks are not available to perf there, which is why the conversion below passes `-nl`
# (no-LBR mode). The REWRITE half (perf2bolt + llvm-bolt) needs no PMU and runs anywhere the
# tools exist, GitHub runners included — the removed bolt-pass.yml orchestrates that half.
#
# FAIL-CLOSED, NO KNOBS. The BOLT flags below are the proven recipe and they are constants, not
# options. Every precondition that has an observed failure behind it is checked loudly:
#   * the input binary MUST carry relocations (.rela.text / .rel.text). Linked without
#     --emit-relocs, llvm-bolt on aarch64 exits green and emits a binary that SEGFAULTS — the
#     silent kind of broken this script exists to make impossible. pgo-build.sh links every Linux
#     release binary with --emit-relocs precisely so this check passes on real release bytes.
#   * the profile must be non-empty, the tools must exist, and the OUTPUT binary must actually
#     execute (`--build-info`, which needs no config and exits 0) before success is declared —
#     which also means this script must run on a host of the binary's own architecture.
#
# THE PROFILE FLOOR, AND WHY `[ -s ]` WAS NOT ONE. The only thing this script used to require of a
# BOLT profile was that the file be non-empty — one byte cleared it. That is the same vacuous pass
# the relocation guard above exists to refuse, one input over: a profile with a handful of rows makes
# every flag below a no-op on all but a few functions, llvm-bolt exits 0, the output executes, and an
# essentially UNOPTIMIZED binary ships wearing the +38% claim. The failure is silent by construction,
# because a BOLTed binary built from a near-empty profile behaves exactly like a correct one — just
# slower. So the profile is now held to a FLOOR of real content ([`MIN_PROFILE_ROWS`] sampled rows
# over [`MIN_PROFILE_FUNCS`] distinct functions).
#
# Usage:
#   scripts/bolt-pass.sh --binary <path> (--yaml <path> | --fdata <path> | --perf-data <path>) --out <path>
#
#   --binary     the emit-relocs release binary to optimize
#   --yaml       THE RELEASE INPUT: a committed BOLT YAML profile (release/bolt/<target>.yaml),
#                recorded by the CI training job with `llvm-bolt -instrument` over the same workload
#                PGO trains on (scripts/pgo-workload.sh). YAML carries per-block hashes, so the
#                rewrite runs with -infer-stale-profile: functions that changed since the recording
#                are matched by block hash instead of being dropped, and the output stays a pure
#                function of (binary, committed profile, pinned llvm-bolt) - reproducible, OR
#   --fdata      a BOLT profile already converted on the recording host, OR
#   --perf-data  a raw `perf record` capture; the perf2bolt conversion runs here instead
#   --out        where the optimized binary is written
#
#   scripts/bolt-pass.sh --ship <target> --binary <path> --out <path> --evidence-dir <dir>
#
#   --ship       THE RELEASE STEP, for every builder of the shipped bytes (busbar-release build, the
#                oracle's candidate build, the benchmark build): the committed
#                release/bolt/<target>.yaml is the profile (as --yaml), the llvm-bolt in use must
#                be the version release/bolt/<target>.manifest records (two BOLT versions lay out
#                the same input differently), the unstripped rewrite is kept as
#                <dir>/busbar.symbols (same build-id: crash addresses symbolize against it), --out
#                receives the `strip --strip-all` bytes (the symbol table and .rela.* the
#                emit-relocs link kept only so BOLT could run), which must execute, and
#                <dir>/busbar.bolt-applied records the version and the profile digest.
#
# Requires: llvm-bolt + perf2bolt (Ubuntu 24.04: the `bolt-20` package; detection below also scans
# /usr/lib/llvm-*/bin for installs that never symlinked into /usr/bin), readelf (binutils), and
# GNU mv (the Linux publication step uses -T to refuse a directory at the final output path).
set -euo pipefail
cd "$(dirname "$0")/.."

# ── THE PROFILE FLOOR ────────────────────────────────────────────────────────────────────────────
# A BOLT no-LBR fdata row is `<flags> <function> <offset> … <count>`; the rows ARE the samples, so
# their number is how much the rewrite has to go on and the distinct function count is how much of
# the binary it can reach. Both are `readonly` with no environment override, for the same reason
# every other floor in this tree is: a floor a caller can lower is a floor a caller can turn off,
# and the caller here is a release workflow.
#
# The numbers are deliberately LOW. This is not a quality bar on the capture — that would need a
# calibration against real recordings this script cannot see. It is the "did anything actually get
# recorded" bar: it must refuse an empty capture, a one-row capture and a capture that saw a single
# function spin, and it must not second-guess a legitimately short benchmark run.
readonly MIN_PROFILE_ROWS=100
readonly MIN_PROFILE_FUNCS=10

die() {
  echo "[bolt-pass] ############################################################" >&2
  echo "[bolt-pass] # FAILED (FAIL-CLOSED): $*" >&2
  echo "[bolt-pass] # No optimized binary was published. Fix the cause and re-run;" >&2
  echo "[bolt-pass] # the un-BOLTed release binary remains valid to ship as-is." >&2
  echo "[bolt-pass] ############################################################" >&2
  exit 1
}
log() { echo "[bolt-pass] $*"; }

# assert_profile <path> — check the profile supplied to the rewrite.
# Prints the reason and returns 1 on refusal; prints the measurement and returns 0 on acceptance.
assert_profile() {
  local f="$1" rows funcs
  if [ ! -f "$f" ]; then
    echo "BOLT profile at $f does not exist"; return 1
  fi
  if [ ! -s "$f" ]; then
    echo "BOLT profile at $f is empty - an empty profile makes every BOLT flag a no-op and ships an unoptimized binary as an optimized one"
    return 1
  fi
  # A row is any non-blank, non-comment line. The FUNCTION is the field a no-LBR fdata row carries
  # after its flags; counting distinct values of it is what separates "the capture saw the program"
  # from "the capture saw one function spin".
  if [ "${2:-fdata}" = yaml ]; then
    # A YAML profile's samples are its blocks (`- bid:` rows with counts); its reach is its
    # `functions:` entries (`- name:` rows). Same floors, same meaning.
    rows="$(grep -cE '^[[:space:]]*- bid:' "$f" || true)"; rows="${rows:-0}"
    funcs="$(grep -E '^[[:space:]]*- name:' "$f" | sort -u | wc -l | tr -d ' ')"
  else
  rows="$(grep -cvE '^[[:space:]]*(#|$)' "$f" || true)"; rows="${rows:-0}"
  funcs="$(grep -vE '^[[:space:]]*(#|$)' "$f" | awk '{ for (i = 1; i <= NF; i++) if ($i !~ /^[0-9]+$/) { print $i; break } }' | sort -u | wc -l | tr -d ' ')"
  fi
  funcs="${funcs:-0}"
  if [ "$rows" -lt "$MIN_PROFILE_ROWS" ]; then
    echo "BOLT profile at $f carries $rows sampled row(s), floor is $MIN_PROFILE_ROWS. A near-empty profile is not an empty file: llvm-bolt exits 0, the output executes, and an essentially UNOPTIMIZED binary ships wearing the measured +38%. Non-empty was never the same as usable."
    return 1
  fi
  if [ "$funcs" -lt "$MIN_PROFILE_FUNCS" ]; then
    echo "BOLT profile at $f names $funcs distinct function(s), floor is $MIN_PROFILE_FUNCS. A capture that saw one function spin cannot lay out a binary; the rewrite would be a no-op everywhere else and would still report success."
    return 1
  fi
  echo "profile floor: $rows sampled row(s) over $funcs distinct function(s) (floors $MIN_PROFILE_ROWS/$MIN_PROFILE_FUNCS)"
  return 0
}

BINARY="" FDATA="" PERF_DATA="" YAML="" OUT="" SHIP="" EVIDENCE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --binary)    BINARY="${2:?--binary needs a path}"; shift 2 ;;
    --yaml)      YAML="${2:?--yaml needs a path}"; shift 2 ;;
    --fdata)     FDATA="${2:?--fdata needs a path}"; shift 2 ;;
    --perf-data) PERF_DATA="${2:?--perf-data needs a path}"; shift 2 ;;
    --out)       OUT="${2:?--out needs a path}"; shift 2 ;;
    --ship)      SHIP="${2:?--ship needs a release target}"; shift 2 ;;
    --evidence-dir) EVIDENCE="${2:?--evidence-dir needs a directory}"; shift 2 ;;
    *) die "unknown argument '$1' (usage: bolt-pass.sh --binary <path> (--yaml <path> | --fdata <path> | --perf-data <path> | --ship <target> --evidence-dir <dir>) --out <path>)" ;;
  esac
done
[ -n "$BINARY" ] || die "--binary is required"
[ -n "$OUT" ] || die "--out is required"
if [ -n "$SHIP" ]; then
  [ -z "$YAML$FDATA$PERF_DATA" ] || die "--ship takes its profile from release/bolt/$SHIP.yaml; pass no other profile"
  [ -n "$EVIDENCE" ] || die "--ship requires --evidence-dir"
  YAML="release/bolt/$SHIP.yaml"
  [ -f "$YAML" ] || die "--ship $SHIP: no committed BOLT profile at $YAML"
  WANT_BOLT="$(sed -n 's/^llvm_bolt_version=//p' "release/bolt/$SHIP.manifest" 2>/dev/null)"
  [ -n "$WANT_BOLT" ] || die "release/bolt/$SHIP.manifest must record llvm_bolt_version"
else
  [ -z "$EVIDENCE" ] || die "--evidence-dir belongs to --ship"
fi
# Exactly one profile source: two would mean this script silently chose, and choosing is a knob.
SOURCES=0
for v in "$YAML" "$FDATA" "$PERF_DATA"; do [ -n "$v" ] && SOURCES=$((SOURCES + 1)); done
[ "$SOURCES" -eq 1 ] || die "exactly one of --yaml, --fdata or --perf-data is required (got $SOURCES)"
[ -f "$BINARY" ] || die "no binary at $BINARY"

# ── tool detection ──────────────────────────────────────────────────────────────────────────────
# PATH first; otherwise scan the versioned LLVM trees (/usr/lib/llvm-NN/bin) and versioned names
# (/usr/bin/<tool>-NN), highest version winning — Ubuntu's bolt-NN packages install the real
# binaries under /usr/lib/llvm-NN/bin and do not always land an unversioned name on PATH.
find_tool() { # find_tool <name> -> path on stdout, empty if absent
  local name="$1" hit
  hit="$(command -v "$name" 2>/dev/null || true)"
  if [ -z "$hit" ]; then
    # shellcheck disable=SC2012  # fixed system globs (no exotic filenames); ls -1 | sort -V is the version pick
    hit="$(ls -1 /usr/lib/llvm-*/bin/"$name" /usr/bin/"$name"-[0-9]* 2>/dev/null | sort -V | tail -n 1 || true)"
  fi
  printf '%s' "$hit"
}
LLVM_BOLT="${BUSBAR_LLVM_BOLT:-$(find_tool llvm-bolt)}"
[ -n "$LLVM_BOLT" ] || die "llvm-bolt not found on PATH or under /usr/lib/llvm-*/bin. On Ubuntu 24.04: apt-get install bolt-20 (provides /usr/lib/llvm-20/bin/llvm-bolt and perf2bolt)."
if [ -n "$PERF_DATA" ]; then
  PERF2BOLT="$(find_tool perf2bolt)"
  [ -n "$PERF2BOLT" ] || die "perf2bolt not found on PATH or under /usr/lib/llvm-*/bin. On Ubuntu 24.04: apt-get install bolt-20 (provides /usr/lib/llvm-20/bin/llvm-bolt and perf2bolt)."
fi
command -v readelf >/dev/null 2>&1 || die "readelf not found (install binutils) - the relocation guard below cannot run without it, and running without the guard is how a segfaulting binary ships green"
log "llvm-bolt: $LLVM_BOLT"
if [ -n "$SHIP" ]; then
  HAVE_BOLT="$("$LLVM_BOLT" --version | sed -n 's/^.*LLVM version \([0-9][0-9.]*\).*$/\1/p' | head -1)"
  [ "$HAVE_BOLT" = "$WANT_BOLT" ] || die "$LLVM_BOLT is LLVM $HAVE_BOLT, but $YAML was recorded with $WANT_BOLT (set BUSBAR_LLVM_BOLT to the pinned llvm-bolt)"
fi

# ── THE SEGFAULT GUARD: refuse a binary linked without --emit-relocs ────────────────────────────
# llvm-bolt does not fail on such a binary; it produces one that crashes at runtime (observed on
# aarch64). The relocation sections are the difference, so their absence is a hard refusal here,
# before any rewrite happens. Both spellings are accepted: .rela.text (RELA targets - x86_64,
# aarch64) and .rel.text, so the guard cannot false-negative on a REL-flavoured ELF.
if ! readelf -S "$BINARY" | grep -Eq '\.rela?\.text'; then
  die "$BINARY carries no .rela.text/.rel.text section, i.e. it was NOT linked with --emit-relocs. BOLT over such a binary emits output that segfaults on aarch64 while llvm-bolt itself exits green. Rebuild via scripts/pgo-build.sh (or busbar-release build, the release tooling), which links every Linux release binary with -Clink-arg=-Wl,--emit-relocs for exactly this reason."
fi
log "relocation guard: $BINARY carries relocation sections (emit-relocs link confirmed)"

WORK="$(mktemp -d)"
STAGE=""
trap 'rm -rf "$WORK"; if [ -n "$STAGE" ]; then rm -rf "$STAGE"; fi' EXIT

# ── profile: convert the raw capture if that is what arrived ────────────────────────────────────
# `-nl`: treat the capture as plain-cycles samples, no LBR - the only mode the recording host
# supports (see the header). Without it perf2bolt looks for branch-stack data the capture does not
# have and produces a useless profile.
if [ -n "$PERF_DATA" ]; then
  [ -s "$PERF_DATA" ] || die "perf capture at $PERF_DATA is missing or empty"
  FDATA="$WORK/profile.fdata"
  log "converting $PERF_DATA -> $FDATA (perf2bolt -nl)"
  "$PERF2BOLT" -nl -p "$PERF_DATA" -o "$FDATA" "$BINARY" \
    || die "perf2bolt conversion failed - most commonly the capture was recorded against a DIFFERENT build of the binary; record and rewrite must use the same bytes"
fi
if [ -n "$YAML" ]; then
  FDATA="$YAML"
  FLOOR_REPORT="$(assert_profile "$FDATA" yaml)" || die "$FLOOR_REPORT"
  # Stale matching applies only to YAML (it needs the recorded block hashes).
  STALE_FLAGS=(-infer-stale-profile)
else
  FLOOR_REPORT="$(assert_profile "$FDATA")" || die "$FLOOR_REPORT"
  STALE_FLAGS=()
fi
log "$FLOOR_REPORT"

# ── the rewrite: the exact proven recipe, no variations ─────────────────────────────────────────
#   -reorder-blocks=ext-tsp    basic-block layout by extended TSP over the measured edge counts
#   -reorder-functions=cdsort  function order by call-distance sort (hot callers adjacent)
#   -split-functions           move never-sampled tails of hot functions out of line
#   -split-all-cold            and every fully-cold function too, shrinking the hot text that has
#                              to fit in iTLB (the -83% iTLB-load-misses is this line's work)
#   -infer-stale-profile       (--yaml only) match functions changed since the recording by block
#                              hash rather than discarding their profile
#   -use-gnu-stack             reuse the PT_GNU_STACK slot instead of growing the program-header
#                              table, which not every loader tolerates moving
log "rewriting $BINARY -> $OUT"
# Keep the final path untouched until the existing execution check succeeds. Staging in its
# directory makes publication a same-filesystem rename, including when replacing an older output.
[ ! -d "$OUT" ] || die "--out names a directory: $OUT"
STAGE="$(mktemp -d "$(dirname "$OUT")/.busbar-bolt.XXXXXX")"
STAGED="$STAGE/$(basename "$OUT")"
"$LLVM_BOLT" "$BINARY" -data "$FDATA" -o "$STAGED" \
  -reorder-blocks=ext-tsp \
  -reorder-functions=cdsort \
  -split-functions \
  -split-all-cold \
  -use-gnu-stack \
  ${STALE_FLAGS[@]+"${STALE_FLAGS[@]}"} \
  || die "llvm-bolt rewrite failed"
[ -s "$STAGED" ] || die "llvm-bolt exited 0 but produced nothing at $STAGED"
chmod +x "$STAGED"

# ── POSITIVE VERIFICATION: the output must EXECUTE before success is declared ───────────────────
# The observed failure mode is precisely a green rewrite whose output crashes, so an exit-0 from
# llvm-bolt proves nothing. `--build-info` needs no config, no network and no state (it prints the
# build-provenance stamp and exits 0), which makes it the minimal real execution of the rewritten
# startup path. This requires running on the binary's own architecture - deliberate, not a bug.
# A bare filename must exec as a path, never resolve via PATH lookup.
case "$STAGED" in */*) RUN="$STAGED" ;; *) RUN="./$STAGED" ;; esac
INFO="$("$RUN" --build-info)" \
  || die "the staged BOLTed binary at $STAGED failed to execute --build-info. This is the segfault signature; the output is broken and MUST NOT ship. (If the failure is exec-format, this host is not the binary's architecture - run the pass on a matching host.)"
[ -n "$INFO" ] || die "the BOLTed binary executed but printed an empty build-provenance stamp"
if [ -n "$SHIP" ]; then
  mkdir -p "$EVIDENCE"
  cp "$STAGED" "$EVIDENCE/busbar.symbols"
  strip --strip-all -o "$STAGED.stripped" "$STAGED" || die "strip --strip-all of the rewrite failed"
  "$STAGED.stripped" --build-info >/dev/null || die "the stripped BOLTed binary does not execute"
  mv -f "$STAGED.stripped" "$STAGED"
  printf 'llvm_bolt_version=%s\nprofile_sha256=%s\n' "$HAVE_BOLT" \
    "$( (sha256sum "$YAML" 2>/dev/null || shasum -a 256 "$YAML") | cut -d' ' -f1)" > "$EVIDENCE/busbar.bolt-applied"
fi
mv -fT "$STAGED" "$OUT"
log "verified: $OUT executes (build: $INFO)"
log "done: $OUT"
echo "$OUT"
