#!/usr/bin/env bash
# testing/fleet-fixtures/lib.sh — the shared machinery of the plugin FUNCTIONAL gate.
#
# Probes record results; the verdict reader decides whether the run passed.
#
# The release gate proved a design: every check appends exactly one row to a ledger and NEVER
# controls flow; a single verdict step diffs the ledger against the list of ids that were OWED and
# is the only place anything is decided. That inversion is what makes three properties true at once
# and it is why this file copies it rather than inventing a second style:
#
#   * NO PROBE CAN MASK ANOTHER. A probe that fails records FAIL and returns; the next probe still
#     runs. "the auth exchange failed" never hides "and the store did not persist either".
#   * A PROBE THAT COULD NOT RUN IS NOT A PASS. The verdict knows which ids were owed (the kinds
#     the caller asked for), so an id with no row is `did not run` — RED, in its own column,
#     distinct from PASS. A step that dies in its preamble produces silence, and silence used to
#     read as green.
#   * ZERO ROWS IS RED. A functional gate that passes because it exercised nothing is the exact
#     "green-having-run-nothing" failure the audit named; verdict.sh checks for it by name.
#
# WHY THE LOGIC LIVES HERE AND NOT INLINE IN the removed plugin-functional.yml. Same reason as the release
# gate: a check nobody can run on a laptop is a check nobody exercises against a real artifact
# before trusting it. Every probe that sources this file is runnable directly with
# BUSBAR_BIN, PLUGIN_DIR and LEDGER set. A probe that has never executed is a guess.
set -uo pipefail

# ── Ledger ──────────────────────────────────────────────────────────────────────────────────────
# TSV: <id> <TAB> PASS|FAIL|SKIP <TAB> <title> <TAB> <detail>. Tabs/newlines are stripped from the
# free-text fields because one stray tab silently corrupts every downstream column — the invisible
# degradation this whole approach exists to refuse.
: "${LEDGER:=${RUNNER_TEMP:-/tmp}/plugin-functional-ledger.tsv}"
export LEDGER
mkdir -p "$(dirname "$LEDGER")"
[ -f "$LEDGER" ] || : > "$LEDGER"

# GATE_NAME, not a hardcoded "plugin-functional": these annotations are what a reader sees in the
# Actions summary, and verdict.sh already names the gate from this variable. The shadow oracle sources
# this same file, so every one of its FAIL rows was annotating itself as a plugin gate it is not.
record() {  # record <id> <PASS|FAIL|SKIP> <title> <detail>
  local id="$1" status="$2" title="$3" detail="${4:-}"
  title="$(printf '%s' "$title" | tr '\t\n' '  ')"
  detail="$(printf '%s' "$detail" | tr '\t\n' '  ')"
  printf '%s\t%s\t%s\t%s\n' "$id" "$status" "$title" "$detail" >> "$LEDGER"
  case "$status" in
    PASS) printf 'PASS  %-40s %s\n' "$id" "$title" ;;
    FAIL)
      printf 'FAIL  %-40s %s\n' "$id" "$title"
      printf '      %s\n' "$detail"
      echo "::error title=${GATE_NAME:-plugin-functional} ${id}::${title} — ${detail}"
      ;;
    SKIP)
      printf 'SKIP  %-40s %s\n' "$id" "$title"
      printf '      %s\n' "$detail"
      echo "::warning title=${GATE_NAME:-plugin-functional} ${id} DID NOT VERIFY::${title} — ${detail}"
      ;;
  esac
}

# ── Background process bookkeeping ──────────────────────────────────────────────────────────────
# Every busbar/mock/fixture pid a probe launches goes here so the EXIT trap can reap it. Without a
# single reaper a probe that fails mid-way leaves busbar holding the listen port and the NEXT probe
# reports a false PASS against the wrong process — the port-not-free trap the consumer-verify
# workflow documents at length.
FIXTURE_PIDS=()
_reap_fixtures() {
  local pid active failed=0 n
  active=" $(jobs -pr | tr '\n' ' ') "
  for pid in "${FIXTURE_PIDS[@]:-}"; do
    [ -n "${pid:-}" ] || continue
    # A previously waited PID can be reused; only this shell's current jobs may be signalled.
    case "$active" in *" $pid "*) kill "$pid" 2>/dev/null || true ;; esac
  done
  for pid in "${FIXTURE_PIDS[@]:-}"; do
    [ -n "${pid:-}" ] || continue
    case "$active" in
      *" $pid "*)
        n=0
        while kill -0 "$pid" 2>/dev/null && [ "$n" -lt 40 ]; do sleep 0.1; n=$((n+1)); done
        if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid" 2>/dev/null || true; fi
        n=0
        while kill -0 "$pid" 2>/dev/null && [ "$n" -lt 40 ]; do sleep 0.1; n=$((n+1)); done
        if kill -0 "$pid" 2>/dev/null; then
          echo "fixture child $pid did not exit after forced cleanup" >&2; failed=1; continue
        fi
        ;;
    esac
    wait "$pid" 2>/dev/null || true
  done
  return "$failed"
}
trap 'fixture_cleanup_status=$?; _reap_fixtures || { [ "$fixture_cleanup_status" -ne 0 ] || fixture_cleanup_status=1; }; exit "$fixture_cleanup_status"' EXIT

track_pid() { FIXTURE_PIDS+=("$1"); }

# ── HTTP helpers ────────────────────────────────────────────────────────────────────────────────
# Every outbound call carries a timeout: a TCP connection that is accepted and never answered hangs,
# and a hang is the one outcome that is neither red nor green until the job timeout fires.
wait_for_http() {  # wait_for_http <url> <max-seconds> — returns 0 the moment it answers 2xx/3xx
  local url="$1" max="${2:-30}" i=0
  while [ "$i" -lt "$max" ]; do
    if curl -fsS -m 3 -o /dev/null "$url" 2>/dev/null; then return 0; fi
    sleep 1; i=$((i + 1))
  done
  return 1
}

# THE PORT MUST BE PROVEN FREE BEFORE A PROBE BINDS IT. Probing a port something else already
# answers on returns a cheerful 200 from the wrong process while the thing under test is dead. This
# happened while consumer-verify was being written and briefly reported a bundle healthy that had
# exited 1. Refuse to proceed rather than risk a false PASS.
#
# THE QUESTION IS BINDABILITY, NOT HTTP, and asking it in HTTP got the wrong answer for the cases
# that matter. An HTTP GET calls a port free whenever no 2xx/3xx comes back within the timeout, and
# three different things produce that: nothing is listening (free — correct), something is bound and
# does not speak HTTP or does not answer at all (NOT free — a gRPC or voice listener, or a process
# wedged mid-shutdown), and something is bound and still starting (NOT free — the previous probe's
# busbar, which is exactly the process this guard exists to notice). The last two are the ones the
# guard was written for, and it read both as FREE, after which the probe bound nothing, talked to the
# stale process, and reported on it. The teardown waits in the oracle's script cells have the same
# dependence in reverse: they spin until the port reads free, and an HTTP probe let them stop
# spinning while the old busbar still held the socket.
#
# A TCP connect answers the question that was actually being asked. Connection refused means nothing
# is accepting, which is the only thing that makes the port bindable; a completed connect means
# something is, whatever protocol it goes on to speak or fail to speak.
#
# Return contract unchanged: 0 = free, non-zero = in use.
#
# The connect is bash's own (/dev/tcp), bounded at 1 s where `timeout` exists. A refusal is the free
# case; a completed connect, a timeout (a filtered or wedged listener still holds the port) or any
# other error is in-use: unknown is not free. LC_ALL=C keeps the refusal message unlocalised.
assert_port_free() {  # assert_port_free <port>
  local port="$1" err bound=""
  command -v timeout >/dev/null 2>&1 && bound="timeout 1"
  err="$(LC_ALL=C $bound bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' assert_port_free "$port" 2>&1)" \
    && return 1
  case "$err" in
    *"Connection refused"*) return 0 ;;
    *) return 1 ;;
  esac
}

# ── Oracle mock control-file writes (atomic + confirmed) ──────────────────────────────────────────
# The corpus `mock` re-reads its control file on every request. A plain
# `> "$CONTROL"` truncates the file in place, so a request that lands mid-write can observe an EMPTY
# file -- and the mock now holds its last-known verb rather than treat that as "no outage", but the
# writer side of that contract is: never let a reader observe a partial write in the first place.
# Every writer of that file goes through these two functions:
#   * the write is temp-file-beside-then-rename (atomic on the same filesystem: a reader either sees
#     the old, complete content or the new, complete content, never a torn mix);
#   * the write is CONFIRMED by polling the mock's own `GET /__control` echo before the caller is
#     allowed to fire the cell's request that depends on it -- a write nobody can prove landed is not
#     a write.
oracle_write_control() {  # oracle_write_control <control-file> <mock-port> <value>
  local file="$1" port="$2" val="$3" tmp got i=0
  tmp="$(mktemp "${file}.XXXXXX")" || return 1
  printf '%s' "$val" >"$tmp" || { rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$file" || { rm -f "$tmp"; return 1; }
  while [ "$i" -lt 100 ]; do
    got="$(curl -sS -m 2 "http://127.0.0.1:${port}/__control" 2>/dev/null | jq -r '.raw // empty' 2>/dev/null)"
    [ "$got" = "$val" ] && return 0
    sleep 0.02; i=$((i + 1))
  done
  echo "oracle_write_control: mock on port ${port} never echoed the write to ${file} (wrote '${val}', last saw '${got}')" >&2
  return 1
}

oracle_clear_control() {  # oracle_clear_control <control-file> <mock-port>
  local file="$1" port="$2" got i=0
  rm -f "$file"  # unlink is already atomic: no reader ever observes a partially-removed file
  while [ "$i" -lt 100 ]; do
    got="$(curl -sS -m 2 "http://127.0.0.1:${port}/__control" 2>/dev/null | jq -r '.raw // empty' 2>/dev/null)"
    [ -z "$got" ] && return 0
    sleep 0.02; i=$((i + 1))
  done
  echo "oracle_clear_control: mock on port ${port} still echoes a control value for ${file} after removal (last saw '${got}')" >&2
  return 1
}

# ── Binary / plugin resolution ──────────────────────────────────────────────────────────────────
# macOS quarantines anything curl downloaded; without clearing it the runner refuses to exec the
# binary and the failure looks like a busbar defect rather than a Gatekeeper attribute.
declaw() {  # declaw <path> — strip the macOS quarantine xattr if present
  command -v xattr >/dev/null 2>&1 && xattr -dr com.apple.quarantine "$1" 2>/dev/null || true
}

libext() { case "$(uname -s)" in Darwin) echo dylib ;; *) echo so ;; esac; }
