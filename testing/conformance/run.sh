#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Canonical conformance runner. Fleet tooling copies this file from the selected core pin.
#
# THE CONFORMANCE CHECK: every official suite this repo owns, run against the assembled
# host selected by trusted admission. `.busbar-ref` identifies its SDK, which must match
# that host's dependency vector. Core judges its own HEAD. Each suite produces one
# busbar.conformance.verdict/1 file for publication by the native CI job:
#
#     bash testing/conformance/run.sh            # every suite in testing/conformance/suites.tsv
#     bash testing/conformance/run.sh --selftest # the verdict judge bites on planted verdicts
#
# THE SUITE LIST is this repo's own `testing/conformance/suites.tsv` (not templated): one suite per
# line, `<suite-id><TAB><command>`; `#` starts a comment. The id is busbar's registry id
# (conformance/registry.toml). An optional `# tools: rust node` declaration names only the
# instruments these suites need; supported names are rust and node. Without it, provisioning
# follows the checkout's Cargo/toolchain ownership and also provides Node. The command runs
# from the repo root with:
#
#     CONFORMANCE_SUITE  the suite id
#     CONFORMANCE_OUT    an empty directory; the command MUST write $CONFORMANCE_OUT/verdict.json
#     BUSBAR_CHECKOUT    the assembled host checkout
#     BUSBAR_PIN         the actual assembled host sha (not its SDK source revision)
#     CARGO_TARGET_DIR   this repo's target/ (the subject builds there)
#
# and Node at testing/conformance/tools.sh's pin on PATH. Rust workspaces also receive the Rust
# toolchain declared by their own rust-toolchain[.toml]. Its verdict states `suite`, `status`
# (pass|fail|not-run), `armed`, and may state `standard`, `plan`, `spec_version`, `reason`. A command
# keeps the suite's three legs: the control (a known-good third-party peer) always runs, the negative
# control (a deliberately broken peer) must grade red, and the subject is armed or red. `pass` means
# all three held. Verdicts contain small metadata, not embedded reports: raw JSON is limited to 1 MiB.
#
# THIS SCRIPT then holds each verdict to the schema (an absent, unreadable or mismatched verdict is
# `fail`, never skipped), stamps what the suite's freshness is judged by (`repo`, `commit`,
# `core_pin`, `run_id`, `evidence`: the native CI job or ModernCI move, `generated_at`) and writes it to
# target/conformance/verdicts/<id>.json, the check's output. A successful nonempty run also writes
# invocation.json binding its source inputs and verdict hashes; completed failed suites also carry
# their actual exit code. Importing PASS requires the job's green result and receipt exit zero.
# Exit 0 only when every suite passed; an empty list exits 0 and says so. Each suite gets CONFORMANCE_TIMEOUT_SECONDS (default 1800,
# valid range 1..86400); expiry refuses the verdict and terminates its complete process group.
# Core fetches get CONFORMANCE_FETCH_TIMEOUT_SECONDS (default 300, valid range 1..3600).
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$here" || exit 2
LIST="testing/conformance/suites.tsv"
OUT="$here/target/conformance"
MCI_URL="${MODERNCI_URL:-https://eu-central.modernci.dev}"

say() { printf 'conformance: %s\n' "$*" >&2; }

# judge <raw verdict> <suite id> <command rc> <out file>: the verdict as published, or exit 1.
judge() {
  python3 -I - "$@" <<'PY'
import json, sys, os, stat, datetime, urllib.parse, re
raw, suite, rc, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
SCHEMA = "busbar.conformance.verdict/1"
MAX_VERDICT_BYTES = 1024 * 1024
OPTIONAL_STRINGS = {"standard", "plan", "spec_version", "reason", "cert_id", "issuer", "expires"}
KEYS = {"schema", "suite", "status", "armed", "commit", "run_id", "evidence", "generated_at",
        "repo", "core_pin"} | OPTIONAL_STRINGS
class VerdictInputError(ValueError):
    pass

def read_verdict(path):
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise VerdictInputError("verdict.json is not a regular file")
    # The path can change between stat and open. Open without waiting for a
    # stream peer and check the actual descriptor before reading any bytes.
    def open_nowait(name, flags):
        return os.open(name, flags | os.O_NONBLOCK | os.O_NOCTTY)
    with open(path, "rb", opener=open_nowait) as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise VerdictInputError("verdict.json is not a regular file")
        if before.st_size > MAX_VERDICT_BYTES:
            raise VerdictInputError(f"verdict.json exceeds the {MAX_VERDICT_BYTES}-byte limit")
        payload = stream.read(MAX_VERDICT_BYTES + 1)
        if len(payload) > MAX_VERDICT_BYTES:
            raise VerdictInputError(f"verdict.json exceeds the {MAX_VERDICT_BYTES}-byte limit")
        after = os.fstat(stream.fileno())
        if len(payload) < before.st_size:
            raise VerdictInputError("verdict.json returned a short read")
        if (len(payload) != before.st_size or after.st_size != before.st_size
                or after.st_mtime_ns != before.st_mtime_ns
                or after.st_ctime_ns != before.st_ctime_ns):
            raise VerdictInputError("verdict.json changed while being read")
    return json.loads(payload)

def refuse(why):
    return {"suite": suite, "status": "fail", "armed": True,
            "reason": "the suite wrote no valid verdict: " + why}
def check(v):
    if not isinstance(v, dict):
        return "verdict.json is not an object"
    if v.get("suite") != suite:
        return f"verdict names suite {v.get('suite')!r}, filed under {suite!r}"
    extra = set(v) - KEYS
    if extra:
        return f"verdict carries unknown fields {sorted(extra)}"
    for field in sorted(OPTIONAL_STRINGS):
        if field in v and not isinstance(v[field], str):
            return f"{field} is not a string"
    if v.get("schema", SCHEMA) != SCHEMA:
        return f"verdict states schema {v.get('schema')!r}, not {SCHEMA!r}"
    if v.get("status") not in ("pass", "fail", "not-run"):
        return f"status {v.get('status')!r} is not pass|fail|not-run"
    if not isinstance(v.get("armed"), bool):
        return "armed is not a boolean"
    if v["armed"] is False and v["status"] != "not-run":
        return f"an unarmed verdict claims {v['status']}"
    if v["status"] == "pass" and rc != 0:
        return f"the verdict says pass but the command exited {rc}"
    return None
try:
    v = read_verdict(raw)
    why = check(v)
    if why:
        v = refuse(why)
except VerdictInputError as error:
    v = refuse(str(error))
except FileNotFoundError:
    v = refuse(f"no verdict.json (command exit {rc})")
except (OSError, ValueError, RecursionError) as e:
    v = refuse(f"verdict.json cannot be read: {type(e).__name__}")
env = os.environ
repo = env.get("MODERNCI_REPO") or env["CONF_REPO"]
head = env["CONF_HEAD"]
frm = env.get("MODERNCI_FROM") or env.get("CONF_BRANCH") or "dev"
expected = {"repo": repo, "commit": head, "core_pin": env["BUSBAR_PIN"]}
for field, value in expected.items():
    if field in v and v[field] != value:
        v = refuse(f"the suite's subject {field} is {v[field]!r}, expected {value!r}")
        break
v["schema"] = SCHEMA
v["repo"] = repo
v["commit"] = head
v["core_pin"] = env["BUSBAR_PIN"]
if env.get("CI_SERVER_HOST"):
    job, pipeline = env.get("CI_JOB_ID", ""), env.get("CI_PIPELINE_ID", "")
    url = env.get("CI_JOB_URL", "")
    expected_url = "https://" + env["CI_SERVER_HOST"] + "/" + repo + "/-/jobs/" + job
    if not all(re.fullmatch(r"[1-9][0-9]*", value) for value in (job, pipeline)) or url != expected_url:
        print("cannot publish conformance verdict: native CI job identity is missing or inconsistent", file=sys.stderr)
        sys.exit(1)
    v["run_id"] = f"gitlab:{repo}@{head}:pipeline:{pipeline}:job:{job}"
else:
    url = env["CONF_MCI_URL"].rstrip("/") + "/move?" + urllib.parse.urlencode({"repo": repo, "from": frm, "head": head})
    v["run_id"] = "modernci:" + repo + "@" + head + ":conformance"
v["evidence"] = url
v["generated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
try:
    with open(out, "w") as f:
        json.dump(v, f, indent=2, sort_keys=True)
        f.write("\n")
except OSError as error:
    print(f"cannot publish conformance verdict: {type(error).__name__}", file=sys.stderr)
    sys.exit(1)
print(v["status"], v.get("reason", ""))
sys.exit(0 if v["status"] == "pass" else 1)
PY
}

# Each bounded command owns a process group; argv stays separate from shell syntax.
run_bounded() {
  python3 -I - "$@" <<'PYTIMEOUT'
import ctypes, errno, os, signal, subprocess, sys, time
budget, label, *command = sys.argv[1:]
# Linux can adopt and reap orphaned grandchildren after their process group is terminated.
if sys.platform.startswith("linux"):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "cannot supervise command descendants")
process, pending_signal = None, 0

def signal_owned_group(signum):
    try:
        os.killpg(process.pid, signum)
    except ProcessLookupError:
        pass
    except PermissionError as error:
        # XNU killpg1 excludes SZOMB members and returns EPERM if a retained
        # group has no signalable members. A reaped leader alone is not proof:
        # refuse to suppress denied cleanup if any live descendant remains.
        # https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_sig.c
        if (sys.platform != "darwin" or error.errno != errno.EPERM
                or process.poll() is None):
            raise
        table = subprocess.check_output(
            ["/bin/ps", "-axo", "pgid=,stat="], text=True, timeout=1)
        rows = [line.split() for line in table.splitlines() if line.strip()]
        if not rows:
            raise RuntimeError("cannot establish completed process-group state")
        for row in rows:
            if len(row) != 2 or not row[0].isdigit() or not row[1]:
                raise RuntimeError("cannot parse process-group state")
            if int(row[0]) == process.pid and not row[1].startswith("Z"):
                raise

def interrupted(signum, frame):
    global pending_signal
    pending_signal = signum
    if process is not None:
        raise SystemExit(128 + signum)
signal.signal(signal.SIGTERM, interrupted)
signal.signal(signal.SIGINT, interrupted)
try:
    if pending_signal:
        sys.exit(128 + pending_signal)
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True)
    if pending_signal:
        sys.exit(128 + pending_signal)
    try:
        result = process.wait(timeout=int(budget))
    except subprocess.TimeoutExpired:
        print(f"conformance: {label} exceeded its time budget", file=sys.stderr)
        result = 124
    sys.exit(result)
finally:
    # A second cancellation cannot interrupt descendant cleanup.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if process is not None:
        signal_owned_group(signal.SIGTERM)
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
        signal_owned_group(signal.SIGKILL)
        process.wait(timeout=1)
        deadline = time.monotonic() + 1
        while True:
            try:
                child, _ = os.waitpid(-process.pid, os.WNOHANG)
            except ChildProcessError:
                break
            if child:
                continue
            if time.monotonic() >= deadline:
                print("conformance: command descendants could not be reaped", file=sys.stderr)
                sys.exit(2)
            time.sleep(0.01)
PYTIMEOUT
}

run_suite() {
  run_bounded "$SUITE_TIMEOUT" suite bash -c "$1"
}

# Bind a completed generation to this invocation, its exact control inputs and verdict bytes.
# The caller must separately require the job's actual successful result before importing it.
invocation_receipt() {
  python3 -I - "$1" "$W/invocation.json" "$OUT" "${2:-0}" <<'PYINVOCATION'
import datetime, hashlib, json, os, pathlib, subprocess, sys, uuid
phase, journal, output, exit_code = sys.argv[1:]
root = pathlib.Path.cwd()
def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def inputs():
    required = ("testing/conformance/run.sh", "testing/conformance/tools.sh", "testing/conformance/suites.tsv")
    optional = (".busbar-ref", "Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml",
                "testing/conformance/capabilities.py")
    return {name: digest(root / name) for name in required + optional if name in required or (root / name).is_file()}
try:
    if phase == "start":
        record = {"schema": "busbar.conformance.invocation/1", "invocation_id": uuid.uuid4().hex,
                  "repo": os.environ["CONF_REPO"], "commit": os.environ["CONF_HEAD"],
                  "core_pin": os.environ["BUSBAR_PIN"], "started_at": now(), "inputs": inputs()}
        pathlib.Path(journal).write_text(json.dumps(record, sort_keys=True) + "\n")
    else:
        record = json.loads(pathlib.Path(journal).read_text())
        head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
        if record["inputs"] != inputs() or record["commit"] != head:
            raise ValueError("source or conformance inputs changed during the invocation")
        verdicts = pathlib.Path(output) / "verdicts"
        record.update(exit_code=int(exit_code), finished_at=now(), verdicts={p.name: digest(p) for p in sorted(verdicts.glob("*.json"))})
        if not record["verdicts"]:
            raise ValueError("no verdicts to publish")
        temporary = pathlib.Path(output) / ".invocation.json"
        temporary.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        os.replace(temporary, pathlib.Path(output) / "invocation.json")
except (OSError, ValueError, subprocess.CalledProcessError) as error:
    print(f"conformance: invocation receipt refused: {error}", file=sys.stderr)
    sys.exit(2)
PYINVOCATION
}

selftest() (
  unset CI_SERVER_HOST CI_JOB_ID CI_PIPELINE_ID CI_JOB_URL
  export MODERNCI_REPO=selftest/repo
  local t; t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
  export BUSBAR_PIN=0000000000000000000000000000000000000000 CONF_REPO=selftest/repo CONF_HEAD=1111111111111111111111111111111111111111 CONF_MCI_URL="$MCI_URL"
  local ok=0
  expect() { # expect <want rc> <name> <verdict text or -> <rc>
    local want="$1" name="$2" text="$3" rc="$4" got=0
    rm -f "$t/v.json"; [ "$text" = - ] || printf '%s' "$text" > "$t/v.json"
    judge "$t/v.json" s1 "$rc" "$t/out.json" >/dev/null || got=1
    if [ "$got" != "$want" ]; then echo "selftest FAILED: $name (exit $got, wanted $want)"; ok=1; else echo "  ok: $name"; fi
  }
  expect 0 "an armed pass is published" '{"suite":"s1","status":"pass","armed":true}' 0
  expect 0 "a verdict with certificate metadata is accepted" '{"suite":"s1","status":"pass","armed":true,"cert_id":"cert","issuer":"body","expires":"2030-01-01"}' 0
  python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); assert (v.get("cert_id"), v.get("issuer"), v.get("expires")) == ("cert", "body", "2030-01-01")' "$t/out.json" \
    || { echo "selftest FAILED: published certificate metadata"; ok=1; }
  expect 1 "a non-string optional field is red" '{"suite":"s1","status":"pass","armed":true,"standard":null}' 0
  expect 1 "no verdict file is red" - 0
  expect 1 "a verdict that is not JSON is red" 'nope' 0
  expect 1 "a verdict filed under another suite is red" '{"suite":"s2","status":"pass","armed":true}' 0
  expect 1 "an unarmed pass is red" '{"suite":"s1","status":"pass","armed":false}' 0
  expect 1 "a pass whose command failed is red" '{"suite":"s1","status":"pass","armed":true}' 1
  expect 1 "an unknown field is red" '{"suite":"s1","status":"pass","armed":true,"x":1}' 0
  expect 1 "another schema is red" '{"schema":"busbar.conformance.verdict/2","suite":"s1","status":"pass","armed":true}' 0
  expect 1 "a fail is red" '{"suite":"s1","status":"fail","armed":true}' 1
  expect 1 "not-run is red" '{"suite":"s1","status":"not-run","armed":false}' 3
  expect 1 "an older subject cannot be stamped current" '{"suite":"s1","status":"pass","armed":true,"commit":"2222222222222222222222222222222222222222"}' 0
  expect 1 "another core cannot be stamped current" '{"suite":"s1","status":"pass","armed":true,"core_pin":"2222222222222222222222222222222222222222"}' 0
  expect 1 "another repo cannot be stamped current" '{"suite":"s1","status":"pass","armed":true,"repo":"other/repo"}' 0
  if judge "$t" s1 0 "$t/out.json" >/dev/null || ! python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); assert v["status"]=="fail" and "not a regular file" in v["reason"]' "$t/out.json"; then
    echo "selftest FAILED: nonregular verdict"; ok=1
  fi
  printf '%s' '{"suite":"s1","status":"pass","armed":true}' > "$t/pass.json"
  judge "$t/pass.json" s1 0 "$t/out.json" >/dev/null || { echo "selftest FAILED: stamp input"; ok=1; }
  python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); assert v["repo"]=="selftest/repo" and v["core_pin"].startswith("0000") and v["evidence"].endswith("&head=1111111111111111111111111111111111111111"), v' "$t/out.json" \
    && echo "  ok: the stamp names the repo, the commit, the core pin and the move" || { echo "selftest FAILED: the stamp"; ok=1; }
  export CI_SERVER_HOST=ci.example.invalid CI_JOB_ID=2371 CI_PIPELINE_ID=1420 CI_JOB_URL=https://ci.example.invalid/selftest/repo/-/jobs/2371
  judge "$t/pass.json" s1 0 "$t/out.json" >/dev/null || { echo "selftest FAILED: native stamp input"; ok=1; }
  python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); assert v["run_id"]=="gitlab:selftest/repo@1111111111111111111111111111111111111111:pipeline:1420:job:2371" and v["evidence"]=="https://ci.example.invalid/selftest/repo/-/jobs/2371", v' "$t/out.json" \
    && echo "  ok: native evidence names the actual GitLab job" || { echo "selftest FAILED: native stamp"; ok=1; }
  unset CI_PIPELINE_ID
  expect 1 "incomplete native identity cannot claim ModernCI evidence" '{"suite":"s1","status":"pass","armed":true}' 0
  return "$ok"
)

[ "${1:-}" = --selftest ] && { selftest; exit $?; }

# One driver owns this checkout's fixed output tree until its suites and judgments finish.
mkdir -p "$(dirname "$OUT")" || { say "the output parent could not be created"; exit 2; }
exec 7>"$OUT.lock" || { say "the output lease could not be opened"; exit 2; }
python3 -I - 7 <<'PYOUTPUT' || exit 2
import fcntl, sys
try:
    fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError as error:
    print(f"conformance: output is already leased or unavailable: {error}", file=sys.stderr)
    sys.exit(1)
PYOUTPUT

if ! rm -rf "$OUT" || ! mkdir -p "$OUT/verdicts"; then
  say "the conformance output could not be cleaned and created"; exit 2
fi

SUITE_TIMEOUT="${CONFORMANCE_TIMEOUT_SECONDS-1800}"
[[ "$SUITE_TIMEOUT" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$SUITE_TIMEOUT" -le 86400 ] \
  || { say "CONFORMANCE_TIMEOUT_SECONDS must be an integer from 1 to 86400"; exit 2; }

FETCH_TIMEOUT="${CONFORMANCE_FETCH_TIMEOUT_SECONDS-300}"
[[ "$FETCH_TIMEOUT" =~ ^[1-9][0-9]{0,3}$ ]] && [ "$FETCH_TIMEOUT" -le 3600 ] \
  || { say "CONFORMANCE_FETCH_TIMEOUT_SECONDS must be an integer from 1 to 3600"; exit 2; }

[ -f "$LIST" ] || { say "$LIST is missing"; exit 2; }
if [ ! -s "$LIST" ] || ! grep -qvE '^[[:space:]]*(#|$)' "$LIST"; then
  say "this repo lists no suites ($LIST); nothing to judge"
  exit 0
fi

# Validate the entire list before fetching core or provisioning any tool.
awk -F '\t' '!/^[[:space:]]*(#|$)/ {
  if ($1 !~ /^[A-Za-z0-9][A-Za-z0-9_.-]*$/) {
    print "invalid suite id: " $1 > "/dev/stderr"; bad=1
  }
  if (seen[$1]++) {
    print "duplicate suite id: " $1 > "/dev/stderr"; bad=1
  }
  if ($2 !~ /[^[:space:]]/) {
    print "suite command is missing: " $1 > "/dev/stderr"; bad=1
  }
} END { exit bad }' "$LIST" || { say "$LIST is invalid"; exit 2; }

# A suite list may declare its supported provisioning tools once, before any fetch.
# Without a declaration, retain the conservative workspace/toolchain fallback.
declared_tools="$(awk '
/^[[:space:]]*#[[:space:]]*tools:/ {
  if (found++) { print "duplicate tools declaration" > "/dev/stderr"; bad=1 }
  line=$0; sub(/^[[:space:]]*#[[:space:]]*tools:[[:space:]]*/, "", line)
  sub(/[[:space:]]*$/, "", line)
  if (line == "") { print "empty tools declaration" > "/dev/stderr"; bad=1 }
  count=split(line, tools, /[[:space:]]+/)
  for (i=1; i<=count; i++) {
    if ((tools[i] != "rust" && tools[i] != "node") || seen[tools[i]]++) {
      print "unknown or duplicate tool: " tools[i] > "/dev/stderr"; bad=1
    }
  }
  print line
} END { exit bad }' "$LIST")" || { say "$LIST has invalid tool declarations"; exit 2; }
tools=(node)
if [ -f Cargo.toml ] || [ -f rust-toolchain.toml ] || [ -f rust-toolchain ]; then tools=(rust node); fi
if [ -n "$declared_tools" ]; then read -r -a tools <<< "$declared_tools"; fi

unset GIT_INDEX_FILE GIT_DIR GIT_WORK_TREE
actual_head="$(git -C "$here" rev-parse HEAD)" || { say "the checkout has no source commit"; exit 2; }
export CONF_HEAD="${MODERNCI_COMMIT:-$actual_head}"
[ "$CONF_HEAD" = "$actual_head" ] || { say "the checkout is $actual_head, expected $CONF_HEAD"; exit 2; }
# busbar itself carries no .busbar-ref: its core suites judge this checkout, so the pin is HEAD.
if [ -f .busbar-ref ]; then
  sdk_pin="$(awk '{print $1; exit}' .busbar-ref)"
  [[ "$sdk_pin" =~ ^[0-9a-f]{40}$ ]] || { say ".busbar-ref field 1 is not a full sha: '$sdk_pin'"; exit 2; }
  pin="${BUSBAR_ADMISSION_CORE_REVISION:-}"
  [[ "$pin" =~ ^[0-9a-f]{40}$ ]] || { say "BUSBAR_ADMISSION_CORE_REVISION must select the exact assembled host; .busbar-ref selects only its SDK"; exit 2; }
else
  [ -f crates/busbar-contract/Cargo.toml ] || { say "no .busbar-ref, and this is not busbar"; exit 2; }
  pin="$CONF_HEAD"
fi
export BUSBAR_PIN="$pin"
# Infer only the repository path: authenticated HTTPS/SSH origins must never stamp credentials.
CONF_REPO="${MODERNCI_REPO:-}"
if [ -z "$CONF_REPO" ]; then
  origin="$(git config --get remote.origin.url)" || { say "the checkout has no origin"; exit 2; }
  CONF_REPO="$(printf '%s' "$origin" | python3 -I -c '
import sys, urllib.parse
origin = sys.stdin.read().strip()
if "://" in origin:
    repo = urllib.parse.urlsplit(origin).path
elif ":" in origin:
    repo = origin.split(":", 1)[1]
else:
    repo = origin
repo = repo.strip("/")
print(repo[:-4] if repo.endswith(".git") else repo)
')" || { say "the origin could not be parsed"; exit 2; }
fi
[ -n "$CONF_REPO" ] || { say "the repository is empty"; exit 2; }
export CONF_REPO
CONF_BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null)"
# A detached checkout names no branch (git prints `HEAD`): the judge then falls back to dev.
[ "$CONF_BRANCH" != HEAD ] || CONF_BRANCH=""
export CONF_BRANCH
export CONF_MCI_URL="$MCI_URL"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$here/target}"

# busbar at the pin, outside this checkout (its scripts and crates are what the subjects build on).
W="$(mktemp -d "${TMPDIR:-/tmp}/conformance.XXXXXX")" || { say "the invocation workspace could not be created"; exit 2; }
trap 'rm -rf "$W"' EXIT
if [ ! -f .busbar-ref ]; then
  export BUSBAR_CHECKOUT="$here"
elif [ -n "${BUSBAR_CHECKOUT:-}" ]; then
  [ "$(git -C "$BUSBAR_CHECKOUT" rev-parse HEAD)" = "$pin" ] || { say "supplied host checkout is not $pin"; exit 2; }
  [ -z "$(git -C "$BUSBAR_CHECKOUT" status --porcelain --untracked-files=no)" ] || { say "supplied host checkout has modified source"; exit 2; }
else
  export BUSBAR_CHECKOUT="$W/busbar"
  mkdir -p "$BUSBAR_CHECKOUT" && git -C "$BUSBAR_CHECKOUT" init -q \
  && git -C "$BUSBAR_CHECKOUT" remote add origin https://github.com/GetBusbar/busbar.git \
  && run_bounded "$FETCH_TIMEOUT" "core fetch" git -C "$BUSBAR_CHECKOUT" fetch -q --depth 1 --no-tags origin "$pin" \
  && git -C "$BUSBAR_CHECKOUT" -c advice.detachedHead=false checkout -q FETCH_HEAD \
  || { say "busbar $pin could not be fetched"; exit 2; }
fi
if [ -f .busbar-ref ]; then
  python3 -I - "$BUSBAR_CHECKOUT/scripts/ci-product-pins.json" "$sdk_pin" <<'PYSDK' || exit 2
import json, sys
with open(sys.argv[1]) as stream:
    actual = json.load(stream)['sdk']
if actual != sys.argv[2]:
    raise SystemExit('assembled host and plugin SDK differ; qualify a coherent cohort')
PYSDK
fi

invocation_receipt start || exit 2

if [ -z "${CONFORMANCE_CAPABILITIES+x}" ]; then
  # shellcheck source=testing/conformance/tools.sh
  . testing/conformance/tools.sh "${tools[@]}" || { say "the pinned tools could not be provisioned"; exit 2; }
fi

fail=0; n=0
while IFS=$'\t' read -r id cmd || [ -n "$id" ]; do
  # Blank and comment lines, leading whitespace included, as the emptiness and duplicate checks skip them.
  case "${id#"${id%%[![:space:]]*}"}" in ''|\#*) continue ;; esac
  [ -n "${cmd:-}" ] || { say "$LIST: suite $id names no command"; fail=1; continue; }
  n=$((n + 1))
  dir="$OUT/$id"; mkdir -p "$dir"
  say "=== $id: $cmd"
  start=$(date +%s); rc=0
  if [ -n "${CONFORMANCE_CAPABILITIES+x}" ] && ! python3 -I testing/conformance/capabilities.py "$id" "$dir/verdict.json"; then
    # Missing isolated fixtures are required failures, never skips or permission
    # to expose the host Docker daemon/network to candidate suite commands.
    rc=1
  else
    ( export CONFORMANCE_SUITE="$id" CONFORMANCE_OUT="$dir"; run_suite "$cmd" ) || rc=$?
  fi
  say "$id: command exit $rc after $(( $(date +%s) - start ))s"
  if res="$(judge "$dir/verdict.json" "$id" "$rc" "$OUT/verdicts/$id.json")"; then
    say "$id: PASS"
  else
    say "$id: NOT PASS ($res)"; fail=1
  fi
done < "$LIST"
say "$n suite(s) judged; verdicts in target/conformance/verdicts/"
python3 -I - "$OUT/verdicts" <<'PYSUMMARY'
import json, pathlib, sys
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.json")):
    if path.is_file():
        with path.open() as stream:
            print(f"{json.load(stream)['status']}  {path.stem}")
PYSUMMARY
invocation_receipt finish "$fail" || exit 2
exit "$fail"
