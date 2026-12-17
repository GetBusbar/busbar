#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# tlsfuzzer: TLSfuzzer @5eebc446 (the staged instrument, busbar-release instruments.tsv row tlsfuzzer): EVERY applicable
# upstream script (PM ruling; K-AUDIT-tls F3), against busbar-host's production TLS listener and carrier
# (busbar-tls-conformance-subject: busbar_host::tls::server + busbar_host::carriers::{Tls, bind, serve}), booted to
# match upstream's own server profiles with zero dependency on busbar-transport-http.
#
# Selection: upstream's tests/tlslite-ng.json (each profile's scripts with their arguments), with each profile, script,
# entry or argument file that does not apply named with its reason in testing/conformance/tlsfuzzer-applicability.tsv
# (also published as upstream/not-applicable.tsv; not-run, never passed), and with the arguments that describe the
# tlslite-ng server replaced by the ones that describe this subject (the table's arg rows; PM ruling, 2 Dec).
# Upstream's per-script -e/-x/-X/--exc (tlslite-ng's own exclusions and expected failures) are dropped: every probe runs.
#
# Optional argument i/N: run shard i of N of the runnable entries (each shard its own row and time budget).
# Credentials: upstream's expired, CA-flagged test certificates are replaced by lab certificates of the same key type
# minted per run into this run's temporary directory (classic keys by host openssl; ML-DSA-65 by
# testing/conformance/tlsfuzzer-mldsa-mint.py over the staged dilithium-py wheel).
#
# Outputs under $CONFORMANCE_OUT:
#   verdict.json     busbar.conformance.verdict/1
#   report.json      busbar.conformance.report/1
#   conformance.json busbar.conformance.row/1
#   upstream/        raw upstream script logs, version, not-applicable.tsv, not-applicable-probes.tsv, lab-gaps.tsv
set -uo pipefail

: "${CONFORMANCE_OUT:?CONFORMANCE_OUT is required}"
: "${CONFORMANCE_SUITE:=tlsfuzzer}"
: "${BUSBAR_TLS_SUBJECT:?BUSBAR_TLS_SUBJECT is required}"
: "${CONFORMANCE_PYTHON:?CONFORMANCE_PYTHON is required}"

[ -x "$BUSBAR_TLS_SUBJECT" ] || { echo "tlsfuzzer: BUSBAR_TLS_SUBJECT is not executable: $BUSBAR_TLS_SUBJECT" >&2; exit 1; }

W=$(mktemp -d)
PIDS=()
cleanup() {
  local p
  for p in "${PIDS[@]}"; do
    kill "$p" 2>/dev/null || true
  done
  rm -rf "$W"
}
trap cleanup EXIT

mkdir -p "$CONFORMANCE_OUT/upstream" "$CONFORMANCE_OUT/legs"
NAME=conformance.forge.example
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=testing/conformance/ports.sh
. "$HERE/ports.sh"

wait_port() {
  local _
  for _ in $(seq 1 90); do
    kill -0 "$2" 2>/dev/null || return 1
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && kill -0 "$2" 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

lab_cert() {
  mkdir -p "$1"
  # shellcheck disable=SC2086
  openssl req -x509 -newkey $2 -nodes -days 90 -subj "/CN=$NAME" \
    -addext "subjectAltName=DNS:$NAME,DNS:localhost,IP:127.0.0.1" \
    -addext "crlDistributionPoints=URI:http://$NAME/lab.crl" \
    -keyout "$1/key.pem" -out "$1/cert.pem" 2>"$1/openssl.log"
}

boot_subject() {
  local name=$1 cert=$2 key=$3 ca=${4:-} auth=${5:-}
  local log="$CONFORMANCE_OUT/subject-$name.log" pid
  local args=()
  SUBJECT_PORT=$(free_port)
  args=(--listen "127.0.0.1:$SUBJECT_PORT" --cert "$cert" --key "$key" --handshake-timeout-secs 10)
  if [ -n "$ca" ]; then
    args+=(--client-ca "$ca")
  fi
  if [ -n "$auth" ]; then
    args+=(--client-auth "$auth")
  fi
  "$BUSBAR_TLS_SUBJECT" "${args[@]}" > "$log" 2>&1 &
  pid=$!
  PIDS+=("$pid")
  SUBJECT_SERVED=
  wait_port "$SUBJECT_PORT" "$pid" || SUBJECT_SERVED="the subject ($name) did not serve: $(tail -3 "$log" | tr '\n' ' ')"
}

I=/opt/busbar-conformance/tlsfuzzer
S="$W/tf"
SRC="$S/src"
mkdir -p "$SRC" "$S/rc"
REV=$(tr -d ' \t\r\n' < "$I/revision" 2>/dev/null || true)
V="tlsfuzzer ${REV}"
echo "$V" > "$CONFORMANCE_OUT/upstream/version"
MANIFEST_SHA=""
if [ -f /opt/busbar-conformance/tlsfuzzer-inputs.json ]; then
  MANIFEST_SHA=$(sha256sum /opt/busbar-conformance/tlsfuzzer-inputs.json | cut -d' ' -f1)
fi
SUBJECT_SHA=$(sha256sum "$BUSBAR_TLS_SUBJECT" | cut -d' ' -f1)
COMMIT_SHA="${CI_COMMIT_SHA:-$(git rev-parse HEAD 2>/dev/null || echo 0000000000000000000000000000000000000000)}"
REPO_PATH="${CI_PROJECT_PATH:-GetBusbar/busbar}"
SOURCE_REF="${CI_COMMIT_REF_NAME:-}"
REF_PROTECTED=false
[ "${CI_COMMIT_REF_PROTECTED:-}" = "true" ] && REF_PROTECTED=true
PIPELINE_SOURCE="${CI_PIPELINE_SOURCE:-local}"
PIPELINE_URL="${CI_PIPELINE_URL:-}"
JOB_URL="${CI_JOB_URL:-}"

A=testing/conformance/tlsfuzzer-applicability.tsv
std="TLS (RFC 8446, RFC 5246 and their extensions) as TLSfuzzer reports it (busbar-host production TLS listener)"
plan="every applicable TLSfuzzer script of upstream's tests/tlslite-ng.json profiles, every probe; exclusions with reasons: $A"

verdict() {
  jq -n \
    --arg s "$CONFORMANCE_SUITE" \
    --arg st "$1" \
    --arg std "$2" \
    --arg p "$3" \
    --arg v "$4" \
    --arg r "${5:-}" \
    --arg sha "$SUBJECT_SHA" \
    '{suite:$s,status:$st,armed:true,standard:$std,plan:($p+"; subject: busbar-tls-conformance-subject sha256:"+$sha),spec_version:$v}+(if $r=="" then {} else {reason:$r} end)' \
    > "$CONFORMANCE_OUT/verdict.json"
}

write_row() {
  local row_verdict=$1 passed=$2 failed=$3 skipped=$4
  local total=$((passed + failed + skipped))
  local now
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  jq -n \
    --arg row_id "$CONFORMANCE_SUITE" \
    --arg repo "$REPO_PATH" \
    --arg commit "$COMMIT_SHA" \
    --arg source_ref "$SOURCE_REF" \
    --argjson ref_protected "$REF_PROTECTED" \
    --arg pipeline_source "$PIPELINE_SOURCE" \
    --arg pipeline_url "$PIPELINE_URL" \
    --arg job_url "$JOB_URL" \
    --arg recorded_at "$now" \
    --arg rev "$REV" \
    --arg manifest_sha "$MANIFEST_SHA" \
    --arg subject_sha "$SUBJECT_SHA" \
    --arg verdict "$row_verdict" \
    --argjson passed "$passed" \
    --argjson failed "$failed" \
    --argjson skipped "$skipped" \
    --argjson total "$total" \
    '{
      schema: "busbar.conformance.row/1",
      row_id: $row_id,
      kind: "conformance",
      origin: "third-party",
      repo: $repo,
      source_commit: $commit,
      source_ref: $source_ref,
      ref_protected: $ref_protected,
      pipeline_source: $pipeline_source,
      pipeline_url: $pipeline_url,
      job_url: $job_url,
      recorded_at: $recorded_at,
      engine: { sha: $commit },
      subject_build: { binary_sha256: $subject_sha },
      suite: {
        name: "tlsfuzzer",
        version: $rev,
        commit: $rev,
        sha256: (if $manifest_sha == "" then null else $manifest_sha end)
      },
      passed: $passed,
      total: $total,
      failed: $failed,
      skipped: $skipped,
      verdict: $verdict,
      controls: { origin: "ours", control: "not-run", negative_control: "not-run", baseline: null },
      set_aside: null
    }' > "$CONFORMANCE_OUT/conformance.json"
}

report() {
  local p=$1 f=$2 s=$3
  jq -n \
    --arg v "$REV" \
    --argjson p "$p" \
    --argjson f "$f" \
    --argjson s "$s" \
    '{schema:"busbar.conformance.report/1",kind:"conformance",origin:"third-party",suite:{name:"tlsfuzzer",version:$v,commit:$v},passed:$p,failed:$f,skipped:$s,total:($p+$f+$s),controls:{control:"not-run",negative_control:"not-run",baseline:null}}' \
    > "$CONFORMANCE_OUT/report.json"
}

fail_early() {
  local st=$1 why=$2
  verdict "$st" "$std" "$plan" "$V" "$why"
  write_row "$st" 0 0 0
  exit 1
}

# Install tlslite-ng with upstream's optional post-quantum closure (dilithium-py + kyber-py) offline from staged wheels.
"$CONFORMANCE_PYTHON" -m venv "$S/venv" \
  && "$S/venv/bin/pip" install -q --no-index --no-deps \
    "$I"/wheels/tlslite_ng-*.whl "$I"/wheels/ecdsa-*.whl "$I"/wheels/six-*.whl \
    "$I"/wheels/dilithium_py-*.whl "$I"/wheels/kyber_py-*.whl \
  && tar -xf "$I/source.tar" -C "$SRC" \
  || fail_early not-run "the TLSfuzzer instrument did not install"
M="$SRC/tests/tlslite-ng.json"

# Upstream profiles and applicability table must agree, one row per profile, with the same server command.
drift=$(jq -r 'to_entries[] | "\(.key)\t\(.value.server_command[3:] | join(" "))"' "$M" \
  | diff - <(awk -F'\t' '$1 == "profile" { print $2 "\t" $4 }' "$A") | head -5)
[ -z "$drift" ] || fail_early fail "upstream's tests/tlslite-ng.json profiles differ from $A: $drift"

# Lab credentials: server certificates per key type, plus lab client CA and leaves.
lab_cert "$S/s-rsa" rsa:2048 \
  && lab_cert "$S/s-rsa-pss" "rsa-pss -pkeyopt rsa_keygen_bits:2048" \
  && lab_cert "$S/s-ec" "ec -pkeyopt ec_paramgen_curve:P-256" \
  && lab_cert "$S/s-ed25519" ed25519 \
  || fail_early not-run "the lab server certificates could not be made"

client() {
  # shellcheck disable=SC2086
  openssl req -new -newkey $2 -nodes -subj "/CN=tlsfuzzer-client-$1" -keyout "$S/c-$1.key" -out "$S/c-$1.csr" 2>/dev/null \
    && openssl x509 -req -in "$S/c-$1.csr" -CA "$S/ca.pem" -CAkey "$S/ca.key" -CAcreateserial -days 90 -out "$S/c-$1.pem" \
      -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n') 2>/dev/null
}
openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj /CN=tlsfuzzer-lab-client-ca -keyout "$S/ca.key" -out "$S/ca.pem" 2>/dev/null \
  && client rsa rsa:2048 \
  && client rsapss "rsa-pss -pkeyopt rsa_keygen_bits:2048" \
  && client ec "ec -pkeyopt ec_paramgen_curve:P-256" \
  && client ed25519 ed25519 \
  || fail_early not-run "the lab client certificates could not be made"

# ML-DSA-65 lab credentials minted per run using the staged dilithium-py wheel + host openssl (RFC 9881 seed PKCS#8).
SGAPS='{}'
NOT_BEFORE=$(date -u +%Y-%m-%d)
NOT_AFTER=$(date -u -d '+90 days' +%Y-%m-%d 2>/dev/null || date -u -v+90d +%Y-%m-%d)
if ! mint_err=$("$S/venv/bin/python" "$HERE/tlsfuzzer-mldsa-mint.py" \
    "$S/ca.pem" "$S/ca.key" "$S/c-mldsa65" "$S/s-mldsa65" "$NAME" "$NOT_BEFORE" "$NOT_AFTER" 2>&1 >/dev/null); then
  rm -rf "$S/c-mldsa65.pem" "$S/c-mldsa65.key" "$S/s-mldsa65"
  SGAPS=$(jq -cn --arg r "LAB GAP: the ML-DSA-65 lab credentials could not be minted: $(tail -c 600 <<< "$mint_err" | tr '\n\t' '  ')" '{mldsa65: $r}')
fi

# shellcheck source=testing/conformance/tlsfuzzer-deal.sh
. "$HERE/tlsfuzzer-deal.sh"
MAP=$(tf_map "$S")

# Boot one busbar-host TLS listener per run profile.
declare -A SPORT=() SWHY=()
while IFS=$'\t' read -r kind key subj _ _; do
  [ "$kind" = profile ] && [ "$subj" != - ] || continue
  [ -n "${SPORT[$subj]:-}${SWHY[$subj]:-}" ] && continue
  case $subj in
    rsa) boot_subject rsa "$S/s-rsa/cert.pem" "$S/s-rsa/key.pem" ;;
    rsa-reqcert) boot_subject rsa-reqcert "$S/s-rsa/cert.pem" "$S/s-rsa/key.pem" "$S/ca.pem" optional ;;
    rsa-pss) boot_subject rsa-pss "$S/s-rsa-pss/cert.pem" "$S/s-rsa-pss/key.pem" ;;
    ec) boot_subject ec "$S/s-ec/cert.pem" "$S/s-ec/key.pem" ;;
    ed25519) boot_subject ed25519 "$S/s-ed25519/cert.pem" "$S/s-ed25519/key.pem" ;;
    mldsa65)
      if jq -e 'has("mldsa65")' <<< "$SGAPS" > /dev/null; then
        SUBJECT_PORT=0
        SUBJECT_SERVED=$(jq -r .mldsa65 <<< "$SGAPS")
      else
        boot_subject mldsa65 "$S/s-mldsa65/cert.pem" "$S/s-mldsa65/key.pem"
      fi ;;
    *) fail_early fail "$A names an unknown subject $subj" ;;
  esac
  SPORT[$subj]=$SUBJECT_PORT
  SWHY[$subj]=$SUBJECT_SERVED
done < <(grep -v '^#' "$A")

UP="$CONFORMANCE_OUT/upstream"
: > "$S/jobs"
printf 'profile\tscript\targuments\treason\n' > "$UP/not-applicable.tsv"
printf 'profile\tscript\targuments\treason\n' > "$UP/lab-gaps.tsv"
SHARD=${1:-1/1}
SI=${SHARD%/*}
SN=${SHARD#*/}
[[ $SI =~ ^[1-9][0-9]*$ && $SN =~ ^[1-9][0-9]*$ ]] && [ "$SI" -le "$SN" ] || fail_early fail "bad shard $SHARD (i/N)"

n=0
while IFS=$'\t' read -r place seq p subj name args own why; do
  case $place in
    not-applicable) printf '%s\t%s\t%s\t%s\n' "$p" "$name" "$own" "$why" >> "$UP/not-applicable.tsv"; continue ;;
    lab-gap) printf '%s\t%s\t%s\t%s\n' "$p" "$name" "$own" "$why" >> "$UP/lab-gaps.tsv"; continue ;;
  esac
  n=$((n + 1))
  over=$(awk -F'\t' -v p="$p" -v s="$name" '$1 == "arg" && $2 == s && ($3 == "*" || $3 == p) { i = index($4, " "); printf "%s\t%s\n", substr($4, 1, i - 1), substr($4, i + 1) }' "$A" \
    | jq -R -s -c 'split("\n") | map(select(. != "") | split("\t") | {flag: .[0], value: .[1]})')
  run=$(tf_args "$MAP" "$over" "$args" 2> "$S/refused") \
    || run=$(jq -cn --arg why "$(tr '\n' ' ' < "$S/refused")" '["REFUSED", $why]')
  printf '%s\t%s\t%s\t%s\t%s\n' "$seq" "$p" "$name" "$subj" "$run" >> "$S/jobs"
done < <(while IFS=$'\t' read -r p subj name args own; do
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(tf_reason "$A" "$MAP" "$SGAPS" "$p" "$subj" "$name" "${own:--}" "$args")" "$p" "$subj" "$name" "$args" "${own:--}"
done < <(tf_entries "$M" "$A") \
  | tf_deal "$SI" "$SN")

run_one() {
  local seq p name subj args port log
  IFS=$'\t' read -r seq p name subj args <<< "$1"
  log="$UP/tlsfuzzer-p$p-$seq-${name%.py}.log"
  port=${SPORT[$subj]}
  if [ -n "${SWHY[$subj]}" ]; then
    echo "${SWHY[$subj]}" > "$log"
    echo 1 > "$S/rc/$seq"
    return
  fi
  mapfile -d '' -t a < <(jq -j '.[] | . + "\u0000"' <<< "$args")
  if [ "${a[0]:-}" = REFUSED ]; then
    printf 'harness (ours): not run: %s\n' "${a[1]:-}" > "$log"
    echo 1 > "$S/rc/$seq"
    return
  fi
  (cd "$SRC" && PYTHONPATH=. timeout 900 "$S/venv/bin/python" "scripts/$name" -h 127.0.0.1 -p "$port" "${a[@]}") > "$log" 2>&1
  echo $? > "$S/rc/$seq"
}
export -f run_one
export UP S SRC
ARRAYS=$(declare -p SPORT SWHY)
tr '\n' '\0' < "$S/jobs" | xargs -0 -P "$(nproc)" -I{} bash -c "$ARRAYS"'; run_one "$1"' _ {}

printf 'profile\tscript\tseq\tprobe\treason\n' > "$UP/not-applicable-probes.tsv"
sp=0; sf=0; ss=0; sn=0; broken=(); red=()
while IFS=$'\t' read -r seq p name _; do
  log="$UP/tlsfuzzer-p$p-$seq-${name%.py}.log"
  if read -r a b c <<< "$(tf_tally "$log")" && [ -n "${c:-}" ]; then
    pn=0; rc=$(cat "$S/rc/$seq" 2>/dev/null)
    if [ "$b" -gt 0 ]; then
      tf_probe_na "$A" "$p" "$name" "$log" > "$S/probes-$seq"
      pn=$(grep -c '^na' "$S/probes-$seq")
      if [ "$pn" -le "$b" ]; then
        awk -F'\t' -v p="$p" -v s="$name" -v q="$seq" '$1 == "na" { print p "\t" s "\t" q "\t" $2 "\t" $3 }' "$S/probes-$seq" >> "$UP/not-applicable-probes.tsv"
      else
        pn=0
      fi
    fi
    b=$((b - pn)); sp=$((sp + a)); sf=$((sf + b)); ss=$((ss + c)); sn=$((sn + pn))
    { [ "$b" = 0 ] && { [ "$rc" = 0 ] || { [ "$pn" -gt 0 ] && [ "$rc" = 1 ] && tf_checks_explained "$log" "$pn"; }; }; } || red+=("p$p:$name")
  else
    broken+=("p$p:$name"); red+=("p$p:$name")
  fi
done < "$S/jobs"

jq -n '{origin: "ours", control: "not-run", negative_control: "not-run"}' > "$CONFORMANCE_OUT/legs/controls.json" || exit 1
report "$sp" "$sf" "$ss" || exit 1
na=$(($(wc -l < "$UP/not-applicable.tsv") - 1))
lab_gaps=$(($(wc -l < "$UP/lab-gaps.tsv") - 1))
printf '%s\n' "${broken[@]}" | jq -R -s 'split("\n") | map(select(. != "")) | {origin: "ours", missing_summaries: .}' > "$UP/harness-errors.json" || exit 1
why="$n scripts run ($na entries not applicable, upstream/not-applicable.tsv; $sn failed probes not applicable by their refusal, upstream/not-applicable-probes.tsv; $lab_gaps required entries blocked by lab gaps, upstream/lab-gaps.tsv): $sp passed, $sf failed, $ss skipped probes; red scripts: ${red[*]:-none}; without summary: ${broken[*]:-none}"

echo "tlsfuzzer shard $SHARD: $why"
if [ "$n" -gt 0 ] && [ "$sp" -gt 0 ] && [ "$sf" = 0 ] && [ "$ss" = 0 ] && [ ${#red[@]} = 0 ] && [ "$lab_gaps" = 0 ]; then
  verdict pass "$std" "$plan" "$V" "$why" || exit 1
  write_row pass "$sp" "$sf" "$ss" || exit 1
  exit 0
else
  verdict fail "$std" "$plan" "$V" "$(cut -c1-3000 <<< "$why")" || true
  row_st=fail
  if [ "$sp" -gt 0 ] && [ "$sp" -lt $((sp + sf + ss)) ]; then row_st=partial; fi
  write_row "$row_st" "$sp" "$sf" "$ss" || true
  exit 1
fi
