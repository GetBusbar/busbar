#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# testing/fleet-fixtures/store-services.sh — the one-command way to stand the durable-store backends
# up on a laptop, and the namespace machinery the upgrade corpus needs to record two binaries against
# them at once. See docs/design/BUSBAR-1.6.0.md THE DESIGN, §2, "Local docker for developers and unattended
# agents" and "Namespacing — the concurrency hazard the oracle creates".
#
# THE GAP THIS CLOSES. busbar has FOUR published durable stores (sqlite, postgres, mysql, valkey) and
# three of them need a server. Every provisioner of that server lived inside CI — four workflows and
# scripts/release-check.sh — so a developer, or an unattended agent, had no way at all to run
# a store cell such as testing/shadow-oracle/scripts/store-persist.sh against
# anything but sqlite. A check nobody can run on a laptop is a check nobody exercises against a real
# artifact before trusting it (testing/fleet-fixtures/lib.sh says this about the probes themselves;
# it is just as true of the fixtures the probes need).
#
# WHY NOT A COMPOSE FILE. There is no docker compose file anywhere in this repository, and adding one
# would make a FIFTH source of truth for the image pins the whole point of service-images.tsv is to
# collapse into one. scripts/release-check.sh already proves `docker run -d --rm` plus a `docker exec`
# readiness probe is sufficient; this file is that pattern, made reusable and pointed at the pinned
# digests instead of floating tags.
#
# USAGE
#   store-services.sh up   [postgres|mysql|valkey|all]   stand them up, PROVE readiness, exit 0
#   store-services.sh down [postgres|mysql|valkey|all]   remove them; safe when nothing is up
#   store-services.sh url  <service>                     print the base DSN on stdout, NOTHING else
#   store-services.sh ns   <service> <token>             create a per-run namespace, print ITS DSN
#   store-services.sh ns-drop  <service> <token>         drop that namespace; idempotent
#   store-services.sh ns-sweep <postgres|mysql>          drop leaked database namespaces (inactive runs only)
#   store-services.sh status                             one line per service: up / down
#   store-services.sh --selftest                         prove this script's own rules, no docker
#
# PORTS — OFFSET, ON PURPOSE, TWICE OVER
#   15432 / 13306 / 16379, read from service-images.tsv, exactly the offsets release-check.sh uses.
#   They avoid a developer's OWN postgres on 5432 (the thing that makes a local run destructive), and
#   they are nowhere near the upgrade corpus's own 487xx/488xx band (record.sh's 48811/48812/48781,
#   48813 for script cells, 48821/48822 for boot cells, and store-persist.sh's 48831/48832/48791).
#   Those two bands are disjoint and MUST STAY disjoint; --selftest asserts it rather than trusting it.
#
# READINESS IS PROVEN, NEVER SLEPT ON
#   pg_isready / mysqladmin ping / valkey-cli ping INSIDE the container, capped at the seconds
#   service-images.tsv pins (mysql's is 120, not 60: MySQL 8's first boot initialises the datadir and
#   restarts once). A poll that decides WHETHER THE TEST CAN BEGIN is not a retry; exceeding a cap is
#   a red that names the service, never a silent skip and never a re-run.
#
# NAMESPACES — THE CONCURRENCY HAZARD THE ORACLE CREATES
#   The upgrade-corpus job records the golden AND the candidate in the same job against the same
#   services. Postgres and mysql are shared, non-reset databases, so two recordings writing the same
#   tables make each other's failure — and, worse, the candidate could READ THE GOLDEN'S ROWS and
#   appear to persist when it did not. `ns` hands each recording its own database (postgres, mysql) or
#   its own container (valkey), created before record.sh starts and dropped after it exits. A
#   killed run can leave its database or owned Valkey container. Use database `ns-sweep` only when
#   those recordings are inactive; Valkey uses `ns-drop valkey <owner-token>`.
#
#   Valkey teardown removes only the container labelled for that exact owner token; no shared
#   database is flushed.
#
# CREDENTIALS
#   `busbar:busbar` against a throwaway container is not a credential and is not treated as one. What
#   IS enforced: `url` and `ns` print to STDOUT for command substitution and log nothing, `set -x` is
#   never used on any path here, and no DSN is ever written to a file this repository tracks.
#
# CONTAINER NAMES. `busbar-store-qa-<svc>`, optionally suffixed by $BUSBAR_STORE_QA_TAG. The design
# doc sketches a `-$$` suffix under an EXIT trap; that shape belongs to a caller that owns the whole
# lifecycle in ONE process (release-check.sh does exactly that). It cannot be this script's default,
# because `up` and `down` are separate processes BY THE DOC'S OWN CLI — an EXIT trap in `up` would
# reap the container the moment `up` returned, and a `$$` name would be unfindable from `down`. So the
# name is stable, `--rm` still does the reaping, and $BUSBAR_STORE_QA_TAG is there for a caller that
# genuinely needs two sets at once. `down all` removes only the current tag's three exact names.
# Other tags and namespace tokens remain their callers' responsibility.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "${here}/../.." && pwd)"
IMAGES="${SERVICE_IMAGES_TSV:-${here}/service-images.tsv}"
# shellcheck source=container.sh
. "${here}/container.sh"

# The three services this script can stand up. vault/wiremock/openldap are pinned in the same file
# (so the workflow-image lint is total) but are provisioned by other rigs; naming them here would
# claim a readiness contract this script does not implement.
STORE_SERVICES="postgres mysql valkey"

say() { printf '%s\n' "$*"; }
die() { printf 'store-services: %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,${/^[^#]/q;p;}' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

# ── the pinned image table ───────────────────────────────────────────────────────────────────────
# One reader, used by every verb AND by --selftest, so the self-test cannot pass against a parser the
# real path does not use.
tsv_field() {  # tsv_field <service> <1-based column>
  awk -F'\t' -v s="$1" -v c="$2" '
    /^[[:space:]]*#/ { next } NF < 7 { next }
    $1 == s { print $c; found = 1; exit }
    END { exit !found }
  ' "$IMAGES"
}

svc_image()  { tsv_field "$1" 2; }
svc_digest() { tsv_field "$1" 3; }
svc_probe()  { tsv_field "$1" 4; }
svc_port()   { tsv_field "$1" 5; }
svc_lport()  { tsv_field "$1" 6; }
svc_secs()   { tsv_field "$1" 7; }

svc_ref() {  # the fully pinned reference: image@digest, never a floating tag
  local img dig
  img="$(svc_image "$1")" || return 1
  dig="$(svc_digest "$1")" || return 1
  printf '%s@%s' "$img" "$dig"
}

container() { printf 'busbar-store-qa-%s%s' "$1" "${BUSBAR_STORE_QA_TAG:+-${BUSBAR_STORE_QA_TAG}}"; }

assert_known() {
  case " ${STORE_SERVICES} " in
    *" $1 "*) ;;
    *) die "unknown service '$1'. This script stands up: ${STORE_SERVICES}. (vault/wiremock/openldap are pinned in $(basename "$IMAGES") but provisioned by other rigs.)" ;;
  esac
  svc_image "$1" >/dev/null || die "service '$1' has no row in ${IMAGES}"
}

expand() {  # expand <arg> -> the service list
  case "${1:-all}" in
    all|"") printf '%s' "$STORE_SERVICES" ;;
    *) assert_known "$1"; printf '%s' "$1" ;;
  esac
}

need_docker() {
  command -v python3 >/dev/null 2>&1 || die "python3 is required to verify fixture identity"
  command -v docker >/dev/null 2>&1 \
    || die "docker is not on PATH. Docker and Python3 are required; there is no way to prove a store
persists across a process death without a server to persist into. On a host without docker the
oracle's store cells record a NAMED GAP (SKIP), never a pass — see docs/design/BUSBAR-1.6.0.md THE DESIGN, §2."
}

# A TOKEN GOES INTO DDL, SO IT IS VALIDATED, NOT TRUSTED. The token is a recording's output-directory
# basename plus a pid — but "the caller only ever passes something safe" is precisely the assumption
# that makes an injection. Anything outside [A-Za-z0-9_] is refused by name.
assert_token() {
  case "$1" in
    ""|*[!A-Za-z0-9_]*) die "namespace token '$1' is not [A-Za-z0-9_]+. It is interpolated into DDL; an unvalidated token is an injection, not an inconvenience." ;;
  esac
  [ "${#1}" -le 40 ] || die "namespace token '$1' is longer than 40 characters (postgres truncates identifiers at 63; the busbar_oracle_ prefix leaves 40)."
}

ns_db() { printf 'busbar_oracle_%s' "$1"; }

# Each Valkey namespace owns a separate container. Hashing owner tokens into fifteen shared
# indexes cannot isolate concurrent recordings, and FLUSHDB would erase a colliding owner's data.
ns_container() { printf '%s-ns-%s' "$(container valkey)" "$1"; }

wait_ready() { # <service> <container>: readiness is checked for both new and reused containers
  local svc="$1" name="$2" waited=0 secs probe
  secs="$(svc_secs "$svc")"; probe="$(svc_probe "$svc")"
  # shellcheck disable=SC2086 # the probe is the pinned command in service-images.tsv
  until docker exec "$name" $probe >/dev/null 2>&1; do
    waited=$((waited + 1))
    [ "$waited" -lt "$secs" ] || die "${svc} did not become ready within ${secs}s"
    sleep 1
  done
}

# ── verbs ────────────────────────────────────────────────────────────────────────────────────────
do_up() {
  need_docker
  local svc name ref lport
  for svc in $(expand "${1:-all}"); do
    name="$(container "$svc")"
    ref="$(svc_ref "$svc")"
    lport="$(svc_lport "$svc")"
    if docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null | grep -q true; then
      say "  ${svc}: already up as ${name} on 127.0.0.1:${lport}"
      fixture_container_port "$name" "$ref" "$lport" "$(svc_port "$svc")" >/dev/null || die "${svc}: existing fixture identity mismatch"
      wait_ready "$svc" "$name"
      continue
    fi
    say "  ${svc}: docker run ${ref} -> 127.0.0.1:${lport}"
    case "$svc" in
      postgres)
        docker run -d --rm --name "$name" --label "dev.getbusbar.fixture.owner=$name" \
          -e POSTGRES_USER=busbar -e POSTGRES_PASSWORD=busbar -e POSTGRES_DB=busbar_store_qa \
          -p "127.0.0.1:${lport}:$(svc_port "$svc")" "$ref" >/dev/null || die "docker run failed for ${svc}" ;;
      mysql)
        docker run -d --rm --name "$name" --label "dev.getbusbar.fixture.owner=$name" \
          -e MYSQL_ROOT_PASSWORD=busbar -e MYSQL_USER=busbar -e MYSQL_PASSWORD=busbar \
          -e MYSQL_DATABASE=busbar_store_qa \
          -p "127.0.0.1:${lport}:$(svc_port "$svc")" "$ref" \
          --log-bin-trust-function-creators=1 >/dev/null || die "docker run failed for ${svc}" ;;
      valkey)
        docker run -d --rm --name "$name" --label "dev.getbusbar.fixture.owner=$name" \
          -p "127.0.0.1:${lport}:$(svc_port "$svc")" "$ref" >/dev/null || die "docker run failed for ${svc}" ;;
    esac
    fixture_container_port "$name" "$ref" "$lport" "$(svc_port "$svc")" >/dev/null || die "${svc}: created fixture identity mismatch"
    wait_ready "$svc" "$name"
    say "  ${svc}: ready"

  done
}

do_down() {
  command -v docker >/dev/null 2>&1 || { say "docker is not on PATH; nothing to bring down."; return 0; }
  local svc name failed=0
  for svc in $(expand "${1:-all}"); do
    name="$(container "$svc")"
    if fixture_remove_container "$name"; then
      say "  ${svc}: removed or already absent: ${name}"
    else
      printf '%s\n' "${svc}: teardown failed or ownership could not be verified" >&2
      failed=1
    fi
  done
  return "$failed"
  # Other tags and namespace tokens belong to other callers. Their owners tear them down by name.

}

do_url() {  # STDOUT IS THE DSN AND NOTHING ELSE — this is consumed by command substitution
  local svc="$1"
  assert_known "$svc"
  local lport; lport="$(svc_lport "$svc")"
  case "$svc" in
    postgres) printf 'postgres://busbar:busbar@127.0.0.1:%s/busbar_store_qa\n' "$lport" ;;
    mysql)
      # Read the authentication plugin's active RSA key through the owned admin
      # channel. MySQL can serve a different key from public_key.pem; never learn
      # the pin from the unauthenticated application connection.
      local pem pin
      pem="$(docker exec "$(container mysql)" mysql -uroot -pbusbar -N -B --raw \
        -e "SHOW STATUS LIKE 'Caching_sha2_password_rsa_public_key'" | \
        python3 -c 'import sys; row=sys.stdin.buffer.read().split(b"\t",1); len(row)==2 and row[0]==b"Caching_sha2_password_rsa_public_key" or sys.exit("active MySQL RSA key unavailable"); sys.stdout.buffer.write(row[1].strip())')" || return 1
      pin="$(printf '%s\n' "$pem" | python3 -c 'import base64,hashlib,re,sys; p=sys.stdin.read(); body="".join(re.search(r"-----BEGIN (?:RSA )?PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END (?:RSA )?PUBLIC KEY-----",p).group(1).split()); print(hashlib.sha256(base64.b64decode(body,validate=True)).hexdigest())')" || return 1
      printf 'mysql://busbar:busbar@127.0.0.1:%s/busbar_store_qa?server_public_key_sha256=%s\n' "$lport" "$pin"
      ;;
    valkey)   printf 'redis://127.0.0.1:%s/0\n' "$lport" ;;
  esac
}

verify_service() {
  local svc="$1"
  fixture_container_port "$(container "$svc")" "$(svc_ref "$svc")" "$(svc_lport "$svc")" "$(svc_port "$svc")" >/dev/null \
    || die "${svc}: fixture identity could not be verified"
}

do_ns() {
  local svc="$1" token="$2"
  assert_known "$svc"; assert_token "$token"
  local lport db; lport="$(svc_lport "$svc")"; db="$(ns_db "$token")"
  case "$svc" in
    postgres)
      need_docker; verify_service "$svc"
      docker exec "$(container "$svc")" psql -U busbar -d busbar_store_qa -v ON_ERROR_STOP=1 \
        -c "CREATE DATABASE \"${db}\"" >/dev/null 2>&1 \
        || die "could not create namespace database ${db} on postgres"
      printf 'postgres://busbar:busbar@127.0.0.1:%s/%s\n' "$lport" "$db" ;;
    mysql)
      need_docker; verify_service "$svc"
      # The image grants busbar access only to MYSQL_DATABASE. Namespace creation
      # belongs to the owned fixture administrator; clients retain database-scoped access.
      docker exec "$(container "$svc")" mysql -uroot -pbusbar \
        -e "CREATE DATABASE \`${db}\`; GRANT ALL ON \`${db}\`.* TO 'busbar'@'%'" >/dev/null \
        || die "could not create fresh namespace database ${db} on mysql"
      local url
      url="$(do_url mysql)" || return 1
      printf '%s\n' "${url/\/busbar_store_qa?/\/${db}?}" ;;
    valkey)
      need_docker
      local name ref
      name="$(ns_container "$token")"; ref="$(svc_ref valkey)"
      # Creation is exclusive, including retries with the same token: an old namespace is not
      # fresh evidence. Docker's name reservation also closes concurrent creation races.
      docker run -d --rm --name "$name" --label "dev.getbusbar.fixture.owner=$name" \
        -p "127.0.0.1::6379" "$ref" >/dev/null \
        || die "could not create fresh Valkey namespace ${token}; choose an unused owner token"
      lport="$(fixture_container_port "$name" "$ref" '*' 6379)" || die "Valkey namespace identity mismatch"
      wait_ready valkey "$name"
      printf 'redis://127.0.0.1:%s/0\n' "$lport" ;;
  esac
}

do_ns_drop() {
  local svc="$1" token="$2"
  assert_known "$svc"; assert_token "$token"
  need_docker
  [ "$svc" = valkey ] || verify_service "$svc"
  local db; db="$(ns_db "$token")"
  case "$svc" in
    postgres) docker exec "$(container "$svc")" psql -U busbar -d busbar_store_qa \
                -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"${db}\"" >/dev/null 2>&1 || die "could not drop namespace ${db} on ${svc}" ;;
    mysql)    docker exec "$(container "$svc")" mysql -uroot -pbusbar \
                -e "DROP DATABASE IF EXISTS \`${db}\`" >/dev/null 2>&1 || die "could not drop namespace ${db} on ${svc}" ;;
    valkey)   fixture_remove_container "$(ns_container "$token")" \
                || die "Valkey namespace teardown ownership could not be verified" ;;
  esac
  say "  ${svc}: namespace ${token} dropped"
}

do_ns_sweep() {
  local svc="$1"
  assert_known "$svc"; need_docker
  [ "$svc" = valkey ] || verify_service "$svc"
  case "$svc" in
    postgres)
      docker exec "$(container "$svc")" psql -U busbar -d busbar_store_qa -At \
        -c "SELECT datname FROM pg_database WHERE datname LIKE 'busbar\\_oracle\\_%'" 2>/dev/null \
      | while read -r db; do
          [ -n "$db" ] || continue
          docker exec "$(container "$svc")" psql -U busbar -d busbar_store_qa \
            -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"${db}\"" >/dev/null 2>&1 && say "  swept ${db}"
        done ;;
    mysql)
      docker exec "$(container "$svc")" mysql -ubusbar -pbusbar -N -B \
        -e "SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE 'busbar\\_oracle\\_%'" 2>/dev/null \
      | while read -r db; do
          [ -n "$db" ] || continue
          docker exec "$(container "$svc")" mysql -ubusbar -pbusbar \
            -e "DROP DATABASE IF EXISTS \`${db}\`" >/dev/null 2>&1 && say "  swept ${db}"
        done ;;
    valkey) die "Valkey namespaces have owner-labelled containers; use ns-drop valkey <owner-token> for each owned namespace." ;;
  esac
}

do_status() {
  local svc name state
  for svc in $STORE_SERVICES; do
    name="$(container "$svc")"
    if command -v docker >/dev/null 2>&1 \
       && docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null | grep -q true; then
      state="up   127.0.0.1:$(svc_lport "$svc")  $(svc_ref "$svc")"
    else
      state="down"
    fi
    printf '%-10s %s\n' "$svc" "$state"
  done
}

# ── --selftest ───────────────────────────────────────────────────────────────────────────────────
# NO DOCKER. Everything below is a property of the TABLE and of this script's own rules, and every
# one of them is a way this fixture could go quietly wrong: a port band that drifted into the
# oracle's, a floating tag that crept back in, a namespace token that reaches DDL unvalidated, two
# services sharing a host port. Decided through the SAME ledger-and-verdict inversion every gate in
# this tree uses (testing/fleet-fixtures/lib.sh + verdict.sh) — every check records exactly one row
# and NOTHING controls flow, so no check can mask another, an owed row that never appeared is DID NOT
# RUN, and ZERO ROWS IS RED.
run_selftest() {
  local work="${repo}/.qa-work/store-services-selftest"
  rm -rf "$work"; mkdir -p "$work"
  export LEDGER="${work}/ledger.tsv"; : >"$LEDGER"
  export GATE_NAME="store service fixtures"
  # shellcheck source=./lib.sh
  source "${here}/lib.sh"

  local owed=""
  owe() { owed="${owed} $1"; }

  # 1. Every service this script claims to stand up has a complete row.
  local svc missing=""
  for svc in $STORE_SERVICES; do
    svc_ref "$svc" >/dev/null 2>&1 || missing="${missing}${svc} "
  done
  owe "fixtures|table-complete"
  if [ -z "$missing" ]; then
    record "fixtures|table-complete" PASS "every store service has a pinned row" "$(printf '%s' "$STORE_SERVICES")"
  else
    record "fixtures|table-complete" FAIL "a store service has no row in service-images.tsv" "missing: ${missing}"
  fi

  # 2. EVERY row is pinned by digest. A floating tag in this file would re-open the exact hole the
  #    file exists to close (release-check.sh's `postgres:16`), and it would do it invisibly.
  local unpinned
  unpinned="$(awk -F'\t' '/^[[:space:]]*#/ {next} NF>=3 && $3 !~ /^sha256:[0-9a-f]{64}$/ {print $1}' "$IMAGES" | tr '\n' ' ')"
  owe "fixtures|every-row-digest-pinned"
  if [ -z "$unpinned" ]; then
    record "fixtures|every-row-digest-pinned" PASS "every row carries a sha256: digest" \
      "$(awk -F'\t' '/^[[:space:]]*#/{next} NF>=3{n++} END{print n+0}' "$IMAGES") row(s)"
  else
    record "fixtures|every-row-digest-pinned" FAIL "a row is not pinned by digest" "unpinned: ${unpinned}"
  fi

  # 3. THE TWO PORT BANDS ARE DISJOINT. The oracle derives its ports in 48781–48899; every
  #    local_port here must sit outside it, and outside the default ports a developer's own servers
  #    use. This is the check that stops a well-meaning "just use 5432" from eating somebody's data.
  local bad_ports=""
  while IFS= read -r p; do
    [ -n "$p" ] && [ "$p" != "-" ] || continue
    if [ "$p" -ge 48700 ] && [ "$p" -le 48999 ]; then bad_ports="${bad_ports}${p} "; fi
    case "$p" in 5432|3306|6379|8200) bad_ports="${bad_ports}${p} " ;; esac
  done <<<"$(awk -F'\t' '/^[[:space:]]*#/{next} NF>=6{print $6}' "$IMAGES")"
  owe "fixtures|port-bands-disjoint"
  if [ -z "$bad_ports" ]; then
    record "fixtures|port-bands-disjoint" PASS "no local port collides with the oracle band or a default" \
      "15432/13306/16379/18200, oracle band 48700-48999 untouched"
  else
    record "fixtures|port-bands-disjoint" FAIL "a local port sits in the oracle band or on a service default" "offending: ${bad_ports}"
  fi

  # 4. No two services publish on the same host port.
  local dupes
  dupes="$(awk -F'\t' '/^[[:space:]]*#/{next} NF>=6 && $6 != "-" {print $6}' "$IMAGES" | sort | uniq -d | tr '\n' ' ')"
  owe "fixtures|local-ports-unique"
  if [ -z "$dupes" ]; then
    record "fixtures|local-ports-unique" PASS "every local port is claimed by exactly one service" ""
  else
    record "fixtures|local-ports-unique" FAIL "two services publish on the same host port" "duplicated: ${dupes}"
  fi

  # 5. mysql's readiness cap is the measured 120 s, not the 60 s everything else gets. This has a row
  #    of its own because "make them all 60" is the plausible tidy-up that reintroduces a flake nobody
  #    can reproduce: MySQL 8's first boot initialises the datadir and restarts once.
  owe "fixtures|mysql-cap-120"
  if [ "$(svc_secs mysql)" = "120" ]; then
    record "fixtures|mysql-cap-120" PASS "mysql's readiness cap is 120s (first-boot datadir init)" ""
  else
    record "fixtures|mysql-cap-120" FAIL "mysql's readiness cap is not 120s" "found: $(svc_secs mysql)"
  fi

  # 6. RED-PROOF: an unknown service is refused, not silently treated as 'all'.
  owe "fixtures|unknown-service-refused"
  if ( assert_known "definitely-not-a-service" ) >/dev/null 2>&1; then
    record "fixtures|unknown-service-refused" FAIL "an unknown service name was ACCEPTED" \
      "assert_known returned 0 for a name with no row"
  else
    record "fixtures|unknown-service-refused" PASS "an unknown service name is refused by name" ""
  fi

  # 7. RED-PROOF: a namespace token that could reach DDL as SQL is refused. Runs the REAL
  #    assert_token, not a re-implementation of its regex.
  local injected=0 t
  for t in 'a; DROP DATABASE busbar_store_qa' 'a-b' '' 'a$(id)' "a'b"; do
    if ( assert_token "$t" ) >/dev/null 2>&1; then injected=$((injected + 1)); fi
  done
  owe "fixtures|ddl-token-validated"
  if [ "$injected" -eq 0 ]; then
    record "fixtures|ddl-token-validated" PASS "every unsafe namespace token is refused" "5 fixtures, 0 accepted"
  else
    record "fixtures|ddl-token-validated" FAIL "an unsafe namespace token was accepted into DDL" "${injected} of 5 fixtures accepted"
  fi
  owe "fixtures|ddl-token-accepts-real"
  if ( assert_token "goldenstore_41277" ) >/dev/null 2>&1; then
    record "fixtures|ddl-token-accepts-real" PASS "a real recording token is accepted" "goldenstore_41277"
  else
    record "fixtures|ddl-token-accepts-real" FAIL "a legitimate recording token was refused" \
      "the validator is too strict to be usable, which makes callers route around it"
  fi

  # 8. Distinct Valkey owner tokens name distinct containers, including the sixteen tokens
  #    the old fifteen-index hash could never isolate at once.
  local duplicate_names i
  duplicate_names="$(for i in a b c d e f g h golden candidate goldenstore_1 goldenstore_2 cand_991 x1 x2 x3; do
    ns_container "$i"; printf '\n'
  done | sort | uniq -d)"
  owe "fixtures|valkey-ns-names-unique"
  if [ -z "$duplicate_names" ] && [ "$(ns_container a)" != "$(container valkey)" ]; then
    record "fixtures|valkey-ns-names-unique" PASS "Valkey namespaces have distinct owner container names" "16 tokens; base fixture is separate"
  else
    record "fixtures|valkey-ns-names-unique" FAIL "Valkey namespace owners share a container" "$duplicate_names"
  fi

  # 9. `url` prints ONE line and nothing else — it is consumed by command substitution, and a helpful
  #    banner on stdout would be pasted into a DSN.
  local lines
  lines="$(do_url postgres | wc -l | tr -d ' ')"
  owe "fixtures|url-is-one-line"
  if [ "$lines" = "1" ] && do_url postgres | grep -q '^postgres://busbar:busbar@127\.0\.0\.1:15432/'; then
    record "fixtures|url-is-one-line" PASS "url prints exactly the DSN, one line" "$(do_url postgres | sed 's/busbar:busbar/REDACTED/')"
  else
    record "fixtures|url-is-one-line" FAIL "url did not print exactly one DSN line" "${lines} line(s)"
  fi

  # 10. `down` is safe with nothing up and safe with no docker at all — the doc's own contract, and
  #     the difference between a fixture an agent can call unattended and one it must guard.
  owe "fixtures|down-is-idempotent"
  if ( PATH="/nonexistent" do_down all ) >/dev/null 2>&1; then
    record "fixtures|down-is-idempotent" PASS "down exits 0 with nothing up and no docker on PATH" ""
  else
    record "fixtures|down-is-idempotent" FAIL "down did not exit 0 when there was nothing to do" \
      "an unattended caller cannot use a teardown that fails when it succeeds"
  fi

  # Exercise the real shell entrypoints with a Docker double: wrong image/owner/endpoint,
  # namespace collisions, exact-id teardown and sourced failure must remain refusals.
  owe "fixtures|container-ownership"
  if python3 -I "${here}/test_container.py" >"${work}/container-tests.log" 2>&1; then
    record "fixtures|container-ownership" PASS "container identity, namespace and teardown controls passed" "Docker double only"
  else
    record "fixtures|container-ownership" FAIL "container identity regression controls failed" "see ${work}/container-tests.log"
  fi

  # 11. Every image: line in .github/workflows/ is covered by this table. The dedicated gate
  #     (cargo xtask gate service-images) is the gate; this row is the fixture's own smoke test
  #     that the table it publishes is the one CI actually uses.
  #
  #     A MISSING RUNNER IS NOT A PASS. `if <cmd>` reads any non-zero as the lint being red, so a
  #     runner that is absent or does not build would have been recorded as a red TABLE -- the
  #     wrong subject, and one nobody could fix by editing the table. The two are separated: 127
  #     and a build failure are "could not run", which is a FAIL naming the runner.
  owe "fixtures|lint-agrees"
  si_out="$(cd "${repo}" && cargo xtask gate service-images 2>&1)"; si_rc=$?
  if [ "$si_rc" = 0 ]; then
    record "fixtures|lint-agrees" PASS "cargo xtask gate service-images is green against this table" ""
  elif [ "$si_rc" = 1 ]; then
    record "fixtures|lint-agrees" FAIL "the workflow-image gate is red against this table" \
      "run cargo xtask gate service-images for the rows"
  else
    record "fixtures|lint-agrees" FAIL "the workflow-image gate could not run" \
      "cargo xtask gate service-images exited ${si_rc}: $(printf '%s' "$si_out" | tr '\t\n' '  ' | cut -c1-200)"
  fi

  GATE_NAME="store service fixtures" EXPECTED_IDS="$owed" LEDGER="$LEDGER" \
    bash "${here}/verdict.sh"
}

case "${1:-}" in
  up)       shift; do_up "${1:-all}" ;;
  down)     shift; do_down "${1:-all}" ;;
  url)      shift; [ $# -ge 1 ] || usage 2; do_url "$1" ;;
  ns)       shift; [ $# -ge 2 ] || usage 2; do_ns "$1" "$2" ;;
  ns-drop)  shift; [ $# -ge 2 ] || usage 2; do_ns_drop "$1" "$2" ;;
  ns-sweep) shift; [ $# -ge 1 ] || usage 2; do_ns_sweep "$1" ;;
  status)   do_status ;;
  --selftest) run_selftest ;;
  --help|-h|"") usage 0 ;;
  *) printf 'unknown verb: %s\n' "$1" >&2; usage 2 ;;
esac
