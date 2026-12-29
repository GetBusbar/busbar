#!/usr/bin/env bash
# released-pins.sh [--check] - write the released lines, pins/<contract>.pin, from the tree (RELEASE-ENGINE).
#
# WHY. An engine built for release (`release-engine`) admits only released contract lines, compiled in from
# pins/ (crates/plugin-loader/src/released.rs). A released line of a contract (core and the seven kinds) is
# (the version the source speaks at this commit, the wire fingerprint of that contract in crates/busbar-plugin-sdk/abi.frozen at
# this commit) (designer 2A-move 2026-11-24 15:55). This script is the only writer: it reads the version from
# crates/busbar-plugin-sdk/src/versions.rs (`<NAME>: u32` and `<NAME>_MINOR: u32`) and the fingerprint from
# crates/busbar-plugin-sdk/abi.frozen (`generic` for core, the kind word otherwise); no value is typed.
#
# A lock file that does not exist, or is empty (no released line yet, as pins/ lands: designer 2B-console
# 22:03 P1), gets that one line (the first release); --check reports an empty one as lacking it. One whose last line
# is that line is left alone. A new version is appended (a later release). A version that already has a
# line with another fingerprint is refused: a released line is never edited. A 0x0 fingerprint (the move pin
# commit's placeholder) in crates/busbar-plugin-sdk/abi.frozen or in a lock file is refused.
#
# A new released line is the owner's act (designer 2A-move 19:54 B3): pins/ is on the abi-frozen guarded list
# (MOVE-Z), so the commit that carries this script's output, an appended line too, needs an
# `Owner-Ruling: <inbox id>` trailer.
#
# --check writes nothing: it prints every contract's line and fails when a lock file is not up to date.
#
# Usage, from anywhere in the repository, at the pins commit (after the interface move's pin commit, before
# the green tag):
#   scripts/release/released-pins.sh
set -euo pipefail

check=0
case "${1:-}" in
  --check) check=1 ;;
  "") ;;
  *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

root="$(cd "$(dirname "$0")/../.." && pwd)"
frozen="$root/crates/busbar-plugin-sdk/abi.frozen"
abipin="$root/crates/busbar-plugin-sdk/abi.pin"
versions="$root/crates/busbar-plugin-sdk/src/versions.rs"
pins="$root/pins"
[ -f "$frozen" ] || { echo "released-pins: $frozen is missing (run after the interface move's pin commit)" >&2; exit 1; }
[ -f "$abipin" ] || { echo "released-pins: $abipin is missing" >&2; exit 1; }
[ -f "$versions" ] || { echo "released-pins: $versions is missing" >&2; exit 1; }

# The core's numbers (CORE, CORE_MINOR) are declared in the stamp's core block and re-exported by versions.rs.
stamp="$root/crates/busbar-plugin-sdk/src/stamp.rs"

# One `pub const <name>: u32 = <n>;` (or private) in versions.rs or stamp.rs, else fail.
source_number() {
  local name="$1" found
  local sources=("$versions")
  if [ -f "$stamp" ]; then sources+=("$stamp"); fi
  found="$(sed -n -E "s/^(pub )?const ${name}: u32 = ([0-9]+);\$/\\2/p" "${sources[@]}")"
  if [ -z "$found" ] || [ "$(printf '%s\n' "$found" | wc -l | tr -d ' ')" != 1 ]; then
    echo "released-pins: versions.rs and stamp.rs state \`${name}: u32\` not exactly once" >&2
    exit 1
  fi
  printf '%s' "$found"
}

# Compares two versions `a.b`: prints -1, 0 or 1.
compare() {
  local a1="${1%%.*}" a2="${1#*.}" b1="${2%%.*}" b2="${2#*.}"
  if [ "$a1" -lt "$b1" ] || { [ "$a1" -eq "$b1" ] && [ "$a2" -lt "$b2" ]; }; then echo -1
  elif [ "$a1" -eq "$b1" ] && [ "$a2" -eq "$b2" ]; then echo 0
  else echo 1; fi
}

line_shape='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*) 0x[0-9a-f]{16}$'
zero='0x0000000000000000'
# 0x0 is the move pin commit's placeholder, never a fingerprint (designer 2B-console 19:41 B2): refused before
# anything is written.
placeholder="$(grep -E "^(generic|generic\.minor|store|secret|auth|hook|export|plane|transport) [0-9]+ ${zero}\$" "$frozen" "$abipin" || true)"
if [ -n "$placeholder" ]; then
  echo "released-pins: abi.frozen/abi.pin holds the 0x0 placeholder (${placeholder//$'\n'/; }): write the pins once CI has computed the real values" >&2
  exit 1
fi
stale=0
mkdir -p "$pins"
# contract word : crates/busbar-plugin-sdk/abi.frozen word : versions.rs name
for row in core:generic:CORE store:store:STORE secret:secret:SECRET auth:auth:AUTH hook:hook:HOOK \
           export:export:EXPORT plane:plane:PLANE transport:transport:TRANSPORT; do
  IFS=: read -r word frozen_word name <<<"$row"
  frozen_lines="$(grep -E "^${frozen_word} [0-9]+ 0x[0-9a-f]{16}\$" "$frozen" || true)"
  if [ -z "$frozen_lines" ] || [ "$(printf '%s\n' "$frozen_lines" | wc -l | tr -d ' ')" != 1 ]; then
    echo "released-pins: crates/busbar-plugin-sdk/abi.frozen has no single \`${frozen_word} <first> 0x<16 hex>\` line" >&2
    exit 1
  fi
  read -r _ frozen_first wire <<<"$frozen_lines"
  first="$(source_number "$name")"
  second="$(source_number "${name}_MINOR")"
  if [ "$frozen_first" != "$first" ]; then
    echo "released-pins: ${word}: crates/busbar-plugin-sdk/abi.frozen states first number ${frozen_first}, the source speaks ${first}" >&2
    exit 1
  fi
  # Build the ascending expected lines for this contract.
  # For core, `generic` in abi.frozen is <first>.0 (BASE), and each `generic.minor <m>` in
  # abi.pin for 1..=CORE_MINOR supplies the ascending <first>.<m> released lines.
  wants=()
  if [ "$word" = core ]; then
    wants+=("${first}.0 ${wire}")
    m=1
    while [ "$m" -le "$second" ]; do
      minor_line="$(grep -E "^generic\.minor ${m} 0x[0-9a-f]{16}\$" "$abipin" || true)"
      if [ -z "$minor_line" ] || [ "$(printf '%s\n' "$minor_line" | wc -l | tr -d ' ')" != 1 ]; then
        echo "released-pins: core ${first}.${m}: crates/busbar-plugin-sdk/abi.pin has no single \`generic.minor ${m} 0x<16 hex>\` line" >&2
        exit 1
      fi
      minor_wire="${minor_line##* }"
      if [ "$minor_wire" = "$zero" ]; then
        echo "released-pins: core ${first}.${m}: crates/busbar-plugin-sdk/abi.pin holds the 0x0 placeholder" >&2
        exit 1
      fi
      wants+=("${first}.${m} ${minor_wire}")
      m=$((m + 1))
    done
  else
    wants+=("${first}.${second} ${wire}")
  fi
  for w in "${wants[@]}"; do
    echo "${word}: ${w}"
  done
  file="$pins/${word}.pin"
  if [ ! -e "$file" ]; then
    if [ "$check" = 1 ]; then echo "released-pins: pins/${word}.pin is missing" >&2; stale=1; continue; fi
    printf '%s\n' "${wants[@]}" >"$file"
    continue
  fi
  last=""
  have_lines=()
  while IFS= read -r have || [ -n "$have" ]; do
    if ! [[ "$have" =~ $line_shape ]]; then
      echo "released-pins: pins/${word}.pin: \`${have}\` is not \`<first>.<second> 0x<16 hex>\`" >&2
      exit 1
    fi
    if [ "${have#* }" = "$zero" ]; then
      echo "released-pins: pins/${word}.pin: \`${have}\` carries the 0x0 placeholder, not a fingerprint" >&2
      exit 1
    fi
    if [ -n "$last" ] && [ "$(compare "${last%% *}" "${have%% *}")" != -1 ]; then
      echo "released-pins: pins/${word}.pin: lines do not ascend at \`${have}\`" >&2
      exit 1
    fi
    for w in "${wants[@]}"; do
      if [ "${have%% *}" = "${w%% *}" ] && [ "$have" != "$w" ]; then
        echo "released-pins: pins/${word}.pin: ${w%% *} is released as \`${have}\`; the tree says \`${w}\`: a released line is never edited" >&2
        exit 1
      fi
    done
    have_lines+=("$have")
    last="$have"
  done <"$file"
  [ -n "$(tail -c 1 "$file")" ] && { echo "released-pins: pins/${word}.pin does not end in a newline" >&2; exit 1; }
  for w in "${wants[@]}"; do
    found=0
    for h in "${have_lines[@]}"; do
      if [ "$h" = "$w" ]; then found=1; break; fi
    done
    if [ "$found" = 1 ]; then continue; fi
    if [ -n "$last" ] && [ "$(compare "${last%% *}" "${w%% *}")" != -1 ]; then
      echo "released-pins: pins/${word}.pin: missing \`${w}\` below last released line \`${last}\`" >&2
      exit 1
    fi
    if [ "$check" = 1 ]; then echo "released-pins: pins/${word}.pin lacks \`${w}\`" >&2; stale=1; continue; fi
    printf '%s\n' "$w" >>"$file"
    have_lines+=("$w")
    last="$w"
  done
done
exit "$stale"
