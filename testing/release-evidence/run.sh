#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# RELEASE EVIDENCE (owner ruling #16: not conformance). Run by busbar-ci templates/release.yml `release-evidence` on the
# release candidate (rc tag, qa; the dev rehearsal) after `sign`, over that pipeline's own out/: the package bytes, their
# SBOM, SHA256SUMS and its Sigstore bundles and SLSA provenance. Every row is OUR check (origin ours) and names its
# instrument. Nothing here builds a subject: the binary is the candidate's raw busbar-<arch>, held to the sha256 the
# signed SHA256SUMS gives it; the SBOM is the one `supply sbom` made. A missing subject is not-run, never a fallback build.
#
#   bash testing/release-evidence/run.sh <out> <evidence dir>     (BUSBAR_RELEASE: the busbar-release binary)
#
# Writes <evidence dir>/<row>/ (each harness's verdict and log) and <evidence dir>/record.json; exits 0 only when every
# row passed (a red or not-run row fails the job).
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$(cd "${1:?usage: run.sh <out> <evidence dir>}" && pwd)" || exit 2
mkdir -p "${2:?usage: run.sh <out> <evidence dir>}" && ev="$(cd "$2" && pwd)" || exit 2
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
esc() { printf '%s' "$1" | tr '\n\t\r' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g' | cut -c1-2000; }
status_of() { sed -n 's/^ *"status": *"\([a-z-]*\)".*/\1/p' "$1" 2>/dev/null | head -1; }
rows=""; n_run=0; n_pass=0; n_fail=0; n_skip=0
row() { # <id> <pass|fail|not-run> <instrument> <reason>
  case "$2" in pass) n_run=$((n_run + 1)); n_pass=$((n_pass + 1)) ;; fail) n_run=$((n_run + 1)); n_fail=$((n_fail + 1)) ;; *) n_skip=$((n_skip + 1)) ;; esac
  printf 'release-evidence: %s %s %s\n' "$1" "$2" "$4" >&2
  rows="$rows${rows:+,
}    {\"id\": \"$1\", \"origin\": \"ours\", \"status\": \"$2\", \"instrument\": \"$(esc "$3")\", \"reason\": \"$(esc "$4")\"}"
}
judged() { # <id> <instrument> <exit status>: the harness's own verdict.json decides, and its exit must agree
  local s; s="$(status_of "$ev/$1/verdict.json")"
  if [ "$s" = pass ] && [ "$3" -eq 0 ]; then row "$1" pass "$2" ""
  elif [ -n "$s" ]; then row "$1" fail "$2" "verdict $s, exit $3: $(sed -n 's/^ *"reason": *"\(.*\)",*$/\1/p' "$ev/$1/verdict.json" | head -1)"
  else row "$1" not-run "$2" "the harness wrote no verdict (exit $3)"; fi
}

# The signed inventory the subjects are held to (verified by the provenance row first).
sums="$out/SHA256SUMS"; arch="$(uname -m | sed s/^arm64$/aarch64/)"; bin="$out/busbar-$arch"
want="$(awk -v f="busbar-$arch" '$2 == f || $2 == "*" f { print $1 }' "$sums" 2>/dev/null)"
sbom="$(find "$out" -maxdepth 1 -type f -name 'busbar-v*.cdx.json' | head -2)"

# 1. the build provenance and Sigstore bundles: SLSA v1 provenance and cosign bundles over SHA256SUMS, by the tier's key.
I="cosign v3.1.6 run by busbar-release supply verify (SLSA v1 provenance and Sigstore bundles over SHA256SUMS, the tier's committed key, RFC3161 time); not slsa-verifier, no SLSA level claimed"
mkdir -p "$ev/release-provenance"
if [ ! -s "$sums" ]; then row release-provenance not-run "$I" "the candidate has no SHA256SUMS"
elif "${BUSBAR_RELEASE:?the busbar-release binary}" supply verify "$out" >"$ev/release-provenance/log" 2>&1; then row release-provenance pass "$I" ""
else row release-provenance fail "$I" "supply verify exit $?: $(tail -n 1 "$ev/release-provenance/log")"; fi

# 2. the SBOM the release ships (sbom.sh judges it; it generates none).
I="cyclonedx-cli v0.33.1 schema validation of the release SBOM; the oracle is our crosscheck.py against cargo metadata's locked closure"
if [ -z "$sbom" ] || [ "$(printf '%s\n' "$sbom" | wc -l)" -ne 1 ]; then row sbom not-run "$I" "the candidate holds not exactly one busbar-v*.cdx.json"
else
  CONFORMANCE_OUT="$ev/sbom" CONFORMANCE_SUITE=sbom BUSBAR_SBOM_SUBJECT="$sbom" bash "$repo/testing/sbom/sbom.sh" >"$ev/sbom.log" 2>&1
  judged sbom "$I" $?
fi

# 2b. the SBOM against the binary it describes (D7: the SBOM is held to the binary, not only to source metadata). The
#     shipped distribution binary (`busbar` in the candidate's own Linux archive, the archive held to its signed
#     SHA256SUMS line) carries its dependency list (cargo-auditable, embedded by `busbar-release build`); syft reads
#     that list out of the bytes. Every crate the binary carries must be in the release SBOM, by name and version.
#     A binary with no embedded list fails: the SBOM would then be checked against nothing but source metadata.
I="syft v1.18.1 cargo-auditable-binary-cataloger reads the shipped busbar binary's embedded dependency list; the comparison with the release SBOM (purl name@version, binary within SBOM) is ours"
SYFT_VER=1.18.1
case "$(uname -s)-$arch" in
  Linux-aarch64) SYFT_T=linux_arm64; SYFT_S=cd228306e5cb0654baecb454f76611606b84899d27fa9ceb7da4df46b94fe84e ;;
  Linux-x86_64)  SYFT_T=linux_amd64; SYFT_S=066c251652221e4d44fcc4d115ce3df33a91769da38c830a8533199db2f65aab ;;
  *) SYFT_T="" ;;
esac
tgz="$out/busbar-$arch-unknown-linux-gnu.tar.gz"
tgz_want="$(awk -v f="busbar-$arch-unknown-linux-gnu.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$sums" 2>/dev/null)"
sb="$ev/sbom-binary"; mkdir -p "$sb"
# purls() <cyclonedx json>: every pkg:cargo purl in it (metadata.component included), qualifiers dropped, sorted unique.
purls() { jq -r '[.. | objects | select(has("purl")) | .purl | select(type == "string" and startswith("pkg:cargo/")) | sub("[?#].*$"; "")] | unique | .[]' "$1" | LC_ALL=C sort -u; }
if [ -z "$sbom" ] || [ "$(printf '%s\n' "$sbom" | wc -l)" -ne 1 ]; then row sbom-binary not-run "$I" "the candidate holds not exactly one busbar-v*.cdx.json"
elif [ ! -f "$tgz" ] || [ -L "$tgz" ] || [ ${#tgz_want} -ne 64 ]; then row sbom-binary not-run "$I" "no busbar-$arch-unknown-linux-gnu.tar.gz with a SHA256SUMS line in the candidate"
elif [ "$(sha "$tgz")" != "$tgz_want" ]; then row sbom-binary fail "$I" "busbar-$arch-unknown-linux-gnu.tar.gz is not the bytes SHA256SUMS signs"
elif [ -z "$SYFT_T" ]; then row sbom-binary not-run "$I" "no pinned syft for $(uname -s)-$arch"
elif ! command -v jq >/dev/null 2>&1; then row sbom-binary not-run "$I" "jq is not on PATH"
elif ! { curl -fsSL -m 600 --proto =https --retry 3 -o "$sb/syft.tgz" "https://github.com/anchore/syft/releases/download/v$SYFT_VER/syft_${SYFT_VER}_$SYFT_T.tar.gz" \
          && [ "$(sha "$sb/syft.tgz")" = "$SYFT_S" ] && tar --no-same-owner -xzf "$sb/syft.tgz" -C "$sb" syft && rm -f "$sb/syft.tgz"; } >"$sb/log" 2>&1; then
  row sbom-binary not-run "$I" "syft v$SYFT_VER could not be fetched at its pinned sha256"
elif ! { mkdir -p "$sb/x" && tar --no-same-owner -xzf "$tgz" -C "$sb/x" busbar && [ -f "$sb/x/busbar" ] && [ ! -L "$sb/x/busbar" ]; } >>"$sb/log" 2>&1; then
  row sbom-binary fail "$I" "the archive holds no regular file busbar"
elif ! SYFT_CHECK_FOR_APP_UPDATE=false "$sb/syft" scan "file:$sb/x/busbar" --override-default-catalogers cargo-auditable-binary-cataloger \
          -o "cyclonedx-json=$sb/binary.cdx.json" >>"$sb/log" 2>&1; then
  row sbom-binary fail "$I" "syft refused the binary: $(tail -n 1 "$sb/log")"
elif ! { purls "$sb/binary.cdx.json" >"$sb/binary.purls" && purls "$sbom" >"$sb/sbom.purls"; } 2>>"$sb/log"; then
  row sbom-binary fail "$I" "a CycloneDX document could not be read: $(tail -n 1 "$sb/log")"
elif [ ! -s "$sb/binary.purls" ]; then
  row sbom-binary fail "$I" "the shipped busbar carries no cargo-auditable dependency list (built without cargo auditable), so the SBOM cannot be held to the binary"
else
  LC_ALL=C comm -23 "$sb/binary.purls" "$sb/sbom.purls" >"$sb/missing.purls"
  n_bin=$(wc -l <"$sb/binary.purls" | tr -d ' '); n_miss=$(wc -l <"$sb/missing.purls" | tr -d ' ')
  if [ "$n_miss" -eq 0 ]; then row sbom-binary pass "$I" ""
  else row sbom-binary fail "$I" "$n_miss of the $n_bin crates in the binary are not in the release SBOM: $(head -n 5 "$sb/missing.purls" | tr '\n' ' ')"; fi
fi
rm -rf "$sb/x" "$sb/syft"

# 3, 4. the audit trail and RBAC rigs against the package's own binary, never a build of it.
for which in audit rbac; do
  if [ $which = audit ]; then id=evidence-audit-trail I="our independent chain verifier (chain.py, ed25519.py); no third-party instrument"
  else id=evidence-rbac I="OWASP ZAP 2.17.0 with AccessControl 13 as the driver; the expected access matrix is Busbar-authored"; fi
  if [ ! -f "$bin" ] || [ -L "$bin" ] || [ ${#want} -ne 64 ]; then row $id not-run "$I" "no busbar-$arch with a SHA256SUMS line in the candidate"; continue; fi
  chmod +x "$bin" # artifacts lose the mode; the bytes are held to the signed sum below
  CONFORMANCE_OUT="$ev/$id" CONFORMANCE_SUITE=$id BUSBAR_CONFORMANCE_SUBJECT="$bin" BUSBAR_CONFORMANCE_SUBJECT_SHA256="$want" \
    python3 -I "$repo/testing/evidence-conformance/evidence.py" $which >"$ev/$id.log" 2>&1
  judged $id "$I" $?
done

tree="$(git -C "$repo" rev-parse 'HEAD^{tree}' 2>/dev/null)"
cat >"$ev/record.json" <<EOF
{
  "schema": "busbar.release-evidence.record/1",
  "kind": "release-evidence",
  "stage": "$(esc "${TIER:-}")",
  "commit": "$(esc "${CI_COMMIT_SHA:-}")",
  "tree": "$(esc "$tree")",
  "version": "$(esc "${VERSION:-}")",
  "pipeline": "$(esc "${CI_PIPELINE_ID:-}")",
  "subject": {"sha256sums": "$( [ -s "$sums" ] && sha "$sums")", "binary": "busbar-$arch", "binary_sha256": "$want", "sbom": "$(esc "$(basename "$sbom" 2>/dev/null)")"},
  "counts": {"run": $n_run, "pass": $n_pass, "fail": $n_fail, "skip": $n_skip},
  "rows": [
$rows
  ]
}
EOF
printf 'release-evidence: run %d, pass %d, fail %d, not-run %d\n' $n_run $n_pass $n_fail $n_skip >&2
[ $n_fail -eq 0 ] && [ $n_skip -eq 0 ]
