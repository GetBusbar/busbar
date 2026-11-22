#!/usr/bin/env bash
# release-build.sh - THE build. One script, every target, no second path.
#
# WHY THIS FILE EXISTS.
#
# Through 1.5.3 the release matrix had TWO build steps. Host-native targets went through
# scripts/pgo-build.sh; cross targets went through upload-rust-binary-action. Both carried
# `BUSBAR_RELEASE_PUBKEY` in their own `env:` block, both were green, and
# busbar-aarch64-unknown-linux-gnu shipped with no embedded key in 1.5.1, 1.5.2 and 1.5.3 -- so on
# ARM Linux every correctly-signed first-party plugin was refused. Two build steps means two places
# a property has to be right, and a property established on one path is UNPROVEN on the other,
# silently and permanently.
#
# Owner, 2026-08-08: "should just be 1 build pipeline that takes what its building: arm, windows,
# mac, but it does the same thing for each no way for 1 to be different".
#
# So there is one build step in the removed build-artifact.yml and it runs this script. Every
# target's difference is a FIELD in release/release-targets.json read below -- never a different
# step, never an `if:`, never a second action. The env block that carries the release public key is
# written once and applies to all five targets because there is only one step for it to be on.
#
# FAIL-CLOSED ON THE KEY, FOR EVERY TARGET, IN ONE PLACE. The check below is the build-time half of
# the fix; scripts/verify-artifact.py's `release_pubkey` and `first_party_plugin` rows are the
# output-side half that proves it actually landed in the bytes. Both are needed: this one cannot
# see a compiler that read the variable and dropped it, and that one cannot run until an artifact
# exists.
#
# Usage:
#   scripts/release-build.sh <target-triple> [--out-dir DIR] [--evidence-dir DIR]
#
# Produces, under --out-dir (default: the repo root):
#   busbar-<target>.<archive>        the release asset, exactly as users download it
# and under --evidence-dir (default: ./build-evidence):
#   artifact.sha256                  the SHA-256 of that archive, which verify-artifact.py binds to
#                                    the bytes it downloads from the release
#   busbar.pgo-verified              pgo-build.sh's proof marker, for targets that declare pgo
#
# Requires: cargo, Python 3.11+ (archiving, manifest/config reading), and
# for pgo targets everything scripts/pgo-build.sh requires.
set -euo pipefail
cd "$(dirname "$0")/.."

# Production owns its flag/profile channel; preserve any existing owner instrumentation by
# refusing to silently replace a rustc wrapper. The final compiler receipt checks resolved args.


TARGET="${1:?usage: release-build.sh <target-triple> [--out-dir DIR] [--evidence-dir DIR]}"
shift
OUT_DIR="$(pwd)"
EVIDENCE_DIR="$(pwd)/build-evidence"
while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --evidence-dir) EVIDENCE_DIR="$2"; shift 2 ;;
    *) echo "release-build.sh: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

# `python3` is the name on Linux and macOS runners; Windows runners expose `python`. Resolving it
# once here is the only concession this script makes to the platform it runs on, and it is a name
# lookup rather than a behaviour difference.
PY=python3
command -v python3 >/dev/null 2>&1 || PY=python
command -v "$PY" >/dev/null 2>&1 || { echo "release-build.sh: no python interpreter on PATH" >&2; exit 1; }

MANIFEST=release/release-targets.json
# Every per-target difference arrives here, as data, from the one file that declares the platforms.
# A target that is not in the manifest cannot be built: an artifact nothing declares is an artifact
# nothing verifies.
eval "$("$PY" - "$TARGET" <<'PY'
import json, shlex, sys
spec = json.load(open("release/release-targets.json"))
want = sys.argv[1]
for t in spec["targets"]:
    if t["target"] == want:
        for k in ("pgo", "archive", "exe"):
            print("SPEC_%s=%s" % (k.upper(), shlex.quote(str(t[k]).lower() if k == "pgo" else str(t[k]))))
        # `triple`: the rust target triple cargo builds. For every ordinary target it IS the
        # target id; a VARIANT artifact (same triple, different ISA floor — today only the
        # arm64 armv8.0 compat build) declares its own `target` id (which names the asset) and
        # points `triple` at the shared rust triple. `baseline` marks that variant: build for
        # the armv8.0 baseline, i.e. WITHOUT the +lse floor the default arm64 artifact raises.
        print("SPEC_TRIPLE=%s" % shlex.quote(t.get("triple", t["target"])))
        print("SPEC_PUBLISHED=%s" % shlex.quote(str(t.get("published", False)).lower()))
        print("SPEC_BASELINE=%s" % shlex.quote(str(t.get("baseline", False)).lower()))
        # `glibc_max` (W17): the newest glibc a linux-gnu artifact may require. Empty elsewhere.
        print("SPEC_GLIBC_MAX=%s" % shlex.quote(str(t.get("glibc_max", ""))))
        break
else:
    sys.exit("release-build.sh: target %r is not declared in release/release-targets.json. Add it "
             "there -- that file is what the build matrix, the verify matrix and the asset list are "
             "all derived from, so a target added anywhere else is built and never verified." % want)
PY
)"

ARCHIVE="busbar-${TARGET}.${SPEC_ARCHIVE}"
VERIFIER_ARCHIVE="busbar-audit-verify-${TARGET}.${SPEC_ARCHIVE}"
mkdir -p "$EVIDENCE_DIR" "$OUT_DIR"
EVIDENCE_DIR="$(cd "$EVIDENCE_DIR" && pwd)"
# Every retry uses fresh capture streams; old evidence cannot survive a failed build.
rm -rf "$EVIDENCE_DIR/cargo-core" "$EVIDENCE_DIR/cargo-audit"
rm -f "$EVIDENCE_DIR/"*.build-closure.json
BUILD_FINISHED=false
clean_failed_build() {
  if [ "$BUILD_FINISHED" != true ]; then
    rm -f "$EVIDENCE_DIR/"*.build-closure.json
    rm -rf "$EVIDENCE_DIR/cargo-core" "$EVIDENCE_DIR/cargo-audit"
    rm -f "$OUT_DIR/$ARCHIVE" "$OUT_DIR/$VERIFIER_ARCHIVE"       "$EVIDENCE_DIR/artifact.sha256" "$EVIDENCE_DIR/audit-verifier.sha256"       "$EVIDENCE_DIR/busbar.pgo-verified" "$EVIDENCE_DIR/busbar.bolt-applied" "$EVIDENCE_DIR/busbar.symbols"
  fi
}
trap clean_failed_build EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
clean_failed_build

scripts/build-provenance-gate.sh --check-build-env || exit 1
RECEIPT_WRAPPER="$(scripts/build-provenance-gate.sh --prepare-wrapper)" || exit 1
RECEIPT_SOURCE="$(env -u GIT_INDEX_FILE -u GIT_DIR -u GIT_WORK_TREE git -C "$(pwd)" rev-parse --verify HEAD)" || exit 1

# ── THE KEY, ASSERTED BEFORE ANYTHING IS COMPILED, FOR EVERY TARGET ─────────────────────────────
# `option_env!("BUSBAR_RELEASE_PUBKEY")` (crates/plugin-loader/src/sign.rs) is a COMPILE-time read that resolves
# to `None` when the variable is absent. There is no build error, no warning, and no runtime
# complaint until an operator installs a signed plugin and is told the binary "embeds no busbar
# release key". Refusing to start the build is the only moment at which that is loud.
#
# ONE IMPLEMENTATION, NOT A COPY OF ONE. This used to be an inline re-implementation of exactly
# what scripts/release-key-guard.sh's `require` half does, while the guard itself had ZERO callers
# anywhere in scripts/ or .github/ - a named guard nobody ran, next to a copy nobody knew was a
# copy. Two copies of a shape check drift, and the half that drifts is the one that is never
# exercised. The guard is the implementation now; its `assert-embedded` half is the output side,
# re-asserted against the shipped bytes by the `release_pubkey` row of release/artifact-contract.json.
echo "[release-build] asserting the release key before compiling $TARGET"
scripts/release-key-guard.sh require
echo "[release-build] target=$TARGET triple=$SPEC_TRIPLE pgo=$SPEC_PGO baseline=$SPEC_BASELINE archive=$SPEC_ARCHIVE key=${BUSBAR_RELEASE_PUBKEY:0:12}…"

# THE BASELINE SWITCH, EXPORTED ONCE, HERE, FOR BOTH ARMS. scripts/pgo-build.sh reads it (and the
# non-PGO arm below mirrors it) to decide whether the arm64 +lse floor applies. It is a manifest
# FIELD, not a second build path: the compat artifact takes the same single build step with one
# parameter flipped, exactly like `pgo` does.
if [ "$SPEC_BASELINE" = "true" ]; then
  export BUSBAR_ARM64_BASELINE=1
fi

# ── THE GLIBC FLOOR, ASSERTED BEFORE ANYTHING IS COMPILED (W17) ─────────────────────────────────
# A linux-gnu binary requires the newest GLIBC_x.y symbol version of the glibc it was LINKED
# against, so the build host's glibc is the users' floor. ubuntu-24.04 links GLIBC_2.39, which
# refuses to start on RHEL 8, Debian 11 or Ubuntu 22.04, with no build error and no warning. The
# linux-gnu rows therefore build inside the pinned baseline image (release-targets.json
# `linux_build_image`, via scripts/release/in-baseline.sh), and this refuses any other host. The
# output half is the `runtime_deps` row of release/artifact-contract.json, which reads the shipped
# bytes' version needs.
if [ -n "$SPEC_GLIBC_MAX" ]; then
  HOST_GLIBC="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')"
  [ -n "$HOST_GLIBC" ] || { echo "[release-build] $TARGET declares glibc_max $SPEC_GLIBC_MAX but this host has no glibc (getconf GNU_LIBC_VERSION). Build it through scripts/release/in-baseline.sh." >&2; exit 1; }
  if [ "$(printf '%s\n%s\n' "$HOST_GLIBC" "$SPEC_GLIBC_MAX" | sort -V | tail -1)" != "$SPEC_GLIBC_MAX" ]; then
    echo "[release-build] REFUSED: this host's glibc is $HOST_GLIBC, newer than $TARGET's glibc_max $SPEC_GLIBC_MAX." >&2
    echo "[release-build] The binary would require GLIBC_$HOST_GLIBC-era symbols and not start on the baseline distros." >&2
    echo "[release-build] Build it inside the pinned baseline: scripts/release/in-baseline.sh scripts/release-build.sh $TARGET ..." >&2
    exit 1
  fi
  echo "[release-build] glibc floor: host $HOST_GLIBC <= glibc_max $SPEC_GLIBC_MAX"
fi

mkdir -p "$EVIDENCE_DIR" "$OUT_DIR"
rm -f "$EVIDENCE_DIR/artifact.sha256" "$EVIDENCE_DIR/busbar.pgo-verified" "$EVIDENCE_DIR/busbar.bolt-applied" "$EVIDENCE_DIR/busbar.symbols"

# ── THE BUILD ───────────────────────────────────────────────────────────────────────────────────
# `pgo` is a PARAMETER to this one step, not a second code path: both arms produce the same binary
# at a path this script then packages identically, and both inherit the same environment, the same
# key assertion above and the same evidence below. Every target now runs on a NATIVE runner, so the
# reason the cross targets could not train a profile is gone; the one target that still declares
# pgo:false says why, in release/release-targets.json, next to the flag.
if [ "$SPEC_PGO" = "true" ]; then
  # THE COMMITTED PROFILE (owner decision D4, 2026-10-26): the release builds from the profile
  # committed for this target, never from a fresh training run, so a second builder gets the same
  # bytes. A target with no committed profile cannot be released: train it on a native backend
  # (the release tooling's `pgo-train <target>`), review, and commit release/pgo/<target>.profdata.
  PROFILE="release/pgo/${TARGET}.profdata"
  [ -s "$PROFILE" ] || { echo "[release-build] no committed PGO profile at $PROFILE: train it with the release tooling's pgo-train for $TARGET on a native backend and commit it" >&2; exit 1; }
  BUSBAR_CARGO_CAPTURE_DIR="$EVIDENCE_DIR/cargo-core" PGO_PROFILE="$PROFILE" PGO_TARGET="$SPEC_TRIPLE" scripts/pgo-build.sh
  BIN="target/pgo/${SPEC_TRIPLE}/release/${SPEC_EXE}"
  MARKER="target/pgo/${SPEC_TRIPLE}/release/busbar.pgo-verified"
  # pgo-build.sh writes the marker ONLY after a non-empty merged profile fed a successful
  # -Cprofile-use build, so a missing marker after a zero exit is a script contract violation, not
  # a build variation. verify-artifact.py's `pgo_applied` row re-asserts its contents against the
  # shipped digest; this copy is what carries it there.
  [ -s "$MARKER" ] || { echo "[release-build] pgo-build.sh exited 0 without writing $MARKER" >&2; exit 1; }
  cp "$MARKER" "$EVIDENCE_DIR/busbar.pgo-verified"
else
  # Flags kept byte-identical to the ones pgo-build.sh's optimised phase passes, minus the profile:
  # the two arms must differ in PGO and in nothing else, or "same build" is a claim rather than a
  # fact.
  #
  # `--locked`, ON BOTH ARMS AND ON EVERY PHASE OF THE PGO ONE. This used to say "no --locked:
  # pgo-build.sh does not pass it either, and the lockfile freshness gate is `gate`'s job, upstream
  # of this one". `gate` does run `cargo build --workspace --locked` - but on a DIFFERENT job on a
  # DIFFERENT runner. Nothing stopped the build of the bytes that actually ship from re-resolving
  # dependencies if the lockfile were stale or absent, and cargo does that silently: the artifact
  # would contain versions no lockfile records and no verification would notice. --locked is free
  # when the lockfile is fresh and a hard refusal when it is not, which is exactly the property
  # wanted on the shipped bytes rather than on a sibling job's.
  #
  # That parity includes the BOLT prerequisite: Linux targets link with --emit-relocs, same case
  # and same flag as pgo-build.sh (see the comment at its EMIT_RELOCS definition — llvm-bolt on
  # aarch64 emits a segfaulting binary when the input carries no relocations; harmless on x86_64;
  # not a flag ld64/link.exe know, hence the Linux gate). Today's only non-PGO target is Windows,
  # so this case is empty in practice — it exists so a Linux target that ever declares pgo:false
  # cannot silently lose the relocations the BOLT pass refuses to run without.
  # The full flag set mirrors pgo-build.sh's EMIT_RELOCS derivation exactly (strip=debuginfo to
  # keep the emitted .rela.* sections the profile's strip=true would delete; the armv8.0-compat
  # build is not BOLTed and keeps the historical fully-stripped, reloc-free link — see
  # pgo-build.sh's derivation comment, including the disproven-erratum note).
  EMIT_RELOCS=""
  if [ "$SPEC_BASELINE" != "true" ]; then
    case "$SPEC_TRIPLE" in
      # Same ELF identity and function-only attribution posture as the PGO release arm.
      *-linux-*) EMIT_RELOCS="-Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--build-id=sha1 -Cstrip=debuginfo" ;;
    esac
  fi
  # Same LSE parity as pgo-build.sh's arm (see the LSE_FLAG definition there): the default arm64
  # Linux artifact raises its floor to armv8.1 (+lse); the baseline variant, and every non-arm64
  # target, does not. Today's only non-PGO target is Windows, so this is parity-by-construction
  # rather than a live branch — the same reason the EMIT_RELOCS mirror above exists.
  LSE_FLAG=""
  if [ "$SPEC_BASELINE" != "true" ]; then
    case "$SPEC_TRIPLE" in
      aarch64-*-linux-*) LSE_FLAG="-Ctarget-feature=+lse" ;;
    esac
  fi
  # The C-runtime linkage (W17), the same derivation as pgo-build.sh's CRT_FLAG: the MSVC build
  # links the CRT statically so the binary needs no Visual C++ Redistributable. This must be in
  # RUSTFLAGS here: an explicit RUSTFLAGS makes cargo ignore .cargo/config.toml's
  # target.<triple>.rustflags, which carries the same flag for every other build. `runtime_deps`
  # asserts the result on the bytes (no C runtime DLL among the imports).
  CRT_FLAG=""
  case "$SPEC_TRIPLE" in
    *-windows-msvc) CRT_FLAG="-Ctarget-feature=+crt-static" ;;
  esac
  # The capture tool is built before, and apart from, the measured build: no remap flags, no receipt wrapper.
  cargo build --locked -p busbar-release-tools --bin cargo-capture --target-dir target/release-tools
  CARGO_CAPTURE="$(pwd)/target/release-tools/debug/cargo-capture"
  # Path remapping, the same two flags pgo-build.sh passes (see REMAP_FLAGS there).
  REMAP_HOME="${CARGO_HOME:-$HOME/.cargo}"
  case "$(pwd)$REMAP_HOME" in *[[:space:]]*) echo "[release-build] the checkout or CARGO_HOME path contains whitespace; --remap-path-prefix cannot be passed through RUSTFLAGS" >&2; exit 1 ;; esac
  REMAP_FLAGS="--remap-path-prefix=$(pwd)=/busbar --remap-path-prefix=$REMAP_HOME=/cargo"
  BUSBAR_PROVENANCE_SOURCE="$RECEIPT_SOURCE" BUSBAR_PROVENANCE_WRAPPER=1 RUSTC_WRAPPER="$RECEIPT_WRAPPER" \
  RUSTFLAGS="${REMAP_FLAGS}${EMIT_RELOCS:+ $EMIT_RELOCS}${LSE_FLAG:+ $LSE_FLAG}${CRT_FLAG:+ $CRT_FLAG}" "$CARGO_CAPTURE" --directory "$EVIDENCE_DIR/cargo-core" -- build --release --locked --manifest-path dist/default/Cargo.toml --bin busbar --target-dir target --target "$SPEC_TRIPLE"
  BIN="target/${SPEC_TRIPLE}/release/${SPEC_EXE}"
  scripts/build-provenance-gate.sh "$BIN" release false
fi
[ -f "$BIN" ] || { echo "[release-build] the build produced no binary at $BIN" >&2; exit 1; }

# ── BOLT, FROM THE COMMITTED LAYOUT PROFILE ─────────────────────────────────────────────────────
# A target with release/bolt/<target>.yaml committed ships the BOLTed, fully stripped rewrite of the
# binary above; a target without one ships the binary above unchanged (the historical recipe, byte
# for byte). The rewrite, its llvm-bolt version pin (release/bolt/<target>.manifest), the stripped
# publication and the busbar.symbols / busbar.bolt-applied evidence are ONE step,
# `scripts/bolt-pass.sh --ship`, so every builder of the shipped bytes (this script, the oracle's
# candidate build, the benchmark build) runs the same rewrite instead of a copy of it.
if [ -f "release/bolt/${TARGET}.yaml" ]; then
  scripts/bolt-pass.sh --ship "$TARGET" --binary "$BIN" --out "${BIN}.bolt" --evidence-dir "$EVIDENCE_DIR"
  BIN="${BIN}.bolt"
fi

VERIFIER_BIN=""
VERIFIER_EXE=""
if [ "$SPEC_PUBLISHED" = "true" ]; then
VERIFIER_EXE="busbar-audit-verify"
case "$SPEC_EXE" in *.exe) VERIFIER_EXE="$VERIFIER_EXE.exe" ;; esac
VERIFIER_FLAGS=""
case "$SPEC_TRIPLE" in *-windows-msvc) VERIFIER_FLAGS="-Ctarget-feature=+crt-static" ;; esac
# This independent offline tool does not consume the server's PGO profile.
scripts/release/cargo-capture.sh begin "$EVIDENCE_DIR/cargo-audit" Cargo.toml "$SPEC_TRIPLE"
env -u CARGO_ENCODED_RUSTFLAGS RUSTFLAGS="$VERIFIER_FLAGS" \
  cargo build --release --locked --package busbar-kernel-audit --bin busbar-audit-verify --target-dir target/audit-verifier --target "$SPEC_TRIPLE" --message-format=json >"$EVIDENCE_DIR/cargo-audit/cargo-messages.jsonl"
scripts/release/cargo-capture.sh end "$EVIDENCE_DIR/cargo-audit" Cargo.toml "$SPEC_TRIPLE"
VERIFIER_BIN="target/audit-verifier/${SPEC_TRIPLE}/release/$VERIFIER_EXE"
[ -f "$VERIFIER_BIN" ] || { echo "[release-build] verifier binary missing" >&2; exit 1; }
[ -f docs/audit-verify.md ] || { echo "[release-build] verifier instructions missing" >&2; exit 1; }

fi

# Third-party attribution (Apache-2.0 s4 and the MIT/BSD/ISC/OpenSSL notice terms) ships with the
# binary: LICENSE, NOTICE and this generated file are archive members beside it.
# cargo-about (https://github.com/EmbarkStudios/cargo-about) reads about.toml and about.hbs; CI installs it.
THIRD_PARTY_LICENSES="$EVIDENCE_DIR/THIRD-PARTY-LICENSES"
cargo about generate --workspace --all-features --locked --fail --config about.toml --output-file "$THIRD_PARTY_LICENSES" about.hbs
export THIRD_PARTY_LICENSES

# ── PACKAGE ─────────────────────────────────────────────────────────────────────────────────────
# One archiver, parameterised by the declared extension, rather than tar here and a zip action
# there. The archive contains exactly one member under exactly the declared name, which is what
# verify-artifact.py's `archive_shape` row asserts and what the documented
# `tar -xzf busbar-<target>.tar.gz && ./busbar` depends on.
"$PY" - "$BIN" "$OUT_DIR/$ARCHIVE" "$SPEC_EXE" "$SPEC_ARCHIVE" "$EVIDENCE_DIR/artifact.sha256"   "$VERIFIER_BIN" "$OUT_DIR/$VERIFIER_ARCHIVE" "$VERIFIER_EXE" "$EVIDENCE_DIR/audit-verifier.sha256" <<'PYARCHIVE'
import gzip, hashlib, os, sys, tarfile, time, zipfile
core, core_out, core_member, kind, core_digest, verifier, verifier_out, verifier_member, verifier_digest = sys.argv[1:]
epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
def package(out, members, digest_out):
    if kind == "zip":
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            for source, name, mode in members:
                entry = zipfile.ZipInfo(name, date_time=time.gmtime(max(epoch, 315532800))[:6])
                entry.external_attr = mode << 16
                entry.compress_type = zipfile.ZIP_DEFLATED
                with open(source, "rb") as data:
                    archive.writestr(entry, data.read())
    else:
        with open(out, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as archive:
            for source, name, mode in members:
                entry = archive.gettarinfo(source, arcname=name)
                entry.mtime = epoch
                entry.uid = entry.gid = 0
                entry.uname = entry.gname = ""
                entry.mode = mode
                with open(source, "rb") as data:
                    archive.addfile(entry, data)
    digest = hashlib.sha256()
    with open(out, "rb") as data:
        for block in iter(lambda: data.read(1 << 20), b""):
            digest.update(block)
    with open(digest_out, "w") as receipt:
        receipt.write(digest.hexdigest() + "  " + os.path.basename(out) + "\n")
    print("[release-build] " + out + " sha256=" + digest.hexdigest())
legal = [(p, os.path.basename(p), 0o644) for p in ("LICENSE", "NOTICE", os.environ["THIRD_PARTY_LICENSES"])]
package(core_out, [(core, core_member, 0o755)] + legal, core_digest)
if verifier:
    package(verifier_out, [(verifier, verifier_member, 0o755), ("docs/audit-verify.md", "audit-verify.md", 0o644)] + legal, verifier_digest)
PYARCHIVE
# Derive the inventory from the actual final build, never a separately resolved SBOM command.
RELEASE_VERSION="$("$PY" -c 'import tomllib; print(tomllib.load(open("dist/default/Cargo.toml", "rb"))["package"]["version"])')"
"$PY" scripts/release/build_closure.py --artifact "$OUT_DIR/$ARCHIVE" \
  --metadata "$EVIDENCE_DIR/cargo-core/cargo-metadata.json" --lock "$EVIDENCE_DIR/cargo-core/Cargo.lock" \
  --messages "$EVIDENCE_DIR/cargo-core/cargo-messages.jsonl" --binary "$BIN" --member "$SPEC_EXE" \
  --package busbar-default --source-commit "$RECEIPT_SOURCE" --target "$SPEC_TRIPLE" \
  --component-name busbar --version "$RELEASE_VERSION" --output "$EVIDENCE_DIR/$ARCHIVE.build-closure.json"
if [ -n "$VERIFIER_BIN" ]; then
  "$PY" scripts/release/build_closure.py --artifact "$OUT_DIR/$VERIFIER_ARCHIVE" \
    --metadata "$EVIDENCE_DIR/cargo-audit/cargo-metadata.json" --lock "$EVIDENCE_DIR/cargo-audit/Cargo.lock" \
    --messages "$EVIDENCE_DIR/cargo-audit/cargo-messages.jsonl" --binary "$VERIFIER_BIN" --member "$VERIFIER_EXE" \
    --package busbar-kernel-audit --source-commit "$RECEIPT_SOURCE" --target "$SPEC_TRIPLE" \
    --component-name busbar-audit-verify --version "$RELEASE_VERSION" --output "$EVIDENCE_DIR/$VERIFIER_ARCHIVE.build-closure.json"
fi
BUILD_FINISHED=true

echo "[release-build] evidence in $EVIDENCE_DIR:"
ls -l "$EVIDENCE_DIR"
echo "$OUT_DIR/$ARCHIVE"
