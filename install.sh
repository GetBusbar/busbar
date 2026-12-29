#!/bin/sh
# Busbar installer. Downloads the latest release binary for your platform from
# https://getbusbar.com/download/, VERIFIES it, and installs it with the provider catalog into the
# current directory (or $BUSBAR_INSTALL_DIR).
#
#   curl -fsSL https://getbusbar.com/install.sh | sh
#
# No sudo, no global install: it drops `busbar` and `providers.yaml` where you run it, then prints
# the next steps. To install onto your PATH, set BUSBAR_INSTALL_DIR *for the shell that runs the
# script*, which is the one on the RIGHT of the pipe:
#
#   curl -fsSL https://getbusbar.com/install.sh | BUSBAR_INSTALL_DIR=/usr/local/bin sh
#
# (`BUSBAR_INSTALL_DIR=... curl ... | sh` sets the variable for curl, not for sh: a silent no-op.)
# A specific release: BUSBAR_VERSION=1.6.0 (default: the newest final release, from latest.json).
# QA requires an explicit launch RC pin and never reads latest.json or the production host:
#   curl -fsSL https://qa.example/install.sh | BUSBAR_STAGE=qa BUSBAR_VERSION=1.6.0-rc.N sh
# BUSBAR_STAGE defaults to main (final releases only); qa accepts only 1.6.0-rc.N, N >= 1.
# QA requires a signed catalog. Production prefers the same signed inputs, then reads
# providers.yaml over HTTPS from the release source for older binary-only packages. A release with
# no catalog in any of them is refused.
#
# WHAT IT VERIFIES, before anything is installed (any failure refuses; nothing is replaced):
#   1. the release's SHA256SUMS carries a valid signature by the Busbar release key below (the QA key
#      for BUSBAR_STAGE=qa) in its Sigstore bundle SHA256SUMS.sigstore.json: `cosign verify-blob` when
#      cosign is installed, else openssl checks the bundle's ECDSA P-256 signature over SHA256SUMS;
#   2. the archive's SHA-256 is the one SHA256SUMS lists for it;
#   3. the binary starts (`--version`) and reports the version of the release being installed.
# Neither cosign nor openssl on the machine: it refuses. The SLSA provenance
# (busbar-vX.Y.Z.provenance.sigstore.json) is published beside the archive for a full check:
# https://getbusbar.com/docs/deploy/binary/#verify-it-yourself
#
# This file is GetBusbar/busbar install.sh; https://getbusbar.com/install.sh is a byte-identical copy.
set -eu

DOWNLOAD="https://getbusbar.com/download/busbar"
INSTALL_DIR="${BUSBAR_INSTALL_DIR:-$(pwd)}"

# The Busbar release signing key (release/engine-artifacts.pub in GetBusbar/busbar): the key every
# release's SHA256SUMS is signed with. A signature by any other key is refused.
RELEASE_KEY='-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExi7cLOPeoR7smTiDRe0n4S0jUSLJ
M5WesFY20TpHSSnNrt8i2x8E1scWGbYheDqmlEeeCwjoitDWN0r3jocPLg==
-----END PUBLIC KEY-----'

# The QA release-candidate key (release/engine-artifacts.qa.pub): release candidates (BUSBAR_STAGE=qa, published
# only on qa.example) are signed with it, never with the key above. A rotation changes this block and the
# engine's committed key together (marketing src/data/release-keys.mjs pins the same bytes).
RELEASE_KEY_QA='-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERV8iF0p/GYZwhZTnmbMm2bKgY6wY
WRtb6MlMix24uxBjBxqqtIbxRTPp7h36o8tyw6MA0jVjQsMKwdcng161sQ==
-----END PUBLIC KEY-----'

say() { printf '\033[1;36mbusbar\033[0m %s\n' "$1"; }
err() { printf '\033[1;31mbusbar: %s\033[0m\n' "$1" >&2; exit 1; }

stage="${BUSBAR_STAGE-main}"
case "$stage" in
  main) ;;
  qa) DOWNLOAD="https://qa.example/download/busbar"; RELEASE_KEY="$RELEASE_KEY_QA" ;;
  *) err "BUSBAR_STAGE must be main or qa; refusing unknown stage '$stage'" ;;
esac

# --- detect platform → Rust target triple --------------------------------------------
os="$(uname -s)"
arch="$(uname -m)"
case "$os" in
  Linux)  plat="unknown-linux-gnu" ;;
  Darwin) plat="apple-darwin" ;;
  *) err "unsupported OS '$os'. Windows: download the .zip from https://getbusbar.com/download/" ;;
esac
case "$arch" in
  x86_64|amd64)   cpu="x86_64" ;;
  arm64|aarch64)  cpu="aarch64" ;;
  *) err "unsupported architecture '$arch'" ;;
esac

# --- which libc? glibc and musl are NOT interchangeable -------------------------------
# Every published Linux artifact is `*-unknown-linux-gnu`: dynamically linked against glibc, and it
# CANNOT run on a musl system (Alpine, and any distroless/musl base built on it). Installed there,
# `./busbar` prints "not found" for a file that is plainly there (the missing ELF interpreter), so
# this refuses up front and says why.
detect_libc() {
  # glibc answers first: a glibc host may also have the musl package, and so its loader, installed.
  if ldd --version 2>&1 | grep -qiE 'gnu libc|glibc'; then echo gnu; return; fi
  if getconf GNU_LIBC_VERSION >/dev/null 2>&1; then echo gnu; return; fi
  if ldd --version 2>&1 | grep -qi 'musl'; then echo musl; return; fi
  for f in /lib/ld-musl-*.so.1; do
    [ -e "$f" ] && { echo musl; return; }
  done
  # Last: gcompat puts a glibc loader name on Alpine.
  for f in /lib/ld-linux-*.so.* /lib64/ld-linux-*.so.* /lib/*/ld-linux-*.so.*; do
    [ -e "$f" ] && { echo gnu; return; }
  done
  echo unknown
}

if [ "$os" = "Linux" ]; then
  libc="$(detect_libc)"
  if [ "$libc" = "musl" ]; then
    err "this is a musl system (Alpine or similar), and busbar publishes no musl build.

  The only Linux artifacts are ${cpu}-unknown-linux-gnu, which are linked against glibc and
  cannot run here: the loader is missing, so the binary would install cleanly and then fail
  with a misleading 'not found'. Refusing to install it.

  Your options:
    - run busbar in the official container image, which is already the right base:
        docker run --rm getbusbar/busbar:latest --version
    - use a glibc image instead of Alpine (debian:12-slim, ubuntu:24.04, or -slim variants
      of the language images);
    - on Alpine specifically, 'apk add gcompat' is NOT sufficient for this binary."
  fi
  if [ "$libc" = "unknown" ]; then
    say "warning: could not identify this system's libc; assuming glibc (the only Linux build
       published). If busbar fails to start with 'not found', you are on musl."
  fi
fi

target="${cpu}-${plat}"

# --- ARM64 Linux: two builds, pick by what the silicon can do -------------------------
#   busbar-aarch64-unknown-linux-gnu.tar.gz          the default, ARMv8.0 and newer (runs everywhere,
#                                                    including Raspberry Pi 4).
#   busbar-aarch64-unknown-linux-gnu-armv8.1.tar.gz  adds LSE atomics (ARMv8.1+): faster on Graviton2
#                                                    and newer, Ampere and Axion.
# The default is used unless the kernel reports LSE (the `atomics` flag in /proc/cpuinfo).
arm_variant=""
if [ "$os" = "Linux" ] && [ "$cpu" = "aarch64" ]; then
  if grep -qiw 'atomics' /proc/cpuinfo 2>/dev/null; then
    arm_variant="-armv8.1"
    say "this CPU has LSE atomics: using the armv8.1 build"
  else
    say "no LSE atomics reported: using the default ARM64 build (ARMv8.0 and newer)"
  fi
fi

# vX.Y.Z, optionally -prerelease. Nothing else is ever used to build a download URL.
valid_tag() {
  [ "$(printf '%s' "${1:-}" | wc -l | tr -d ' ')" -eq 0 ] || return 1
  printf '%s' "${1:-}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
}

tmp="$(mktemp -d)"
staged=""
publishing=false
cleanup() {
  status=$?
  trap - 0
  trap '' HUP INT TERM
  if [ -n "$staged" ]; then
    # Both files were staged on this filesystem. If only the catalog was renamed,
    # put back its previous directory entry (or remove the new one on a fresh install).
    if [ "$publishing" = true ] && [ ! -e "$staged/providers.yaml" ] && [ -e "$staged/busbar" ]; then
      if [ -e "$staged/old-catalog" ] || [ -L "$staged/old-catalog" ]; then
        mv -f "$staged/old-catalog" "$INSTALL_DIR/providers.yaml" || {
          printf 'catalog rollback failed; previous entry preserved in %s/old-catalog\n' "$staged" >&2
          staged=""
          status=1
        }
      else
        rm -f "$INSTALL_DIR/providers.yaml" || status=1
      fi
    fi
    [ -z "$staged" ] || rm -rf "$staged"
  fi
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

fetch() {
  if [ "$stage" = "qa" ]; then
    # A redirect must not turn an RC request into a public-host download.
    curl -fsSL --proto '=https' --max-redirs 0 "$1" -o "$2"
  else
    curl -fsSL --proto '=https' "$1" -o "$2"
  fi
}

# --- which release ---------------------------------------------------------------------
if [ "$stage" = "qa" ]; then
  [ -n "${BUSBAR_VERSION:-}" ] || err "QA requires an explicit BUSBAR_VERSION=1.6.0-rc.N; refusing latest"
fi
if [ -n "${BUSBAR_VERSION:-}" ]; then
  tag="v${BUSBAR_VERSION#v}"
else
  say "finding the latest release..."
  fetch "$DOWNLOAD/latest.json" "$tmp/latest.json" || err "could not fetch $DOWNLOAD/latest.json.
  Check your network/proxy, or pick a release explicitly: BUSBAR_VERSION=X.Y.Z"
  tag="$(sed -n 's/.*"tag"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp/latest.json" | head -1)"
fi
valid_tag "$tag" || err "'$tag' is not a release tag (vX.Y.Z); refusing to download"
if [ "$stage" = "qa" ]; then
  printf '%s' "$tag" | grep -Eq '^v1\.6\.0-rc\.[1-9][0-9]*$' \
    || err "QA requires a 1.6.0-rc.N pin (N >= 1); refusing '$tag'"
else
  printf '%s' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' \
    || err "production accepts final releases only; refusing '$tag'"
fi
base="$DOWNLOAD/$tag"
say "release $tag for $target"

# --- the signed checksums --------------------------------------------------------------
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || err "could not fetch $base/SHA256SUMS"
fetch "$base/SHA256SUMS.sigstore.json" "$tmp/SHA256SUMS.sigstore.json" \
  || err "could not fetch $base/SHA256SUMS.sigstore.json: without the signature nothing is installed"
printf '%s\n' "$RELEASE_KEY" > "$tmp/release.pub"

if command -v cosign >/dev/null 2>&1; then
  if fetch "$base/busbar-trusted-root.json" "$tmp/busbar-trusted-root.json" 2>/dev/null; then
    cosign verify-blob --key "$tmp/release.pub" --trusted-root "$tmp/busbar-trusted-root.json" \
      --use-signed-timestamps --insecure-ignore-tlog=true --bundle "$tmp/SHA256SUMS.sigstore.json" "$tmp/SHA256SUMS" >/dev/null 2>&1 \
      || err "SHA256SUMS of $tag does not carry a valid signature by the Busbar release key (cosign verify-blob failed). Refusing to install."
  else
    cosign verify-blob --key "$tmp/release.pub" --insecure-ignore-tlog=true --bundle "$tmp/SHA256SUMS.sigstore.json" "$tmp/SHA256SUMS" >/dev/null 2>&1 \
      || err "SHA256SUMS of $tag does not carry a valid signature by the Busbar release key (cosign verify-blob failed). Refusing to install."
  fi
  say "SHA256SUMS signature verified (cosign)"
elif command -v openssl >/dev/null 2>&1; then
  # The release job's Sigstore v0.3 bundle: messageSignature.signature is the base64 DER signature over SHA256SUMS.
  sig="$(tr -d '\n' < "$tmp/SHA256SUMS.sigstore.json" | sed -n 's/.*"messageSignature"[[:space:]]*:.*"signature"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9+/=]*\)".*/\1/p')"
  [ -n "$sig" ] || err "the signature bundle of $tag holds no signature. Refusing to install."
  printf '%s' "$sig" | openssl base64 -d -A > "$tmp/SHA256SUMS.sig" 2>/dev/null || err "the signature of $tag is not valid base64. Refusing to install."
  openssl dgst -sha256 -verify "$tmp/release.pub" -signature "$tmp/SHA256SUMS.sig" "$tmp/SHA256SUMS" >/dev/null 2>&1 \
    || err "SHA256SUMS of $tag does not carry a valid signature by the Busbar release key. Refusing to install."
  say "SHA256SUMS signature verified (openssl, the Busbar release key)"
else
  err "neither cosign nor openssl is installed, so the release signature cannot be checked. Refusing to
  install an unverified binary. Install cosign (https://docs.sigstore.dev/cosign/system_config/installation/)
  or openssl, then run this again."
fi

sum_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  else openssl dgst -sha256 -r "$1" | cut -d' ' -f1; fi
}
listed() { awk -v f="$1" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS"; }

asset="busbar-${target}${arm_variant}.tar.gz"
if [ -n "$arm_variant" ] && [ -z "$(listed "$asset")" ]; then
  asset="busbar-${target}.tar.gz"
  say "no armv8.1 build in $tag; using ${asset} (runs on every ARM64 core)"
fi
want="$(listed "$asset")"
printf '%s' "$want" | grep -Eq '^[0-9a-f]{64}$' || err "$asset is not listed in the signed SHA256SUMS of $tag. Refusing to install."

# --- download + verify + extract the binary --------------------------------------------
say "downloading ${asset}..."
fetch "$base/$asset" "$tmp/busbar.tar.gz" || err "download failed: $base/$asset"
got="$(sum_of "$tmp/busbar.tar.gz")"
[ "$got" = "$want" ] || err "checksum mismatch for $asset: SHA256SUMS lists $want, the download is $got. Refusing to install."
say "checksum verified: $asset"
mkdir "$tmp/x"
tar -xzf "$tmp/busbar.tar.gz" -C "$tmp/x"
bin="$(find "$tmp/x" -type f -name busbar | head -1)"
[ -n "$bin" ] || err "binary not found in archive"

mkdir -p "$INSTALL_DIR"
# A private directory on the destination filesystem stages both files and serializes installers.
work="$INSTALL_DIR/.busbar-install"
mkdir -m 700 "$work" || err "could not create $work; check for another or an interrupted installation"
staged="$work"
for destination in "$INSTALL_DIR/busbar" "$INSTALL_DIR/providers.yaml"; do
  [ ! -d "$destination" ] || err "$destination is a directory"
  if [ -e "$destination" ] && [ ! -f "$destination" ]; then
    err "$destination must be a regular file"
  fi
done
cp "$bin" "$staged/busbar"
chmod 0755 "$staged/busbar"

if ! smoke="$("$staged/busbar" --version 2>&1)"; then
  err "downloaded busbar $tag for $target, but it does not run on this machine, so it has
  not been installed. Any previous installation is unchanged.

  The system said: ${smoke:-(no output)}

  A 'not found' here means the ELF interpreter is missing, i.e. a libc mismatch: the
  published Linux builds are glibc-only and this looks like a musl system.
  A 'cannot execute binary file' means the architecture is wrong (detected: $arch).
  An 'Illegal instruction' on ARM64 with the -armv8.1 build means this CPU lacks LSE
  atomics: download busbar-aarch64-unknown-linux-gnu.tar.gz (the default build) instead.

  Run busbar in the official container image instead:
    docker run --rm getbusbar/busbar:latest --version"
fi

# The signature does not bind the tag: an older signed release must not install under a newer label.
reported="$(printf '%s\n' "$smoke" | awk 'NR == 1 && $1 == "busbar" { print $2 }')"
[ "$reported" = "${tag#v}" ] || err "expected busbar ${tag#v} but downloaded binary reported '${reported:-unknown}'"

# Prefer catalog bytes covered by the release signature. A listed sidecar must verify.
catalog="$(find "$tmp/x" -type f -name providers.yaml | head -1)"
provenance="signed archive"
if [ -z "$catalog" ]; then
  catalog="$tmp/providers.yaml"
  want_catalog="$(listed providers.yaml)"
  if [ -n "$want_catalog" ]; then
    printf '%s' "$want_catalog" | grep -Eq '^[0-9a-f]{64}$' || err "invalid signed catalog digest for $tag"
    fetch "$base/providers.yaml" "$catalog" || err "could not fetch $base/providers.yaml"
    [ "$(sum_of "$catalog")" = "$want_catalog" ] || err "checksum mismatch for providers.yaml of $tag"
    provenance="signed release checksum"
  elif [ "$stage" = "qa" ]; then
    err "providers.yaml is absent from the archive and signed SHA256SUMS of $tag"
  else
    # Current signed binaries identify their clean source checkout. Older ones only identify a tag.
    source_commit="$(printf '%s\n' "$smoke" | awk '$1 == "build:" {
      for (i = 2; i <= NF; i++) {
        if ($i == "source-clean=true") clean = 1
        if ($i ~ /^source-commit=/) commit = substr($i, 15)
      }
      if (clean && length(commit) == 40 && commit ~ /^[0-9a-f]+$/) print commit
      exit
    }')"
    found=false
    for source_ref in "$source_commit" "refs/tags/$tag"; do
      [ -n "$source_ref" ] || continue
      url="https://raw.githubusercontent.com/GetBusbar/busbar/$source_ref/providers.yaml"
      # Only a confirmed absent file permits a weaker source. A transport failure or
      # unexpected status leaves the installed files alone.
      code="$(curl -sS --proto '=https' -o "$catalog" -w '%{http_code}' "$url")" || err "could not fetch $url"
      case "$code" in
        200)
          provenance="GitHub HTTPS source $source_ref; catalog has no separate release checksum"
          found=true
          break
          ;;
        404|410) ;;
        *) err "could not fetch $url (HTTP $code)" ;;
      esac
    done
    [ "$found" = true ] || err "no providers.yaml is bound to $tag (archive, signed SHA256SUMS or release source); refusing to install an unversioned catalog"
  fi
fi
[ -s "$catalog" ] || err "providers.yaml of $tag is empty"
cp "$catalog" "$staged/providers.yaml"
chmod 0644 "$staged/providers.yaml"

# Preserve the catalog's inode, permissions, and symlink identity for rollback.
if [ -e "$INSTALL_DIR/providers.yaml" ] || [ -L "$INSTALL_DIR/providers.yaml" ]; then
  ln -P "$INSTALL_DIR/providers.yaml" "$staged/old-catalog" || err "could not back up providers.yaml"
fi
publishing=true
mv -f "$staged/providers.yaml" "$INSTALL_DIR/providers.yaml" || err "could not install providers.yaml"
mv -f "$staged/busbar" "$INSTALL_DIR/busbar" || err "could not install busbar"
publishing=false

say "installed busbar $tag → $INSTALL_DIR/busbar (binary signature and checksum verified)"
say "installed providers.yaml ($provenance)"
cat <<EOF

Next steps:
  1. In the installation directory ($INSTALL_DIR), save this as config.yaml:

       config_version: 1
       listen: "127.0.0.1:8080"
       listen_insecure_transport: { accept: [plaintext], reason: "local trial" }
       admin_listen: "127.0.0.1:8081"
       admin_listen_insecure_transport: { accept: [plaintext], reason: "local admin" }
       store: { module: memory }
       identity-providers:
         admin-tokens: { module: admin-tokens, settings: { sha256: "\${ADMIN_TOKEN_SHA256}" } }
       auth:
         chain: [anonymous]
         admin_auth: [admin-tokens]
         role_bindings:
           anonymous:
             "*": { allowed_pools: [fast] }
       providers:
         anthropic: { api_key: { env: ANTHROPIC_KEY } }
       pools:
         models:
           claude: { provider: anthropic, upstream_model: claude-sonnet-4-5 }
         fast:
           members: [{ model: claude, weight: 1 }]

  2. Set your provider key and create a local admin token:

       export ANTHROPIC_KEY=sk-ant-...
       export BUSBAR_ADMIN_TOKEN="\$(openssl rand -base64 32)"
       export ADMIN_TOKEN_SHA256="\$(printf %s "\$BUSBAR_ADMIN_TOKEN" | openssl dgst -sha256 -r | cut -d' ' -f1)"
       ./busbar --config ./config.yaml --validate
       ./busbar --config ./config.yaml

  3. From another terminal, send a request:

       curl http://127.0.0.1:8080/v1/chat/completions \\
         -H 'content-type: application/json' \\
         -d '{"model":"fast","messages":[{"role":"user","content":"Hello!"}]}'

Docs: https://getbusbar.com  ·  Agent-readable: https://getbusbar.com/llms.txt
EOF
