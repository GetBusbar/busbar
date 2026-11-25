#!/usr/bin/env bash
# The product libraries the root and dist/default tests read by variable, built from the admitted
# product vector (scripts/ci-product-pins.json): one place, called by the CI jobs that run those
# tests (root-tests, mr-red-proof, the root red evidence job) and by a build machine.
#
#   . scripts/test-libs.sh && test_libs            # every library below
#   . scripts/test-libs.sh && test_libs sqlite     # only the named ones
#
# Each library is the product's own plugin crate at its pinned commit, lock checked against the pin
# and SDK checked against the cohort, built `--features dropped-in` in the debug profile. A miss is
# a failure of the job's set-up (return 1), never a skipped test.
#
# The contract an image is built against is THIS tree's, never the plugin's own SDK pin: every busbar
# crate the plugin's lock reaches is patched to this tree's crate of the same name (both source URLs a
# plugin may name busbar by), exactly as dist/default's [patch] does for a linked row. The image so
# carries the engine contract of the tree under test and the loader's contract check (BUSBAR-6013)
# judges it as it would a rebuilt release image; a plugin source that no longer compiles against this
# tree is a set-up failure (the plugin needs its repin), never a stale image staged.
#
# Reads: TEST_LIBS_GIT (the forge's GetBusbar group URL; default $CI_SERVER_URL/GetBusbar),
#   TEST_LIBS_SRC (where the pinned sources are fetched; default $CI_PROJECT_DIR/target/test-libs/src;
#   a source already there at the pinned commit is used as it is, so an offline machine works once
#   fetched), TEST_LIBS_OUT (target directories; default $CI_PROJECT_DIR/target/test-libs).
# Writes: one exported variable per library and ci-reports/house/<name>.sha256 and a row of source.jsonl.

# name  variable                              repository
# Only the two the tests still read once the old plugin interface is deleted. The tests that read
# BUSBAR_TEST_TCP_CDYLIB, _HTTP_, _RANKING_, _WEBREQUEST_ and BUSBAR_GOVERNANCE_TEST_PLANE_PLUGIN load
# through the old door and go with it: they get no row here. The dist/default e2e tests (tests/e2e_support) drop in
# the three MIN-3 images the default distribution does not link (separate plugins, not built-ins): ws,
# webhook-signature, webrequest. The token-verifying auth tests (root and dist/default,
# `token_verifier_cdylib_path`) drop in the OIDC product's MIN-3 image: oidc.
# The native listener's AWS4 proof (listener_native_auth.rs G:178) drops in the sigv4 MIN-3 image, and its outbound-need
# proof (G:180) the oauth MIN-3 image (its token-endpoint mint need): rows sigv4 and oauth.
TEST_LIBS_TABLE='
sqlite             BUSBAR_TEST_SQLITE_CDYLIB                    busbar-store-sqlite
mysql              BUSBAR_TEST_MYSQL_CDYLIB                     busbar-store-mysql
ws                 BUSBAR_TEST_TRANSPORT_WS_CDYLIB              busbar-transport-ws
webhook-signature  BUSBAR_TEST_AUTH_WEBHOOK_SIGNATURE_CDYLIB    busbar-auth-webhook-signature
webrequest         BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB           busbar-hook-webrequest
oidc               BUSBAR_TEST_AUTH_OIDC_CDYLIB                 busbar-auth-oidc
sigv4              BUSBAR_TEST_AUTH_SIGV4_CDYLIB                busbar-auth-sigv4
oauth              BUSBAR_TEST_AUTH_OAUTH_CDYLIB                busbar-auth-oauth
export-prometheus  BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB          busbar-export-prometheus
export-webhook     BUSBAR_TEST_EXPORT_WEBHOOK_CDYLIB            busbar-export-webhook
export-file        BUSBAR_TEST_EXPORT_FILE_CDYLIB               busbar-export-file
export-otlp        BUSBAR_TEST_EXPORT_OTLP_CDYLIB               busbar-export-otlp
'

test_lib() { # test_lib <name> <variable> <repository>
  local name=$1 variable=$2 repo=$3 root pins pin revision lock sdk package image source out built contract patches
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  pins=$root/scripts/ci-product-pins.json
  pin=$(jq -ce --arg repo "$repo" '[.products[] | select(.repo == $repo)] | select(length == 1) | .[0]' "$pins") || { echo "test-libs: $repo is not exactly one row of the product vector"; return 1; }
  revision=$(jq -er '.commit | select(test("^[0-9a-f]{40}$"))' <<<"$pin") || return 1
  lock=$(jq -er '.lock_sha256 | select(test("^[0-9a-f]{64}$"))' <<<"$pin") || return 1
  package=$(jq -er '.package' <<<"$pin") || return 1
  image=$(jq -er '.image' <<<"$pin") || return 1
  sdk=$(jq -er '.sdk | select(test("^[0-9a-f]{40}$"))' "$pins") || return 1
  # A row re-pinned onto a later engine interface than the vector's cohort (an interface move's fan-out, each
  # plugin rebuilt on the moved engine commit) states that commit as its own `sdk`; it is checked exactly as
  # the cohort is, and every other row keeps the vector's cohort.
  if jq -e 'has("sdk")' <<<"$pin" >/dev/null; then
    sdk=$(jq -er '.sdk | select(test("^[0-9a-f]{40}$"))' <<<"$pin") || { echo "test-libs: $repo states an sdk that is not a full commit"; return 1; }
  fi
  source=${TEST_LIBS_SRC:-$root/target/test-libs/src}/$repo
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/$name
  if [ "$(git -C "$source" rev-parse -q --verify HEAD 2>/dev/null)" != "$revision" ]; then
    rm -rf "$source" && mkdir -p "$source" && git init -q "$source" || return 1
    git -C "$source" fetch -q --depth 1 "${TEST_LIBS_GIT:-${CI_SERVER_URL%/}/GetBusbar}/$repo.git" "$revision" && git -C "$source" checkout -q FETCH_HEAD || { echo "test-libs: $repo at $revision could not be fetched"; return 1; }
  fi
  test "$(git -C "$source" rev-parse HEAD)" = "$revision" || return 1
  test -z "$(git -C "$source" status --porcelain --untracked-files=no)" || { echo "test-libs: $source is not the pinned source"; return 1; }
  printf '%s  %s\n' "$lock" "$source/Cargo.lock" | sha256sum -c --quiet || { echo "test-libs: $repo lock differs from its pin"; return 1; }
  # The cohort is the pinned SDK commit, or `candidate`: a plugin source following the engine tag candidate
  # (the E01 tips) names no commit, and the build below patches every busbar crate to this tree either way.
  case "$(cut -d' ' -f1 "$source/.busbar-ref")" in
    "$sdk" | candidate) ;;
    *) echo "test-libs: $repo source SDK differs from the declared product cohort"; return 1 ;;
  esac
  contract=$(git -C "$root" rev-parse HEAD) || return 1
  patches=$(test_lib_contract_patches "$root" "$source/Cargo.lock") || { echo "test-libs: $repo names a busbar crate this tree does not carry"; return 1; }
  # The patches re-resolve the busbar rows of the plugin's lock (not --locked); the pinned lock is put
  # back whatever the build's outcome, so the source stays the pinned source.
  mapfile -t patches <<<"$patches"
  cargo build --manifest-path "$source/Cargo.toml" -p "$package" --lib --features dropped-in --target-dir "$out" "${patches[@]}"
  built=$?
  git -C "$source" checkout -q -- Cargo.lock || return 1
  test "$built" = 0 || { echo "test-libs: $repo does not build against this tree's contract ($contract)"; return 1; }
  built=$out/debug/$image
  test -f "$built" || { echo "test-libs: $package built no $image"; return 1; }
  export "$variable=$built"
  mkdir -p "$root/ci-reports/house" || return 1
  sha256sum "$built" > "$root/ci-reports/house/$name.sha256" || return 1
  jq -n --arg name "$name" --arg variable "$variable" --arg repo "$repo" --arg commit "$revision" --arg sdk "$sdk" --arg contract "$contract" \
    '{name:$name,variable:$variable,repo:$repo,commit:$commit,sdk:$sdk,contract:$contract,profile:"debug",features:["dropped-in"],trust:"actual test fixture; not signed shipping evidence"}' \
    >> "$root/ci-reports/house/source.jsonl" || return 1
  echo "test-libs: $variable=$built ($repo@$revision, built against this tree's contract $contract)"
}

# test_lib_contract_patches <root> <plugin Cargo.lock>: one `--config` argument per line patching every busbar
# crate the lock reaches (a package whose source is GetBusbar/busbar by git) to this tree's crate of that name,
# under both URLs a plugin names busbar by. A cargo `--config` patch wins over the plugin manifest's own patch of
# the same crate. A crate this tree's workspace does not carry is a failure (return 1), never an unpatched row.
test_lib_contract_patches() {
  local root=$1 lock=$2 members manifest crates crate dir url
  # name and directory of every crate of this tree, workspace member, its own lock root (busbar-crypto-backend) or
  # a crate carried in-tree under third_party/ (dimpl, which plugin locks reach from this tree by git)
  members=$(for manifest in "$root"/crates/*/Cargo.toml "$root"/third_party/*/Cargo.toml; do
    awk -v dir="${manifest%/Cargo.toml}" '/^\[/ { on = ($0 == "[package]") } on && $1 == "name" && $2 == "=" { gsub(/"/, "", $3); print $3, dir; exit }' "$manifest"
  done)
  crates=$(awk '/^\[\[package\]\]/ { name = "" } /^name = / { name = $3; gsub(/"/, "", name) }
    /^source = "git\+https:\/\/(github\.com|git\.getbusbar\.dev)\/GetBusbar\/busbar(\.git)?[?#]/ { print name }' "$lock" | sort -u)
  test -n "$crates" || return 1
  for crate in $crates; do
    dir=$(awk -v crate="$crate" '$1 == crate { print $2 }' <<<"$members")
    test -n "$dir" && test "${dir//$'\n'/}" = "$dir" || { echo "test-libs: no single crate $crate in this tree" >&2; return 1; }
    for url in https://github.com/GetBusbar/busbar https://git.getbusbar.dev/GetBusbar/busbar.git; do
      printf '%s\n' "--config=patch.\"$url\".$crate.path=\"$dir\""
    done
  done
}

test_libs() { # test_libs [name...]: the named libraries, or every row of the table
  local want=" $* " name variable repo failed=0
  while read -r name variable repo; do
    [ -n "$name" ] || continue
    if [ "$want" != "  " ] && [ "${want#* "$name" }" = "$want" ]; then continue; fi
    test_lib "$name" "$variable" "$repo" || { echo "test-libs: $name ($variable) NOT provisioned"; failed=1; }
  done <<<"$TEST_LIBS_TABLE"
  # The native-listener fixture is staged from the sqlite row: with every row, or when named.
  if [ "$want" = "  " ] || [ "${want#* native-listener-fixture }" != "$want" ]; then
    test_native_listener_fixture || { echo "test-libs: native-listener-fixture (BUSBAR_NATIVE_LISTENER_FIXTURE) NOT provisioned"; failed=1; }
  fi
  # The recording plane is built from this tree: with every row, or when named.
  if [ "$want" = "  " ] || [ "${want#* recording-plane }" != "$want" ]; then
    test_recording_plane || { echo "test-libs: recording-plane (BUSBAR_TEST_PLANE_RECORDING_CDYLIB) NOT provisioned"; failed=1; }
  fi
  if [ "$want" = "  " ] || [ "${want#* open-body-fixtures }" != "$want" ]; then
    test_open_body_fixtures || { echo "test-libs: open-body-fixtures NOT provisioned"; failed=1; }
  fi
  # The neutral durable fixture stores are built from this tree: with every row, or when named.
  if [ "$want" = "  " ] || [ "${want#* fixture-stores }" != "$want" ]; then
    test_fixture_stores || { echo "test-libs: fixture-stores (BUSBAR_TEST_FIXTURE_STORE_CDYLIB, BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB) NOT provisioned"; failed=1; }
  fi
  # The witness plane is built from this tree: with every row, or when named.
  if [ "$want" = "  " ] || [ "${want#* witness-plane }" != "$want" ]; then
    test_witness_plane || { echo "test-libs: witness-plane (BUSBAR_TEST_WITNESS_PLANE_CDYLIB) NOT provisioned"; failed=1; }
  fi
  # The issuer-squat and delegate-squat planes are built from this tree: with every row, or when named.
  if [ "$want" = "  " ] || [ "${want#* issuer-squat-plane }" != "$want" ]; then
    test_issuer_squat_plane || { echo "test-libs: issuer-squat-plane (BUSBAR_TEST_PLANE_ISSUER_SQUAT_CDYLIB, BUSBAR_TEST_PLANE_DELEGATE_SQUAT_CDYLIB) NOT provisioned"; failed=1; }
  fi
  if [ "$want" = "  " ] || [ "${want#* credential-plane }" != "$want" ]; then
    test_credential_plane || { echo "test-libs: credential-plane NOT provisioned"; failed=1; }
  fi
  # The widgets plane is built from this tree: with every row, or when named.
  if [ "$want" = "  " ] || [ "${want#* widgets-plane }" != "$want" ]; then
    test_widgets_plane || { echo "test-libs: widgets-plane (BUSBAR_TEST_PLANE_WIDGETS_CDYLIB) NOT provisioned"; failed=1; }
  fi
  # The replacement hook is built from this tree: with every row, or when named.
  if [ "$want" = "  " ] || [ "${want#* replacement-hook }" != "$want" ]; then
    test_replacement_hook || { echo "test-libs: replacement-hook (BUSBAR_TEST_HOOK_REPLACEMENT_CDYLIB) NOT provisioned"; failed=1; }
  fi
  # The loader's example cdylibs are built into the job's own target directory: with every row, or when named.
  if [ "$want" = "  " ] || [ "${want#* loader-examples }" != "$want" ]; then
    test_loader_examples || { echo "test-libs: loader-examples NOT provisioned"; failed=1; }
  fi
  return "$failed"
}

# Test-only images for dist/default's WebSocket to HTTP/2 HMAC chain proof.
test_open_body_fixtures() {
  local root out
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/recording-plane
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-test \
    --example open_body_plane --example ref_auth_image --example fixture_verifier_image --example ref_export_image --example ref_export_pull_image --example ref_export_dest_image --example ref_auth_io_image --example ref_login_redirect_image --example ref_login_credential_image --target-dir "$out" || return 1
  export BUSBAR_TEST_OPEN_BODY_PLANE_CDYLIB=$out/debug/examples/libopen_body_plane.so
  export BUSBAR_TEST_REF_AUTH_CDYLIB=$out/debug/examples/libref_auth_image.so
  export BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB=$out/debug/examples/libfixture_verifier_image.so
  export BUSBAR_TEST_REF_EXPORT_CDYLIB=$out/debug/examples/libref_export_image.so
  export BUSBAR_TEST_REF_EXPORT_PULL_CDYLIB=$out/debug/examples/libref_export_pull_image.so
  export BUSBAR_TEST_REF_EXPORT_DEST_CDYLIB=$out/debug/examples/libref_export_dest_image.so
  export BUSBAR_TEST_REF_AUTH_IO_CDYLIB=$out/debug/examples/libref_auth_io_image.so
  export BUSBAR_TEST_REF_LOGIN_REDIRECT_CDYLIB=$out/debug/examples/libref_login_redirect_image.so
  export BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB=$out/debug/examples/libref_login_credential_image.so
  test -f "$BUSBAR_TEST_OPEN_BODY_PLANE_CDYLIB" && test -f "$BUSBAR_TEST_REF_AUTH_CDYLIB" && test -f "$BUSBAR_TEST_FIXTURE_VERIFIER_CDYLIB" && test -f "$BUSBAR_TEST_REF_EXPORT_CDYLIB" && test -f "$BUSBAR_TEST_REF_EXPORT_PULL_CDYLIB" && test -f "$BUSBAR_TEST_REF_EXPORT_DEST_CDYLIB" && test -f "$BUSBAR_TEST_REF_AUTH_IO_CDYLIB" && test -f "$BUSBAR_TEST_REF_LOGIN_REDIRECT_CDYLIB" && test -f "$BUSBAR_TEST_REF_LOGIN_CREDENTIAL_CDYLIB"
}

# The SDK test kit's neutral durable fixture store (crates/busbar-plugin-test/tests/fixtures/fixture_store.rs) under its
# two identities: the Store the engine's durability, admin and boot tests configure (a file-backed dataset that survives
# a reopen and a process restart), and a second, distinct store plugin for the upload and rollback tests. Built from this
# tree in the debug profile, in the recording plane's target directory (one SDK test kit build). Never a row of
# dist/default and never a release artifact. Writes BUSBAR_TEST_FIXTURE_STORE_CDYLIB and
# BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB.
test_fixture_stores() {
  local root out
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/recording-plane
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-test \
    --example fixture_store_image --example fixture_store_second_image --target-dir "$out" || return 1
  export BUSBAR_TEST_FIXTURE_STORE_CDYLIB=$out/debug/examples/libfixture_store_image.so
  export BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB=$out/debug/examples/libfixture_store_second_image.so
  test -f "$BUSBAR_TEST_FIXTURE_STORE_CDYLIB" && test -f "$BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB"
}

# The SDK test kit's witness plane (crates/busbar-plugin-test/tests/fixtures/witness_plane.rs; GENERIC-MEMBERS
# section 5): a non-LLM plane stating its own member-set words, for dist/default's witness_member_sets test. Built
# from this tree in the debug profile, in the recording plane's target directory. Never a row of dist/default and
# never a release artifact. Writes BUSBAR_TEST_WITNESS_PLANE_CDYLIB.
test_witness_plane() {
  local root out
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/recording-plane
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-test \
    --example witness_plane --target-dir "$out" || return 1
  export BUSBAR_TEST_WITNESS_PLANE_CDYLIB=$out/debug/examples/libwitness_plane.so
  test -f "$BUSBAR_TEST_WITNESS_PLANE_CDYLIB"
}

# The SDK test kit's replacement hook image (crates/busbar-plugin-test/tests/fixtures/replacement_hook.rs; P095-25):
# a second dropped-in hook, distinct from every product hook, so the admin hook replacement test swaps a live hook's
# module to another image (two archives of one image are one plugin claimed twice, which the loader refuses). Built
# from this tree in the debug profile, in the recording plane's target directory (one SDK test kit build); the test
# stages it signed under the fixture publisher. Never a row of dist/default and never a release artifact. Writes
# BUSBAR_TEST_HOOK_REPLACEMENT_CDYLIB and its ci-reports/house/replacement-hook.sha256.
test_replacement_hook() {
  local root out image
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/recording-plane
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-test --example replacement_hook --target-dir "$out" || return 1
  image=$out/debug/examples/libreplacement_hook.so
  test -f "$image" || { echo "test-libs: busbar-plugin-test built no $image"; return 1; }
  export BUSBAR_TEST_HOOK_REPLACEMENT_CDYLIB=$image
  mkdir -p "$root/ci-reports/house" || return 1
  sha256sum "$image" > "$root/ci-reports/house/replacement-hook.sha256" || return 1
  echo "test-libs: BUSBAR_TEST_HOOK_REPLACEMENT_CDYLIB=$image (built from this tree; not shipping evidence)"
}

# The loader's example cdylibs (crates/plugin-loader/tests/fixtures: native_schema_bomb, ...). The root tests find them
# beside their own test binary (target/<profile>/examples, root/tests/test_plugins.rs `libraries`), not by a variable,
# and `cargo test` only checks an example, so they are built here into the job's target directory (the one CARGO_TARGET_DIR
# names), same debug profile as the tests. A miss is a failure of the job's set-up, never a skipped test.
test_loader_examples() {
  local root
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-loader --examples || return 1
  test -n "$(find "${CARGO_TARGET_DIR:-$root/target}/debug/examples" -maxdepth 1 -name '*native_schema_bomb*' \( -name '*.so' -o -name '*.dylib' \) -print -quit)" || { echo "test-libs: busbar-plugin-loader built no native_schema_bomb image"; return 1; }
  echo "test-libs: busbar-plugin-loader examples built into ${CARGO_TARGET_DIR:-$root/target}/debug/examples"
}

# The SDK test kit's issuer-squat plane image (crates/busbar-plugin-test/tests/fixtures/issuer_squat_plane.rs;
# ISSUER-PATH-RESERVE, OAUTH-CORE S12): its one route claims the issuer's `POST /token`, so dist/default's
# issuer_path_reserved test shows boot refusing a plane on an issuer path. Built from this tree in the debug profile,
# in the recording plane's target directory (one SDK test kit build); the test stages it signed under the fixture
# publisher. Never a row of dist/default and never a release artifact. Writes BUSBAR_TEST_PLANE_ISSUER_SQUAT_CDYLIB
# and its ci-reports/house/issuer-squat-plane.sha256. The same build makes the delegate-squat plane image
# (tests/fixtures/delegate_squat_plane.rs; A2-HTTP): its one route claims core's `POST /auth/delegate`, and the same
# test file shows boot refusing it. Writes BUSBAR_TEST_PLANE_DELEGATE_SQUAT_CDYLIB and its
# ci-reports/house/delegate-squat-plane.sha256.
test_issuer_squat_plane() {
  local root out image delegate
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/recording-plane
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-test --example issuer_squat_plane --example delegate_squat_plane --target-dir "$out" || return 1
  image=$out/debug/examples/libissuer_squat_plane.so
  test -f "$image" || { echo "test-libs: busbar-plugin-test built no $image"; return 1; }
  export BUSBAR_TEST_PLANE_ISSUER_SQUAT_CDYLIB=$image
  mkdir -p "$root/ci-reports/house" || return 1
  sha256sum "$image" > "$root/ci-reports/house/issuer-squat-plane.sha256" || return 1
  echo "test-libs: BUSBAR_TEST_PLANE_ISSUER_SQUAT_CDYLIB=$image (built from this tree; not shipping evidence)"
  delegate=$out/debug/examples/libdelegate_squat_plane.so
  test -f "$delegate" || { echo "test-libs: busbar-plugin-test built no $delegate"; return 1; }
  export BUSBAR_TEST_PLANE_DELEGATE_SQUAT_CDYLIB=$delegate
  sha256sum "$delegate" > "$root/ci-reports/house/delegate-squat-plane.sha256" || return 1
  echo "test-libs: BUSBAR_TEST_PLANE_DELEGATE_SQUAT_CDYLIB=$delegate (built from this tree; not shipping evidence)"
}

# Bound credential mint and revoke through a dropped-in plane (A2-HOST-OPS).
test_credential_plane() {
  local root out image
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/recording-plane
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-test --example credential_plane --target-dir "$out" || return 1
  image=$out/debug/examples/libcredential_plane.so
  test -f "$image" || { echo "test-libs: missing $image"; return 1; }
  export BUSBAR_TEST_PLANE_CREDENTIAL_CDYLIB=$image
}

# The SDK test kit's widgets plane image (crates/busbar-plugin-test/tests/fixtures/widgets_plane.rs; GENERIC-UNITS f):
# two made-up count classes and one money walk route charging both, so a distribution test proves a unit core never
# names is priced, limited and budgeted. Built from this tree in the debug profile, in the recording plane's target
# directory (one SDK test kit build); the test stages it signed under the fixture publisher. Never a row of
# dist/default and never a release artifact. Writes BUSBAR_TEST_PLANE_WIDGETS_CDYLIB and its
# ci-reports/house/widgets-plane.sha256.
test_widgets_plane() {
  local root out image
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/recording-plane
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-test --example widgets_plane --target-dir "$out" || return 1
  image=$out/debug/examples/libwidgets_plane.so
  test -f "$image" || { echo "test-libs: busbar-plugin-test built no $image"; return 1; }
  export BUSBAR_TEST_PLANE_WIDGETS_CDYLIB=$image
  mkdir -p "$root/ci-reports/house" || return 1
  sha256sum "$image" > "$root/ci-reports/house/widgets-plane.sha256" || return 1
  echo "test-libs: BUSBAR_TEST_PLANE_WIDGETS_CDYLIB=$image (built from this tree; not shipping evidence)"
}

# The SDK test kit's recording plane image (crates/busbar-plugin-test/tests/fixtures/recording_plane.rs; OWED-095
# F:154): it writes down the settings core hands each open, so dist/default's interpolated_credential_reference
# test reads what a plane was given. Built from this tree in the debug profile; the test stages it signed under the
# fixture publisher. Never a row of dist/default and never a release artifact. Writes
# BUSBAR_TEST_PLANE_RECORDING_CDYLIB and its ci-reports/house/recording-plane.sha256.
test_recording_plane() {
  local root out image
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/recording-plane
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-test --example recording_plane --target-dir "$out" || return 1
  image=$out/debug/examples/librecording_plane.so
  test -f "$image" || { echo "test-libs: busbar-plugin-test built no $image"; return 1; }
  export BUSBAR_TEST_PLANE_RECORDING_CDYLIB=$image
  mkdir -p "$root/ci-reports/house" || return 1
  sha256sum "$image" > "$root/ci-reports/house/recording-plane.sha256" || return 1
  echo "test-libs: BUSBAR_TEST_PLANE_RECORDING_CDYLIB=$image (built from this tree; not shipping evidence)"
}

# The runner-supplied native-listener fixture (crates/busbar/src/tests/native_listener.rs reads
# BUSBAR_NATIVE_LISTENER_FIXTURE): one directory holding
#   plugins/            the application Store image (the sqlite row, BUSBAR_TEST_SQLITE_CDYLIB) packed with this
#                       tree's busbar-plugin-pack and signed with the loader's TEST seed (the same 0x5a seed as below)
#                       under the fixture publisher, exactly as root/tests/test_plugins.rs `trusted_config` trusts it;
#   config.yaml         that Store (its stamped name, settings db_path beside plugins/), the same plugin policy the
#                       Store is admitted under (BUSBAR-3170), the data listener on loopback at the default port; no
#                       plane, auth instance or provisioning consumer (the test refuses one); the data chain names
#                       the open relay (`chain: [anonymous]`), as an empty chain is refused at assembly;
#   transport-identity  the image this distribution assigns the http carrier (dist/default/Cargo.toml
#                       [package.metadata.busbar.carriers]).
# Remade on every call (a fresh Store file). Test-key signed: an actual test fixture, never shipping evidence.
TEST_FIXTURE_PUBLISHER=distribution-fixture
test_native_listener_fixture() {
  local root pins out dir repo alias store archive der public sha identity
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  pins=$root/scripts/ci-product-pins.json
  store=${BUSBAR_TEST_SQLITE_CDYLIB:-}
  test -n "$store" && test -f "$store" || { echo "test-libs: the native-listener fixture needs the sqlite row (BUSBAR_TEST_SQLITE_CDYLIB)"; return 1; }
  repo=busbar-store-sqlite
  alias=$(jq -er --arg repo "$repo" '[.products[] | select(.repo == $repo)] | select(length == 1) | .[0].alias' "$pins") || { echo "test-libs: $repo states no alias in the product vector"; return 1; }
  identity=$(awk '/^\[/ { on = ($0 == "[package.metadata.busbar.carriers]") } on && $1 == "http" && $2 == "=" { gsub(/"/, "", $3); print $3; exit }' "$root/dist/default/Cargo.toml")
  test -n "$identity" || { echo "test-libs: dist/default assigns no image to the http carrier"; return 1; }
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/native-listener-fixture
  dir=$out/fixture
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-loader --features pack --bin busbar-plugin-pack --target-dir "$out" || return 1
  mkdir -p "$dir/plugins" || return 1
  rm -f "$dir"/plugins/*.tar.gz "$dir/config.yaml" "$dir/transport-identity" "$dir"/application.sqlite* || return 1
  archive=$dir/plugins/$repo.tar.gz
  BUSBAR_SIGN_KEY=$TEST_REF_PLANE_SEED "$out/debug/busbar-plugin-pack" pack --lib "$store" \
    --name "$repo" --alias "$alias" --kind store --publisher "$TEST_FIXTURE_PUBLISHER" --out "$archive" || return 1
  # the seed's ed25519 public half (PKCS#8 wrapping of the 32-byte seed), as the trust block names it
  der=302e020100300506032b657004220420$TEST_REF_PLANE_SEED
  public=$(printf "$(printf '%s' "$der" | sed 's/../\\x&/g')" | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')
  [ "${#public}" = 64 ] || { echo "test-libs: the fixture key's public half could not be derived"; return 1; }
  sha=$(sha256sum "$archive" | cut -d' ' -f1)
  jq -n --arg store "$repo" --arg db "$dir/application.sqlite" --arg plugins "$dir/plugins" --arg publisher "$TEST_FIXTURE_PUBLISHER" \
    --arg key "$public" --arg url "https://distribution-fixtures.example/$repo.tar.gz" --arg sha "$sha" \
    '{auth: {chain: ["anonymous"]},
      store: {module: $store, settings: {db_path: $db}},
      listen: "127.0.0.1:8080",
      plugins: {enabled: true, dir: $plugins,
        trust: {publishers: [{name: $publisher, plugins: [$store], keys: [{public_key: $key, revoked: false}]}], allow_untrusted: false},
        fetch: [{url: $url, sha256: $sha}]}}' > "$dir/config.yaml" || return 1
  printf '%s\n' "$identity" > "$dir/transport-identity" || return 1
  export BUSBAR_NATIVE_LISTENER_FIXTURE=$dir
  mkdir -p "$root/ci-reports/house" || return 1
  sha256sum "$archive" > "$root/ci-reports/house/native-listener-fixture.sha256" || return 1
  echo "test-libs: BUSBAR_NATIVE_LISTENER_FIXTURE=$dir ($repo as $alias, http carrier $identity; test-key signed; not shipping evidence)"
}

# The SDK test kit's reference plane image (DESIGN-REFINE §18; crates/busbar-plugin-test/tests/fixtures/ref_plane.rs),
# built from this tree and packed signed with the loader's TEST key (busbar_plugin_loader::test_native: the fixed
# 0x5a seed under publisher `busbar-test`, trusted by nothing but a `plugins.trust` that names that test key). A
# transport's conformance drops it in to drive a datagram accept through core with no product plane. Never a row of
# dist/default and never a release artifact. Writes BUSBAR_TEST_REF_PLANE_PACK (the signed tarball) and its
# ci-reports/house/ref-plane.sha256.
TEST_REF_PLANE_SEED=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
test_ref_plane() {
  local root out image pack
  root=${CI_PROJECT_DIR:-$(git rev-parse --show-toplevel)} || return 1
  out=${TEST_LIBS_OUT:-$root/target/test-libs}/ref-plane
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-test --example ref_plane --target-dir "$out" || return 1
  cargo build --locked --manifest-path "$root/Cargo.toml" -p busbar-plugin-loader --features pack --bin busbar-plugin-pack --target-dir "$out" || return 1
  image=$out/debug/examples/libref_plane.so
  test -f "$image" || { echo "test-libs: busbar-plugin-test built no $image"; return 1; }
  pack=$out/reference-plane.tar.gz
  BUSBAR_SIGN_KEY=$TEST_REF_PLANE_SEED "$out/debug/busbar-plugin-pack" pack --lib "$image" \
    --name reference-plane --alias reference-plane --kind plane --publisher busbar-test --out "$pack" || return 1
  export BUSBAR_TEST_REF_PLANE_PACK=$pack
  mkdir -p "$root/ci-reports/house" || return 1
  sha256sum "$pack" > "$root/ci-reports/house/ref-plane.sha256" || return 1
  echo "test-libs: BUSBAR_TEST_REF_PLANE_PACK=$pack (test-key signed; not shipping evidence)"
}

# The name CI's jobs call today (`k house_sqlite`): the SQLite row of the table, and the native-listener
# fixture staged from it (the tests read BUSBAR_NATIVE_LISTENER_FIXTURE beside BUSBAR_TEST_SQLITE_CDYLIB; a
# job that stages the row without the fixture fails those tests at their first line).
house_sqlite() {
  test_lib sqlite BUSBAR_TEST_SQLITE_CDYLIB busbar-store-sqlite || return 1
  test_native_listener_fixture
}
