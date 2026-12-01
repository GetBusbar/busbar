# OIDF OAuth / FAPI conformance

Run the official suite through trusted native CI with:

```sh
CONFORMANCE_TIMEOUT_SECONDS=14400 bash testing/conformance/run.sh
```

The core suite list invokes `python3 -I testing/oidf-conformance/oidf.py` for
`oidf-oauth2` and `fapi2`. Both identifiers report the same complete
`fapi2-security-profile-final-test-plan` execution with `openid=plain_oauth`,
`client_auth_type=private_key_jwt`, `sender_constrain=dpop`, and
`fapi_profile=plain_fapi`. `oidf-oauth2` is therefore a duplicate label of the
`fapi2` result (the suite has no plain OAuth2 server plan), and the registry says so.
This is OAuth authorization-server qualification;
it does not claim OpenID-provider certification. The rig shares the record only
when subject revision, tracked changes, rig bytes, pinned suite revision and
plan and mounted instrument manifest match. The driver clears its output before each invocation.

Isolated native CI stages the instruments before candidate admission. The stager is
release tooling and is not part of this repository; it is the source of the measured
`inputs.json` that the native worker receives with `--conformance-inputs` and its
SHA-256. It verifies the fixed image index, the selected Linux/amd64 manifest, config
and every layer digest, then applies layer whiteouts and resolves image links inside
the image, recording every regular file's hash and executable mode. It also stages
the official runner at the pinned Git commit and verifies each runner wheel. Its
pins must match the ones in `oidf.py`.

The candidate receives `/opt/busbar-conformance/oidf` read-only. Its JVM, MongoDB,
nginx, Python runner and subject run as unprivileged processes in the same
isolated loopback namespace. Each binary uses its image's own ELF loader and
libraries. The worker provides fixed loopback aliases for `localhost.emobix.co.uk`
and `busbar.oidf.test`; the adapter checks these before starting. The official
nginx TLS/mTLS configuration keeps its headers and policy while relocating its
paths and upstream. A run-local JVM trust store trusts the subject's throwaway CA.
The candidate needs no Docker executable, socket, external network or credentials.
Missing or mismatched native inputs fail closed, without attempting downloads.

The OIDC plugin source (the `busbar-auth-oidc` row of `scripts/ci-product-pins.json`)
is a separate measured `oidc-source` bundle containing its source files and
`source-identity.json` (`url`, `rev`). The adapter verifies its identity against
that row before copying it to the writable build area, then checks its
`Cargo.lock` digest and `.busbar-ref` as `scripts/test-libs.sh` does.
Cargo dependencies and the Rust toolchain must already be hydrated; native builds
use Cargo offline mode. Allow memory for MongoDB, the suite JVM and compilation.

Direct invocation outside native CI retains the Compose path and requires Docker
Compose v2, host-gateway support, Git, Cargo and network access to the pinned
sources. Both paths accept `CONFORMANCE_OUT`, `BUSBAR_CHECKOUT`, `CARGO_TARGET_DIR`
and `MODERNCI_CACHE_DIR`. Keep disposable local probes under
`$HOME/tmp/`. The full subject and negative-control plans run
in CI on the intended architecture; an ARM instrument smoke is not an amd64 pass.

The instrument is official `release-v5.3.3`, source commit
`7d420f716e49d44f8a6b04f0a3e240ad6d68ab55`, with all four container images and
runner wheels pinned by digest in `oidf.py`. Its positive control copies the
pinned suite's own RP-against-OP CI pairing. Its negative control requires
both named discovery and happy-flow modules to fail against FAPI-disabled
busbar. The subject uses the shipped `dist/default` binary and the OIDC module
at its product vector pin, fetched from git.getbusbar.dev and built
`--features dropped-in` against this tree exactly as `scripts/test-libs.sh`
builds its `oidc` row (OIDC is a dropped-in product; dist/default does not
carry it).

Each newly owned memory Store uses the product's principal inspection CLI and
an explicit creation receipt, then initializes and serves in one process/open.
An inspection's empty state does not establish freshness. Inspection output,
creation evidence and the receipt remain beside the generated subject config.

A clean subject pass requires every module to finish PASSED. Results are reported
exactly as the suite reports them: SKIPPED, REVIEW, WARNING, FAILED, INTERRUPTED and
missing exports are not passes, and the control (the suite's self-test) is held to the
same rule. An owner sign-off in `signoff.json` (the exact page hash of a REVIEW) is
an annotation in the verdict's reason only, never a pass; the rig never changes
sign-offs itself. Raw exports, logs and
review pages remain in the conformance output for diagnosis.

Targeted rig checks (no official suite execution):

```sh
PYTHONDONTWRITEBYTECODE=1 TMPDIR=$HOME/tmp/<task> \
  python3 -B -I testing/oidf-conformance/test_oidf.py
PYTHONDONTWRITEBYTECODE=1 TMPDIR=$HOME/tmp/<task> \
  python3 -B -I testing/oidf-conformance/test_native.py
```
