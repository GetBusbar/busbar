# What CI checks

Core's CI runs in the private delivery system. The pipeline definition is not in
this repository: core has no `.gitlab-ci.yml` of its own and includes the shared definition from
example-private/busbar-release, file `ci/core.yml` (with `ci/common.yml`, `ci/build.yml`, `ci/cache.yml`,
`ci/conformance.yml`, `ci/qa.yml`, `ci/drop.yml` and `ci/ghmirror.yml`). GitHub Actions is retired; the
GitHub repository is the public mirror, pushed by CI (`ci/ghmirror.yml`). This page lists what that
definition runs, so a reader of this repository can see it.

## Which pushes start a pipeline

- A push to `dev`, a merge request, a `candidate/*` branch and a `v*` tag run the checks below.
- A push to a `card/*` branch (with no open merge request) runs the build alone: `quick-check` and
  `build-check`, nothing else.
- A commit whose message carries `[red-proof <crate>::<test>]` (off `dev` and `candidate/*`) runs the
  `red-proof` job for those tests.
- Other branch pushes start no pipeline.

## On every change to `dev`

The `dev` pipeline judges an integrated change. The check jobs run in parallel off the shared build
cache; `quick-check` still has to pass on its own.

| Job | What it runs | Blocking |
|---|---|---|
| `quick-check` | `cargo fmt --all --check`, then `cargo check --locked --workspace --all-targets --all-features` for every manifest of the workspace | yes |
| `build-check` | a default-features `cargo check`, a build of the default distribution's binary (`dist/default`), and a boot smoke: that binary starts on a minimal config, answers `/healthz` with `200` and stops on `SIGTERM` | yes |
| `lint` (`main`, `bans`, `nodefault`) | `cargo fmt --check`, the lockfile check, the bad-patterns scanner, `cargo clippy --workspace --all-targets --all-features`, the crate-wide clippy bans with `-D`, and a `--no-default-features` clippy pass with `-D warnings` | no: advisory on merge requests and `dev`; not run on `qa` or a tag |
| `supply-chain` | `cargo deny check advisories bans licenses sources` on the workspace and each independent lockfile graph, `cargo deny check bans` on the shipped binary's graph, `osv-scanner` over every lockfile CI builds, and `cargo vet` | yes |
| `test-build`, `test`, `test-extra` | the workspace test graph built once and run with `cargo nextest` in eight hash partitions (every test in exactly one); `test-extra` runs the doctests (`cargo test --doc`), the plugin packer's tests, the system hammer and the `dist/default` lock check | yes |
| `root-tests` | the `busbar` crate's own tests and `dist/default/tests`, built in the default distribution's workspace | no: allowed to fail |
| `repo-checks` | `ci/hop` (no entry hops off its thread) and `tools/ci-checks`: the crypto facade graph, SPDX headers and third-party licences, the migration text and overlay checks, the fleet manifest, export streams and the LOC report | yes |
| `core-source-checks` | `tools/ci-checks` source scans (C-TRANSPORT, C-NO-LICENCE, the plugin-word scan) | no: allowed to fail |
| `ffi` | `cargo clippy -p busbar-ffi -- -D warnings` on its default and full feature sets, then the slot model under loom (`--cfg loom`) | yes |
| `unsafe-count` | the per-crate `unsafe` count against the forbid baseline; the report is published with each release tag | yes |
| `miri` | the unit tests of `busbar-ffi`, the one crate that holds `unsafe`, under Miri (default features and `host`) | no: it reports and gates nothing |
| `fuzz` | every `cargo-fuzz` target for a bounded time, on `dev` and the nightly, only where the tree has a `fuzz/` workspace; core has none, so it does not run | no: it reports and gates nothing |
| `c-header` | the generated static asserts of `busbar_plugin.h` and its C fixture under `-std=c11 -Wall -Werror`, with two compilers | yes |
| `conformance` | core's own conformance suites (`ci/conformance.yml`) | yes |
| `red-proof` | on a commit whose message carries `[red-proof <crate>::<test>]` (not on `dev` or `candidate/*`): each named test must compile and then fail (nextest exit 100) | yes |

## Scheduled and on demand

| Job | When | What it runs |
|---|---|---|
| `qa` | nightly schedule `qa-nightly`, or a pipeline started by hand | release and debug builds of `busbar`, every conformance suite against them, and the kernel's loom tests in release mode |
| `coverage` | scheduled pipelines (the nightly) | line coverage of the workspace tests (`cargo llvm-cov`), published as a report; never a gate |
| `bench` | `bench/*` branches, started by hand | the benchmark suites |

## On a release tag

Nothing is published unless every blocking check of the pipeline passed.

- `release-build`, `release-build-arm`: the release binary of `crates/busbar` for each architecture,
  with a CycloneDX SBOM (`cargo cyclonedx`).
- `release`, `release-arm`: upload exactly the bytes the build produced, signed with cosign (`busbar.sigstore.json`).
- `release-assets`, `release-windows`: the shipped assets (PGO, then BOLT on Linux; the Windows zip is not
  code-signed), each with its SBOM.
- `publish-images` (manual): the OCI images for amd64 and arm64, built with build provenance and an SBOM
  attached, and cosign-signed by digest.
- `release-finalize` (manual): sums, signs, attests and publishes the release on our own download host,
  `https://getbusbar.com/download/busbar/<tag>/`, then `latest.json` for a final tag. The write is keyless:
  the job's GitLab id_token, admitted by the site Worker only for a protected tag pipeline in the environment
  prod. A published file is never replaced. GitHub is a code mirror only; there is no GitHub release.

[docs/verify.md](verify.md) explains how to verify a release's signatures.

## Coverage and execution evidence

Known gaps:

- Coverage and Miri are non-blocking jobs; fuzzing runs only where a `fuzz/Cargo.toml` exists, and this tree has none. Job definitions do not establish successful execution.
- No sanitizer runs over `busbar-ffi`; it is held by clippy with warnings denied, its loom model and Miri.

The coverage job emits `ci-reports/lcov.info` and `ci-reports/cobertura.xml` with 30-day
artifact retention. Its displayed percentage reads LLVM's `totals.lines.percent`, even though
the CI log labels it “Statement coverage”. This is line coverage, not proof of 80% statement
coverage. There is no threshold gate and no public default-branch coverage report linked here.
Issue #182 stays open until a public report is published and the requested execution
evidence exists; a configured job or green pipeline with allowed failures does not satisfy it.

The conformance execution catalog is [conformance/ci-coverage.json](../conformance/ci-coverage.json).
Its scope is execution coverage, not passing verdicts or certification. Core's job selects its
registered `dev` suites; plugins run their own suites against a published core pin. A suite's
presence in the catalog does not establish that the latest core and plugin revisions passed.
Each entry's `origin` says whether its judge is `third-party` (an outside project, run as provided) or `ours` (our own battery or evidence check, a test and not a certification); suites whose script no longer exists are not listed.
No plane suite is listed: each plane declares its own claims (`features.toml`) and suites
(`testing/conformance/suites.tsv`) in its own repository and runs them against `engine-green` (owner ruling #14).
