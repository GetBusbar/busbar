# What CI checks

Core's CI runs in the private delivery system. This repository has no `.gitlab-ci.yml`. Its pipeline is
`pipeline/engine.yml` in example-private/busbar-release (ref `live`). That file includes the job definitions from
example-private/busbar-ci, `templates/engine.yml` and the templates it includes. Branches, merge requests and
`dev` use busbar-ci `main`. The protected release refs (`qa`, `qa-rehearsal`, `main`, `v*` tags, and merge
requests into `qa`, `qa-rehearsal` or `main`) use one pinned busbar-ci commit, the template that qualified the
candidate. GitHub Actions is retired; the GitHub repository is a public mirror, pushed by CI. This page lists
the jobs so a reader of this repository can see what runs.

## Which pipelines run

- A merge request runs the engine jobs on the merged result. A draft merge request runs nothing until it
  carries the label `ci::run`.
- A push to `dev` runs the same jobs, plus the build and publish jobs below.
- A push to any other unprotected branch runs nothing.
- Commits whose subject starts with `RED:` and change tests only are checked by `red-proof` in the merge
  request.
- The dev schedule runs `fuzz` only.

## Engine jobs

The engine is built, linted and tested on its own. The test jobs share one stage (`test`) and run side by
side.

| Job | What it runs |
|---|---|
| `preflight` | the first red of a pipeline: `cargo fmt --check`, `cargo metadata --locked`, `cargo deny check bans licenses sources` and `cargo check --locked --workspace --all-targets` |
| `fmt-deny` | `cargo fmt --all --check` and `cargo deny check bans licenses sources`, for the root workspace and `tools/system-hammer` |
| `advisories` | `cargo deny check advisories` against the live RustSec database, for both workspaces |
| `lint`, `lint-x86` | clippy with warnings denied, for aarch64 and x86_64 Linux, each split into two shards (`1/2`, `2/2`) |
| `build`, `build-cross` | release binaries cross-built for aarch64 and x86_64 Linux, one shard each for `busbar`, `testharness`, `pack` and `conformance` (push to `dev` only, not merge requests) |
| `build-darwin` | the aarch64 macOS release binaries (push to `dev` only) |
| `compile-all` | builds every workspace target, tests and examples |
| `macos-test-libs` | builds the plugin test images and the `busbar-ci-checks` tool the other macOS jobs use |
| `macos-native` | the workspace tests with `cargo nextest` (the tests that read Git history are excluded), then the doctests |
| `macos-loom` | the loom models |
| `history-checks` | the tests that read Git history (`busbar-crypto` `backend_pin` and `contract_pin`, per `ci/engine-crates.env`) |
| `test-cover` | instruments workspace tests with `llvm-tools` and publishes a self-hosted `busbar.coverage/1` receipt |
| `linux-only-build`, `linux-tests-build`, `linux-only` | the tests that need a Linux kernel (some also run on macOS): the first two cross-build them for aarch64 Linux, `linux-only` runs the prebuilt set |
| `system-hammer` | the unit and integration tests of the load tool in `tools/system-hammer`. It boots no gateway: the jobs that do (`hammer-ab`, the PGO and BOLT training) run the tool, which exits 3 on the first capacity 503 |
| `sdk-standalone` | the SDK crate copied out of the workspace, built and tested alone (on a merge request only when the change touches its inputs) |
| `busbar-plugin-conformance` | builds the conformance runner for macOS and checks `--help` |
| `verdict`, `macos-verdict` | read the JUnit files and fail the pipeline if a suite is missing or has failures |
| `red-proof` | in a merge request, runs each test a `RED:` commit adds or changes: it must fail at that commit and pass at the head |

Each test job writes its JUnit file under `ci-reports/junit` (`test-1-1-run.xml` for `macos-native`, `history-1-1-run.xml` for
`history-checks`, `loom-1-1-run.xml` for `macos-loom`, `system-hammer-1-1-run.xml` for `system-hammer`). `verdict`
(Linux) and `macos-verdict` (macOS) upload them as the pipeline's GitLab JUnit report, and `history-checks` uploads
its own. The files are kept 7 days.

## Push to dev: engine green

- `green-train` and `latest-green` run on a push to `dev`. `latest-green` publishes the binaries plugins test
  with and then moves the `engine-green` tag, only when every gate above passed and only forward.
- `plugins-retest-gate` and `plugins-retest` start the plugin pipelines against the new `engine-green`.
- `plugins-sweep`, `extra-engine-sweep` and `console-plugins-sweep` run on the `plugin-sweep` schedule and read each
  plugin's latest green record.

## The root tests (dist/default)

The bundle, `dist/default`, is assembled in the release candidate and not in the engine pipelines. The root `busbar-default` tests therefore run only there: on a push to `qa` or `qa-rehearsal`,
and on an rc or final tag. The jobs are `bundle`, `bundle-crypto-graph`, `bundle-lint`,
`bundle-no-outbound-build`, `bundle-no-outbound`, `macos-root-build` and `macos-root` (two shards, JUnit
`root-tests-<n>-<N>-run.xml`). `macos-verdict` then judges `root-tests` as well. A merge request or a push to
`dev` never runs them.

## Release

Release jobs (`claims`, `admit`, `sign`, `default-publish-rehearsal`, and `plugins` on a release tag) are defined
in busbar-ci `templates/release-once.yml`, `release-engine.yml`, `rehearsal-candidate.yml`, `claims.yml` and
`release-artifact-parity.yml`. They run for the protected release refs and release tags, not for merge requests
to `dev`. Nothing is published
unless the gates passed. [docs/verify.md](verify.md) explains how to verify a release's signatures.

## Conformance

The engine's pipeline runs no third-party conformance suite: each plugin or plane runs its
own against `engine-green`.

The conformance catalog is [conformance/ci-coverage.json](../conformance/ci-coverage.json). Its scope is
execution coverage, not passing verdicts or certification. A suite's presence in the catalog does not
establish that the latest core and plugin revisions passed. Each entry's `origin` says whether its judge is
`third-party` (an outside project, run as provided) or `ours` (our own battery or evidence check, a test and
not a certification). No plane suite is listed: each plane declares its own claims (`features.toml`) and
suites (`testing/conformance/suites.tsv`) in its own repository.

## Known gaps

- No Miri job runs in this pipeline. `fuzz` runs on the dev schedule only.
- No sanitizer runs over `busbar-ffi`.
