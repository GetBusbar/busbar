# Test rigs

The unit and integration tests live beside the code they cover, in each crate's own test files.
This directory holds the rigs that judge the assembled product from outside. How to run the tests,
and what CI runs, is in [docs/testing.md](../docs/testing.md) and [docs/ci.md](../docs/ci.md).

| Directory | What it is |
|---|---|
| `shadow-oracle/` | The upgrade tests' corpus: `cells.json`, its fixtures and script drivers, and the outputs recorded from the published 1.5.5 binary (`golden/1.5.5`) that the upgrade tests' expectations were taken from. The tests themselves are busbar-release `crates/busbar-release-upgrade`. |
| `conformance/` | The conformance check every repository runs (`run.sh`, `suites.tsv`): each official suite against the assembled host, one verdict file per suite. |
| `h2-conformance/` | The `h2` suite: h2spec over TLS against the HTTP/2 listener, with a known-good third-party server as the control leg. |
| `tls-conformance/` | The `tls` suite: testssl.sh and tlsfuzzer against the listener, judged by named assertions and never by a letter grade. |
| `oidf-conformance/` | The OpenID Foundation OAuth and FAPI conformance suite, run through native CI. See its README. |
| `evidence-conformance/` | The audit-trail, RBAC and TLS evidence rigs. Busbar supplies evidence; these rigs never issue a certificate of their own. |
| `sbom/` | The CycloneDX SBOM of the shipped binary, generated and validated against a third-party control. |
| `release-evidence/` | Release evidence on the release candidate (owner ruling 16, not conformance): `run.sh` judges the candidate's own `out/` (provenance and Sigstore bundles, the shipped SBOM, the audit-trail and RBAC rigs against the shipped binary) and writes the release-evidence record. Run by busbar-ci `release.yml`. |
| `fleet-fixtures/` | Shared container fixtures (service images and their identity checks) for the rigs that need a backing service. |

The protocol batteries for MCP, A2A and the other planes live with each plane in its own repository,
and run in that repository's CI against a Busbar binary with the plane dropped in.
