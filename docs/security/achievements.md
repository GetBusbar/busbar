# Security and quality practices

A short list of the practices Busbar uses, each linked to the document that holds the evidence or
the limits. It states what is in place, not that a particular revision has passed qualification:
the [security posture](1.6.0-security-posture.md) records the mechanisms and their limits, and
[What CI checks](../ci.md) separates a job that is defined from a job that has run and passed.

| Practice | Evidence |
|---|---|
| A written threat model: trust boundaries, assets, limits and requirements still awaiting qualification | [THREAT_MODEL.md](../../THREAT_MODEL.md) |
| Private vulnerability reporting, safe harbor, acknowledgement target and a backport policy | [SECURITY.md](../../SECURITY.md) |
| Signed releases with provenance and an SBOM, and commands anyone can run to verify them | [Verify a release](../verify.md), [release trust design](../design/release-trust.md) |
| Plugins load only through a trust policy: publisher admission, signature and revocation checks, an exact ABI match, and no extra runtime permission from trust | [Plugin security](../plugins.md#how-plugins-are-secured), [security posture, section 1](1.6.0-security-posture.md) |
| `unsafe` is registered in `unsafe.yaml`: `busbar-ffi` (the plugin boundary) with a pinned per-file count, and every other file that still holds `unsafe` with its exact count; CI fails on any drift, and a count never rises | [What CI checks](../ci.md) (`unsafe-count`, `ffi`) |
| Supply-chain checks on every change: `cargo deny` (advisories, bans, licenses, sources), `osv-scanner` and `cargo vet` | [What CI checks](../ci.md) (`supply-chain`) |
| A tamper-evident audit chain with an independent verification recipe | [Audit verification](../audit-verify.md), [security posture, section 3](1.6.0-security-posture.md) |
| Verified TLS by default for every outbound connection, with an explicit, audited setting for the exceptions | [Migration guide: transport security](../migration-1.6.md#transport-security), [security posture, section 4](1.6.0-security-posture.md) |
| A test discipline: a failing test first, then the fix; no weakened assertions; a black-box comparison against the published 1.5.5 binary | [Testing](../testing.md) |
| Published advisories for confirmed vulnerabilities, with a CVE record where one is assigned | [Advisories](advisories/README.md) |

## What is not in place in 1.6.0

These are listed on the pages above, and repeated here so the list is not read as a claim of more
than exists:

- Coverage, Miri and fuzzing run as reporting jobs that gate nothing; no sanitizer runs over
  `busbar-ffi`.
- No paid bug bounty program exists.
- The 1.6.0 security posture describes mechanisms and limits; it is not a certification.
- The audit notary signs with the deployment Bootstrap key; delegated notary certificates are not
  issued at runtime.
