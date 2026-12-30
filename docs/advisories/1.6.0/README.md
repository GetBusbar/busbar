# 1.6.0 advisories

These are shipped-behavior and billing-correctness disclosures gathered for the 1.6.0 release,
distinct from [`docs/security/advisories/`](../../security/advisories/), which tracks confirmed security vulnerabilities disclosed per
[SECURITY.md](../../../SECURITY.md)'s severity/backport process. None of the four items below is a
SECURITY.md-scoped vulnerability; each says so explicitly and states why. The security directory holds only
its README and template today: no vulnerability has been published there.

| Id | Title | Classification |
|---|---|---|
| ADV-1.6.0-1 | [Voice/streams session fee draws once per session](voice-session-fee-draws-once-per-session.md) | Billing behavior change (fee previously never drawn) |
| ADV-1.6.0-2 | [MySQL store split-flush request-count loss](mysql-store-split-flush-request-count-loss.md) | Store-backend billing/rate-cap integrity defect, fixed as a contract change |
| ADV-1.6.0-3 | [Upstream 429 answered to the client as 503](upstream-429-answered-as-503.md) | 1.5.x behavior, superseded in 1.6.0 (#1874: upstream 429/5xx and Retry-After preserved on exhaustion) |
| ADV-1.6.0-4 | [A failed request straddling a window roll kept its fee on 1.5.5](refund-across-window-unrecordable.md) | Billing defect in 1.5.x (group bucket over-charged one fee), fixed in 1.6.0 |

Each advisory states its affected versions, its evidence (file:line and/or commit sha), and
either its fix or why no fix is made.

See also: [Upgrade from 1.5.5 to 1.6.0](../../migration-1.6.md) for the upgrade steps and `busbar-migrate` companion tool.

See the release notes for full migration steps and upgrade guidance.

See the Busbar 1.6.0 release notes for the full changelog, upgrade checklist, and verification steps.
<!-- qa-bump: 1.6.0-http1-qa-cut -->
