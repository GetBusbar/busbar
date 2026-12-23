# Roadmap

What Busbar 1.6.0 includes, and what Busbar has decided not to do. The
[changelog](../CHANGELOG.md) and the reference pages describe each release in detail, and the
[migration guide](migration-1.6.md) describes what changes from 1.5.5.

## In 1.6.0

1.6.0 is a managed upgrade for a 1.5.5 deployment: the standalone `busbar-migrate` CLI upgrades
and stamps the 1.5.5 configuration in place (with rollback via `--restore`), the first 1.6.0 boot
migrates the core's own store records, and every difference an operator will see is listed in the
[migration guide](migration-1.6.md). It also includes:

- Verifiable release assurance: signed releases, provenance and an SBOM per release, and
  verify-it-yourself commands ([verify a release](verify.md)).
- A fallback re-holds the request's budget at the price of the model it selects, and a fallback
  whose hold does not fit is refused before any upstream work. Request, token and budget limits stay
  scoped to the key's group or to a pool, not to the selected model. Every attempt is recorded.
- Correlated diagnostics through logs and the authorized admin API and Console, without new
  diagnostic headers or body fields on client responses.
- Decisions on Gemini, a matrix of the major providers, and shared adapters for the agreed gaps.
- Model discovery from the caller's authorized inventory on the OpenAI, Gemini and `jev` model
  list routes: a key is shown only the pools and models it is granted, and every name it is shown
  can be called. Busbar makes no discovery, capability or inference claim for a named client or
  client version it has not tested.
- An admin API that speaks kinds rather than plugins: discover a kind, then its instances, then each
  instance's schema, state and data.

## Not planned

- Code mode inside the core.
- Semantic caching in the request hot path.
- Aliases, deprecated spellings and compatibility flags for 1.5.5 surfaces. 1.6.0 removes a
  surface rather than keeping it beside its replacement, and documents the removal in the
  migration guide.

## Reporting a gap

Security issues go through [SECURITY.md](../SECURITY.md). For other reports and requests, see
[CONTRIBUTING](../CONTRIBUTING.md).
