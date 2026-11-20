# Roadmap

What Busbar 1.6.0 includes, and what Busbar has decided not to do. The
[changelog](../CHANGELOG.md) and the reference pages describe each release in detail, and the
[migration guide](migration-1.6.md) describes what changes from 1.5.5.

## In 1.6.0

1.6.0 is a drop-in upgrade for a 1.5.5 deployment: the first boot migrates the configuration and the
core's own records, and every difference an operator will see is listed in the
[migration guide](migration-1.6.md). It also includes:

- Verifiable release assurance: signed releases, provenance and an SBOM per release, and
  verify-it-yourself commands ([verify a release](verify.md)).
- Rate and token limits enforced against the model a fallback actually selects, with per-attempt
  model accounting.
- Correlated diagnostics through logs and the authorized admin API and Console, without new
  diagnostic headers or body fields on client responses.
- Decisions on Gemini, a matrix of the major providers, and shared adapters for the agreed gaps.
- Model discovery from the caller's authorized inventory, with truthful capabilities, across the
  major clients (Codex, Claude Code, Gemini CLI, OpenCode, Cursor, Cline and the standard OpenAI,
  Anthropic and Gemini clients). Discovery and inference compatibility are separate claims, and
  Busbar claims neither for a client or version it has not tested.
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
