# Migration corpus

Every `config.yaml` busbar has ever shipped, and the `providers.yaml` that shipped beside it, from
every non-rc git tag. `crates/busbar/tests/migration_corpus.rs` migrates each one with
the first-boot migration and asserts the result is a config the CURRENT binary accepts.

## Why real files, not fixtures

Hand-written fixtures contain the shapes somebody thought of. The shapes that break people are the
ones nobody thought of — a field that quietly aged out three releases ago and still sits in a
config somewhere.

This corpus exists because of
the terraform provider's acceptance harness: an
acceptance harness carried a config shape that had been retired, the gateway refused to boot, and
nothing noticed until a daily poll went red. It had two independent breaks, and the first masked
the second — config validation stops at the first error, so fixing the reported problem only moved
the failure. A corpus finds every era's break at once, before a release, not after.

## Hand-written cases no tag shipped

`private-destinations/` is a 1.5.5-shaped `config.yaml` and the `providers.yaml` beside it whose
providers reach private upstreams. It covers an address literal, `localhost`, a private name, a
private entry only the catalog states, and a private `token_url`. No release shipped one, and every
config in `from-tags/` names only public `https://` upstreams. 1.5.5 dialled such upstreams with no
allowlist; 1.6.0 refuses them unless the provider sets `providers.<name>.allow_private: true` (a
`base_url` written in config.yaml is no consent; a plugin instance names its private origins in its own
`private_reach`). The first boot from 1.5.5 writes `allow_private: true` for each provider here whose
configured or catalog `base_url` or `token_url` host is a private or loopback literal, `localhost`, or a
name that resolves to one, and never for a public host or cloud metadata. No test reads this directory
yet; a test that migrates it must answer names through the migration's resolver seam
(`busbar_migrate::Resolver`), never real DNS. `refresh.sh` leaves this directory alone.

## Adding a release

```
tests/migration-corpus/refresh.sh
```

Regenerates `from-tags/` from the release (`vX.Y.Z`) tags and rewrites the tag-derived catalogs in
`providers/` (hand-added companion catalogs there are kept). Run it after cutting a release so the new
version joins the corpus; the test discovers the directory, so no code changes. It is idempotent and
rewrites `from-tags/` from scratch, so a config removed upstream disappears here too.

`tests/migration-corpus/refresh.sh --check` proves the corpus is whole against the tags: every file a
release shipped is present byte-identical and `from-tags/` holds nothing no tag shipped. It is what
caught v1.5.3, v1.5.4 and v1.5.5 never having joined (TODO item 48); `scripts/verify-1.6.0-done.sh
--selftest` runs it, and refuses a corpus with the newest release's config removed.

## What the test actually asserts

1. **It migrates** without error.
2. **The output validates.** Not "the migrator exited 0" — a migrator emitting syntactically valid
   nonsense also exits 0. The migrated config must pass `busbar --validate`.
3. **Decisions the migrator defers are supplied, and only those.** It cannot invent a signing key or
   choose an admin credential, and it says so via `TODO(migrate)` rather than guessing. The test
   supplies exactly those two. Supplying more would be the test hiding a real migration gap.
4. **A migration needing no decision emits no comment banner** — the output should be
   indistinguishable from a file somebody wrote by hand.

Each config is validated against **its own tag's** providers catalog. `bench/latency/config.mock.yaml`
names a `mock` provider that exists only in `bench/latency/providers.mock.yaml`; validating it
against the root catalog reports a true statement about the wrong pairing, not a migration defect.

## When it fails

The failure names the corpus file, the validator's own words, the first 30 lines of the migrated
config, and the exact command to reproduce. **Fix the migrator, not the corpus** — the corpus is
evidence of what shipped, and editing it to go green deletes the evidence.
