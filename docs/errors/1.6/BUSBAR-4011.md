---
title: "BUSBAR-4011: auth.chain names `keys` alongside upstream_credentials: passthrough"
description: "What Busbar error BUSBAR-4011 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4011
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. Since BYOK-MODEL, the `keys` verifier and a passthrough member set are allowed together: a keys-verified caller whose key holds the `allow_caller_credential` grant (stated on `POST /keys` or `PATCH /keys/{id}`) brings its own provider key on the carrier the passthrough member reads (`busbar --validate` prints it), which is never the carrier the `keys` verifier reads.

## How to fix it

Nothing to do. To let keys-verified callers bring their own provider key, grant `allow_caller_credential` on their key (`POST /keys`, `PATCH /keys/{id}`), naming the passthrough member sets, within the minter's `auth.policy.mint_ceilings` (a minter holding a ceiling may mint it only where the ceiling states `allow_caller_credential`).

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
