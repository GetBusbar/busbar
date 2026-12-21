---
title: "BUSBAR-4062: Token-exchange refused: the key would be over the mint ceiling"
description: "What Busbar error BUSBAR-4062 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4062
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

A verified identity asked `POST /auth/token` for a self-serve key that `auth.policy` does not allow: its TTL, binding mode or scopes exceed the block or per-role mint ceilings. The caller gets a 403 with this code (the ceiling that bit is not named to the caller) and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<provider>#over_ceiling`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<provider>#<reason>` prefix). Nothing is minted.

## How to fix it

Raise the ceiling in `auth.policy` (`max_ttl`, `binding_modes`, the per-role `mint_ceilings`) if the grant is intended, or narrow the role binding.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
