---
title: "BUSBAR-4061: Token-exchange refused: no self-serve grant for this identity"
description: "What Busbar error BUSBAR-4061 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4061
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

A verified identity asked `POST /auth/token` for a self-serve key, but none of its roles is bound under the identity provider that verified it, or the bound role names no `group` to charge. The caller gets a 403 with this code and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<provider>#unbound`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<provider>#<reason>` prefix). Nothing is minted. Only a caller the data chain verified reaches this refusal.

## How to fix it

Add a role binding with a `group` for the identity's role under that identity provider, or leave the identity without a self-serve key.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
