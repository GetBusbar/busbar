---
title: "BUSBAR-4060: Token-exchange refused: self-serve minting is disabled"
description: "What Busbar error BUSBAR-4060 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4060
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

A verified identity asked `POST /auth/token` for a self-serve key, but `auth.policy.self_mint` is false. The caller gets a 403 with this code and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<provider>#self_mint_disabled`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<provider>#<reason>` prefix). Nothing is minted. Only a caller the data chain verified reaches this refusal.

## How to fix it

Nothing, if self-serve minting is meant to be off. To let users mint their own keys, set `auth.policy.self_mint` to true.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
