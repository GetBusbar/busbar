---
title: "BUSBAR-4063: Token-exchange refused: the credential was already exchanged"
description: "What Busbar error BUSBAR-4063 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4063
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A verified identity's single-use credential had already been claimed by an earlier exchange, so this one is refused. The caller still receives the one uniform unverified 401, so a replay learns nothing about the credential; the node logs this code at WARN at most once per principal per 60 seconds and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<provider>#replay_lost`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<provider>#<reason>` prefix).

## How to fix it

Nothing for a single replay. Repeated rows for one principal point to a client that exchanges the same credential twice or to a captured credential being replayed; revoke the credential at the identity provider.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
