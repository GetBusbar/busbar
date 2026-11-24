---
title: "BUSBAR-4063: Token-exchange refused: the credential was already exchanged"
description: "What Busbar error BUSBAR-4063 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4063
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

A verified identity's single-use credential had already been claimed by an earlier exchange, so this one is refused. The caller still receives the one uniform unverified 401, so a replay learns nothing about the credential; the code appears in the node's diagnostics and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<module>#replay_lost`, at most once per principal per 60 seconds (repeats are counted, and the next row for that key ends its resource in `;suppressed=<n>`).

## How to fix it

Nothing for a single replay. Repeated rows for one principal point to a client that exchanges the same credential twice or to a captured credential being replayed; revoke the credential at the identity provider.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
