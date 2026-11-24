---
title: "BUSBAR-3414: A passthrough member's caller carriers are all read by the auth chain"
description: "What Busbar error BUSBAR-3414 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3414
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A member is configured `upstream_credentials: passthrough`, but every head field its protocol declares for the caller's own upstream key is also a field the data auth chain reads a credential from (an identity provider's or the `keys` verifier's carrier), or core holds no carriers for a chain position. A credential the gate consumed is never sent upstream, so no carrier is left for the caller's key. It is refused at startup, on `--validate` and on every configuration apply. The message names the protocol's carriers and the chain's.

## How to fix it

Have callers authenticate to Busbar on a field the protocol does not declare (for example configure the `keys` verifier's `carriers`), so a declared field stays free for the provider key; or use `upstream_credentials: own`.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
