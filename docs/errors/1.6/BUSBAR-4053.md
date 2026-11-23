---
title: "BUSBAR-4053: Delegated mint refused: the TTL is not allowed"
description: "What Busbar error BUSBAR-4053 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4053
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

`ttl_secs` must be above zero and at most min(`delegated_mint.max_ttl`, `auth.policy.max_ttl`); the expiry is also clamped to the caller's own, and a caller with no time left is refused.

## How to fix it

Ask for a shorter TTL.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
