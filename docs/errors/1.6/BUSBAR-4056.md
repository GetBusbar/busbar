---
title: "BUSBAR-4056: Delegated mint or revoke refused: rate limited"
description: "What Busbar error BUSBAR-4056 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4056
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

Mints and revokes are counted per root key, per node, in memory, against `delegated_mint.rate`; the window is spent. A node tracks at most 65,536 root keys at once: while every tracked root key is inside its window, a root key it does not yet track is refused the same way until one window ends.

## How to fix it

Retry after the window.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
