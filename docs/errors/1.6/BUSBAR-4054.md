---
title: "BUSBAR-4054: Delegated mint refused: delegation depth exceeded"
description: "What Busbar error BUSBAR-4054 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4054
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

A delegate of a delegate counts one level per ancestor; the chain may not exceed `delegated_mint.max_depth` (at most 3).

## How to fix it

Mint from a shallower credential, or raise `max_depth`.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
