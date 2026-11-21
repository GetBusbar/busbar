---
title: "BUSBAR-4028: create_key allowed_pools names an unconfigured pool (key still created) — RETIRED"
description: "What Busbar error BUSBAR-4028 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4028
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: create_key stores each `allowed_pools` name as given and does not look it up among the configured pools, so a name that matches no pool is not reported. It grants nothing until a pool of that name exists.

## How to fix it

Nothing emits this code. Check the key's `allowed_pools` against the pools a plane serves when a key is refused a pool it should reach.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
