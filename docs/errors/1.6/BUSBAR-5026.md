---
title: "BUSBAR-5026: Lane hard-down (breaker trip) — RETIRED"
description: "What Busbar error BUSBAR-5026 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-5026
---

**Area:** Proxy & routing (5xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: it came from the boot lane store's single-cell hard-down, which no serving path records into. A definitive auth/billing failure on the native egress walk trips the member hard-down in every member set and reports BUSBAR-5039.

## How to fix it

Nothing emits this code. See BUSBAR-5039.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
