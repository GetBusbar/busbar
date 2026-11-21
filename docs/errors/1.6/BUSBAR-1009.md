---
title: "BUSBAR-1009: Admin /usage blocking task failed to join (cancelled or panicked) — RETIRED"
description: "What Busbar error BUSBAR-1009 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-1009
---

**Area:** Durability & write-through (1xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: the admin /usage read runs on the async path with no `spawn_blocking` task, so there is no task join that can fail. A store error returned by the read itself still reports as BUSBAR-1006.

## How to fix it

Nothing emits this code. See BUSBAR-1006.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
