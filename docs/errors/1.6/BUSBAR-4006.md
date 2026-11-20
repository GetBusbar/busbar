---
title: "BUSBAR-4006: Auth chain panicked (request denied fail-closed) — RETIRED"
description: "What Busbar error BUSBAR-4006 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4006
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: it came from the join of the kernel router auth chain's blocking task, which is deleted. The native data chain runs on the async path with no such task to join. A panicking login plugin still reports as BUSBAR-4003.

## How to fix it

Nothing emits this code. See BUSBAR-4003.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
