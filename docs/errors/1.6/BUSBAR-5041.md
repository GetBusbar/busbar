---
title: "BUSBAR-5041: Unexpected breaker state on classify (fail-safe: deny admission) — RETIRED"
description: "What Busbar error BUSBAR-5041 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-5041
---

**Area:** Proxy & routing (5xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. It reported a breaker classify path that read an invalid cell state and denied admission rather than panic.

## How to fix it

Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
