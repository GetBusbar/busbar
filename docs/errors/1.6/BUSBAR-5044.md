---
title: "BUSBAR-5044: Unexpected breaker state in record_failure (no-op) — RETIRED"
description: "What Busbar error BUSBAR-5044 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-5044
---

**Area:** Proxy & routing (5xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. It reported a breaker failure-recording path that read an invalid cell state and did nothing rather than panic.

## How to fix it

Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
