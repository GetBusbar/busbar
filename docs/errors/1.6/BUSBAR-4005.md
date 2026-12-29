---
title: "BUSBAR-4005: Auth chain offload saturated (permit not acquired; request denied fail-closed) — RETIRED"
description: "What Busbar error BUSBAR-4005 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4005
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: it came from the kernel router auth chain, which waited for a blocking-offload permit before running the chain. That chain is deleted; the native data chain runs on the async path with no offload permit, so this state cannot occur. A login plugin that is not returning still reports as BUSBAR-4002.

## How to fix it

Nothing emits this code. See BUSBAR-4002.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
