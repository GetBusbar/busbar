---
title: "BUSBAR-9008: Configured worker-thread count is invalid — RETIRED"
description: "What Busbar error BUSBAR-9008 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9008
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. An `advanced.worker_threads` that is not a positive integer is refused when the configuration is read, naming the key. Without it, the engine runs one data worker per CPU core the process may use (its CPU affinity and container CPU limit).

## How to fix it

Nothing emits this code. Set `advanced.worker_threads` to a positive integer, or remove it to run one worker per available CPU core.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
