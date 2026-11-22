---
title: "BUSBAR-2060: Records have not been committed for longer than the stall limit; requests that need a record are refused"
description: "What Busbar error BUSBAR-2060 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-2060
---

**Area:** Audit chain (2xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The audit flusher commits what every core handed over once every advanced.usage_flush_interval_ms. Its last successful commit is older than the stall limit (two seconds), or the node's journal failed. Until a commit succeeds, a request that would create a record (a metered request, an administrative request) is answered 503 with the code durability_unavailable and readiness reports not ready; a health check keeps answering. Records already handed over are kept and retried at every flush while the process lives. Service resumes by itself when a commit succeeds.

## How to fix it

Check the store's health and the field reason. If the store is unavailable, restore it: the engine resumes on its own. If reason names a failed journal, restart the process.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
