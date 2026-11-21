---
title: "BUSBAR-9010: jemalloc idle-purge fallback unavailable (idle RSS may not return to the OS) — RETIRED"
description: "What Busbar error BUSBAR-9010 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9010
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: busbar starts no idle-purge helper thread on any target, so there is no helper that can fail to start. Freed memory is returned under jemalloc's own decay settings.

## How to fix it

Nothing emits this code.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
