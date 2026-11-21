---
title: "BUSBAR-9012: Legacy audit table could not be migrated into the durable journal seam at boot — RETIRED"
description: "What Busbar error BUSBAR-9012 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9012
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: serving boots do not copy a legacy audit table. A 1.5 deployment's records, audit history included, are converted once by the 1.6 upgrade, which refuses rather than continue on a partial copy.

## How to fix it

Nothing emits this code. See docs/migration-1.6.md.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
