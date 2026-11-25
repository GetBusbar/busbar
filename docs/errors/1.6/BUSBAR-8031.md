---
title: "BUSBAR-8031: A unit checkpoint flush batch was refused whole; smaller batches were used — RETIRED"
description: "What Busbar error BUSBAR-8031 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8031
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: the unit checkpoint and recovery custody pipeline was removed before 1.6.0 shipped; a finished unit's money rides the cold-path batch beside its audit line, which splits a large tick into consecutive appends by the store's declared bound.

## How to fix it

Nothing emits this code. See BUSBAR-2060.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
