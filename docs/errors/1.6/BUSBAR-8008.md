---
title: "BUSBAR-8008: Metering flush: some keys failed to persist this tick (retained for retry) — RETIRED"
description: "What Busbar error BUSBAR-8008 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8008
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: metering rows are committed by the cold-path batch, in the same candidate as the audit lines that carry them; there is no separate metering flush that can partly fail.

## How to fix it

Nothing emits this code. See BUSBAR-2060.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
