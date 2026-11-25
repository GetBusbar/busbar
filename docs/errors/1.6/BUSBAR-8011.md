---
title: "BUSBAR-8011: Budget flush: some buckets failed to persist this tick (re-marked dirty for retry) — RETIRED"
description: "What Busbar error BUSBAR-8011 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8011
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: budget counts are committed by the cold-path batch as each node's own rows, in the same candidate as the audit lines that carry them; there is no separate budget flush that can partly fail.

## How to fix it

Nothing emits this code. See BUSBAR-2060.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
