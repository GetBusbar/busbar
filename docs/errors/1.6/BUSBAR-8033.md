---
title: "BUSBAR-8033: A ledger total read below zero — RETIRED"
description: "What Busbar error BUSBAR-8033 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8033
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: 1.6.0 never reads a ledger total below zero. A node's per-node ledger row is never written below zero, and a stored row below zero is refused as a corrupt per-node ledger row, so no sum of them reads below zero.

## How to fix it

Nothing emits this code.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
