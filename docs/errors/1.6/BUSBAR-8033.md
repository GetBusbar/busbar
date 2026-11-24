---
title: "BUSBAR-8033: A ledger total read below zero"
description: "What Busbar error BUSBAR-8033 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8033
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A ledger total, the frozen base plus every node's signed rows plus the corrections, was read below zero. The reading is treated as zero, and the total is repaired ONCE by a signed correction row (reason "below-zero repair") written on the cold tick. It is reported once per cell and window with the bucket and the deficit (b is the bucket, d the amount below zero).

## How to fix it

Nothing to do: the repair is already made. The audit row of the below-zero repair correction records the bucket, the window and the deficit; read it there. If it repeats for the same bucket after a restart, keep the store and the log lines as evidence.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
