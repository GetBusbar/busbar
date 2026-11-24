---
title: "BUSBAR-8036: One unit's money tail was refused and its money was not billed"
description: "What Busbar error BUSBAR-8036 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8036
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The money writer refused one unit's money tail on its own: alone it is larger than the store's commit bound (shown by its encoding, or by the store refusing it for size again after accepting a smaller commit), its counts or the node's total with it leave the exact range, it names a refused kind, or its rows are not a valid commit. The unit was already served: its money is NOT billed and nothing of it is written. Every other tail of the batch commits, and the refusal is counted in the money writer's refused tails. The log line names the node, the unit, the reason, every cell with its signed delta, and every metering row with its key, day, lane, provider, group, pricing version and counts.

## How to fix it

Correct the bill from the log line: apply its cells and deltas to the named buckets, and its metering rows under their pricing version. A single refusal needs nothing more. A repeat means one unit's money exceeds the store's commit bound: raise the store's request limit.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
