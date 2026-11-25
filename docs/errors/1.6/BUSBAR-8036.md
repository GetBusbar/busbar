---
title: "BUSBAR-8036: One unit's money tail was refused and its money was not billed"
description: "What Busbar error BUSBAR-8036 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8036
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The money writer did not bill one unit's money tail, for one of two reasons. It refused the tail on its own: alone its encoding is larger than the commit bound the store declares (the only proof of size: a busy store or a plain refusal never refuses a tail), its counts or the node's total with it leave the exact range, or it carries selected money (never written); every other tail of the batch commits, and the refusal is counted in the money writer's refused tails. Or the writer ended for good (fenced, or refused and paged) while it held the tail: it never writes again and a restart takes a new node id, so no process bills that tail; each tail it held is logged once. Only tails are coded here: a refused run receipt is reported under its own code. The unit was already served: its money is NOT billed. The log line names the node, the unit, the reason, every cell with its signed delta, and every metering row with its key, day, lane, provider, group, pricing version and counts.

## How to fix it

Correct the bill from the log line: apply its cells and deltas to the named buckets, and its metering rows under their pricing version. A single refusal needs nothing more. Only a repeated TooLarge refusal means one unit's money exceeds the store's commit bound: raise the store's request limit. An Overflow refusal (a count or total out of the exact range) or a Selected refusal (selected money, never written) is not about size: raise no limit, and report it with the line. For a tail logged at a terminal end, act first on the writer's own paged reason; if that reason names reconciliation or a watermark that is not the node's own, the batch may have applied: compare the node's rows before correcting.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
