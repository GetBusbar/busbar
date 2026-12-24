---
title: "BUSBAR-8036: One unit's money tail was refused and its money was not billed"
description: "What Busbar error BUSBAR-8036 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8036
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The money writer did not bill one unit's money tail, for one of two reasons. It refused the tail on its own: the store keeps refusing it alone while it commits the writer's bare watermark in between (a busy store, a store at capacity or one that refuses everything never refuses a tail: the money is kept and sent again), its counts or the node's total with it leave the exact range, or it carries selected money (never written); every other tail of the batch commits, and the refusal is counted in the money writer's refused tails. Or the writer ended for good (fenced, or refused and paged) while it held the tail: it never writes again and a restart takes a new node id, so no process bills that tail; each tail it held, and the money of each run receipt it held (its owner is never told), is logged once and kept until the process ends. A refused run receipt is reported under its own code. The unit was already served: its money is NOT billed. The log line names the node, the unit, the reason, every cell with its signed delta, and every metering row with its key, day, lane, provider, group, pricing version and counts.

## How to fix it

Correct the bill from the log line: apply its cells and deltas to the named buckets, and its metering rows under their pricing version. A single refusal needs nothing more. A refused Running tail (a held session's running report) may already be PARTLY covered by a below-zero repair: the session's end bills a SIGNED remainder against every report it published, the refused one included, so without the refused money a later negative remainder can read that segment below zero, and its once-only below-zero repair (BUSBAR-8037) writes part of the refused money back as a permanent correction row. For example, a running report of +5 is refused alone, the session's end of -12 commits, and the repair writes +2: correct only the remaining +3, not +5. Before correcting such a line, subtract every below-zero repair BUSBAR-8037 reported for the same bucket, window and segment, so the money is never corrected twice. Only a repeated TooLarge refusal means one unit's money exceeds the store's commit bound: raise the store's request limit. An Overflow refusal (a count or total out of the exact range) or a Selected refusal (selected money, never written) is not about size: raise no limit, and report it with the line. For a line logged at a terminal end, act first on the writer's own paged reason; if the line says in_doubt=true, or its reason names reconciliation or a watermark that is not the node's own, the batch may have applied: compare the node's rows before correcting, and never bill it twice.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
