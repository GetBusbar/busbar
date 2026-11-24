---
title: "BUSBAR-8037: A ledger segment total read below zero and was read as zero"
description: "What Busbar error BUSBAR-8037 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8037
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

One segment of a ledger total (a bucket window's requests, its fee base in one era, or one unit on one lane in one era; or one counter of a metering row) was read below zero: the frozen base plus every node's signed rows plus the corrections summed below zero. That segment reads as zero; every other segment and every whole counter (the sum of its segments) reads as stored. A usage segment is repaired ONCE by a signed correction row (reason "below-zero repair") written on the cold tick by the node whose repair lands, and reported once then. A metering total has no correction rows: it reads as zero for that counter, and every read of it is counted and reported with the day, the metering identity and the deficit.

## How to fix it

For a usage segment, nothing to do: the repair is already made; the log line names the bucket, the window, the segment and the deficit. For a metering total, the invoice row of that identity and day reads zero for the counter named: keep the store and the log lines as evidence and report it, since a signed remainder is written under its session's day and this is not expected.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
