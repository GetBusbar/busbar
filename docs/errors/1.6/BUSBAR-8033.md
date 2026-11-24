---
title: "BUSBAR-8033: A ledger total read below zero"
description: "What Busbar error BUSBAR-8033 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8033
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A ledger total, the frozen base plus every node's signed rows plus the corrections, was read below zero. A total is never negative when every row was written once, so a row was lost, written twice or written against the wrong bucket. The reading is reported once per bucket and window with the deficit (b is the bucket, d the amount below zero).

## How to fix it

Find the named bucket's rows in the store and reconcile them through the audited admin correction path. If it repeats after a restart, keep the store and the log lines as evidence.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
