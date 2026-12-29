---
title: "BUSBAR-8034: A money step at a unit's end was refused and its money was not carried"
description: "What Busbar error BUSBAR-8034 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8034
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A money step at the end of a governed unit (a native ordinary terminal transfer, a startup-cancel refund or a boot flush) answered an error. Its money was NOT carried: nothing was charged or refunded by that step, the unit stays installed and the step is retried. Every refusal is counted in busbar_money_results_refused_total{site}, labelled by the site that made the step, and the log line names the site and the unit.

## How to fix it

The log line names the site and the unit. A single refusal is retried and needs no action. A sustained rate of busbar_money_results_refused_total means the store or the ledger refuses the write: see the store's own diagnostics.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
