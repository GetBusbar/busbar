---
title: "BUSBAR-3020: All configured usage rates for this lane are zero"
description: "What Busbar error BUSBAR-3020 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3020
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

Usage at these rates contributes zero usage-based cost. Configured request fees can still accrue against a budget, and request and usage limits still apply.

## How to fix it

If zero usage-based cost is intentional, keep these rates. Otherwise set the lane's declared class rates in its rate card.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
