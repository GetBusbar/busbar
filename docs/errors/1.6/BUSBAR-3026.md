---
title: "BUSBAR-3026: Declared billable classes have no configured rate"
description: "What Busbar error BUSBAR-3026 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3026
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plugin declares billable classes for a configured lane, but the plane has no rate card, so usage-based pricing is disabled for it. Startup continues and raw counts remain available. A present rate card is judged instead: a lane it names that leaves a price-required class unpriced refuses startup (BUSBAR-3118), and a class the plane declares price-optional may stay unpriced and costs nothing. An explicit zero rate is a configured free class, not a missing rate. Class-parent relationships are reporting and cap projections, not inherited prices.

## How to fix it

None required while usage pricing is meant to be off. To bill usage, configure the plane's rate_card, pricing each declared class on each lane (0 explicitly makes it free). Invalid rates, unknown class names and other structural mistakes still prevent startup.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
