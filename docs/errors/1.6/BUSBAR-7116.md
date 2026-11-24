---
title: "BUSBAR-7116: A plane opened work without a valid run lifetime (its answer is refused)"
description: "What Busbar error BUSBAR-7116 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7116
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plane's WORK_OPEN stated no run lifetime, a lifetime of 0, or one past core's maximum of 30 days (2,592,000 seconds). Every run a plane opens states how long the provider keeps it, because the run's billing ceiling follows it; core never borrows a number of its own. The answer is refused as a plane fault and nothing in it takes effect: no work is opened and nothing is dispatched. busbar logs this code with the instance name on the first refusal and on each power of two after it, with the running count.

## How to fix it

Rebuild the plane against this release's plugin interface: its WORK_OPEN states the provider's retention of the run in whole seconds, from 1 second to 30 days.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
