---
title: "BUSBAR-7125: A push target could not be set (its address or records refused it)"
description: "What Busbar error BUSBAR-7125 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7125
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A verified caller's SET named an address core does not deliver to (not https, with userinfo, or refused by the destination guard), malformed records, an operator CA the plane does not hold or a zero expiry. Nothing is held. Reported at most once a minute per instance, with the count of repeats.

## How to fix it

Use an https address without userinfo that the destination rules allow.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
