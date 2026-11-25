---
title: "BUSBAR-4068: Hosted sign-in callback refused: the login plugin could not be started"
description: "What Busbar error BUSBAR-4068 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4068
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A redirect sign-in callback passed core's checks, but its login plugin was never entered: no login offload permit came free in time (see BUSBAR-4002), the method is no longer bound, or the callback's redirect address is not this generation's. The user sees a 503 and may retry; the sign-in is audited as an outage.

## How to fix it

If BUSBAR-4002 is logged too, a login plugin is not returning: restore it. Otherwise check that the provider's auth plugin is running and its `browser_login` is still configured.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
