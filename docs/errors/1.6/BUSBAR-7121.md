---
title: "BUSBAR-7121: A held push named a target reference this node does not hold (refused)"
description: "What Busbar error BUSBAR-7121 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7121
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A data unit's held push named a reference that is unknown here, expired, malformed or another instance's; all are answered alike, so a reference cannot be probed. A reference another node set only minutes ago may not be learned yet (the cold path reloads held targets every 30 seconds): the plane answers it as retryable. Reported at most once a minute per instance, with the count of repeats.

## How to fix it

None if it is rare. Repeated refusals mean a caller or a public callback presents references that were never set or have expired: check the plane's push configuration lifecycle.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
