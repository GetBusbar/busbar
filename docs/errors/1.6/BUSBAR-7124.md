---
title: "BUSBAR-7124: A push target's subject has no standing (refused, or its targets removed)"
description: "What Busbar error BUSBAR-7124 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7124
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A SET came from a caller without a verified, standing subject, or a held target's subject was revoked, disabled or erased: it delivers nothing and every target it set is removed (one audit row each). Reported at most once a minute per instance, with the count of repeats.

## How to fix it

None: a subject that no longer stands has no deliveries. If it should stand, restore its key and have the caller set its push configuration again.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
