---
title: "BUSBAR-7123: A push target or held push is over its bound (refused)"
description: "What Busbar error BUSBAR-7123 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7123
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A SET would hold more live push targets than a subject (64) or an instance (4096) may, or a held push exceeded its reference's rate (60 a minute), its body cap (64 KiB) or its target's waiting bodies. Nothing more is taken until the bound frees. Reported at most once a minute per instance, with the count of repeats.

## How to fix it

None if it is rare. A flood on one reference is a replayed callback token: rotate the caller's push configuration.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
