---
title: "BUSBAR-7122: A held push named a task its target was not set for (refused)"
description: "What Busbar error BUSBAR-7122 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7122
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A data unit's held push named a held target's reference with another task than the one the verified caller set it for. Nothing is delivered. Reported at most once a minute per instance, with the count of repeats.

## How to fix it

Investigate the plane: a reference and its task travel together. A mismatch from an outside caller is a probe and is refused.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
