---
title: "BUSBAR-7113: A plane nested into a route another plane instance claims (the nest is refused)"
description: "What Busbar error BUSBAR-7113 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7113
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

Plane isolation is enforced: a unit may nest only into routes its own plane instance claims. A nest whose selected route is claimed by another plane instance, with no operator `child_dispatch` grant naming that route, is refused before anything runs, opens money or reserves input, whatever that route's auth class. Each refusal is audited as `nest_refused` (verdict `refused`) under the parent's principal, naming the parent unit, the asking and the selected instance.

## How to fix it

If the plane is meant to call another plane's route, the operator grants it explicitly with a hook `child_dispatch` grant naming that plane, operation and target. Otherwise fix the plane to nest only into its own routes.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
