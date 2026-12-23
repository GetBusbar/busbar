---
title: "BUSBAR-8023: A stored recoverable credential opens under neither at-rest key (it does not authenticate)"
description: "What Busbar error BUSBAR-8023 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8023
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. A stored recoverable credential that opens under none of the configured signing keys is not skipped: the key table is refused as a whole, so a node does not start over it, and a reload or an admin apply that would cause it is refused with BUSBAR-8040.

## How to fix it

Nothing emits this code. See BUSBAR-8040.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
