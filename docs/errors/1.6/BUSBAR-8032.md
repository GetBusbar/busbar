---
title: "BUSBAR-8032: A fleet cap bucket is refused for this window (pre-release record or unreadable unit list)"
description: "What Busbar error BUSBAR-8032 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8032
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A fleet cap bucket was not used for this window, so its cap is not enforced from it. Either its stored record was written by a pre-release 1.6.0 build and this release cannot read it (the same pre-release store BUSBAR-9029 describes), or the record's unit list cannot be read by name, so the bucket cannot say which units it counts. The refusal is reported once per bucket and window; no spend is dropped and none is charged twice.

## How to fix it

For a pre-release record, follow the remedy of BUSBAR-9029: start this release on a fresh store, or start the pre-release build that wrote the store, let it settle its units and stop it gracefully, then start this release. For an unreadable unit list, inspect the named bucket in the store and repair or recreate it.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
