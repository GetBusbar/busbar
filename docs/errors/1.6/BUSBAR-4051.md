---
title: "BUSBAR-4051: Delegated mint refused: a scope is invalid or not held"
description: "What Busbar error BUSBAR-4051 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4051
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

Every kind must be a plane-declared grant kind with an explicit, non-empty list, never `*`, and each scope must be one the caller holds.

## How to fix it

Ask for a subset of the caller's own scopes.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
