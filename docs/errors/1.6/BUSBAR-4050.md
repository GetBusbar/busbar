---
title: "BUSBAR-4050: Delegated mint refused: the key's subject is held"
description: "What Busbar error BUSBAR-4050 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4050
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

The root key's linked identity is held (a self-serve hold or an offboarding hold of its identity provider), so it may not delegate.

## How to fix it

Release the hold if the subject is active.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
