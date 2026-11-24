---
title: "BUSBAR-4047: Delegated mint refused: the key is not an allowed principal"
description: "What Busbar error BUSBAR-4047 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4047
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

The caller's root key is not listed by id, group or labels in `auth.policy.delegated_mint.principals`.

## How to fix it

Add the key, its group or its labels to `delegated_mint.principals`, or mint with an allowed key.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
