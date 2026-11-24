---
title: "BUSBAR-4049: Delegated mint refused: a sender-constrained presentation"
description: "What Busbar error BUSBAR-4049 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4049
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

A sender-constrained (proof-of-possession) presentation never yields a plain bearer delegate, the same rule `/auth/token` applies.

## How to fix it

Present the key as a plain bearer credential.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
