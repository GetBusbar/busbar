---
title: "BUSBAR-4055: Delegated mint refused: spend ceiling refused"
description: "What Busbar error BUSBAR-4055 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4055
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

The spend ceiling asked for (or required by `require_ceiling`) is not allowed: zero, above `max_ceiling_micros`, or not enforced by this build.

## How to fix it

Omit `spend_ceiling_micros`, and leave `delegated_mint.require_ceiling` false: this build enforces no ceiling per token.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
