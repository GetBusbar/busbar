---
title: "BUSBAR-4046: Delegated mint refused: delegated_mint is disabled"
description: "What Busbar error BUSBAR-4046 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4046
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

A verified caller asked `POST /auth/delegate` for a delegated token, but `auth.policy.delegated_mint.enabled` is false, so nothing may delegate. Live delegated tokens stay valid until their expiry.

## How to fix it

Enable `auth.policy.delegated_mint` if this deployment delegates credentials.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
