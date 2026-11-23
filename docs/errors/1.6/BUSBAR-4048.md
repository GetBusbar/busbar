---
title: "BUSBAR-4048: Delegated mint refused: this kind of caller cannot delegate"
description: "What Busbar error BUSBAR-4048 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4048
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

Only a verified stored key (`bbk_`) or a delegated token (`bbd_`) may delegate. A synthesized principal, a ticket, a nested or hook child unit, an admin key and a credential verified under another governance are refused.

## How to fix it

Mint with a stored data-plane key.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
