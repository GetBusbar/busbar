---
title: "BUSBAR-4052: Delegated mint refused: the audience differs from the caller's"
description: "What Busbar error BUSBAR-4052 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4052
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

A delegate keeps its caller's audience. A stated `audience` other than the caller's own is refused.

## How to fix it

Omit `audience`, or state the caller's own.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
