---
title: "BUSBAR-3174: A store does not declare that one commit applies whole or not at all"
description: "What Busbar error BUSBAR-3174 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3174
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

The configured store image's describe facts do not carry `FB_ATOMIC_COMMIT`, the store interface's declaration that one commit applies its slot row, every fence and condition and every write together or none of them, on any error, timeout, cancellation or lost connection, and a candidate it does not apply leaves none of its writes behind. Busbar keeps spend, budgets and its journal in the store, and a commit that could land in part could count a charge twice or lose it, so such a store is refused by its own declaration at `--validate` and at boot, before any read or write. The message names the instance and the module.

## How to fix it

Install a release of the store plugin built for this busbar that declares `FB_ATOMIC_COMMIT`, or select another store with `store.module`.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
