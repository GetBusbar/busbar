---
title: "BUSBAR-4058: Delegated credential refused: no delegate signer"
description: "What Busbar error BUSBAR-4058 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4058
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

No `auth.signing_key` is configured or the delegate keyset could not sign, so no delegated token can be minted or verified.

## How to fix it

Configure `auth.signing_key`.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
