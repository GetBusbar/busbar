---
title: "BUSBAR-3141: Plaintext is not admitted to this destination — RETIRED"
description: "What Busbar error BUSBAR-3141 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3141
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: plaintext is no longer admitted by a `plaintext: true` destination entry, and a cleartext dial to a destination that is neither loopback nor covered by the instance's `insecure_transport: { accept: plaintext }` is refused at the dial as BUSBAR-5051 (verdict `plaintext`). A declared endpoint that needs plaintext without that acceptance is refused at load as BUSBAR-3160.

## How to fix it

Nothing emits this code. See BUSBAR-5051 and BUSBAR-3160.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
