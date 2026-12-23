---
title: "BUSBAR-8024: Recoverable credentials are not yet re-sealed under the current at-rest key"
description: "What Busbar error BUSBAR-8024 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8024
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: no pass seals stored credentials again at boot or on a reload. Every write that changes a key seals all recoverable credentials in the key table under the current auth.signing_key.

## How to fix it

Nothing emits this code. See BUSBAR-8040 for how to rotate auth.signing_key.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
