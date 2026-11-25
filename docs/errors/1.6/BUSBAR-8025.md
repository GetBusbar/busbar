---
title: "BUSBAR-8025: A recoverable credential written before 1.6.0 is stored in the clear"
description: "What Busbar error BUSBAR-8025 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8025
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A recoverable credential (a signed-request secret) minted by 1.5.5 is stored as v1:plain. It still authenticates. A boot or reload with auth.signing_key configured re-seals it under the key derived from it. Once a keyed node's boot re-seal pass has completed, a row it then finds stored in the clear is refused instead (BUSBAR-8039).

## How to fix it

Configure auth.signing_key and reload; the row is re-sealed and no longer stored in the clear.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
