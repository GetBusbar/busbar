---
title: "BUSBAR-8039: The issuer's kept signing key was found in the clear after it was sealed (refused)"
description: "What Busbar error BUSBAR-8039 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8039
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The core issuer's signing key in the store is in the clear although the store records that it was sealed. It is refused and never used: accepting it would let anyone who can write to the store plant a signing key. A credential in the key table or a deployment keyset row found in the clear after the store was sealed is refused too, without this code: the node does not start and says which one it is.

## How to fix it

Treat the row as written by someone with write access to the store: find who wrote it, then restore the row from a backup, or set issuer.signing_key.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
