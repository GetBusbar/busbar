---
title: "BUSBAR-4059: Delegated token revoke refused: the store is unavailable"
description: "What Busbar error BUSBAR-4059 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4059
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A revoke writes one entry to the identity store; the store did not take it, so the token is not revoked.

## How to fix it

Restore the core store and retry the revoke.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
