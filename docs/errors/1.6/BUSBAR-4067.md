---
title: "BUSBAR-4067: Hosted sign-in refused: the login plugin's state does not fit the login cookie"
description: "What Busbar error BUSBAR-4067 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4067
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The login plugin's sealed state makes the login cookie larger than 4096 bytes, the most every browser keeps for one cookie. The cookie is refused rather than cut: the user sees a 502 and no cookie is set. The line names the method, the cookie's size and the cap.

## How to fix it

Reduce what the login plugin keeps in its state (fewer or shorter scopes or parameters), or use a plugin version that keeps less.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
