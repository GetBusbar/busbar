---
title: "BUSBAR-7120: A data unit's plane stated a push with its own address (the session is refused)"
description: "What Busbar error BUSBAR-7120 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7120
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A push that names its own address, method or headers is driven only on a verified caller's unit. A data unit (a public callback among them) may push only to a held target a verified caller set, naming its reference and task (DATA-PUSH-HELD-TARGET). Core refused the plane's answer and dropped the session; nothing was delivered.

## How to fix it

Update the plane: a callback it serves pushes to the held target (PUSH_TARGET at the caller's set, then the held PUSH). The caller's address and credential stay in core's custody.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
