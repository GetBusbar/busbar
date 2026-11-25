---
title: "BUSBAR-8030: Governed admission paused (the gateway is draining)"
description: "What Busbar error BUSBAR-8030 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8030
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

New governed requests are refused with a 503 because the gateway is shutting down (cause=drain, reason drain, retry on another instance). Running requests and streams are never refused, and every refusal is audited on its unit. Logged once, when the drain closes governed admission.

## How to fix it

Route traffic to another instance until this one restarts.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
