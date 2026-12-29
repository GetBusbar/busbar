---
title: "BUSBAR-1016: Not ready: the durability journal refuses money-bearing work"
description: "What Busbar error BUSBAR-1016 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-1016
---

**Area:** Durability & write-through (1xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The durability journal refuses to stage spend (the store's in-flight queue is exhausted, or its flush is stalled or over its budget). /readyz answers 503 and GET /info readiness names this reason with the time the refusal began (since_ms).

## How to fix it

Check the store's latency and availability; readiness returns once the journal stages again.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
