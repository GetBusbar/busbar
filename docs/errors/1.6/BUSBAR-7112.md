---
title: "BUSBAR-7112: Not ready: a configured plane is not open"
description: "What Busbar error BUSBAR-7112 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7112
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plane configured in this generation has a door slot whose facing did not answer, so it serves nothing. /readyz answers 503 and GET /info readiness names this reason with the time the plane's door was first refused (since_ms), kept across reloads while it stays refused.

## How to fix it

Read the plane's own diagnostic for why its door did not open, fix it and reload.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
