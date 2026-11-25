---
title: "BUSBAR-6014: A plugin call was refused by an ABI rule"
description: "What Busbar error BUSBAR-6014 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6014
---

**Area:** Plugins (6xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plane's JUDGE intent named the operator-infrastructure egress class (2). That class belongs to a target the operator configured, never to a host a plane names, and it refuses no private address, so the plane JUDGE refuses it: the session is cut as the plane's fault, before any lookup and with no verdict returned. Content-named hosts are judged in the default, provider, open-web or loopback-allowed class. The same code covers the offered-name rule: a TLS name a plugin offers that is not the dialled host is refused. Each plane JUDGE refusal is logged.

## How to fix it

Fix the plane to judge a destination it names in the default or open-web class, never in the operator-infrastructure class. For a plugin, upgrade it to a release built against busbar 1.6.0, or report it to its author.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
