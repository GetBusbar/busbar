---
title: "BUSBAR-4065: Hosted sign-in refused: the plugin's authorization URL cannot be sent to a browser"
description: "What Busbar error BUSBAR-4065 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4065
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A login plugin answered a sign-in BEGIN with an authorization URL that is not an absolute `https` URL (`http` only on a loopback host), carries user info, or is not spelled in printable ASCII, so core will not put it in a `Location` header. The user sees a 502 and no login cookie is set.

## How to fix it

Fix the login plugin or its settings so its authorization URL is an absolute `https` URL with no user info.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
