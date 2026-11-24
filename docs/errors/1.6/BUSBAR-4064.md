---
title: "BUSBAR-4064: Hosted sign-in refused: the plugin's authorization URL is off the provider's origin"
description: "What Busbar error BUSBAR-4064 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4064
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A login plugin answered a sign-in BEGIN with an authorization URL whose origin is not one the provider's settings declare (`authorize_base`, `authorization_endpoint`, `authorize_url` or `issuer`). The browser is sent nowhere: the user sees a 502 and the refusal is audited as a failed security check. The line names the method and the refused origin, never the URL's path or query. A plugin that does this is misconfigured or compromised.

## How to fix it

Check that the provider's authorization setting names the endpoint the plugin signs in through (an OIDC provider whose discovered authorization endpoint is on another origin than its issuer needs `authorization_endpoint` set), then check the plugin.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
