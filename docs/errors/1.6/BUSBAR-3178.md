---
title: "BUSBAR-3178: Hosted login refused: the provider's plugin cannot serve it"
description: "What Busbar error BUSBAR-3178 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3178
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A provider has a `browser_login` block, but this generation opened no auth instance for it, its `kind: auth` image declares no login (M_LOGIN with FB_LOGIN_REDIRECT or FB_LOGIN_CREDENTIAL), its login facts are invalid, its image offers a credential (form) login, which this release does not serve as hosted sign-in (LDAP's is held until the plugin version with its TLS-only bind and no-enumeration fixes ships), or the method is already bound to another auth instance. The generation is refused at bind, so no sign-in button is shown that cannot be completed. Boot is refused; a reload or apply keeps the generation already serving. The message names `identity-providers.<name>.browser_login` and the cause.

## How to fix it

Use a `kind: auth` plugin that offers hosted login for the provider, or remove its `browser_login` block to use the provider as a verifier only.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
