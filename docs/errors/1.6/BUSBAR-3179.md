---
title: "BUSBAR-3179: Hosted login refused: public_url cannot carry its redirect"
description: "What Busbar error BUSBAR-3179 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3179
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A provider has a `browser_login` block, so the identity provider sends each signing-in browser back to `<public_url>/auth/token` with the sign-in's code. Top-level `public_url` is unset, is not an absolute URL, carries user info, or is not `https` (`http` is accepted only for a loopback host: 127.0.0.0/8, `::1` or `localhost`), so the code could cross the network in the clear. Boot is refused; a reload or apply keeps the generation already serving. The message names `identity-providers.<name>.browser_login` and never echoes the URL.

## How to fix it

Set top-level `public_url` to the absolute `https` URL your users reach Busbar at, with no user info (`http` only for a loopback host), or remove the provider's `browser_login` block.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
