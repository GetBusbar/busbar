---
title: "BUSBAR-3177: Hosted login unserved: a redirect provider names no authorization endpoint"
description: "What Busbar error BUSBAR-3177 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3177
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A redirect sign-in sends the browser only to the origin of the authorization endpoint the provider's own settings configure: an absolute `https` URL (`http` only on a loopback host: 127.0.0.0/8, `::1`, `localhost`) with no user info in `authorize_base`, `authorization_endpoint` or `authorize_url` under `identity-providers.<name>.settings`. None of them names such a URL, so that provider's hosted login has no origin it may send a browser to: it is left unserved (its button is not shown, no sign-in through it is started, and a sign-in begun on it answers 404 naming this code) while the generation boots, or reloads, and serves every other login. A provider that leaves its authorization endpoint to its plugin's default names none, and neither does one that names only its `issuer`: an issuer is not an authorization endpoint. This is a warning, once per such provider at boot and on each reload or apply, and under `--validate`; it names `identity-providers.<name>.browser_login`.

## How to fix it

Set the provider's authorization endpoint explicitly in its settings, in the setting its plugin documents for it: even where it equals the plugin's default, and even where the issuer's discovery document names it (an issuer is not an authorization endpoint).

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
