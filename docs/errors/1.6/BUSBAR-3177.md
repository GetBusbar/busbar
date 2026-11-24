---
title: "BUSBAR-3177: Hosted login refused: a redirect provider names no authorization endpoint"
description: "What Busbar error BUSBAR-3177 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3177
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A redirect sign-in sends the browser only to the origin of the authorization endpoint the provider's own settings configure: an absolute `https` URL (`http` only on a loopback host: 127.0.0.0/8, `::1`, `localhost`) with no user info in `authorize_base`, `authorization_endpoint` or `authorize_url` under `identity-providers.<name>.settings`. None of them names such a URL, so every sign-in through the provider would be refused; the generation is refused at bind instead. A GitHub provider that leaves `authorize_base` to the plugin's default names none, and neither does an OIDC provider that names only its `issuer`: an issuer is not an authorization endpoint. Boot is refused; a reload or apply keeps the generation already serving.

## How to fix it

Set the provider's authorization endpoint in its settings: `authorize_base` for GitHub (even to the default `https://github.com`), `authorization_endpoint` for OIDC (even where the issuer's discovery document names it) and for OAuth.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
