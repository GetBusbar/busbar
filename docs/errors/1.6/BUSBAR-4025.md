---
title: "BUSBAR-4025: The token issuer generated its signing key and keeps it in the core store (no signing_key set)"
description: "What Busbar error BUSBAR-4025 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4025
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The core token issuer has no `signing_key` configured, so busbar generated one ES256 signing key for the deployment and keeps it in the core store, sealed under `auth.signing_key`. It is generated once: after a restart, and on every node that shares the store and `auth.signing_key`, the issuer signs with the kept key, so the tokens it issued keep verifying. A node that cannot open the kept key serves no issuer rather than generate a second key.

## How to fix it

Nothing is needed for issued tokens to outlive a restart. To hold the issuer's signing key in your own secret store instead, set the issuer section's `signing_key` to a secret reference. Keep the core store and `auth.signing_key` (rotate it as the configuration guide describes, which re-seals the kept key): without them the kept key cannot be read.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
