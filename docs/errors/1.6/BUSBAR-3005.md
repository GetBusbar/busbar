---
title: "BUSBAR-3005: Config overlay corrupt at boot (boot refused)"
description: "What Busbar error BUSBAR-3005 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3005
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

At boot the config overlay is present but unreadable, corrupt or written by a newer busbar, so busbar REFUSES to start rather than silently boot without the API-applied hooks (INCLUDING security GATES that enforce admission control), groups and plugin version pins it holds. The overlay in the Store is untouched.

## How to fix it

Fix or remove the corrupt overlay, then restart so the API-applied hooks and gates are re-loaded. Or start once with `--config-only` to boot on the base config.yaml alone (the overlay is left untouched): the API-applied hooks and gates are then NOT restored, so re-apply any admin-API gates the deployment depends on.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
