---
title: "BUSBAR-3413: A passthrough member's protocol declares no carrier for the caller's own key"
description: "What Busbar error BUSBAR-3413 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3413
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A member is configured `upstream_credentials: passthrough` (the caller brings its own upstream key), but the plane serving it declares no head field on which a caller may present that key for the member's protocol. Core reads a caller's key only on a carrier the protocol declares, so the member could never be given one. It is refused at startup, on `--validate` and on every configuration apply. The message names the member and the protocol.

## How to fix it

Use `upstream_credentials: own` (Busbar's configured key) or `connection` for the member, or install a plane that declares a caller carrier for the protocol.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
