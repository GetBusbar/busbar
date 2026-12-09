---
title: "BUSBAR-3025: A provider URL names a private or loopback host the destination guard refuses"
description: "What Busbar error BUSBAR-3025 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3025
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. A provider reaches a private or loopback address when the operator wrote its base_url in config.yaml, or set the provider's allow_private: true in config.yaml for a base_url that comes from the providers catalog; without either the dial is refused (BUSBAR-5051). The grant is never a global hostname permission, and metadata, link-local and OPEN_WEB stay refused.

## How to fix it

Nothing emits this code. For a catalog provider on a private or loopback address, set the provider's allow_private: true in config.yaml, or write its base_url there; arbitrary requests and strict OPEN_WEB checks do not inherit its private reach.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
