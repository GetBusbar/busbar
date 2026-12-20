---
title: "BUSBAR-3025: A provider URL names a private or loopback host the destination guard refuses"
description: "What Busbar error BUSBAR-3025 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3025
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. A provider reaches a private or loopback address only when it sets allow_private: true in config.yaml, whoever wrote its base_url (config.yaml or the providers catalog); writing a base_url is not consent, and without the flag the dial is refused (BUSBAR-5051). The grant is never a global hostname permission, and metadata, link-local and OPEN_WEB stay refused.

## How to fix it

Nothing emits this code. For a provider on a private or loopback address, set the provider's allow_private: true in config.yaml; arbitrary requests and strict OPEN_WEB checks do not inherit its private reach.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
