---
title: "BUSBAR-6017: A plugin declares a retired ABI value"
description: "What Busbar error BUSBAR-6017 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6017
---

**Area:** Plugins (6xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A plugin declared an operator-infrastructure need over a framed transport (`http`, `grpc`) that names no config-declared target (`target_from`), a shape the 1.6.0 ABI retired. The operator-infrastructure class is a property of a target the operator configured, never a plugin's choice. The need is refused, naming the transport; the first refusal per instance is logged and audited.

## How to fix it

Upgrade the plugin to a release built against busbar 1.6.0. A plugin author declares `target_from` on an operator-infrastructure need.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
