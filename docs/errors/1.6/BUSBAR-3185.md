---
title: "BUSBAR-3185: Two outbound auth instances would carry one name"
description: "What Busbar error BUSBAR-3185 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3185
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

Core names the outbound auth instance it opens for a provider after the provider (`<provider>-outbound`, `<provider>-<protocol>-outbound`, `<provider>-<protocol>-caller-outbound` for a passthrough member's keyless one), and two of those names, or one of them and an authored `identity-providers:` instance, came out the same. Which instance a member is bound to must never depend on which of two same-named instances was opened last, so the configuration is refused at startup, on `--validate` and on every configuration apply. The message names the shared instance name.

## How to fix it

Rename one of the providers whose names run together (for example a provider named after another provider and its protocol), or the authored instance.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
