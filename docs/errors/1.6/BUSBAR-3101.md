---
title: "BUSBAR-3101: A registration is named with a reserved word"
description: "What Busbar error BUSBAR-3101 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3101
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3101: a <noun> may not be named `<name>` (reserved in `<section>:`). See https://getbusbar.com/docs/1.6/errors/BUSBAR-3101
```

## What it means

Inside a section that registers named entries (`<kind>s:`, the root term each plane declares), a few keys belong to Busbar: the section-level `hooks`, `upstream_credentials` and `usage_observations`, and the core-owned settings: the member-set key each plane declares, `routes`, `insecure_transport`, `breaker`, `on_exhausted`, `affinity`, `gates`, `tier`, `work`, `expected_units`, `timeout`, `rate_card` and `fees`. A registration that takes one of those names cannot be told apart from the setting, so the configuration is refused at `--validate` and at startup.

## How to fix it

Choose a registration name distinct from the section and plane settings. Then run `busbar --validate`. The reserved names and what each is for are tabled in docs/configuration.md (Reserved names).

## Example

```text
<section>:
  hooks:            # a registration named `hooks`
    members: [<member>]
```

Busbar reports:

```text
BUSBAR-3101: a registration may not be named `hooks` (reserved in `<section>:`). See https://getbusbar.com/docs/1.6/errors/BUSBAR-3101
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
