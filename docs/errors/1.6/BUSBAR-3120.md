---
title: "BUSBAR-3120: A feature needs a store the config does not name, or the store block names no module"
description: "What Busbar error BUSBAR-3120 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3120
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3120: <detail>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3120
```

## What it means

Busbar keeps keys minted by the admin API, group budgets and spend, priced usage, the core OAuth issuer's records and the admin configuration overlay in the store named by top-level `store:`. Config is literal: a config with no `store:` block has no store and boots without one, but each feature that keeps such records is refused by name when no store is named, and a `store:` block that is written must name its `module:`.

## How to fix it

Add `store: { module: <store plugin> }` (naming a store module and its `settings:`; see that plugin's own documentation), or remove the feature the refusal names. For what 1.5.5 did with no block (state kept in RAM, lost on restart), name the compiled-in `memory` store: the one-time upgrade of a 1.5.5 config.yaml with no block writes exactly that.

## Example

```text
store:
  module: ""
```

Busbar reports:

```text
BUSBAR-3120: store.module must be non-empty; name the configured Store plugin. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3120
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
