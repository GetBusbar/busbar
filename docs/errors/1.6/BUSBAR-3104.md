---
title: "BUSBAR-3104: A member set shares its name with a provider or a member"
description: "What Busbar error BUSBAR-3104 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3104
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3104: <detail>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3104
```

## What it means

Member sets, providers and members share one route namespace (`/<name>/...`), so a member set may not take the name of a provider or a member: one of the two would be unreachable.

## How to fix it

Rename the member set (or the provider or member) so every name is distinct, and update the references to it.

## Example

```text
<root term>:
  <members key>:
    fast: { provider: example-provider }
  fast: { members: [fast] }
```

Busbar reports:

```text
BUSBAR-3104: <set noun> name 'fast' conflicts with <member noun> name 'fast'; <set nouns> and <member nouns> must have distinct names. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3104
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
