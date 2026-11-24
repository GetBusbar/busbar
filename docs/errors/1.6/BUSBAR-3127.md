---
title: "BUSBAR-3127: A plane section's member set is invalid"
description: "What Busbar error BUSBAR-3127 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3127
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3127: <detail>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3127
```

## What it means

A member set in a plane section (at a set path the plane declares) is not one its walk can be built from: under a set key the plane declared, the key holds no map of named sets, a set is no map, writes no `members:` list, has a `member_granted` that is neither true nor false, or a `breaker:` block with a field the breaker does not have; a member's `tier` is neither a word nor an unsigned integer that fits u32; one set name is held by two of the plane's set paths; a set writes a key core does not read and the plane's schema does not state; a set writes `hooks:`, which no section set honours; or a set shares its name with a registration of the section, or a member is another plane's registration or no registration of the section.

## How to fix it

Fix the member set the message names: write it under the set path the plane declares as `<name>: { members: [..] }`, name only members registered in the same plane section, give the set its own name, and attach ordering and gating hooks through the section's `hooks:`.

## Example

```text
<root term>:
  <set key>:
    search: { members: [missing] }
```

Busbar reports:

```text
BUSBAR-3127: <root term>: member group `search`: member `missing` names no registration of the `<root term>:` section. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3127
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
