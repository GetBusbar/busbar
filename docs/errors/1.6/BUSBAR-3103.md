---
title: "BUSBAR-3103: A member, member set or provider is named after a reserved route prefix"
description: "What Busbar error BUSBAR-3103 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3103
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3103: <detail>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3103
```

## What it means

Members, member sets and providers are reachable at `/<name>/...`. The names `admin` and the native-API root are routed to the operator admin surface before any member, member set or provider route, so an entry with one of those names could never be reached by a client and would bypass its own governance.

## How to fix it

Rename the member, member set or provider the message names, and update every reference to it.

## Example

```text
<root term>:
  admin:
    members: [<member>]
```

Busbar reports:

```text
BUSBAR-3103: <set noun> name 'admin' is reserved: 'admin' is a built-in management prefix (the auth middleware routes /admin and /admin/* to the operator admin surface), so a <set noun> reachable via that path is unreachable to clients and bypasses per-<set noun> governance; rename it. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3103
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
