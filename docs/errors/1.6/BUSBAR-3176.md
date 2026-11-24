---
title: "BUSBAR-3176: A plugin route is declared at a path it may not claim"
description: "What Busbar error BUSBAR-3176 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3176
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3176: <detail>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3176
```

## What it means

Every plugin route's path is judged when the configuration is assembled, before any listener mounts it. It is refused when it is not a canonical path (it starts with `/`; it has no empty, `.` or `..` segment and no trailing `/`; it holds no percent-encoding, backslash, `?`, `#`, space or control character; a parameter is a whole `{name}` segment and a catch-all a whole `{*name}` segment, the last one), when it is one of core's own paths (the admin API surface, the health probes, `/stats`, the token and connect paths, the delegated-credential surface and every path the installed issuer mounts, compared without letter case), or when it lies outside the prefix its instance owns alone. A hook owns `/hooks/<instance>/` and an export `/exports/<instance>/`; a parameter or catch-all may sit only there, so no route can shadow core or another instance. The scrape sink alone may also claim a literal path outside `/hooks` and `/exports`.

## How to fix it

Declare the route under the instance's own prefix, or at a literal path core does not serve. A plugin you did not write is refused as installed: report the message to its publisher.

## Example

```text
export instance prom (the scrape sink) declares GET /{*rest}
```

Busbar reports:

```text
BUSBAR-3176: plugin "prom" cannot register /{*rest} — a parameter or catch-all is claimable only under /exports/prom/*, the prefix the instance owns alone. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3176
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
