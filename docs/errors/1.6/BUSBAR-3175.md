---
title: "BUSBAR-3175: Two plugin instances claim one route path"
description: "What Busbar error BUSBAR-3175 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3175
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3175: <second> cannot claim <method> <path>: <first> already claims it, and a path and method are served by one owner (patterns that differ only in a parameter's name or in letter case are one path). See https://getbusbar.com/docs/1.6/errors/BUSBAR-3175
```

## What it means

Every plugin route (an export instance's scope or route, a hook's route) is judged when the configuration is assembled, before any listener mounts it. Two declarations overlap when they name one method on one path, the path compared with parameter names dropped (`{id}` and `{name}` are one parameter) and letter case ignored. The plugin route table is one table that both listeners read, so an operator route and a data route on one path and method overlap too. Two owners of one route would leave one of them silently unserved or make the mount fail, so the configuration is refused and nothing is mounted.

## How to fix it

Keep one of the two instances the message names, or move one of the routes to another path. A hook's routes sit under `/hooks/<instance>/` and an export's under `/exports/<instance>/`; only the scrape sink claims a free path such as `/metrics`.

## Example

```text
export instance prom-a declares GET /observations
export instance prom-b declares GET /Observations
```

Busbar reports:

```text
BUSBAR-3175: export instance "prom-b" cannot claim GET /Observations: export instance "prom-a" already claims it, and a path and method are served by one owner (patterns that differ only in a parameter's name or in letter case are one path). See https://getbusbar.com/docs/1.6/errors/BUSBAR-3175
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
