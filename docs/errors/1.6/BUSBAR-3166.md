---
title: "BUSBAR-3166: A private_reach entry is invalid"
description: "What Busbar error BUSBAR-3166 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3166
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A `private_reach` list was refused: it is not a list of text, an entry is neither an exact origin `https://host[:port]`, a database or directory origin `tcp://host:port`, nor the loopback any-port form (`http(s)://localhost:*`, `http(s)://127.0.0.1:*`, `http(s)://[::1]:*`) (a path, a trailing `/`, a query, userinfo, any other wildcard, a CIDR or an IP range is refused), an `http://` entry names a host that is not loopback, an origin is repeated, or (at the instance's `check`) an entry is not the origin of a FETCH or OPEN endpoint the instance declares. The line names the path, or the instance, its module and the entry.

## How to fix it

Write each entry as the exact origin the instance declares, `https://host:port` (or `tcp://host:port` for a database or directory connection), once; use `http://` only for a loopback host, beside an `insecure_transport` acceptance, and the any-port form only for loopback. Remove an entry the instance does not declare.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
