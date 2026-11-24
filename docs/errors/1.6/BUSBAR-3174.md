---
title: "BUSBAR-3174: A route that takes media sessions has hooks bound to it"
description: "What Busbar error BUSBAR-3174 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3174
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3174: plane instance `<plane>` route <route> takes media sessions (`<plane>.routes.<route>.media.listen`) and hooks reach its walks; a walk after a media session's answer cannot be shown to hooks, so remove the route's media listen address or the hooks that reach the plane instance. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3174
```

## What it means

A plane route has a media listen address (`<plane>.routes.<id>.media.listen`), so it can accept media sessions, and hooks reach that plane instance's walks: a global hook, the plane's section `hooks`, or a member set it walks that names gates or an ordering strategy or inherits the `default: true` hook. A media session answers its caller first and walks to its member after that answer, and there is no stage at which a walk after the answer can be shown to hooks, so such a session could never be walked. The configuration is refused at load and by `--validate` rather than ending every such session when it is placed.

## How to fix it

Serve media sessions on a plane instance no hook reaches: remove the route's `media.listen`, or remove the hooks that reach that plane instance (its section `hooks`, the global hooks, and the gates and ordering strategy of the member sets it walks).

## Example

```text
calls:
  hooks: [screen]
  routes:
    "2": { media: { listen: 127.0.0.1 } }
```

Busbar reports:

```text
BUSBAR-3174: plane instance `calls` route 2 takes media sessions (`calls.routes.2.media.listen`) and hooks reach its walks; a walk after a media session's answer cannot be shown to hooks, so remove the route's media listen address or the hooks that reach the plane instance. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3174
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
