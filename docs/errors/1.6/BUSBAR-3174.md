---
title: "BUSBAR-3174: A route that takes media sessions has hooks bound to it"
description: "What Busbar error BUSBAR-3174 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3174
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. A media session is screened like any other request: the request-stage gates that reach it (global, section, and those of the member set or member it names) judge it before its session description is answered, and the `send` and `output` gates judge each frame after that. A member set's ordering strategy is not asked for a media session, which goes to the first member of the set.

## How to fix it

Nothing emits this code. To keep hooks off media sessions, serve them on a plane instance no hook reaches.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
