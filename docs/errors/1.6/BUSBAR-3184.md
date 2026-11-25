---
title: "BUSBAR-3184: A member set's fallback crosses the credential source"
description: "What Busbar error BUSBAR-3184 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3184
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A member set whose members are `upstream_credentials: passthrough` falls back (`on_exhausted`, followed through every further fallback) to a member set that is not a passthrough set of the same provider read on the same carrier, or a member set of another credential source falls back into a passthrough set. A caller's key is never sent to another provider, a caller is never served on Busbar's own key when its own fails or is absent, and a lane's walk never spills into a set that sends the caller's key. It is refused at startup, on `--validate` and on every configuration apply. The message names both member sets.

## How to fix it

Fall back from a passthrough member set only to a passthrough member set of the same provider, and from any other member set only to a set that is not passthrough; or set `on_exhausted` to reject.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
