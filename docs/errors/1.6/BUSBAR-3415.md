---
title: "BUSBAR-3415: A member set mixes passthrough members with other providers or sources"
description: "What Busbar error BUSBAR-3415 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3415
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A member set holds `upstream_credentials: passthrough` members of more than one provider, or passthrough members beside members that use Busbar's own key or a caller connection. A caller's key is never sent to a second provider and never replaced by the lane's key on failover, so such a set is refused at startup, on `--validate` and on every configuration apply. The message names the set and the providers.

## How to fix it

Give each provider's passthrough members a member set of their own, with no member of another credential source.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
