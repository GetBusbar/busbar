---
title: "BUSBAR-3188: A key's caller-credential grant names no passthrough member set"
description: "What Busbar error BUSBAR-3188 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3188
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A `POST /keys` or `PATCH /keys/{id}` body's `allow_caller_credential` names a member set that is not a member set of the running configuration whose members are `upstream_credentials: passthrough`. The grant would admit nothing, so the request is refused with 400 and the key is not written. The message names the set. A set removed from the configuration later leaves the key's grant of it granting nothing.

## How to fix it

Name a member set of the running configuration whose members are `upstream_credentials: passthrough`, or `*` for every such set. A key that must reach no such set states `allow_caller_credential: []` or leaves it out.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
