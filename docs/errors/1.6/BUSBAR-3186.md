---
title: "BUSBAR-3186: A plane image declares a credential word core reserves"
description: "What Busbar error BUSBAR-3186 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3186
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A plane image's description declares, as a head field a caller may present its own upstream key on, a field core never lends upstream: one that frames or routes the upstream request (`host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`, `trailer`, `keep-alive`), a forwarding field (`forwarded`, any `x-forwarded-*`), any `proxy-*` field, or one that carries a credential to Busbar (`cookie`, a credential field an auth image or the build states, the proof-of-possession field); or it declares `caller_credential`, the grant kind core keeps for `allow_caller_credential`, as a scope kind (a route's walk kind, a checked kind or a resource kind a route selects). Lending a framing or forwarding field would let a declaration smuggle a request; the others would let plugin-written state widen what a caller's credential reaches. The image is refused when its description is read, at startup, on `--validate` and on every configuration apply. The message names the image and the word.

## How to fix it

Install a plane image that does not declare the reserved word; report the image to its publisher.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
