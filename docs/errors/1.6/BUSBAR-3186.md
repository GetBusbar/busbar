---
title: "BUSBAR-3186: A plane image declares a credential word core reserves"
description: "What Busbar error BUSBAR-3186 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3186
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A plane image's description declares, as a head field a caller may present its own upstream key on, a field core withholds from every plane because it carries a credential to Busbar or to a proxy (`cookie`, `proxy-authorization`, the admin token carrier, the proof-of-possession field); or it declares `caller_credential`, the grant kind core keeps for `allow_caller_credential`, as one of its scope kinds. Either would let plugin-written state widen what a caller's credential reaches. The image is refused when its description is read, at startup, on `--validate` and on every configuration apply. The message names the image and the word.

## How to fix it

Install a plane image that does not declare the reserved word; report the image to its publisher.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
