---
title: "BUSBAR-3416: A caller-credential grant names no passthrough member set"
description: "What Busbar error BUSBAR-3416 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3416
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A role binding's `allow_caller_credential` names a member set none of whose members is `upstream_credentials: passthrough`. The grant would admit nothing, so it is refused rather than left inert. It is refused at startup, on `--validate` and on every configuration apply. The message names the set.

## How to fix it

Name a member set whose members are `upstream_credentials: passthrough`, or `*` for every such set.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
