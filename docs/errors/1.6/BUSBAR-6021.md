---
title: "BUSBAR-6021: A hook's rewrite named a key its plane does not accept; it was refused before the plane"
description: "What Busbar error BUSBAR-6021 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6021
---

**Area:** Plugins (6xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A hook granted `prompt: rw` answered a rewrite that is not one JSON object, or whose top-level keys are not all ones the receiving plane declares rewritable. busbar never hands such a rewrite to the plane: an undeclared key (an old key the plane no longer reads included) would otherwise be ignored while the rest applied. The rewrite is the hook's failure: its fallbacks are heard, then its `on_error` decides (`reject` refuses the request with 503; any other keeps the original request). The hook's record says it failed and modified nothing. busbar logs this code with the hook's name, never the rewrite, once per hook until one of its rewrites is accepted again; `busbar_hook_rewrite_refused_total` counts every refusal.

## How to fix it

Fix the hook so its rewrite carries only the keys the plane's conversation document uses (see the plane's documentation), or upgrade a plane that does not yet declare the keys it accepts. A plane that declares none takes no rewrite.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
