---
title: "BUSBAR-4066: Hosted sign-in refused: the login plugin's state was not sealed"
description: "What Busbar error BUSBAR-4066 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4066
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A redirect sign-in BEGIN reached the login page without the plugin's state sealed for the login cookie, so its callback could never complete. The user sees a 502 and no login cookie is set. This is a defect in the sign-in path, not a user error.

## How to fix it

Capture the line's method and report it as a bug; sign-ins through that method fail until it is fixed.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
