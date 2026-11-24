---
title: "BUSBAR-6001: plugins.fetch missed on reload"
description: "What Busbar error BUSBAR-6001 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6001
---

**Area:** Plugins (6xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plugin fetch missed during reload. The fetch miss is a warning. A failed download leaves any existing artifact in place. If the artifact was absent, the failed download does not supply it.

## How to fix it

Check the plugin source (registry/URL) and any configured pin for the named artifact, then retry the reload.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
