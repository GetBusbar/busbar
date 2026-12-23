---
title: "BUSBAR-9025: Refused: a record-format conversion of this dataset is in progress (no listener bound)"
description: "What Busbar error BUSBAR-9025 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9025
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The store holds the step cursor of a record-format conversion (`busbar.recfmt1/step`): another process is converting this dataset to a newer format, or stopped before it finished. This release has no record-format step of its own, so it refuses the start at once, before it writes anything or binds a listener. It does not wait, and it never claims or resumes the conversion.

## How to fix it

Let the process that runs the conversion finish, or resume it with the version that began it; then start a version that reads the newer format. This release refuses the dataset for as long as the step is there. A record-format upgrade needs the whole fleet stopped (docs/migration-1.6.md, Shared datasets with a changing core record format): stop any process of the old release that still reaches this store.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
