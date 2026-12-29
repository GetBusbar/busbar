---
title: "BUSBAR-9029: Store was written by a pre-release 1.6.0 build (boot refuses to start)"
description: "What Busbar error BUSBAR-9029 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9029
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-9029: Store format admission refused: one of the 1.6.0 pre-release builds wrote this store; its records are not a format this release reads. Recreate the store and import the 1.5.5 data, or run the development build that wrote it; core did not stamp a format manifest. See https://getbusbar.com/docs/1.6/errors/BUSBAR-9029
```

## What it means

At boot the store holds the format manifest that only a pre-release 1.6.0 build writes (the namespace busbar.format1). Its records are not a format this release reads, so the boot REFUSES to start and stamps no format manifest of its own. A 1.5.5 store and a store this release wrote do not hold that manifest.

## How to fix it

Start this release on a fresh store and import the 1.5.5 data into it, or run the development build that wrote the store. This is a deliberate boot refusal, not a crash.

## Example

```text
busbar --config /etc/busbar/config.yaml
```

Busbar reports:

```text
BUSBAR-9029: Store format admission refused: one of the 1.6.0 pre-release builds wrote this store; its records are not a format this release reads. Recreate the store and import the 1.5.5 data, or run the development build that wrote it; core did not stamp a format manifest. See https://getbusbar.com/docs/1.6/errors/BUSBAR-9029
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
