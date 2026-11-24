---
title: "BUSBAR-9029: Store holds unsettled spend from a pre-release 1.6.0 build (boot refuses to start)"
description: "What Busbar error BUSBAR-9029 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9029
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-9029: this store was written by a pre-release 1.6.0 build and holds <count> unsettled records in <namespace>; pre-release stores are not supported: start from a fresh store, or start the build that wrote it, let it settle and stop it gracefully, then start this release. See https://getbusbar.com/docs/1.6/errors/BUSBAR-9029
```

## What it means

At boot the store holds per-unit custody records that only a pre-release 1.6.0 build writes: unit checkpoints of governed requests whose spend was never settled (busbar.unitcp.v1), recovery records of usage, metering or an admin correction whose ledger write was never decided (busbar.recover1), or fleet cap records (busbar.fleetcap1). A pre-release fleet cap record (stored before record version 3) refuses boot the same way. This release commits spend in the audit log's group commit and cannot read or settle those records, and dropping them would lose billed counts, so the boot REFUSES to start. A 1.5.5 store holds none of them, and pre-release stores are not supported. Settled history does not trip this check: a removed checkpoint, a recovery record whose ledger receipt is present, and the ledger's receipts themselves.

## How to fix it

Start this release on a fresh store. To keep the store's spend instead, start the pre-release build that wrote it, let it settle its units (resolving any operation it reports as awaiting a verdict) and stop it gracefully, then start this release. This is a deliberate boot refusal, not a crash.

## Example

```text
busbar --config /etc/busbar/config.yaml
```

Busbar reports:

```text
BUSBAR-9029: this store was written by a pre-release 1.6.0 build and holds 3 unsettled records in busbar.unitcp.v1; pre-release stores are not supported: start from a fresh store, or start the build that wrote it, let it settle and stop it gracefully, then start this release. See https://getbusbar.com/docs/1.6/errors/BUSBAR-9029
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
