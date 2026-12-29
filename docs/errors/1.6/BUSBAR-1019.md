---
title: "BUSBAR-1019: The store refused a journal commit with no effect; the journal waits on it"
description: "What Busbar error BUSBAR-1019 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-1019
---

**Area:** Durability & write-through (1xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The store refused a group of durability journal records with no effect: nothing was applied, no record is lost or written twice, and the journal sends the same group again on every flush. Until the store accepts it the journal does not advance, and once its flush has stalled past the stall limit money-bearing work is refused (BUSBAR-1016). The line names the node; the kind of refusal (size: the encoded commit request is larger than the request bound the store declares, so it was not sent; refused: the store refused it, for example a store instance that accepts less than the bound it declares; overloaded: the store was busy or not attached; fenced or stale: this writer's authority or its queue slot moved); the bound the store declares (declared); the encoded size of the refused request (encoded); the runs in the group; and how many groups were refused since the journal opened (refused). It is reported once per run of refusals; the next group the store applies re-arms it.

## How to fix it

For size or refused, the store must accept every request up to the bound it declares: raise the store's request size limit, or correct the bound its plugin declares. For overloaded, check the store's health and availability. For fenced, another writer took over this dataset; see the store's writer lines. If it repeats and the stall does not clear, keep the log lines and the store as evidence.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
