---
title: "BUSBAR-3172: A listener would serve plaintext without an acceptance"
description: "What Busbar error BUSBAR-3172 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3172
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3172: <detail>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3172
```

## What it means

The data listener (`listen`) or the admin listener (`admin_listen`) is not bound only to loopback and has no TLS (`tls:` / `admin_tls:`) and no explicit acceptance to serve in the clear, or an acceptance is written beside TLS. Anything sent to such a listener, credentials included, can be read and altered on the network path. A listener bound only to a loopback address (127.0.0.0/8, `[::1]`) serves this host alone: it needs no acceptance and the boot warns once that it serves in the clear. A host name (`localhost` included), `0.0.0.0`, `[::]` and every other address is judged as not loopback. The upgrade from 1.5.5 writes the acceptance, with a reason saying so, for each listener 1.5.5 served to the network without TLS, and reports it under this code. A Store overlay cannot set an acceptance; an overlay that sets TLS makes a file acceptance inert, and the boot warns that it can be removed.

## How to fix it

Add `tls:` (or `admin_tls:`) with a certificate and key, bind the listener to a loopback address, or, to serve it to the network in the clear deliberately, write `listen_insecure_transport: { accept: [plaintext], reason: "..." }` (or `admin_listen_insecure_transport:`) with your real reason in config.yaml. A listener that has TLS takes no acceptance. An acceptance the upgrade wrote keeps 1.5.5's behaviour: replace it with TLS.

## Example

```text
listen: 0.0.0.0:8080
```

Busbar reports:

```text
BUSBAR-3172: `listen` 0.0.0.0:8080 has no TLS and no acceptance: it would serve plaintext, so anything sent to it, credentials included, could be read and altered on the network path; add `tls:` (cert and key), or to serve it in the clear deliberately add `listen_insecure_transport: { accept: [plaintext], reason: "<why>" }` with your real reason. A listener bound only to a loopback address (127.0.0.0/8, [::1]) needs no acceptance; a host name, 0.0.0.0, [::] or any other address does. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3172
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
