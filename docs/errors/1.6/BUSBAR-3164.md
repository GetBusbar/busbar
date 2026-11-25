---
title: "BUSBAR-3164: A plugin instance asks to reach a private host its settings do not name"
description: "What Busbar error BUSBAR-3164 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3164
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

At `check`, a plugin instance declared an endpoint in a private-reach egress class (operator infrastructure, or loopback allowed), and no value the operator wrote at one of the module's declared `fetch` endpoint settings names that host and port, or such a setting names a host without a port. Only those settings count: a value anywhere else in the instance's settings, a `browser-redirect` setting, a default the plugin fills in and a value a dropped-in secret plugin produces grant nothing. The configuration is refused before any connection is opened; the line names the instance, its module and (for a missing port) the setting, never the host. Each refusal writes one `plugin.private_reach_refused` audit row per instance per minute. `busbar --validate` prints, per instance, which setting grants private reach to which host.

## How to fix it

Write the host the instance must reach, with its port, in the endpoint setting the module documents for it: state the port, as `host:port` or as a URL with its port (only an http, https, ws or wss URL may leave its default port). If you did not expect this instance to reach a private address, do not run it: the module asked for a destination you did not give it.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
