// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-EGRESS-OWNPORT (ABI-MIN3-INTERFACE §14): OPEN and FETCH to the node's own `listen`/`admin_listen` ports are
//! DENIED for every stated class.
//!
//! Every arm runs in busbar-core-connector, beside `HostNeeds` and its harness (`need/tests/host.rs`: the
//! kernel's real `Binder` with frozen CHECK endpoints, a counting resolver and custody, a scripted `NeedIo`).
//! This crate has no `HostNeeds` and cannot build a `NeedOut`, and no production item is widened for a test
//! (SDK-SAFE-TEST-HOST), so the arms moved there (WBS rule 10: the owner's crate):
//!
//! - `the_nodes_own_ports_are_denied_for_every_class`: `busbar_core_connector::need::need_host::the_nodes_own_ports_are_denied_for_every_class`
//!   (a literal, a name answered after resolution and a bound address; the judge clause alone is
//!   `busbar_core_connector::need::judge::tests::the_nodes_own_port_is_refused_in_every_class`). The
//!   MediaRendezvous dial is the datagram carrier's (`busbar_core_connector::dtls`).
