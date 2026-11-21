// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-A2A-PUSH-URL (ABI-MIN3-INTERFACE §14): Push URLs refused at set time and at delivery (§12.9). The plane-a2a
//! arm runs in its repo.
//!
//! The set-time half runs on the shipped binary at dist/default `tests/c_a2a_push_url_set_time.rs::push_urls_are_judged_at_set_time`.

#[test]
#[ignore = "delivery-time half, re-checked 2026-11-20: a webhook that passes JUDGE at set time and resolves private at delivery needs the node's resolver to change its answer between the two; the shipped binary resolves through the host (outbound.proxy_resolution, docs/configuration.md:1914-1960, every outbound key boot-time only) and offers no scripted resolver, so no black-box node can be made to flip. The plane half is plane-a2a's native_push_a_callback_turned_private_is_refused_at_delivery (busbar-plane-a2a plane-a2a-plugin/tests/native_push.rs:757 at the pinned 51d391a5) with a scripted JUDGE; core's push queue delivers only through the connector's guard (crates/busbar-kernel/src/push/mod.rs:17, :221-227). Unblocks with a test-only resolver seam in the kernel destination guard (owner: kernel egress, busbar-kernel-egress)"]
fn push_urls_are_judged_at_set_and_delivery() {
    todo!("delivery-time half: needs a resolver whose answer changes between set and delivery (C-A2A-PUSH-URL)")
}
