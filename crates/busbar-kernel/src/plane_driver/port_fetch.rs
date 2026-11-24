// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Guarded, bounded fetches made by core's plane maintenance services (IF §12.9/§12.14).
//! The root supplies the connector implementation. A plane never receives this authority.

use busbar_contract::secure::SecureVec;
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::records::Records;

use crate::retry::PortError;

/// One fetch, borrowed for its entire lifetime. The caller supplies the deadline and instance limits.
/// Neither this value nor its credential-bearing headers/body has a content-printing Debug implementation.
pub struct PlaneFetchRequest<'a> {
    /// An HTTP method already selected by the maintenance operation.
    pub method: &'a str,
    /// The destination judged by the connector on this attempt.
    pub url: &'a str,
    /// Generic PAIR records. Core's connector owns Host and framing headers.
    pub headers: Records<'a>,
    /// Request payload, never included in diagnostics.
    pub body: &'a [u8],
    /// Response body cap, also bounded by the connector's own configured cap.
    pub max_body: u64,
    /// The stated egress class; the connector remains the policy authority.
    pub egress: u32,
    /// The operator CA this fetch is pinned to (a push's `PUSH_TRUST`, resolved when it was queued): when set,
    /// the destination's certificate must chain to these roots and to nothing else. The public roots are never
    /// trusted beside them (owner ruling, PUSH-CORE). `None`: the class's own roots. The destination guard judges
    /// the URL the same either way.
    pub pinned_roots: Option<&'a busbar_ports::binder::TrustAnchor>,
}

/// One bounded response. Custody applies to response headers as well as its body.
pub struct PlaneFetchReply {
    pub status: u16,
    pub headers: Vec<(Box<str>, SecureVec)>,
    pub body: SecureVec,
}

/// Root-owned bridge to the existing guarded connector fetch. It must validate the live caller and its
/// registration authority, enforce its deadline and limits, judge every new connection, and follow no
/// redirects. A sighting decides each permitted same-origin hop itself; push never follows redirects.
/// No implementation may manufacture a caller, bypass the guard, or expose a raw connector to a plugin.
pub struct PlaneFetch {
    run: Box<PlaneFetchFn>,
}

/// The guarded fetch [`PlaneFetch`] holds.
type PlaneFetchFn = dyn for<'a> Fn(
        &'a Caller<'_>,
        PlaneFetchRequest<'a>,
    ) -> BoxFut<'a, Result<PlaneFetchReply, PortError>>
    + Send
    + Sync;

impl PlaneFetch {
    /// The fetch the root builds over its connector (or a test over its scripted network): `run` is the one
    /// attempt.
    pub fn new<F>(run: F) -> Self
    where
        F: for<'a> Fn(
                &'a Caller<'_>,
                PlaneFetchRequest<'a>,
            ) -> BoxFut<'a, Result<PlaneFetchReply, PortError>>
            + Send
            + Sync
            + 'static,
    {
        Self { run: Box::new(run) }
    }

    pub fn fetch<'a>(
        &'a self,
        who: &'a Caller<'_>,
        request: PlaneFetchRequest<'a>,
    ) -> BoxFut<'a, Result<PlaneFetchReply, PortError>> {
        (self.run)(who, request)
    }
}
