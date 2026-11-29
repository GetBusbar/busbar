// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TYPED PLUGIN INTERFACE: what a plugin implements, with no ABI type in sight. One generic layer for every
//! kind (this file: the lifecycle, the context handle and host I/O as `Ctx::need`) and one small trait per kind
//! (`typed::secret`). The SDK's adapter (`adapter`, `secret_adapter`, and `typed_plugin!`) owns every encode and
//! decode, the entry symbol, `catch_unwind` and NEED/resume, so a change of ABI changes only the adapter.
//!
//! Every input is a borrowed view into core memory (`&[u8]`, `&str`); every output goes through a typed sink
//! (`Settled`, `secret::Value`). Nothing here is generic over `dyn`, and nothing allocates.

#[doc(hidden)]
pub mod adapter;
pub mod auth;
#[doc(hidden)]
pub mod auth_adapter;
pub mod conn;
pub mod export;
#[doc(hidden)]
pub mod export_adapter;
pub mod hook;
#[doc(hidden)]
pub mod hook_adapter;
pub mod plane;
#[doc(hidden)]
pub mod plane_adapter;
pub mod secret;
#[doc(hidden)]
pub mod secret_adapter;
pub mod store;
#[doc(hidden)]
pub mod store_adapter;
pub mod transport;
#[doc(hidden)]
pub mod transport_adapter;

pub use crate::fail::{Fail, fact, failed, refused};
pub use crate::need::api::{ChildAnswer, Fetch, Fetched, NeedErr, Record, RecordOut};
pub use crate::need::{SecretHandle, TrustHandle, egress};
pub use crate::plugin::{BootLines, Describe, Endpoints, Health, Lane, Lanes};
pub use crate::records::{Full, endpoint_purpose};
pub use crate::secure::SecureVec;
/// The context of one call (host services and host I/O), the sink for what `open` converted, and the metric kinds
/// (`Describe::metric`) and TLS modes (`Endpoints::open`) a describe and a check name.
pub use adapter::{Ctx, Settled, metric_kind, tls_mode};

/// The lifecycle every plugin has, whatever its kind: open an instance from its settings, judge settings without
/// opening, state what `open` converted, describe itself, report health, drain.
pub trait Plugin: Sized + Send + Sync + 'static {
    /// The JSON Schema of the instance settings, judged by core before `open`.
    const SCHEMA: &'static str;

    /// Open an instance. `settings` is the settings JSON object as core bound it (possibly empty), borrowed for
    /// this call only.
    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail>;

    /// The host-I/O half of opening, run right after `open` in the same open (`cx.need(..)`: a licence, a credential
    /// proof, a dial or a migration; a store calls it its connect). Default: none.
    fn opened(self, cx: Ctx<'static>) -> impl Future<Output = Result<Self, Fail>> + Send {
        let _ = cx;
        async move { Ok(self) }
    }

    /// Judge `settings` at `--validate` and state every endpoint they will reach. Default: `open` them.
    fn check(cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let _ = ends;
        Self::open(cx, settings).map(drop)
    }

    /// At `--validate`: what `open` would convert, written after `check`'s endpoints. Default: nothing.
    fn check_settled(
        cx: Ctx<'static>,
        settings: &[u8],
        out: &mut Settled<'_, '_>,
    ) -> Result<(), Full> {
        let _ = (cx, settings, out);
        Ok(())
    }

    /// Before the sessionless boot: lines for the operator about `settings` and the upstream `lanes`. Default: none.
    fn narrate(
        cx: Ctx<'_>,
        settings: &[u8],
        lanes: Lanes<'_>,
        lines: &mut BootLines<'_>,
    ) -> Result<(), Full> {
        let _ = (cx, settings, lanes, lines);
        Ok(())
    }

    /// What `open` converted from an older settings shape (written after the instance opens). Default: nothing.
    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        let _ = out;
        Ok(())
    }

    /// Describe items beyond the schema and the kind's own (secret and trust paths, limits). Default: none.
    fn describe(d: &mut Describe<'_>) {
        let _ = d;
    }

    fn health(&self, cx: Ctx<'_>) -> Health {
        let _ = cx;
        Health::Ok
    }

    fn drain(&self, cx: Ctx<'_>, deadline_ms: u64) {
        let _ = (cx, deadline_ms);
    }
}

/// One kind of host I/O a plugin can ask for with [`Ctx::need`] (FETCH, SECRET).
pub trait Need<'a>: Send + 'a {
    type Answer;
    #[doc(hidden)]
    fn ask(self) -> impl Future<Output = Result<Self::Answer, NeedErr>> + Send + 'a;
}

/// The core section a settled fragment belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreSection {
    Upstream,
    TrustApproval,
    RouteMedia,
    Limits,
    Lift,
}

/// A CHILD need: run the payload as a child call and answer its result (`cx.need(Child(payload))`).
pub struct Child<'a>(pub &'a [u8]);

/// A status-only FETCH: the host reads and discards the body and answers the status and headers.
pub struct FetchHead<'a>(pub &'a Fetch<'a>);
