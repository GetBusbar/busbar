// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SECRET KIND, typed: a source resolves one reference to bytes. That is the whole kind. Core owns custody
//! (caching, TTL, zeroizing, audit, cycles).

use super::{Ctx, Fail, Plugin};

/// A secret source.
pub trait Secret: Plugin {
    /// What a resolve keeps across host I/O; `()` for a source that answers at once.
    type Pending: Send + 'static;
    /// The JSON Schema of one reference's settings, judged by core before any resolve. Empty when the plugin writes it
    /// itself with [`ref_schema`] from its `Plugin::describe`, to keep a legacy describe order.
    const REF_SCHEMA: &'static str;
    /// The shorthand this source answers to (`{ env: X }`), if any.
    const SUGAR: Option<Sugar> = None;
    /// It resolves with no instance settings and no network (only a compiled-in image may say so).
    const OFFLINE: bool = false;
    /// The most one resolve may take, in microseconds; 0 is core's default.
    const CEILING_US: u64 = 0;

    /// `reference` is the reference's settings JSON, borrowed for this call only. Write the value into `out` and
    /// return `None`, or return what `fetch` needs to finish after host I/O.
    fn resolve(
        &self,
        cx: Ctx<'_>,
        reference: &[u8],
        out: &mut Value<'_>,
    ) -> Result<Option<Self::Pending>, Fail>;

    /// The host-I/O half (`cx.need(..)`), called only when `resolve` returned `Some`.
    fn fetch(
        &self,
        cx: Ctx<'static>,
        pending: Self::Pending,
        out: &mut Value<'_>,
    ) -> impl Future<Output = Result<(), Fail>> + Send {
        let _ = (cx, pending, out);
        async { Err(Fail::failed(super::failed::F_INTERNAL)) }
    }
}

/// The resolved value's sink: `put` the secret bytes once, then `lease_s` if the backend leased it.
pub use super::secret_adapter::{Value, ref_schema};

/// A secret-reference shorthand: `{ <word>: X }` means `{ module: <this>, settings: { <key>: X } }`.
#[derive(Clone, Copy, Debug)]
pub struct Sugar {
    pub word: &'static str,
    pub key: &'static str,
    /// The placeholder shown for X (may be empty).
    pub shown: &'static str,
    /// What a refusal calls X.
    pub names: &'static str,
    pub role: Role,
    /// The word is also a `module:` value naming this source.
    pub alias: bool,
}

/// The one job, if any, a shorthand's source does for config: fill `${NAME}` placeholders, or read a bare path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    None,
    Fill,
    Path,
}
