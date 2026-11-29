// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE GENERIC ADAPTER: the typed lifecycle (`typed::Plugin`, `Ctx`, `Need`, `Settled`) on the rc.2 wire. It is the
//! only code that knows the generic ABI's shapes for a typed plugin: `ChainBytes`, `Host`, the CONFIG and CORE_CFG
//! records and the NEED futures. `typed_plugin!` emits the legacy `Open` impl over these functions and then the
//! kind's own adapter and `plugin!` (header, table, entries, catch_unwind). Swapping the generic ABI means
//! rewriting this file; no plugin source changes.

use super::{CoreSection, Fail, Fetch, Fetched, Need, NeedErr, Plugin, SecretHandle};
use crate::host::Host;
use crate::need::ChainBytes;
use crate::plugin::Describe;
use crate::records::{Full, Out, core_cfg, settled as answer};
use crate::secure::SecureVec;

/// The context of one call: host services (`services`) and host I/O (`need`). One pointer, `Copy`.
#[derive(Clone, Copy)]
pub struct Ctx<'h> {
    host: &'h Host,
}

/// The sink for what `open` converted: the canonical settings and the fragments core keeps.
pub struct Settled<'w, 'o> {
    out: &'w mut Out<'o>,
}

impl<'h> Ctx<'h> {
    #[doc(hidden)]
    pub fn new(host: &'h Host) -> Self {
        Ctx { host }
    }

    /// The host's services: clocks, randomness, digests, HMAC, signatures (`host::HostExt`).
    pub fn services(&self) -> &'h impl crate::host::HostExt {
        self.host
    }

    /// Ask the host for I/O and wait for the answer: the plugin never opens a socket or reads a file itself.
    pub fn need<'a, N: Need<'a>>(
        &self,
        need: N,
    ) -> impl Future<Output = Result<N::Answer, NeedErr>> + Send + 'a {
        need.ask()
    }
}

impl<'a> Need<'a> for &'a Fetch<'a> {
    type Answer = Fetched;
    fn ask(self) -> impl Future<Output = Result<Fetched, NeedErr>> + Send + 'a {
        crate::need::api::fetch(self)
    }
}

impl Need<'static> for SecretHandle {
    type Answer = SecureVec;
    fn ask(self) -> impl Future<Output = Result<SecureVec, NeedErr>> + Send + 'static {
        crate::need::api::secret(self)
    }
}

impl Settled<'_, '_> {
    /// The settings in their current shape (one CONFIG record).
    pub fn config(&mut self, bag: &[u8]) -> Result<(), Full> {
        answer::config(self.out, bag)
    }

    /// One fragment core keeps in `section` (one CORE_CFG record).
    pub fn core(
        &mut self,
        section: CoreSection,
        name: &str,
        value_json: &[u8],
    ) -> Result<(), Full> {
        let section = match section {
            CoreSection::Upstream => core_cfg::UPSTREAM,
            CoreSection::TrustApproval => core_cfg::TRUST_APPROVAL,
            CoreSection::RouteMedia => core_cfg::ROUTE_MEDIA,
            CoreSection::Limits => core_cfg::LIMITS,
            CoreSection::Lift => core_cfg::LIFT,
        };
        answer::core_cfg(self.out, section, name, value_json)
    }
}

/// `Open::open`: the settings are read in place, inside the open chain's one poll.
pub fn open<T: Plugin>(
    h: &'static Host,
    config: ChainBytes,
) -> impl Future<Output = Result<T, Fail>> + Send {
    async move { config.with(|settings| T::open(Ctx::new(h), settings)) }
}

/// `Open::settled`.
pub fn settled<T: Plugin>(p: &T, out: &mut Out<'_>) -> Result<(), Full> {
    p.settled(&mut Settled { out })
}

/// `Open::describe`, generic part: the schema, then the plugin's own items; the kind's items follow.
pub fn describe<T: Plugin>(d: &mut Describe<'_>) {
    d.schema(T::SCHEMA);
    T::describe(d);
}

/// The one macro a typed plugin names: `typed_plugin!(Secret, MyType, former_names: "...")`. It takes the same
/// arms as `plugin!` and builds the same header, so the image a typed plugin exports is the image a hand-written
/// one would.
#[macro_export]
macro_rules! typed_plugin {
    (Secret, $T:ty $(, $($arm:tt)*)?) => {
        $crate::typed_plugin! { @open $T [$crate::typed::secret_adapter::describe::<$T>] }
        $crate::__typed_secret! { $T }
        $crate::plugin! { Secret, $T $(, $($arm)*)? }
    };
    (@open $T:ty [$($kind_describe:tt)*]) => {
        impl $crate::__wire::plugin::Open for $T {
            fn open(
                h: &'static $crate::__wire::host::Host,
                config: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<Output = ::core::result::Result<Self, $crate::__wire::fail::Fail>> + Send {
                $crate::typed::adapter::open::<$T>(h, config)
            }
            fn settled(
                &self,
                w: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::records::Full> {
                $crate::typed::adapter::settled(self, w)
            }
            fn check(
                h: &$crate::__wire::host::Host,
                config: &[u8],
                ends: &mut $crate::__wire::plugin::Endpoints<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                <$T as $crate::typed::Plugin>::check($crate::typed::Ctx::new(h), config, ends)
            }
            fn describe(d: &mut $crate::__wire::plugin::Describe<'_>) {
                $crate::typed::adapter::describe::<$T>(d);
                $($kind_describe)*(d);
            }
            fn health(&self, h: &$crate::__wire::host::Host) -> $crate::__wire::plugin::Health {
                <$T as $crate::typed::Plugin>::health(self, $crate::typed::Ctx::new(h))
            }
            fn drain(&self, h: &$crate::__wire::host::Host, deadline_ms: u64) {
                <$T as $crate::typed::Plugin>::drain(self, $crate::typed::Ctx::new(h), deadline_ms)
            }
        }
    };
}
