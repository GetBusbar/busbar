// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE GENERIC ADAPTER: the typed lifecycle (`typed::Plugin`, `Ctx`, `Need`, `Settled`) on the rc.2 wire. It is the
//! only code that knows the generic ABI's shapes for a typed plugin: `ChainBytes`, `Host`, the CONFIG and CORE_CFG
//! records and the NEED futures. `typed_plugin!` emits the legacy `Open` impl over these functions and then the
//! kind's own adapter and `plugin!` (header, table, entries, catch_unwind). Swapping the generic ABI means
//! rewriting this file; no plugin source changes.
//!
//! A kind adapter supplies two functions to the `@open` arm: its open (normally [`open`]: the sync `open` over the
//! borrowed settings, then the async `opened`) and its describe, which owns the WHOLE describe order (schema,
//! plugin items, kind items in the kind's legacy order; [`describe_head`] is the common prefix). An optional third, its
//! settled writer (default [`settled`]), lets a kind write records after the plugin's CONFIG (an identity provider's endpoint).

use super::conn::{Close, Conn, Open, OpenParts, Opened, Read, ReadInto, StartTls, Tls, Write};
use super::{
    Child, ChildAnswer, CoreSection, Fail, Fetch, FetchHead, Fetched, Need, NeedErr, Plugin,
    SecretHandle,
};
use crate::host::Host;
use crate::need::ChainBytes;
use crate::need::api as io;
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

    /// The host table, opaque, for an SDK-tier library that takes it (for example a gate that verifies through `cx.host()`).
    /// A plugin only passes it through and never names its type, so an ABI swap rebuilds the
    /// library and changes no plugin line.
    pub fn host(&self) -> &'h Host {
        self.host
    }

    /// Ask the host for I/O and wait for the answer: the plugin never opens a socket or reads a file itself.
    pub fn need<'a, N: Need<'a>>(
        &self,
        need: N,
    ) -> impl Future<Output = Result<N::Answer, NeedErr>> + Send + 'a {
        need.ask()
    }

    /// CONN in one line each (sugar over `need` with the `typed::conn` requests; the same futures, nothing copied):
    /// dial `dest` with `tls` under egress class `egress`.
    pub fn conn_open<'a>(
        &self,
        dest: &'a str,
        tls: Tls<'a>,
        egress: u32,
    ) -> impl Future<Output = Result<Opened, NeedErr>> + Send + 'a {
        self.need(Open { dest, tls, egress })
    }

    /// Write all of `bytes` to `conn`.
    pub fn write<'a>(
        &self,
        conn: &'a Conn,
        bytes: &'a [u8],
    ) -> impl Future<Output = Result<(), NeedErr>> + Send + 'a {
        self.need(Write { conn, bytes })
    }

    /// Read up to `max` bytes from `conn` into a fresh wiped buffer.
    pub fn read<'a>(
        &self,
        conn: &'a Conn,
        max: u32,
    ) -> impl Future<Output = Result<SecureVec, NeedErr>> + Send + 'a {
        self.need(Read { conn, max })
    }

    /// Read up to `max` bytes from `conn`, appended to `buf`; answers whether the peer closed.
    pub fn read_into<'a>(
        &self,
        conn: &'a Conn,
        max: u32,
        buf: &'a mut SecureVec,
    ) -> impl Future<Output = Result<bool, NeedErr>> + Send + 'a {
        self.need(ReadInto { conn, max, buf })
    }

    /// Upgrade `conn` to TLS in band (STARTTLS).
    pub fn starttls<'a>(
        &self,
        conn: &'a Conn,
        tls: Tls<'a>,
    ) -> impl Future<Output = Result<(), NeedErr>> + Send + 'a {
        self.need(StartTls { conn, tls })
    }

    /// Close `conn`; `reusable` hands it back to the host for reuse.
    pub fn close(
        &self,
        conn: Conn,
        reusable: bool,
    ) -> impl Future<Output = Result<(), NeedErr>> + Send + 'static {
        self.need(Close { conn, reusable })
    }
}

/// One `Need` impl per request type: each is the one `need::api` future for it.
macro_rules! need {
    ($($Req:ty => $Answer:ty, |$r:ident| $ask:expr;)*) => {$(
        impl<'a> Need<'a> for $Req {
            type Answer = $Answer;
            fn ask(self) -> impl Future<Output = Result<$Answer, NeedErr>> + Send + 'a {
                let $r = self;
                $ask
            }
        }
    )*};
}

need! {
    &'a Fetch<'a> => Fetched, |r| io::fetch(r);
    SecretHandle => SecureVec, |r| io::secret(r);
    Open<'a> => Opened, |r| io::open(r.dest, r.tls, r.egress);
    OpenParts<'a> => Opened, |r| io::open_parts(r.dest, r.tls, r.egress);
    StartTls<'a> => (), |r| io::starttls(r.conn, r.tls);
    Write<'a> => (), |r| io::write(r.conn, r.bytes);
    Read<'a> => SecureVec, |r| io::read(r.conn, r.max);
    ReadInto<'a> => bool, |r| io::read_into(r.conn, r.max, r.buf);
    Close => (), |r| io::close(r.conn, r.reusable);
    Child<'a> => ChildAnswer, |r| io::child(r.0);
    FetchHead<'a> => Fetched, |r| io::fetch_status(r.0);
    io::Record<'a> => io::RecordOut, |r| io::record(r);
    io::Dir<'a> => io::DirOut, |r| io::directory(r);
}

impl<'o> Settled<'_, 'o> {
    /// The answer block, for a kind adapter that writes its own records where the plugin's settled calls it (export's
    /// CUSTODY).
    pub(crate) fn out(&mut self) -> &mut Out<'o> {
        &mut *self.out
    }
}

impl Settled<'_, '_> {
    /// The settings in their current shape (one CONFIG record).
    pub fn config(&mut self, bag: &[u8]) -> Result<(), Full> {
        answer::config(self.out(), bag)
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

/// `Open::open`, generic: the settings read in place (sync `open`), then the host-I/O half (`opened`), in the one
/// open chain.
pub async fn open<T: Plugin>(h: &'static Host, config: ChainBytes) -> Result<T, Fail> {
    let opened = config.with(|settings| T::open(Ctx::new(h), settings))?;
    opened.opened(Ctx::new(h)).await
}

/// `Open::check_settled`.
pub fn check_settled<T: Plugin>(
    h: &'static Host,
    settings: &[u8],
    out: &mut Out<'_>,
) -> Result<(), Full> {
    T::check_settled(Ctx::new(h), settings, &mut Settled { out })
}

/// `Open::settled`.
pub fn settled<T: Plugin>(p: &T, out: &mut Out<'_>) -> Result<(), Full> {
    p.settled(&mut Settled { out })
}

/// The common head of a kind's describe: the schema, then the plugin's own items.
pub fn describe_head<T: Plugin>(d: &mut Describe<'_>) {
    d.schema(T::SCHEMA);
    T::describe(d);
}

/// The one macro a typed plugin names: `typed_plugin!(Secret, MyType, former_names: "...")`. It takes the same
/// arms as `plugin!` and builds the same header, so the image a typed plugin exports is the image a hand-written
/// one would. A kind arm passes its open and describe functions to `@open`, then its own adapter macro.
#[macro_export]
macro_rules! typed_plugin {
    (Plane, $T:ty $(, $($arm:tt)*)?) => {
        $crate::typed_plugin! { @open $T
            [$crate::typed::adapter::open::<$T>]
            [$crate::typed::plane_adapter::describe::<$T>] }
        $crate::__typed_plane! { $T }
        $crate::plugin! { Plane, $T $(, $($arm)*)? }
    };
    (Secret, $T:ty $(, $($arm:tt)*)?) => {
        $crate::typed_plugin! { @open $T
            [$crate::typed::adapter::open::<$T>]
            [$crate::typed::secret_adapter::describe::<$T>] }
        $crate::__typed_secret! { $T }
        $crate::plugin! { Secret, $T $(, $($arm)*)? }
    };
    (Auth, $T:ty $(, $($arm:tt)*)?) => {
        $crate::typed_plugin! { @open $T
            [$crate::typed::adapter::open::<$T>]
            [$crate::typed::auth_adapter::describe::<$T>]
            [$crate::typed::auth_adapter::settled] }
        $crate::__typed_auth! { $T }
        $crate::plugin! { Auth, $T $(, $($arm)*)? }
    };
    (Hook, $T:ty $(, $($arm:tt)*)?) => {
        $crate::typed_plugin! { @open $T
            [$crate::typed::adapter::open::<$T>]
            [$crate::typed::hook_adapter::describe::<$T>] }
        $crate::__typed_hook! { $T }
        $crate::plugin! { Hook, $T $(, $($arm)*)? }
    };
    (Export, $T:ty $(, $($arm:tt)*)?) => {
        $crate::typed_plugin! { @open $T
            [$crate::typed::adapter::open::<$T>]
            [$crate::typed::export_adapter::describe::<$T>] }
        $crate::__typed_export! { $T }
        $crate::plugin! { Export, $T $(, $($arm)*)? }
    };
    (Store, $T:ty $(, $($arm:tt)*)?) => {
        $crate::typed_plugin! { @open $T
            [$crate::typed::adapter::open::<$T>]
            [$crate::typed::store_adapter::describe::<$T>] }
        $crate::__typed_store! { $T }
        $crate::plugin! { Store, $T $(, $($arm)*)? }
    };
    (Transport, $T:ty $(, $($arm:tt)*)?) => {
        $crate::typed_plugin! { @open $T
            [$crate::typed::adapter::open::<$T>]
            [$crate::typed::transport_adapter::describe::<$T>] }
        $crate::__typed_transport! { $T }
        $crate::plugin! { Transport, $T $(, $($arm)*)? }
    };
    (@open $T:ty [$($open:tt)*] [$($describe:tt)*]) => {
        $crate::typed_plugin! { @open $T [$($open)*] [$($describe)*] [$crate::typed::adapter::settled] }
    };
    (@open $T:ty [$($open:tt)*] [$($describe:tt)*] [$($settled:tt)*]) => {
        impl $crate::__wire::plugin::Open for $T {
            fn open(
                h: &'static $crate::__wire::host::Host,
                config: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<Output = ::core::result::Result<Self, $crate::__wire::fail::Fail>> + Send {
                $($open)*(h, config)
            }
            fn settled(
                &self,
                w: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::records::Full> {
                $($settled)*(self, w)
            }
            fn check(
                h: &'static $crate::__wire::host::Host,
                config: &[u8],
                ends: &mut $crate::__wire::plugin::Endpoints<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                <$T as $crate::typed::Plugin>::check($crate::typed::Ctx::new(h), config, ends)
            }
            fn check_settled(
                h: &'static $crate::__wire::host::Host,
                config: &[u8],
                w: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::records::Full> {
                $crate::typed::adapter::check_settled::<$T>(h, config, w)
            }
            fn narrate(
                h: &$crate::__wire::host::Host,
                config: &[u8],
                lanes: $crate::__wire::plugin::Lanes<'_>,
                lines: &mut $crate::__wire::plugin::BootLines<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::records::Full> {
                <$T as $crate::typed::Plugin>::narrate($crate::typed::Ctx::new(h), config, lanes, lines)
            }
            fn describe(d: &mut $crate::__wire::plugin::Describe<'_>) {
                $($describe)*(d);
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

/// The metric kinds `Describe::metric` takes (re-exported as `typed::metric_kind`).
pub mod metric_kind {
    pub use crate::records::metric::{
        MX_COUNTER as COUNTER, MX_GAUGE as GAUGE, MX_SUMMARY as SUMMARY,
    };
}

/// The TLS modes `Endpoints::open` takes for a dial (re-exported as `typed::tls_mode`).
pub mod tls_mode {
    pub use crate::need::need_flag::{
        TLS_INBAND as INBAND, TLS_MUTUAL as MUTUAL, TLS_NONE as NONE, TLS_REQUIRED as REQUIRED,
    };
}
