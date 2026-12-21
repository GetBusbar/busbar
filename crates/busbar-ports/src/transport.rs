// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side transport port driven by the connector.

use crate::PortError;

/// Live transport session paired with its wire-contract validator.
pub struct TransportSession {
    pub s: crate::KindSession<busbar_plugin_sdk::host_side::boundary::kind::Transport>,
    pub wire: busbar_plugin_sdk::wire::Wire,
}

impl TransportSession {
    pub fn instance(&self) -> &std::sync::Arc<busbar_plugin_sdk::host_side::driver::Instance> {
        self.s.instance()
    }
}

/// Byte slices for `TransportPort::emit` in contract order (`end` is `Some(&[])` when `E_END` is set).
#[derive(Clone, Copy, Default)]
pub struct EmitParts<'a> {
    pub head: Option<&'a [u8]>,
    pub body: Option<&'a [u8]>,
    pub trailers: Option<&'a [u8]>,
    pub end: Option<&'a [u8]>,
    pub refuse: Option<&'a [u8]>,
}

pub use busbar_plugin_sdk::host_side::codec::transport::{
    DeclaredScheme, TransportDeclares, TransportOut,
};

/// Connection start parameters (`local_fingerprint` is populated only for `ROLE_DATAGRAM`).
pub struct ConnIn<'a> {
    pub role: u32,
    pub flags: u32,
    pub alpn: &'a str,
    pub sni: &'a str,
    pub peer: &'a str,
    pub local: &'a str,
    pub tls_peer_cert: &'a [u8],
    pub leftover: &'a [u8],
    pub head: &'a [u8],
    pub local_fingerprint: &'a str,
    pub mono_ns: u64,
}

pub trait TransportPort: Send + Sync + 'static {
    fn schemes(&self) -> &[DeclaredScheme] {
        &[]
    }
    fn upgrade_words(&self) -> &[Box<str>] {
        &[]
    }
    fn messages(&self) -> bool {
        false
    }
    fn owned_head(&self) -> &[Box<str>] {
        &[]
    }
    fn idle_notice(&self) -> bool {
        false
    }
    fn flush_notice(&self) -> bool {
        false
    }
    fn paced_notice(&self) -> bool {
        false
    }
    /// Cached `offer` ALPN list per role (`ROLE_SERVER` or `ROLE_CLIENT`); never shared across roles.
    fn alpn(&self, role: u32) -> &[Box<str>];
    /// Cached `ROLE_CLIENT` `offer` default header pairs merged before outbound auth.
    fn defaults(&self, role: u32) -> &[(Box<str>, Box<str>)];
    fn protocols(&self) -> &[Box<str>];
    /// Validated initial stream-listener configuration slots from `D_LISTENER_SLOT`; never upgrade protocols.
    fn listener_slots(&self) -> &[Box<str>];
    fn facts(&self) -> u64;
    fn begin(
        &self,
        c: &ConnIn<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError>;
    fn ingest(
        &self,
        s: &mut TransportSession,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError>;
    /// Emits transport output pieces (`E_HEAD`, `E_BODY`, `E_TRAILERS`, `E_END`, `E_RESET`,
    /// `E_REFUSE`, `E_CLOSE`, or `E_CONSUMED` with `credit`). Session task enforces `StreamFull`/`StreamWritable` rules.
    fn emit(
        &self,
        s: &mut TransportSession,
        stream: u64,
        pieces: u32,
        arg: u32,
        credit: u64,
        parts: EmitParts<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError>;
    fn timer(
        &self,
        s: &mut TransportSession,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError>;
    fn datagram(
        &self,
        s: &mut TransportSession,
        path: u32,
        secured: bool,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError>;
    fn event(
        &self,
        s: &mut TransportSession,
        ev: TransportEvent<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError>;
}

pub enum TransportEvent<'a> {
    Path {
        path: u32,
        flags: u32,
        addr: &'a str,
    },
    Keying {
        path: u32,
        profile: u32,
        material: &'a [u8],
    },
    Rendezvous(&'a str),
}
