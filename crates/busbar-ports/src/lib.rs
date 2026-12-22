// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side plugin port vocabulary and wire codecs.
//!
//! Async port methods box once per call; sync methods never box. Header slices cross as
//! `&[abi::Pair<'_>]` built once per request and shared across auth, plane, and hooks.
//!
//! # Who can mint
//!
#![doc = include_str!("cannot_mint.md")]
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub mod auth;
pub mod export;
pub mod hook;
pub mod ledger;
pub mod metric;
pub mod network;
pub mod plane;
pub mod secret;
pub mod store;
pub mod transport;

use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::caller::CallStack;
use busbar_plugin_sdk::records::Records;

/// Per-call context passed across host ports (`mono_ns == 0` means no clock reading taken).
#[derive(Clone, Copy, Debug)]
pub struct CallCx {
    pub deadline: std::time::Instant,
    pub request_id: u64,
    pub stack: CallStack,
    pub mono_ns: u64,
    pub ledger: ledger::LedgerKey,
}

/// Port call error; `text` is scrubbed operator/audit text only and `error` is display-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortError {
    Refused {
        code: u32,
        text: Box<str>,
        error: Option<PluginCode>,
    },
    Failed {
        code: u32,
        text: Box<str>,
        retry_after_s: Option<u64>,
        backend_status: Option<u64>,
        error: Option<PluginCode>,
    },
    Call(CallError),
}

#[derive(Clone, Debug, PartialEq)]
pub enum FactVal {
    U(u64),
    Text(Box<str>),
}

pub type Facts = Vec<(u32, FactVal)>;

pub use busbar_plugin_sdk::host_side::codec::plane::out::FactRef;

/// Optional settled config and `CORE_CFG` records borrowed from an `open` answer buffer.
pub struct SettledOut<'o> {
    pub config: &'o [u8],
    pub core_cfg: Records<'o>,
}

pub mod binder;
pub mod codec;

/// Resolved plugin diagnostic code (`BUSBAR-{plugin}-{number:04}`), `Copy` to avoid refcount traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginCode {
    pub plugin: &'static str,
    pub number: u16,
}

impl core::fmt::Display for PluginCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BUSBAR-{}-{:04}", self.plugin, self.number)
    }
}

/// Live `Send + !Sync` session of kind `K`; dropping cancels the session token.
// Field order is drop order: `session` cancels while `inst` still holds the slot lease.
pub struct KindSession<K: busbar_plugin_sdk::host_side::boundary::Kind> {
    pub session: busbar_plugin_sdk::host_side::boundary::Session<K>,
    pub inst: std::sync::Arc<busbar_plugin_sdk::host_side::driver::Instance>,
}

impl<K: busbar_plugin_sdk::host_side::boundary::Kind> KindSession<K> {
    pub fn instance(&self) -> &std::sync::Arc<busbar_plugin_sdk::host_side::driver::Instance> {
        &self.inst
    }
    /// True when the plugin already retired this session inside `request` or `piece` (`FINISH_CLOSED`).
    pub fn is_retired(&self) -> bool {
        self.session.is_retired()
    }
}
