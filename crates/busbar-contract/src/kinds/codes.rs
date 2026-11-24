// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kind code and the names shared by every kind.
//!
//! These names are core's own and are defined here: they moved out of the old plugin interface
//! folder `abi/` (`abi::mechanism` and `abi::mechanism::call`). Nothing here is part of the plugin
//! interface.

pub use kind::{AUTH, EXPORT, PLANE, STORE};

/// The endpoint pair an export sink or a hook serves its routes through.
pub mod endpoint;

/// Statement extension entries.
pub use crate::extensions;

/// The seven kind WORDS: what a signed manifest's `kind` states, one per [`KindCode`]
pub mod kind {
    /// The store kind (busbar-plugin-abi `kinds/store.rs`).
    pub const STORE: &str = "store";
    /// `abi/secret/`.
    pub const SECRET: &str = "secret";
    /// `abi/auth/`.
    pub const AUTH: &str = "auth";
    /// `abi/hook/`.
    pub const HOOK: &str = "hook";
    /// `abi/export/`.
    pub const EXPORT: &str = "export";
    /// `abi/plane/`.
    pub const PLANE: &str = "plane";
    /// `abi/transport/`.
    pub const TRANSPORT: &str = "transport";
}

/// The mechanism's version, stamped in every legacy door. v1.5.5 called it `TRANSPORT_VERSION`.
/// The number is [`busbar_artifact_metadata::versions::MECHANISM`]: the v1.5.5 value plus one.
pub const MECHANISM_VERSION: u32 = busbar_artifact_metadata::versions::MECHANISM.raw();

/// The seven kinds, as the number a legacy door carries in `kind`. Read off the wire with
/// [`KindCode::from_raw`]: an unknown number is a refused load, never a guess.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KindCode {
    /// The store kind (busbar-plugin-abi `kinds/store.rs`).
    Store = 1,
    /// `abi/secret/`.
    Secret = 2,
    /// `abi/auth/`.
    Auth = 3,
    /// `abi/hook/`.
    Hook = 4,
    /// `abi/export/`.
    Export = 5,
    /// `abi/plane/`.
    Plane = 6,
    /// `abi/transport/`.
    Transport = 7,
}

impl KindCode {
    /// Every kind, in code order.
    pub const ALL: [KindCode; 7] = [
        KindCode::Store,
        KindCode::Secret,
        KindCode::Auth,
        KindCode::Hook,
        KindCode::Export,
        KindCode::Plane,
        KindCode::Transport,
    ];

    /// The kind a door's `kind` names, or `None` for a number no kind has.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<KindCode> {
        match raw {
            1 => Some(KindCode::Store),
            2 => Some(KindCode::Secret),
            3 => Some(KindCode::Auth),
            4 => Some(KindCode::Hook),
            5 => Some(KindCode::Export),
            6 => Some(KindCode::Plane),
            7 => Some(KindCode::Transport),
            _ => None,
        }
    }

    /// The word a signed manifest's `kind` states for this kind ([`kind`]).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            KindCode::Store => kind::STORE,
            KindCode::Secret => kind::SECRET,
            KindCode::Auth => kind::AUTH,
            KindCode::Hook => kind::HOOK,
            KindCode::Export => kind::EXPORT,
            KindCode::Plane => kind::PLANE,
            KindCode::Transport => kind::TRANSPORT,
        }
    }

    /// The ONE version of this kind's ABI the host accepts (no legacy loading: older and newer are
    /// refused), from the shared kind version table.
    #[must_use]
    pub const fn abi_version(self) -> u32 {
        match self {
            KindCode::Store => busbar_artifact_metadata::versions::STORE.raw(),
            KindCode::Secret => busbar_artifact_metadata::versions::SECRET.raw(),
            KindCode::Auth => busbar_artifact_metadata::versions::AUTH.raw(),
            KindCode::Hook => busbar_artifact_metadata::versions::HOOK.raw(),
            KindCode::Export => busbar_artifact_metadata::versions::EXPORT.raw(),
            KindCode::Plane => busbar_artifact_metadata::versions::PLANE.raw(),
            KindCode::Transport => busbar_artifact_metadata::versions::TRANSPORT.raw(),
        }
    }
}

/// What an op answered.
///
/// `Fault` is `0`, so an `out` nobody wrote — zeroed or left as the host's template — reads as a
/// fault, never as a safe default.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The plugin broke its contract (a caught panic, a malformed `out`). Never a safe default.
    Fault = 0,
    /// Done; `out` holds the answer.
    Ready = 1,
    /// Not ready: the plugin registered interest and will `wake` the ticket; the host re-invokes
    /// the same op with `FLAG_RESUME`.
    Pending = 2,
    /// The operation failed, as the kind defines failure. Distinct from any "no opinion" answer.
    Failed = 3,
    /// The plugin refused the operation (a gate, an undeclared need).
    Refused = 4,
}

/// A payload format: opaque octets.
pub const BLOB_OCTETS: u32 = 3;
/// A payload format: one JSON document.
pub use busbar_artifact_metadata::BLOB_JSON;
