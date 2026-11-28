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
    /// The store kind (busbar-plugin-sdk `kinds/store.rs`).
    pub const STORE: &str = super::KindCode::Store.word();
    /// `abi/secret/`.
    pub const SECRET: &str = super::KindCode::Secret.word();
    /// `abi/auth/`.
    pub const AUTH: &str = super::KindCode::Auth.word();
    /// `abi/hook/`.
    pub const HOOK: &str = super::KindCode::Hook.word();
    /// `abi/export/`.
    pub const EXPORT: &str = super::KindCode::Export.word();
    /// `abi/plane/`.
    pub const PLANE: &str = super::KindCode::Plane.word();
    /// `abi/transport/`.
    pub const TRANSPORT: &str = super::KindCode::Transport.word();
}

/// The mechanism's version, stamped in every legacy door. v1.5.5 called it `TRANSPORT_VERSION`.
/// The number is [`busbar_artifact_metadata::versions::MECHANISM`]: the v1.5.5 value plus one.
pub const MECHANISM_VERSION: u32 = busbar_artifact_metadata::versions::MECHANISM.raw();

/// The seven kinds: the sdk's own `KindCode` (one alphabet), its numbers, `ALL`, `from_raw` and `word`. Read off
/// the wire with [`KindCode::from_raw`]: an unknown number is a refused load, never a guess.
pub use busbar_plugin_sdk::types::KindCode;

/// The ONE version of a kind's ABI the host accepts (no legacy loading: older and newer are refused), from the
/// shared kind version table. A core reading of the sdk's `KindCode`, so it is a trait here.
pub trait KindAbi {
    /// This kind's accepted ABI version.
    fn abi_version(self) -> u32;
}

impl KindAbi for KindCode {
    fn abi_version(self) -> u32 {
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

/// A payload format: one JSON document.
pub use busbar_artifact_metadata::BLOB_JSON;
