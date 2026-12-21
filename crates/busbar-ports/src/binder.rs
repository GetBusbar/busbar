// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin configuration binder interface (re-exported by `busbar_kernel::plugin_config`).

pub use crate::network::{NetworkEndpoint, NetworkLease, NetworkPermit, ReachOrigin};
use busbar_contract::secret_ref::SecretRef;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::BoxFut;

/// Bound file-sink destination for `D_DEST_PATH`; exposed to the plugin only as `{"$dest": n}`.
pub struct DestDef {
    pub key: std::sync::Arc<str>,
    pub path: std::sync::Arc<str>,
    pub rotate_mb: u64,
    pub keep: u32,
}
/// Parsed PEM trust anchors plus their SHA-256 digest for connection-reuse keys and audit.
pub struct TrustAnchor {
    pub der: Vec<Vec<u8>>,
    pub sha256: [u8; 32],
}
#[derive(Debug)]
pub enum BindError {
    /// Missing, duplicate, or contradictory frozen network candidate (no destination echoed).
    BadNetwork,
    NotAReference {
        pointer: Box<str>,
    },
    StraySecret {
        pointer: Box<str>,
    },
    BadPem {
        pointer: Box<str>,
    },
    BadDest {
        pointer: Box<str>,
    },
    /// Secret reference failed `D_REF_SCHEMA` or resolution; `text` is core-generated only.
    BadReference {
        pointer: Box<str>,
        text: Box<str>,
    },
    TooMany,
}
/// Custody-backed resolver for `D_REF_PATH` references; registers values in the instance scrub set.
pub trait RefSource: Send + Sync + 'static {
    /// Resolves `reference` for `(instance, slot, binding)`; returns `None` on failure.
    fn resolve<'a>(
        &'a self,
        instance: u64,
        slot: u32,
        binding: u32,
        reference: &'a SecretRef,
    ) -> BoxFut<'a, Option<SecureVec>>;
}

pub trait ConfigBinder: Send + Sync + 'static {
    /// Freezes the checked same-config network candidates before live open; callable once.
    fn freeze_network(
        &self,
        _instance: u64,
        _endpoints: &[NetworkEndpoint],
    ) -> Result<(), BindError> {
        Err(BindError::BadNetwork)
    }
    /// Sets operator-granted `private_reach` origins after `freeze_network`; fails closed if unsupported.
    fn lift_network(&self, _instance: u64, origins: &[ReachOrigin]) -> Result<(), BindError> {
        if origins.is_empty() {
            Ok(())
        } else {
            Err(BindError::BadNetwork)
        }
    }
    /// Admits an exact `(instance, operation, transport)` endpoint before credentials or network I/O.
    fn admit_network(&self, _instance: u64, _endpoint: &NetworkEndpoint) -> Option<NetworkPermit> {
        None
    }
    /// Replaces declared secret/trust/dest paths with opaque handles, records `D_REF_PATH` refs,
    /// and rejects stray secret references outside declared paths (`StraySecret`).
    fn bind(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<SecureVec, BindError>;
    /// Resolves recorded `D_REF_PATH` refs through custody into `bound` before schema validation.
    fn resolve_refs<'a>(
        &'a self,
        instance: u64,
        slot: u32,
        bound: SecureVec,
        source: &'a dyn RefSource,
    ) -> BoxFut<'a, Result<SecureVec, BindError>>;
    fn unbind(&self, instance: u64);
    /// SHA-256 digests of resolved `D_REF_PATH` values in binding order for rotation comparison.
    fn committed(&self, _instance: u64) -> Option<Vec<[u8; 32]>> {
        None
    }
    /// Unstamped-boot binding: like `bind`, also replacing secret references at undeclared 1.x
    /// positions with handles while leaving plain 1.x strings at secret paths for migration.
    fn bind_any(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<SecureVec, BindError>;
    /// Rewrites opaque handles and resolved `D_REF_PATH` values back to operator reference text;
    /// fails closed with `NotAReference` on invented handles or leaked resolved values.
    fn unbind_refs(&self, instance: u64, bound: &[u8]) -> Result<SecureVec, BindError>;
    fn secret(&self, instance: u64, handle: u32) -> Option<busbar_contract::secret_ref::SecretRef>;
    fn trust(&self, instance: u64, handle: u32) -> Option<std::sync::Arc<TrustAnchor>>;
    fn dest(&self, instance: u64, handle: u32) -> Option<std::sync::Arc<DestDef>>;
}
