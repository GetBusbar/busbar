// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STABLE NODE IDENTITY (NODE-IDENTITY-STABLE, designer 2A 14:54): one value per node that
//! survives every restart, decided once at boot and read by every user through
//! [`LiveIdentity::identity`](super::boot_identity::LiveIdentity::identity).
//!
//! Source order: the value kept in the node's data directory (`BUSBAR_DATA_DIR`), minted from 128
//! random bits at the first boot that finds none and read back on every later one; with no data
//! directory, a fresh value per boot (the node keeps no node-local state). Never derived from a
//! secret, a hostname or a clock.
//!
//! It sits BESIDE the node's incarnation, never in its place: the incarnation is the fresh journal
//! node [`BootIdentity::take_node`](super::boot_identity::BootIdentity::take_node) allocates at
//! every boot (a restart is a fresh node), and money keys on it. The stable identity is drawn from
//! its own random fill and spelled `nid_` + hex where an incarnation is `node_` + hex, so it is
//! never derived from, or equal to, any incarnation.
//!
//! A persisted identity that does not read refuses the boot (BUSBAR-1017): minting a new one in
//! its place would start a second chain for the same node and hide where the first one ended.

/// The file the stable identity lives in, inside the node's data directory.
pub const FILE: &str = "node-identity";
/// The longest stable identity a node row or claim key carries.
pub const MAX_LEN: usize = 63;

/// The node's stable identity as every reader sees it: `nid_` + 32 lowercase hex.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StableNodeId(Box<str>);

impl StableNodeId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The identity a node row carries, `None` when the bytes are not one.
    #[must_use]
    pub fn from_row(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        (!text.is_empty() && text.len() <= MAX_LEN && !text.starts_with("node_"))
            .then(|| Self(text.into()))
    }
}

impl std::fmt::Display for StableNodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Debug for StableNodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where this boot's stable identity came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StableSource {
    /// Kept in the node's data directory: the same on every boot.
    Persisted,
    /// No data directory: minted for this boot only.
    Ephemeral,
}

/// THE ONE NODE IDENTITY TYPE: what this process is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIdentity {
    /// The identity that survives restarts (the audit chain's, A2/A3).
    pub stable: StableNodeId,
    pub source: StableSource,
    /// This boot's journal node (`take_node`): fresh at every boot, the key money writes under.
    pub incarnation: u64,
}

impl NodeIdentity {
    /// The incarnation as the admin surface names it (`node_` + 16 lowercase hex).
    #[must_use]
    pub fn incarnation_id(&self) -> String {
        format!("node_{:016x}", self.incarnation)
    }
}

/// This boot's stable identity: kept in `BUSBAR_DATA_DIR` when it is set, minted for this boot
/// otherwise.
pub fn at_boot() -> Result<(StableNodeId, StableSource), String> {
    Err(NOT_KEPT.into())
}

/// A fresh identity for a node that keeps no node-local state.
pub fn ephemeral() -> Result<StableNodeId, String> {
    Err(NOT_KEPT.into())
}

/// The stable identity kept in `dir`.
pub fn keep(_dir: &std::path::Path) -> Result<StableNodeId, String> {
    Err(NOT_KEPT.into())
}

const NOT_KEPT: &str = "the stable node identity is not kept yet";

#[cfg(test)]
#[path = "tests/node_identity_tests.rs"]
mod tests;
