// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! NODE-IDENTITY-STABLE: the stable identity is kept in the data directory across boots, sits
//! beside a fresh incarnation per boot, is never re-minted over a file that does not read, and two
//! live incarnations of one identity are refused at boot by the store claim.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::*;
use crate::persistence::boot_identity::{BootIdentity, LEASE_TTL_MS};
use crate::persistence::host_records::tests::{attach, Backend};

/// A data directory of its own under the system temp dir, removed when the test ends.
struct DataDir(std::path::PathBuf);

impl DataDir {
    fn new() -> Self {
        let mut tag = [0u8; 8];
        busbar_contract::crypto::fill(&mut tag).unwrap();
        let dir = std::env::temp_dir().join(format!("busbar-node-identity-{}", hex::encode(tag)));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn file(&self) -> std::path::PathBuf {
        self.0.join(FILE)
    }
}

impl Drop for DataDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn two_boots_against_one_data_dir_keep_one_stable_id_and_take_two_incarnations() {
    let dir = DataDir::new();
    let core = Arc::new(attach(Arc::new(Backend::default())).await);

    let first_stable = keep(&dir.0).expect("the first boot mints and keeps the identity");
    let first = Arc::new(BootIdentity::new(core.clone()).unwrap());
    first.declare_stable(first_stable.clone()).unwrap();
    let first_node = first.take_node("host").await.unwrap();
    first_node.lease.as_ref().unwrap().release().await.unwrap();

    let second_stable = keep(&dir.0).expect("the second boot reads the kept identity");
    assert_eq!(
        first_stable, second_stable,
        "one data dir, one stable identity"
    );
    let second = Arc::new(BootIdentity::new(core).unwrap());
    second.declare_stable(second_stable.clone()).unwrap();
    let second_node = second.take_node("host").await.unwrap();
    assert_ne!(
        first_node.id, second_node.id,
        "every boot is a fresh incarnation"
    );

    // The roster row names the stable identity beside each incarnation.
    let rows = second.nodes().await.unwrap();
    let row = |id: u64| {
        rows.iter()
            .find(|row| row.node_id == format!("node_{id:016x}"))
            .unwrap_or_else(|| panic!("node {id:016x} is listed: {rows:?}"))
    };
    assert_eq!(
        row(first_node.id).stable_id.as_deref(),
        Some(first_stable.as_str())
    );
    assert_eq!(
        row(second_node.id).stable_id.as_deref(),
        Some(first_stable.as_str())
    );
}

#[test]
fn a_fresh_data_dir_mints_a_new_stable_id() {
    let one = DataDir::new();
    let other = DataDir::new();
    let first = keep(&one.0).expect("a fresh data dir mints");
    let second = keep(&other.0).expect("a fresh data dir mints");
    assert_ne!(first, second, "another data dir is another node");
    assert!(first.as_str().starts_with("nid_") && first.as_str().len() == 36);
    assert!(one.file().is_file(), "the identity is kept in the data dir");
    // A node with no data directory gets a new identity per boot.
    assert_ne!(ephemeral().unwrap(), ephemeral().unwrap());
}

#[test]
fn a_corrupted_or_unreadable_persisted_id_refuses_boot_and_never_mints() {
    let dir = DataDir::new();
    keep(&dir.0).expect("the first boot mints");
    let mut bytes = std::fs::read(dir.file()).unwrap();

    // One flipped bit inside the identity.
    bytes[12] ^= 0x01;
    std::fs::write(dir.file(), &bytes).unwrap();
    let refused = keep(&dir.0).expect_err("a changed identity is refused");
    assert!(refused.contains("BUSBAR-1049"), "{refused}");
    assert_eq!(
        std::fs::read(dir.file()).unwrap(),
        bytes,
        "the refused file is left as found, never replaced by a new identity"
    );

    // A truncated file.
    std::fs::write(dir.file(), &bytes[..10]).unwrap();
    let refused = keep(&dir.0).expect_err("a truncated identity is refused");
    assert!(refused.contains("BUSBAR-1049"), "{refused}");

    // An empty file.
    std::fs::write(dir.file(), b"").unwrap();
    assert!(keep(&dir.0).unwrap_err().contains("BUSBAR-1049"));

    // A path that cannot be read as a file.
    std::fs::remove_file(dir.file()).unwrap();
    std::fs::create_dir(dir.file()).unwrap();
    let refused = keep(&dir.0).expect_err("an unreadable identity is refused");
    assert!(refused.contains("BUSBAR-1049"), "{refused}");
    assert!(dir.file().is_dir(), "nothing was minted in its place");
}

#[tokio::test]
async fn the_stable_id_is_never_derived_from_or_equal_to_the_incarnation() {
    let dir = DataDir::new();
    let core = Arc::new(attach(Arc::new(Backend::default())).await);
    let stable = keep(&dir.0).unwrap();
    let owner = Arc::new(BootIdentity::new(core).unwrap());
    owner.declare_stable(stable.clone()).unwrap();
    let taken = owner.take_node("host").await.unwrap();
    let identity = NodeIdentity {
        stable: stable.clone(),
        source: StableSource::Persisted,
        incarnation: taken.id,
    };
    assert_ne!(identity.stable.as_str(), identity.incarnation_id());
    let incarnation_hex = format!("{:016x}", taken.id);
    assert!(
        !stable.as_str().contains(&incarnation_hex),
        "the stable identity carries no part of the incarnation: {stable} vs {incarnation_hex}"
    );
    // A row spelled as an incarnation is never read as a stable identity.
    assert!(StableNodeId::from_row(identity.incarnation_id().as_bytes()).is_none());
    assert_eq!(
        StableNodeId::from_row(stable.as_str().as_bytes()),
        Some(stable)
    );
}

#[tokio::test]
async fn two_live_incarnations_of_one_identity_are_refused_at_boot() {
    let dir = DataDir::new();
    let core = Arc::new(attach(Arc::new(Backend::default())).await);
    let stable = keep(&dir.0).unwrap();

    let running = Arc::new(BootIdentity::new(core.clone()).unwrap());
    running.declare_stable(stable.clone()).unwrap();
    let live = running.take_node("host").await.unwrap();

    // A copied data dir: a second process boots with the same identity while the first is live.
    let copy = Arc::new(BootIdentity::new(core.clone()).unwrap());
    copy.declare_stable(stable.clone()).unwrap();
    let refused = match copy.take_node("other-host").await {
        Ok(taken) => panic!("a second live incarnation took node {:016x}", taken.id),
        Err(refused) => refused,
    };
    assert!(refused.contains("BUSBAR-1056"), "{refused}");

    // Another identity on the same store boots beside it.
    let neighbour = Arc::new(BootIdentity::new(core.clone()).unwrap());
    neighbour.declare_stable(ephemeral().unwrap()).unwrap();
    neighbour.take_node("third-host").await.unwrap();

    // Once the first incarnation stops, the identity boots again.
    live.lease.as_ref().unwrap().release().await.unwrap();
    let next = Arc::new(BootIdentity::new(core).unwrap());
    next.declare_stable(stable).unwrap();
    let restarted = next.take_node("host").await.unwrap();
    assert_ne!(restarted.id, live.id);
}

#[tokio::test]
async fn a_crashed_incarnations_claim_lapses_with_its_lease() {
    let dir = DataDir::new();
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let stable = keep(&dir.0).unwrap();
    let crashed = Arc::new(BootIdentity::new(core.clone()).unwrap());
    crashed.declare_stable(stable.clone()).unwrap();
    let lost = crashed.take_node("host").await.unwrap();

    // No release, no renewal: the lease runs out.
    backend
        .now
        .fetch_add(LEASE_TTL_MS / 1_000 + 1, Ordering::SeqCst);
    let restarted = Arc::new(BootIdentity::new(core).unwrap());
    restarted.declare_stable(stable).unwrap();
    let taken = restarted.take_node("host").await.unwrap();
    assert_ne!(taken.id, lost.id);
}

#[tokio::test]
async fn one_boot_declares_one_stable_identity() {
    let core = Arc::new(attach(Arc::new(Backend::default())).await);
    let owner = BootIdentity::new(core).unwrap();
    let stable = ephemeral().unwrap();
    owner.declare_stable(stable.clone()).unwrap();
    owner.declare_stable(stable).unwrap();
    assert!(owner.declare_stable(ephemeral().unwrap()).is_err());
}

/// N3 (designer 2A-sec 16:20, ruling point 3: a fork is refused, not detected later): the claim is
/// held by every renewal, not only taken at boot. A stalls past its lease, a clone B claims the
/// identity on another host, and A's next renewal is refused as fenced (BUSBAR-1056) instead of
/// committing beside B: two live incarnations of one identity never both renew.
#[tokio::test]
async fn a_stalled_incarnation_whose_claim_was_taken_is_refused_at_renewal() {
    let dir = DataDir::new();
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let stable = keep(&dir.0).unwrap();
    let stalled = Arc::new(BootIdentity::new(core.clone()).unwrap());
    stalled.declare_stable(stable.clone()).unwrap();
    let a = stalled.take_node("host").await.unwrap();

    // A stalls past its lease; a clone with the same identity claims it on another host.
    backend
        .now
        .fetch_add(LEASE_TTL_MS / 1_000 + 1, Ordering::SeqCst);
    let clone = Arc::new(BootIdentity::new(core).unwrap());
    clone.declare_stable(stable).unwrap();
    let b = clone.take_node("other-host").await.unwrap();
    assert_ne!(a.id, b.id);

    let renewed = a.lease.as_ref().unwrap().refresh().await;
    assert!(
        matches!(&renewed, Err(refused) if refused.contains("BUSBAR-1056")),
        "the stalled incarnation's renewal must be refused as fenced once its claim was taken: \
         {renewed:?}"
    );
    // The clone that holds the claim keeps renewing.
    assert!(b.lease.as_ref().unwrap().refresh().await.unwrap());
}

/// The refusal `operator_id` gives `id`, or a panic naming the id it admitted.
fn refused_id(id: &str) -> String {
    match operator_id(id) {
        Ok(admitted) => panic!("`{id:?}` must be refused as a node.id, admitted as {admitted}"),
        Err(refused) => refused,
    }
}

/// node.id (designer 2A-sec 25 Nov 11:18 (a)): 1..=63 characters of `[a-z0-9-]`, alphanumeric
/// first and last; anything else is refused, coded BUSBAR-1058.
#[test]
fn an_operator_node_id_is_1_to_63_lowercase_alphanumerics_or_hyphens_with_alphanumeric_ends() {
    let longest = "a".repeat(63);
    for admitted in [
        "a",
        "7",
        "edge-1",
        "eu-west-2a",
        "a--b",
        "0-0",
        longest.as_str(),
    ] {
        let id = operator_id(admitted)
            .unwrap_or_else(|refused| panic!("`{admitted}` is a node.id: {refused}"));
        assert_eq!(id.as_str(), admitted, "the id is kept as written");
    }
    let too_long = "a".repeat(64);
    for refused in [
        "",
        too_long.as_str(),
        "Edge",
        "EDGE-1",
        "-edge",
        "edge-",
        "-",
        "edge_1",
        "edge.1",
        "edge 1",
        "edge/1",
        " edge",
        "edge\n",
        "\u{e9}dge",
        "edge\u{0}",
    ] {
        let why = refused_id(refused);
        assert!(why.contains("BUSBAR-1058"), "{refused:?}: {why}");
        assert!(why.contains("node.id"), "the refusal names the key: {why}");
    }
}

/// node.id (a): the `node_` and `nid_` prefixes are the generated spellings (an incarnation, a
/// minted stable identity) and are refused as an operator id; generated ids keep them.
#[test]
fn an_operator_node_id_may_not_take_a_generated_prefix() {
    let generated = ephemeral().unwrap();
    assert!(
        generated.as_str().starts_with("nid_"),
        "a generated identity keeps its prefix: {generated}"
    );
    for refused in [
        "node_edge",
        "nid_edge",
        "node_0000000000000001",
        "nid_",
        "node_",
        generated.as_str(),
    ] {
        let why = refused_id(refused);
        assert!(why.contains("BUSBAR-1058"), "{refused:?}: {why}");
        assert!(
            why.contains("reserved"),
            "the refusal says the prefix is reserved: {why}"
        );
    }
}

/// node.id (b): node.id is set and the data directory holds a different persisted identity: the
/// boot is refused, coded, the remedy named. The configuration never wins and the file is never
/// rewritten; with node.id unset the persisted identity is the node's.
#[test]
fn a_configured_node_id_over_a_data_dir_holding_another_identity_refuses_boot_and_never_rewrites() {
    let dir = DataDir::new();
    let minted = keep(&dir.0).expect("the first boot mints and keeps the identity");
    let kept = std::fs::read(dir.file()).unwrap();

    let configured = operator_id("edge-1").unwrap();
    let refused = keep_as(&dir.0, Some(&configured))
        .expect_err("a configured id over another persisted identity is refused");
    assert!(refused.contains("BUSBAR-1059"), "{refused}");
    assert!(
        refused.contains(minted.as_str()) && refused.contains("edge-1"),
        "the refusal names the persisted and the configured identity: {refused}"
    );
    assert!(
        refused.contains("node.id") && refused.contains("BUSBAR_DATA_DIR"),
        "the refusal names the remedy: {refused}"
    );
    assert_eq!(
        std::fs::read(dir.file()).unwrap(),
        kept,
        "the persisted identity is never rewritten"
    );

    assert_eq!(
        keep_as(&dir.0, None).unwrap(),
        minted,
        "node.id unset: the persisted identity"
    );
}

/// node.id (c): a node.id changed between boots is (b). The first boot keeps the configured id in
/// the data directory; the same id boots again; another id is refused and the file is left as
/// found; unset, the persisted (configured) id is used; a kept id that does not read is BUSBAR-1049.
#[test]
fn a_node_id_changed_between_boots_is_refused_like_a_mismatch() {
    let dir = DataDir::new();
    let first = operator_id("edge-1").unwrap();
    assert_eq!(
        keep_as(&dir.0, Some(&first)).unwrap(),
        first,
        "the first boot is the configured id"
    );
    assert!(
        dir.file().is_file(),
        "the configured id is kept in the data dir"
    );
    let kept = std::fs::read(dir.file()).unwrap();
    assert_eq!(
        keep_as(&dir.0, Some(&first)).unwrap(),
        first,
        "the same id boots again"
    );

    let changed = operator_id("edge-2").unwrap();
    let refused = keep_as(&dir.0, Some(&changed)).expect_err("a changed node.id is refused");
    assert!(refused.contains("BUSBAR-1059"), "{refused}");
    assert!(
        refused.contains("edge-1") && refused.contains("edge-2"),
        "{refused}"
    );
    assert_eq!(std::fs::read(dir.file()).unwrap(), kept, "never rewritten");

    assert_eq!(
        keep_as(&dir.0, None).unwrap(),
        first,
        "node.id unset: the persisted id"
    );
    assert_eq!(keep(&dir.0).unwrap(), first);

    let mut bytes = kept.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(dir.file(), &bytes).unwrap();
    for configured in [None, Some(&first)] {
        let refused = keep_as(&dir.0, configured).expect_err("a changed file is refused");
        assert!(refused.contains("BUSBAR-1049"), "{refused}");
    }
    assert_eq!(std::fs::read(dir.file()).unwrap(), bytes, "left as found");
}

/// Unset with a persisted id: the persisted one, boot after boot.
#[test]
fn an_unset_node_id_boots_as_the_persisted_identity() {
    let dir = DataDir::new();
    let minted = keep_as(&dir.0, None).unwrap();
    assert!(minted.as_str().starts_with("nid_"), "{minted}");
    assert_eq!(keep_as(&dir.0, None).unwrap(), minted);
    assert_eq!(keep(&dir.0).unwrap(), minted);
}

/// docs/configuration.md `node` (MAIN ruling, 9 Dec: the audit chain is per stable node.id): `node.id`
/// names this node's stable identity, kept across restarts, and the audit chain is named by it, so
/// a restart continues the chain. Two boots over one data directory with `node.id: edge-1`: both
/// keep `edge-1` (the name `auditlog::node_chain` and `events::seal` stamp), each under a fresh
/// incarnation of its own.
#[tokio::test]
async fn the_stable_node_id_survives_a_restart_and_names_the_one_audit_chain_both_boots_write() {
    const DOC: &str = include_str!("../../../../../docs/configuration.md");
    let prose = DOC.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        prose.contains(
            "The audit chain is named by the stable identity, so a restart continues it."
        ),
        "docs/configuration.md states which identity names the audit chain"
    );
    assert!(
        !prose.contains("The audit chain a boot writes is named by that boot's incarnation."),
        "docs/configuration.md no longer says each boot writes a chain of its own"
    );
    let dir = DataDir::new();
    let core = Arc::new(attach(Arc::new(Backend::default())).await);
    let configured = operator_id("edge-1").unwrap();

    let mut identities = Vec::new();
    for _ in 0..2 {
        let (stable, source) = (
            keep_as(&dir.0, Some(&configured)).unwrap(),
            StableSource::Persisted,
        );
        let boot = Arc::new(BootIdentity::new(core.clone()).unwrap());
        boot.declare_stable(stable.clone()).unwrap();
        let taken = boot.take_node("host").await.unwrap();
        taken.lease.as_ref().unwrap().release().await.unwrap();
        identities.push(NodeIdentity {
            stable,
            source,
            incarnation: taken.id,
        });
    }
    assert_eq!(identities[0].stable.as_str(), "edge-1");
    assert_eq!(
        identities[0].stable, identities[1].stable,
        "both boots name the one chain `edge-1`"
    );
    assert_ne!(
        identities[0].incarnation, identities[1].incarnation,
        "each boot runs under a fresh incarnation"
    );
}

/// The chain `admin` is the closed chain a 1.5.5 store carried (CHANGELOG 1.6.0, HA audit): a
/// node whose `node.id` were `admin` would append to it, so `admin` is no node id (BUSBAR-1058).
#[test]
fn the_closed_single_chain_name_admin_is_no_node_id() {
    let why = refused_id("admin");
    assert!(why.contains("BUSBAR-1058"), "{why}");
    assert!(
        why.contains("admin"),
        "the refusal names the reserved chain: {why}"
    );
}
