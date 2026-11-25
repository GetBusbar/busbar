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
