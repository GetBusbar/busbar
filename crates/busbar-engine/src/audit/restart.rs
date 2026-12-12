// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Restart sealing (rc1's SEALING-FIX §3.6: `restart.rs`, `restart_seal.rs`, `predecessor.rs`, `predecessor_seal.rs`,
//! `boot_identity.rs` and `node_identity.rs`).
//!
//! Every process is a fresh node, so a crashed process's unstamped tail lies in a journal no later process writes.
//! At its bind a process registers its node on this host (rc1's `busbar.node.v1` rows in the `busbar.boot` host
//! records), with its writer's lease and the claim of its stable node identity; a claim a live incarnation holds
//! refuses the boot. The notary then seals each predecessor: every node registered on this host that is dead (its
//! lease expired, or it stopped) and has no seal row is fenced (the fence mark commits against the lease it read),
//! its journal is walked back to its last valid stamp ([`walk`]), and one outcome is written once, by a
//! compare-and-set that needs the seal row absent: clean (nothing to seal), an `after_restart` page over a crash
//! leftover of this host, or a break notice, both signed by the deployment (Bootstrap) key. A node of another host,
//! a live sibling, or anything on a host with no name is never sealed.

use std::sync::{Arc, Mutex};

use busbar_crypto::{LocalSigner, PublicKey, SigAlg, Signer};
use busbar_plugin_sdk::secure::SecureVec;

use super::body::{BreakBody, Reader, StampBody, CERT_TAG, LINK_TAG};
use super::{absent, exact, lock, put};
use crate::journal::{Class, Frame, Journal};
use crate::store::{CoreStore, Outcome, Scope};

const INSTANCE: &str = "busbar.boot";
const SCHEMA: &str = "busbar.node.v1";
/// A writer's lease lasts this long past its last renewal.
pub(super) const LEASE_TTL_MS: u64 = 9_000;
/// The shortest tail span the walk accepts, and how many pages one may span (`SPAN = max(100 × every, 1 s)`).
const MIN_SPAN_MS: u64 = 1_000;
const SPAN_PAGES: u64 = 100;
const ED25519: &str = "ed25519";
/// The stable identity's file in the node's data directory (`BUSBAR_DATA_DIR`), and its magic.
const IDENTITY_FILE: &str = "node-identity";
const IDENTITY_MAGIC: &[u8; 8] = b"BBNID001";
const ASSIGNMENT_MAGIC: &[u8; 8] = b"BBNODE01";
const FENCE_MAGIC: &[u8; 8] = b"BBFENCE1";
const SEAL_MAGIC: &[u8; 8] = b"BBSEAL01";

/// A node's assignment (rc1's `Assignment`, `BBNODE01 ‖ id ‖ writer epoch ‖ writer`, BE): which writer runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Assignment {
    pub(super) id: u64,
    pub(super) epoch: u64,
    pub(super) writer: [u8; 16],
}

impl Assignment {
    pub(super) fn bytes(self) -> Vec<u8> {
        [
            ASSIGNMENT_MAGIC.as_slice(),
            &self.id.to_be_bytes(),
            &self.epoch.to_be_bytes(),
            &self.writer,
        ]
        .concat()
    }

    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let value = Self {
            id: be8(bytes, 8)?,
            epoch: be8(bytes, 16)?,
            writer: bytes.get(24..40)?.try_into().ok()?,
        };
        let sane = bytes.len() == 40 && bytes.get(..8) == Some(ASSIGNMENT_MAGIC.as_slice());
        (sane && value.id != 0 && value.epoch != 0 && value.writer != [0; 16]).then_some(value)
    }
}

fn be8(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// A lease row (rc1's `LeaseRow`, `holder ‖ expires_ms` BE): who holds it, until when.
pub(super) fn lease(holder: [u8; 16], expires_ms: u64) -> Vec<u8> {
    [holder.as_slice(), &expires_ms.to_be_bytes()].concat()
}

pub(super) fn lease_expiry(bytes: &[u8]) -> Option<u64> {
    (bytes.len() == 24).then(|| be8(bytes, 16)).flatten()
}

/// A fence mark (rc1's `FenceMark`, `BBFENCE1 ‖ lease expiry ‖ sealed nodes ascending`, BE): the fenced writer's
/// last lease expiry and its nodes sealed since.
pub(super) fn fence_mark(lease_expires_ms: u64, sealed: &[u64]) -> Vec<u8> {
    let mut out = [FENCE_MAGIC.as_slice(), &lease_expires_ms.to_be_bytes()].concat();
    for id in sealed {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out
}

pub(super) fn parse_fence(bytes: &[u8]) -> Option<(u64, Vec<u64>)> {
    let rest = bytes.get(16..).filter(|rest| rest.len() % 8 == 0)?;
    let sealed: Vec<u64> = rest
        .chunks(8)
        .filter_map(|id| Some(u64::from_be_bytes(id.try_into().ok()?)))
        .collect();
    let sane = bytes.get(..8) == Some(FENCE_MAGIC.as_slice())
        && sealed.windows(2).all(|w| w.first() < w.last());
    sane.then_some((be8(bytes, 8)?, sealed))
}

/// A node's one seal row (rc1's `SealRow`): `BBSEAL01 ‖ sealer (BE) ‖ 0 ‖ through (BE)` when clean, `‖ 1 ‖` the
/// signed `audit.stamp.v1` body, or `‖ 2 ‖` the signed `audit.break.v1` body.
pub(super) fn seal_row(sealer: u64, tag: u8, rest: &[u8]) -> Vec<u8> {
    [SEAL_MAGIC.as_slice(), &sealer.to_be_bytes(), &[tag], rest].concat()
}

/// The stable identity kept in a data directory's file (rc1's `node_identity`): `BBNID001 ‖ 16 random bytes ‖` the
/// first 8 bytes of SHA-256 over both; read as `nid_` + hex. `None`: the bytes are not one.
pub(super) fn parse_identity(bytes: &[u8]) -> Option<String> {
    let id: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
    let check = busbar_crypto::sha256(bytes.get(..24)?);
    let sane = bytes.len() == 32 && bytes.get(..8) == Some(IDENTITY_MAGIC.as_slice());
    (sane && id != [0; 16] && bytes.get(24..) == check.get(..8))
        .then(|| format!("nid_{}", super::body::hex(&id)))
}

pub(super) fn identity_bytes(id: [u8; 16]) -> Vec<u8> {
    let body = [IDENTITY_MAGIC.as_slice(), &id].concat();
    let check = busbar_crypto::sha256(&body);
    [body.as_slice(), check.get(..8).unwrap_or_default()].concat()
}

/// A named identity's file (rc1's `named_bytes`): the magic, the id's length and text, then its check.
const NAMED_MAGIC: &[u8; 8] = b"BBNID002";

/// The operator's `node.id` as its kept file holds it.
fn named_bytes(id: &str) -> Vec<u8> {
    let length = u8::try_from(id.len()).unwrap_or(u8::MAX);
    let body = [NAMED_MAGIC.as_slice(), &[length], id.as_bytes()].concat();
    let check = busbar_crypto::sha256(&body);
    [body.as_slice(), check.get(..8).unwrap_or_default()].concat()
}

/// A kept identity: a minted one (`nid_<32 hex>`) or a named one (the operator's `node.id`, judged again).
fn parse_kept(bytes: &[u8]) -> Option<String> {
    if bytes.get(..8) != Some(NAMED_MAGIC.as_slice()) {
        return parse_identity(bytes);
    }
    let length = usize::from(*bytes.get(8)?);
    let text = bytes.get(9..9 + length)?;
    let check = busbar_crypto::sha256(bytes.get(..9 + length)?);
    let id = std::str::from_utf8(text).ok()?;
    (bytes.len() == 9 + length + 8
        && bytes.get(9 + length..) == check.get(..8)
        && busbar_config::node::check_id(id).is_ok())
    .then(|| id.to_owned())
}

/// rc1's refusal of a kept identity that does not read (BUSBAR-1049).
fn unreadable(path: &std::path::Path, why: &str) -> String {
    busbar_errors::Refusal::new(
        1049,
        format!(
            "the node identity {} {why}; boot refuses to start rather than mint a second identity for this node",
            path.display()
        ),
    )
    .to_string()
}

/// This node's stable identity, decided as rc1's `at_boot_as`: with a data directory (`BUSBAR_DATA_DIR`), the one kept
/// there (written at the first boot: the operator's `node.id`, else a minted one), and a configured `node.id` other
/// than the kept one refuses the boot (BUSBAR-1059); without one, the configured `node.id`, else one minted for this
/// boot. A kept file that does not read refuses the boot, never replaced.
fn stable_identity(configured: Option<&str>) -> Result<String, String> {
    let minted =
        || busbar_crypto::random::<16>().map_err(|_| "no entropy for the node identity".to_owned());
    let Some(dir) = std::env::var_os("BUSBAR_DATA_DIR").filter(|dir| !dir.is_empty()) else {
        return match configured {
            Some(id) => Ok(id.to_owned()),
            None => minted().map(|id| format!("nid_{}", super::body::hex(&id))),
        };
    };
    let path = std::path::Path::new(&dir).join(IDENTITY_FILE);
    let kept = match std::fs::read(&path) {
        Ok(bytes) => parse_kept(&bytes).ok_or_else(|| unreadable(&path, "does not read"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let bytes = match configured {
                Some(id) => named_bytes(id),
                None => identity_bytes(minted()?),
            };
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .and_then(|mut file| {
                    std::io::Write::write_all(&mut file, &bytes)?;
                    file.sync_all()
                });
            match written {
                Ok(()) => parse_kept(&bytes),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::fs::read(&path)
                    .ok()
                    .and_then(|bytes| parse_kept(&bytes)),
                Err(e) => return Err(unreadable(&path, &format!("could not be written: {e}"))),
            }
            .ok_or_else(|| unreadable(&path, "vanished while it was written"))?
        }
        Err(e) => return Err(unreadable(&path, &format!("could not be read: {e}"))),
    };
    match configured {
        Some(id) if id != kept => Err(busbar_errors::Refusal::new(
            1059,
            format!(
                "node.id is `{id}` but the node identity {} kept in this node's data directory is `{kept}`; boot \
                 refuses to start rather than run this node under another identity or rewrite the kept one. Remove \
                 node.id (or set it to `{kept}`) to boot as this node, or point BUSBAR_DATA_DIR at the data directory \
                 of node `{id}`",
                path.display()
            ),
        )
        .to_string()),
        _ => Ok(kept),
    }
}

/// A row as read, copied out of its custody (node rows hold no secret).
fn plain(row: Option<&Option<SecureVec>>) -> Option<Vec<u8>> {
    row.and_then(Option::as_ref)
        .map(|row| row.as_slice().to_vec())
}

fn store_error(e: crate::store::StoreError) -> String {
    format!("the node registry: the store answered {e:?}")
}

fn key(prefix: &str, rest: &[u8]) -> Vec<u8> {
    [prefix.as_bytes(), rest].concat()
}

fn writer_key(epoch: u64, writer: [u8; 16]) -> Vec<u8> {
    key(
        "writer:",
        &[epoch.to_be_bytes().as_slice(), &writer].concat(),
    )
}

/// This process's registration: its node, its writer's lease row as last written, and the lease's holder.
#[derive(Debug)]
pub(super) struct Registry {
    store: Arc<CoreStore>,
    scope: Scope,
    node: u64,
    host: String,
    holder: [u8; 16],
    lease_key: Vec<u8>,
    lease: Mutex<Vec<u8>>,
}

impl Registry {
    /// Registers node `node` on `host` (rc1's `take_node`): its reservation, birth, host row, writer lease, and the
    /// claim of this node's stable identity, in one commit. A claim held by an incarnation that can still write
    /// refuses the boot (NODE_IDENTITY_FORKED).
    pub(super) async fn register(
        store: &Arc<CoreStore>,
        node: u64,
        host: &str,
        configured: Option<&str>,
    ) -> Result<Self, String> {
        let scope = Scope::host_private(INSTANCE).map_err(store_error)?;
        let stable = stable_identity(configured)?;
        let holder = busbar_crypto::random::<16>()
            .map_err(|_| "no entropy for the node lease".to_owned())?;
        let (epoch, writer) = store.writer();
        let now = store.now().await.map_err(store_error)?.saturating_mul(1000);
        let assignment = Assignment {
            id: node,
            epoch,
            writer,
        }
        .bytes();
        let (lease_key, claim_key) = (writer_key(epoch, writer), key("claim:", stable.as_bytes()));
        let read = store
            .read(&[
                (&scope, SCHEMA, lease_key.as_slice()),
                (&scope, SCHEMA, claim_key.as_slice()),
            ])
            .await
            .map_err(store_error)?;
        let (held_lease, held_claim) = (plain(read.first()), plain(read.get(1)));
        if let Some(holder) = held_claim.as_deref().and_then(Assignment::parse) {
            if live(store, &scope, holder, now).await? {
                return Err(format!(
                    "NODE_IDENTITY_FORKED: node identity {stable} is held by live incarnation node_{:016x}; a \
                     copied data directory starts a second node with the same identity: give this node its own \
                     data directory",
                    holder.id
                ));
            }
        }
        let lease = lease(holder, now.saturating_add(LEASE_TTL_MS));
        let id = node.to_be_bytes();
        let rows = [
            (key("id:", &id), assignment.clone(), Some(None)),
            (key("born:", &id), now.to_be_bytes().to_vec(), None),
            (
                key("host:", format!("{host}\0{node:016x}").as_bytes()),
                assignment.clone(),
                Some(None),
            ),
            (key("stable:", &id), stable.clone().into_bytes(), Some(None)),
            (
                lease_key.clone(),
                lease.clone(),
                Some(held_lease.as_deref()),
            ),
            (claim_key, assignment, Some(held_claim.as_deref())),
        ];
        let mut ops = Vec::with_capacity(rows.len() * 2);
        for (key, value, expected) in &rows {
            match expected {
                Some(None) => ops.push(absent(&scope, SCHEMA, key)),
                Some(Some(held)) => ops.push(exact(&scope, SCHEMA, key, held)),
                None => {}
            }
            ops.push(put(&scope, SCHEMA, key, value));
        }
        match store.commit(&ops).await.map_err(store_error)? {
            Outcome::Applied => Ok(Self {
                store: Arc::clone(store),
                scope,
                node,
                host: host.to_owned(),
                holder,
                lease_key,
                lease: Mutex::new(lease),
            }),
            Outcome::Conflict => {
                Err("the node registry moved under this node's registration".to_owned())
            }
        }
    }

    /// Renews this writer's lease (rc1's lease renewal), against the row it last wrote.
    pub(super) async fn renew(&self) -> Result<(), String> {
        let now = self
            .store
            .now()
            .await
            .map_err(store_error)?
            .saturating_mul(1000);
        let held = lock(&self.lease).clone();
        let next = lease(self.holder, now.saturating_add(LEASE_TTL_MS));
        let ops = [
            exact(&self.scope, SCHEMA, &self.lease_key, &held),
            put(&self.scope, SCHEMA, &self.lease_key, &next),
        ];
        match self.store.commit(&ops).await.map_err(store_error)? {
            Outcome::Applied => {
                *lock(&self.lease) = next;
                Ok(())
            }
            Outcome::Conflict => Err("this node's writer lease was taken over".to_owned()),
        }
    }

    /// A clean stop: the node's `stop:` row, written once.
    pub(super) async fn stop(&self) -> Result<(), String> {
        let now = self
            .store
            .now()
            .await
            .map_err(store_error)?
            .saturating_mul(1000)
            .to_be_bytes();
        let key = key("stop:", &self.node.to_be_bytes());
        let ops = [
            absent(&self.scope, SCHEMA, &key),
            put(&self.scope, SCHEMA, &key, &now),
        ];
        self.store.commit(&ops).await.map(drop).map_err(store_error)
    }

    /// THE PREDECESSOR SEALER (rc1 §3.6.2): seals every dead node registered on this host that has no seal row yet,
    /// signing with `deployment`. Answers what it could not seal; a node it cannot seal now is left for a later
    /// process.
    pub(super) async fn seal_predecessors(&self, deployment: &LocalSigner) -> Vec<String> {
        let mut findings = Vec::new();
        if self.host.is_empty() {
            return findings;
        }
        let nodes = match self.host_nodes().await {
            Ok(nodes) => nodes,
            Err(why) => return vec![why],
        };
        for assignment in nodes {
            if let Err(why) = self.seal_one(assignment, deployment).await {
                findings.push(format!(
                    "audit predecessor node_{:016x}: {why}",
                    assignment.id
                ));
            }
        }
        findings
    }

    /// Every node registered on this host but this one whose assignment matches its reservation.
    async fn host_nodes(&self) -> Result<Vec<Assignment>, String> {
        let prefix = key("host:", format!("{}\0", self.host).as_bytes());
        let (mut rows, mut after) = (Vec::new(), None::<Vec<u8>>);
        loop {
            let page = self
                .store
                .scan(&self.scope, SCHEMA, &prefix, after.as_deref())
                .await
                .map_err(store_error)?;
            rows.extend(
                page.rows
                    .into_iter()
                    .map(|(_, value)| value.as_slice().to_vec()),
            );
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        let primary = key("host:", self.host.as_bytes());
        let primary = self
            .store
            .get(&self.scope, SCHEMA, &primary)
            .await
            .map_err(store_error)?;
        rows.extend(plain(Some(&primary)));
        let mut out: Vec<Assignment> = Vec::new();
        for row in rows {
            let Some(assignment) = Assignment::parse(&row).filter(|a| a.id != self.node) else {
                continue;
            };
            let reserved = self
                .store
                .get(
                    &self.scope,
                    SCHEMA,
                    &key("id:", &assignment.id.to_be_bytes()),
                )
                .await
                .map_err(store_error)?;
            let genuine =
                plain(Some(&reserved)).is_some_and(|reserved| reserved == assignment.bytes());
            if genuine && !out.iter().any(|a| a.id == assignment.id) {
                out.push(assignment);
            }
        }
        Ok(out)
    }

    /// Fences and seals one predecessor (rc1's steps 1 to 4).
    async fn seal_one(&self, node: Assignment, deployment: &LocalSigner) -> Result<(), String> {
        let id = node.id.to_be_bytes();
        let (sealed_key, fence_key) = (
            key("sealed:", &id),
            key(
                "fenced:",
                &[node.epoch.to_be_bytes().as_slice(), &node.writer].concat(),
            ),
        );
        let lease_key = writer_key(node.epoch, node.writer);
        let read = self
            .store
            .read(&[
                (&self.scope, SCHEMA, sealed_key.as_slice()),
                (&self.scope, SCHEMA, fence_key.as_slice()),
                (&self.scope, SCHEMA, lease_key.as_slice()),
                (&self.scope, SCHEMA, key("stop:", &id).as_slice()),
            ])
            .await
            .map_err(store_error)?;
        let [sealed, mark, held_lease, stopped] = [0, 1, 2, 3].map(|at| plain(read.get(at)));
        if sealed.is_some() {
            return Ok(());
        }
        let now = self
            .store
            .now()
            .await
            .map_err(store_error)?
            .saturating_mul(1000);
        let expires = held_lease.as_deref().and_then(lease_expiry);
        if stopped.is_none() && expires.is_some_and(|expires| expires > now) {
            // A running sibling.
            return Ok(());
        }
        // Step 1, the fence: the mark commits against the lease as read, so a sibling that renewed refuses it.
        let mark = match mark {
            Some(mark) => mark,
            None => {
                let fresh = fence_mark(expires.unwrap_or(0), &[]);
                let mut ops = vec![absent(&self.scope, SCHEMA, &fence_key)];
                ops.push(match held_lease.as_deref() {
                    Some(held) => exact(&self.scope, SCHEMA, &lease_key, held),
                    None => absent(&self.scope, SCHEMA, &lease_key),
                });
                ops.push(put(&self.scope, SCHEMA, &fence_key, &fresh));
                if self.store.commit(&ops).await.map_err(store_error)? == Outcome::Conflict {
                    return Err("its writer renewed its lease; it is a running sibling".to_owned());
                }
                fresh
            }
        };
        let (expiry, mut listed) = parse_fence(&mark).ok_or("its fence mark does not read")?;
        // Steps 2 and 3, the walk and the one outcome.
        let journal = Journal::open(Arc::clone(&self.store), node.id).await?;
        let frames = journal.frames().await?;
        let key_cx = deployment.public_key();
        let outcome = walk(&frames, node.id, &self.host, key_cx);
        let now_ms = super::now_ms();
        let row = match outcome {
            Walked::Nothing { through } => seal_row(self.node, 0, &through.to_be_bytes()),
            Walked::Clean(tail) => {
                let mut page = StampBody {
                    node: node.id,
                    from: tail.from,
                    to: tail.to,
                    fingerprint: tail.fingerprint,
                    kind: "after_restart".to_owned(),
                    sealer: self.node,
                    host: self.host.clone(),
                    every: tail.every,
                    stamped_ms: now_ms,
                    down_from_ms: tail.down_from_ms.min(now_ms),
                    down_to_ms: now_ms,
                    crypto: busbar_crypto::BACKEND.to_owned(),
                    sig_alg: ED25519.to_owned(),
                    key_id: key_cx.key_id.to_string(),
                    key_cert: 0,
                    signature: Vec::new(),
                };
                deployment.sign(&page.preimage(), &mut page.signature).map_err(|e| format!("the restart page was not signed: {e}"))?;
                seal_row(self.node, 1, &page.encode())
            }
            Walked::Break(at) => {
                let mut notice = BreakBody {
                    node: node.id,
                    sealer: self.node,
                    last_good: at.last_good,
                    unsealed_from: at.last_good.saturating_add(1),
                    unsealed_to: at.unsealed_to,
                    journal_from: at.journal_from,
                    journal_to: at.journal_to,
                    reason: at.reason,
                    detected_ms: now_ms,
                    host: self.host.clone(),
                    crypto: busbar_crypto::BACKEND.to_owned(),
                    sig_alg: ED25519.to_owned(),
                    key_id: key_cx.key_id.to_string(),
                    signature: Vec::new(),
                };
                deployment.sign(&notice.preimage(), &mut notice.signature).map_err(|e| format!("the break notice was not signed: {e}"))?;
                crate::pipeline::warn(&format!(
                    "audit chain of node_{:016x} broken after line {} (reason {}): lines {}-{} are not sealed",
                    node.id, at.last_good, at.reason, notice.unsealed_from, at.unsealed_to
                ));
                seal_row(self.node, 2, &notice.encode())
            }
            Walked::Foreign(host) => return Err(format!("its last stamp names host {host:?}, not this host")),
            Walked::Unsupported => {
                return Err("AUDIT_RECIPE_UNSUPPORTED: its chain uses a recipe or algorithm this build cannot compute".to_owned())
            }
        };
        // Step 4, write once: the seal row absent, the mark exactly as read, which gains this node.
        if let Err(at) = listed.binary_search(&node.id) {
            listed.insert(at, node.id);
        }
        let next = fence_mark(expiry, &listed);
        let ops = [
            absent(&self.scope, SCHEMA, &sealed_key),
            exact(&self.scope, SCHEMA, &fence_key, &mark),
            put(&self.scope, SCHEMA, &sealed_key, &row),
            put(&self.scope, SCHEMA, &fence_key, &next),
        ];
        match self.store.commit(&ops).await.map_err(store_error)? {
            Outcome::Applied => Ok(()),
            Outcome::Conflict => {
                Err("another process sealed it or moved its fence mark first".to_owned())
            }
        }
    }
}

/// Whether the incarnation `holder` can still write: no clean stop, and its writer lease unexpired at `now`.
async fn live(
    store: &CoreStore,
    scope: &Scope,
    holder: Assignment,
    now: u64,
) -> Result<bool, String> {
    let read = store
        .read(&[
            (
                scope,
                SCHEMA,
                key("stop:", &holder.id.to_be_bytes()).as_slice(),
            ),
            (
                scope,
                SCHEMA,
                writer_key(holder.epoch, holder.writer).as_slice(),
            ),
        ])
        .await
        .map_err(store_error)?;
    let stopped = plain(read.first()).is_some();
    let expires = plain(read.get(1)).as_deref().and_then(lease_expiry);
    Ok(!stopped && expires.is_some_and(|expires| expires > now))
}

/// Where a chain stops being vouched for (rc1's `BreakAt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BreakAt {
    pub(super) last_good: u64,
    pub(super) unsealed_to: u64,
    pub(super) journal_from: u64,
    pub(super) journal_to: u64,
    pub(super) reason: &'static str,
}

/// A crash leftover the walk found (rc1's `WalkOutcome::Clean`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CleanTail {
    pub(super) from: u64,
    pub(super) to: u64,
    pub(super) fingerprint: [u8; 32],
    pub(super) every: u64,
    pub(super) down_from_ms: u64,
}

/// What the walk found (rc1's `WalkOutcome`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Walked {
    /// Every line is vouched for: nothing to sign (T, 0 for none).
    Nothing { through: u64 },
    /// A crash leftover of this host after a live or after-restart page: sign one `after_restart` page.
    Clean(CleanTail),
    /// The anchor is a page of another host: nothing is written.
    Foreign(String),
    /// The chain is not vouched for after `last_good`.
    Break(BreakAt),
    /// A recipe or algorithm this build cannot compute: nothing is written.
    Unsupported,
}

/// One chain line of the walked journal: its journal position, chain position, links, date and node, whether it
/// recomputes, and, for a certificate line, the key it certifies and whether the deployment key signed it.
struct Line {
    at: u64,
    seq: u64,
    prev: [u8; 32],
    hash: [u8; 32],
    ms: u64,
    node: u64,
    whole: bool,
    certifies: Option<(PublicKey, bool)>,
}

enum Item {
    Line(Line),
    Stamp(u64, StampBody),
    Undecodable(u64),
}

/// A journaled line's header and the key a certificate line certifies; `Err`: a recipe this build cannot compute.
fn item(frame: &Frame, bootstrap: &PublicKey) -> Result<Option<Item>, ()> {
    let at = frame.node_seq;
    let mut r = Reader::new(&frame.body);
    let tag = r.text();
    if matches!(tag, Some("audit.v7" | "audit.billing_line.v1")) {
        return Err(());
    }
    if tag == Some(super::body::STAMP_TAG) {
        return Ok(Some(
            StampBody::decode(&frame.body)
                .map_or(Item::Undecodable(at), |stamp| Item::Stamp(at, stamp)),
        ));
    }
    if !matches!(tag, Some(LINK_TAG | CERT_TAG)) {
        return Ok(None);
    }
    let mut header = || -> Option<Line> {
        if r.text()? != super::chain::LINK_V1 {
            return None;
        }
        let (seq, prev, hash, ms) = (r.num()?, r.bytes32()?, r.bytes32()?, r.num()?);
        let node = super::heads::head_of(&frame.body)?.0;
        let whole = super::chain::recomputes(&frame.body, at);
        let mut certifies = None;
        if tag == Some(CERT_TAG) {
            let (_, key_id, _, public, signed_by, signature) = (
                r.num()?,
                r.text()?,
                r.text()?,
                r.bytes()?,
                r.text()?,
                r.bytes()?,
            );
            let preimage = super::chain::cert_preimage(node, seq, &prev, key_id, public);
            let signed = signed_by == &*bootstrap.key_id
                && busbar_crypto::verify(bootstrap, &preimage, signature).is_ok();
            certifies = Some((PublicKey::new(SigAlg::Ed25519, public), signed));
        }
        Some(Line {
            at,
            seq,
            prev,
            hash,
            ms,
            node,
            whole,
            certifies,
        })
    };
    Ok(Some(header().map_or(Item::Undecodable(at), Item::Line)))
}

/// THE RESTART WALK (rc1's §3.6.0, its reference walk with certified pages): node `node`'s journal `frames`, oldest
/// first, from its newest page stamp that verifies (under the deployment key `bootstrap`, or under a key a
/// certificate line of the deployment key certifies and no later certificate, final or after-restart page ended)
/// through its links to its tail, and whether that tail is a crash leftover of `host` no longer than a crash leaves.
pub(super) fn walk(frames: &[Frame], node: u64, host: &str, bootstrap: &PublicKey) -> Walked {
    let mut items = Vec::new();
    for frame in frames
        .iter()
        .filter(|frame| frame.class == Class::Transaction)
    {
        match item(frame, bootstrap) {
            Ok(Some(item)) => items.push(item),
            Ok(None) => {}
            Err(()) => return Walked::Unsupported,
        }
    }
    let lines: Vec<(usize, &Line)> = items
        .iter()
        .enumerate()
        .filter_map(|(i, item)| match item {
            Item::Line(line) => Some((i, line)),
            _ => None,
        })
        .collect();
    let Some(&(_, tail)) = lines.last() else {
        return Walked::Nothing { through: 0 };
    };
    // Step 1: the newest page stamp that verifies at its endpoint is the anchor.
    let (mut anchor, mut failed, mut stamped) = (None, false, false);
    for (i, item) in items.iter().enumerate().rev() {
        let Item::Stamp(at, stamp) = item else {
            continue;
        };
        stamped = true;
        if stamp.sig_alg != ED25519 {
            return Walked::Unsupported;
        }
        let end = lines
            .iter()
            .find(|(j, line)| line.seq == stamp.to && *j < i);
        let ends = end.is_some_and(|(_, line)| {
            stamp.node == node && line.node == node && line.whole && line.hash == stamp.fingerprint
        });
        if ends && genuine(&items, i, *at, stamp, node, bootstrap) {
            anchor = end.map(|&(j, line)| (j, line, stamp));
            break;
        }
        failed = true;
    }
    let (m, start, mut prev) =
        anchor.map_or((0, 0, [0; 32]), |(j, line, _)| (line.seq, j + 1, line.hash));
    let first_after = lines
        .iter()
        .find(|(j, _)| *j >= start)
        .map_or(tail, |(_, line)| *line);
    let broken = |last_good: u64, journal_from: u64, reason| {
        Walked::Break(BreakAt {
            last_good,
            unsealed_to: tail.seq.max(last_good.saturating_add(1)),
            journal_from,
            journal_to: tail.at,
            reason,
        })
    };
    if failed || (stamped && anchor.is_none()) {
        return broken(m, first_after.at, "stamp");
    }
    // Step 2: walk M+1…T in journal order; the first failing record is the break.
    let mut expected = m.saturating_add(1);
    for item in items.get(start..).unwrap_or_default() {
        let line = match item {
            Item::Line(line) => line,
            Item::Undecodable(at) => return broken(expected - 1, *at, "decode"),
            Item::Stamp(..) => continue,
        };
        let reason = if line.node != node || line.prev != prev {
            Some("link")
        } else if line.seq != expected {
            Some("sequence")
        } else if !line.whole {
            Some("digest")
        } else {
            None
        };
        if let Some(reason) = reason {
            return broken(expected - 1, line.at, reason);
        }
        (prev, expected) = (line.hash, expected + 1);
    }
    if tail.seq <= m {
        return Walked::Nothing { through: tail.seq };
    }
    // Step 3: the anchor is a genuine page of this node on this host, and the tail crash-sized.
    let Some((_, _, stamp)) = anchor else {
        return broken(m, first_after.at, "unanchored");
    };
    if stamp.host != host {
        return Walked::Foreign(stamp.host.clone());
    }
    if stamp.kind == "final" {
        return broken(m, first_after.at, "after_final");
    }
    let span = stamp.every.saturating_mul(SPAN_PAGES).max(MIN_SPAN_MS);
    if tail.ms.saturating_sub(first_after.ms) > span
        || first_after.ms.saturating_add(span) < stamp.stamped_ms
    {
        return broken(m, first_after.at, "span");
    }
    Walked::Clean(CleanTail {
        from: m + 1,
        to: tail.seq,
        fingerprint: tail.hash,
        every: stamp.every,
        down_from_ms: tail.ms,
    })
}

/// Whether the stamp at item `i` (journal position `at`) is signed as its kind requires: a `key_cert = 0` page by
/// the deployment key; a certified live or final page by the key its certificate line (at `key_cert`, before it,
/// signed by the deployment key) certifies, with no later certificate line, final or after-restart page between.
fn genuine(
    items: &[Item],
    i: usize,
    at: u64,
    stamp: &StampBody,
    node: u64,
    bootstrap: &PublicKey,
) -> bool {
    let preimage = stamp.preimage();
    if stamp.key_cert == 0 {
        return busbar_crypto::verify(bootstrap, &preimage, &stamp.signature).is_ok();
    }
    let ended = items
        .get(..i)
        .unwrap_or_default()
        .iter()
        .any(|item| match item {
            Item::Line(line) => line.certifies.is_some() && line.at > stamp.key_cert,
            Item::Stamp(other, page) => {
                *other > stamp.key_cert && matches!(page.kind.as_str(), "final" | "after_restart")
            }
            Item::Undecodable(_) => false,
        });
    let certificate = items.iter().find_map(|item| match item {
        Item::Line(line) if line.at == stamp.key_cert => Some(line),
        _ => None,
    });
    let Some(Line {
        seq,
        node: of,
        certifies: Some((key, true)),
        ..
    }) = certificate
    else {
        return false;
    };
    !ended
        && matches!(stamp.kind.as_str(), "live" | "final")
        && *of == node
        && stamp.sealer == node
        && stamp.key_cert < at
        && stamp.to >= *seq
        && stamp.from != 0
        && stamp.from <= stamp.to
        && stamp.key_id == *key.key_id
        && busbar_crypto::verify(key, &preimage, &stamp.signature).is_ok()
}

#[cfg(test)]
#[path = "restart_tests.rs"]
mod tests;
