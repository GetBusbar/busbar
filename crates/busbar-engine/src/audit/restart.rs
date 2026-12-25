// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Node registration, writer leases, and dead-predecessor journal sealing (`busbar.node.v1` in `busbar.boot`).
//!
//! Dead predecessors on this host are fenced against their observed lease, walked back to the last valid stamp,
//! and CAS-sealed once as clean, `after_restart` page, or deployment-signed break notice. Foreign hosts and live
//! siblings are never sealed.

use std::sync::{Arc, Mutex};

use busbar_crypto::{LocalSigner, PublicKey, SigAlg, Signer};
use busbar_plugin_sdk::secure::SecureVec;

use super::body::{BreakBody, Reader, StampBody, CERT_TAG, LINK_TAG};
use super::{absent, exact, lock, put};
use crate::journal::{Class, Frame, Journal};
use crate::store::{CoreStore, Outcome, Scope};

const INSTANCE: &str = "busbar.boot";
const SCHEMA: &str = "busbar.node.v1";
pub(super) const LEASE_TTL_MS: u64 = 9_000;
const MIN_SPAN_MS: u64 = 1_000;
const SPAN_PAGES: u64 = 100;
const ED25519: &str = "ed25519";
const IDENTITY_FILE: &str = "node-identity";
const IDENTITY_MAGIC: &[u8; 8] = b"BBNID001";
const ASSIGNMENT_MAGIC: &[u8; 8] = b"BBNODE01";
const FENCE_MAGIC: &[u8; 8] = b"BBFENCE1";
const SEAL_MAGIC: &[u8; 8] = b"BBSEAL01";

// `BBNODE01 ‖ id ‖ writer_epoch ‖ writer` (BE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Assignment {
    pub(super) id: u64,
    pub(super) epoch: u64,
    pub(super) writer: [u8; 16],
}

impl Assignment {
    impl_one! { pub(super) fn bytes(self) -> Vec<u8> { [ASSIGNMENT_MAGIC.as_slice(), &self.id.to_be_bytes(), &self.epoch.to_be_bytes(), &self.writer].concat() } }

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

impl_one! {
    fn be8(bytes: &[u8], at: usize) -> Option<u64> { Some(u64::from_be_bytes(bytes.get(at..at + 8)?.try_into().ok()?)) }
    // `holder ‖ expires_ms` (BE).
    pub(super) fn lease(holder: [u8; 16], expires_ms: u64) -> Vec<u8> { [holder.as_slice(), &expires_ms.to_be_bytes()].concat() }
    pub(super) fn lease_expiry(bytes: &[u8]) -> Option<u64> { (bytes.len() == 24).then(|| be8(bytes, 16)).flatten() }
    // `BBSEAL01 ‖ sealer (BE) ‖ tag (0=clean, 1=stamp, 2=break) ‖ payload`.
    pub(super) fn seal_row(sealer: u64, tag: u8, rest: &[u8]) -> Vec<u8> { [SEAL_MAGIC.as_slice(), &sealer.to_be_bytes(), &[tag], rest].concat() }
    fn checksummed(body: &[u8]) -> Vec<u8> { let check = busbar_crypto::sha256(body); [body, check.get(..8).unwrap_or_default()].concat() }
    pub(super) fn identity_bytes(id: [u8; 16]) -> Vec<u8> { checksummed(&[IDENTITY_MAGIC.as_slice(), &id].concat()) }
    fn plain(row: Option<&Option<SecureVec>>) -> Option<Vec<u8>> { row.and_then(Option::as_ref).map(|row| row.as_slice().to_vec()) }
}

impl_one! {
    pub(super) fn fence_mark(lease_expires_ms: u64, sealed: &[u64]) -> Vec<u8> { let mut out = [FENCE_MAGIC.as_slice(), &lease_expires_ms.to_be_bytes()].concat(); for id in sealed { out.extend_from_slice(&id.to_be_bytes()); } out }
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

// `BBNID001 ‖ 16 random bytes ‖ sha256[..8]`, decoded as `nid_<hex>`.
pub(super) fn parse_identity(bytes: &[u8]) -> Option<String> {
    let id: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
    let check = busbar_crypto::sha256(bytes.get(..24)?);
    let sane = bytes.len() == 32 && bytes.get(..8) == Some(IDENTITY_MAGIC.as_slice());
    (sane && id != [0; 16] && bytes.get(24..) == check.get(..8))
        .then(|| format!("nid_{}", super::body::hex(&id)))
}

const NAMED_MAGIC: &[u8; 8] = b"BBNID002";

fn named_bytes(id: &str) -> Vec<u8> {
    let length = u8::try_from(id.len()).unwrap_or(u8::MAX);
    checksummed(&[NAMED_MAGIC.as_slice(), &[length], id.as_bytes()].concat())
}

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

fn unreadable(path: &std::path::Path, why: &str) -> String {
    busbar_host::errors::Refusal::new(
        1049,
        format!(
            "the node identity {} {why}; boot refuses to start rather than mint a second identity for this node",
            path.display()
        ),
    )
    .to_string()
}

// Resolves stable identity from `BUSBAR_DATA_DIR` (refusing corrupt files or conflicting `node.id`).
pub fn stable_identity(configured: Option<&str>) -> Result<String, String> {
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
            // Named only once whole on disk: a crash mid-write leaves no identity file that does not read.
            let nonce = super::body::hex(&minted()?);
            let tmp = path.with_file_name(format!("{IDENTITY_FILE}.{nonce}.tmp"));
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .and_then(|mut file| {
                    std::io::Write::write_all(&mut file, &bytes)?;
                    file.sync_all()?;
                    match std::fs::hard_link(&tmp, &path) {
                        // A filesystem without hard links.
                        Err(_) if !path.exists() => std::fs::rename(&tmp, &path),
                        linked => linked,
                    }
                });
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::File::open(&dir).and_then(|dir| dir.sync_all());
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
        Some(id) if id != kept => Err(busbar_host::errors::Refusal::new(
            1059,
            format!("node.id is `{id}` but the node identity {} kept in this node's data directory is `{kept}`; boot refuses to start rather than run this node under another identity or rewrite the kept one. Remove node.id (or set it to `{kept}`) to boot as this node, or point BUSBAR_DATA_DIR at the data directory of node `{id}`", path.display()),
        ).to_string()),
        _ => Ok(kept),
    }
}

impl_one! {
    fn store_error(e: crate::store::StoreError) -> String { format!("the node registry: the store answered {e:?}") }
    fn key(prefix: &str, rest: &[u8]) -> Vec<u8> { [prefix.as_bytes(), rest].concat() }
}

fn writer_key(epoch: u64, writer: [u8; 16]) -> Vec<u8> {
    key(
        "writer:",
        &[epoch.to_be_bytes().as_slice(), &writer].concat(),
    )
}

#[derive(Debug)]
pub(super) struct Registry {
    store: Arc<CoreStore>,
    scope: Scope,
    node: u64,
    host: String,
    holder: [u8; 16],
    lease_key: Vec<u8>,
    lease: Mutex<Vec<u8>>,
    // The identity claim's key, and the bytes this node claimed it with.
    claim: (Vec<u8>, Vec<u8>),
}

impl Registry {
    // Atomically registers node, birth, host row, writer lease, and identity claim; refuses live duplicate claims.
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
        let now = store_ms(store).await?;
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
        let mut prior = None;
        if let Some(holder) = held_claim.as_deref().and_then(Assignment::parse) {
            prior = dead(store, &scope, holder, now).await?;
            if prior.is_none() {
                return Err(format!("NODE_IDENTITY_FORKED: node identity {stable} is held by live incarnation node_{:016x}; a copied data directory starts a second node with the same identity: give this node its own data directory", holder.id));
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
            (
                claim_key.clone(),
                assignment.clone(),
                Some(held_claim.as_deref()),
            ),
        ];
        let mut ops = Vec::with_capacity(rows.len() * 2 + 1);
        // The claim's last holder is taken over only from the lease it was judged dead by.
        if let Some((key, held)) = prior.as_ref().filter(|(key, _)| *key != lease_key) {
            ops.push(match held {
                Some(held) => exact(&scope, SCHEMA, key, held),
                None => absent(&scope, SCHEMA, key),
            });
        }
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
                claim: (claim_key, assignment),
            }),
            Outcome::Conflict => {
                Err("the node registry moved under this node's registration".to_owned())
            }
        }
    }

    pub(super) async fn renew(&self) -> Result<(), String> {
        let now = store_ms(&self.store).await?;
        let held = lock(&self.lease).clone();
        let next = lease(self.holder, now.saturating_add(LEASE_TTL_MS));
        let ops = [
            exact(&self.scope, SCHEMA, &self.lease_key, &held),
            exact(&self.scope, SCHEMA, &self.claim.0, &self.claim.1),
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

    pub(super) async fn stop(&self) -> Result<(), String> {
        let now = store_ms(&self.store).await?.to_be_bytes();
        let k = key("stop:", &self.node.to_be_bytes());
        let ops = [
            absent(&self.scope, SCHEMA, &k),
            put(&self.scope, SCHEMA, &k, &now),
        ];
        self.store.commit(&ops).await.map(drop).map_err(store_error)
    }

    pub(super) async fn seal_predecessors(&self, deployment: &LocalSigner) -> Vec<String> {
        let mut findings = Vec::new();
        if self.host.is_empty() {
            return findings;
        }
        let nodes = match self.host_nodes().await {
            Ok(nodes) => nodes,
            Err(why) => return vec![why],
        };
        for a in nodes {
            if let Err(why) = self.seal_one(a, deployment).await {
                findings.push(format!("audit predecessor node_{:016x}: {why}", a.id));
            }
        }
        findings
    }

    async fn host_nodes(&self) -> Result<Vec<Assignment>, String> {
        let prefix = key("host:", format!("{}\0", self.host).as_bytes());
        let (mut rows, mut after) = (Vec::new(), None::<Vec<u8>>);
        loop {
            let page = self
                .store
                .scan(&self.scope, SCHEMA, &prefix, after.as_deref())
                .await
                .map_err(store_error)?;
            rows.extend(page.rows.into_iter().map(|(_, v)| v.as_slice().to_vec()));
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        let primary = self
            .store
            .get(&self.scope, SCHEMA, &key("host:", self.host.as_bytes()))
            .await
            .map_err(store_error)?;
        rows.extend(plain(Some(&primary)));
        let mut out: Vec<Assignment> = Vec::new();
        for row in rows {
            let Some(a) = Assignment::parse(&row).filter(|a| a.id != self.node) else {
                continue;
            };
            let reserved = self
                .store
                .get(&self.scope, SCHEMA, &key("id:", &a.id.to_be_bytes()))
                .await
                .map_err(store_error)?;
            if plain(Some(&reserved)).is_some_and(|r| r == a.bytes())
                && !out.iter().any(|x| x.id == a.id)
            {
                out.push(a);
            }
        }
        Ok(out)
    }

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
        let now = store_ms(&self.store).await?;
        let expires = held_lease.as_deref().and_then(lease_expiry);
        if stopped.is_none() && expires.is_some_and(|expires| expires > now) {
            // A running sibling.
            return Ok(());
        }
        // Fence commits against the observed lease so a live sibling that renewed rejects it.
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
        let journal = Journal::open(Arc::clone(&self.store), node.id).await?;
        let key_cx = deployment.public_key();
        let first = journal.frames_at(1, 8).await?;
        let mut want = 4096u64;
        let outcome = loop {
            let (whole, tail) = journal.tail(want).await?;
            let frames = if whole {
                tail
            } else {
                let tail_start = tail.first().map_or(u64::MAX, |f| f.node_seq);
                let mut combined: Vec<Frame> = first
                    .iter()
                    .filter(|f| f.node_seq < tail_start)
                    .cloned()
                    .collect();
                combined.extend(tail);
                combined
            };
            match walk(&frames, node.id, &self.host, key_cx) {
                Walked::Break(_) if !whole && want < (1 << 20) => want *= 4,
                done => break done,
            }
        };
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
        // Write-once CAS: requires seal row absent and fence mark unchanged.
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

type LeaseRow = (Vec<u8>, Option<Vec<u8>>);

// `holder`'s lease key and row when it stopped or its lease ran out; `None` while it lives.
async fn dead(
    store: &CoreStore,
    scope: &Scope,
    holder: Assignment,
    now: u64,
) -> Result<Option<LeaseRow>, String> {
    let (sk, wk) = (
        key("stop:", &holder.id.to_be_bytes()),
        writer_key(holder.epoch, holder.writer),
    );
    let read = store
        .read(&[(scope, SCHEMA, &sk), (scope, SCHEMA, &wk)])
        .await
        .map_err(store_error)?;
    let held = plain(read.get(1));
    let runs = held
        .as_deref()
        .and_then(lease_expiry)
        .is_some_and(|e| e > now);
    Ok((plain(read.first()).is_some() || !runs).then_some((wk, held)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BreakAt {
    pub(super) last_good: u64,
    pub(super) unsealed_to: u64,
    pub(super) journal_from: u64,
    pub(super) journal_to: u64,
    pub(super) reason: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CleanTail {
    pub(super) from: u64,
    pub(super) to: u64,
    pub(super) fingerprint: [u8; 32],
    pub(super) every: u64,
    pub(super) down_from_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Walked {
    Nothing { through: u64 },
    Clean(CleanTail),
    Foreign(String),
    Break(BreakAt),
    Unsupported,
}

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
        let (node, whole) = (
            super::heads::head_of(&frame.body)?.0,
            super::chain::recomputes(&frame.body, at),
        );
        let mut certifies = None;
        if tag == Some(CERT_TAG) {
            let (_, key_id, _, public, signed_by, sig) = (
                r.num()?,
                r.text()?,
                r.text()?,
                r.bytes()?,
                r.text()?,
                r.bytes()?,
            );
            let preimage = super::chain::cert_preimage(node, seq, &prev, key_id, public);
            let signed = signed_by == &*bootstrap.key_id
                && busbar_crypto::verify(bootstrap, &preimage, sig).is_ok();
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

pub(super) fn walk(frames: &[Frame], node: u64, host: &str, bootstrap: &PublicKey) -> Walked {
    let mut items = Vec::new();
    for frame in frames.iter().filter(|f| f.class == Class::Transaction) {
        match item(frame, bootstrap) {
            Ok(Some(it)) => items.push(it),
            Ok(None) => {}
            Err(()) => return Walked::Unsupported,
        }
    }
    let lines: Vec<(usize, &Line)> = items
        .iter()
        .enumerate()
        .filter_map(|(i, it)| match it {
            Item::Line(l) => Some((i, l)),
            _ => None,
        })
        .collect();
    let (mut anchor, mut failed, mut stamped) = (None, false, false);
    for (i, it) in items.iter().enumerate().rev() {
        let Item::Stamp(at, stamp) = it else { continue };
        stamped = true;
        if stamp.sig_alg != ED25519 {
            return Walked::Unsupported;
        }
        let end = lines.iter().find(|(j, l)| l.seq == stamp.to && *j < i);
        let ends = end.is_some_and(|(_, l)| {
            stamp.node == node && l.node == node && l.whole && l.hash == stamp.fingerprint
        });
        if ends && genuine(&items, i, *at, stamp, node, bootstrap) {
            anchor = end.map(|&(j, l)| (j, l, stamp));
            break;
        }
        failed = true;
    }
    let Some(&(_, tail)) = lines.last() else {
        let at = |item: &Item| match item {
            Item::Line(line) => line.at,
            Item::Stamp(at, _) | Item::Undecodable(at) => *at,
        };
        // Audit records with no line that reads are a break, not an empty chain.
        return match (items.first(), items.last()) {
            (Some(first), Some(last)) => Walked::Break(BreakAt {
                last_good: 0,
                unsealed_to: 1,
                journal_from: at(first),
                journal_to: at(last),
                reason: if failed { "stamp" } else { "decode" },
            }),
            _ => Walked::Nothing { through: 0 },
        };
    };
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

// Verifies stamp signature under deployment key (`key_cert == 0`) or certified notary key with no intervening rotation/seal.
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

async fn store_ms(store: &CoreStore) -> Result<u64, String> {
    Ok(store.now().await.map_err(store_error)?.saturating_mul(1000))
}

#[cfg(test)]
#[path = "restart_tests.rs"]
mod tests;
