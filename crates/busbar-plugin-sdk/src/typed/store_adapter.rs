// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STORE ADAPTER: `typed::store::Store` on the rc.2 store kind (`kinds::store`, abi 3). It alone knows the store
//! vocabulary on the wire: the READ_HEAD/ADDRESS, SCAN_HEAD/PREFIX/AFTER and CAND_HEAD.. request records, the raw
//! 16-byte clock dataset, the READ_DONE/VALUE, SCAN_DONE/ROW/NEXT, COMMITTED, CLOCK and INFO answers, the store
//! describe items and the store host service. Swapping the store wire means rewriting this file; no plugin source
//! changes.

use super::Fail;
use super::adapter::Ctx;
use super::store::Store;
use crate::fail::{failed, refused};
use crate::host::{Digest, Hash, Host, HostExt};
use crate::kinds::store::plumbing::{self, CommitErr, PrepareErr, RowErr};
use crate::need::ChainBytes;
use crate::plugin::Describe;
use crate::records::{Out, Rec, RecErr, Records, Reply, Writer, tag};
use crate::secure::SecureVec;
use crate::store as wire;

/// The record tag of one R0 cell (`CellRec` and its tail), for a store's own `migrate` writing IMPORT_NS values.
pub const CELL_RECORD: u16 = wire::tag::CELL;

/// The bytes one answer record with a `body`-byte body takes, framing included; a size no answer holds saturates.
/// For a store that sizes its answer exactly or stops a page short of its bound.
pub const fn room(body: usize) -> usize {
    match crate::records::record_size(body) {
        Some(n) => n,
        None => usize::MAX,
    }
}

/// A request core should never send. `fail` is the refusal every store gave before it had words of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// The records are malformed: framing, an unknown or missing record, a record of the wrong size.
    Malformed,
    /// A commit's slot and sequence are neither slotted (slot < 65,536, seq >= 1) nor self-fenced (seq 0).
    Slot,
    /// A clock's dataset is not 16 bytes.
    Dataset,
}

fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

impl Bad {
    pub fn fail(self) -> Fail {
        match self {
            Bad::Malformed => Fail::from(RecErr::Size),
            Bad::Slot => invalid(
                "a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced \
                 slot with 0",
            ),
            Bad::Dataset => invalid("a dataset is 16 bytes"),
        }
    }
}

/// The next record, skipping the generic `METRIC` records any request may carry.
fn next<'a>(recs: &mut Records<'a>) -> Result<Option<Rec<'a>>, RecErr> {
    loop {
        match recs.next_rec() {
            None => return Ok(None),
            Some(Err(e)) => return Err(e),
            Some(Ok(rec)) if rec.tag == tag::METRIC => {}
            Some(Ok(rec)) => return Ok(Some(rec)),
        }
    }
}

/// The next record, which must carry `want`.
fn one<'a>(recs: &mut Records<'a>, want: u16) -> Result<Rec<'a>, RecErr> {
    let rec = next(recs)?.ok_or(RecErr::Truncated)?;
    if rec.tag == want {
        Ok(rec)
    } else {
        Err(RecErr::Unknown(rec.tag))
    }
}

/// A read, borrowed from the request: the dataset, the time guard and the addresses in request order.
#[derive(Clone, Copy)]
pub struct Read<'a> {
    pub dataset: [u8; 16],
    pub guard: wire::TimeGuard,
    rest: &'a [u8],
    count: usize,
}

impl<'a> Read<'a> {
    /// Test support: the view of `req` as the adapter decodes it (a malformed request is `Bad::Malformed`).
    #[doc(hidden)]
    pub fn parse(req: &'a [u8]) -> Result<Self, Fail> {
        Self::decode(req).map_err(|_| Bad::Malformed.fail())
    }

    fn decode(req: &'a [u8]) -> Result<Self, RecErr> {
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::READ_HEAD)?.pod::<wire::ReadHead>()?;
        let rest = recs.rest();
        let mut count = 0usize;
        while let Some(rec) = next(&mut recs)? {
            if rec.tag != wire::tag::ADDRESS {
                return Err(RecErr::Unknown(rec.tag));
            }
            rec.pod_tail::<wire::AddressRec>()?;
            count += 1;
        }
        Ok(Read {
            dataset: head.dataset,
            guard: head.guard,
            rest,
            count,
        })
    }

    /// How many addresses the read names.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Each address (namespace, key), in request order.
    pub fn addresses(&self) -> impl Iterator<Item = ([u8; 16], &'a [u8])> + Clone + 'a {
        let mut recs = Records::new(self.rest);
        core::iter::from_fn(move || {
            let rec = next(&mut recs).ok()??;
            let (at, key) = rec.pod_tail::<wire::AddressRec>().ok()?;
            Some((at.namespace, key))
        })
    }
}

/// One ordered namespace page, borrowed from the request.
#[derive(Clone, Copy)]
pub struct Scan<'a> {
    pub dataset: [u8; 16],
    pub namespace: [u8; 16],
    pub prefix: &'a [u8],
    /// Continue after this key (`SCAN_FLAG_AFTER`).
    pub after: Option<&'a [u8]>,
    /// The generation the scan is pinned to (`SCAN_FLAG_GENERATION`); `generation` is the field either way.
    pub pinned: bool,
    pub generation: u64,
    pub allow_change: bool,
    pub max_rows: u32,
    pub max_bytes: u64,
    /// A flag bit no scan defines (a malformed request; [`Scan::check`] refuses it).
    pub unknown_flags: bool,
}

impl<'a> Scan<'a> {
    /// Test support: the view of `req` as the adapter decodes it (a malformed request is `Bad::Malformed`).
    #[doc(hidden)]
    pub fn parse(req: &'a [u8]) -> Result<Self, Fail> {
        Self::decode(req).map_err(|_| Bad::Malformed.fail())
    }

    fn decode(req: &'a [u8]) -> Result<Self, RecErr> {
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::SCAN_HEAD)?.pod::<wire::ScanHead>()?;
        let prefix = one(&mut recs, wire::tag::SCAN_PREFIX)?.body;
        let after = if head.flags & wire::SCAN_FLAG_AFTER != 0 {
            Some(one(&mut recs, wire::tag::SCAN_AFTER)?.body)
        } else {
            None
        };
        if let Some(rec) = next(&mut recs)? {
            return Err(RecErr::Unknown(rec.tag));
        }
        let known =
            wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION | wire::SCAN_FLAG_ALLOW_CHANGE;
        Ok(Scan {
            dataset: head.dataset,
            namespace: head.namespace,
            prefix,
            after,
            pinned: head.flags & wire::SCAN_FLAG_GENERATION != 0,
            generation: head.generation,
            allow_change: head.flags & wire::SCAN_FLAG_ALLOW_CHANGE != 0,
            max_rows: head.max_rows,
            max_bytes: head.max_bytes,
            unknown_flags: head.flags & !known != 0,
        })
    }

    /// The page rules every first-party store applies after the decode: no unknown flag (malformed), a nonzero
    /// page, and a continued scan pinned to its generation unless it allows change.
    pub fn check(&self) -> Result<(), Fail> {
        if self.unknown_flags {
            return Err(RecErr::Size.into());
        }
        if self.max_rows == 0
            || self.max_bytes == 0
            || (!self.allow_change && self.after.is_some() && !self.pinned)
        {
            return Err(invalid(
                "a scan needs a nonzero page and, when continued, the generation it started at",
            ));
        }
        Ok(())
    }
}

/// A read request: decoded and borrowed inside [`ReadReq::with`].
pub struct ReadReq {
    bytes: ChainBytes,
    refuse: fn(Bad) -> Fail,
}

impl ReadReq {
    /// Run `f` over the decoded read. The view lives for the call only: copy what must outlive an await.
    pub fn with<R>(&self, f: impl FnOnce(&Read<'_>) -> Result<R, Fail>) -> Result<R, Fail> {
        let refuse = self.refuse;
        self.bytes.with(|bytes| match Read::decode(bytes) {
            Ok(read) => f(&read),
            Err(_) => Err(refuse(Bad::Malformed)),
        })
    }
}

/// A scan request: decoded and borrowed inside [`ScanReq::with`].
pub struct ScanReq {
    bytes: ChainBytes,
    refuse: fn(Bad) -> Fail,
}

impl ScanReq {
    /// Run `f` over the decoded scan. The view lives for the call only: copy what must outlive an await.
    pub fn with<R>(&self, f: impl FnOnce(&Scan<'_>) -> Result<R, Fail>) -> Result<R, Fail> {
        let refuse = self.refuse;
        self.bytes.with(|bytes| match Scan::decode(bytes) {
            Ok(scan) => f(&scan),
            Err(_) => Err(refuse(Bad::Malformed)),
        })
    }
}

/// A commit candidate: decoded (N1, G1, G2: `plumbing::try_decode_commit`) and borrowed inside
/// [`CommitReq::with`], or held whole across host I/O with [`CommitReq::hold`].
pub struct CommitReq {
    bytes: ChainBytes,
    host: &'static Host,
    refuse: fn(Bad) -> Fail,
}

/// A commit candidate held across host I/O (wiped on drop); [`Held::commit`] decodes it.
pub struct Held {
    bytes: SecureVec,
    refuse: fn(Bad) -> Fail,
}

fn decode(bytes: &[u8], refuse: fn(Bad) -> Fail) -> Result<plumbing::Commit<'_>, Fail> {
    plumbing::try_decode_commit(Records::new(bytes)).map_err(|e| match e {
        PrepareErr::Commit(CommitErr::Fault(_)) => refuse(Bad::Malformed),
        PrepareErr::Commit(CommitErr::Refused) => refuse(Bad::Slot),
        PrepareErr::Allocation => Fail::failed(failed::F_LIMIT),
    })
}

impl CommitReq {
    /// Run `f` over the decoded candidate. The view lives for the call only.
    pub fn with<R>(
        &self,
        f: impl FnOnce(&plumbing::Commit<'_>) -> Result<R, Fail>,
    ) -> Result<R, Fail> {
        let refuse = self.refuse;
        self.bytes.with(|bytes| f(&decode(bytes, refuse)?))
    }

    /// The candidate's fingerprint: the host's SHA-256 of exactly what core sent. A retry of the same candidate is
    /// the same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
    pub fn fingerprint(&self) -> Result<[u8; 32], Fail> {
        let mut digest = Digest::empty();
        self.bytes
            .with(|bytes| self.host.digest_into(Hash::Sha256, bytes, &mut digest))?;
        <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
            Fail::failed_because(failed::F_INTERNAL, "the host's SHA-256 is not 32 bytes")
        })
    }

    /// The candidate's size in bytes (the store's own commit bound).
    pub fn size(&self) -> usize {
        self.bytes.len()
    }

    /// The whole candidate, copied once into wiping memory, for a store that decodes it across host I/O.
    pub fn hold(&self) -> Held {
        Held {
            bytes: SecureVec::from(self.bytes.to_vec()),
            refuse: self.refuse,
        }
    }
}

impl Held {
    /// The decoded candidate, borrowed from the held bytes.
    pub fn commit(&self) -> Result<plumbing::Commit<'_>, Fail> {
        decode(self.bytes.as_slice(), self.refuse)
    }
}

/// A read's answer: `done` once, then one `value` per address in request order (none when the guard failed).
pub struct Values {
    reply: Reply,
}

impl Values {
    /// Test support: an empty answer and its bytes.
    #[doc(hidden)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Values {
            reply: Reply::new(),
        }
    }
    #[doc(hidden)]
    pub fn bytes(&self) -> &[u8] {
        self.reply.as_bytes()
    }

    /// Room for an answer of about `bytes` (a hint; nothing is written).
    pub fn reserve(&mut self, bytes: usize) {
        if self.reply.is_empty() {
            self.reply = Reply::with_capacity(bytes);
        }
    }

    pub fn done(&mut self, done: &wire::ReadDone) -> Result<(), Fail> {
        Ok(self.reply.put_pod(wire::tag::READ_DONE, done)?)
    }

    /// The value at the next address, or `None` when nothing lives there.
    pub fn value(&mut self, value: Option<&[u8]>) -> Result<(), Fail> {
        Ok(match value {
            Some(v) => {
                self.reply
                    .put_pod_tail(wire::tag::VALUE, &wire::ValueRec { found: 1, _r: 0 }, v)?
            }
            None => self
                .reply
                .put_pod(wire::tag::VALUE, &wire::ValueRec { found: 0, _r: 0 })?,
        })
    }
}

/// A scan's answer: `done` once, then `row`* in key order, then `next(last key)` when more remain.
pub struct Rows {
    reply: Reply,
    scratch: SecureVec,
}

impl Rows {
    /// Test support: an empty answer and its bytes.
    #[doc(hidden)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Rows {
            reply: Reply::new(),
            scratch: SecureVec::new(),
        }
    }
    #[doc(hidden)]
    pub fn bytes(&self) -> &[u8] {
        self.reply.as_bytes()
    }

    /// Room for an answer of about `bytes` (a hint; nothing is written).
    pub fn reserve(&mut self, bytes: usize) {
        if self.reply.is_empty() {
            self.reply = Reply::with_capacity(bytes);
        }
    }

    pub fn done(&mut self, done: &wire::ScanDone) -> Result<(), Fail> {
        Ok(self.reply.put_pod(wire::tag::SCAN_DONE, done)?)
    }

    /// One row, copied into custody byte by byte (`plumbing::write_row`); every scratch byte is wiped.
    pub fn row(&mut self, key: &[u8], value: &[u8]) -> Result<(), Fail> {
        plumbing::write_row(&mut self.reply, &mut self.scratch, key, value).map_err(|e| match e {
            RowErr::Full(full) => Fail::from(full),
            RowErr::Size | RowErr::Allocation => Fail::failed(failed::F_LIMIT),
        })
    }

    /// The key a continued scan starts after: the page's last row.
    pub fn next(&mut self, last: &[u8]) -> Result<(), Fail> {
        Ok(self.reply.put(wire::tag::NEXT, last)?)
    }
}

/// The store-open recoverable gate (store host service 1): `Ok` admits; a refusal is `R_CONFIG`, which `opened`
/// returns unchanged before its first data, DDL or marker write.
pub fn migrate_admit(cx: Ctx<'_>, recoverable: u64) -> Result<(), Fail> {
    let head = recoverable.to_le_bytes();
    let call = crate::types::Call::new(0, &head, &[], &[]);
    let mut answer = [0u8; crate::ffi::RawOut::MIN];
    if cx
        .services()
        .service(wire::SERVICE_MIGRATE_ADMIT, &call, &mut answer)
        .0
        == crate::types::Status::OK
    {
        Ok(())
    } else {
        Err(Fail::refused(refused::R_CONFIG))
    }
}

// ---- the legacy entries a typed store's image exports (`typed_plugin!(Store, T)`) ----

/// `Open::describe` of a typed store, the whole order: the method set if stated, the facts, the schema, then the
/// plugin's own items.
pub fn describe<T: Store>(d: &mut Describe<'_>) {
    if T::STATES_METHODS {
        d.methods(wire::ALL);
    }
    let facts = (if T::BLOCKING_FILE {
        wire::F_BLOCKING_FILE
    } else {
        0
    }) | (if T::EPHEMERAL { wire::FB_EPHEMERAL } else { 0 })
        | (if T::ATOMIC_COMMIT {
            wire::FB_ATOMIC_COMMIT
        } else {
            0
        });
    if facts != 0 {
        d.facts(facts);
    }
    super::adapter::describe_head::<T>(d);
}

pub fn read<'a, T: Store>(
    p: &'a T,
    h: &'static Host,
    req: ChainBytes,
) -> impl Future<Output = Result<Reply, Fail>> + Send + 'a {
    async move {
        p.admit(req.len())?;
        let mut out = Values {
            reply: Reply::new(),
        };
        let q = ReadReq {
            bytes: req,
            refuse: T::refuse,
        };
        p.read(Ctx::new(h), q, &mut out).await?;
        Ok(out.reply)
    }
}

pub fn scan<'a, T: Store>(
    p: &'a T,
    h: &'static Host,
    req: ChainBytes,
) -> impl Future<Output = Result<Reply, Fail>> + Send + 'a {
    async move {
        p.admit(req.len())?;
        let mut out = Rows {
            reply: Reply::new(),
            scratch: SecureVec::new(),
        };
        let q = ScanReq {
            bytes: req,
            refuse: T::refuse,
        };
        p.scan(Ctx::new(h), q, &mut out).await?;
        Ok(out.reply)
    }
}

/// One record of exactly its size.
fn answer<P: crate::records::Pod>(tag: u16, record: &P) -> Result<Reply, Fail> {
    let room = crate::records::record_size(size_of::<P>()).unwrap_or_default();
    let mut reply = Reply::with_capacity(room);
    reply.put_pod(tag, record)?;
    Ok(reply)
}

pub fn commit<'a, T: Store>(
    p: &'a T,
    h: &'static Host,
    cand: ChainBytes,
) -> impl Future<Output = Result<Reply, Fail>> + Send + 'a {
    async move {
        p.admit(cand.len())?;
        let c = CommitReq {
            bytes: cand,
            host: h,
            refuse: T::refuse,
        };
        answer(wire::tag::COMMITTED, &p.commit(Ctx::new(h), c).await?)
    }
}

pub fn clock<'a, T: Store>(
    p: &'a T,
    h: &'static Host,
    dataset: ChainBytes,
) -> impl Future<Output = Result<Reply, Fail>> + Send + 'a {
    async move {
        p.admit(dataset.len())?;
        let dataset = dataset
            .with(|bytes| <[u8; 16]>::try_from(bytes))
            .map_err(|_| T::refuse(Bad::Dataset))?;
        answer(wire::tag::CLOCK, &p.clock(Ctx::new(h), dataset).await?)
    }
}

pub fn info<T: Store>(p: &T, out: &mut Out<'_>) -> Result<(), Fail> {
    Ok(out.put_pod(wire::tag::INFO, &p.info())?)
}

/// `typed_plugin!(Store, T, ..)`'s kind arm: the legacy store trait over the typed one.
#[doc(hidden)]
#[macro_export]
macro_rules! __typed_store {
    ($T:ty) => {
        impl $crate::Store for $T {
            fn read(
                &self,
                h: &'static $crate::__wire::host::Host,
                req: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::store_adapter::read(self, h, req)
            }
            fn scan(
                &self,
                h: &'static $crate::__wire::host::Host,
                req: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::store_adapter::scan(self, h, req)
            }
            fn commit(
                &self,
                h: &'static $crate::__wire::host::Host,
                cand: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::store_adapter::commit(self, h, cand)
            }
            fn clock(
                &self,
                h: &'static $crate::__wire::host::Host,
                dataset: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::store_adapter::clock(self, h, dataset)
            }
            fn info(
                &self,
                _h: &$crate::__wire::host::Host,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::store_adapter::info(self, out)
            }
        }
    };
}
