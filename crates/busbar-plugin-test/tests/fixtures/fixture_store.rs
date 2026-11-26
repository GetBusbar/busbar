// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE FIXTURE STORE: a neutral, durable `kind: store` body for the engine's own tests. Core's durability, admin,
//! boot and plugin-management tests need *some* admitted store that really keeps what core commits across a reopen
//! (and across a process restart); they prove core's behaviour (checkpoints, recovery, the configuration overlay,
//! bootstrap and rollback rules, plugin publication), never a vendor's. This body is that stand-in and nothing more:
//! it names no product and speaks no backend protocol. It sits behind two images with distinct identities
//! (`fixture_store_image`, `fixture_store_second_image`), so a test that needs two different store plugins has
//! them. Never a row of dist/default and never in a release build (`busbar-ci-checks test-libs` builds both,
//! `BUSBAR_TEST_FIXTURE_STORE_CDYLIB` and `BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB`).
//!
//! Settings (an object): `path` (required, text): the one file the dataset lives in; `lock_wait_ms` (optional
//! integer or null, at most 60,000; default 10,000): how long an entry waits for the file's lock;
//! `input_budget_bytes` (optional positive integer): the most request bytes one entry accepts. Any other member is
//! refused.
//!
//! THE FILE is an append-only log of frames (`len u32 LE ‖ body`). The first frame is the header: the magic and
//! the dataset's three identities (dataset, atomic domain, clock authority), written once when the file is new, so
//! a reopen states the same facts. An incomplete header is recovered automatically only when it is an exact
//! prefix of this writer's new header; otherwise it is preserved and refused for explicit recovery.
//! Every later frame is one applied commit: the slot record it wrote and its
//! effects (puts, deletes, range deletes, the per-writer slot delete, and the generation records it advanced), in
//! order. A frame is written in one `write` under the file's exclusive lock (`File::try_lock`, released by the OS
//! when the process ends), so a commit is all or nothing: a frame cut short by a process that left mid-write is not
//! a frame, and the next writer truncates it before appending. Every entry takes the lock and first applies the
//! frames other instances appended (another instance of the same file, in this process or a later one), so
//! instances over one file are serialized as one database. Durability is the operating system's: what a commit
//! wrote survives the process (which is what the tests restart), so `info` answers DUR_LOCAL.
//!
//! THE LOGIC is the store kind's M1 (STORE-TRANSACTIONS §2.5) through the SDK's plumbing, as a shipped store runs
//! it: slot records beside the records (a read or scan of `SLOT_NS` sees an empty namespace), generation records in
//! `GENERATION_NS`, fences, the time guard and predicates, then the mutations. It never NEEDs and does blocking file
//! I/O inside its polls, so it declares `F_BLOCKING_FILE` and core runs every entry on its store lane.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use busbar_contract::json::{self as facade, JsonContainerTrait as _, JsonValueTrait as _, Value};
use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{Digest, Hash, Host, HostExt};
use busbar_plugin_abi::kinds::store::plumbing::{
    self as slot, CommitErr, CommitSlot, Cond, Judgement, SlotRow, Verdict,
};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag, Out, Rec, RecErr, Records, Reply, Writer};
use busbar_plugin_abi::secure::SecureVec;
use busbar_plugin_abi::store as wire;
use busbar_plugin_abi::Store;

/// The settings schema: every shape `check` accepts.
const SETTINGS_SCHEMA: &str = r#"{"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string","minLength":1},"lock_wait_ms":{"type":["integer","null"],"minimum":0,"maximum":60000},"input_budget_bytes":{"type":"integer","minimum":1}}}"#;

/// What a refused settings bag is told.
const SETTINGS_SHAPE: &str = "settings must be {\"path\": text, \"lock_wait_ms\"?: integer 0..=60000 or null, \"input_budget_bytes\"?: positive integer}";

/// The answer's own bound: one `read` or `scan` page may carry up to the store ceiling (16 MiB).
const OUT_MAX: u64 = 16 << 20;

/// `InfoRec.physical_version`: the slot-era physical format (STORE-TRANSACTIONS r39), as the shipped stores state.
const PHYSICAL_VERSION: u32 = 3;

/// The header frame's magic.
const MAGIC: &[u8; 16] = b"busbar.fixture.1";

/// The default and largest wait for the file's lock.
const DEFAULT_WAIT: Duration = Duration::from_secs(10);
const MAX_WAIT_MS: u64 = 60_000;

/// The ops of a commit frame.
const OP_PUT: u8 = 1;
const OP_DELETE: u8 = 2;
const OP_DELETE_RANGE: u8 = 3;
const OP_SLOT: u8 = 4;
const OP_CLOSE_WRITER: u8 = 5;

type Table = BTreeMap<Vec<u8>, Vec<u8>>;

/// What the frames applied so far hold.
#[derive(Default)]
struct State {
    records: BTreeMap<[u8; 16], Table>,
    /// writer -> slot -> its last evaluated row (G1); never visible to `read` or `scan`.
    slots: BTreeMap<[u8; 16], BTreeMap<u32, SlotRow>>,
    /// Bytes of the file this state has applied (the header included).
    applied: u64,
}

/// One open instance over one file.
pub struct FixtureStore {
    file: File,
    dataset: [u8; 16],
    atomic_domain: [u8; 16],
    authority: [u8; 16],
    budget: usize,
    wait: Duration,
    state: Mutex<State>,
}

/// The settings `open` and `check` read.
struct Settings {
    path: PathBuf,
    wait: Duration,
    budget: usize,
}

fn config_refused() -> Fail {
    Fail::refused_because(refused::R_CONFIG, SETTINGS_SHAPE)
}

fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

fn limit() -> Fail {
    Fail::failed(failed::F_LIMIT)
}

fn corrupt() -> Fail {
    Fail::failed_because(failed::F_INTERNAL, "the fixture store file is inconsistent")
}

fn unavailable(text: &'static str) -> Fail {
    Fail::failed_because(failed::F_UNAVAILABLE, text)
}

fn io(_: std::io::Error) -> Fail {
    unavailable("the fixture store file could not be read or written")
}

/// A JSON non-negative integer, typed or kept as its lexeme.
fn number(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| {
        v.as_raw_number()
            .and_then(|n| n.as_str().parse::<u64>().ok())
    })
}

/// Reads the settings bag; anything but the documented object is refused R_CONFIG.
fn settle(config: &[u8]) -> Result<Settings, Fail> {
    let bag = facade::parse_value(config).map_err(|_| config_refused())?;
    let members = bag
        .as_object()
        .map(|object| object.len())
        .ok_or_else(config_refused)?;
    let path = bag
        .get("path")
        .and_then(|p| p.as_str())
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .ok_or_else(config_refused)?;
    let mut known = 1;
    let mut wait = DEFAULT_WAIT;
    if let Some(value) = bag.get("lock_wait_ms") {
        known += 1;
        if !value.is_null() {
            let ms = number(value)
                .filter(|ms| *ms <= MAX_WAIT_MS)
                .ok_or_else(config_refused)?;
            wait = Duration::from_millis(ms);
        }
    }
    let mut budget = usize::MAX;
    if let Some(value) = bag.get("input_budget_bytes") {
        known += 1;
        budget = number(value)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(config_refused)?;
    }
    if members != known {
        return Err(config_refused());
    }
    Ok(Settings { path, wait, budget })
}

/// 16 random bytes that are not all zero (a zero identity reads as absent).
fn identity(h: &Host) -> Result<[u8; 16], Fail> {
    loop {
        let id = h.random::<16>()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

/// The file's exclusive lock, released when dropped.
struct Locked<'a>(&'a File);

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Take the file's exclusive lock, waiting at most `wait`.
fn lock(file: &File, wait: Duration) -> Result<Locked<'_>, Fail> {
    let until = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Locked(file)),
            Err(TryLockError::WouldBlock) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(unavailable(
                    "the fixture store file stayed locked past lock_wait_ms",
                ))
            }
            Err(TryLockError::Error(e)) => return Err(io(e)),
        }
    }
}

/// One complete frame at the start of `bytes`: its body and the bytes it takes; `None` when it is cut short.
fn frame(bytes: &[u8]) -> Option<(&[u8], usize)> {
    let len = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let end = 4usize.checked_add(usize::try_from(len).ok()?)?;
    Some((bytes.get(4..end)?, end))
}

/// `body` framed.
fn framed(body: &[u8]) -> Result<Vec<u8>, Fail> {
    let len = u32::try_from(body.len()).map_err(|_| limit())?;
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// The bytes of `file` from `at` to its end.
fn tail(file: &File, at: u64) -> Result<Vec<u8>, Fail> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(at)).map_err(io)?;
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).map_err(io)?;
    Ok(bytes)
}

/// A reader over one frame body.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Fail> {
        let (head, rest) = self.0.split_at_checked(n).ok_or_else(corrupt)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Fail> {
        self.take(N)?.try_into().map_err(|_| corrupt())
    }

    fn u64(&mut self) -> Result<u64, Fail> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn bytes(&mut self) -> Result<&'a [u8], Fail> {
        let n = usize::try_from(self.u64()?).map_err(|_| corrupt())?;
        self.take(n)
    }
}

/// Appends a length-prefixed byte string.
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

impl State {
    fn get(&self, namespace: [u8; 16], key: &[u8]) -> Option<&[u8]> {
        self.records
            .get(&namespace)
            .and_then(|table| table.get(key))
            .map(Vec::as_slice)
    }

    /// The generation of `namespace`: the nonzero record `commit` keeps for it, or 0 when it was never mutated.
    fn generation(&self, namespace: [u8; 16]) -> Result<u64, Fail> {
        match self.get(wire::GENERATION_NS, &namespace) {
            None => Ok(0),
            Some(bytes) => {
                let bytes: [u8; 8] = bytes.try_into().map_err(|_| corrupt())?;
                match u64::from_le_bytes(bytes) {
                    0 => Err(corrupt()),
                    n => Ok(n),
                }
            }
        }
    }

    fn slot_row(&self, writer: [u8; 16], slot: u32) -> Option<SlotRow> {
        self.slots
            .get(&writer)
            .and_then(|rows| rows.get(&slot))
            .copied()
    }

    /// Apply one commit frame's ops, in order.
    fn apply(&mut self, body: &[u8]) -> Result<(), Fail> {
        let mut c = Cursor(body);
        while !c.0.is_empty() {
            let [op] = c.array::<1>()?;
            match op {
                OP_PUT => {
                    let namespace = c.array::<16>()?;
                    let key = c.bytes()?.to_vec();
                    let value = c.bytes()?.to_vec();
                    self.records
                        .entry(namespace)
                        .or_default()
                        .insert(key, value);
                }
                OP_DELETE => {
                    let namespace = c.array::<16>()?;
                    let key = c.bytes()?;
                    if let Some(table) = self.records.get_mut(&namespace) {
                        table.remove(key);
                    }
                }
                OP_DELETE_RANGE => {
                    let namespace = c.array::<16>()?;
                    let prefix = c.bytes()?;
                    let exact = c.u64()?;
                    if let Some(table) = self.records.get_mut(&namespace) {
                        table.retain(|key, _| {
                            !(key.starts_with(prefix) && key.len() as u64 == exact)
                        });
                    }
                }
                OP_SLOT => {
                    let writer = c.array::<16>()?;
                    let index = u32::from_le_bytes(c.array()?);
                    let row =
                        SlotRow::decode_packed(c.take(slot::PACKED_LEN)?).map_err(|_| corrupt())?;
                    self.slots.entry(writer).or_default().insert(index, row);
                }
                OP_CLOSE_WRITER => {
                    let writer = c.array::<16>()?;
                    self.slots.remove(&writer);
                }
                _ => return Err(corrupt()),
            }
        }
        Ok(())
    }

    /// Apply every complete frame the file holds past what this state applied (the caller holds the lock).
    fn catch_up(&mut self, file: &File) -> Result<(), Fail> {
        let len = file.metadata().map_err(io)?.len();
        if len <= self.applied {
            return Ok(());
        }
        let bytes = tail(file, self.applied)?;
        let mut at = 0usize;
        while let Some((body, used)) = bytes.get(at..).and_then(frame) {
            self.apply(body)?;
            at += used;
            self.applied += used as u64;
        }
        Ok(())
    }
}

/// The next record, skipping the generic `METRIC` records any request may carry.
fn next<'a>(recs: &mut Records<'a>) -> Result<Option<Rec<'a>>, Fail> {
    loop {
        match recs.next_rec() {
            None => return Ok(None),
            Some(Err(e)) => return Err(e.into()),
            Some(Ok(rec)) if rec.tag == tag::METRIC => {}
            Some(Ok(rec)) => return Ok(Some(rec)),
        }
    }
}

/// The next record, which must carry `want`.
fn one<'a>(recs: &mut Records<'a>, want: u16) -> Result<Rec<'a>, Fail> {
    let rec = next(recs)?.ok_or(RecErr::Truncated)?;
    if rec.tag == want {
        Ok(rec)
    } else {
        Err(RecErr::Unknown(rec.tag).into())
    }
}

/// Nothing may follow.
fn end(recs: &mut Records<'_>) -> Result<(), Fail> {
    match next(recs)? {
        None => Ok(()),
        Some(rec) => Err(RecErr::Unknown(rec.tag).into()),
    }
}

/// Whether the observation satisfies the guard; flags outside the two bounds are a malformed request.
fn permits(guard: &wire::TimeGuard, now: u64) -> Result<bool, Fail> {
    if guard.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(RecErr::Size.into());
    }
    let lower = guard.flags & wire::TIME_NOT_BEFORE == 0 || now >= guard.not_before;
    let upper = guard.flags & wire::TIME_BEFORE == 0 || now < guard.before;
    Ok(lower && upper)
}

/// One FENCE or PREDICATE against the pre-mutation state (a condition on `GENERATION_NS` names the namespace whose
/// generation record it reads: the plain lookup, since the record sits in that namespace).
fn condition_holds(state: &State, c: &Cond<'_>) -> bool {
    slot::holds(c.tag, c.expected, state.get(c.namespace, c.key))
}

/// The exact bootstrap frame this writer can place. Recover an incomplete bootstrap only when
/// every existing byte agrees with it. A previous writer's partially written random identities may
/// differ; preserve that file for explicit recovery rather than guessing its intended header.
fn bootstrap(bytes: &[u8], fresh: [[u8; 16]; 3]) -> Result<Vec<u8>, Fail> {
    let mut header = Vec::with_capacity(MAGIC.len() + 48);
    header.extend_from_slice(MAGIC);
    for id in &fresh {
        header.extend_from_slice(id);
    }
    let header = framed(&header)?;
    if !header.starts_with(bytes) {
        return Err(Fail::refused_because(
            refused::R_CONFIG,
            "the settings path holds an incomplete or unrelated fixture store header; preserve it and recover explicitly",
        ));
    }
    Ok(header)
}

/// Open (creating it when new) the file at `path`, under its lock: its identities (the header's, or `fresh` written
/// as the header of a new file) and the state its frames hold.
fn open_file(
    path: &Path,
    wait: Duration,
    fresh: [[u8; 16]; 3],
) -> Result<(File, [[u8; 16]; 3], State), Fail> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(io)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
        .map_err(io)?;
    let ids = {
        let _locked = lock(&file, wait)?;
        let mut bytes = tail(&file, 0)?;
        if frame(&bytes).is_none() {
            // Establish ownership before truncating: only empty input or an exact prefix of
            // this writer's bootstrap frame can be completed automatically.
            let header = bootstrap(&bytes, fresh)?;
            file.set_len(0).map_err(io)?;
            (&file).write_all(&header).map_err(io)?;
            bytes = tail(&file, 0)?;
        }
        let (header, used) = frame(&bytes).ok_or_else(corrupt)?;
        let mut c = Cursor(header);
        if c.take(MAGIC.len())? != MAGIC.as_slice() {
            return Err(Fail::refused_because(
                refused::R_CONFIG,
                "the settings path names a file that is not a fixture store file",
            ));
        }
        let ids = [c.array::<16>()?, c.array::<16>()?, c.array::<16>()?];
        if !c.0.is_empty() {
            return Err(corrupt());
        }
        let mut state = State {
            applied: used as u64,
            ..State::default()
        };
        state.catch_up(&file)?;
        (ids, state)
    };
    Ok((file, ids.0, ids.1))
}

impl FixtureStore {
    fn info_rec(&self) -> wire::InfoRec {
        wire::InfoRec {
            dataset: self.dataset,
            atomic_domain: self.atomic_domain,
            clock_authority: self.authority,
            physical_version: PHYSICAL_VERSION,
            durability: wire::DUR_LOCAL,
        }
    }

    fn admit(&self, request: &[u8]) -> Result<(), Fail> {
        if request.len() > self.budget {
            return Err(invalid("request exceeds the configured input_budget_bytes"));
        }
        Ok(())
    }

    fn bind(&self, dataset: [u8; 16]) -> Result<(), Fail> {
        if dataset == self.dataset {
            Ok(())
        } else {
            Err(invalid(
                "request names a dataset this instance did not open",
            ))
        }
    }

    /// This instance's state, current with the file, and the file's lock (dropped after the state's guard).
    fn current(&self) -> Result<(MutexGuard<'_, State>, Locked<'_>), Fail> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| unavailable("the fixture store state is poisoned"))?;
        let locked = lock(&self.file, self.wait)?;
        state.catch_up(&self.file)?;
        Ok((state, locked))
    }

    /// `read`: READ_DONE, then one VALUE per ADDRESS in order (none when the time guard fails).
    fn read_values(&self, req: &[u8], now: impl FnOnce() -> u64) -> Result<Reply, Fail> {
        self.admit(req)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::READ_HEAD)?.pod::<wire::ReadHead>()?;
        let mut addresses: Vec<([u8; 16], &[u8])> = Vec::new();
        while let Some(rec) = next(&mut recs)? {
            if rec.tag != wire::tag::ADDRESS {
                return Err(RecErr::Unknown(rec.tag).into());
            }
            let (at, key) = rec.pod_tail::<wire::AddressRec>()?;
            addresses.push((at.namespace, key));
        }
        self.bind(head.dataset)?;
        let (state, _locked) = self.current()?;
        let now = now();
        let done = |code| wire::ReadDone {
            code,
            _r: 0,
            observed_at: now,
            authority: self.authority,
        };
        let mut out = Reply::new();
        if !permits(&head.guard, now)? {
            out.put_pod(wire::tag::READ_DONE, &done(wire::READ_TIME_GUARD_FAILED))?;
            return Ok(out);
        }
        out.put_pod(wire::tag::READ_DONE, &done(wire::READ_VALUES))?;
        for (namespace, key) in addresses {
            // SLOT_NS holds no records: the slot rows live beside them (N11).
            match state.get(namespace, key) {
                Some(value) => {
                    out.put_pod_tail(wire::tag::VALUE, &wire::ValueRec { found: 1, _r: 0 }, value)?
                }
                None => out.put_pod(wire::tag::VALUE, &wire::ValueRec { found: 0, _r: 0 })?,
            }
        }
        Ok(out)
    }

    /// `scan`: SCAN_DONE, ROW* (at most `max_rows`, at most `max_bytes` of key plus value), NEXT when more remain.
    fn scan_page(&self, req: &[u8]) -> Result<Reply, Fail> {
        self.admit(req)?;
        let mut recs = Records::new(req);
        let head = one(&mut recs, wire::tag::SCAN_HEAD)?.pod::<wire::ScanHead>()?;
        let prefix = one(&mut recs, wire::tag::SCAN_PREFIX)?.body;
        let after = if head.flags & wire::SCAN_FLAG_AFTER != 0 {
            Some(one(&mut recs, wire::tag::SCAN_AFTER)?.body)
        } else {
            None
        };
        end(&mut recs)?;
        if head.flags
            & !(wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION | wire::SCAN_FLAG_ALLOW_CHANGE)
            != 0
        {
            return Err(RecErr::Size.into());
        }
        self.bind(head.dataset)?;
        let allow_change = head.flags & wire::SCAN_FLAG_ALLOW_CHANGE != 0;
        let pinned = head.flags & wire::SCAN_FLAG_GENERATION != 0;
        let max_rows = usize::try_from(head.max_rows).unwrap_or(usize::MAX);
        let max_bytes = usize::try_from(head.max_bytes).unwrap_or(usize::MAX);
        if max_rows == 0 || max_bytes == 0 || (!allow_change && after.is_some() && !pinned) {
            return Err(invalid(
                "a scan needs a nonzero page and, when continued, the generation it started at",
            ));
        }
        let (state, _locked) = self.current()?;
        let generation = state.generation(head.namespace)?;
        let mut out = Reply::new();
        if !allow_change && pinned && head.generation != generation {
            out.put_pod(
                wire::tag::SCAN_DONE,
                &wire::ScanDone {
                    code: wire::SCAN_STALE,
                    continuation: wire::SCAN_EXHAUSTED,
                    generation,
                },
            )?;
            return Ok(out);
        }
        // The smallest `max_rows + 1` matching keys, ascending: the page and whether more remain.
        let mut matches: Vec<(&[u8], &[u8])> = Vec::new();
        if let Some(table) = state.records.get(&head.namespace) {
            for (key, value) in table.range::<[u8], _>((Bound::Included(prefix), Bound::Unbounded))
            {
                if !key.starts_with(prefix) {
                    break;
                }
                if after.is_some_and(|a| key.as_slice() <= a) {
                    continue;
                }
                matches.push((key.as_slice(), value.as_slice()));
                if matches.len() > max_rows {
                    break;
                }
            }
        }
        let mut used = 0usize;
        let mut rows = 0usize;
        for (key, value) in &matches {
            let size = key.len().checked_add(value.len()).ok_or_else(limit)?;
            if rows == max_rows || size > max_bytes - used {
                break;
            }
            used += size;
            rows += 1;
        }
        let (page, rest) = matches.split_at(rows);
        let cursor = match (page.last(), rest.is_empty()) {
            (_, true) => None,
            (Some((last, _)), false) => Some(*last),
            (None, false) => {
                return Err(invalid(
                    "one row is larger than the scan's max_bytes, so no page can hold it",
                ))
            }
        };
        out.put_pod(
            wire::tag::SCAN_DONE,
            &wire::ScanDone {
                code: wire::SCAN_PAGE,
                continuation: if cursor.is_some() {
                    wire::SCAN_CONTINUE
                } else {
                    wire::SCAN_EXHAUSTED
                },
                generation,
            },
        )?;
        let mut scratch = SecureVec::new();
        for (key, value) in page {
            slot::write_row(&mut out, &mut scratch, key, value).map_err(|e| match e {
                slot::RowErr::Full(e) => Fail::from(e),
                slot::RowErr::Size | slot::RowErr::Allocation => limit(),
            })?;
        }
        if let Some(last) = cursor {
            out.put(wire::tag::NEXT, last)?;
        }
        Ok(out)
    }

    /// `commit`: STORE-TRANSACTIONS §2.5 M1, one frame written under the file's lock; the answer is its COMMITTED
    /// record. `fp` is the candidate's fingerprint (the digest of the request bytes), `now` the store's UTC, read once
    /// the lock is held.
    fn evaluate(
        &self,
        req: &[u8],
        fp: [u8; 32],
        now: impl FnOnce() -> u64,
    ) -> Result<wire::Committed, Fail> {
        self.admit(req)?;
        let c = slot::try_decode_commit(Records::new(req)).map_err(|e| match e {
            slot::PrepareErr::Commit(CommitErr::Fault(e)) => Fail::from(e),
            slot::PrepareErr::Allocation => limit(),
            slot::PrepareErr::Commit(CommitErr::Refused) => invalid("a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced slot with 0"),
        })?;
        // Step 1: bind to the opened dataset (the slot fields were validated by the decode).
        self.bind(c.head.id.dataset)?;
        let (mut state, _locked) = self.current()?;
        let now = now();
        let answer = |code| wire::Committed {
            code,
            _r: 0,
            observed_at: now,
            authority: self.authority,
        };
        let writer = c.head.id.writer;
        let slotted = match c.head.slot {
            CommitSlot::Slotted { slot: index, seq } => Some((index, seq)),
            CommitSlot::SelfFenced => None,
        };
        // Step 2: the slot record. Replay, STALE and OPID_CONFLICT each write nothing.
        if let Some((index, seq)) = slotted {
            let row = state.slot_row(writer, index);
            match slot::judge(row.as_ref(), seq, &fp) {
                Judgement::Fresh => {}
                Judgement::Stale => return Ok(answer(wire::COMMIT_STALE)),
                Judgement::OpIdConflict => return Ok(answer(wire::COMMIT_OPID_CONFLICT)),
                Judgement::Replay => {
                    return row
                        .map(|row| row.replay(self.authority))
                        .ok_or_else(corrupt)
                }
            }
        }
        // Step 3: fences. Any failure answers FENCED and writes nothing, not even the slot record.
        if !c.head.fences.iter().all(|f| condition_holds(&state, f)) {
            return Ok(answer(wire::COMMIT_FENCED));
        }
        // Step 4: the time guard, then the predicates, are the verdict. Every evaluated verdict is recorded.
        let verdict = if !permits(&c.head.guard, now)? {
            Verdict::TimeGuard
        } else if !c.predicates.iter().all(|p| condition_holds(&state, p)) {
            Verdict::Conflict
        } else {
            Verdict::Applied
        };
        // Step 5: the frame: the slot record, then (an applied verdict only) the mutations and the generation
        // record of each namespace they touch.
        let mut body = Vec::new();
        if let Some((index, seq)) = slotted {
            let row = SlotRow {
                seq,
                fp,
                verdict,
                observed: now,
            };
            body.push(OP_SLOT);
            body.extend_from_slice(&writer);
            body.extend_from_slice(&index.to_le_bytes());
            body.extend_from_slice(&row.encode_packed());
        }
        if verdict == Verdict::Applied {
            for m in &c.mutations {
                match m.tag {
                    wire::MUTATION_PUT => {
                        body.push(OP_PUT);
                        body.extend_from_slice(&m.namespace);
                        put_bytes(&mut body, m.key);
                        put_bytes(&mut body, m.value);
                    }
                    // G1: the store's per-writer delete of every slot record. The decode admits a `SLOT_NS`
                    // mutation only as this range, with the 16-byte writer as its prefix (G2).
                    _ if m.namespace == wire::SLOT_NS => {
                        body.push(OP_CLOSE_WRITER);
                        body.extend_from_slice(
                            &<[u8; 16]>::try_from(m.key).map_err(|_| RecErr::Size)?,
                        );
                    }
                    wire::MUTATION_DELETE => {
                        body.push(OP_DELETE);
                        body.extend_from_slice(&m.namespace);
                        put_bytes(&mut body, m.key);
                    }
                    // The decode admits no other tag than a delete and a range delete.
                    _ => {
                        body.push(OP_DELETE_RANGE);
                        body.extend_from_slice(&m.namespace);
                        put_bytes(&mut body, m.key);
                        body.extend_from_slice(&m.exact_length.to_le_bytes());
                    }
                }
            }
            // The namespaces mutated, each once: a first mutation gets generation 1, every later one advances it.
            let mutated = slot::try_prelude_order(
                c.mutations
                    .iter()
                    .map(|m| (&m.namespace, m.key, slot::Use::Mutation)),
            )
            .map_err(|_| limit())?;
            for (namespace, _) in &mutated {
                let advanced = match state.generation(*namespace)? {
                    u64::MAX => {
                        return Err(invalid("a namespace's generation counter is exhausted"))
                    }
                    n => n + 1,
                };
                body.push(OP_PUT);
                body.extend_from_slice(&wire::GENERATION_NS);
                put_bytes(&mut body, namespace);
                put_bytes(&mut body, &advanced.to_le_bytes());
            }
        }
        if !body.is_empty() {
            let appended = framed(&body)?;
            // A frame a process left cut short is not a frame: drop it before appending.
            if self.file.metadata().map_err(io)?.len() > state.applied {
                self.file.set_len(state.applied).map_err(io)?;
            }
            (&self.file).write_all(&appended).map_err(io)?;
            let before = state.applied;
            state.catch_up(&self.file)?;
            if state.applied != before + appended.len() as u64 {
                return Err(corrupt());
            }
        }
        Ok(answer(verdict.code()))
    }

    /// `clock`: the authoritative UTC for the dataset, as its CLOCK record.
    fn clock_rec(&self, dataset: &[u8], now: u64) -> Result<wire::ClockRec, Fail> {
        self.bind(
            dataset
                .try_into()
                .map_err(|_| invalid("a dataset is 16 bytes"))?,
        )?;
        Ok(wire::ClockRec {
            observed_at: now,
            authority: self.authority,
        })
    }
}

/// A one-record answer.
fn answer<T: busbar_plugin_abi::records::Pod>(tag: u16, record: &T) -> Result<Reply, Fail> {
    let mut reply = Reply::new();
    reply.put_pod(tag, record)?;
    Ok(reply)
}

impl Open for FixtureStore {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settings = config.with(settle)?;
        let fresh = [identity(h)?, identity(h)?, identity(h)?];
        let (file, [dataset, atomic_domain, authority], state) =
            open_file(&settings.path, settings.wait, fresh)?;
        Ok(FixtureStore {
            file,
            dataset,
            atomic_domain,
            authority,
            budget: settings.budget,
            wait: settings.wait,
            state: Mutex::new(state),
        })
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        // No endpoint: the store dials nothing (a local file).
        settle(config).map(drop)
    }

    fn describe(d: &mut Describe<'_>) {
        d.facts(wire::F_BLOCKING_FILE | wire::FB_ATOMIC_COMMIT)
            .schema(SETTINGS_SCHEMA)
            .max_out(OUT_MAX);
    }
}

impl Store for FixtureStore {
    async fn read(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        req.with(|bytes| self.read_values(bytes, || h.now_s()))
    }

    async fn scan(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        req.with(|bytes| self.scan_page(bytes))
    }

    async fn commit(&self, h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
        let done = cand.with(|bytes| {
            // The candidate's fingerprint: the digest of exactly what core sent. A retry of the same candidate is
            // the same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
            let mut digest = Digest::empty();
            h.digest_into(Hash::Sha256, bytes, &mut digest)?;
            let fp = <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
                Fail::failed_because(failed::F_INTERNAL, "the host's SHA-256 is not 32 bytes")
            })?;
            self.evaluate(bytes, fp, || h.now_s())
        })?;
        answer(wire::tag::COMMITTED, &done)
    }

    async fn clock(&self, h: &'static Host, dataset: ChainBytes) -> Result<Reply, Fail> {
        let clock = dataset.with(|bytes| self.clock_rec(bytes, h.now_s()))?;
        answer(wire::tag::CLOCK, &clock)
    }

    fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(wire::tag::INFO, &self.info_rec())?;
        Ok(())
    }
}

#[cfg(test)]
mod bootstrap_tests {
    use super::*;

    #[test]
    fn only_exact_bootstrap_prefixes_can_be_replaced() {
        let identities = [[1; 16], [2; 16], [3; 16]];
        let header = bootstrap(&[], identities).expect("new file");
        for end in 0..header.len() {
            assert_eq!(bootstrap(&header[..end], identities).unwrap(), header);
        }
        for unrelated in [
            b"operator-owned config".as_slice(),
            b"x",
            &[255, 255, 255, 255],
        ] {
            assert!(bootstrap(unrelated, identities).is_err());
        }
        // Valid-looking framing and magic do not authorize guessing another writer's IDs.
        let mut other = header[..21].to_vec();
        other[20] = 9;
        assert!(bootstrap(&other, identities).is_err());
    }
}
