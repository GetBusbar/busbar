// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Record codec: `RecHead`, generic tags, record PODs, reader, and writers.

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};
#[cfg(test)]
use zeroize::Zeroize;

/// Marker bound for record payload structs.
///
/// Implemented explicitly per POD type (and by `kind!` for `pods {}` structs) rather than as a
/// blanket impl. Reads copy via `read_from_prefix` with no alignment requirement; `IntoBytes`
/// rejects padding bytes at compile time.
pub trait Pod: FromBytes + IntoBytes + Immutable + KnownLayout + Copy {}

mechanism! {
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RecHead {
    pub tag: u16,
    pub _r: u16,
    pub len: u32,
} // _r must be 0; else BadRecords

/// Generic tags `0x0000..=0x00FF`. Kind tags occupy `0x0100..=0x4FFF`: call records `0x0100..=0x017F` and
/// `0x0200..=0x3FFF`, describe items `0x0180..=0x01FF` and `0x4000..=0x4FFF`. Unknown tags fault with `UnknownTag`.
pub mod tag {
    /// UTF-8 text whose meaning is set by the preceding record.
    pub const TEXT: u16 = 0x0001;
    /// Body: `FailRec` + UTF-8 detail (at most `FAIL_TEXT_WIRE_MAX` bytes). First record in a
    /// `REFUSED`/`FAILED` answer; may be followed by at most one `ERROR` and (`FAILED` only) at most two `FACT`s.
    pub const FAIL: u16 = 0x0002;
    /// Body: `TokenRec`. Required with `NEED` and first in a session-opening answer.
    pub const TOKEN: u16 = 0x0003;
    /// Body: `NeedRec` + argument bytes.
    pub const NEED: u16 = 0x0004;
    /// Body: `NeedResRec` + result bytes. Host-written only.
    pub const NEED_RES: u16 = 0x0005;
    /// Body: `FactRec`.
    pub const FACT: u16 = 0x0006;
    /// Body: `FactTextRec` + UTF-8 value.
    pub const FACT_TEXT: u16 = 0x0007;
    /// Body: `PairRec` + name + value.
    pub const PAIR: u16 = 0x0008;
    /// Body: `InstanceRec`. Final answer of an `open` chain only.
    pub const INSTANCE: u16 = 0x0009;
    /// Canonicalized UTF-8 JSON settings bag in a non-`DRY_RUN` `open` final answer after `INSTANCE`
    /// when the input bag used an older shape, or in a `check` answer under `FMT_CHECK_SETTLES` (tag `0x000A` is
    /// permanently retired).
    pub const CONFIG: u16 = 0x000B;
    /// Body: `CoreCfgRec` + name + JSON value. Core-owned config extracted from legacy plugin settings;
    /// allowed only after `CONFIG`, in a non-`DRY_RUN` `open` final answer or, under `FMT_CHECK_SETTLES`, a `check` answer.
    pub const CORE_CFG: u16 = 0x000C;
    /// Body: `U32Rec` plugin error number (`D_ERRORS`). Optional display-only record directly after `FAIL`.
    pub const ERROR: u16 = 0x000D;
    /// Shared cross-kind vocabulary tags re-exported from `crate::vocab`.
    pub use crate::vocab::conversation1::tag::*;
    pub use crate::vocab::head1::tag::*;
    pub use crate::vocab::identity1::tag::*;
    /// Describe items (only in a describe answer).
    pub const D_METHODS: u16 = 0x0040; // MaskRec: callable method bits
    pub const D_FACTS: u16 = 0x0041; // MaskRec: kind fact bits
    pub const D_SCHEMA: u16 = 0x0042; // UTF-8 JSON Schema of the config
    pub const D_MAX_OUT: u16 = 0x0043; // U64Rec, clamped by core
    pub const D_CEILING: u16 = 0x0044; // CeilingRec, clamped by core
    /// RFC 6901 JSON Pointer (`*` = every array element or object member) marking a secret reference rewritten to `{"$secret": n}`.
    pub const D_SECRET_PATH: u16 = 0x0045;
    /// RFC 6901 JSON Pointer marking a PEM trust anchor rewritten to `{"$trust": n}`.
    pub const D_TRUST_PATH: u16 = 0x0046;
    /// Permanently retired generic describe tags moved into kind-specific ranges; always fault.
    pub const RETIRED: [u16; 4] = [0x0048, 0x004A, 0x004B, 0x004D];
    /// RFC 6901 JSON Pointer for a reference-capable plain value resolved to plaintext before `check`/`open`.
    pub const D_REF_PATH: u16 = 0x0049;

    /// Strictly ascending `u16` LE plugin error numbers (`1..=256` entries, each `1..=9999`).
    /// Invalid lists are dropped without rejecting the image.
pub const D_ERRORS: u16 = 0x004C;

    /// Body: `FormatsRec` declaring settings/data format versions and capability flags (`FMT_*`).
    pub const D_FORMATS: u16 = 0x004E;

    /// Body: `EndpointPathRec` + RFC 6901 JSON Pointer (`<= 8` tokens, `<= 256` bytes, at most one `*`,
    /// non-overlapping, at most `ENDPOINT_PATH_MAX` items). `FETCH` positions authorize private-reach
    /// endpoints; `BROWSER_REDIRECT` positions declare browser redirect origins and grant no dial reach.
    pub const D_ENDPOINT_PATH: u16 = 0x004F;

    /// Describe: metric declaration (`MetricDecl` + nested `TEXT` name, help, and label keys).
    pub const D_METRIC: u16 = 0x0047;
    /// Answer: metric observation (`MetricObs` + nested `PAIR` label values in declared key order).
    pub const METRIC: u16 = 0x0060;
    /// Describe: declared ledger unit name (`[a-z0-9_.:]{1,64}`, at most `ledger::THINGS_MAX`, unique).
    pub const D_LEDGER: u16 = 0x0050;
    /// Describe: named sum over `1..=64` declared `D_LEDGER` units (length-prefixed strings, at most `ledger::SUMS_MAX`).
    pub const D_LEDGER_SUM: u16 = 0x0051;
    /// Answer: `LedgerRec` + unit name stating the cumulative running total in millionths (latest wins, never additive).
    pub const LEDGER: u16 = 0x0061;
    /// Answer: single `ledger::LU_*` byte signaling that ledger data could not be read; at most once per answer.
    pub const LEDGER_UNREAD: u16 = 0x0062;
    /// Answer: core 2.3 flat `AnswerSlab` header + typed slot lists + arena + optional `ext_at` tail.
    pub const ANSWER_SLAB: u16 = 0x0063;
    /// Atomic record commit: nested `REC_PRED*` then `REC_PUT*`/`REC_DEL*`.
    pub const REC_PRED: u16 = 0x0068; // RecPredRec + key + expected value (PRED_EQUALS only)
    pub const REC_PUT: u16 = 0x0069; // RecPutRec + key + value
    pub const REC_DEL: u16 = 0x006A; // RecDelRec + key
    /// `check` answer: `EndpointRec` + destination tail (`<= 16` items, dest `<= 2048` bytes).
    pub const ENDPOINT: u16 = 0x0075;
    /// `narrate` answer (`OPEN_DRY_RUN | OPEN_NARRATE`): `BootLineRec` + UTF-8 line. Requires `FMT_NARRATES`.
    pub const BOOT_LINE: u16 = 0x0076;
    /// `health` answer: `HealthRec` + optional UTF-8 reason (`<= HEALTH_REASON_MAX` bytes).
    pub const HEALTH: u16 = 0x0077;
}
/// `D_ENDPOINT_PATH` header (`purpose`: `endpoint_purpose::*`, `_r` must be 0), followed by the JSON Pointer.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct EndpointPathRec {
    pub purpose: u32,
    pub _r: u32,
}
pub const ENDPOINT_PATH_MAX: usize = 16;
/// Purpose of a host referenced by a `D_ENDPOINT_PATH` position.
pub mod endpoint_purpose {
    /// Dialed by core for the instance; grants private-reach eligibility for operator-configured hosts.
    pub const FETCH: u32 = 1;
    /// Browser redirect origin; never dialed by core and grants no reach.
    pub const BROWSER_REDIRECT: u32 = 2;
}
/// `BOOT_LINE` header (`kind`: `BOOT_LINE_STDERR` or `BOOT_LINE_INFO`, `_r` must be 0).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct BootLineRec {
    pub kind: u32,
    pub _r: u32,
}
pub const BOOT_LINE_STDERR: u32 = 1;
pub const BOOT_LINE_INFO: u32 = 2;
/// `HEALTH` header (`state`: `HEALTH_OK`, `HEALTH_DEGRADED`, or `HEALTH_DOWN`; `_r` must be 0), followed by optional reason.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct HealthRec {
    pub state: u32,
    pub _r: u32,
}
pub const HEALTH_OK: u32 = 0;
pub const HEALTH_DEGRADED: u32 = 1;
pub const HEALTH_DOWN: u32 = 2;
pub const HEALTH_REASON_MAX: usize = 256;
/// `drain` call header specifying the close deadline in milliseconds.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct DrainHead {
    pub deadline_ms: u64,
}
/// `ENDPOINT` header: `op` is `need::op::OPEN | FETCH`; `flags` uses `NeedRec.flags` (`0x200` retired).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct EndpointRec {
    pub op: u32,
    pub flags: u32,
}

/// JSON Schemas a plugin embeds in its D_SCHEMA at every D_SECRET_PATH / D_TRUST_PATH position.
pub const SECRET_SCHEMA: &str = r#"{"type":"object","required":["$secret"],"properties":{"$secret":{"type":"integer","minimum":1,"maximum":65535}},"additionalProperties":false}"#;
pub const TRUST_SCHEMA: &str = r#"{"type":"object","required":["$trust"],"properties":{"$trust":{"type":"integer","minimum":1,"maximum":65535}},"additionalProperties":false}"#;
pub const DEST_SCHEMA: &str = r#"{"type":"object","required":["$dest"],"properties":{"$dest":{"type":"integer","minimum":1,"maximum":65535}},"additionalProperties":false}"#;

#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct FailRec {
    pub status: u32,
    pub code: u32,
}
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct TokenRec {
    pub token: u64,
}
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct FactRec {
    pub key: u32,
    pub _r: u32,
    pub value: u64,
}
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct FactTextRec {
    pub key: u32,
    pub _r: u32,
}
/// Pair shape: PairRec, then `name_len` bytes of name, then the value (the rest of the body).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct PairRec {
    pub name_len: u32,
    pub _r: u32,
}
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct InstanceRec {
    pub inst: u64,
} // opaque; the host stores it and never dereferences it
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct U32Rec {
    pub value: u32,
    pub _r: u32,
}
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct U64Rec {
    pub value: u64,
}
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct MaskRec {
    pub mask: u64,
}
/// `D_FORMATS` body: current and oldest supported settings/data format versions (`flags`: `FMT_*`, `_r`: 0).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct FormatsRec {
    pub settings: u32,
    pub settings_oldest: u32,
    pub data: u32,
    pub data_oldest: u32,
    pub flags: u32,
    pub _r: u32,
}
/// Allows `check` to emit `CONFIG` and `CORE_CFG` records via `settled`.
pub const FMT_CHECK_SETTLES: u32 = 1 << 1;
/// Declares support for `narrate` (`OPEN_DRY_RUN | OPEN_NARRATE`) returning `BOOT_LINE` records.
pub const FMT_NARRATES: u32 = 1 << 2;
pub const FMT_KNOWN: u32 = FMT_CHECK_SETTLES | FMT_NARRATES;
/// Per-method execution ceiling (`method`: one `M_*` bit or `CEIL_OPEN`; `micros` clamped by core).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CeilingRec {
    pub method: u64,
    pub micros: u64,
}
/// Cold-chain ceiling selector outside kind method bits `0..=55` (`1 << 61` is retired).
pub const CEIL_OPEN: u64 = 1 << 57;
/// `D_METRIC` header (`kind`: `MX_COUNTER | MX_GAUGE | MX_SUMMARY`).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct MetricDecl {
    pub id: u32,
    pub kind: u32,
}
/// `METRIC` observation header (`op`: `MX_ADD | MX_SET | MX_OBSERVE`; non-finite `value` is dropped).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct MetricObs {
    pub id: u32,
    pub op: u32,
    pub value: f64,
}
/// `LEDGER` header: cumulative total in millionths of a unit for the unit named in the tail.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct LedgerRec {
    pub total_micros: u64,
}
/// Ledger constants, unread reasons, bounds, and unit-name validator.
pub mod ledger {
    /// Millionths per unit.
    pub const MICROS: u64 = 1_000_000;
    pub const LU_UNREADABLE: u8 = 1;
    pub const LU_TRUNCATED: u8 = 2;
    pub const THING_MAX: usize = 64;
    pub const THINGS_MAX: usize = 64;
    pub const SUMS_MAX: usize = 16;
    /// Validates a unit name against `[a-z0-9_.:]{1,64}`.
    #[must_use]
    pub const fn valid_thing(thing: &str) -> bool {
        let b = thing.as_bytes();
        if b.is_empty() || b.len() > THING_MAX {
            return false;
        }
        let mut i = 0;
        while i < b.len() {
            if !matches!(b[i], b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b':') {
                return false;
            }
            i += 1;
        }
        true
    }
}
/// `REC_PRED` header (`flags`: `PRED_*` + optional `REC_CALLER`), followed by key and expected value (`PRED_EQUALS`).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RecPredRec {
    pub flags: u32,
    pub key_len: u32,
}
/// `REC_PUT` header (`ttl_s == 0` means no expiry), followed by key and value.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RecPutRec {
    pub flags: u32,
    pub key_len: u32,
    pub ttl_s: u64,
}
/// `REC_DEL` header (`flags`: optional `REC_CALLER`), followed by key.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RecDelRec {
    pub flags: u32,
    pub _r: u32,
}
/// `CORE_CFG` header (`section`: `core_cfg::*`), followed by `name` (`[a-z0-9_.-]{1,64}`; empty for `LIMITS` and `LIFT`) and JSON value.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CoreCfgRec {
    pub section: u32,
    pub name_len: u32,
}
/// Core-owned config sections emitted by `CORE_CFG` during settings migration (`5` and `6` are retired).
pub mod core_cfg {
    pub const UPSTREAM: u32 = 1;
    pub const TRUST_APPROVAL: u32 = 2;
    pub const ROUTE_MEDIA: u32 = 3;
    pub const LIMITS: u32 = 4;
    /// RFC 6901 pointer into `CONFIG` naming a legacy literal secret for core to lift to a private file.
    pub const LIFT: u32 = 7;
}
pub mod metric {
    pub const MX_COUNTER: u32 = 1;
    pub const MX_GAUGE: u32 = 2;
    pub const MX_SUMMARY: u32 = 3;
    pub const MX_ADD: u32 = 1;
    pub const MX_SET: u32 = 2;
    pub const MX_OBSERVE: u32 = 3;
}
/// Atomic record commit flags and outcome codes (at most `MAX_OPS` records per commit).
pub mod commit {
    pub const PRED_ABSENT: u32 = 1;
    pub const PRED_PRESENT: u32 = 2;
    pub const PRED_EQUALS: u32 = 3;
    pub const PRED_MASK: u32 = 0xF;
    pub const REC_CALLER: u32 = 0x100;
    pub const MAX_OPS: u32 = 64;
    pub const APPLIED: u32 = 1;
    pub const CONFLICT: u32 = 2;
}
}

macro_rules! impl_pod {
    ($($t:ty),* $(,)?) => { $(impl Pod for $t {})* };
}
impl_pod!(
    RecHead,
    EndpointRec,
    EndpointPathRec,
    BootLineRec,
    HealthRec,
    DrainHead,
    FailRec,
    TokenRec,
    FactRec,
    FactTextRec,
    PairRec,
    InstanceRec,
    U32Rec,
    U64Rec,
    MaskRec,
    FormatsRec,
    CeilingRec,
    MetricDecl,
    MetricObs,
    LedgerRec,
    RecPredRec,
    RecPutRec,
    RecDelRec,
    CoreCfgRec,
    crate::need::NeedRec,
    crate::need::NeedResRec,
    crate::need::DirFacts,
    crate::versions::EngineVersion,
);

/// Helpers for emitting `CONFIG` and `CORE_CFG` records from `Open::settled`.
pub mod settled {
    use zerocopy::IntoBytes;

    use super::{CoreCfgRec, Full, Out, put_parts, tag};

    /// Writes a canonicalized UTF-8 JSON settings bag (`CONFIG`).
    pub fn config(w: &mut Out<'_>, bag: &[u8]) -> Result<(), Full> {
        put_parts(w, tag::CONFIG, &[bag])
    }
    /// Writes a `CORE_CFG` fragment for `section` (`core_cfg::*`).
    pub fn core_cfg(
        w: &mut Out<'_>,
        section: u32,
        name: &str,
        value_json: &[u8],
    ) -> Result<(), Full> {
        let head = CoreCfgRec {
            section,
            name_len: u32::try_from(name.len()).map_err(|_| Full)?,
        };
        put_parts(
            w,
            tag::CORE_CFG,
            &[head.as_bytes(), name.as_bytes(), value_json],
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecErr {
    Truncated,
    Reserved,
    Size,
    Utf8,
    Unknown(u16),
}

const ALIGN: usize = 8;
const HEAD: usize = size_of::<RecHead>();
const ZEROS: [u8; ALIGN] = [0; ALIGN];
const REPLY_CAP: usize = 16 << 20;
const REPLY_MIN: usize = 256;

/// Reads an unaligned POD prefix and returns it with the remaining tail slice.
pub fn read_prefix<T: Pod>(bytes: &[u8]) -> Option<(T, &[u8])> {
    T::read_from_prefix(bytes).ok()
}

/// Total wire size of a record with `len` body bytes, padded to an 8-byte boundary.
pub const fn record_size(len: usize) -> Option<usize> {
    match HEAD.checked_add(len) {
        Some(n) => match n.checked_add(ALIGN - 1) {
            Some(n) => Some(n & !(ALIGN - 1)),
            None => None,
        },
        None => None,
    }
}

#[derive(Clone, Copy)]
pub struct Records<'a> {
    bytes: &'a [u8],
    at: usize,
    fused: bool,
}
impl<'a> Records<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Records {
            bytes,
            at: 0,
            fused: false,
        }
    }
    /// Unread trailing bytes starting at the next record.
    pub fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }
    /// Bounds-checked framing iterator; fuses after the first error.
    ///
    /// Validates `_r == 0`, length bounds, and zero padding. Unknown tags are left to the caller's decoder.
    #[inline]
    pub fn next_rec(&mut self) -> Option<Result<Rec<'a>, RecErr>> {
        if self.fused || self.at >= self.bytes.len() {
            return None;
        }
        match Self::split(&self.bytes[self.at..]) {
            Ok((rec, used)) => {
                self.at += used;
                Some(Ok(rec))
            }
            Err(e) => {
                self.fused = true;
                Some(Err(e))
            }
        }
    }
    /// The pairs among these records, each name still raw ([`Rec::pair_bytes`]). Every record is framed and checked as
    /// [`Self::next_rec`] does; one of another tag is passed over.
    #[inline]
    pub const fn pairs(self) -> Pairs<'a> {
        Pairs(self)
    }
    /// The first record of `rest` and the bytes it takes, padding included.
    #[inline]
    fn split(rest: &'a [u8]) -> Result<(Rec<'a>, usize), RecErr> {
        let (head, _) = RecHead::read_from_prefix(rest).map_err(|_| RecErr::Truncated)?;
        if head._r != 0 {
            return Err(RecErr::Reserved);
        }
        let len = usize::try_from(head.len).map_err(|_| RecErr::Truncated)?;
        let size = record_size(len).ok_or(RecErr::Truncated)?;
        let record = rest.get(..size).ok_or(RecErr::Truncated)?;
        let (body, padding) = record[HEAD..].split_at(len);
        if padding.iter().any(|&byte| byte != 0) {
            return Err(RecErr::Reserved);
        }
        Ok((
            Rec {
                tag: head.tag,
                body,
            },
            size,
        ))
    }
}
impl<'a> Iterator for Records<'a> {
    type Item = Result<Rec<'a>, RecErr>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.next_rec()
    }
}

/// The pairs of a record run ([`Records::pairs`]): `(name, value)`, the name not yet read as text.
#[derive(Clone, Copy)]
pub struct Pairs<'a>(Records<'a>);
impl<'a> Iterator for Pairs<'a> {
    type Item = Result<(&'a [u8], &'a [u8]), RecErr>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.0.next_rec()? {
                Ok(rec) if rec.tag == tag::PAIR => return Some(rec.pair_bytes()),
                Ok(_) => {}
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Rec<'a> {
    pub tag: u16,
    pub body: &'a [u8],
}
impl<'a> Rec<'a> {
    /// Body must be exactly size_of::<T>(). Copies (zerocopy's `read_from_bytes`), so alignment never matters.
    pub fn pod<T: Pod>(&self) -> Result<T, RecErr> {
        T::read_from_bytes(self.body).map_err(|_| RecErr::Size)
    }
    /// Body is T followed by a tail.
    pub fn pod_tail<T: Pod>(&self) -> Result<(T, &'a [u8]), RecErr> {
        T::read_from_prefix(self.body).map_err(|_| RecErr::Size)
    }
    pub fn text(&self) -> Result<&'a str, RecErr> {
        core::str::from_utf8(self.body).map_err(|_| RecErr::Utf8)
    }
    /// Pair shape with the name still raw bytes, for a reader that looks a name up before it reads it as text. The
    /// checks are [`Self::pair`]'s, in the same order, but for the last: whether the name is UTF-8 is the caller's to ask.
    #[inline]
    pub fn pair_bytes(&self) -> Result<(&'a [u8], &'a [u8]), RecErr> {
        let (head, tail) = self.pod_tail::<PairRec>()?;
        if head._r != 0 {
            return Err(RecErr::Reserved);
        }
        let name_len = usize::try_from(head.name_len).map_err(|_| RecErr::Size)?;
        tail.split_at_checked(name_len).ok_or(RecErr::Size)
    }
    /// Pair shape.
    #[inline]
    pub fn pair(&self) -> Result<(&'a str, &'a [u8]), RecErr> {
        let (name, value) = self.pair_bytes()?;
        let name = core::str::from_utf8(name).map_err(|_| RecErr::Utf8)?;
        Ok((name, value))
    }
    /// The body read as nested records.
    pub fn nested(&self) -> Records<'a> {
        Records::new(self.body)
    }
}

/// Output buffer capacity or `Reply` cap (16 MiB) exceeded.
///
/// On error the sync shim zeroes `[0, out.len)` before writing `FAIL` into the initial `>= 4 KiB` buffer.
#[derive(Clone, Copy, Debug)]
pub struct Full;

pub trait Writer {
    fn put(&mut self, tag: u16, body: &[u8]) -> Result<(), Full>;
    /// One atomic record from borrowed body segments, without collecting or copying them first.
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full>;
    /// One atomic record for proven-public non-secret payloads (e.g. `WIRE_PAYLOAD`); defaults to [`Self::put_parts`].
    fn put_parts_plain(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        self.put_parts(tag, parts)
    }
    /// One atomic record of a caller's payload whose tag alone does not say so: copied
    /// in custody, so a buffer that owns it wipes it. Defaults to [`Self::put_parts`].
    fn put_parts_secret(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        self.put_parts(tag, parts)
    }
    /// A POD prefix followed by nested records. Full or unwind rolls back the whole outer record and wipes it, but
    /// for a `Reply` or an `Appender` that holds no secret, which only cuts it off.
    fn put_pod_nested<T: Pod>(
        &mut self,
        tag: u16,
        prefix: &T,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full>;

    /// Write a nested reply directly into the destination, retaining the standalone reply
    /// size limit for the nested records even when the destination has more room.
    fn put_pod_nested_reply<T: Pod>(
        &mut self,
        tag: u16,
        prefix: &T,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.put_pod_nested(tag, prefix, |nested| {
            let limit = nested.w.written().saturating_add(REPLY_CAP);
            let mut writer = BoundedReply {
                parent: nested.w,
                limit,
            };
            fill(&mut Nested { w: &mut writer })
        })
    }

    /// One flat body of little-endian u32 words. Any failed push, caller error or unwind
    /// rolls back this record, including when `fill` ignores a failed push.
    fn put_u32s(
        &mut self,
        tag: u16,
        fill: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
    ) -> Result<(), Full>;
    fn put_pod<T: Pod>(&mut self, tag: u16, v: &T) -> Result<(), Full>;
    fn put_pod_tail<T: Pod>(&mut self, tag: u16, v: &T, tail: &[u8]) -> Result<(), Full>;
    fn put_text(&mut self, tag: u16, s: &str) -> Result<(), Full>;
    /// Atomically appends all records of `records`, checking total room first.
    ///
    /// Fails closed by default so non-overriding writers never leave a partial append.
    fn put_records(&mut self, _records: &Reply) -> Result<(), Full> {
        Err(Full)
    }
    fn put_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full>;
    fn put_fact(&mut self, key: u32, value: u64) -> Result<(), Full>;
    fn put_fact_text(&mut self, key: u32, value: &str) -> Result<(), Full>;
    /// Writes a `METRIC` observation with label values in declared key order (empty-named nested `PAIR`s).
    fn put_metric(&mut self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), Full>;
    /// Writes a `LEDGER` running total in millionths of a unit (latest wins, never additive).
    fn put_ledger(&mut self, thing: &str, total_micros: u64) -> Result<(), Full> {
        self.put_pod_tail(tag::LEDGER, &LedgerRec { total_micros }, thing.as_bytes())
    }
    /// Writes a `LEDGER_UNREAD` marker (`reason`: `ledger::LU_*`).
    fn put_ledger_unread(&mut self, reason: u8) -> Result<(), Full> {
        self.put(tag::LEDGER_UNREAD, &[reason])
    }
    /// Writes a record whose body is nested records. The head's len is back-patched.
    /// Full or unwind rolls back the whole record, as [`Self::put_pod_nested`] does.
    fn put_nested(
        &mut self,
        tag: u16,
        f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full>;
    /// Internal hook allowing `AnswerSlab` to write directly into a `RawWrite` sink with
    /// Q24 custody separation.
    #[cfg(feature = "answer-slab")]
    #[doc(hidden)]
    fn __put_slab(&mut self, _slab: &crate::slab::SlabBuilder<'_>) -> Result<(), Full> {
        Err(Full)
    }
}

/// Tags whose payload may carry secrets, credentials, or header values requiring a
/// custody copy ([`crate::secure::copy_bytes`]) and drop-time wiping.
pub(crate) const fn secret_tag(tag: u16) -> bool {
    matches!(
        tag,
        tag::PAIR
            | tag::NEED
            | tag::NEED_RES
            | tag::CONFIG
            | tag::CORE_CFG
            | tag::H_PATH
            | tag::H_SEALED_PAIR
            | tag::H_SEALED_QUERY
            | tag::REC_PRED
            | tag::REC_PUT
            | crate::secret::tag::VALUE
            | crate::auth::tag::STATE
            | crate::auth::tag::SET_HEADER
            | crate::auth::tag::SET_QUERY
            | crate::auth::tag::GRANT_UPDATE
            | crate::auth::tag::GRANT
            | crate::auth::tag::CHAIN_SEED
            | crate::auth::tag::FR_OUT
            | crate::auth::tag::FR_CHAIN_NEXT
            | crate::auth::tag::L_STATE
            | crate::auth::tag::L_PASSWORD
            | crate::auth::tag::L_PRIOR_GRANT
            | crate::store::tag::VALUE
            | crate::store::tag::ROW
            | crate::plane::tag::I_ISSUED
            | crate::hook::tag::P_FIELD
            | crate::plane::tag::COMMIT
            | crate::plane::tag::CHANNEL
            | crate::plane::tag::PUSH_TARGET
            | crate::transport::tag::EVENT_KEYING
            // STREAM_HEAD shares 0x0105 with auth::STATE; STREAM_TRAILERS shares 0x0109 with auth::GRANT_UPDATE.
            | crate::transport::tag::WIRE_PART
    )
}

/// Byte sink backing `Writer` implementations (`truncate` takes back any partially written record).
pub(crate) trait RawWrite {
    fn written(&self) -> usize;
    fn room(&mut self, need: usize) -> Result<(), Full>;
    fn append(&mut self, bytes: &[u8]);
    /// Byte-wise custody copy via `secure::copy_bytes`, marking the sink for drop-time wiping.
    fn append_secret(&mut self, bytes: &[u8]);
    fn patch(&mut self, at: usize, bytes: &[u8]);
    /// Resets the end offset to `len` and zeroes `[len, written)`; a `Reply` or an `Appender` that
    /// holds no secret only cuts those bytes off.
    fn truncate(&mut self, len: usize);
}

/// A reply-sized window in the enclosing output. Offsets remain those of the parent
/// so nested record guards can patch and roll back without translating them.
struct BoundedReply<'a> {
    parent: &'a mut dyn RawWrite,
    limit: usize,
}

impl RawWrite for BoundedReply<'_> {
    fn written(&self) -> usize {
        self.parent.written()
    }
    fn room(&mut self, need: usize) -> Result<(), Full> {
        if need > self.limit.saturating_sub(self.written()) {
            return Err(Full);
        }
        self.parent.room(need)
    }
    fn append(&mut self, bytes: &[u8]) {
        self.parent.append(bytes);
    }
    fn append_secret(&mut self, bytes: &[u8]) {
        self.parent.append_secret(bytes);
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        self.parent.patch(at, bytes);
    }
    fn truncate(&mut self, len: usize) {
        self.parent.truncate(len);
    }
}

/// The flat word body of one record. A failed push poisons the enclosing write.
pub struct U32s<'a> {
    w: &'a mut dyn RawWrite,
    body: &'a mut usize,
    failed: &'a mut bool,
}

impl U32s<'_> {
    pub fn push(&mut self, value: u32) -> Result<(), Full> {
        if *self.failed {
            return Err(Full);
        }
        let next = self
            .body
            .checked_add(4)
            .filter(|&len| u32::try_from(len).is_ok());
        let Some(next) = next else {
            *self.failed = true;
            return Err(Full);
        };
        if self.w.room(4).is_err() {
            *self.failed = true;
            return Err(Full);
        }
        self.w.append(&value.to_le_bytes());
        *self.body = next;
        Ok(())
    }
}

/// Lives outside the user callback, so dropping or forgetting its borrowed writer cannot commit.
struct RecordGuard<'a> {
    w: &'a mut dyn RawWrite,
    start: usize,
    committed: bool,
}

impl Drop for RecordGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.w.truncate(self.start);
        }
    }
}

pub(crate) fn put_u32s_in(
    w: &mut dyn RawWrite,
    tag: u16,
    fill: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
) -> Result<(), Full> {
    let start = w.written();
    let patch_at = start
        .checked_add(core::mem::offset_of!(RecHead, len))
        .ok_or(Full)?;
    start.checked_add(HEAD).ok_or(Full)?;
    w.room(HEAD)?;
    let mut record = RecordGuard {
        w,
        start,
        committed: false,
    };
    record.w.append(RecHead { tag, _r: 0, len: 0 }.as_bytes());
    let mut body = 0;
    let mut failed = false;
    fill(&mut U32s {
        w: &mut *record.w,
        body: &mut body,
        failed: &mut failed,
    })?;
    if failed {
        return Err(Full);
    }
    let len = u32::try_from(body).map_err(|_| Full)?;
    let size = record_size(body).ok_or(Full)?;
    start.checked_add(size).ok_or(Full)?;
    let padding = size - HEAD - body;
    record.w.room(padding)?;
    record.w.append(&ZEROS[..padding]);
    record.w.patch(patch_at, len.as_bytes());
    record.committed = true;
    Ok(())
}

/// One whole record from `parts` (the body, back to back), or Full with nothing written.
macro_rules! rec_one { ($($i:item)*) => { $($i)* }; }

rec_one! {
    #[inline] pub(crate) fn put_parts<W: RawWrite + ?Sized>(w: &mut W, tag: u16, parts: &[&[u8]]) -> Result<(), Full> { put_parts_mode(w, tag, parts.iter().copied(), secret_tag(tag)) }
    #[inline] pub(crate) fn put_parts_plain<W: RawWrite + ?Sized>(w: &mut W, tag: u16, parts: &[&[u8]]) -> Result<(), Full> { put_parts_mode(w, tag, parts.iter().copied(), false) }
    #[inline] pub(crate) fn put_parts_secret<W: RawWrite + ?Sized>(w: &mut W, tag: u16, parts: &[&[u8]]) -> Result<(), Full> { put_parts_mode(w, tag, parts.iter().copied(), true) }
    #[inline] pub(crate) fn put_parts_iter<'a, W: RawWrite + ?Sized>(w: &mut W, tag: u16, parts: impl Iterator<Item = &'a [u8]> + Clone) -> Result<(), Full> { put_parts_mode(w, tag, parts, secret_tag(tag)) }
    #[inline] fn put_parts_mode<'a, W: RawWrite + ?Sized>(w: &mut W, tag: u16, parts: impl Iterator<Item = &'a [u8]> + Clone, secret: bool) -> Result<(), Full> { let len = parts.clone().try_fold(0usize, |len, part| len.checked_add(part.len())).ok_or(Full)?; let head = RecHead { tag, _r: 0, len: u32::try_from(len).map_err(|_| Full)? }; let size = record_size(len).ok_or(Full)?; w.room(size)?; w.append(head.as_bytes()); if secret { for part in parts { w.append_secret(part); } } else { for part in parts { w.append(part); } } w.append(&ZEROS[..size - HEAD - len]); Ok(()) }
}

/// Atomically appends all bytes of `records` after verifying room so `Full` leaves `w` untouched.
pub(crate) fn put_records_in<W: RawWrite + ?Sized>(w: &mut W, records: &Reply) -> Result<(), Full> {
    let bytes = records.as_bytes();
    w.room(bytes.len())?;
    if records.secret {
        w.append_secret(bytes);
    } else {
        w.append(bytes);
    }
    Ok(())
}

/// Starts a record whose body is `fixed` and then whatever the caller appends; `close_record` back-patches the
/// length. Returns the record's start.
fn open_record<W: RawWrite + ?Sized>(w: &mut W, tag: u16, fixed: &[u8]) -> Result<usize, Full> {
    let start = w.written();
    w.room(HEAD.checked_add(fixed.len()).ok_or(Full)?)?;
    w.append(RecHead { tag, _r: 0, len: 0 }.as_bytes());
    if secret_tag(tag) {
        w.append_secret(fixed);
    } else {
        w.append(fixed);
    }
    Ok(start)
}

/// Pads the record opened at `start` and writes its length into its head.
fn close_record<W: RawWrite + ?Sized>(w: &mut W, start: usize) -> Result<(), Full> {
    let len = w.written() - start - HEAD;
    let len32 = u32::try_from(len).map_err(|_| Full)?;
    let padding = record_size(len).ok_or(Full)? - HEAD - len;
    w.room(padding)?;
    w.append(&ZEROS[..padding]);
    w.patch(
        start + core::mem::offset_of!(RecHead, len),
        len32.as_bytes(),
    );
    Ok(())
}

/// Writes a nested record; `Full` or unwind cuts the partial record off (`RawWrite::truncate`).
pub(crate) fn put_nested_in(
    w: &mut dyn RawWrite,
    tag: u16,
    f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
) -> Result<(), Full> {
    put_prefixed_nested_in(w, tag, &[], f)
}

pub(crate) fn put_prefixed_nested_in(
    w: &mut dyn RawWrite,
    tag: u16,
    prefix: &[u8],
    f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
) -> Result<(), Full> {
    let start = w.written();
    let mut record = RecordGuard {
        w,
        start,
        committed: false,
    };
    open_record(&mut *record.w, tag, prefix)?;
    f(&mut Nested { w: &mut *record.w })?;
    close_record(&mut *record.w, start)?;
    record.committed = true;
    Ok(())
}

#[inline]
pub(crate) fn put_pair_in<W: RawWrite + ?Sized>(
    w: &mut W,
    tag: u16,
    name: &str,
    value: &[u8],
) -> Result<(), Full> {
    let head = PairRec {
        name_len: u32::try_from(name.len()).map_err(|_| Full)?,
        _r: 0,
    };
    put_parts(w, tag, &[head.as_bytes(), name.as_bytes(), value])
}

pub(crate) fn put_fact_in<W: RawWrite + ?Sized>(
    w: &mut W,
    key: u32,
    value: u64,
) -> Result<(), Full> {
    put_parts(w, tag::FACT, &[FactRec { key, _r: 0, value }.as_bytes()])
}

pub(crate) fn put_fact_text_in<W: RawWrite + ?Sized>(
    w: &mut W,
    key: u32,
    value: &str,
) -> Result<(), Full> {
    put_parts(
        w,
        tag::FACT_TEXT,
        &[FactTextRec { key, _r: 0 }.as_bytes(), value.as_bytes()],
    )
}

pub(crate) fn put_metric_in<W: RawWrite + ?Sized>(
    w: &mut W,
    id: u32,
    op: u32,
    value: f64,
    labels: &[&str],
) -> Result<(), Full> {
    let obs = MetricObs { id, op, value };
    let start = open_record(w, tag::METRIC, obs.as_bytes())?;
    let filled = labels
        .iter()
        .try_for_each(|label| put_pair_in(w, tag::PAIR, "", label.as_bytes()));
    let done = filled.and_then(|()| close_record(w, start));
    if done.is_err() {
        w.truncate(start);
    }
    done
}

/// The `Writer` methods of any buffer over its `RawWrite` (`Nested`, `Out`, `Fixed`, `Reply`, `Appender`,
/// `HostOut`): one body, so every writer frames records the same way.
macro_rules! raw_writer_methods {
    ($self:ident => $w:expr) => {
        fn put_records(&mut $self, r: &crate::records::Reply) -> Result<(), crate::records::Full> { crate::records::put_records_in($w, r) }
        fn put_parts(&mut $self, tag: u16, p: &[&[u8]]) -> Result<(), crate::records::Full> { crate::records::put_parts($w, tag, p) }
        fn put_parts_plain(&mut $self, tag: u16, p: &[&[u8]]) -> Result<(), crate::records::Full> { crate::records::put_parts_plain($w, tag, p) }
        fn put_parts_secret(&mut $self, tag: u16, p: &[&[u8]]) -> Result<(), crate::records::Full> { crate::records::put_parts_secret($w, tag, p) }
        fn put_pod_nested<T: crate::records::Pod>(&mut $self, tag: u16, prefix: &T, fill: impl FnOnce(&mut crate::records::Nested<'_>) -> Result<(), crate::records::Full>) -> Result<(), crate::records::Full> { crate::records::put_prefixed_nested_in($w, tag, prefix.as_bytes(), fill) }
        fn put(&mut $self, tag: u16, body: &[u8]) -> Result<(), crate::records::Full> { crate::records::put_parts($w, tag, &[body]) }
        fn put_u32s(&mut $self, tag: u16, fill: impl FnOnce(&mut crate::records::U32s<'_>) -> Result<(), crate::records::Full>) -> Result<(), crate::records::Full> { crate::records::put_u32s_in($w, tag, fill) }
        fn put_pod<T: crate::records::Pod>(&mut $self, tag: u16, v: &T) -> Result<(), crate::records::Full> { crate::records::put_parts($w, tag, &[v.as_bytes()]) }
        fn put_pod_tail<T: crate::records::Pod>(&mut $self, tag: u16, v: &T, tail: &[u8]) -> Result<(), crate::records::Full> { crate::records::put_parts($w, tag, &[v.as_bytes(), tail]) }
        fn put_text(&mut $self, tag: u16, s: &str) -> Result<(), crate::records::Full> { crate::records::put_parts($w, tag, &[s.as_bytes()]) }
        fn put_pair(&mut $self, tag: u16, name: &str, value: &[u8]) -> Result<(), crate::records::Full> { crate::records::put_pair_in($w, tag, name, value) }
        fn put_fact(&mut $self, key: u32, value: u64) -> Result<(), crate::records::Full> { crate::records::put_fact_in($w, key, value) }
        fn put_fact_text(&mut $self, key: u32, value: &str) -> Result<(), crate::records::Full> { crate::records::put_fact_text_in($w, key, value) }
        fn put_metric(&mut $self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), crate::records::Full> { crate::records::put_metric_in($w, id, op, value, labels) }
        fn put_nested(&mut $self, tag: u16, f: impl FnOnce(&mut crate::records::Nested<'_>) -> Result<(), crate::records::Full>) -> Result<(), crate::records::Full> { crate::records::put_nested_in($w, tag, f) }
        #[cfg(feature = "answer-slab")]
        fn __put_slab(&mut $self, slab: &crate::slab::SlabBuilder<'_>) -> Result<(), crate::records::Full> { slab.finish_raw($w) }
    };
}
#[cfg(feature = "host")]
pub(crate) use raw_writer_methods;

/// A writer into the enclosing record's body. Implements Writer.
pub struct Nested<'w> {
    w: &'w mut dyn RawWrite,
}
impl Writer for Nested<'_> {
    raw_writer_methods!(self => &mut *self.w);
}

/// Sync-method output writing directly into the host's growable `ffi::Out` buffer.
pub struct Out<'a> {
    sink: crate::ffi::Out<'a>,
}
impl<'a> From<crate::ffi::Out<'a>> for Out<'a> {
    fn from(sink: crate::ffi::Out<'a>) -> Self {
        Out { sink }
    }
}
impl Out<'_> {
    /// Returns the process-wide host handle for values that outlive this call.
    pub fn host(&self) -> &'static crate::ffi::Host {
        self.sink.host()
    }
    /// True if the underlying buffer currently has room for `need` additional bytes without growing.
    #[inline]
    pub fn has_room(&self, need: usize) -> bool {
        self.sink.has_room(need)
    }
    /// Ensures room for `need` additional bytes, growing the host buffer if needed.
    #[inline]
    pub fn room(&mut self, need: usize) -> Result<(), Full> {
        RawWrite::room(self, need)
    }
    /// Marks the session a plane opener is creating as already closed (`FINISH_CLOSED`), so the entry shim
    /// drops it before returning `Status::OK`. On a later session call only the written record retires the slot.
    pub fn mark_session_closed(&mut self) {
        self.sink.mark_session_closed();
    }
}
impl RawWrite for Out<'_> {
    fn written(&self) -> usize {
        self.sink.written()
    }
    fn room(&mut self, need: usize) -> Result<(), Full> {
        if self.sink.room(need) {
            Ok(())
        } else {
            Err(Full)
        }
    }
    fn append(&mut self, bytes: &[u8]) {
        // `put_parts` made `room` for the whole record first, so the append fits; a false is a host that
        // shrank its buffer mid-entry, which the debug build refuses.
        let appended = self.sink.append(bytes);
        debug_assert!(appended, "append inside the room the last `room` made");
    }
    fn append_secret(&mut self, bytes: &[u8]) {
        let appended = self.sink.append_secret(bytes);
        debug_assert!(
            appended,
            "append_secret inside the room the last `room` made"
        );
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        let patched = self.sink.patch(at, bytes);
        debug_assert!(patched, "patch inside what was written");
    }
    fn truncate(&mut self, len: usize) {
        self.sink.truncate(len);
    }
}
impl Writer for Out<'_> {
    raw_writer_methods!(self => self);
}

/// Canonical record encoding into caller-owned, already funded storage. This writer allocates
/// nothing and never grows. The caller retains the backing's custody and wipes it on abandonment;
/// only the prefix returned by `as_bytes` is a complete published record sequence. Secret/credential
/// records copy a word or a byte at a time ([`crate::secure::copy_bytes`]) so no secret tail is left in a vector
/// register; non-secret records use plain `copy_from_slice`.
pub struct Fixed<'a> {
    bytes: &'a mut [u8],
    len: usize,
}
impl<'a> Fixed<'a> {
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, len: 0 }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn capacity(&self) -> usize {
        self.bytes.len()
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
    /// Encodes a pair record using ordinary copies; callers MUST restrict this to a strict allowlist
    /// of non-secret public headers and route all other headers through `Writer::put_pair`.
    #[inline]
    pub fn put_pair_plain(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        let head = PairRec {
            name_len: u32::try_from(name.len()).map_err(|_| Full)?,
            _r: 0,
        };
        let len = head
            .as_bytes()
            .len()
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .ok_or(Full)?;
        let rec = RecHead {
            tag,
            _r: 0,
            len: u32::try_from(len).map_err(|_| Full)?,
        };
        let size = record_size(len).ok_or(Full)?;
        self.room(size)?;
        self.append(rec.as_bytes());
        self.append(head.as_bytes());
        self.append(name.as_bytes());
        self.append(value);
        self.append(&ZEROS[..size - HEAD - len]);
        Ok(())
    }
    /// Encodes a text record via protected copy (`append_secret`), for paths carrying
    /// potential query credentials (`H_PATH`, Q24).
    #[inline]
    pub fn put_text_secret(&mut self, tag: u16, s: &str) -> Result<(), Full> {
        put_parts_mode(self, tag, core::iter::once(s.as_bytes()), true)
    }
}
impl RawWrite for Fixed<'_> {
    fn written(&self) -> usize {
        self.len
    }
    fn room(&mut self, need: usize) -> Result<(), Full> {
        self.len
            .checked_add(need)
            .filter(|end| *end <= self.bytes.len())
            .map(|_| ())
            .ok_or(Full)
    }
    fn append(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        self.bytes[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }
    fn append_secret(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        crate::secure::copy_bytes(&mut self.bytes[self.len..end], bytes);
        self.len = end;
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }
    fn truncate(&mut self, len: usize) {
        crate::secure::wipe(&mut self.bytes[len..self.len]);
        self.len = len;
    }
}
impl Writer for Fixed<'_> {
    raw_writer_methods!(self => self);
}

/// Async-method output: an owned record buffer. On Ready the shim copies it into the terminal call's Out.
/// Cap 16 MiB; the host's max_out applies on copy. Secret/credential/header records copy a word or a byte at a time
/// ([`crate::secure::copy_bytes`]), grow without in-place reallocation (wiping the old written extent),
/// and wipe the written extent on drop via [`crate::secure::wipe`]; non-secret temporary replies copy
/// with `copy_from_slice` and skip drop-time wiping.
pub struct Reply {
    buf: Vec<u8>,
    secret: bool,
}
impl Reply {
    pub fn new() -> Self {
        Reply {
            buf: Vec::new(),
            secret: false,
        }
    }
    pub fn with_capacity(n: usize) -> Self {
        Reply {
            buf: Vec::with_capacity(n.min(REPLY_CAP)),
            secret: false,
        }
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }
    /// The records, their block handed over uncopied to an owner that wipes it wherever it drops.
    #[must_use]
    pub fn into_secure(mut self) -> crate::secure::SecureVec {
        crate::secure::SecureVec::from(core::mem::take(&mut self.buf))
    }
    /// Clears the buffer, wiping any secret bytes before reuse while retaining capacity.
    pub fn clear(&mut self) {
        if self.secret {
            crate::secure::wipe(&mut self.buf);
            self.secret = false;
        }
        self.buf.clear();
    }
    /// Marks this reply as holding custody bytes so every subsequent growth, clear, and drop
    /// wipes the buffer (Q24).
    #[inline]
    pub(crate) fn mark_secret(&mut self) {
        self.secret = true;
    }
    /// Encodes a text record via protected copy (`append_secret`), marking the reply
    /// secret before growth.
    #[inline]
    pub(crate) fn put_text_secret(&mut self, tag: u16, s: &str) -> Result<(), Full> {
        self.secret = true;
        put_parts_mode(self, tag, core::iter::once(s.as_bytes()), true)
    }
    #[cfg(all(test, feature = "host", feature = "answer-slab"))]
    pub(crate) fn is_secret(&self) -> bool {
        self.secret
    }
    /// Encodes a pair record using ordinary copies; callers MUST restrict this to proven-public
    /// non-secret headers (`crate::slab::is_public_header`) and route all other headers through
    /// `Writer::put_pair`.
    #[inline]
    pub fn put_pair_plain(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        let head = PairRec {
            name_len: u32::try_from(name.len()).map_err(|_| Full)?,
            _r: 0,
        };
        put_parts_plain(self, tag, &[head.as_bytes(), name.as_bytes(), value])
    }
    /// Consume an empty reply as bounded unframed scratch. Invalid entry consumes the reply, which is
    /// wiped if it holds a secret. Finishing the scratch wipes its bytes and returns this allocation for
    /// records.
    pub fn into_scratch(mut self, limit: usize) -> Result<Scratch, Full> {
        if !self.buf.is_empty() || limit > REPLY_CAP {
            return Err(Full);
        }
        self.secret = true;
        Ok(Scratch { reply: self, limit })
    }
}

/// One call's unframed bytes. Owns its reply through awaits; cancellation and unwind wipe
/// through Reply's Drop. This phase cannot write records or be returned as an answer.
pub struct Scratch {
    reply: Reply,
    limit: usize,
}

impl Scratch {
    pub fn as_bytes(&self) -> &[u8] {
        self.reply.as_bytes()
    }

    /// Append within the supplied limit. Full leaves the current bytes unchanged.
    pub fn put(&mut self, bytes: &[u8]) -> Result<(), Full> {
        let end = self.reply.len().checked_add(bytes.len()).ok_or(Full)?;
        if end > self.limit {
            return Err(Full);
        }
        self.reply.room(bytes.len())?;
        self.reply.append_secret(bytes);
        Ok(())
    }

    /// Wipe the written scratch extent, retaining its capacity for terminal records.
    /// The returned reply has its normal record limit, independent of this scratch limit.
    pub fn finish(mut self) -> Reply {
        crate::secure::wipe(&mut self.reply.buf);
        self.reply.buf.clear();
        self.reply.secret = false;
        self.reply
    }
}
impl Default for Reply {
    fn default() -> Self {
        Self::new()
    }
}
impl RawWrite for Reply {
    fn written(&self) -> usize {
        self.buf.len()
    }
    fn room(&mut self, need: usize) -> Result<(), Full> {
        let want = self.buf.len().checked_add(need).ok_or(Full)?;
        if want > REPLY_CAP {
            return Err(Full);
        }
        let cap = self.buf.capacity();
        if want <= cap {
            return Ok(());
        }
        regrow(
            &mut self.buf,
            cap.saturating_mul(2)
                .min(REPLY_CAP)
                .max(want)
                .max(REPLY_MIN),
            self.secret,
        );
        Ok(())
    }
    fn append(&mut self, bytes: &[u8]) {
        buf_append(&mut self.buf, bytes, false);
    }
    fn append_secret(&mut self, bytes: &[u8]) {
        self.secret = true;
        buf_append(&mut self.buf, bytes, true);
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        self.buf[at..at + bytes.len()].copy_from_slice(bytes);
    }
    fn truncate(&mut self, len: usize) {
        buf_truncate(&mut self.buf, len, self.secret);
    }
}
impl Writer for Reply {
    raw_writer_methods!(self => self);
}

impl Drop for Reply {
    fn drop(&mut self) {
        if self.secret {
            crate::secure::wipe(&mut self.buf);
        }
    }
}

fn buf_append(buf: &mut Vec<u8>, bytes: &[u8], secret: bool) {
    assert!(
        buf.capacity() - buf.len() >= bytes.len(),
        "a record write past the room it made"
    );
    let at = buf.len();
    buf.resize(at + bytes.len(), 0);
    if secret {
        crate::secure::copy_bytes(&mut buf[at..], bytes);
    } else {
        buf[at..].copy_from_slice(bytes);
    }
}

fn buf_truncate(buf: &mut Vec<u8>, len: usize, secret: bool) {
    if secret && let Some(tail) = buf.get_mut(len..) {
        crate::secure::wipe(tail);
    }
    buf.truncate(len);
}

/// Moves `buf` into a fresh block of capacity `cap`. When `secret` is true, copies a word or a byte at a time
/// (`secure::copy_bytes`) and wipes the old written extent (`secure::wipe`) before freeing; when
/// false, copies via `copy_from_slice`.
fn regrow(buf: &mut Vec<u8>, cap: usize, secret: bool) {
    let mut grown = Vec::with_capacity(cap);
    grown.resize(buf.len(), 0);
    if secret {
        crate::secure::copy_bytes(&mut grown, buf);
        let mut old = core::mem::replace(buf, grown);
        crate::secure::wipe(&mut old);
    } else {
        grown.copy_from_slice(buf);
        *buf = grown;
    }
}

/// Records appended to a caller's own buffer, which may already hold bytes (a key prefix, a credential): the
/// bytes it held stay first, each record follows framed as every `Writer` frames it, and growth wipes the old
/// block when secret bytes are held. No cap but the allocation's; [`Appender::into_vec`] hands the buffer back,
/// and a dropped `Appender` wipes any secret bytes it holds.
pub struct Appender {
    buf: Vec<u8>,
    secret: bool,
}

impl Appender {
    /// Takes `buf` over; its bytes stay first.
    pub fn adopt(buf: Vec<u8>) -> Self {
        let secret = !buf.is_empty();
        Appender { buf, secret }
    }
    /// Room for `additional` more bytes in one growth, so a caller that knows its size grows at most once.
    pub fn reserve(&mut self, additional: usize) -> Result<(), Full> {
        let want = self.buf.len().checked_add(additional).ok_or(Full)?;
        if want > self.buf.capacity() {
            regrow(&mut self.buf, want, self.secret);
        }
        Ok(())
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
    /// The buffer, every byte written so far.
    pub fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.buf)
    }
}

impl RawWrite for Appender {
    fn written(&self) -> usize {
        self.buf.len()
    }
    fn room(&mut self, need: usize) -> Result<(), Full> {
        let want = self.buf.len().checked_add(need).ok_or(Full)?;
        let cap = self.buf.capacity();
        if want > cap {
            regrow(
                &mut self.buf,
                cap.saturating_mul(2).max(want).max(REPLY_MIN),
                self.secret,
            );
        }
        Ok(())
    }
    fn append(&mut self, bytes: &[u8]) {
        buf_append(&mut self.buf, bytes, false);
    }
    fn append_secret(&mut self, bytes: &[u8]) {
        self.secret = true;
        buf_append(&mut self.buf, bytes, true);
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        self.buf[at..at + bytes.len()].copy_from_slice(bytes);
    }
    fn truncate(&mut self, len: usize) {
        buf_truncate(&mut self.buf, len, self.secret);
    }
}
impl Writer for Appender {
    raw_writer_methods!(self => self);
}

impl Drop for Appender {
    fn drop(&mut self) {
        if self.secret {
            crate::secure::wipe(&mut self.buf);
        }
    }
}

#[cfg(test)]
#[path = "records_buffer_tests.rs"]
mod buffer_tests;

#[cfg(test)]
mod bounded_reply_tests {
    use super::*;

    #[test]
    fn a_nested_reply_checks_its_own_remaining_room_and_preserves_prior_records() {
        let mut buf = [0; 128];
        let mut fixed = Fixed::new(&mut buf);
        fixed.put_text(tag::TEXT, "prior").unwrap();
        let kept = fixed.as_bytes().to_vec();
        let result = fixed.put_pod_nested(tag::TEXT, &U32Rec { value: 0, _r: 0 }, |nested| {
            let limit = nested.w.written() + record_size(4).unwrap();
            let mut bounded = BoundedReply {
                parent: nested.w,
                limit,
            };
            let mut out = Nested { w: &mut bounded };
            out.put_text(tag::TEXT, "fits")?;
            out.put_text(tag::TEXT, "later")
        });
        assert!(result.is_err());
        assert_eq!(fixed.as_bytes(), kept);
    }
}
