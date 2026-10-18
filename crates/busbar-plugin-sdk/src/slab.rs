// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wave B `AnswerSlab` C-ABI layout, zero-alloc plugin builder, and single-pass host validator.
//!
//! One uniform record (`tag::ANSWER_SLAB = 0x0063`) for both compiled-in and external `.so` plugins:
//! an 88-byte `#[repr(C)]` header followed by contiguous typed slot arrays (`FactSlot`, `UsageSlot`,
//! `PartSlot`, `PairSlot`), an 8-byte-aligned arena split into `[0..text_len)` UTF-8 text,
//! `[text_len..secret_at)` public binary bytes, and `[secret_at..arena_len)` secret bytes written
//! exclusively via `RawWrite::append_secret`, plus an optional 8-byte-aligned `ext_at` fallback
//! sequence of ordinary framed records.

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::records::{Full, Pod, RecErr, Records, Reply, U32Rec, Writer, ledger, tag as g};
#[cfg(feature = "answer-slab")]
use crate::records::{RawWrite, RecHead};

mechanism! {
/// Supported `AnswerSlab.version`.
pub const SLAB_VERSION: u16 = 1;

/// Byte range inside the slab arena (`[off .. off + len)`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct Span {
    pub off: u32,
    pub len: u32,
}

/// Fixed 88-byte `AnswerSlab` header carried inside `tag::ANSWER_SLAB` (`0x0063`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct AnswerSlab {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub status: u16,
    pub method_id: u16,
    pub n_pairs: u16,
    pub n_facts: u16,
    pub n_usage: u16,
    pub n_parts: u16,
    pub n_ext: u16,
    pub _r0: u16,
    pub taken: u64,
    pub wake_at: u64,
    pub stream: u64,
    pub path: Span,
    pub body: Span,
    pub lists_at: u32,
    pub arena_at: u32,
    pub text_len: u32,
    pub secret_at: u32,
    pub arena_len: u32,
    pub ext_at: u32,
}

/// 16-byte fact or want entry (`kind = slab_fact_kind::U64 | TEXT`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct FactSlot {
    pub key: u32,
    pub kind: u32,
    pub value: u64,
}

/// 16-byte ledger usage entry (unit name span in text region + cumulative millionths).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct UsageSlot {
    pub name: Span,
    pub micros: u64,
}

/// 24-byte ordered transport wire/stream or plane duplex message part.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct PartSlot {
    pub bytes: Span,
    pub stream: u64,
    pub cls: u32,
    pub flags: u32,
}

/// 20-byte header or trailer `(name, value)` pair (`known_id` or text `name` span).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct PairSlot {
    pub name: Span,
    pub value: Span,
    pub known_id: u16,
    pub flags: u16,
}

/// `AnswerSlab.op` discriminants (plane calls `1..=8`, transport calls `16..=20`).
pub mod slab_op {
    pub const PLANE_REQUEST: u16 = 1;
    pub const PLANE_UPSTREAM: u16 = 2;
    pub const PLANE_PIECE_CLIENT: u16 = 3;
    pub const PLANE_PIECE_UPSTREAM: u16 = 4;
    pub const PLANE_PIECE_CORE: u16 = 5;
    pub const PLANE_END: u16 = 6;
    pub const PLANE_RENDER: u16 = 7;
    pub const PLANE_PROBE: u16 = 8;
    pub const TRANSPORT_BEGIN: u16 = 16;
    pub const TRANSPORT_INGEST: u16 = 17;
    pub const TRANSPORT_EMIT: u16 = 18;
    pub const TRANSPORT_TIMER: u16 = 19;
    pub const TRANSPORT_OTHER: u16 = 20;
}

/// `AnswerSlab.flags` bit definitions.
pub mod slab_flags {
    pub const RESPOND: u32 = 1 << 0;
    pub const END: u32 = 1 << 1;
    pub const BODY: u32 = 1 << 2;
    pub const CL_BODY_UNCHANGED: u32 = 1 << 3;
    pub const TRAILERS: u32 = 1 << 4;
    pub const FORWARD: u32 = 1 << 5;
    pub const FWD_STREAM: u32 = 1 << 6;
    pub const UP_ORIGIN_PATH: u32 = 1 << 7;
    pub const UP_BODY: u32 = 1 << 8;
    pub const UP_BODY_UNCHANGED: u32 = 1 << 9;
    pub const UP_END: u32 = 1 << 10;
    pub const UP_OPEN: u32 = 1 << 11;
    pub const UP_CUT: u32 = 1 << 12;
    pub const FINISH: u32 = 1 << 13;
    pub const FINISH_CLOSED: u32 = 1 << 14;
    pub const LEDGER_UNREAD_UNREADABLE: u32 = 1 << 15;
    pub const LEDGER_UNREAD_TRUNCATED: u32 = 1 << 16;
    pub const HAS_WAKE_AT: u32 = 1 << 17;
    pub const BODY_SECRET: u32 = 1 << 18;
    pub const HAS_PATH: u32 = 1 << 19;
    pub const T_TAKEN: u32 = 1 << 20;
    pub const T_HEAD: u32 = 1 << 21;
    pub const T_END_STREAM: u32 = 1 << 22;
    pub const T_BODY: u32 = 1 << 23;
    pub const T_STREAM_END: u32 = 1 << 24;
    pub const T_CLOSE_GRACEFUL: u32 = 1 << 25;
    pub const T_CLOSE_ABORT: u32 = 1 << 26;
    pub const T_STREAM_BUSY: u32 = 1 << 27;
    pub const T_NO_NEW_STREAMS: u32 = 1 << 28;
    pub const T_SESSION: u32 = 1 << 29;
    pub const T_SESSION_MULTIPLEX: u32 = 1 << 30;
    pub const T_TRAILERS: u32 = 1 << 31;
}

/// `AnswerSlab.method_id` values (`CUSTOM = 0xFFFF` stores the method text in ext record 0 `H_METHOD`).
pub mod slab_method {
    pub const NONE: u16 = 0;
    pub const GET: u16 = 1;
    pub const POST: u16 = 2;
    pub const PUT: u16 = 3;
    pub const DELETE: u16 = 4;
    pub const PATCH: u16 = 5;
    pub const HEAD: u16 = 6;
    pub const OPTIONS: u16 = 7;
    pub const CONNECT: u16 = 8;
    pub const TRACE: u16 = 9;
    pub const CUSTOM: u16 = 0xFFFF;
}

/// `FactSlot.kind` values.
pub mod slab_fact_kind {
    pub const U64: u32 = 0;
    pub const TEXT: u32 = 1;
}

/// `PartSlot.cls` discriminants.
pub mod slab_part_cls {
    pub const WIRE_CONTROL: u32 = 0;
    pub const WIRE_PAYLOAD: u32 = 1;
    pub const WIRE_SEALED: u32 = 2;
    pub const WIRE_END: u32 = 3;
    pub const STREAM_BODY: u32 = 4;
    pub const STREAM_END: u32 = 5;
    pub const STREAM_OPENED: u32 = 6;
    pub const STREAM_RESET: u32 = 7;
    pub const STREAM_FULL: u32 = 8;
    pub const STREAM_WRITABLE: u32 = 9;
    pub const PLANE_MSG: u32 = 10;
    pub const PLANE_UP_MSG: u32 = 11;
}

/// `PairSlot.flags` bits.
pub mod slab_pair_flags {
    pub const PUBLIC: u16 = 1 << 0;
    pub const TRAILER: u16 = 1 << 1;
    pub const UPSTREAM: u16 = 1 << 2;
    pub const UTF8: u16 = 1 << 3;
    pub const ALL: u16 = PUBLIC | TRAILER | UPSTREAM | UTF8;
}

/// `PairSlot.known_id` table of common lowercase HTTP header names.
pub mod slab_known_header {
    pub const NONE: u16 = 0;
    pub const HOST: u16 = 1;
    pub const CONTENT_TYPE: u16 = 2;
    pub const CONTENT_LENGTH: u16 = 3;
    pub const TRANSFER_ENCODING: u16 = 4;
    pub const CONNECTION: u16 = 5;
    pub const ACCEPT: u16 = 6;
    pub const ACCEPT_ENCODING: u16 = 7;
    pub const DATE: u16 = 8;
    pub const SERVER: u16 = 9;
    pub const VARY: u16 = 10;
    pub const CACHE_CONTROL: u16 = 11;
    pub const RETRY_AFTER: u16 = 12;
    pub const X_REQUEST_ID: u16 = 13;
    pub const X_CONTENT_TYPE_OPTIONS: u16 = 14;
    pub const STRICT_TRANSPORT_SECURITY: u16 = 15;
    pub const X_BUSBAR_ROUTE_POLICY: u16 = 16;
    pub const X_BUSBAR_ROUTE_TARGET: u16 = 17;
    pub const AUTHORIZATION: u16 = 18;
    pub const COOKIE: u16 = 19;
    pub const SET_COOKIE: u16 = 20;
    pub const USER_AGENT: u16 = 21;
    pub const LOCATION: u16 = 22;
    pub const CONTENT_ENCODING: u16 = 23;
}
}

impl Pod for Span {}
impl Pod for AnswerSlab {}
impl Pod for FactSlot {}
impl Pod for UsageSlot {}
impl Pod for PartSlot {}
impl Pod for PairSlot {}

/// Generic record tag for `AnswerSlab` (`0x0063`).
pub const TAG_ANSWER_SLAB: u16 = g::ANSWER_SLAB;

const _: () = assert!(
    size_of::<Span>() == 8
        && align_of::<Span>() == 4
        && size_of::<AnswerSlab>() == 88
        && align_of::<AnswerSlab>() == 8
        && core::mem::offset_of!(AnswerSlab, flags) == 4
        && core::mem::offset_of!(AnswerSlab, status) == 8
        && core::mem::offset_of!(AnswerSlab, n_usage) == 16
        && core::mem::offset_of!(AnswerSlab, taken) == 24
        && core::mem::offset_of!(AnswerSlab, path) == 48
        && core::mem::offset_of!(AnswerSlab, lists_at) == 64
        && core::mem::offset_of!(AnswerSlab, arena_len) == 80
        && size_of::<FactSlot>() == 16
        && align_of::<FactSlot>() == 8
        && size_of::<UsageSlot>() == 16
        && align_of::<UsageSlot>() == 8
        && size_of::<PartSlot>() == 24
        && align_of::<PartSlot>() == 8
        && size_of::<PairSlot>() == 20
        && align_of::<PairSlot>() == 4
);

const _: () = assert!(
    crate::ffi::shim::TAG_ANSWER_SLAB == g::ANSWER_SLAB
        && crate::ffi::shim::SLAB_HEADER_LEN == size_of::<AnswerSlab>()
        && crate::ffi::shim::SLAB_VERSION == SLAB_VERSION
        && crate::ffi::shim::SLAB_FLAGS_OFF == core::mem::offset_of!(AnswerSlab, flags)
        && crate::ffi::shim::SLAB_FLAG_FINISH_CLOSED == slab_flags::FINISH_CLOSED
        && crate::ffi::shim::SLAB_PLANE_OP_MIN == slab_op::PLANE_REQUEST
        && crate::ffi::shim::SLAB_PLANE_OP_MAX == slab_op::PLANE_PROBE
);

impl Span {
    pub const EMPTY: Span = Span { off: 0, len: 0 };

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn pack_u64(self) -> u64 {
        (self.off as u64) | ((self.len as u64) << 32)
    }

    #[inline]
    pub const fn unpack_u64(v: u64) -> Self {
        Span {
            off: v as u32,
            len: (v >> 32) as u32,
        }
    }
}

pub use slab_fact_kind as fact_kind;
pub use slab_flags as flags;
pub use slab_pair_flags as pair_flags;
pub use slab_part_cls as part_cls;

/// `AnswerSlab.op` constants and classification helpers.
pub mod op {
    pub use super::slab_op::*;

    #[inline]
    pub const fn is_plane(op: u16) -> bool {
        op >= PLANE_REQUEST && op <= PLANE_PROBE
    }

    #[inline]
    pub const fn is_transport(op: u16) -> bool {
        op >= TRANSPORT_BEGIN && op <= TRANSPORT_OTHER
    }
}

/// `AnswerSlab.method_id` constants and string conversion helpers.
pub mod method {
    pub use super::slab_method::*;

    #[inline]
    pub fn from_str(m: &str) -> u16 {
        match m {
            "GET" => GET,
            "POST" => POST,
            "PUT" => PUT,
            "DELETE" => DELETE,
            "PATCH" => PATCH,
            "HEAD" => HEAD,
            "OPTIONS" => OPTIONS,
            "CONNECT" => CONNECT,
            "TRACE" => TRACE,
            "" => NONE,
            _ => CUSTOM,
        }
    }

    #[inline]
    pub const fn as_str(id: u16) -> Option<&'static str> {
        const NAMES: [&str; 9] = [
            "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE",
        ];
        match (id as usize).checked_sub(1) {
            Some(idx) if idx < NAMES.len() => Some(NAMES[idx]),
            _ => None,
        }
    }

    #[inline]
    pub const fn is_valid(id: u16) -> bool {
        id <= TRACE || id == CUSTOM
    }
}

/// `PairSlot.known_id` constants and lookup helpers.
pub mod known_header {
    pub use super::slab_known_header::*;

    #[inline]
    pub const fn as_str(id: u16) -> Option<&'static str> {
        const NAMES: [&str; 23] = [
            "host",
            "content-type",
            "content-length",
            "transfer-encoding",
            "connection",
            "accept",
            "accept-encoding",
            "date",
            "server",
            "vary",
            "cache-control",
            "retry-after",
            "x-request-id",
            "x-content-type-options",
            "strict-transport-security",
            "x-busbar-route-policy",
            "x-busbar-route-target",
            "authorization",
            "cookie",
            "set-cookie",
            "user-agent",
            "location",
            "content-encoding",
        ];
        match (id as usize).checked_sub(1) {
            Some(idx) if idx < NAMES.len() => Some(NAMES[idx]),
            _ => None,
        }
    }

    #[inline]
    pub fn from_str(name: &str) -> u16 {
        let b = name.as_bytes();
        let Some(&first) = b.first() else {
            return NONE;
        };
        match (b.len(), first | 0x20) {
            (4, b'h') if name.eq_ignore_ascii_case("host") => HOST,
            (4, b'd') if name.eq_ignore_ascii_case("date") => DATE,
            (4, b'v') if name.eq_ignore_ascii_case("vary") => VARY,
            (6, b's') if name.eq_ignore_ascii_case("server") => SERVER,
            (6, b'a') if name.eq_ignore_ascii_case("accept") => ACCEPT,
            (6, b'c') if name.eq_ignore_ascii_case("cookie") => COOKIE,
            (8, b'l') if name.eq_ignore_ascii_case("location") => LOCATION,
            (10, b'c') if name.eq_ignore_ascii_case("connection") => CONNECTION,
            (10, b's') if name.eq_ignore_ascii_case("set-cookie") => SET_COOKIE,
            (10, b'u') if name.eq_ignore_ascii_case("user-agent") => USER_AGENT,
            (11, b'r') if name.eq_ignore_ascii_case("retry-after") => RETRY_AFTER,
            (12, b'c') if name.eq_ignore_ascii_case("content-type") => CONTENT_TYPE,
            (12, b'x') if name.eq_ignore_ascii_case("x-request-id") => X_REQUEST_ID,
            (13, b'c') if name.eq_ignore_ascii_case("cache-control") => CACHE_CONTROL,
            (13, b'a') if name.eq_ignore_ascii_case("authorization") => AUTHORIZATION,
            (14, b'c') if name.eq_ignore_ascii_case("content-length") => CONTENT_LENGTH,
            (15, b'a') if name.eq_ignore_ascii_case("accept-encoding") => ACCEPT_ENCODING,
            (16, b'c') if name.eq_ignore_ascii_case("content-encoding") => CONTENT_ENCODING,
            (17, b't') if name.eq_ignore_ascii_case("transfer-encoding") => TRANSFER_ENCODING,
            (21, b'x') if name.eq_ignore_ascii_case("x-busbar-route-policy") => {
                X_BUSBAR_ROUTE_POLICY
            }
            (21, b'x') if name.eq_ignore_ascii_case("x-busbar-route-target") => {
                X_BUSBAR_ROUTE_TARGET
            }
            (22, b'x') if name.eq_ignore_ascii_case("x-content-type-options") => {
                X_CONTENT_TYPE_OPTIONS
            }
            (25, b's') if name.eq_ignore_ascii_case("strict-transport-security") => {
                STRICT_TRANSPORT_SECURITY
            }
            _ => NONE,
        }
    }

    #[inline]
    pub const fn is_public(id: u16) -> bool {
        id >= HOST && id <= X_BUSBAR_ROUTE_TARGET
    }
}

#[inline]
fn is_ratelimit_public_header(name: &str) -> bool {
    name.len() >= 16 && name.as_bytes()[..12].eq_ignore_ascii_case(b"x-ratelimit-")
}

/// Strict allowlist of non-secret public HTTP headers permitted below `secret_at` (Q24 custody).
#[inline]
pub fn is_public_header(name: &str) -> bool {
    known_header::is_public(known_header::from_str(name)) || is_ratelimit_public_header(name)
}

#[cfg(feature = "answer-slab")]
#[inline]
const fn align8(n: usize) -> Option<usize> {
    match n.checked_add(7) {
        Some(v) => Some(v & !7),
        None => None,
    }
}

#[cfg(feature = "answer-slab")]
#[derive(Clone, Copy)]
enum FactVal<'a> {
    U64(u64),
    Text(&'a str),
}

#[cfg(feature = "answer-slab")]
#[derive(Clone, Copy)]
struct FactEntry<'a> {
    key: u32,
    val: FactVal<'a>,
}

#[cfg(feature = "answer-slab")]
#[derive(Clone, Copy)]
struct UsageEntry<'a> {
    name: &'a str,
    micros: u64,
}

#[cfg(feature = "answer-slab")]
#[derive(Clone, Copy)]
struct PartEntry<'a> {
    stream: u64,
    cls: u32,
    flags: u32,
    raw_off: u32,
    raw_len: u32,
    bytes: &'a [u8],
    secret: bool,
    has_span: bool,
}

#[cfg(feature = "answer-slab")]
#[derive(Clone, Copy)]
struct PairEntry<'a> {
    name: &'a str,
    value: &'a [u8],
    known_id: u16,
    flags: u16,
}

#[cfg(feature = "answer-slab")]
const INLINE_FACTS: usize = 8;
#[cfg(feature = "answer-slab")]
const INLINE_USAGE: usize = 8;
#[cfg(feature = "answer-slab")]
const INLINE_PARTS: usize = 8;
#[cfg(feature = "answer-slab")]
const INLINE_PAIRS: usize = 16;

/// One entry of a [`SlabBuilder`] list, and the value its unused inline slots hold.
#[cfg(feature = "answer-slab")]
trait Entry: Copy {
    const BLANK: Self;
}

#[cfg(feature = "answer-slab")]
impl Entry for FactEntry<'_> {
    const BLANK: Self = Self {
        key: 0,
        val: FactVal::U64(0),
    };
}

#[cfg(feature = "answer-slab")]
impl Entry for UsageEntry<'_> {
    const BLANK: Self = Self {
        name: "",
        micros: 0,
    };
}

#[cfg(feature = "answer-slab")]
impl Entry for PartEntry<'_> {
    const BLANK: Self = Self {
        stream: 0,
        cls: 0,
        flags: 0,
        raw_off: 0,
        raw_len: 0,
        bytes: &[],
        secret: false,
        has_span: false,
    };
}

#[cfg(feature = "answer-slab")]
impl Entry for PairEntry<'_> {
    const BLANK: Self = Self {
        name: "",
        value: &[],
        known_id: 0,
        flags: 0,
    };
}

/// One list of a [`SlabBuilder`]: up to `N` entries inline, the rest in `spill`. The inline slots are
/// written at the first push, so an operation pays only for the lists it states.
#[cfg(feature = "answer-slab")]
struct Entries<T, const N: usize> {
    inline: Option<[T; N]>,
    len: usize,
    spill: Vec<T>,
}

#[cfg(feature = "answer-slab")]
impl<T: Entry, const N: usize> Entries<T, N> {
    #[inline]
    const fn new() -> Self {
        Self {
            inline: None,
            len: 0,
            spill: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, entry: T) {
        let slots = match &mut self.inline {
            Some(slots) => slots,
            unwritten => unwritten.insert(const { [T::BLANK; N] }),
        };
        if let Some(slot) = slots.get_mut(self.len) {
            *slot = entry;
            self.len += 1;
        } else {
            self.spill.push(entry);
        }
    }

    #[inline]
    fn count(&self) -> Result<usize, Full> {
        self.len.checked_add(self.spill.len()).ok_or(Full)
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = &T> {
        let inline = match &self.inline {
            Some(slots) => &slots[..self.len],
            None => &[],
        };
        inline.iter().chain(&self.spill)
    }
}

/// Zero-allocation (inline stack-backed) plugin-side builder for `tag::ANSWER_SLAB`.
///
/// Gated behind feature `answer-slab` so "stamping follows use": only plugins that enable the
/// feature can emit `AnswerSlab` records and stamp core 2.3.
#[cfg(feature = "answer-slab")]
pub struct SlabBuilder<'a> {
    op: u16,
    flags: u32,
    status: u16,
    method_id: u16,
    custom_method: Option<&'a str>,
    taken: u64,
    wake_at: u64,
    stream: u64,
    path: &'a str,
    body: &'a [u8],
    body_secret: bool,
    facts: Entries<FactEntry<'a>, INLINE_FACTS>,
    usage: Entries<UsageEntry<'a>, INLINE_USAGE>,
    parts: Entries<PartEntry<'a>, INLINE_PARTS>,
    pairs: Entries<PairEntry<'a>, INLINE_PAIRS>,
    ext_count: u16,
    ext_bytes: &'a [u8],
    ext_secret: bool,
    // `[text_len, bin_len, sec_len]` accumulated across pushed facts, usage, parts, and pairs.
    list_lens: [usize; 3],
    has_secret_entry: bool,
    len_overflow: bool,
}

#[cfg(feature = "answer-slab")]
impl<'a> SlabBuilder<'a> {
    #[inline]
    pub fn new(op: u16) -> Self {
        Self {
            op,
            flags: 0,
            status: 0,
            method_id: method::NONE,
            custom_method: None,
            taken: 0,
            wake_at: 0,
            stream: 0,
            path: "",
            body: &[],
            body_secret: false,
            facts: Entries::new(),
            usage: Entries::new(),
            parts: Entries::new(),
            pairs: Entries::new(),
            ext_count: 0,
            ext_bytes: &[],
            ext_secret: false,
            list_lens: [0; 3],
            has_secret_entry: false,
            len_overflow: false,
        }
    }

    #[inline]
    pub fn flag(&mut self, bit: u32) -> &mut Self {
        self.flags |= bit;
        self
    }

    #[inline]
    pub fn status(&mut self, status: u16) -> &mut Self {
        self.status = status;
        if op::is_plane(self.op) {
            self.flags |= flags::RESPOND;
        }
        self
    }

    #[inline]
    pub fn method(&mut self, method_id: u16) -> &mut Self {
        self.method_id = method_id;
        self.custom_method = None;
        self
    }

    #[inline]
    pub fn method_str(&mut self, m: &'a str) -> &mut Self {
        let id = method::from_str(m);
        self.method_id = id;
        self.custom_method = (id == method::CUSTOM).then_some(m);
        self
    }

    #[inline]
    pub fn stream(&mut self, stream: u64) -> &mut Self {
        self.stream = stream;
        self
    }

    #[inline]
    pub fn taken(&mut self, taken: u32) -> &mut Self {
        self.taken = u64::from(taken);
        self.flags |= flags::T_TAKEN;
        self
    }

    #[inline]
    pub fn wake_at(&mut self, mono_ns: u64) -> &mut Self {
        self.wake_at = mono_ns;
        self.flags |= flags::HAS_WAKE_AT;
        self
    }

    #[inline]
    pub fn session(&mut self, multiplex: bool, stream_window: u32, conn_window: u32) -> &mut Self {
        self.flags |= flags::T_SESSION
            | if multiplex {
                flags::T_SESSION_MULTIPLEX
            } else {
                0
            };
        self.stream = u64::from(stream_window) | (u64::from(conn_window) << 32);
        self
    }

    #[inline]
    pub fn path(&mut self, path: &'a str) -> &mut Self {
        self.path = path;
        self.flags |= flags::HAS_PATH;
        self
    }

    #[inline]
    fn set_body(&mut self, bytes: &'a [u8], secret: bool, flag: u32) -> &mut Self {
        self.body = bytes;
        self.body_secret = secret;
        self.flags |= flag;
        self
    }

    #[inline]
    pub fn body(&mut self, bytes: &'a [u8]) -> &mut Self {
        let f = if op::is_transport(self.op) {
            flags::T_BODY
        } else {
            flags::BODY
        };
        self.set_body(bytes, false, f)
    }

    #[inline]
    pub fn body_secret(&mut self, bytes: &'a [u8]) -> &mut Self {
        let f = if op::is_transport(self.op) {
            flags::T_BODY
        } else {
            flags::BODY
        };
        self.set_body(bytes, true, flags::BODY_SECRET | f)
    }

    #[inline]
    pub fn up_body(&mut self, bytes: &'a [u8]) -> &mut Self {
        self.set_body(bytes, false, flags::UP_BODY)
    }

    #[inline]
    pub fn up_body_secret(&mut self, bytes: &'a [u8]) -> &mut Self {
        self.set_body(bytes, true, flags::UP_BODY | flags::BODY_SECRET)
    }

    #[inline]
    fn add_len(&mut self, slot: usize, add: usize) {
        match self.list_lens[slot].checked_add(add) {
            Some(v) => self.list_lens[slot] = v,
            None => self.len_overflow = true,
        }
    }

    #[inline]
    fn push_fact(&mut self, e: FactEntry<'a>) -> &mut Self {
        if let FactVal::Text(s) = e.val {
            self.add_len(0, s.len());
        }
        self.facts.push(e);
        self
    }

    #[inline]
    fn push_usage(&mut self, e: UsageEntry<'a>) -> &mut Self {
        self.add_len(0, e.name.len());
        self.usage.push(e);
        self
    }

    #[inline]
    fn push_part(&mut self, e: PartEntry<'a>) -> &mut Self {
        if e.has_span {
            self.has_secret_entry |= e.secret;
            self.add_len(if e.secret { 2 } else { 1 }, e.bytes.len());
        }
        self.parts.push(e);
        self
    }

    #[inline]
    fn push_pair(&mut self, e: PairEntry<'a>) -> &mut Self {
        if !e.name.is_empty() {
            self.add_len(0, e.name.len());
        }
        let slot = if e.flags & pair_flags::PUBLIC == 0 {
            self.has_secret_entry = true;
            2
        } else if e.flags & pair_flags::UTF8 != 0 {
            0
        } else {
            1
        };
        self.add_len(slot, e.value.len());
        self.pairs.push(e);
        self
    }

    #[inline]
    pub fn fact_u64(&mut self, key: u32, value: u64) -> &mut Self {
        self.push_fact(FactEntry {
            key,
            val: FactVal::U64(value),
        })
    }

    #[inline]
    pub fn fact_text(&mut self, key: u32, value: &'a str) -> &mut Self {
        self.push_fact(FactEntry {
            key,
            val: FactVal::Text(value),
        })
    }

    #[inline]
    pub fn usage(&mut self, name: &'a str, micros: u64) -> &mut Self {
        self.push_usage(UsageEntry { name, micros })
    }

    #[inline]
    fn push_pair_with(
        &mut self,
        name: &'a str,
        known_id: u16,
        value: &'a [u8],
        extra_flags: u16,
        public: bool,
    ) -> &mut Self {
        let mut f = extra_flags & !pair_flags::PUBLIC;
        if public {
            f |= pair_flags::PUBLIC;
        } else {
            f &= !pair_flags::UTF8;
        }
        self.push_pair(PairEntry {
            name: if known_id != 0 { "" } else { name },
            value,
            known_id,
            flags: f,
        })
    }

    #[inline]
    pub fn pair(&mut self, name: &'a str, value: &'a [u8], extra_flags: u16) -> &mut Self {
        let known_id = known_header::from_str(name);
        let public = known_header::is_public(known_id)
            || (known_id == known_header::NONE && is_ratelimit_public_header(name));
        self.push_pair_with(name, known_id, value, extra_flags, public)
    }

    #[inline]
    pub fn pair_known(&mut self, known_id: u16, value: &'a [u8], extra_flags: u16) -> &mut Self {
        self.push_pair_with(
            "",
            known_id,
            value,
            extra_flags,
            known_header::is_public(known_id),
        )
    }

    #[inline]
    pub fn pair_secret(&mut self, name: &'a str, value: &'a [u8], extra_flags: u16) -> &mut Self {
        let known_id = known_header::from_str(name);
        self.push_pair_with(name, known_id, value, extra_flags, false)
    }

    #[inline]
    fn part_bytes(
        &mut self,
        stream: u64,
        cls: u32,
        flags: u32,
        bytes: &'a [u8],
        secret: bool,
    ) -> &mut Self {
        self.push_part(PartEntry {
            stream,
            cls,
            flags,
            raw_off: 0,
            raw_len: 0,
            bytes,
            secret,
            has_span: true,
        })
    }

    #[inline]
    fn part_meta(&mut self, stream: u64, cls: u32, flags: u32, off: u32, len: u32) -> &mut Self {
        self.push_part(PartEntry {
            stream,
            cls,
            flags,
            raw_off: off,
            raw_len: len,
            bytes: &[],
            secret: false,
            has_span: false,
        })
    }

    #[inline]
    pub fn wire_control(&mut self, stream: u64, bytes: &'a [u8]) -> &mut Self {
        self.part_bytes(stream, part_cls::WIRE_CONTROL, 0, bytes, true)
    }

    #[inline]
    pub fn wire_payload(&mut self, stream: u64, bytes: &'a [u8]) -> &mut Self {
        self.part_bytes(stream, part_cls::WIRE_PAYLOAD, 0, bytes, false)
    }

    #[inline]
    pub fn wire_sealed(&mut self, stream: u64, slot: u32, offset: u32, len: u32) -> &mut Self {
        self.part_meta(stream, part_cls::WIRE_SEALED, slot, offset, len)
    }

    #[inline]
    pub fn wire_end(&mut self, stream: u64, how: u32, arg: u32) -> &mut Self {
        self.part_meta(stream, part_cls::WIRE_END, 0, how, arg)
    }

    #[inline]
    pub fn stream_body(&mut self, stream: u64, msg_flags: u32, bytes: &'a [u8]) -> &mut Self {
        self.part_bytes(stream, part_cls::STREAM_BODY, msg_flags, bytes, false)
    }

    #[inline]
    pub fn stream_body_secret(
        &mut self,
        stream: u64,
        msg_flags: u32,
        bytes: &'a [u8],
    ) -> &mut Self {
        let secret = !bytes.is_empty();
        if secret {
            self.flags |= flags::BODY_SECRET;
        }
        self.part_bytes(stream, part_cls::STREAM_BODY, msg_flags, bytes, secret)
    }

    #[inline]
    pub fn stream_end(&mut self, stream: u64) -> &mut Self {
        self.part_meta(stream, part_cls::STREAM_END, 0, 0, 0)
    }

    #[inline]
    pub fn stream_opened(&mut self, stream: u64) -> &mut Self {
        self.part_meta(stream, part_cls::STREAM_OPENED, 0, 0, 0)
    }

    #[inline]
    pub fn stream_reset(&mut self, stream: u64, code: u32, reset_flags: u32) -> &mut Self {
        self.part_meta(stream, part_cls::STREAM_RESET, reset_flags, code, 0)
    }

    #[inline]
    pub fn plane_msg(&mut self, upstream: bool, msg_flags: u32, bytes: &'a [u8]) -> &mut Self {
        let cls = if upstream {
            part_cls::PLANE_UP_MSG
        } else {
            part_cls::PLANE_MSG
        };
        self.part_bytes(0, cls, msg_flags, bytes, false)
    }

    /// Attaches rare fallback framed records (`ext_at`). Automatically scans record tags with
    /// `records::secret_tag` (failing closed to secret copy if any record is sensitive or unframed).
    #[inline]
    pub fn ext_records(&mut self, n_ext: u16, encoded: &'a [u8]) -> &mut Self {
        let secret = Records::new(encoded).any(|rec| match rec {
            Ok(rec) => crate::records::secret_tag(rec.tag),
            Err(_) => true,
        });
        self.ext_count = n_ext;
        self.ext_bytes = encoded;
        self.ext_secret = secret;
        self
    }

    /// Writes this slab as one atomic `ANSWER_SLAB` record into `out`, marking the session closed
    /// when `flags::FINISH_CLOSED` is set.
    pub fn finish(&self, out: &mut crate::records::Out<'_>) -> Result<(), Full> {
        self.finish_raw(out)?;
        if self.flags & flags::FINISH_CLOSED != 0 {
            out.mark_session_closed();
        }
        Ok(())
    }

    /// Writes this slab atomically into any `RawWrite` sink (host `Out`, `Reply`, `Fixed`, etc.).
    pub(crate) fn finish_raw<W: RawWrite + ?Sized>(&self, out: &mut W) -> Result<(), Full> {
        let n_facts = self.facts.count()?;
        let n_usage = self.usage.count()?;
        let n_parts = self.parts.count()?;
        let n_pairs = self.pairs.count()?;
        let extra_method_ext = usize::from(self.custom_method.is_some());
        let total_ext_count = usize::from(self.ext_count)
            .checked_add(extra_method_ext)
            .ok_or(Full)?;
        let nf = u16::try_from(n_facts).map_err(|_| Full)?;
        let nu = u16::try_from(n_usage).map_err(|_| Full)?;
        let np = u16::try_from(n_parts).map_err(|_| Full)?;
        let nr = u16::try_from(n_pairs).map_err(|_| Full)?;
        let ne = u16::try_from(total_ext_count).map_err(|_| Full)?;

        if self.len_overflow {
            return Err(Full);
        }
        let (path_len, path_span) = if self.flags & flags::HAS_PATH != 0 {
            let n = self.path.len();
            (
                n,
                Span {
                    off: 0,
                    len: u32::try_from(n).map_err(|_| Full)?,
                },
            )
        } else {
            (0, Span::EMPTY)
        };
        let text_len = path_len.checked_add(self.list_lens[0]).ok_or(Full)?;
        let has_body = self.flags & (flags::BODY | flags::UP_BODY | flags::T_BODY) != 0;
        let bin_len = if has_body && !self.body_secret {
            self.body.len()
        } else {
            0
        }
        .checked_add(self.list_lens[1])
        .ok_or(Full)?;
        let sec_len = if has_body && self.body_secret {
            self.body.len()
        } else {
            0
        }
        .checked_add(self.list_lens[2])
        .ok_or(Full)?;

        let secret_at = text_len.checked_add(bin_len).ok_or(Full)?;
        let arena_len = secret_at.checked_add(sec_len).ok_or(Full)?;
        let body_span = if has_body {
            let off = if self.body_secret {
                secret_at
            } else {
                text_len
            };
            Span {
                off: u32::try_from(off).map_err(|_| Full)?,
                len: u32::try_from(self.body.len()).map_err(|_| Full)?,
            }
        } else {
            Span::EMPTY
        };

        let lists_at = size_of::<AnswerSlab>();
        let lists_bytes = n_facts
            .checked_mul(size_of::<FactSlot>())
            .and_then(|v| v.checked_add(n_usage.checked_mul(size_of::<UsageSlot>())?))
            .and_then(|v| v.checked_add(n_parts.checked_mul(size_of::<PartSlot>())?))
            .and_then(|v| v.checked_add(n_pairs.checked_mul(size_of::<PairSlot>())?))
            .ok_or(Full)?;
        let lists_end = lists_at.checked_add(lists_bytes).ok_or(Full)?;
        let arena_at = align8(lists_end).ok_or(Full)?;
        let arena_end = arena_at.checked_add(arena_len).ok_or(Full)?;
        let custom_method_rec_len = match self.custom_method {
            Some(m) => size_of::<RecHead>()
                .checked_add(align8(m.len()).ok_or(Full)?)
                .ok_or(Full)?,
            None => 0,
        };
        let ext_total_bytes = custom_method_rec_len
            .checked_add(self.ext_bytes.len())
            .ok_or(Full)?;
        let (ext_at, slab_len) = if ne > 0 {
            let ea = align8(arena_end).ok_or(Full)?;
            (ea, ea.checked_add(ext_total_bytes).ok_or(Full)?)
        } else {
            (0, arena_end)
        };
        let padded_slab = align8(slab_len).ok_or(Full)?;
        let total_wire = size_of::<RecHead>().checked_add(padded_slab).ok_or(Full)?;

        let head = AnswerSlab {
            version: SLAB_VERSION,
            op: self.op,
            flags: self.flags,
            status: self.status,
            method_id: self.method_id,
            n_pairs: nr,
            n_facts: nf,
            n_usage: nu,
            n_parts: np,
            n_ext: ne,
            _r0: 0,
            taken: self.taken,
            wake_at: self.wake_at,
            stream: self.stream,
            path: path_span,
            body: body_span,
            lists_at: u32::try_from(lists_at).map_err(|_| Full)?,
            arena_at: u32::try_from(arena_at).map_err(|_| Full)?,
            text_len: u32::try_from(text_len).map_err(|_| Full)?,
            secret_at: u32::try_from(secret_at).map_err(|_| Full)?,
            arena_len: u32::try_from(arena_len).map_err(|_| Full)?,
            ext_at: u32::try_from(ext_at).map_err(|_| Full)?,
        };
        let rec_head = RecHead {
            tag: g::ANSWER_SLAB,
            _r: 0,
            len: u32::try_from(slab_len).map_err(|_| Full)?,
        };

        const ZEROS: [u8; 8] = [0u8; 8];
        #[inline]
        fn part_span(p: &PartEntry<'_>, b_off: &mut u32, s_off: &mut u32) -> Span {
            if !p.has_span {
                Span {
                    off: p.raw_off,
                    len: p.raw_len,
                }
            } else if p.secret {
                let s = Span {
                    off: *s_off,
                    len: p.bytes.len() as u32,
                };
                *s_off += s.len;
                s
            } else {
                let s = Span {
                    off: *b_off,
                    len: p.bytes.len() as u32,
                };
                *b_off += s.len;
                s
            }
        }

        let mut hdr_buf = [0u8; size_of::<RecHead>() + size_of::<AnswerSlab>()];
        hdr_buf[..size_of::<RecHead>()].copy_from_slice(rec_head.as_bytes());
        hdr_buf[size_of::<RecHead>()..].copy_from_slice(head.as_bytes());

        out.room(total_wire)?;
        // Shape 1: header + optional body (no lists, path, or ext); skip 512 B stage and all list loops.
        if lists_bytes == 0 && ne == 0 && self.flags & flags::HAS_PATH == 0 {
            out.append(&hdr_buf);
            if has_body {
                if self.body_secret {
                    out.append_secret(self.body);
                } else if !self.body.is_empty() {
                    out.append(self.body);
                }
            }
            if padded_slab > slab_len {
                out.append(&ZEROS[..padded_slab - slab_len]);
            }
            return Ok(());
        }
        // Shape 2: header + parts only (transport emit / parts-only ingest); skip 512 B stage and non-part loops.
        if n_facts == 0
            && n_usage == 0
            && n_pairs == 0
            && ne == 0
            && !has_body
            && self.flags & flags::HAS_PATH == 0
        {
            out.append(&hdr_buf);
            let (mut b_off, mut s_off) = (0u32, secret_at as u32);
            for p in self.parts.iter() {
                let bytes = part_span(p, &mut b_off, &mut s_off);
                out.append(
                    PartSlot {
                        bytes,
                        stream: p.stream,
                        cls: p.cls,
                        flags: p.flags,
                    }
                    .as_bytes(),
                );
            }
            if bin_len != 0 {
                for p in self.parts.iter() {
                    if p.has_span && !p.secret && !p.bytes.is_empty() {
                        out.append(p.bytes);
                    }
                }
            }
            if self.has_secret_entry {
                for p in self.parts.iter() {
                    if p.has_span && p.secret {
                        out.append_secret(p.bytes);
                    }
                }
            }
            if padded_slab > slab_len {
                out.append(&ZEROS[..padded_slab - slab_len]);
            }
            return Ok(());
        }

        // Shape 3: general path with batched non-secret staging (all secrets strictly via `append_secret`).
        struct Stage<'w, W: RawWrite + ?Sized> {
            out: &'w mut W,
            buf: [u8; 512],
            len: usize,
        }
        impl<W: RawWrite + ?Sized> Stage<'_, W> {
            #[inline]
            fn push(&mut self, bytes: &[u8]) {
                let end = self.len.saturating_add(bytes.len());
                if let Some(free) = self.buf.get_mut(self.len..end) {
                    free.copy_from_slice(bytes);
                    self.len = end;
                } else {
                    self.flush();
                    self.out.append(bytes);
                }
            }
            #[inline]
            fn flush(&mut self) {
                if self.len > 0 {
                    self.out.append(&self.buf[..self.len]);
                    self.len = 0;
                }
            }
        }

        let mut stage = Stage {
            out,
            buf: [0u8; 512],
            len: 0,
        };
        stage.push(&hdr_buf);

        let mut t_off = path_len as u32;
        if n_facts != 0 {
            for f in self.facts.iter() {
                let slot = match f.val {
                    FactVal::U64(v) => FactSlot {
                        key: f.key,
                        kind: fact_kind::U64,
                        value: v,
                    },
                    FactVal::Text(s) => {
                        let sp = Span {
                            off: t_off,
                            len: s.len() as u32,
                        };
                        t_off += sp.len;
                        FactSlot {
                            key: f.key,
                            kind: fact_kind::TEXT,
                            value: sp.pack_u64(),
                        }
                    }
                };
                stage.push(slot.as_bytes());
            }
        }
        if n_usage != 0 {
            for u in self.usage.iter() {
                let sp = Span {
                    off: t_off,
                    len: u.name.len() as u32,
                };
                t_off += sp.len;
                stage.push(
                    UsageSlot {
                        name: sp,
                        micros: u.micros,
                    }
                    .as_bytes(),
                );
            }
        }

        let mut b_off = if has_body && !self.body_secret {
            (text_len + self.body.len()) as u32
        } else {
            text_len as u32
        };
        let mut s_off = if has_body && self.body_secret {
            (secret_at + self.body.len()) as u32
        } else {
            secret_at as u32
        };
        if n_parts != 0 {
            for p in self.parts.iter() {
                let bytes = part_span(p, &mut b_off, &mut s_off);
                stage.push(
                    PartSlot {
                        bytes,
                        stream: p.stream,
                        cls: p.cls,
                        flags: p.flags,
                    }
                    .as_bytes(),
                );
            }
        }
        if n_pairs != 0 {
            for p in self.pairs.iter() {
                let ns = if p.name.is_empty() {
                    Span::EMPTY
                } else {
                    let s = Span {
                        off: t_off,
                        len: p.name.len() as u32,
                    };
                    t_off += s.len;
                    s
                };
                let vs = if p.flags & pair_flags::PUBLIC != 0 {
                    let off = if p.flags & pair_flags::UTF8 != 0 {
                        &mut t_off
                    } else {
                        &mut b_off
                    };
                    let s = Span {
                        off: *off,
                        len: p.value.len() as u32,
                    };
                    *off += s.len;
                    s
                } else {
                    let s = Span {
                        off: s_off,
                        len: p.value.len() as u32,
                    };
                    s_off += s.len;
                    s
                };
                stage.push(
                    PairSlot {
                        name: ns,
                        value: vs,
                        known_id: p.known_id,
                        flags: p.flags,
                    }
                    .as_bytes(),
                );
            }
        }

        if arena_at > lists_end {
            stage.push(&ZEROS[..arena_at - lists_end]);
        }

        // Text region `[0..text_len)`. Request paths may carry query credentials (`?key=`),
        // so write `path` directly via `append_secret` (never staged) to preserve Q24 custody.
        if self.flags & flags::HAS_PATH != 0 {
            stage.flush();
            stage.out.append_secret(self.path.as_bytes());
        }
        if self.list_lens[0] != 0 {
            if n_facts != 0 {
                for f in self.facts.iter() {
                    if let FactVal::Text(s) = f.val {
                        stage.push(s.as_bytes());
                    }
                }
            }
            if n_usage != 0 {
                for u in self.usage.iter() {
                    stage.push(u.name.as_bytes());
                }
            }
            if n_pairs != 0 {
                for p in self.pairs.iter() {
                    stage.push(p.name.as_bytes());
                    if p.flags & pair_flags::PUBLIC != 0 && p.flags & pair_flags::UTF8 != 0 {
                        stage.push(p.value);
                    }
                }
            }
        }

        // Public binary region `[text_len..secret_at)`.
        if has_body && !self.body_secret {
            stage.push(self.body);
        }
        if self.list_lens[1] != 0 {
            if n_parts != 0 {
                for p in self.parts.iter() {
                    if p.has_span && !p.secret {
                        stage.push(p.bytes);
                    }
                }
            }
            if n_pairs != 0 {
                for p in self.pairs.iter() {
                    if p.flags & pair_flags::PUBLIC != 0 && p.flags & pair_flags::UTF8 == 0 {
                        stage.push(p.value);
                    }
                }
            }
        }
        stage.flush();

        // Secret region `[secret_at..arena_len)`: written exclusively via `append_secret`, an empty secret
        // too, which is what marks a `Reply` as holding custody bytes.
        if has_body && self.body_secret {
            stage.out.append_secret(self.body);
        }
        if self.has_secret_entry {
            if n_parts != 0 {
                for p in self.parts.iter() {
                    if p.has_span && p.secret {
                        stage.out.append_secret(p.bytes);
                    }
                }
            }
            if n_pairs != 0 {
                for p in self.pairs.iter() {
                    if p.flags & pair_flags::PUBLIC == 0 {
                        stage.out.append_secret(p.value);
                    }
                }
            }
        }

        // Optional `ext_at` tail.
        if ne > 0 {
            if ext_at > arena_end {
                stage.push(&ZEROS[..ext_at - arena_end]);
            }
            if let Some(m) = self.custom_method {
                let m_len = u32::try_from(m.len()).map_err(|_| Full)?;
                let m_pad = align8(m.len()).ok_or(Full)? - m.len();
                stage.push(
                    RecHead {
                        tag: g::H_METHOD,
                        _r: 0,
                        len: m_len,
                    }
                    .as_bytes(),
                );
                stage.push(m.as_bytes());
                if m_pad > 0 {
                    stage.push(&ZEROS[..m_pad]);
                }
            }
            stage.flush();
            if !self.ext_bytes.is_empty() {
                if self.ext_secret {
                    stage.out.append_secret(self.ext_bytes);
                } else {
                    stage.out.append(self.ext_bytes);
                }
            }
        }

        if padded_slab > slab_len {
            stage.out.append(&ZEROS[..padded_slab - slab_len]);
        }
        Ok(())
    }
}

/// Widest `AnswerSlab.flags` mask each operation may state: what [`validate_slab`] checks. The plane decoder
/// narrows it by the call and by what the image declared (`plane_flag_masks`).
pub const fn op_allow_mask(o: u16) -> Option<u32> {
    use flags::*;
    Some(match o {
        op::PLANE_REQUEST => {
            RESPOND
                | END
                | BODY
                | TRAILERS
                | FORWARD
                | FWD_STREAM
                | UP_ORIGIN_PATH
                | UP_BODY
                | UP_BODY_UNCHANGED
                | UP_END
                | UP_CUT
                | FINISH
                | FINISH_CLOSED
                | LEDGER_UNREAD_UNREADABLE
                | LEDGER_UNREAD_TRUNCATED
                | HAS_WAKE_AT
                | BODY_SECRET
                | HAS_PATH
        }
        op::PLANE_UPSTREAM => {
            UP_ORIGIN_PATH
                | UP_BODY
                | UP_BODY_UNCHANGED
                | UP_END
                | UP_OPEN
                | UP_CUT
                | LEDGER_UNREAD_UNREADABLE
                | LEDGER_UNREAD_TRUNCATED
                | BODY_SECRET
                | HAS_PATH
        }
        op::PLANE_PIECE_CLIENT => {
            RESPOND
                | END
                | BODY
                | TRAILERS
                | UP_BODY
                | UP_END
                | UP_CUT
                | FINISH
                | FINISH_CLOSED
                | LEDGER_UNREAD_UNREADABLE
                | LEDGER_UNREAD_TRUNCATED
                | HAS_WAKE_AT
                | BODY_SECRET
                | HAS_PATH
        }
        op::PLANE_PIECE_UPSTREAM => {
            RESPOND
                | END
                | BODY
                | CL_BODY_UNCHANGED
                | TRAILERS
                | UP_BODY
                | UP_END
                | UP_CUT
                | FINISH
                | FINISH_CLOSED
                | LEDGER_UNREAD_UNREADABLE
                | LEDGER_UNREAD_TRUNCATED
                | HAS_WAKE_AT
                | BODY_SECRET
                | HAS_PATH
        }
        op::PLANE_PIECE_CORE => {
            RESPOND
                | END
                | BODY
                | TRAILERS
                | FORWARD
                | FWD_STREAM
                | UP_BODY
                | UP_END
                | UP_CUT
                | FINISH
                | FINISH_CLOSED
                | LEDGER_UNREAD_UNREADABLE
                | LEDGER_UNREAD_TRUNCATED
                | HAS_WAKE_AT
                | BODY_SECRET
                | HAS_PATH
        }
        op::PLANE_END => LEDGER_UNREAD_UNREADABLE | LEDGER_UNREAD_TRUNCATED,
        op::PLANE_RENDER => RESPOND | END | BODY | TRAILERS | BODY_SECRET,
        op::PLANE_PROBE => {
            UP_ORIGIN_PATH
                | UP_BODY
                | UP_END
                | UP_CUT
                | LEDGER_UNREAD_UNREADABLE
                | LEDGER_UNREAD_TRUNCATED
                | BODY_SECRET
                | HAS_PATH
        }
        op::TRANSPORT_BEGIN => {
            T_SESSION | T_SESSION_MULTIPLEX | HAS_WAKE_AT | T_CLOSE_GRACEFUL | T_CLOSE_ABORT
        }
        op::TRANSPORT_INGEST => {
            T_TAKEN
                | T_HEAD
                | T_END_STREAM
                | T_BODY
                | T_STREAM_END
                | T_CLOSE_GRACEFUL
                | T_CLOSE_ABORT
                | T_NO_NEW_STREAMS
                | HAS_WAKE_AT
                | BODY_SECRET
                | HAS_PATH
        }
        op::TRANSPORT_EMIT => {
            T_STREAM_BUSY | T_NO_NEW_STREAMS | T_CLOSE_GRACEFUL | T_CLOSE_ABORT | HAS_WAKE_AT
        }
        op::TRANSPORT_TIMER => {
            T_TAKEN | T_CLOSE_GRACEFUL | T_CLOSE_ABORT | T_NO_NEW_STREAMS | HAS_WAKE_AT
        }
        op::TRANSPORT_OTHER => T_CLOSE_GRACEFUL | T_CLOSE_ABORT | T_NO_NEW_STREAMS | HAS_WAKE_AT,
        _ => return None,
    })
}

/// Zero-copy borrowed view of an `AnswerSlab` that has passed single-pass validation.
#[derive(Clone, Copy, Debug)]
pub struct ValidatedSlab<'o> {
    bytes: &'o [u8],
    header: AnswerSlab,
    text: &'o str,
    arena: &'o [u8],
    /// [`Self::pairs_bound`] of a transport slab, summed while its pairs were checked.
    pairs_bound: usize,
    usage_off: usize,
    parts_off: usize,
    pairs_off: usize,
    custom_method: Option<&'o str>,
    ext_tail_off: usize,
    part_mask: u16,
    pair_flags_seen: u8,
    fact_flags: u8,
}

impl<'o> ValidatedSlab<'o> {
    #[inline]
    pub const fn part_mask(&self) -> u16 {
        self.part_mask
    }

    #[inline]
    pub const fn fact_flags(&self) -> u8 {
        self.fact_flags
    }

    #[inline]
    pub const fn has_upstream_pair(&self) -> bool {
        self.pair_flags_seen & 1 != 0
    }

    #[inline]
    pub const fn has_non_upstream_pair(&self) -> bool {
        self.pair_flags_seen & 6 != 0
    }

    #[inline]
    pub const fn has_client_header_pair(&self) -> bool {
        self.pair_flags_seen & 2 != 0
    }

    #[inline]
    pub const fn has_trailer_pair(&self) -> bool {
        self.pair_flags_seen & 4 != 0
    }
    #[inline]
    pub const fn header(&self) -> &AnswerSlab {
        &self.header
    }

    #[inline]
    pub const fn text(&self) -> &'o str {
        self.text
    }

    #[inline]
    pub const fn arena(&self) -> &'o [u8] {
        self.arena
    }

    #[inline]
    pub fn str_span(&self, s: Span) -> &'o str {
        &self.text[s.off as usize..s.off as usize + s.len as usize]
    }

    #[inline]
    pub fn bytes_span(&self, s: Span) -> &'o [u8] {
        &self.arena[s.off as usize..s.off as usize + s.len as usize]
    }

    #[inline]
    pub const fn is_secret_span(&self, s: Span) -> bool {
        s.len > 0 && s.off >= self.header.secret_at
    }

    #[inline]
    pub fn path(&self) -> Option<&'o str> {
        (self.header.flags & flags::HAS_PATH != 0).then(|| self.str_span(self.header.path))
    }

    #[inline]
    pub fn body(&self) -> Option<&'o [u8]> {
        (self.header.flags & (flags::BODY | flags::UP_BODY | flags::T_BODY) != 0)
            .then(|| self.bytes_span(self.header.body))
    }

    #[inline]
    pub fn method_str(&self) -> Option<&'o str> {
        if self.header.method_id == method::CUSTOM {
            self.custom_method
        } else {
            method::as_str(self.header.method_id)
        }
    }

    /// Remaining `ext_at` fallback records (excluding the consumed `H_METHOD` record 0 when
    /// `method_id == method::CUSTOM`).
    #[inline]
    pub fn ext_records(&self) -> Records<'o> {
        if self.ext_tail_off >= self.bytes.len() {
            Records::new(&[])
        } else {
            Records::new(&self.bytes[self.ext_tail_off..])
        }
    }

    #[inline]
    pub fn facts(&self) -> impl ExactSizeIterator<Item = FactSlot> + 'o {
        let len = usize::from(self.header.n_facts) * size_of::<FactSlot>();
        let facts_off = self.header.lists_at as usize;
        self.bytes[facts_off..facts_off + len]
            .as_chunks::<{ size_of::<FactSlot>() }>()
            .0
            .iter()
            .map(|chunk| FactSlot::read_from_prefix(chunk).expect("validated").0)
    }

    #[inline]
    pub fn usage(&self) -> impl ExactSizeIterator<Item = (&'o str, u64)> + 'o {
        let len = usize::from(self.header.n_usage) * size_of::<UsageSlot>();
        let text = self.text;
        self.bytes[self.usage_off..self.usage_off + len]
            .as_chunks::<{ size_of::<UsageSlot>() }>()
            .0
            .iter()
            .map(move |chunk| {
                let u = UsageSlot::read_from_prefix(chunk).expect("validated").0;
                (
                    &text[u.name.off as usize..u.name.off as usize + u.name.len as usize],
                    u.micros,
                )
            })
    }

    #[inline]
    pub fn parts(&self) -> impl ExactSizeIterator<Item = PartSlot> + 'o {
        let len = usize::from(self.header.n_parts) * size_of::<PartSlot>();
        self.bytes[self.parts_off..self.parts_off + len]
            .as_chunks::<{ size_of::<PartSlot>() }>()
            .0
            .iter()
            .map(|chunk| PartSlot::read_from_prefix(chunk).expect("validated").0)
    }

    #[inline]
    pub fn pairs(&self) -> impl ExactSizeIterator<Item = (&'o str, &'o [u8], PairSlot)> + 'o {
        let len = usize::from(self.header.n_pairs) * size_of::<PairSlot>();
        let (text, arena) = (self.text, self.arena);
        self.bytes[self.pairs_off..self.pairs_off + len]
            .as_chunks::<{ size_of::<PairSlot>() }>()
            .0
            .iter()
            .map(move |chunk| {
                let p = PairSlot::read_from_prefix(chunk).expect("validated").0;
                let name = if !p.name.is_empty() {
                    &text[p.name.off as usize..p.name.off as usize + p.name.len as usize]
                } else {
                    known_header::as_str(p.known_id).expect("validated")
                };
                let value =
                    &arena[p.value.off as usize..p.value.off as usize + p.value.len as usize];
                (name, value, p)
            })
    }

    /// The most bytes this slab's pairs take as `PAIR` records: `24 + name + value` each, saturating. A
    /// transport slab's was summed by its validation; only transport heads are encoded, so a plane
    /// slab's is walked for here.
    #[inline]
    pub fn pairs_bound(&self) -> usize {
        if op::is_transport(self.header.op) {
            return self.pairs_bound;
        }
        self.pairs().fold(0, |n, (name, value, _)| {
            add_pair_bound(n, name.len(), value.len())
        })
    }
}

/// `n` and the most bytes one `PAIR` record of these lengths takes.
#[inline]
const fn add_pair_bound(n: usize, name_len: usize, value_len: usize) -> usize {
    n.saturating_add(24)
        .saturating_add(name_len)
        .saturating_add(value_len)
}

/// Safe byte upper bound for encoding `slab` as head records via [`encode_slab_head`].
pub fn slab_head_encoded_bound(slab: ValidatedSlab<'_>) -> usize {
    let mut n = 32usize.saturating_add(slab.pairs_bound());
    if let Some(m) = slab.method_str() {
        n = n.saturating_add(16).saturating_add(m.len());
    }
    if let Some(p) = slab.path() {
        n = n.saturating_add(16).saturating_add(p.len());
    }
    for f in slab.facts() {
        if f.kind == fact_kind::TEXT {
            n = n
                .saturating_add(16)
                .saturating_add(Span::unpack_u64(f.value).len as usize);
        }
    }
    n
}

trait SlabHeadSink: Writer {
    fn put_path_secret(&mut self, tag: u16, s: &str) -> Result<(), Full>;
    fn put_public_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full>;
}

impl SlabHeadSink for Reply {
    #[inline]
    fn put_path_secret(&mut self, tag: u16, s: &str) -> Result<(), Full> {
        self.put_text_secret(tag, s)
    }
    #[inline]
    fn put_public_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        self.put_pair_plain(tag, name, value)
    }
}

impl SlabHeadSink for crate::records::Fixed<'_> {
    #[inline]
    fn put_path_secret(&mut self, tag: u16, s: &str) -> Result<(), Full> {
        self.put_text_secret(tag, s)
    }
    #[inline]
    fn put_public_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        self.put_pair_plain(tag, name, value)
    }
}

fn encode_slab_head_impl<W: SlabHeadSink>(
    slab: ValidatedSlab<'_>,
    dst: &mut W,
) -> Result<(), Full> {
    let hdr = slab.header();
    if let Some(m) = slab.method_str() {
        dst.put_text(g::H_METHOD, m)?;
    }
    if let Some(p) = slab.path() {
        dst.put_path_secret(g::H_PATH, p)?;
    }
    if hdr.status != 0 {
        dst.put_pod(
            g::H_STATUS,
            &U32Rec {
                value: u32::from(hdr.status),
                _r: 0,
            },
        )?;
    }
    for f in slab.facts() {
        if f.kind == fact_kind::TEXT {
            let val = slab.str_span(Span::unpack_u64(f.value));
            if f.key == u32::from(g::H_SCHEME) {
                dst.put_text(g::H_SCHEME, val)?;
            } else if f.key == u32::from(g::H_AUTHORITY) {
                dst.put_text(g::H_AUTHORITY, val)?;
            }
        }
    }
    for (name, val, slot) in slab.pairs() {
        if slot.flags & pair_flags::PUBLIC != 0 {
            dst.put_public_pair(g::PAIR, name, val)?;
        } else {
            dst.put_pair(g::PAIR, name, val)?;
        }
    }
    Ok(())
}

/// Encodes a validated transport head slab directly into a [`crate::records::Fixed`] buffer.
/// Sensitive values and request paths are routed via protected secret copies (Q24).
pub fn encode_slab_head_fixed(
    slab: ValidatedSlab<'_>,
    dst: &mut crate::records::Fixed<'_>,
) -> Result<(), Full> {
    encode_slab_head_impl(slab, dst)
}

/// Encodes a validated transport head slab into ordinary head records inside `dst`, for the engine and
/// `plugin-loader`; `busbar-host` writes the same records with [`encode_slab_head_fixed`].
///
/// Marks `dst` secret up front so request paths carrying query credentials (`?key=`) are copied
/// through the protected path and wiped on any buffer regrowth, `clear`, or `Drop` (Q24).
pub fn encode_slab_head(slab: ValidatedSlab<'_>, dst: &mut Reply) -> Result<(), Full> {
    dst.mark_secret();
    // One block for the whole head. A refusal is not final here: each record asks for its own room.
    let _ = crate::records::RawWrite::room(dst, slab_head_encoded_bound(slab));
    encode_slab_head_impl(slab, dst)
}

#[inline]
fn check_span(s: Span, limit: u32) -> Result<(usize, usize), RecErr> {
    let end = s.off.checked_add(s.len).ok_or(RecErr::Size)?;
    if end > limit {
        return Err(RecErr::Size);
    }
    Ok((s.off as usize, end as usize))
}

#[inline]
fn check_text_span(s: Span, text: &str, text_len: u32) -> Result<&str, RecErr> {
    let (a, b) = check_span(s, text_len)?;
    if !text.is_char_boundary(a) || !text.is_char_boundary(b) {
        return Err(RecErr::Utf8);
    }
    Ok(&text[a..b])
}

#[inline]
fn check_body_span(
    s: Span,
    arena_len: u32,
    secret_at: u32,
    flagged_secret: bool,
) -> Result<bool, RecErr> {
    let (_, end) = check_span(s, arena_len)?;
    if s.len == 0 {
        return Ok(false);
    }
    let touches_secret = end > secret_at as usize;
    let starts_below = (s.off as usize) < secret_at as usize;
    if touches_secret && starts_below {
        return Err(RecErr::Size);
    }
    if touches_secret && !flagged_secret {
        return Err(RecErr::Size);
    }
    Ok(touches_secret)
}

#[inline]
fn check_msg_flags(f: u32) -> Result<(), RecErr> {
    let allowed =
        crate::transport::MSG_TEXT | crate::transport::MSG_BINARY | crate::transport::MSG_FIN;
    if f & !allowed != 0 {
        return Err(RecErr::Size);
    }
    match f & (crate::transport::MSG_TEXT | crate::transport::MSG_BINARY) {
        0 if f == 0 => Ok(()),
        crate::transport::MSG_TEXT | crate::transport::MSG_BINARY => Ok(()),
        _ => Err(RecErr::Size),
    }
}

/// Whether the padding `bytes[from..to]` is all zero, compared as `u64` words. Every pad lies behind the
/// 88-byte header, so the word it ends in is there to load whole; a short pad is that word's last bytes.
#[inline]
fn zero_pad(bytes: &[u8], from: usize, to: usize) -> bool {
    let len = to - from;
    if len == 0 {
        return true;
    }
    let Some(last) = bytes[..to].last_chunk::<8>() else {
        return false;
    };
    let last = u64::from_le_bytes(*last);
    if len < 8 {
        return last >> (64 - 8 * len) == 0;
    }
    let words = bytes[from..to].as_chunks::<8>().0;
    last == 0 && words.iter().all(|word| u64::from_le_bytes(*word) == 0)
}

/// The slots of one list, `bytes[from..to]`; an empty list is not looked at.
#[inline]
fn list_slots<const N: usize>(bytes: &[u8], from: usize, to: usize) -> &[[u8; N]] {
    if from == to {
        return &[];
    }
    bytes[from..to].as_chunks::<N>().0
}

/// Single-pass host validator for `tag::ANSWER_SLAB` payload bytes.
///
/// Validates header version/reserved/op/flags, all slot bounds and zero padding, single-pass UTF-8
/// over `[0..text_len)`, Q24 custody boundaries (`secret_at` & `BODY_SECRET`), per-op conflicts,
/// `method_id == CUSTOM` ext record 0 `H_METHOD`, and all `ext_at` framing before any side effect.
pub fn validate_slab(bytes: &[u8]) -> Result<ValidatedSlab<'_>, RecErr> {
    let (h, _) = AnswerSlab::read_from_prefix(bytes).map_err(|_| RecErr::Size)?;
    if h.version != SLAB_VERSION || h._r0 != 0 {
        return Err(RecErr::Reserved);
    }
    let Some(allow) = op_allow_mask(h.op) else {
        return Err(RecErr::Size);
    };
    if h.flags & !allow != 0 {
        return Err(RecErr::Size);
    }
    let lists_at = h.lists_at as usize;
    let arena_at = h.arena_at as usize;
    if lists_at < size_of::<AnswerSlab>()
        || !lists_at.is_multiple_of(8)
        || !arena_at.is_multiple_of(8)
    {
        return Err(RecErr::Size);
    }

    let facts_bytes = usize::from(h.n_facts)
        .checked_mul(size_of::<FactSlot>())
        .ok_or(RecErr::Size)?;
    let usage_bytes = usize::from(h.n_usage)
        .checked_mul(size_of::<UsageSlot>())
        .ok_or(RecErr::Size)?;
    let parts_bytes = usize::from(h.n_parts)
        .checked_mul(size_of::<PartSlot>())
        .ok_or(RecErr::Size)?;
    let pairs_bytes = usize::from(h.n_pairs)
        .checked_mul(size_of::<PairSlot>())
        .ok_or(RecErr::Size)?;

    let usage_off = lists_at.checked_add(facts_bytes).ok_or(RecErr::Size)?;
    let parts_off = usage_off.checked_add(usage_bytes).ok_or(RecErr::Size)?;
    let pairs_off = parts_off.checked_add(parts_bytes).ok_or(RecErr::Size)?;
    let lists_end = pairs_off.checked_add(pairs_bytes).ok_or(RecErr::Size)?;
    if lists_end > arena_at || arena_at > bytes.len() {
        return Err(RecErr::Size);
    }
    if !zero_pad(bytes, size_of::<AnswerSlab>(), lists_at) || !zero_pad(bytes, lists_end, arena_at)
    {
        return Err(RecErr::Reserved);
    }
    if h.text_len > h.secret_at || h.secret_at > h.arena_len {
        return Err(RecErr::Size);
    }
    let arena_end = arena_at
        .checked_add(h.arena_len as usize)
        .ok_or(RecErr::Size)?;
    if arena_end > bytes.len() {
        return Err(RecErr::Size);
    }
    if h.n_ext == 0 {
        if h.ext_at != 0 || arena_end != bytes.len() {
            return Err(RecErr::Size);
        }
    } else {
        let ext_at = h.ext_at as usize;
        if ext_at < arena_end || !ext_at.is_multiple_of(8) || ext_at > bytes.len() {
            return Err(RecErr::Size);
        }
        if !zero_pad(bytes, arena_end, ext_at) {
            return Err(RecErr::Reserved);
        }
    }

    check_header_rules(&h)?;

    let arena = &bytes[arena_at..arena_end];
    let text = if h.text_len == 0 {
        ""
    } else {
        core::str::from_utf8(&arena[..h.text_len as usize]).map_err(|_| RecErr::Utf8)?
    };

    if h.flags & flags::HAS_PATH != 0 {
        let p = check_text_span(h.path, text, h.text_len)?;
        if h.flags & flags::UP_ORIGIN_PATH != 0 && !crate::plane::origin_path_ok(p.as_bytes()) {
            return Err(RecErr::Size);
        }
    } else if h.path != Span::EMPTY {
        return Err(RecErr::Size);
    }

    let flagged_secret = h.flags & flags::BODY_SECRET != 0;
    let has_body = h.flags & (flags::BODY | flags::UP_BODY | flags::T_BODY) != 0;
    let mut body_is_plain = false;
    if has_body {
        let body_secret = check_body_span(h.body, h.arena_len, h.secret_at, flagged_secret)?;
        if h.body.len > 0 && !body_secret {
            body_is_plain = true;
        }
    } else if h.body != Span::EMPTY {
        return Err(RecErr::Size);
    }

    let transport = op::is_transport(h.op);
    let mut fact_flags = 0u8;
    for chunk in list_slots::<{ size_of::<FactSlot>() }>(bytes, lists_at, usage_off) {
        let f = FactSlot::read_from_prefix(chunk)
            .map_err(|_| RecErr::Size)?
            .0;
        if transport {
            if f.kind != fact_kind::TEXT
                || (f.key != u32::from(g::H_SCHEME) && f.key != u32::from(g::H_AUTHORITY))
            {
                return Err(RecErr::Size);
            }
            let _ = check_text_span(Span::unpack_u64(f.value), text, h.text_len)?;
            continue;
        }
        match f.kind {
            fact_kind::U64 => {}
            fact_kind::TEXT => {
                let _ = check_text_span(Span::unpack_u64(f.value), text, h.text_len)?;
            }
            _ => return Err(RecErr::Size),
        }
        if (crate::fail::fact::PJ_MEMBER..=crate::fail::fact::PJ_TEXT_COMPLETE).contains(&f.key)
            || matches!(
                f.key,
                crate::plane::W_PROVIDER
                    | crate::plane::F_MEMBER_REFUSAL
                    | crate::plane::F_ASK_PENDING
                    | crate::plane::W_NEEDS
            )
        {
            fact_flags |= 2;
        } else if (0x100..0x200).contains(&f.key) {
            fact_flags |= 1;
        }
    }

    for chunk in list_slots::<{ size_of::<UsageSlot>() }>(bytes, usage_off, parts_off) {
        let u = UsageSlot::read_from_prefix(chunk)
            .map_err(|_| RecErr::Size)?
            .0;
        let name = check_text_span(u.name, text, h.text_len)?;
        if !ledger::valid_thing(name) {
            return Err(RecErr::Utf8);
        }
    }

    let mut any_secret_part = false;
    let mut part_mask = 0u16;
    for chunk in list_slots::<{ size_of::<PartSlot>() }>(bytes, parts_off, pairs_off) {
        let p = PartSlot::read_from_prefix(chunk)
            .map_err(|_| RecErr::Size)?
            .0;
        if check_part(&h, &p)? {
            any_secret_part = true;
        }
        if p.cls < 16 {
            part_mask |= 1u16 << p.cls;
        }
    }
    if flagged_secret && (!has_body || body_is_plain) && !any_secret_part {
        return Err(RecErr::Size);
    }

    let (mut pair_flags_seen, mut pairs_bound) = (0u8, 0usize);
    for chunk in list_slots::<{ size_of::<PairSlot>() }>(bytes, pairs_off, lists_end) {
        let p = PairSlot::read_from_prefix(chunk)
            .map_err(|_| RecErr::Size)?
            .0;
        let name_len = check_pair(&h, &p, text)?;
        if transport {
            pairs_bound = add_pair_bound(pairs_bound, name_len, p.value.len as usize);
        }
        pair_flags_seen |= if p.flags & pair_flags::UPSTREAM != 0 {
            1
        } else if p.flags & pair_flags::TRAILER != 0 {
            4
        } else {
            2
        };
    }

    // Validate `ext_at` framing, forbid nested `ANSWER_SLAB`, and enforce `method_id == CUSTOM`.
    let mut custom_method = None;
    let mut ext_tail_off = bytes.len();
    if h.n_ext > 0 {
        let mut recs = Records::new(&bytes[h.ext_at as usize..]);
        let mut count = 0usize;
        if h.method_id == method::CUSTOM {
            let first = recs.next().ok_or(RecErr::Size)??;
            if first.tag != g::H_METHOD {
                return Err(RecErr::Size);
            }
            let m = first.text()?;
            if m.is_empty() {
                return Err(RecErr::Size);
            }
            custom_method = Some(m);
            ext_tail_off = bytes.len() - recs.rest().len();
            count = 1;
        } else {
            ext_tail_off = h.ext_at as usize;
        }
        for rec in recs {
            let rec = rec?;
            if rec.tag == g::ANSWER_SLAB {
                return Err(RecErr::Unknown(g::ANSWER_SLAB));
            }
            if rec.tag == g::H_METHOD {
                return Err(RecErr::Size);
            }
            count += 1;
        }
        if count != usize::from(h.n_ext) {
            return Err(RecErr::Size);
        }
    } else if h.method_id == method::CUSTOM {
        return Err(RecErr::Size);
    }

    Ok(ValidatedSlab {
        bytes,
        header: h,
        text,
        arena,
        pairs_bound,
        usage_off,
        parts_off,
        pairs_off,
        custom_method,
        ext_tail_off,
        part_mask,
        pair_flags_seen,
        fact_flags,
    })
}

fn check_header_rules(h: &AnswerSlab) -> Result<(), RecErr> {
    use flags::*;
    let f = h.flags;
    if !method::is_valid(h.method_id) {
        return Err(RecErr::Size);
    }
    if (f & (LEDGER_UNREAD_UNREADABLE | LEDGER_UNREAD_TRUNCATED))
        == (LEDGER_UNREAD_UNREADABLE | LEDGER_UNREAD_TRUNCATED)
    {
        return Err(RecErr::Size);
    }
    if f & HAS_WAKE_AT == 0 && h.wake_at != 0 {
        return Err(RecErr::Size);
    }
    if f & T_TAKEN == 0 && h.taken != 0 {
        return Err(RecErr::Size);
    }
    if f & T_TAKEN != 0 && u32::try_from(h.taken).is_err() {
        return Err(RecErr::Size);
    }

    if op::is_plane(h.op) {
        let status_bad = if f & RESPOND != 0 {
            !(100..=599).contains(&h.status)
        } else {
            h.status != 0
        };
        let conflict = (f & BODY != 0 && f & (UP_BODY | CL_BODY_UNCHANGED) != 0)
            || (f & (UP_BODY | UP_OPEN) != 0 && f & UP_BODY_UNCHANGED != 0)
            || (f & FWD_STREAM != 0 && f & FORWARD == 0)
            || (f & UP_ORIGIN_PATH != 0 && f & HAS_PATH == 0)
            || (f & TRAILERS != 0 && f & END == 0);
        let client = f & (RESPOND | BODY | CL_BODY_UNCHANGED | TRAILERS | END) != 0;
        let up = f
            & (UP_BODY | UP_BODY_UNCHANGED | UP_END | UP_OPEN | UP_CUT | UP_ORIGIN_PATH | HAS_PATH)
            != 0
            || h.method_id != method::NONE;
        let op_bad = (h.op == op::PLANE_END && (h.n_pairs > 0 || h.n_parts > 0))
            || (h.op == op::PLANE_RENDER
                && (f & (RESPOND | END) != RESPOND | END
                    || (h.n_facts | h.n_usage | h.n_parts | h.n_ext) != 0));
        if status_bad
            || conflict
            || (f & FORWARD != 0 && client)
            || (f & FINISH_CLOSED != 0 && (f & (FORWARD | HAS_WAKE_AT) != 0 || up))
            || op_bad
        {
            return Err(RecErr::Size);
        }
    } else {
        let bad_head = if f & T_HEAD != 0 {
            h.status != 0 && !(100..=599).contains(&h.status)
        } else {
            f & HAS_PATH != 0
                || h.status != 0
                || h.method_id != method::NONE
                || (h.n_pairs | h.n_facts) != 0
        };
        let bad_begin = h.op == op::TRANSPORT_BEGIN
            && (f & T_SESSION == 0
                || (h.stream as u32 != 0, (h.stream >> 32) as u32 != 0)
                    != (f & T_SESSION_MULTIPLEX != 0, f & T_SESSION_MULTIPLEX != 0));
        if h.n_usage > 0
            || (f & (T_CLOSE_GRACEFUL | T_CLOSE_ABORT) == T_CLOSE_GRACEFUL | T_CLOSE_ABORT)
            || (f & T_SESSION_MULTIPLEX != 0 && f & T_SESSION == 0)
            || (f & T_END_STREAM != 0 && (f & T_HEAD == 0 || f & (T_BODY | T_STREAM_END) != 0))
            || bad_head
            || (f & T_STREAM_BUSY != 0
                && (f != T_STREAM_BUSY
                    || (h.n_parts | h.n_pairs | h.n_facts | h.n_usage | h.n_ext) != 0))
            || bad_begin
            || (matches!(h.op, op::TRANSPORT_INGEST | op::TRANSPORT_TIMER) && f & T_TAKEN == 0)
            || (h.op == op::TRANSPORT_TIMER && h.taken != 0)
        {
            return Err(RecErr::Size);
        }
    }
    Ok(())
}

fn check_part(h: &AnswerSlab, p: &PartSlot) -> Result<bool, RecErr> {
    const PLANE_MSG_BITS: u32 =
        crate::plane::MSG_TEXT | crate::plane::MSG_BINARY | crate::plane::MSG_FIN;
    let flagged_secret = h.flags & flags::BODY_SECRET != 0;
    let mut touches_secret = false;
    match p.cls {
        part_cls::WIRE_CONTROL => {
            if !op::is_transport(h.op)
                || p.flags != 0
                || p.bytes.is_empty()
                || p.bytes.off < h.secret_at
            {
                return Err(RecErr::Size);
            }
            let _ = check_span(p.bytes, h.arena_len)?;
        }
        part_cls::WIRE_PAYLOAD => {
            if !op::is_transport(h.op) || p.flags != 0 || p.bytes.is_empty() {
                return Err(RecErr::Size);
            }
            let _ = check_span(p.bytes, h.secret_at)?;
        }
        part_cls::WIRE_SEALED => {
            if !op::is_transport(h.op) || p.bytes.off.checked_add(p.bytes.len).is_none() {
                return Err(RecErr::Size);
            }
        }
        part_cls::WIRE_END => {
            if !op::is_transport(h.op)
                || p.flags != 0
                || !(crate::transport::END_FLUSH..=crate::transport::END_FAILED)
                    .contains(&p.bytes.off)
            {
                return Err(RecErr::Size);
            }
        }
        part_cls::STREAM_BODY => {
            if !op::is_transport(h.op)
                || (p.stream == h.stream && h.flags & flags::T_END_STREAM != 0)
            {
                return Err(RecErr::Size);
            }
            check_msg_flags(p.flags)?;
            touches_secret = check_body_span(p.bytes, h.arena_len, h.secret_at, flagged_secret)?;
        }
        part_cls::STREAM_END => {
            if !op::is_transport(h.op)
                || p.bytes != Span::EMPTY
                || p.flags != 0
                || (p.stream == h.stream
                    && h.flags & (flags::T_END_STREAM | flags::T_STREAM_END) != 0)
            {
                return Err(RecErr::Size);
            }
        }
        part_cls::STREAM_OPENED | part_cls::STREAM_FULL | part_cls::STREAM_WRITABLE => {
            if !op::is_transport(h.op) || p.bytes != Span::EMPTY || p.flags != 0 {
                return Err(RecErr::Size);
            }
        }
        part_cls::STREAM_RESET => {
            if !op::is_transport(h.op)
                || p.bytes.len != 0
                || p.flags & !crate::transport::RESET_NOT_PROCESSED != 0
            {
                return Err(RecErr::Size);
            }
        }
        part_cls::PLANE_MSG => {
            if !op::is_plane(h.op)
                || matches!(
                    h.op,
                    op::PLANE_UPSTREAM | op::PLANE_PROBE | op::PLANE_END | op::PLANE_RENDER
                )
                || h.flags & flags::FORWARD != 0
                || p.stream != 0
                || p.flags & !PLANE_MSG_BITS != 0
            {
                return Err(RecErr::Size);
            }
            touches_secret = check_body_span(p.bytes, h.arena_len, h.secret_at, flagged_secret)?;
        }
        part_cls::PLANE_UP_MSG => {
            if !op::is_plane(h.op)
                || matches!(h.op, op::PLANE_END | op::PLANE_RENDER)
                || h.flags & (flags::FINISH_CLOSED | flags::UP_BODY_UNCHANGED) != 0
                || p.stream != 0
                || p.flags & !PLANE_MSG_BITS != 0
            {
                return Err(RecErr::Size);
            }
            touches_secret = check_body_span(p.bytes, h.arena_len, h.secret_at, flagged_secret)?;
        }
        _ => return Err(RecErr::Size),
    }
    Ok(touches_secret)
}

/// Checks one pair slot; the length of the name it states (its own, or its known id's) is the answer.
fn check_pair(h: &AnswerSlab, p: &PairSlot, text: &str) -> Result<usize, RecErr> {
    if p.flags & !pair_flags::ALL != 0 {
        return Err(RecErr::Size);
    }
    if p.flags & pair_flags::TRAILER != 0 && (!op::is_plane(h.op) || h.flags & flags::TRAILERS == 0)
    {
        return Err(RecErr::Size);
    }
    if p.flags & pair_flags::UPSTREAM != 0
        && (!op::is_plane(h.op)
            || h.op == op::PLANE_RENDER
            || h.op == op::PLANE_END
            || h.flags & flags::FINISH_CLOSED != 0
            || p.flags & pair_flags::TRAILER != 0)
    {
        return Err(RecErr::Size);
    }
    let name = if p.known_id != known_header::NONE {
        let known = known_header::as_str(p.known_id).ok_or(RecErr::Size)?;
        if !p.name.is_empty() {
            let raw = check_text_span(p.name, text, h.text_len)?;
            if !raw.eq_ignore_ascii_case(known) {
                return Err(RecErr::Size);
            }
            raw
        } else {
            known
        }
    } else {
        let raw = check_text_span(p.name, text, h.text_len)?;
        if raw.is_empty() {
            return Err(RecErr::Size);
        }
        raw
    };
    let is_public = p.flags & pair_flags::PUBLIC != 0;
    if p.flags & pair_flags::UTF8 != 0 {
        let _ = check_text_span(p.value, text, h.text_len)?;
    } else {
        let _ = check_span(p.value, if is_public { h.secret_at } else { h.arena_len })?;
    }
    if is_public {
        if !(known_header::is_public(p.known_id)
            || (p.known_id == known_header::NONE && is_public_header(name)))
        {
            return Err(RecErr::Size);
        }
    } else if p.value.len > 0 && p.value.off < h.secret_at {
        return Err(RecErr::Size);
    }
    Ok(name.len())
}

#[cfg(test)]
#[path = "slab_tests.rs"]
mod tests;
