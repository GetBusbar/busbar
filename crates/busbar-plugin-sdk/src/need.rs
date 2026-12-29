// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Async Need step wire protocol, `ChainBytes` handles, and plugin-side Need futures.

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// A borrowed destination, with no heap-owned descriptor array for the legacy one-piece case.
#[derive(Clone, Copy)]
pub(crate) enum Destination<'a> {
    One(&'a str),
    Parts(&'a [&'a str]),
}

impl Destination<'_> {
    pub(crate) fn parts(&self) -> impl Iterator<Item = &[u8]> + Clone {
        let (one, many) = match *self {
            Self::One(text) => (Some(text), &[][..]),
            Self::Parts(parts) => (None, parts),
        };
        one.into_iter()
            .chain(many.iter().copied())
            .map(str::as_bytes)
    }

    pub(crate) fn checked_len(&self) -> Option<usize> {
        sum_lengths(self.parts().map(<[u8]>::len))
    }
}

fn sum_lengths(mut lengths: impl Iterator<Item = usize>) -> Option<usize> {
    lengths.try_fold(0usize, usize::checked_add)
}

mechanism! {

/// One Need step request header followed by `arg0..arg3` (`lens`), binding handles (`secret`, `trust`),
/// and optional egress class in `flags` bits `16..=19` (`OPEN`/`FETCH` only; values > 4 are `INVALID`).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct NeedRec {
    pub op: u32,
    pub flags: u32,
    pub a: u64,
    pub b: u64,
    pub secret: u32,
    pub trust: u32,
    pub lens: [u32; 4],
}
/// One step result header followed by `data0` and `data1` (`lens`).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct NeedResRec {
    pub op: u32,
    pub status: u32,
    pub a: u64,
    pub b: u64,
    pub lens: [u32; 2],
    pub _r: u64,
}

pub mod op {
    pub const OPEN: u32 = 1;
    pub const STARTTLS: u32 = 2;
    pub const WRITE: u32 = 3;
    pub const READ: u32 = 4;
    pub const CLOSE: u32 = 5;
    pub const FETCH: u32 = 6;
    pub const SECRET: u32 = 7;
    pub const RECORD: u32 = 8;
    /// Kernel directory operation (`dir::*`).
    pub const DIRECTORY: u32 = 9;
    /// Append bytes to an operator-granted file destination (`{"$dest": n}`).
    pub const APPEND: u32 = 10;
    /// Executes the single child request granted by this instance's config (at most once per parent unit).
    pub const CHILD: u32 = 11;
    /// Bound plane credential operation (async chains have no bound unit and receive `DENIED`).
    pub const CREDENTIAL: u32 = 12;
}
pub mod credential {
    /// Arg0 is the delegate request JSON; all other fields are zero.
    pub const MINT: u32 = 1;
    /// Arg0 is the UTF-8 delegate id; result has no payload.
    pub const REVOKE: u32 = 2;
}
/// Directory operation codes, entity kinds, flags, nested tags (`0x0070..=0x0074`), outcomes, and caps.
pub mod dir {
    pub const GET: u32 = 1;
    pub const LOOKUP: u32 = 2;
    pub const SCAN: u32 = 3;
    pub const COUNT: u32 = 4;
    pub const CREATE: u32 = 5;
    pub const APPLY: u32 = 6;
    pub const DELETE: u32 = 7;
    pub const OP_MASK: u32 = 0xF;
    pub const SUBJECT: u32 = 1;
    pub const GROUP: u32 = 2;
    pub const MEMBER: u32 = 3;
    pub const KIND_SHIFT: u32 = 4;
    pub const APPLY_DOCUMENT: u32 = 1;
    pub const APPLY_INDEXES: u32 = 2;
    pub const APPLY_STATE: u32 = 4;
    pub const APPLY_REPLACE_MEMBERS: u32 = 8;
    pub const APPLY_SHIFT: u32 = 8;
    pub const STATE_ACTIVE: u32 = 1;
    pub const STATE_INACTIVE: u32 = 2;
    pub const STATE_SHIFT: u32 = 12;
    pub const PULL: u32 = 0x1_0000;
    pub const ID: u16 = 0x0070;
    pub const DOC: u16 = 0x0071;
    pub const DM_ADD: u16 = 0x0072;
    pub const DM_REMOVE: u16 = 0x0073;
    pub const DM_REPLACE: u16 = 0x0074;
    pub const OK: u32 = 0;
    pub const NOT_FOUND: u32 = 1;
    pub const CONFLICT: u32 = 2;
    pub const PRECONDITION: u32 = 3;
    pub const TOO_MANY: u32 = 4;
    pub const INVALID: u32 = 5;
    /// Core's mass-deprovision guard blocked the operation.
    pub const GUARD: u32 = 6;
    pub const MAX_INDEXES: u32 = 4;
    pub const MAX_ID: u32 = 64;
    pub const MAX_DOCUMENT: u32 = 65_536;
    pub const MAX_MEMBERS_PER_APPLY: u32 = 10_000;
    pub const MAX_SCAN: u32 = 500;
}
/// Directory result metadata carried in `data1` (`state`, `more`, `active`).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct DirFacts {
    pub state: u32,
    pub more: u32,
    pub active: u64,
}
pub mod need_flag {
    pub const TLS_NONE: u32 = 0;
    pub const TLS_REQUIRED: u32 = 1;
    pub const TLS_MUTUAL: u32 = 2;
    pub const TLS_MASK: u32 = 0xF;
    /// Plaintext connect followed by in-band `STARTTLS` with matching SNI, ALPN, `trust`, and `secret`.
    pub const TLS_INBAND: u32 = 3;
    // Bits 0x10 and 0x200 are permanently retired and rejected as INVALID.
    /// Signals clean protocol state on `CLOSE` so the host may cache the connection for reuse.
    pub const REUSABLE: u32 = 0x100;
    pub const REC_GET: u32 = 1;
    pub const REC_PUT: u32 = 2;
    pub const REC_CLAIM: u32 = 3;
    pub const REC_DEL: u32 = 4;
    pub const REC_LIST: u32 = 5;
    /// Atomic commit (`arg0`: nested `REC_PRED*`, `REC_PUT*`, `REC_DEL*`; `a`: `APPLIED` or `CONFLICT`).
    pub const REC_COMMIT: u32 = 6;
    /// Encrypts/authenticates `RECORD` `GET`/`PUT`/`CLAIM` values at rest using core's at-rest key.
    pub const REC_SEALED: u32 = 0x8;
    pub const EGRESS_SHIFT: u32 = 16;
    pub const EGRESS_MASK: u32 = 0xF_0000;
}
/// Plugin-stated destination egress class (`NeedRec.flags` bits `16..=19`), evaluated by core's egress guard.
pub mod egress {
    pub const DEFAULT: u32 = 0;
    pub const PROVIDER: u32 = 1;
    pub const OPERATOR_INFRASTRUCTURE: u32 = 2;
    pub const OPEN_WEB: u32 = 3;
    pub const LOOPBACK_ALLOWED: u32 = 4;
}
pub mod need_status {
    pub const OK: u32 = 0;
    pub const DENIED: u32 = 1;
    pub const UNAVAILABLE: u32 = 2;
    pub const TIMEOUT: u32 = 3;
    pub const ABSENT: u32 = 4;
    pub const TAKEN: u32 = 5;
    pub const LIMIT: u32 = 6;
    pub const TLS: u32 = 7;
    pub const CLOSED: u32 = 8;
    pub const SKIPPED: u32 = 9;
    pub const INVALID: u32 = 10;
}
pub mod open_flag {
    pub const REUSED: u64 = 1;
    pub const TLS_RESUMED: u64 = 2;
    /// Pooled `OPEN(TLS_INBAND)` connection already upgraded via `STARTTLS`.
    pub const TLS_DONE: u64 = 4;
    /// Length of the u64 LE pooled-connection id in `OPEN` `data1` (unique per dial for the instance's lifetime).
    pub const POOLED_ID_LEN: u32 = 8;
}
}

/// Chain-scoped async argument handle owned by `busbar-ffi`.
pub use crate::ffi::ChainBytes;

mod credential_intent;

/// Bound secret slot handle (`{"$secret": n}` in instance config).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SecretHandle(pub u32);
/// Bound trust-anchor slot handle (`{"$trust": n}`; `TrustHandle(0)` uses policy roots only).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TrustHandle(pub u32);
impl TrustHandle {
    pub const NONE: TrustHandle = TrustHandle(0);
}

#[doc(inline)]
pub use self::api as need;

/// Plugin-side Need API re-exported as `need::need`.
#[doc(hidden)]
pub mod api {
    use core::pin::Pin;
    use core::task::{Context, Poll};

    use crate::secure::SecureVec;
    use zerocopy::{FromBytes, IntoBytes};

    use super::{
        DirFacts, NeedRec, NeedResRec, SecretHandle, TrustHandle, dir, need_flag, need_status, op,
        open_flag,
    };
    use crate::bridge::{self, ChainKey, Mail};
    use crate::records::{
        Full, PairRec, RawWrite, Rec, RecDelRec, RecHead, RecPredRec, RecPutRec, Records, Reply,
        commit, tag,
    };

    /// Host connection handle scoped to one async chain (dropped connections are closed at chain end).
    pub struct Conn {
        id: u64,
        chain: u64,
    }
    #[derive(Clone, Copy)]
    pub enum Tls<'a> {
        None,
        Required {
            sni: &'a str,
            alpn: &'a [&'a str],
            trust: TrustHandle,
        },
        /// `cert` references a secret containing a PEM certificate chain and key.
        Mutual {
            sni: &'a str,
            alpn: &'a [&'a str],
            trust: TrustHandle,
            cert: SecretHandle,
        },
        /// Plaintext `OPEN` upgraded later via `starttls` with identical parameters; skip upgrade if `Opened::tls_done`.
        Inband {
            sni: &'a str,
            alpn: &'a [&'a str],
            trust: TrustHandle,
            cert: Option<SecretHandle>,
        },
    }
    /// Result of `open`, carrying the unique `pooled` id for keying per-connection plugin state.
    pub struct Opened {
        pub conn: Conn,
        pub reused: bool,
        pub tls_resumed: bool,
        pub tls_done: bool,
        pub pooled: u64,
        pub alpn: Option<String>,
    }
    /// Result of `starttls_bound`: RFC 5929 section 4.1 `tls-server-end-point` channel binding.
    pub struct Upgraded {
        pub channel_binding: Vec<u8>,
    }
    pub struct Fetch<'a> {
        pub method: &'a str,
        pub url: &'a str,
        pub headers: &'a [(&'a str, &'a [u8])],
        pub body: &'a [u8],
        pub max_body: u64,
        pub trust: TrustHandle,
        pub cert: Option<SecretHandle>,
        /// Stated egress class (`crate::need::egress::*`).
        pub egress: u32,
    }
    pub struct Fetched {
        pub status: u16,
        pub headers: Vec<(String, SecureVec)>,
        pub body: SecureVec,
    }
    #[derive(Clone, Copy)]
    pub enum Record<'a> {
        Get {
            key: &'a [u8],
        },
        Put {
            key: &'a [u8],
            value: &'a [u8],
            ttl_s: u64,
        },
        Claim {
            key: &'a [u8],
            value: &'a [u8],
            ttl_s: u64,
        },
        Del {
            key: &'a [u8],
        },
        List {
            prefix: &'a [u8],
            limit: u32,
        },
        /// One atomic commit: every predicate holds, then every mutation applies; else nothing applies.
        Commit(&'a Commit<'a>),
        /// `Get` of a record written with `PutSealed`/`ClaimSealed` (`need_flag::REC_SEALED`): core opens the
        /// sealed value and answers it as `RecordOut::Value`. A plain record read this way is `NeedErr::Invalid`.
        GetSealed {
            key: &'a [u8],
        },
        /// `Put`, the value sealed at rest by core (`need_flag::REC_SEALED`). Answers `RecordOut::Done`.
        PutSealed {
            key: &'a [u8],
            value: &'a [u8],
            ttl_s: u64,
        },
        /// `Claim`, the value sealed at rest by core (`need_flag::REC_SEALED`). Answers `RecordOut::Won`; a live
        /// record of either form under the key is taken.
        ClaimSealed {
            key: &'a [u8],
            value: &'a [u8],
            ttl_s: u64,
        },
    }
    /// Predicates and mutations of one commit (≤ commit::MAX_OPS in total). Encoded by abi as the generic
    /// REC_PRED/REC_PUT/REC_DEL records (the same bytes a plane writes inside COMMIT, §8.6).
    pub struct Commit<'a> {
        pub preds: &'a [Pred<'a>],
        pub muts: &'a [Mut<'a>],
    }
    #[derive(Clone, Copy)]
    pub enum Pred<'a> {
        Absent { key: &'a [u8] },
        Present { key: &'a [u8] },
        Equals { key: &'a [u8], value: &'a [u8] },
    }
    #[derive(Clone, Copy)]
    pub enum Mut<'a> {
        Put {
            key: &'a [u8],
            value: &'a [u8],
            ttl_s: u64,
        },
        Del {
            key: &'a [u8],
        },
    }
    pub enum RecordOut {
        /// The value read, or `None`. Wiped on drop: a sealed record's value is a secret core opened.
        Value(Option<SecureVec>),
        Won(bool),
        Done,
        List(Vec<(Vec<u8>, Vec<u8>)>),
        /// Ok(()) = applied; Err(i) = predicate i failed and nothing was applied.
        Committed(Result<(), u32>),
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum NeedErr {
        Denied,
        Unavailable,
        Timeout,
        Absent,
        Taken,
        Limit,
        Tls,
        Closed,
        Skipped,
        Invalid,
    }
    /// Future returned by every Need step.
    ///
    /// Polling outside a chain poll panics (`NeedOutsideAsync`); polling from a different chain or
    /// mismatched step panics (`StaleHandle`).
    pub struct NeedFut<'a, T> {
        req: Req<'a>,
        at: At,
        decode: fn(&mut Req<'a>, &mut Results<'_>) -> Result<T, NeedErr>,
    }
    impl<T> core::future::Future for NeedFut<'_, T> {
        type Output = Result<T, NeedErr>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let _ = cx;
            self.get_mut().step()
        }
    }

    /// Opens a connection to `dest` (`host:port` or `unix:/abs/path`) under stated `egress` class.
    pub fn open<'a>(dest: &'a str, tls: Tls<'a>, egress: u32) -> NeedFut<'a, Opened> {
        NeedFut::new(
            Req::Open {
                dest: super::Destination::One(dest),
                tls,
                egress,
            },
            opened,
        )
    }
    /// OPEN from borrowed destination segments. Both the segment storage and descriptor slice
    /// must live through await; dropping the future releases those borrows.
    ///
    /// ```
    /// use busbar_plugin_sdk::need::need::{self, Tls};
    /// use std::future::Future;
    /// fn legacy(dest: &str) -> impl Future<Output = Result<need::Opened, need::NeedErr>> + '_ {
    ///     need::open(dest, Tls::None, 2)
    /// }
    /// async fn local() {
    ///     let port = [b'8', b'0'];
    ///     let port = std::str::from_utf8(&port).unwrap();
    ///     let parts = ["example.test", ":", port];
    ///     let _ = need::open_parts(&parts, Tls::None, 2).await;
    /// }
    /// ```
    /// ```compile_fail,E0597
    /// use busbar_plugin_sdk::need::need::{self, Tls};
    /// let future = {
    ///     let parts = ["example.test", ":80"];
    ///     need::open_parts(&parts, Tls::None, 2)
    /// };
    /// drop(future);
    /// ```
    /// ```compile_fail,E0597
    /// use busbar_plugin_sdk::need::need::{self, Tls};
    /// let mut parts = ["example.test", ""];
    /// let future = {
    ///     let port = [b'8', b'0'];
    ///     parts[1] = std::str::from_utf8(&port).unwrap();
    ///     need::open_parts(&parts, Tls::None, 2)
    /// };
    /// drop(future);
    /// ```
    pub fn open_parts<'a>(dest: &'a [&'a str], tls: Tls<'a>, egress: u32) -> NeedFut<'a, Opened> {
        NeedFut::new(
            Req::Open {
                dest: super::Destination::Parts(dest),
                tls,
                egress,
            },
            opened,
        )
    }

    pub fn starttls<'a>(c: &'a Conn, tls: Tls<'a>) -> NeedFut<'a, ()> {
        NeedFut::new(
            Req::StartTls {
                conn: c.id,
                chain: c.chain,
                tls,
            },
            unit,
        )
    }
    pub fn write<'a>(c: &'a Conn, bytes: &'a [u8]) -> NeedFut<'a, ()> {
        NeedFut::new(
            Req::Write {
                conn: c.id,
                chain: c.chain,
                bytes,
            },
            unit,
        )
    }
    /// Ok(empty) = EOF.
    pub fn read(c: &Conn, max: u32) -> NeedFut<'_, SecureVec> {
        NeedFut::new(
            Req::Read {
                conn: c.id,
                chain: c.chain,
                max,
            },
            read_bytes,
        )
    }
    /// Appends to `buf` (reuse it across reads: no allocation once it has capacity). Ok(true) = EOF.
    /// When `buf` lacks capacity, abi grows it by allocate, copy, zero the old block, free (I11), never `reserve`.
    pub fn read_into<'a>(c: &'a Conn, max: u32, buf: &'a mut SecureVec) -> NeedFut<'a, bool> {
        NeedFut::new(
            Req::ReadInto {
                conn: c.id,
                chain: c.chain,
                max,
                buf,
            },
            read_appended,
        )
    }
    pub fn close(c: Conn, reusable: bool) -> NeedFut<'static, ()> {
        NeedFut::new(
            Req::Close {
                conn: c.id,
                chain: c.chain,
                reusable,
            },
            unit,
        )
    }
    pub fn fetch<'a>(req: &'a Fetch<'a>) -> NeedFut<'a, Fetched> {
        NeedFut::new(Req::Fetch(req, false), fetched)
    }
    /// Status-only `FETCH` (`FETCH_STATUS_ONLY`): discards response body; requires `max_body == 0`.
    pub fn fetch_status<'a>(req: &'a Fetch<'a>) -> NeedFut<'a, Fetched> {
        NeedFut::new(Req::Fetch(req, true), fetched)
    }
    pub fn secret(handle: SecretHandle) -> NeedFut<'static, SecureVec> {
        NeedFut::new(Req::Secret(handle), secret_value)
    }
    pub fn record(op: Record<'_>) -> NeedFut<'_, RecordOut> {
        NeedFut::new(Req::Record(op), record_answer)
    }

    /// Kernel directory operation (`dir::SUBJECT | GROUP | MEMBER`; auth provisioning images only).
    #[derive(Clone, Copy)]
    pub enum Dir<'a> {
        Get {
            kind: u32,
            id: &'a str,
        },
        Lookup {
            kind: u32,
            index: &'a str,
            value: &'a [u8],
        },
        Scan {
            kind: u32,
            scope: &'a str,
            after: &'a str,
            limit: u32,
        },
        Count {
            kind: u32,
            scope: &'a str,
        },
        Create {
            kind: u32,
            state: u32,
            pull: bool,
            document: &'a [u8],
            indexes: &'a [(&'a str, &'a [u8])],
        },
        Apply {
            kind: u32,
            id: &'a str,
            expected_version: u64,
            apply: u32,
            state: u32,
            document: &'a [u8],
            indexes: &'a [(&'a str, &'a [u8])],
            add: &'a [&'a str],
            remove: &'a [&'a str],
            replace: &'a [&'a str],
        },
        Delete {
            kind: u32,
            id: &'a str,
            expected_version: u64,
        },
    }
    /// `code` = `dir::OK..=GUARD` (a domain outcome; only OK wrote anything); `index` = the colliding index slot
    /// (CONFLICT); `id` = GET/LOOKUP/CREATE's id; `document`/`indexes` = GET's record; `rows` = SCAN's (id, document).
    pub struct DirOut {
        pub code: u32,
        pub index: u32,
        pub version: u64,
        pub count: u64,
        pub facts: DirFacts,
        pub id: String,
        pub document: Vec<u8>,
        pub indexes: Vec<(String, Vec<u8>)>,
        pub rows: Vec<(String, Vec<u8>)>,
    }
    /// NeedErr::Denied: the instance has no `provisioning:` block. Unavailable/Timeout: the directory did not answer.
    pub fn directory(op: Dir<'_>) -> NeedFut<'_, DirOut> {
        NeedFut::new(Req::Directory(op), directory_answer)
    }

    /// Result of `op::CHILD`: child route status and response body.
    pub struct ChildAnswer {
        pub status: u16,
        pub body: SecureVec,
    }
    /// Dispatches the single child request granted to this instance (runs at most once per parent unit).
    pub fn child(payload: &[u8]) -> NeedFut<'_, ChildAnswer> {
        NeedFut::new(Req::Child(payload), child_answer)
    }

    /// A plane submits these operations through its session output. Core returns their results
    /// in the matching FROM_CORE piece under the same request admission.
    pub use super::credential_intent::{
        CredentialResult, credential_mint, credential_revoke, decode_credential_answer,
    };

    /// Pipelining: several Needs in one step (one resume). Results come back in push order.
    #[derive(Default)]
    pub struct Batch<'a> {
        items: Vec<Req<'a>>,
    }
    pub enum Done {
        Opened(Opened),
        Unit,
        Read(SecureVec),
        Fetched(Fetched),
        Secret(SecureVec),
        Record(RecordOut),
    }
    impl<'a> Batch<'a> {
        pub fn new() -> Self {
            Batch { items: Vec::new() }
        }
        pub fn write(&mut self, c: &'a Conn, bytes: &'a [u8]) -> &mut Self {
            self.items.push(Req::Write {
                conn: c.id,
                chain: c.chain,
                bytes,
            });
            self
        }
        pub fn read(&mut self, c: &'a Conn, max: u32) -> &mut Self {
            self.items.push(Req::Read {
                conn: c.id,
                chain: c.chain,
                max,
            });
            self
        }
        pub fn fetch(&mut self, req: &'a Fetch<'a>) -> &mut Self {
            self.items.push(Req::Fetch(req, false));
            self
        }
        pub fn secret(&mut self, handle: SecretHandle) -> &mut Self {
            self.items.push(Req::Secret(handle));
            self
        }
        pub fn record(&mut self, op: Record<'a>) -> &mut Self {
            self.items.push(Req::Record(op));
            self
        }
        /// One NEED per item, in push order, all in this step. An item on a conn of another chain is answered
        /// `Invalid` here and is not sent, and the items after it `Skipped`, exactly as core answers a failed
        /// NEED and the rest of its step (§6.1 rules); an empty batch is Ready at once.
        pub fn run(self) -> NeedFut<'a, Vec<Result<Done, NeedErr>>> {
            NeedFut::new(
                Req::Batch {
                    items: self.items,
                    sent: 0,
                },
                batch_answer,
            )
        }
    }

    enum Req<'a> {
        Open {
            dest: super::Destination<'a>,
            tls: Tls<'a>,
            egress: u32,
        },
        StartTls {
            conn: u64,
            chain: u64,
            tls: Tls<'a>,
        },
        Write {
            conn: u64,
            chain: u64,
            bytes: &'a [u8],
        },
        Read {
            conn: u64,
            chain: u64,
            max: u32,
        },
        ReadInto {
            conn: u64,
            chain: u64,
            max: u32,
            buf: &'a mut SecureVec,
        },
        Close {
            conn: u64,
            chain: u64,
            reusable: bool,
        },
        /// The request, and whether it is "status only, discard the body" (`net1::FETCH_STATUS_ONLY`).
        Fetch(&'a Fetch<'a>, bool),
        Secret(SecretHandle),
        Record(Record<'a>),
        Directory(Dir<'a>),
        /// The CHILD payload.
        Child(&'a [u8]),
        /// `sent` = how many leading items went out (the rest stopped at a conn of another chain).
        Batch {
            items: Vec<Req<'a>>,
            sent: usize,
        },
    }

    impl Req<'_> {
        /// The conn op's chain serial (its plugin-local misuse check).
        fn chain(&self) -> Option<u64> {
            match self {
                Req::StartTls { chain, .. }
                | Req::Write { chain, .. }
                | Req::Read { chain, .. }
                | Req::ReadInto { chain, .. }
                | Req::Close { chain, .. } => Some(*chain),
                _ => None,
            }
        }
        /// The op its NEED_RES must echo.
        fn op(&self) -> u32 {
            match self {
                Req::Open { .. } => op::OPEN,
                Req::StartTls { .. } => op::STARTTLS,
                Req::Write { .. } => op::WRITE,
                Req::Read { .. } | Req::ReadInto { .. } => op::READ,
                Req::Close { .. } => op::CLOSE,
                Req::Fetch(..) => op::FETCH,
                Req::Secret(_) => op::SECRET,
                Req::Record(_) => op::RECORD,
                Req::Directory(_) => op::DIRECTORY,
                Req::Child(_) => op::CHILD,
                Req::Batch { .. } => 0,
            }
        }
    }

    /// Where a Need future is: not yet written, written at (chain, step, index), or answered.
    #[derive(Clone, Copy)]
    enum At {
        Fresh,
        Sent {
            key: ChainKey,
            step: u32,
            index: u32,
        },
        Done,
    }

    /// What writing a request came to.
    enum Wrote {
        /// The NEED(s) went out; the first one's index in this step.
        Sent(u32),
        /// Answered without a NEED (a conn of another chain, a STARTTLS without TLS, a request over the cap).
        Local(NeedErr),
        /// Nothing to send (an empty batch, or one whose first item stopped): decode at once.
        Ready,
    }

    fn outside() -> ! {
        panic!("busbar-plugin-sdk: a Need future polled outside a chain poll (NeedOutsideAsync)")
    }
    fn stale() -> ! {
        panic!("busbar-plugin-sdk: a Need future polled in another chain or step (StaleHandle)")
    }
    fn bad() -> ! {
        panic!("busbar-plugin-sdk: a malformed Need result (BadRecords)")
    }

    impl<'a, T> NeedFut<'a, T> {
        fn new(
            req: Req<'a>,
            decode: fn(&mut Req<'a>, &mut Results<'_>) -> Result<T, NeedErr>,
        ) -> Self {
            NeedFut {
                req,
                at: At::Fresh,
                decode,
            }
        }

        fn step(&mut self) -> Poll<Result<T, NeedErr>> {
            match self.at {
                At::Fresh => {
                    let req = &mut self.req;
                    let Some((wrote, key, step)) =
                        bridge::with_mail(|mail| (send(req, mail), mail.key, mail.step))
                    else {
                        outside()
                    };
                    match wrote {
                        Wrote::Sent(index) => {
                            self.at = At::Sent { key, step, index };
                            Poll::Pending
                        }
                        Wrote::Local(err) => {
                            self.at = At::Done;
                            Poll::Ready(Err(err))
                        }
                        Wrote::Ready => {
                            self.at = At::Done;
                            let mut none = Results {
                                recs: Records::new(&[]),
                                serial: key.serial,
                            };
                            Poll::Ready((self.decode)(&mut self.req, &mut none))
                        }
                    }
                }
                At::Sent { key, step, index } => {
                    let decode = self.decode;
                    let req = &mut self.req;
                    let read = bridge::with_mail(|mail| {
                        if mail.key != key {
                            stale()
                        }
                        if mail.step == step {
                            return None;
                        }
                        if step.checked_add(1) != Some(mail.step) {
                            stale()
                        }
                        let Some(results) = mail.results.as_ref() else {
                            bad()
                        };
                        Some(results.with(|bytes| {
                            let mut results = Results::at(bytes, index, key.serial);
                            decode(req, &mut results)
                        }))
                    });
                    match read {
                        None => outside(),
                        Some(None) => Poll::Pending,
                        Some(Some(answer)) => {
                            self.at = At::Done;
                            Poll::Ready(answer)
                        }
                    }
                }
                At::Done => panic!("busbar-plugin-sdk: a Need future polled after it completed"),
            }
        }
    }

    fn send(req: &mut Req<'_>, mail: &mut Mail) -> Wrote {
        let start = mail.needs.len();
        let first = mail.count;
        let serial = mail.key.serial;
        let sent = match req {
            Req::Batch { items, sent } => {
                *sent = 0;
                for item in items.iter() {
                    let Ok((rec, args)) = wire(item, serial) else {
                        break;
                    };
                    if put_need(&mut mail.needs, rec, args).is_err() {
                        mail.needs.truncate(start);
                        return Wrote::Local(NeedErr::Limit);
                    }
                    *sent += 1;
                }
                if *sent == 0 {
                    return Wrote::Ready;
                }
                *sent
            }
            single => match wire(single, serial) {
                Ok((rec, args)) => {
                    if put_need(&mut mail.needs, rec, args).is_err() {
                        mail.needs.truncate(start);
                        return Wrote::Local(NeedErr::Limit);
                    }
                    1
                }
                Err(err) => return Wrote::Local(err),
            },
        };
        mail.count = first.saturating_add(u32::try_from(sent).unwrap_or(u32::MAX));
        Wrote::Sent(first)
    }

    /// One argument of a NEED, as it goes on the wire.
    #[derive(Clone, Copy)]
    enum Arg<'x> {
        Destination(super::Destination<'x>),
        Bytes(&'x [u8]),
        /// ALPN ids, comma-separated.
        Alpn(&'x [&'x str]),
        /// Nested PAIR records, name → value.
        Pairs(&'x [(&'x str, &'x [u8])]),
        /// Nested REC_PRED*, then the mutations in order (REC_PUT / REC_DEL).
        Commit(&'x Commit<'x>),
        /// Nested DM_ADD*, DM_REMOVE*, DM_REPLACE* member ids.
        Members {
            add: &'x [&'x str],
            remove: &'x [&'x str],
            replace: &'x [&'x str],
        },
    }
    const EMPTY: Arg<'static> = Arg::Bytes(&[]);
    const ZEROS: [u8; 8] = [0; 8];

    /// Zero padding after `len` body bytes.
    const fn pad(len: usize) -> usize {
        (8 - len % 8) % 8
    }
    /// The bytes one record with a `len`-byte body takes.
    const fn record_size(len: usize) -> usize {
        size_of::<RecHead>() + len + pad(len)
    }

    impl Arg<'_> {
        fn checked_len(self) -> Result<usize, Full> {
            if let Self::Destination(dest) = self {
                return dest.checked_len().ok_or(Full);
            }
            Ok(self.len())
        }

        fn len(self) -> usize {
            match self {
                Arg::Destination(_) => unreachable!("destination length must be checked"),
                Arg::Bytes(bytes) => bytes.len(),
                Arg::Alpn(ids) => {
                    ids.iter().map(|id| id.len()).sum::<usize>() + ids.len().saturating_sub(1)
                }
                Arg::Pairs(pairs) => pairs
                    .iter()
                    .map(|(name, value)| {
                        record_size(size_of::<PairRec>() + name.len() + value.len())
                    })
                    .sum(),
                Arg::Commit(c) => {
                    let preds: usize = c
                        .preds
                        .iter()
                        .map(|pred| {
                            let (_, key, value) = pred_parts(*pred);
                            record_size(size_of::<RecPredRec>() + key.len() + value.len())
                        })
                        .sum();
                    let muts: usize = c
                        .muts
                        .iter()
                        .map(|m| match *m {
                            Mut::Put { key, value, .. } => {
                                record_size(size_of::<RecPutRec>() + key.len() + value.len())
                            }
                            Mut::Del { key } => record_size(size_of::<RecDelRec>() + key.len()),
                        })
                        .sum();
                    preds + muts
                }
                Arg::Members {
                    add,
                    remove,
                    replace,
                } => [add, remove, replace]
                    .iter()
                    .flat_map(|ids| ids.iter())
                    .map(|id| record_size(id.len()))
                    .sum(),
            }
        }

        /// Appends the argument; the caller made room for `len()` bytes.
        fn write(self, w: &mut Reply) {
            match self {
                Arg::Destination(dest) => {
                    for part in dest.parts() {
                        w.append(part);
                    }
                }
                // NEED bypasses the tag-aware writer. Mark payloads for wiping on mailbox reset.
                Arg::Bytes(bytes) => w.append_secret(bytes),
                Arg::Alpn(ids) => {
                    for (i, id) in ids.iter().enumerate() {
                        if i > 0 {
                            w.append(b",");
                        }
                        w.append(id.as_bytes());
                    }
                }
                Arg::Pairs(pairs) => {
                    for &(name, value) in pairs {
                        let head = PairRec {
                            name_len: name.len() as u32,
                            _r: 0,
                        };
                        nested(w, tag::PAIR, &[head.as_bytes(), name.as_bytes(), value]);
                    }
                }
                Arg::Commit(c) => {
                    for pred in c.preds {
                        let (flags, key, value) = pred_parts(*pred);
                        let head = RecPredRec {
                            flags,
                            key_len: key.len() as u32,
                        };
                        nested(w, tag::REC_PRED, &[head.as_bytes(), key, value]);
                    }
                    for m in c.muts {
                        match *m {
                            Mut::Put { key, value, ttl_s } => {
                                let head = RecPutRec {
                                    flags: 0,
                                    key_len: key.len() as u32,
                                    ttl_s,
                                };
                                nested(w, tag::REC_PUT, &[head.as_bytes(), key, value]);
                            }
                            Mut::Del { key } => {
                                let head = RecDelRec { flags: 0, _r: 0 };
                                nested(w, tag::REC_DEL, &[head.as_bytes(), key]);
                            }
                        }
                    }
                }
                Arg::Members {
                    add,
                    remove,
                    replace,
                } => {
                    for (member_tag, ids) in [
                        (dir::DM_ADD, add),
                        (dir::DM_REMOVE, remove),
                        (dir::DM_REPLACE, replace),
                    ] {
                        for id in ids {
                            nested(w, member_tag, &[id.as_bytes()]);
                        }
                    }
                }
            }
        }
    }

    fn pred_parts<'x>(pred: Pred<'x>) -> (u32, &'x [u8], &'x [u8]) {
        match pred {
            Pred::Absent { key } => (commit::PRED_ABSENT, key, &[]),
            Pred::Present { key } => (commit::PRED_PRESENT, key, &[]),
            Pred::Equals { key, value } => (commit::PRED_EQUALS, key, value),
        }
    }

    /// One nested record from `parts`, inside room already made.
    fn nested(w: &mut Reply, record_tag: u16, parts: &[&[u8]]) {
        let len: usize = parts.iter().map(|part| part.len()).sum();
        let head = RecHead {
            tag: record_tag,
            _r: 0,
            len: len as u32,
        };
        w.append(head.as_bytes());
        for part in parts {
            w.append_secret(part);
        }
        w.append(&ZEROS[..pad(len)]);
    }

    /// One NEED record: NeedRec with its four lengths, then the arguments back to back. Full = over the
    /// mail's cap or a length past u32; nothing is written then.
    fn put_need(w: &mut Reply, mut rec: NeedRec, args: [Arg<'_>; 4]) -> Result<(), Full> {
        let mut body = size_of::<NeedRec>();
        for (len, arg) in rec.lens.iter_mut().zip(args) {
            let n = arg.checked_len()?;
            *len = u32::try_from(n).map_err(|_| Full)?;
            body = body.checked_add(n).ok_or(Full)?;
        }
        let head = RecHead {
            tag: tag::NEED,
            _r: 0,
            len: u32::try_from(body).map_err(|_| Full)?,
        };
        let size = size_of::<RecHead>()
            .checked_add(body)
            .and_then(|n| n.checked_add(pad(body)))
            .ok_or(Full)?;
        w.room(size)?;
        w.append(head.as_bytes());
        w.append(rec.as_bytes());
        for arg in args {
            arg.write(w);
        }
        w.append(&ZEROS[..pad(body)]);
        Ok(())
    }

    /// A request on the wire, or its local answer.
    type Wire<'x> = Result<(NeedRec, [Arg<'x>; 4]), NeedErr>;

    const fn pending<'x>(rec: NeedRec, args: [Arg<'x>; 4]) -> Wire<'x> {
        Ok((rec, args))
    }

    const fn need(op: u32, flags: u32, a: u64, b: u64, secret: u32, trust: u32) -> NeedRec {
        NeedRec {
            op,
            flags,
            a,
            b,
            secret,
            trust,
            lens: [0; 4],
        }
    }

    /// The stated egress class in NeedRec.flags bits 16..=19; a class past 15 is written as 15, which core
    /// answers INVALID like every class past 4.
    fn egress_bits(egress: u32) -> u32 {
        (egress.min(0xF) << need_flag::EGRESS_SHIFT) & need_flag::EGRESS_MASK
    }

    /// A `Tls` as NeedRec fields: mode, SNI, ALPN ids, trust handle, client-cert handle.
    struct TlsParts<'x> {
        mode: u32,
        sni: &'x str,
        alpn: &'x [&'x str],
        trust: u32,
        cert: u32,
    }
    fn tls_parts(tls: Tls<'_>) -> TlsParts<'_> {
        match tls {
            Tls::None => TlsParts {
                mode: need_flag::TLS_NONE,
                sni: "",
                alpn: &[],
                trust: 0,
                cert: 0,
            },
            Tls::Required { sni, alpn, trust } => TlsParts {
                mode: need_flag::TLS_REQUIRED,
                sni,
                alpn,
                trust: trust.0,
                cert: 0,
            },
            Tls::Mutual {
                sni,
                alpn,
                trust,
                cert,
            } => TlsParts {
                mode: need_flag::TLS_MUTUAL,
                sni,
                alpn,
                trust: trust.0,
                cert: cert.0,
            },
            Tls::Inband {
                sni,
                alpn,
                trust,
                cert,
            } => TlsParts {
                mode: need_flag::TLS_INBAND,
                sni,
                alpn,
                trust: trust.0,
                cert: cert.map_or(0, |cert| cert.0),
            },
        }
    }

    /// The NEED for `req` (§6.1 table), or its local answer.
    fn wire<'x>(req: &'x Req<'_>, serial: u64) -> Wire<'x> {
        if req.chain().is_some_and(|chain| chain != serial) {
            return Err(NeedErr::Invalid);
        }
        match req {
            Req::Open { dest, tls, egress } => {
                let t = tls_parts(*tls);
                pending(
                    need(
                        op::OPEN,
                        t.mode | egress_bits(*egress),
                        0,
                        0,
                        t.cert,
                        t.trust,
                    ),
                    [
                        Arg::Destination(*dest),
                        Arg::Bytes(t.sni.as_bytes()),
                        Arg::Alpn(t.alpn),
                        EMPTY,
                    ],
                )
            }
            Req::StartTls { conn, tls, .. } => {
                let mode = match tls {
                    Tls::None => return Err(NeedErr::Invalid),
                    Tls::Required { .. } | Tls::Inband { cert: None, .. } => {
                        need_flag::TLS_REQUIRED
                    }
                    Tls::Mutual { .. } | Tls::Inband { cert: Some(_), .. } => need_flag::TLS_MUTUAL,
                };
                let t = tls_parts(*tls);
                pending(
                    need(op::STARTTLS, mode, *conn, 0, t.cert, t.trust),
                    [
                        Arg::Bytes(t.sni.as_bytes()),
                        Arg::Alpn(t.alpn),
                        EMPTY,
                        EMPTY,
                    ],
                )
            }
            Req::Write { conn, bytes, .. } => pending(
                need(op::WRITE, 0, *conn, 0, 0, 0),
                [Arg::Bytes(bytes), EMPTY, EMPTY, EMPTY],
            ),
            Req::Read { conn, max, .. } | Req::ReadInto { conn, max, .. } => {
                pending(need(op::READ, 0, *conn, u64::from(*max), 0, 0), [EMPTY; 4])
            }
            Req::Close { conn, reusable, .. } => {
                let flags = if *reusable { need_flag::REUSABLE } else { 0 };
                pending(need(op::CLOSE, flags, *conn, 0, 0, 0), [EMPTY; 4])
            }
            Req::Fetch(fetch, status_only) => {
                let mode = if fetch.cert.is_some() {
                    need_flag::TLS_MUTUAL
                } else {
                    need_flag::TLS_NONE
                };
                let status = if *status_only {
                    crate::vocab::net1::FETCH_STATUS_ONLY
                } else {
                    0
                };
                pending(
                    need(
                        op::FETCH,
                        mode | egress_bits(fetch.egress) | status,
                        0,
                        fetch.max_body,
                        fetch.cert.map_or(0, |cert| cert.0),
                        fetch.trust.0,
                    ),
                    [
                        Arg::Bytes(fetch.method.as_bytes()),
                        Arg::Bytes(fetch.url.as_bytes()),
                        Arg::Pairs(fetch.headers),
                        Arg::Bytes(fetch.body),
                    ],
                )
            }
            Req::Secret(handle) => pending(need(op::SECRET, 0, 0, 0, handle.0, 0), [EMPTY; 4]),
            Req::Record(record) => record_wire(*record),
            Req::Directory(op) => directory_wire(*op),
            Req::Child(payload) => pending(
                need(op::CHILD, 0, 0, 0, 0, 0),
                [Arg::Bytes(payload), EMPTY, EMPTY, EMPTY],
            ),
            Req::Batch { .. } => Err(NeedErr::Invalid),
        }
    }

    fn record_wire(record: Record<'_>) -> Wire<'_> {
        let rec = |flags: u32, a: u64, b: u64| need(op::RECORD, flags, a, b, 0, 0);
        match record {
            Record::Get { key } => pending(
                rec(need_flag::REC_GET, 0, 0),
                [Arg::Bytes(key), EMPTY, EMPTY, EMPTY],
            ),
            Record::GetSealed { key } => pending(
                rec(need_flag::REC_GET | need_flag::REC_SEALED, 0, 0),
                [Arg::Bytes(key), EMPTY, EMPTY, EMPTY],
            ),
            Record::PutSealed { key, value, ttl_s } => pending(
                rec(need_flag::REC_PUT | need_flag::REC_SEALED, ttl_s, 0),
                [Arg::Bytes(key), Arg::Bytes(value), EMPTY, EMPTY],
            ),
            Record::ClaimSealed { key, value, ttl_s } => pending(
                rec(need_flag::REC_CLAIM | need_flag::REC_SEALED, ttl_s, 0),
                [Arg::Bytes(key), Arg::Bytes(value), EMPTY, EMPTY],
            ),
            Record::Put { key, value, ttl_s } => pending(
                rec(need_flag::REC_PUT, ttl_s, 0),
                [Arg::Bytes(key), Arg::Bytes(value), EMPTY, EMPTY],
            ),
            Record::Claim { key, value, ttl_s } => pending(
                rec(need_flag::REC_CLAIM, ttl_s, 0),
                [Arg::Bytes(key), Arg::Bytes(value), EMPTY, EMPTY],
            ),
            Record::Del { key } => pending(
                rec(need_flag::REC_DEL, 0, 0),
                [Arg::Bytes(key), EMPTY, EMPTY, EMPTY],
            ),
            Record::List { prefix, limit } => pending(
                rec(need_flag::REC_LIST, 0, u64::from(limit)),
                [Arg::Bytes(prefix), EMPTY, EMPTY, EMPTY],
            ),
            Record::Commit(c) => pending(
                rec(need_flag::REC_COMMIT, 0, 0),
                [Arg::Commit(c), EMPTY, EMPTY, EMPTY],
            ),
        }
    }

    fn directory_wire(op: Dir<'_>) -> Wire<'_> {
        let rec = |code: u32, kind: u32, extra: u32, a: u64| {
            need(
                super::op::DIRECTORY,
                code | (kind << dir::KIND_SHIFT) | extra,
                a,
                0,
                0,
                0,
            )
        };
        match op {
            Dir::Get { kind, id } => pending(
                rec(dir::GET, kind, 0, 0),
                [Arg::Bytes(id.as_bytes()), EMPTY, EMPTY, EMPTY],
            ),
            Dir::Lookup { kind, index, value } => pending(
                rec(dir::LOOKUP, kind, 0, 0),
                [
                    Arg::Bytes(index.as_bytes()),
                    Arg::Bytes(value),
                    EMPTY,
                    EMPTY,
                ],
            ),
            Dir::Scan {
                kind,
                scope,
                after,
                limit,
            } => pending(
                rec(dir::SCAN, kind, 0, u64::from(limit)),
                [
                    Arg::Bytes(scope.as_bytes()),
                    Arg::Bytes(after.as_bytes()),
                    EMPTY,
                    EMPTY,
                ],
            ),
            Dir::Count { kind, scope } => pending(
                rec(dir::COUNT, kind, 0, 0),
                [Arg::Bytes(scope.as_bytes()), EMPTY, EMPTY, EMPTY],
            ),
            Dir::Create {
                kind,
                state,
                pull,
                document,
                indexes,
            } => {
                let pulled = if pull { dir::PULL } else { 0 };
                pending(
                    rec(dir::CREATE, kind, (state << dir::STATE_SHIFT) | pulled, 0),
                    [EMPTY, Arg::Bytes(document), Arg::Pairs(indexes), EMPTY],
                )
            }
            Dir::Apply {
                kind,
                id,
                expected_version,
                apply,
                state,
                document,
                indexes,
                add,
                remove,
                replace,
            } => pending(
                rec(
                    dir::APPLY,
                    kind,
                    (apply << dir::APPLY_SHIFT) | (state << dir::STATE_SHIFT),
                    expected_version,
                ),
                [
                    Arg::Bytes(id.as_bytes()),
                    Arg::Bytes(document),
                    Arg::Pairs(indexes),
                    Arg::Members {
                        add,
                        remove,
                        replace,
                    },
                ],
            ),
            Dir::Delete {
                kind,
                id,
                expected_version,
            } => pending(
                rec(dir::DELETE, kind, 0, expected_version),
                [Arg::Bytes(id.as_bytes()), EMPTY, EMPTY, EMPTY],
            ),
        }
    }

    struct Results<'b> {
        recs: Records<'b>,
        serial: u64,
    }

    /// One NEED_RES: result a and b, data0 and data1.
    struct Res<'b> {
        a: u64,
        b: u64,
        data0: &'b [u8],
        data1: &'b [u8],
    }

    impl<'b> Results<'b> {
        /// The results from NEED_RES `index` on.
        fn at(bytes: &'b [u8], index: u32, serial: u64) -> Self {
            let mut results = Results {
                recs: Records::new(bytes),
                serial,
            };
            for _ in 0..index {
                results.raw();
            }
            results
        }
        /// The next NEED_RES, whatever its status; anything else is a host bug (FAULT BadRecords).
        fn raw(&mut self) -> (u32, u32, Res<'b>) {
            let Some(Ok(rec)) = self.recs.next_rec() else {
                bad()
            };
            if rec.tag != tag::NEED_RES {
                bad()
            }
            let Ok((head, tail)) = rec.pod_tail::<NeedResRec>() else {
                bad()
            };
            let Ok(len0) = usize::try_from(head.lens[0]) else {
                bad()
            };
            let Some((data0, data1)) = tail.split_at_checked(len0) else {
                bad()
            };
            if head._r != 0 || usize::try_from(head.lens[1]).ok() != Some(data1.len()) {
                bad()
            }
            let res = Res {
                a: head.a,
                b: head.b,
                data0,
                data1,
            };
            (head.op, head.status, res)
        }
        /// The next NEED_RES, which must answer `op`: its data on OK, else the step's error.
        fn next(&mut self, expect: u32) -> Result<Res<'b>, NeedErr> {
            let (got, status, res) = self.raw();
            if got != expect {
                bad()
            }
            match status {
                need_status::OK => Ok(res),
                need_status::DENIED => Err(NeedErr::Denied),
                need_status::UNAVAILABLE => Err(NeedErr::Unavailable),
                need_status::TIMEOUT => Err(NeedErr::Timeout),
                need_status::ABSENT => Err(NeedErr::Absent),
                need_status::TAKEN => Err(NeedErr::Taken),
                need_status::LIMIT => Err(NeedErr::Limit),
                need_status::TLS => Err(NeedErr::Tls),
                need_status::CLOSED => Err(NeedErr::Closed),
                need_status::SKIPPED => Err(NeedErr::Skipped),
                need_status::INVALID => Err(NeedErr::Invalid),
                _ => bad(),
            }
        }
    }

    fn text(bytes: &[u8]) -> String {
        match core::str::from_utf8(bytes) {
            Ok(text) => text.to_owned(),
            Err(_) => bad(),
        }
    }

    /// A PAIR record's name and value, bytes as written.
    fn pair_bytes<'b>(rec: &Rec<'b>) -> (&'b [u8], &'b [u8]) {
        if rec.tag != tag::PAIR {
            bad()
        }
        let Ok((head, tail)) = rec.pod_tail::<PairRec>() else {
            bad()
        };
        let Ok(name_len) = usize::try_from(head.name_len) else {
            bad()
        };
        match tail.split_at_checked(name_len) {
            Some(split) if head._r == 0 => split,
            _ => bad(),
        }
    }

    /// Nested PAIR records as (name, value).
    fn pairs(bytes: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
        Records::new(bytes).map(|rec| match rec {
            Ok(rec) => pair_bytes(&rec),
            Err(_) => bad(),
        })
    }

    /// Nested PAIR records with a UTF-8 name.
    fn text_pairs(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        pairs(bytes)
            .map(|(name, value)| (text(name), value.to_vec()))
            .collect()
    }

    fn unit(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<(), NeedErr> {
        results.next(req.op()).map(drop)
    }

    #[cfg(test)]
    fn upgraded(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<Upgraded, NeedErr> {
        let res = results.next(req.op())?;
        if !matches!(res.data1.len(), 32 | 48 | 64) {
            bad()
        }
        Ok(Upgraded {
            channel_binding: res.data1.to_vec(),
        })
    }

    fn opened(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<Opened, NeedErr> {
        let res = results.next(req.op())?;
        let Ok(pooled) = <[u8; open_flag::POOLED_ID_LEN as usize]>::try_from(res.data1) else {
            bad()
        };
        let alpn = (!res.data0.is_empty()).then(|| text(res.data0));
        Ok(Opened {
            conn: Conn {
                id: res.a,
                chain: results.serial,
            },
            reused: res.b & open_flag::REUSED != 0,
            tls_resumed: res.b & open_flag::TLS_RESUMED != 0,
            tls_done: res.b & open_flag::TLS_DONE != 0,
            pooled: u64::from_le_bytes(pooled),
            alpn,
        })
    }

    fn read_bytes(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<SecureVec, NeedErr> {
        results.next(req.op()).map(|res| SecureVec::from(res.data0))
    }

    fn read_appended(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<bool, NeedErr> {
        let res = results.next(op::READ)?;
        let Req::ReadInto { buf, .. } = req else {
            bad()
        };
        buf.extend_from_slice(res.data0);
        Ok(res.b == 1)
    }

    fn fetched_answer(results: &mut Results<'_>) -> Result<Fetched, NeedErr> {
        let res = results.next(op::FETCH)?;
        let Ok(status) = u16::try_from(res.a) else {
            bad()
        };
        Ok(Fetched {
            status,
            headers: pairs(res.data1)
                .map(|(name, value)| (text(name), SecureVec::from(value)))
                .collect(),
            body: SecureVec::from(res.data0),
        })
    }

    fn fetched(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<Fetched, NeedErr> {
        let _ = req;
        fetched_answer(results)
    }

    fn secret_value(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<SecureVec, NeedErr> {
        results.next(req.op()).map(|res| SecureVec::from(res.data0))
    }

    fn record_out(record: Record<'_>, results: &mut Results<'_>) -> Result<RecordOut, NeedErr> {
        let res = results.next(op::RECORD)?;
        Ok(match record {
            Record::Get { .. } | Record::GetSealed { .. } => {
                RecordOut::Value((res.a == 1).then(|| SecureVec::from(res.data0)))
            }
            Record::Put { .. } | Record::PutSealed { .. } | Record::Del { .. } => RecordOut::Done,
            Record::Claim { .. } | Record::ClaimSealed { .. } => RecordOut::Won(res.a == 1),
            Record::List { .. } => RecordOut::List(
                pairs(res.data0)
                    .map(|(key, value)| (key.to_vec(), value.to_vec()))
                    .collect(),
            ),
            Record::Commit(_) => {
                if res.a == u64::from(commit::APPLIED) {
                    RecordOut::Committed(Ok(()))
                } else if res.a == u64::from(commit::CONFLICT) {
                    let Ok(failed) = u32::try_from(res.b) else {
                        bad()
                    };
                    RecordOut::Committed(Err(failed))
                } else {
                    bad()
                }
            }
        })
    }

    fn record_answer(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<RecordOut, NeedErr> {
        let Req::Record(record) = req else { bad() };
        record_out(*record, results)
    }

    fn directory_answer(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<DirOut, NeedErr> {
        let Req::Directory(op) = req else { bad() };
        let op = *op;
        let res = results.next(super::op::DIRECTORY)?;
        let facts = if res.data1.is_empty() {
            DirFacts {
                state: 0,
                more: 0,
                active: 0,
            }
        } else {
            match DirFacts::read_from_bytes(res.data1) {
                Ok(facts) => facts,
                Err(_) => bad(),
            }
        };
        let mut out = DirOut {
            code: (res.a & 0xFFFF_FFFF) as u32,
            index: (res.a >> 32) as u32,
            version: 0,
            count: 0,
            facts,
            id: String::new(),
            document: Vec::new(),
            indexes: Vec::new(),
            rows: Vec::new(),
        };
        if out.code != dir::OK {
            return Ok(out);
        }
        match op {
            Dir::Get { .. } => {
                out.version = res.b;
                for rec in Records::new(res.data0) {
                    let Ok(rec) = rec else { bad() };
                    match rec.tag {
                        dir::ID => out.id = text(rec.body),
                        dir::DOC => out.document = rec.body.to_vec(),
                        _ => {
                            let (name, value) = pair_bytes(&rec);
                            out.indexes.push((text(name), value.to_vec()));
                        }
                    }
                }
            }
            Dir::Lookup { .. } => out.id = text(res.data0),
            Dir::Create { .. } => {
                out.id = text(res.data0);
                out.version = res.b;
            }
            Dir::Apply { .. } => out.version = res.b,
            Dir::Scan { .. } => {
                out.count = res.b;
                out.rows = text_pairs(res.data0);
            }
            Dir::Count { .. } => out.count = res.b,
            Dir::Delete { .. } => {}
        }
        Ok(out)
    }

    fn child_answer(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<ChildAnswer, NeedErr> {
        let res = results.next(req.op())?;
        let Ok(status) = u16::try_from(res.a) else {
            bad()
        };
        if !res.data1.is_empty() {
            bad()
        }
        Ok(ChildAnswer {
            status,
            body: SecureVec::from(res.data0),
        })
    }

    fn batch_item(req: &mut Req<'_>, results: &mut Results<'_>) -> Result<Done, NeedErr> {
        match req {
            Req::Write { .. } => results.next(op::WRITE).map(|_| Done::Unit),
            Req::Read { .. } => results
                .next(op::READ)
                .map(|res| Done::Read(SecureVec::from(res.data0))),
            Req::Fetch(..) => fetched_answer(results).map(Done::Fetched),
            Req::Secret(_) => results
                .next(op::SECRET)
                .map(|res| Done::Secret(SecureVec::from(res.data0))),
            Req::Record(record) => record_out(*record, results).map(Done::Record),
            _ => bad(),
        }
    }

    fn batch_answer(
        req: &mut Req<'_>,
        results: &mut Results<'_>,
    ) -> Result<Vec<Result<Done, NeedErr>>, NeedErr> {
        let Req::Batch { items, sent } = req else {
            bad()
        };
        let sent = *sent;
        let mut failed = false;
        let mut answers = Vec::with_capacity(items.len());
        for (i, item) in items.iter_mut().enumerate() {
            let answer = if i < sent {
                batch_item(item, results)
            } else if i == sent && !failed {
                Err(NeedErr::Invalid)
            } else {
                Err(NeedErr::Skipped)
            };
            failed |= answer.is_err();
            answers.push(answer);
        }
        Ok(answers)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::records::Writer;

        fn needs(bytes: &[u8]) -> Vec<(NeedRec, Vec<Vec<u8>>)> {
            Records::new(bytes)
                .map(|rec| {
                    let Ok(rec) = rec else { panic!("framing") };
                    assert_eq!(rec.tag, tag::NEED);
                    let Ok((head, mut tail)) = rec.pod_tail::<NeedRec>() else {
                        panic!("NeedRec")
                    };
                    let mut args = Vec::new();
                    for len in head.lens {
                        let (arg, rest) = tail.split_at(len as usize);
                        args.push(arg.to_vec());
                        tail = rest;
                    }
                    assert!(tail.is_empty(), "the lengths cover the body");
                    (head, args)
                })
                .collect()
        }

        fn written(req: &Req<'_>) -> (NeedRec, Vec<Vec<u8>>) {
            let Ok((rec, args)) = wire(req, 9) else {
                panic!("local")
            };
            let mut w = Reply::new();
            assert!(put_need(&mut w, rec, args).is_ok());
            let mut all = needs(w.as_bytes());
            assert_eq!(all.len(), 1);
            all.remove(0)
        }

        #[test]
        fn open_parts_and_single_destination_have_identical_runtime_encoding() {
            use super::super::Destination;
            for text in [
                "",
                "db.test:0",
                "[::1]:65535",
                "unix:/path",
                &"a".repeat(2049),
            ] {
                let (first, rest) = text.split_at(text.len() / 2);
                let parts = [first, "", rest];
                let one = written(&Req::Open {
                    dest: Destination::One(text),
                    tls: Tls::None,
                    egress: 2,
                });
                let many = written(&Req::Open {
                    dest: Destination::Parts(&parts),
                    tls: Tls::None,
                    egress: 2,
                });
                assert_eq!(one.0.as_bytes(), many.0.as_bytes());
                assert_eq!(one.1, many.1);
            }
            let alpn = ["h2", "http/1.1"];
            let parts = ["db.", "test", ":443"];
            for tls in [
                Tls::None,
                Tls::Required {
                    sni: "db.test",
                    alpn: &alpn,
                    trust: TrustHandle(3),
                },
                Tls::Mutual {
                    sni: "db.test",
                    alpn: &alpn,
                    trust: TrustHandle(3),
                    cert: SecretHandle(4),
                },
                Tls::Inband {
                    sni: "db.test",
                    alpn: &alpn,
                    trust: TrustHandle(3),
                    cert: Some(SecretHandle(4)),
                },
            ] {
                let one = written(&Req::Open {
                    dest: Destination::One("db.test:443"),
                    tls,
                    egress: 2,
                });
                let many = written(&Req::Open {
                    dest: Destination::Parts(&parts),
                    tls,
                    egress: 2,
                });
                assert_eq!(one.0.as_bytes(), many.0.as_bytes());
                assert_eq!(one.1, many.1);
            }
        }

        #[test]
        fn a_parts_need_over_the_output_limit_leaves_existing_records_unchanged() {
            let text = "x".repeat(16 * 1024 * 1024);
            let parts = [text.as_str(), ":80"];
            let request = Req::Open {
                dest: super::super::Destination::Parts(&parts),
                tls: Tls::None,
                egress: 2,
            };
            let Ok((rec, args)) = wire(&request, 9) else {
                panic!("wire")
            };
            let mut out = Reply::new();
            out.put_text(tag::TEXT, "retained").unwrap();
            let before = out.as_bytes().to_vec();
            assert!(put_need(&mut out, rec, args).is_err());
            assert_eq!(out.as_bytes(), before);
        }

        #[test]
        fn failed_parts_sends_preserve_prior_mail_and_count_for_single_and_batch() {
            let text = "x".repeat(16 * 1024 * 1024);
            let parts = [text.as_str(), ":80"];
            for batch in [false, true] {
                let mut mail = Mail {
                    key: bridge::ChainKey {
                        thread: 1,
                        serial: 9,
                    },
                    step: 0,
                    results: None,
                    needs: Reply::new(),
                    count: 3,
                };
                mail.needs.put_text(tag::TEXT, "retained").unwrap();
                let before = mail.needs.as_bytes().to_vec();
                let large = Req::Open {
                    dest: super::super::Destination::Parts(&parts),
                    tls: Tls::None,
                    egress: 2,
                };
                let mut request = if batch {
                    Req::Batch {
                        items: vec![Req::Secret(SecretHandle(1)), large],
                        sent: 0,
                    }
                } else {
                    large
                };
                assert!(matches!(
                    send(&mut request, &mut mail),
                    Wrote::Local(NeedErr::Limit)
                ));
                assert_eq!(mail.count, 3);
                assert_eq!(mail.needs.as_bytes(), before);
            }
        }

        #[test]
        fn requests_go_on_the_wire_as_the_table_says() {
            let alpn = ["h2", "http/1.1"];
            let tls = Tls::Mutual {
                sni: "db.test",
                alpn: &alpn,
                trust: TrustHandle(3),
                cert: SecretHandle(4),
            };
            let (rec, args) = written(&Req::Open {
                dest: super::super::Destination::One("db.test:5432"),
                tls,
                egress: super::super::egress::OPERATOR_INFRASTRUCTURE,
            });
            assert_eq!((rec.op, rec.secret, rec.trust), (op::OPEN, 4, 3));
            assert_eq!(rec.flags, need_flag::TLS_MUTUAL | (2 << 16));
            assert_eq!(args[0], b"db.test:5432");
            assert_eq!(args[1], b"db.test");
            assert_eq!(args[2], b"h2,http/1.1");

            let (rec, _) = written(&Req::Open {
                dest: super::super::Destination::One("x:1"),
                tls: Tls::None,
                egress: 99,
            });
            assert_eq!(rec.flags, 0xF << 16, "out of range stays out of range");

            let headers: [(&str, &[u8]); 2] = [("accept", b"*/*"), ("x-k", b"v")];
            let fetch = Fetch {
                method: "POST",
                url: "https://idp.test/token",
                headers: &headers,
                body: b"grant",
                max_body: 4096,
                trust: TrustHandle::NONE,
                cert: None,
                egress: super::super::egress::OPEN_WEB,
            };
            let (rec, args) = written(&Req::Fetch(&fetch, false));
            assert_eq!((rec.op, rec.b, rec.flags), (op::FETCH, 4096, 3 << 16));
            let pairs: Vec<_> = pairs(&args[2])
                .map(|(n, v)| (n.to_vec(), v.to_vec()))
                .collect();
            assert_eq!(
                pairs,
                [
                    (b"accept".to_vec(), b"*/*".to_vec()),
                    (b"x-k".to_vec(), b"v".to_vec())
                ]
            );
            assert_eq!(args[3], b"grant");

            let (rec, args) = written(&Req::Fetch(&fetch, true));
            assert_eq!(rec.op, op::FETCH);
            assert_eq!(
                rec.flags,
                (3 << 16) | crate::vocab::net1::FETCH_STATUS_ONLY,
                "the egress class is stated exactly as on a full FETCH"
            );
            assert_eq!(args[1], b"https://idp.test/token");
            assert_eq!(args[3], b"grant");
            let mutual = Fetch {
                cert: Some(SecretHandle(4)),
                ..fetch
            };
            let (rec, _) = written(&Req::Fetch(&mutual, true));
            assert_eq!(
                (rec.flags, rec.secret),
                (
                    need_flag::TLS_MUTUAL | (3 << 16) | crate::vocab::net1::FETCH_STATUS_ONLY,
                    4
                )
            );

            let preds = [Pred::Equals {
                key: b"k",
                value: b"v1",
            }];
            let muts = [
                Mut::Put {
                    key: b"k",
                    value: b"v2",
                    ttl_s: 60,
                },
                Mut::Del { key: b"old" },
            ];
            let c = Commit {
                preds: &preds,
                muts: &muts,
            };
            let (rec, args) = written(&Req::Record(Record::Commit(&c)));
            assert_eq!((rec.op, rec.flags), (op::RECORD, need_flag::REC_COMMIT));
            let tags: Vec<u16> = Records::new(&args[0])
                .map(|r| r.map(|r| r.tag).unwrap_or(0))
                .collect();
            assert_eq!(tags, [tag::REC_PRED, tag::REC_PUT, tag::REC_DEL]);

            let (rec, args) = written(&Req::Directory(Dir::Apply {
                kind: dir::GROUP,
                id: "g1",
                expected_version: 5,
                apply: dir::APPLY_REPLACE_MEMBERS,
                state: 0,
                document: b"",
                indexes: &[],
                add: &["a"],
                remove: &["b", "c"],
                replace: &[],
            }));
            assert_eq!(rec.op, op::DIRECTORY);
            assert_eq!(
                rec.flags,
                dir::APPLY | (dir::GROUP << dir::KIND_SHIFT) | (8 << dir::APPLY_SHIFT)
            );
            assert_eq!(rec.a, 5);
            let members: Vec<u16> = Records::new(&args[3])
                .map(|r| r.map(|r| r.tag).unwrap_or(0))
                .collect();
            assert_eq!(members, [dir::DM_ADD, dir::DM_REMOVE, dir::DM_REMOVE]);

            let (rec, _) = written(&Req::Close {
                conn: 7,
                chain: 9,
                reusable: true,
            });
            assert_eq!(
                (rec.op, rec.a, rec.flags),
                (op::CLOSE, 7, need_flag::REUSABLE)
            );
        }

        #[test]
        fn a_conn_of_another_chain_and_a_plain_starttls_never_go_out() {
            let foreign = Req::Write {
                conn: 1,
                chain: 8,
                bytes: b"x",
            };
            assert!(matches!(wire(&foreign, 9), Err(NeedErr::Invalid)));
            let plain = Req::StartTls {
                conn: 1,
                chain: 9,
                tls: Tls::None,
            };
            assert!(matches!(wire(&plain, 9), Err(NeedErr::Invalid)));
        }

        fn result(w: &mut Reply, op: u32, status: u32, a: u64, b: u64, d0: &[u8], d1: &[u8]) {
            let head = NeedResRec {
                op,
                status,
                a,
                b,
                lens: [d0.len() as u32, d1.len() as u32],
                _r: 0,
            };
            let mut tail = d0.to_vec();
            tail.extend_from_slice(d1);
            assert!(w.put_pod_tail(tag::NEED_RES, &head, &tail).is_ok());
        }

        /// STARTTLS data1 is the far end's channel binding; `starttls_bound` reads it as written.
        #[test]
        fn a_starttls_answer_carries_the_channel_binding() {
            let binding = [7_u8; 48];
            let mut w = Reply::new();
            result(&mut w, op::STARTTLS, 0, 0, 0, b"h2", &binding);
            result(&mut w, op::STARTTLS, need_status::TLS, 0, 0, b"", b"");
            let bytes = w.as_bytes();
            let mut req = Req::StartTls {
                conn: 3,
                chain: 9,
                tls: Tls::Required {
                    sni: "db.test",
                    alpn: &[],
                    trust: TrustHandle(0),
                },
            };
            let Ok(up) = upgraded(&mut req, &mut Results::at(bytes, 0, 9)) else {
                panic!("upgraded")
            };
            assert_eq!(up.channel_binding, binding);
            assert!(matches!(
                upgraded(&mut req, &mut Results::at(bytes, 1, 9)),
                Err(NeedErr::Tls)
            ));
        }

        #[test]
        fn answers_decode_as_the_table_says() {
            let mut w = Reply::new();
            result(
                &mut w,
                op::OPEN,
                0,
                11,
                open_flag::REUSED | open_flag::TLS_DONE,
                b"h2",
                &42u64.to_le_bytes(),
            );
            result(&mut w, op::SECRET, need_status::ABSENT, 0, 0, b"", b"");
            result(&mut w, op::RECORD, 0, 1, 0, b"value", b"");
            let bytes = w.as_bytes();

            let mut req = Req::Open {
                dest: super::super::Destination::One("x:1"),
                tls: Tls::None,
                egress: 0,
            };
            let Ok(o) = opened(&mut req, &mut Results::at(bytes, 0, 9)) else {
                panic!("opened")
            };
            assert_eq!((o.conn.id, o.conn.chain, o.pooled), (11, 9, 42));
            assert!(o.reused && o.tls_done && !o.tls_resumed);
            assert_eq!(o.alpn.as_deref(), Some("h2"));

            let mut req = Req::Secret(SecretHandle(1));
            assert!(matches!(
                secret_value(&mut req, &mut Results::at(bytes, 1, 9)),
                Err(NeedErr::Absent)
            ));
            let mut req = Req::Record(Record::Get { key: b"k" });
            let answer = record_answer(&mut req, &mut Results::at(bytes, 2, 9));
            assert!(
                matches!(answer, Ok(RecordOut::Value(Some(ref v))) if v.as_slice() == b"value")
            );

            let conn = Conn { id: 3, chain: 9 };
            let foreign = Conn { id: 4, chain: 8 };
            let mut batch = Batch::new();
            batch
                .write(&conn, b"a")
                .write(&foreign, b"b")
                .secret(SecretHandle(2));
            let mut req = Req::Batch {
                items: core::mem::take(&mut batch.items),
                sent: 1,
            };
            let mut w = Reply::new();
            result(&mut w, op::WRITE, 0, 1, 0, b"", b"");
            let Ok(answers) = batch_answer(&mut req, &mut Results::at(w.as_bytes(), 0, 9)) else {
                panic!("batch")
            };
            assert!(matches!(answers[0], Ok(Done::Unit)));
            assert!(matches!(answers[1], Err(NeedErr::Invalid)));
            assert!(matches!(answers[2], Err(NeedErr::Skipped)));
        }

        #[test]
        fn need_child_goes_on_the_wire_alone_and_answers_status_and_body() {
            let (rec, args) = written(&Req::Child(b"classify"));
            assert_eq!(
                (rec.op, rec.flags, rec.a, rec.b, rec.secret, rec.trust),
                (op::CHILD, 0, 0, 0, 0, 0)
            );
            assert_eq!(args, [b"classify".to_vec(), vec![], vec![], vec![]]);

            let mut w = Reply::new();
            result(&mut w, op::CHILD, 0, 200, 0, b"{\"label\":\"easy\"}", b"");
            result(&mut w, op::CHILD, need_status::LIMIT, 0, 0, b"", b"");
            result(&mut w, op::CHILD, need_status::DENIED, 0, 0, b"", b"");
            let bytes = w.as_bytes();
            let mut req = Req::Child(b"classify");
            let Ok(answer) = child_answer(&mut req, &mut Results::at(bytes, 0, 9)) else {
                panic!("child answer")
            };
            assert_eq!(answer.status, 200);
            assert_eq!(answer.body.as_slice(), b"{\"label\":\"easy\"}");
            assert!(matches!(
                child_answer(&mut req, &mut Results::at(bytes, 1, 9)),
                Err(NeedErr::Limit)
            ));
            assert!(matches!(
                child_answer(&mut req, &mut Results::at(bytes, 2, 9)),
                Err(NeedErr::Denied)
            ));

            let mut w = Reply::new();
            result(&mut w, op::CHILD, 0, 1 << 16, 0, b"", b"");
            let over = w.as_bytes().to_vec();
            let status_past_u16 = std::panic::catch_unwind(move || {
                let mut req = Req::Child(b"classify");
                let _ = child_answer(&mut req, &mut Results::at(&over, 0, 9));
            });
            assert!(status_past_u16.is_err(), "a status past u16 is BadRecords");
        }

        #[test]
        fn read_into_grows_by_copy_and_reports_eof() {
            let mut buf = SecureVec::with_capacity(2).expect("allocation");
            buf.extend_from_slice(b"ab");
            buf.extend_from_slice(b"cdef");
            assert_eq!(buf.as_slice(), b"abcdef");
            let mut w = Reply::new();
            result(&mut w, op::READ, 0, 1, 1, b"g", b"");
            let mut req = Req::ReadInto {
                conn: 1,
                chain: 9,
                max: 10,
                buf: &mut buf,
            };
            assert_eq!(
                read_appended(&mut req, &mut Results::at(w.as_bytes(), 0, 9)),
                Ok(true)
            );
            assert_eq!(buf.as_slice(), b"abcdefg");
        }

        #[test]
        fn a_malformed_answer_panics_as_bad_records() {
            let mut w = Reply::new();
            result(&mut w, op::READ, 0, 0, 0, b"", b"");
            let bytes = w.as_bytes().to_vec();
            let wrong_op = std::panic::catch_unwind(move || {
                let mut req = Req::Secret(SecretHandle(1));
                let _ = secret_value(&mut req, &mut Results::at(&bytes, 0, 9));
            });
            assert!(wrong_op.is_err());
            let mut w = Reply::new();
            result(&mut w, op::OPEN, 0, 1, 0, b"", b"short");
            let bytes = w.as_bytes().to_vec();
            let short_pooled = std::panic::catch_unwind(move || {
                let mut req = Req::Open {
                    dest: super::super::Destination::One("x:1"),
                    tls: Tls::None,
                    egress: 0,
                };
                let _ = opened(&mut req, &mut Results::at(&bytes, 0, 9));
            });
            assert!(short_pooled.is_err());
        }

        /// No chain is being polled: a Need future is FAULT NeedOutsideAsync, and it wrote nothing anywhere.
        #[test]
        fn a_need_future_outside_a_chain_panics() {
            let polled = std::panic::catch_unwind(|| {
                let mut fut = core::pin::pin!(secret(SecretHandle(1)));
                let mut cx = Context::from_waker(core::task::Waker::noop());
                let _ = core::future::Future::poll(fut.as_mut(), &mut cx);
            });
            assert!(polled.is_err());
        }

        #[test]
        fn a_sealed_record_need_is_the_plain_one_plus_rec_sealed() {
            assert_eq!(
                need_flag::REC_SEALED,
                0x8,
                "the lowest bit above the sub-op"
            );
            for sub in [
                need_flag::REC_GET,
                need_flag::REC_PUT,
                need_flag::REC_CLAIM,
                need_flag::REC_DEL,
                need_flag::REC_LIST,
                need_flag::REC_COMMIT,
            ] {
                assert_eq!(
                    sub & need_flag::REC_SEALED,
                    0,
                    "{sub}: no sub-op holds the bit"
                );
                assert_eq!(
                    sub & !0x7,
                    0,
                    "{sub}: the sub-op is the flags word's low three bits"
                );
            }
            let pairs: [(Record<'_>, Record<'_>, u32); 3] = [
                (
                    Record::GetSealed { key: b"reg/c1" },
                    Record::Get { key: b"reg/c1" },
                    need_flag::REC_GET,
                ),
                (
                    Record::PutSealed {
                        key: b"reg/c1",
                        value: b"client-secret",
                        ttl_s: 90,
                    },
                    Record::Put {
                        key: b"reg/c1",
                        value: b"client-secret",
                        ttl_s: 90,
                    },
                    need_flag::REC_PUT,
                ),
                (
                    Record::ClaimSealed {
                        key: b"reg/c1",
                        value: b"client-secret",
                        ttl_s: 600,
                    },
                    Record::Claim {
                        key: b"reg/c1",
                        value: b"client-secret",
                        ttl_s: 600,
                    },
                    need_flag::REC_CLAIM,
                ),
            ];
            for (sealed, plain, sub) in pairs {
                let (rec, args) = written(&Req::Record(sealed));
                let (plain_rec, plain_args) = written(&Req::Record(plain));
                assert_eq!(rec.op, op::RECORD);
                assert_eq!(rec.flags, sub | need_flag::REC_SEALED);
                assert_eq!(plain_rec.flags, sub, "the plain Need is unchanged");
                assert_eq!(
                    (rec.a, rec.b, rec.secret, rec.trust),
                    (plain_rec.a, plain_rec.b, plain_rec.secret, plain_rec.trust)
                );
                assert_eq!(args, plain_args);
            }

            let mut w = Reply::new();
            result(&mut w, op::RECORD, 0, 1, 0, b"client-secret", b"");
            result(&mut w, op::RECORD, 0, 1, 0, b"", b"");
            result(&mut w, op::RECORD, 0, 0, 0, b"", b"");
            let bytes = w.as_bytes();
            let mut req = Req::Record(Record::GetSealed { key: b"reg/c1" });
            assert!(matches!(
                record_answer(&mut req, &mut Results::at(bytes, 0, 9)),
                Ok(RecordOut::Value(Some(ref v))) if v.as_slice() == b"client-secret"
            ));
            let mut req = Req::Record(Record::PutSealed {
                key: b"reg/c1",
                value: b"s",
                ttl_s: 0,
            });
            assert!(matches!(
                record_answer(&mut req, &mut Results::at(bytes, 1, 9)),
                Ok(RecordOut::Done)
            ));
            let mut req = Req::Record(Record::ClaimSealed {
                key: b"regfloor/h",
                value: b"1",
                ttl_s: 600,
            });
            assert!(matches!(
                record_answer(&mut req, &mut Results::at(bytes, 2, 9)),
                Ok(RecordOut::Won(false))
            ));
        }
    }
}

#[cfg(test)]
mod destination_tests {
    use super::{Destination, sum_lengths};

    #[test]
    fn destination_length_checks_overflow_without_fake_slices() {
        assert_eq!(sum_lengths([usize::MAX, 1].into_iter()), None);
        assert_eq!(
            sum_lengths([usize::MAX - 1, 1].into_iter()),
            Some(usize::MAX)
        );
        assert_eq!(Destination::Parts(&["a", "", "bc"]).checked_len(), Some(3));
    }
}
