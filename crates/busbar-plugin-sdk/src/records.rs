// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The records codec: RecHead, generic tags, record Pods, the reader and the writers (IF §3, §3.1, §3.2).

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};
use zeroize::Zeroize;

/// Round 8: the one bound for every record payload (replaces `bytemuck::Pod`; zerocopy is already in every lock,
/// §1). Blanket-implemented, so no type implements it by hand. Reads are `T::read_from_prefix` (a copy: no
/// alignment assumption about the body); writes are `v.as_bytes()`. `IntoBytes`'s derive refuses a struct with
/// padding at compile time (I7).
///
/// W1-A1: written out per record Pod below instead of the blanket impl the IF names. The kernel's A3 check
/// (R-CHECKS) fails a trait with exactly one production impl, and a blanket impl is one; the impls add no bound
/// (each is the supertraits, which the derives give), so the reads and writes are the IF's. `kind!` writes the
/// impl for each `pods {}` struct it declares.
pub trait Pod: FromBytes + IntoBytes + Immutable + KnownLayout + Copy {}

mechanism! {
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RecHead {
    pub tag: u16,
    pub _r: u16,
    pub len: u32,
} // _r must be 0; else BadRecords

/// Generic tags 0x0000..=0x00FF (same meaning in every kind). Kind tags are 0x0100..=0x01FF:
/// 0x0100..=0x017F for call records and 0x0180..=0x01FF for describe items. A tag the reader does not know
/// for that kind and position is FAULT (UnknownTag). There are no extension keys.
pub mod tag {
    /// UTF-8 text; meaning set by the record before it.
    pub const TEXT: u16 = 0x0001;
    /// Body: Pod FailRec + UTF-8 detail (≤ `FAIL_TEXT_WIRE_MAX` = 3,072 bytes, cut at a char boundary by the
    /// shim only to fit the first buffer; round 15: core scrubs the whole detail and only then cuts it to the
    /// 512 bytes it shows, §12.16 `scrub::fail_text`). Exactly one with REFUSED/FAILED, first. Round 21: a
    /// FAILED answer may follow it with at most two FACT records whose keys are in `FAIL_FACT_KEYS`, each key
    /// at most once (the backend's own facts, §4.1 `Fail::with_fact`); any other record, or any FACT after a
    /// REFUSED FAIL, is FAULT BadRecords. Round 34 (PLUGIN-ERROR-CODES): the tail is FAIL, then at most one ERROR,
    /// then (FAILED only) at most two FACTs; REFUSED still carries no facts.
    pub const FAIL: u16 = 0x0002;
    /// Body: Pod TokenRec. Exactly one with NEED, and first in a session-opening answer (§8.6, §8.7).
    pub const TOKEN: u16 = 0x0003;
    /// Body: Pod NeedRec + argument bytes (§6.1).
    pub const NEED: u16 = 0x0004;
    /// Body: Pod NeedResRec + result bytes (§6.1). Host-written only.
    pub const NEED_RES: u16 = 0x0005;
    /// Body: Pod FactRec.
    pub const FACT: u16 = 0x0006;
    /// Body: Pod FactTextRec + UTF-8 value.
    pub const FACT_TEXT: u16 = 0x0007;
    /// Body: pair shape (PairRec + name + value). Headers by default.
    pub const PAIR: u16 = 0x0008;
    /// Body: Pod InstanceRec. Only in the final answer of an `open` chain.
    pub const INSTANCE: u16 = 0x0009;
    /// Round 31: 0x000A (round 5's MIGRATED, the answer of the withdrawn `migrate` method) is retired and never
    /// reused; core keeps no per-plugin version (§7.2). It is FAULT UnknownTag everywhere.
    /// Round 31: optional, only in the final answer of a non-DRY_RUN `open`, after INSTANCE, at most one: the
    /// instance's settings bag in its canonical shape when the bag `open` was given was an older shape (UTF-8
    /// JSON; `{"$secret": n}`/`{"$trust": n}` exactly where core put them, or moved, never invented: core maps
    /// them back to the operator's references). Absent = the bag is already canonical. Core writes it back
    /// without interpreting it (§7.2). Anywhere else: FAULT UnknownTag.
    pub const CONFIG: u16 = 0x000B;
    /// A fragment of **core's** config that this plugin's older settings used to hold (Pod CoreCfgRec + name +
    /// value). Core vocabulary only: core files it by `section` without knowing which plugin sent it (257b,
    /// §12.10). Round 31: only in a non-DRY_RUN `open`'s final answer, after a CONFIG (the bag it came out of);
    /// anywhere else FAULT UnknownTag.
    pub const CORE_CFG: u16 = 0x000C;
    /// Round 34 (PLUGIN-ERROR-CODES). Body: Pod U32Rec, the plugin's error number (D_ERRORS). Optional, at most
    /// one, directly after FAIL, with REFUSED or FAILED. Anywhere else FAULT UnknownTag. Display only: core never
    /// decides on it (§12.3 stays on `code` and facts); core renders it as `BUSBAR-<identity>-NNNN` (§11.2).
    pub const ERROR: u16 = 0x000D;
    /// The vocabularies two or three kinds share are versioned modules of `crate::vocab`, outside the core
    /// fingerprint (core 2.0): heads (`head1`, with the engine-written sealed head records), the
    /// conversation (`conversation1`) and verified identity (`identity1`). Their tags keep these paths.
    pub use crate::vocab::conversation1::tag::*;
    pub use crate::vocab::head1::tag::*;
    pub use crate::vocab::identity1::tag::*;
    /// Describe items (only in a describe answer).
    pub const D_METHODS: u16 = 0x0040; // Pod MaskRec: method bits the host may call
    pub const D_FACTS: u16 = 0x0041; // Pod MaskRec: kind fact bits
    pub const D_SCHEMA: u16 = 0x0042; // UTF-8 JSON Schema of the config
    pub const D_MAX_OUT: u16 = 0x0043; // Pod U64Rec, clamped by core
    pub const D_CEILING: u16 = 0x0044; // Pod CeilingRec, clamped by core
    /// RFC 6901 JSON Pointer text, `*` = every array element: a config position holding a secret reference.
    /// Core's config binder (§12.7) rewrites that node to `{"$secret": n}` before `check`/`open`.
    pub const D_SECRET_PATH: u16 = 0x0045;
    /// Same, for a PEM trust anchor (operator CA). Rewritten to `{"$trust": n}`.
    pub const D_TRUST_PATH: u16 = 0x0046;
    /// Core 3.0: 0x0048 (the export-only D_DEST_PATH), 0x004A and 0x004B (the plane-only D_PUBLIC_URL_PATH
    /// and D_CALLER_UPSTREAMS_PATH) and 0x004D (the plane-only D_UPSTREAM_PATH) left the core contract for
    /// their kind's own describe range (`export::tag`, `plane::tag`). The generic numbers are retired:
    /// never reused, and a fault from either side for ever.
    pub const RETIRED: [u16; 4] = [0x0048, 0x004A, 0x004B, 0x004D];
    /// Round 13. Same, for a **reference-capable plain value** (a store path or URL, a collector or webhook URL):
    /// the operator may write the plain value or a secret reference (`{env: X}`, a declared shorthand, a
    /// SourceReference); core resolves a reference through custody to plaintext and writes that JSON string at
    /// the node **before** `check`/`open` (§12.7 `resolve_refs`). The plugin always sees a plain string.
    pub const D_REF_PATH: u16 = 0x0049;

    /// Round 34 (PLUGIN-ERROR-CODES). The plugin's own error numbers, u16 little-endian, strictly ascending,
    /// 1..=256 of them, each 1..=9999. At most one. Any kind. Core renders a number n of this image as
    /// BUSBAR-<identity>-<n as 4 digits> (§11.2 `ErrorBook`). A bad list drops that image's codes; the image is
    /// still admitted (never DescribeInvalid for this item's content).
pub const D_ERRORS: u16 = 0x004C;

    /// MIGRATE-INTERFACE M3 (additive, phase 1). Body: Pod FormatsRec. The format this image writes and the oldest
    /// it converts from, for its settings bag and for its own data (0 = the 1.5.x shape). At most one. Any kind.
    /// A current below its oldest, an unknown flag bit or a nonzero `_r` is DescribeInvalid. Core never judges a
    /// bag by it and never reads a block's format: the loader keeps it on the describe for the report and
    /// `--list-plugins`. `FMT_CHECK_SETTLES` in `flags` lets `check` answer with CONFIG and CORE_CFG records.
    pub const D_FORMATS: u16 = 0x004E;

    /// INTERFACE-MOVE row 17 (row 13 folded in): one config position whose operator-written value names a host,
    /// and what that host is for. Body: Pod EndpointPathRec (`purpose` one of `endpoint_purpose::*`, `_r` 0) + the
    /// RFC 6901 JSON Pointer as tail (`~0`, `~1`; a `*` token = every array element or object member; never `""`,
    /// the whole bag): at most 8 tokens and 256 bytes, the first token literal, `*` in at most one token. At most
    /// `ENDPOINT_PATH_MAX`, no two overlapping (one naming a position the other names, or one under it). Any
    /// kind. Core reads them at check (validate, boot, apply), never per request: only a value the operator wrote
    /// at a FETCH position names a host a private-reach CHECK endpoint (operator infrastructure, loopback allowed)
    /// may dial; a value anywhere else grants nothing. A FETCH value states its port (`host:port`, or a URL, its
    /// explicit port or its scheme's default). BROWSER_REDIRECT positions name the origins a browser login may be
    /// sent to; they grant no reach. A bad item (unknown purpose, nonzero `_r`, not a pointer, `""`, outside the
    /// grammar, overlapping another, over the bound, or at a D_TRUST_PATH position) is DescribeInvalid.
    pub const D_ENDPOINT_PATH: u16 = 0x004F;

    /// Describe: one metric this plugin may report (Pod MetricDecl; tail = nested TEXT name, TEXT help,
    /// TEXT label key*). Any kind may declare metrics; core owns the series, retention and exposition (§12.17).
    pub const D_METRIC: u16 = 0x0047;
    /// Answer: one metric observation (Pod MetricObs; tail = nested PAIR* label values, keys as declared).
    /// Allowed in any OK answer of any kind. Undeclared ids are dropped and audited `plugin_metric_undeclared`.
    pub const METRIC: u16 = 0x0060;
    /// SDK rc.2 (money ruling, generic part): the ledger things this plugin may state, any kind. Body: Pod
    /// LedgerDeclRec (`flags` = `ledger::LD_*`, `_r` 0) + the thing as tail (UTF-8, `ledger::valid_thing`: the
    /// grammar `[a-z0-9_.:]{1,64}`). At most `ledger::THINGS_MAX`, none twice. Core reads no word of a thing: it
    /// prices, limits and budgets it by the operator's rate card and config under its name. Without
    /// LD_PRICE_OPTIONAL the thing is PRICE-REQUIRED (fail closed): a rate card that does not price it is refused
    /// at config apply. LD_PRICE_OPTIONAL: an unpriced thing costs nothing. Any other bit, a nonzero `_r`, a bad
    /// or repeated thing is DescribeInvalid.
    pub const D_LEDGER: u16 = 0x0050;
    /// SDK rc.2 (generic part): a name this plugin gives to the count of some of its D_LEDGER things together,
    /// any kind, at most `ledger::SUMS_MAX`. Body: texts as one length byte and its bytes each: the name
    /// (`[a-z][a-z0-9_]{0,31}`, none of core's own limit words, at most once per image), then 1..=64 thing
    /// names, each one of this image's D_LEDGER things, none twice. A sum is a unit in the same list as the
    /// things: a rate card, a limit and a budget name it as they name a thing. Core reads no word of a name.
    pub const D_LEDGER_SUM: u16 = 0x0051;
    /// SDK rc.2 (generic part): one ledger row. Body: Pod LedgerRec + the thing as tail (`[a-z0-9_.:]{1,64}`).
    /// Allowed in any OK answer of any kind. It states the request's TOTAL SO FAR of the thing, in millionths of
    /// one unit (`ledger::MICROS` = one connection, one token): core keeps the LATEST total per (request, thing)
    /// and bills the final one. A correction or a refund is a lower total; the same row twice changes nothing;
    /// it is never additive. A bad thing is FAULT BadRecords. Absence of a thing means zero.
    pub const LEDGER: u16 = 0x0061;
    /// SDK rc.2 (generic part): "this answer's ledger could not be read". Body: exactly one reason byte,
    /// `ledger::LU_*`; at most once per answer, in any OK answer of any kind. The LEDGER rows the answer does
    /// state stand as stated; a gap is stated, never inferred, never estimated. Any other byte is FAULT
    /// BadRecords.
    pub const LEDGER_UNREAD: u16 = 0x0062;
    /// Atomic record commit (§12.5): nested REC_PRED* then REC_PUT*/REC_DEL*, all applied or none.
    /// Body of the plane COMMIT record (after CommitRec) and of a RECORD(REC_COMMIT) Need's arg0.
    pub const REC_PRED: u16 = 0x0068; // Pod RecPredRec + key + expected value (PRED_EQUALS only)
    pub const REC_PUT: u16 = 0x0069; // Pod RecPutRec + key + value
    pub const REC_DEL: u16 = 0x006A; // Pod RecDelRec + key
    /// Round 32 (TRANSPORT-SECURITY-POLICY §2): `check`'s answer, zero or more: Pod EndpointRec + the dest as
    /// tail (`host:port`, `unix:/abs`, or the FETCH URL). At most 16, dest ≤ 2,048 bytes; anything else INVALID.
    pub const ENDPOINT: u16 = 0x0075;
    /// D295: the `narrate` answer (`OPEN_DRY_RUN | OPEN_NARRATE`), zero or more, in the order core shows them:
    /// Pod BootLineRec + the UTF-8 line as tail. Only from an image whose D_FORMATS states FMT_NARRATES and only
    /// in that answer; core refuses it from any other image.
    pub const BOOT_LINE: u16 = 0x0076;
    /// rc.2 HANDSHAKE, the generic lifecycle: the `health` answer, exactly one: Pod HealthRec + an optional UTF-8
    /// reason as tail (at most HEALTH_REASON_MAX bytes). Only in a health answer; the same for every kind.
    pub const HEALTH: u16 = 0x0077;
}
/// D_ENDPOINT_PATH body (INTERFACE-MOVE row 17): `purpose` is one of `endpoint_purpose::*`; `_r` must be 0. The
/// pointer follows as tail.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct EndpointPathRec {
    pub purpose: u32,
    pub _r: u32,
}
/// The most D_ENDPOINT_PATH items one describe may state.
pub const ENDPOINT_PATH_MAX: usize = 16;
/// What the host at a D_ENDPOINT_PATH position is for.
pub mod endpoint_purpose {
    /// Core dials it for the instance (an OPEN or FETCH endpoint the instance declares at check): the only purpose
    /// whose operator-written value names a host for private reach.
    pub const FETCH: u32 = 1;
    /// A URL the browser is sent to (an authorization endpoint): the origin a browser login may redirect to. Never
    /// dialled by core for the instance; grants no reach.
    pub const BROWSER_REDIRECT: u32 = 2;
}
/// BOOT_LINE body: `kind` is `BOOT_LINE_STDERR` or `BOOT_LINE_INFO`; `_r` must be 0.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct BootLineRec {
    pub kind: u32,
    pub _r: u32,
}
/// BootLineRec.kind: a line core writes to stderr at boot.
pub const BOOT_LINE_STDERR: u32 = 1;
/// BootLineRec.kind: an info event core logs at boot.
pub const BOOT_LINE_INFO: u32 = 2;
/// HEALTH body (rc.2 HANDSHAKE): `state` is HEALTH_OK, HEALTH_DEGRADED or HEALTH_DOWN; `_r` must be 0. The
/// reason follows as tail.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct HealthRec {
    pub state: u32,
    pub _r: u32,
}
/// HealthRec.state: the instance serves.
pub const HEALTH_OK: u32 = 0;
/// HealthRec.state: the instance serves, impaired (the reason says how).
pub const HEALTH_DEGRADED: u32 = 1;
/// HealthRec.state: the instance cannot serve now.
pub const HEALTH_DOWN: u32 = 2;
/// The longest HEALTH reason, in bytes.
pub const HEALTH_REASON_MAX: usize = 256;
/// The `drain` call's head (rc.2 HANDSHAKE): the time core gives the instance before it closes it.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct DrainHead {
    pub deadline_ms: u64,
}
/// Round 32: op = need op::OPEN | op::FETCH; flags = NeedRec.flags' encoding unchanged (TLS_* bits 0..=3, egress
/// bits 16..=19); 0x200 stays retired (INVALID).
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
/// D_FORMATS body (all u32): the format this image writes and the oldest it converts from, for its settings bag
/// and for its own data; `flags` is `FMT_*`; `_r` must be 0.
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
/// FormatsRec.flags bit 1: `check` (no I/O) also writes the CONFIG and CORE_CFG records `open` would settle for
/// the same bag, through the same `settled` writers. A check answer from an image without it holds neither.
pub const FMT_CHECK_SETTLES: u32 = 1 << 1;
/// FormatsRec.flags bit 2 (D295): the image answers the sessionless `narrate` call (`OPEN_DRY_RUN |
/// OPEN_NARRATE`) with BOOT_LINE records. Core makes that call only to an image stating it.
pub const FMT_NARRATES: u32 = 1 << 2;
/// Every FormatsRec.flags bit this interface knows.
pub const FMT_KNOWN: u32 = FMT_CHECK_SETTLES | FMT_NARRATES;
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
/// method = exactly one M_ bit of the kind (the ceiling of a sync call of it, and of the first poll of an async
/// chain of it, both watched under the method's index), or `CEIL_OPEN` (the first poll of the `open` chain,
/// watched under ENTRY_OPEN; round 31: it covers the plugin's own migration too, §7.2). Resumes are
/// ENTRY_RESUME's (§10.6).
/// micros is clamped by core into the §10.6 range for that entry (round 11); any other method value is
/// DescribeInvalid.
pub struct CeilingRec {
    pub method: u64,
    pub micros: u64,
}
/// Round 11: CeilingRec.method values naming the cold chains (bits outside every kind's 0..=55 method bits).
pub const CEIL_OPEN: u64 = 1 << 57; /* round 31: 1 << 61 (CEIL_MIGRATE) retired, never reused: DescribeInvalid */
/// kind = MX_COUNTER | MX_GAUGE | MX_SUMMARY. `id` is the plugin's own number (unique per describe), echoed
/// by MetricObs. Name `[a-z_][a-z0-9_]{0,63}`, ≤ 8 label keys; core refuses anything else (DescribeInvalid).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct MetricDecl {
    pub id: u32,
    pub kind: u32,
}
/// op = MX_ADD (counter, value ≥ 0), MX_SET (gauge), MX_OBSERVE (summary sample). value is finite, else dropped.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct MetricObs {
    pub id: u32,
    pub op: u32,
    pub value: f64,
}
/// D_LEDGER body (SDK rc.2): `flags` = `ledger::LD_*`, `_r` must be 0. The thing follows as tail.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct LedgerDeclRec {
    pub flags: u32,
    pub _r: u32,
}
/// LEDGER body (SDK rc.2): the request's total so far of the thing named by the tail, in millionths of one
/// unit. The latest row of a thing replaces the earlier ones.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct LedgerRec {
    pub total_micros: u64,
}
/// The generic ledger's words (SDK rc.2): D_LEDGER flags, LEDGER_UNREAD reasons, the bounds and the thing
/// grammar. A thing is opaque to core (`tokens.out`, `connections`).
pub mod ledger {
    /// LedgerDeclRec.flags: the thing may stay unpriced (it then costs nothing).
    pub const LD_PRICE_OPTIONAL: u32 = 1;
    /// One unit of any thing (one connection, one token) as a `LedgerRec.total_micros`.
    pub const MICROS: u64 = 1_000_000;
    /// LEDGER_UNREAD reasons, the wire set (closed; a future reason is a new number, never a reuse):
    /// the ledger could not be read, or the answer was cut before it was read.
    pub const LU_UNREADABLE: u8 = 1;
    pub const LU_TRUNCATED: u8 = 2;
    /// The longest thing, in bytes.
    pub const THING_MAX: usize = 64;
    /// The most D_LEDGER items one image states.
    pub const THINGS_MAX: usize = 64;
    /// The most D_LEDGER_SUM items one image states.
    pub const SUMS_MAX: usize = 16;
    /// Whether `thing` is in the thing grammar `[a-z0-9_.:]{1,64}`.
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
/// flags = PRED_ABSENT | PRED_PRESENT | PRED_EQUALS, plus REC_CALLER (key in the request subject's scope,
/// plane only). Tail = key (key_len), then the expected value (PRED_EQUALS).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RecPredRec {
    pub flags: u32,
    pub key_len: u32,
}
/// flags = REC_CALLER?. ttl_s 0 = no expiry (round 12; a non-zero value is clamped to core's records maximum,
/// §12.5). Tail = key (key_len), then value.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RecPutRec {
    pub flags: u32,
    pub key_len: u32,
    pub ttl_s: u64,
}
/// flags = REC_CALLER?. Tail = key.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RecDelRec {
    pub flags: u32,
    pub _r: u32,
}
/// Round 31: `MigratedRec` is deleted with MIGRATED (0x000A retired).
/// section = core_cfg::*. Tail = name (name_len bytes, `[a-z0-9_.-]{1,64}`), then the value: UTF-8 JSON in the
/// exact grammar of that core config section (secret positions as `{"$secret": n}` from the bag).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CoreCfgRec {
    pub section: u32,
    pub name_len: u32,
}
/// The only core config a plugin's `open` may hand back (round 31; each is a section core already owns, §12.10):
/// UPSTREAM = `upstreams.<name>` (§12.1 UpstreamDef: url, tls pins, client identity, stdio command; round 21:
/// `auth`, an auth instance name or one of the core-vocabulary forms `bearer`/`api_key`/`token_exchange`/
/// `connection` of §12.18, never a style word or a plugin's settings key);
/// TRUST_APPROVAL = `trust.<this instance>.<name>` (§12.14: name = the configured upstream; value = authenticity
/// root and per-item `sha256:` digests); ROUTE_MEDIA = `routes.<name>.media` (§12.13: name = the D_ROUTE id as
/// decimal text). Core prefixes nothing the plugin chose except where stated ("this instance" is core's).
/// Round 8: LIMITS = this instance's core-owned `limits` object (§12.22; name = empty: always the migrating
/// instance itself), where a 1.x bag's timeout, concurrency and plaintext settings go. Round 12: 5 (round 8's
/// RETIRE) is retired and never reused; core refuses it CONFIG like any unknown section (§8.7, §12.10).
/// Round 18: 6 (round 11's ALLOW_DEST) is retired and never reused; core refuses it CONFIG like any unknown
/// section. The hosts it carried (`base_url`/`token_url` of 1.5.5 providers) are core's own provider config
/// (§8.6 provider keys), so K9 computes and judges them itself (§12.10 item 3); no plugin states them.
/// Round 13 (MIGRATE-ON-BOOT r16 item (i)): LIFT = "the slot at this JSON Pointer of the CONFIG bag I answered
/// holds a 1.x literal secret" (name = empty; value = one JSON string, the RFC 6901 pointer into that CONFIG,
/// matching one of this image's D_SECRET_PATH pointers). Core writes the slot's exact UTF-8 bytes to a 0600
/// private secret file at r6 §3 step 5a and replaces the slot with a reference to it, the same lift core applies
/// to its own literal credentials (today's migrate_plugins.rs:655-701). Any kind, any count; the value never
/// enters a report.
pub mod core_cfg {
    pub const UPSTREAM: u32 = 1;
    pub const TRUST_APPROVAL: u32 = 2;
    pub const ROUTE_MEDIA: u32 = 3;
    pub const LIMITS: u32 = 4; /* 5 retired (r12), 6 retired (r18) */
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
/// A commit holds at most 64 records (predicates + mutations); more is REFUSED R_INVALID by core.
pub mod commit {
    pub const PRED_ABSENT: u32 = 1;
    pub const PRED_PRESENT: u32 = 2;
    pub const PRED_EQUALS: u32 = 3;
    pub const PRED_MASK: u32 = 0xF;
    pub const REC_CALLER: u32 = 0x100;
    pub const MAX_OPS: u32 = 64;
    /// Commit outcomes (NeedResRec.a, plane CommittedRec.outcome).
    pub const APPLIED: u32 = 1;
    pub const CONFLICT: u32 = 2;
}
}

impl Pod for RecHead {}
impl Pod for EndpointRec {}
impl Pod for EndpointPathRec {}
impl Pod for BootLineRec {}
impl Pod for HealthRec {}
impl Pod for DrainHead {}
impl Pod for FailRec {}
impl Pod for TokenRec {}
impl Pod for FactRec {}
impl Pod for FactTextRec {}
impl Pod for PairRec {}
impl Pod for InstanceRec {}
impl Pod for U32Rec {}
impl Pod for U64Rec {}
impl Pod for MaskRec {}
impl Pod for FormatsRec {}
impl Pod for CeilingRec {}
impl Pod for MetricDecl {}
impl Pod for MetricObs {}
impl Pod for LedgerDeclRec {}
impl Pod for LedgerRec {}
impl Pod for RecPredRec {}
impl Pod for RecPutRec {}
impl Pod for RecDelRec {}
impl Pod for CoreCfgRec {}
impl Pod for crate::need::NeedRec {}
impl Pod for crate::need::NeedResRec {}
impl Pod for crate::need::DirFacts {}
impl Pod for crate::versions::EngineVersion {}

// Round 31 (IF §7.2, §7.6): `abi::settled` is two plain functions a plugin's `Open::settled` calls to write
// its canonical settings (CONFIG) and the core config fragments its older settings held (CORE_CFG). The IF
// names them `config(w, bag: &[u8])` and `core_cfg(w, section, name, value_json: &[u8])` without spelling `w`;
// it is the `&mut Out<'_>` that `Open::settled` receives.
pub mod settled {
    use zerocopy::IntoBytes;

    use super::{CoreCfgRec, Full, Out, put_parts, tag};

    /// One CONFIG record: the instance's settings bag in its canonical shape (UTF-8 JSON).
    pub fn config(w: &mut Out<'_>, bag: &[u8]) -> Result<(), Full> {
        put_parts(w, tag::CONFIG, &[bag])
    }
    /// One CORE_CFG record: `section` (`core_cfg::*`), the name and the value in that section's grammar.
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

/// Every record starts on a multiple of this, relative to the buffer it is read from.
const ALIGN: usize = 8;
/// The record head: tag, reserved, body length.
const HEAD: usize = size_of::<RecHead>();
/// The bytes a record's padding comes from.
const ZEROS: [u8; ALIGN] = [0; ALIGN];
/// The Reply cap (§3.2).
const REPLY_CAP: usize = 16 << 20;
/// The smallest block a growing Reply allocates (§3.2).
const REPLY_MIN: usize = 256;

/// A record's fixed part read off the front of `bytes` (no alignment needed), and the bytes after it; None when
/// `bytes` is shorter. The one reader of a Pod prefix outside a record walk: core and plugins read the same way.
pub fn read_prefix<T: Pod>(bytes: &[u8]) -> Option<(T, &[u8])> {
    T::read_from_prefix(bytes).ok()
}

/// The bytes one record takes: head, `len` body bytes, zero padding to the next multiple of 8.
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
    /// The bytes not yet read, from the next record on. W1-A5: `decode_settled` hands the CORE_CFG tail of an
    /// answer on as `Records` over the answer's own bytes.
    pub fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }
    /// Bounds-checked iteration. After the first Err the iterator is fused.
    ///
    /// Framing only: `_r` must be 0 (else Reserved); the head, the body and its zero padding must lie inside the
    /// bytes (else Truncated; non-zero padding is Reserved). The tag is handed through as written: whether it is
    /// known for that kind and position is the decoder's question (FAULT UnknownTag, §3).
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
    /// The first record of `rest` and the bytes it takes, padding included.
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
    fn next(&mut self) -> Option<Self::Item> {
        self.next_rec()
    }
}

#[derive(Clone, Copy)]
pub struct Rec<'a> {
    pub tag: u16,
    pub body: &'a [u8],
}
impl<'a> Rec<'a> {
    /// Body must be exactly size_of::<T>(). Copies (try_pod_read_unaligned), so alignment never matters.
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
    /// Pair shape.
    pub fn pair(&self) -> Result<(&'a str, &'a [u8]), RecErr> {
        let (head, tail) = self.pod_tail::<PairRec>()?;
        if head._r != 0 {
            return Err(RecErr::Reserved);
        }
        let name_len = usize::try_from(head.name_len).map_err(|_| RecErr::Size)?;
        let (name, value) = tail.split_at_checked(name_len).ok_or(RecErr::Size)?;
        let name = core::str::from_utf8(name).map_err(|_| RecErr::Utf8)?;
        Ok((name, value))
    }
    /// The body read as nested records.
    pub fn nested(&self) -> Records<'a> {
        Records::new(self.body)
    }
}

/// Over max_out (Out) or over the Reply cap (16 MiB). Converts to Fail::failed(F_LIMIT). On a sync method's
/// Err the shim zeroes `[0, out.len)` (the bytes the method wrote: O(bytes written), I11) and then discards them
/// (`out.len = 0`) before it writes the one FAIL record (and, round 21, the Fail's ≤ 2 facts), and
/// every OutBuf an entry receives has ≥ 4 KiB capacity before any grow, so FAIL (≤ 3,096 bytes: record head,
/// FailRec and ≤ 3,072 bytes of detail, round 15) plus two FACT records (48 bytes) always fits
/// without `grow` and is never refused by max_out (§6.4 step 2, §10.1).
#[derive(Clone, Copy, Debug)]
pub struct Full;

pub trait Writer {
    fn put(&mut self, tag: u16, body: &[u8]) -> Result<(), Full>;
    /// One atomic record from borrowed body segments, without collecting or copying them first.
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full>;
    /// A POD prefix followed by nested records. Full or unwind wipes and rolls back the whole outer record.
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
    /// Appends every record of an already-built `Reply` as one step: room for ALL is checked first, then one
    /// append. On Full the destination is byte-identical to before. Same limits as `put` (max_out, reply cap).
    /// Every host writer overrides it (the SDK's `Out`, `Fixed`, `Reply`, `Nested` and the host's pooled
    /// buffer). The default fails closed: a writer that does not override it refuses with Full and writes
    /// nothing, never a loop over `put` that could leave a partial append.
    fn put_records(&mut self, _records: &Reply) -> Result<(), Full> {
        Err(Full)
    }
    fn put_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full>;
    fn put_fact(&mut self, key: u32, value: u64) -> Result<(), Full>;
    fn put_fact_text(&mut self, key: u32, value: &str) -> Result<(), Full>;
    /// One METRIC observation (generic, §3): `labels` are values for the declared label keys, in order.
    /// W1-A1: each label value is one nested PAIR with an empty name (the key is the declared one at that
    /// position).
    fn put_metric(&mut self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), Full>;
    /// One LEDGER row (generic, SDK rc.2): the request's total so far of `thing` (a D_LEDGER thing), in millionths
    /// of a unit. Latest wins: state the running total, never a delta; a lower total corrects downward.
    fn put_ledger(&mut self, thing: &str, total_micros: u64) -> Result<(), Full> {
        self.put_pod_tail(tag::LEDGER, &LedgerRec { total_micros }, thing.as_bytes())
    }
    /// The one LEDGER_UNREAD of an answer (generic, SDK rc.2): `reason` = `ledger::LU_*`.
    fn put_ledger_unread(&mut self, reason: u8) -> Result<(), Full> {
        self.put(tag::LEDGER_UNREAD, &[reason])
    }
    /// Writes a record whose body is nested records. The head's len is back-patched.
    /// Full or unwind wipes and rolls back the whole record.
    fn put_nested(
        &mut self,
        tag: u16,
        f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full>;
}

/// The byte sink under every `Writer`: `Out` (the host buffer), `Reply` (an owned block) and the host's pooled
/// buffer. A record is written as `room` for all of it, then `append`s; a write that fails leaves nothing
/// (`truncate` zeroes what a half-written record left, I11).
pub(crate) trait RawWrite {
    /// Bytes written so far.
    fn written(&self) -> usize;
    /// Room for `need` more bytes after `written`, or Full with nothing changed.
    fn room(&mut self, need: usize) -> Result<(), Full>;
    /// Appends `bytes` inside the room the last `room` made.
    fn append(&mut self, bytes: &[u8]);
    /// Overwrites already written bytes at `at`.
    fn patch(&mut self, at: usize, bytes: &[u8]);
    /// Zeroes `[len, written)` and makes `len` the end.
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
pub(crate) fn put_parts<W: RawWrite + ?Sized>(
    w: &mut W,
    tag: u16,
    parts: &[&[u8]],
) -> Result<(), Full> {
    put_parts_iter(w, tag, parts.iter().copied())
}

pub(crate) fn put_parts_iter<'a, W: RawWrite + ?Sized>(
    w: &mut W,
    tag: u16,
    parts: impl Iterator<Item = &'a [u8]> + Clone,
) -> Result<(), Full> {
    let len = parts
        .clone()
        .try_fold(0usize, |len, part| len.checked_add(part.len()))
        .ok_or(Full)?;
    let head = RecHead {
        tag,
        _r: 0,
        len: u32::try_from(len).map_err(|_| Full)?,
    };
    let size = record_size(len).ok_or(Full)?;
    w.room(size)?;
    w.append(head.as_bytes());
    for part in parts {
        w.append(part);
    }
    w.append(&ZEROS[..size - HEAD - len]);
    Ok(())
}

/// Every record of `records` in one step: room for all of their bytes first (the same `room` a single record
/// asks, so max_out and the reply cap apply), then one append, so Full leaves `w` untouched. A `Reply` holds only
/// records its own writer encoded, so nothing here can write a record `put` would refuse.
pub(crate) fn put_records_in<W: RawWrite + ?Sized>(w: &mut W, records: &Reply) -> Result<(), Full> {
    let bytes = records.as_bytes();
    w.room(bytes.len())?;
    w.append(bytes);
    Ok(())
}

/// Starts a record whose body is `fixed` and then whatever the caller appends; `close_record` back-patches the
/// length. Returns the record's start.
fn open_record<W: RawWrite + ?Sized>(w: &mut W, tag: u16, fixed: &[u8]) -> Result<usize, Full> {
    let start = w.written();
    w.room(HEAD.checked_add(fixed.len()).ok_or(Full)?)?;
    w.append(RecHead { tag, _r: 0, len: 0 }.as_bytes());
    w.append(fixed);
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

/// One nested record: `f` writes its body in place through a `Nested` over `w`; on Full nothing is left (the
/// half-written record is truncated, which zeroes it). Unwind rolls it back too. The host's `HostOut`
/// writes through this too (IF §10.1).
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

/// A writer into the enclosing record's body. Implements Writer.
pub struct Nested<'w> {
    w: &'w mut dyn RawWrite,
}
impl Writer for Nested<'_> {
    fn put_records(&mut self, records: &Reply) -> Result<(), Full> {
        put_records_in(self.w, records)
    }
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        put_parts(self.w, tag, parts)
    }
    fn put_pod_nested<T: Pod>(
        &mut self,
        tag: u16,
        prefix: &T,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        put_prefixed_nested_in(self.w, tag, prefix.as_bytes(), fill)
    }
    fn put(&mut self, tag: u16, body: &[u8]) -> Result<(), Full> {
        put_parts(self.w, tag, &[body])
    }
    fn put_u32s(
        &mut self,
        tag: u16,
        fill: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        put_u32s_in(self.w, tag, fill)
    }
    fn put_pod<T: Pod>(&mut self, tag: u16, v: &T) -> Result<(), Full> {
        put_parts(self.w, tag, &[v.as_bytes()])
    }
    fn put_pod_tail<T: Pod>(&mut self, tag: u16, v: &T, tail: &[u8]) -> Result<(), Full> {
        put_parts(self.w, tag, &[v.as_bytes(), tail])
    }
    fn put_text(&mut self, tag: u16, s: &str) -> Result<(), Full> {
        put_parts(self.w, tag, &[s.as_bytes()])
    }
    fn put_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        put_pair_in(self.w, tag, name, value)
    }
    fn put_fact(&mut self, key: u32, value: u64) -> Result<(), Full> {
        put_fact_in(self.w, key, value)
    }
    fn put_fact_text(&mut self, key: u32, value: &str) -> Result<(), Full> {
        put_fact_text_in(self.w, key, value)
    }
    fn put_metric(&mut self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), Full> {
        put_metric_in(self.w, id, op, value, labels)
    }
    fn put_nested(
        &mut self,
        tag: u16,
        f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        put_nested_in(&mut *self.w, tag, f)
    }
}

/// Sync-method output: writes straight into the host buffer, growing it through Host::grow (r4 H2). The write
/// view, the raw channel and the grow call are busbar-ffi's `Out` (UNSAFE-MIN r3.1); this wraps it 1:1 so the
/// records codec stays the safe `Writer` over four sink operations. The shims mint it from the ffi `Out` they are
/// handed (`From`); a plugin never builds one.
pub struct Out<'a> {
    sink: crate::ffi::Out<'a>,
}
impl<'a> From<crate::ffi::Out<'a>> for Out<'a> {
    fn from(sink: crate::ffi::Out<'a>) -> Self {
        Out { sink }
    }
}
impl Out<'_> {
    /// The process-wide host this output belongs to (the one `bb_host`), for a value that outlives the call
    /// and must reach the host later (SR5c: `plane::hold_body`'s `HeldBytes`).
    pub fn host(&self) -> &'static crate::ffi::Host {
        self.sink.host()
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
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        let patched = self.sink.patch(at, bytes);
        debug_assert!(patched, "patch inside what was written");
    }
    fn truncate(&mut self, len: usize) {
        self.sink.truncate(len);
    }
}
impl Writer for Out<'_> {
    fn put_records(&mut self, records: &Reply) -> Result<(), Full> {
        put_records_in(self, records)
    }
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        put_parts(self, tag, parts)
    }
    fn put_pod_nested<T: Pod>(
        &mut self,
        tag: u16,
        prefix: &T,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        put_prefixed_nested_in(self, tag, prefix.as_bytes(), fill)
    }
    fn put(&mut self, tag: u16, body: &[u8]) -> Result<(), Full> {
        put_parts(self, tag, &[body])
    }
    fn put_u32s(
        &mut self,
        tag: u16,
        fill: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        put_u32s_in(self, tag, fill)
    }
    fn put_pod<T: Pod>(&mut self, tag: u16, v: &T) -> Result<(), Full> {
        put_parts(self, tag, &[v.as_bytes()])
    }
    fn put_pod_tail<T: Pod>(&mut self, tag: u16, v: &T, tail: &[u8]) -> Result<(), Full> {
        put_parts(self, tag, &[v.as_bytes(), tail])
    }
    fn put_text(&mut self, tag: u16, s: &str) -> Result<(), Full> {
        put_parts(self, tag, &[s.as_bytes()])
    }
    fn put_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        put_pair_in(self, tag, name, value)
    }
    fn put_fact(&mut self, key: u32, value: u64) -> Result<(), Full> {
        put_fact_in(self, key, value)
    }
    fn put_fact_text(&mut self, key: u32, value: &str) -> Result<(), Full> {
        put_fact_text_in(self, key, value)
    }
    fn put_metric(&mut self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), Full> {
        put_metric_in(self, id, op, value, labels)
    }
    fn put_nested(
        &mut self,
        tag: u16,
        f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        put_nested_in(self, tag, f)
    }
}

/// Canonical record encoding into caller-owned, already funded storage. This writer allocates
/// nothing and never grows. The caller retains the backing's custody and wipes it on abandonment;
/// only the prefix returned by `as_bytes` is a complete published record sequence. Bytes are copied in one at a
/// time ([`crate::secure::copy_bytes`]), never via `memcpy`, so no secret tail is left in a vector register.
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
        crate::secure::copy_bytes(&mut self.bytes[self.len..end], bytes);
        self.len = end;
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        crate::secure::copy_bytes(&mut self.bytes[at..at + bytes.len()], bytes);
    }
    fn truncate(&mut self, len: usize) {
        self.bytes[len..self.len].zeroize();
        self.len = len;
    }
}
impl Writer for Fixed<'_> {
    fn put_records(&mut self, records: &Reply) -> Result<(), Full> {
        put_records_in(self, records)
    }
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        put_parts(self, tag, parts)
    }
    fn put_pod_nested<T: Pod>(
        &mut self,
        tag: u16,
        prefix: &T,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        put_prefixed_nested_in(self, tag, prefix.as_bytes(), fill)
    }
    fn put(&mut self, tag: u16, body: &[u8]) -> Result<(), Full> {
        put_parts(self, tag, &[body])
    }
    fn put_u32s(
        &mut self,
        tag: u16,
        fill: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        put_u32s_in(self, tag, fill)
    }
    fn put_pod<T: Pod>(&mut self, tag: u16, value: &T) -> Result<(), Full> {
        put_parts(self, tag, &[value.as_bytes()])
    }
    fn put_pod_tail<T: Pod>(&mut self, tag: u16, value: &T, tail: &[u8]) -> Result<(), Full> {
        put_parts(self, tag, &[value.as_bytes(), tail])
    }
    fn put_text(&mut self, tag: u16, value: &str) -> Result<(), Full> {
        put_parts(self, tag, &[value.as_bytes()])
    }
    fn put_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        put_pair_in(self, tag, name, value)
    }
    fn put_fact(&mut self, key: u32, value: u64) -> Result<(), Full> {
        put_fact_in(self, key, value)
    }
    fn put_fact_text(&mut self, key: u32, value: &str) -> Result<(), Full> {
        put_fact_text_in(self, key, value)
    }
    fn put_metric(&mut self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), Full> {
        put_metric_in(self, id, op, value, labels)
    }
    fn put_nested(
        &mut self,
        tag: u16,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        put_nested_in(self, tag, fill)
    }
}

/// Async-method output: an owned record buffer. On Ready the shim copies it into the terminal call's Out.
/// Zeroized on drop (it may hold secrets, rows or tokens). Cap 16 MiB; the host's max_out applies on copy.
/// Growth never reallocates in place: when a write needs capacity, Reply allocates max(2 × cap, need, 256)
/// bytes, copies `[0, len)`, zeroes the whole old block and frees it (I11). `with_capacity` pre-sizes it so a
/// plugin that knows its answer size grows zero times. Its bytes are never exposed past `len`. Every copy into it
/// (append, patch, growth) is byte by byte ([`crate::secure::copy_bytes`]), never `memcpy`.
pub struct Reply {
    buf: Vec<u8>,
}
impl Reply {
    pub fn new() -> Self {
        Reply { buf: Vec::new() }
    }
    pub fn with_capacity(n: usize) -> Self {
        Reply {
            buf: Vec::with_capacity(n.min(REPLY_CAP)),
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
    /// Consume an empty reply as bounded unframed scratch. Invalid entry consumes and wipes
    /// the reply. Finishing the scratch wipes its bytes and returns this allocation for records.
    pub fn into_scratch(self, limit: usize) -> Result<Scratch, Full> {
        if !self.buf.is_empty() || limit > REPLY_CAP {
            return Err(Full);
        }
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
        self.reply.append(bytes);
        Ok(())
    }

    /// Wipe the entire scratch allocation, retaining its capacity for terminal records.
    /// The returned reply has its normal record limit, independent of this scratch limit.
    pub fn finish(mut self) -> Reply {
        self.reply.buf.zeroize();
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
        );
        Ok(())
    }
    fn append(&mut self, bytes: &[u8]) {
        assert!(
            self.buf.capacity() - self.buf.len() >= bytes.len(),
            "a record write past the room it made"
        );
        // Within the capacity asserted above, so `resize` does not reallocate.
        let at = self.buf.len();
        self.buf.resize(at + bytes.len(), 0);
        crate::secure::copy_bytes(&mut self.buf[at..], bytes);
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        crate::secure::copy_bytes(&mut self.buf[at..at + bytes.len()], bytes);
    }
    fn truncate(&mut self, len: usize) {
        if let Some(tail) = self.buf.get_mut(len..) {
            tail.zeroize();
        }
        self.buf.truncate(len);
    }
}
/// The `Writer` of an owned growing buffer over its `RawWrite` (`Reply`, `Appender`): one body, so both write
/// every record the same way.
macro_rules! owned_writer {
    ($T:ty) => {
        impl Writer for $T {
            fn put_records(&mut self, records: &Reply) -> Result<(), Full> {
                put_records_in(self, records)
            }
            fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
                put_parts(self, tag, parts)
            }
            fn put_pod_nested<T: Pod>(
                &mut self,
                tag: u16,
                prefix: &T,
                fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
            ) -> Result<(), Full> {
                put_prefixed_nested_in(self, tag, prefix.as_bytes(), fill)
            }
            fn put(&mut self, tag: u16, body: &[u8]) -> Result<(), Full> {
                put_parts(self, tag, &[body])
            }
            fn put_u32s(
                &mut self,
                tag: u16,
                fill: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
            ) -> Result<(), Full> {
                put_u32s_in(self, tag, fill)
            }
            fn put_pod<T: Pod>(&mut self, tag: u16, v: &T) -> Result<(), Full> {
                put_parts(self, tag, &[v.as_bytes()])
            }
            fn put_pod_tail<T: Pod>(&mut self, tag: u16, v: &T, tail: &[u8]) -> Result<(), Full> {
                put_parts(self, tag, &[v.as_bytes(), tail])
            }
            fn put_text(&mut self, tag: u16, s: &str) -> Result<(), Full> {
                put_parts(self, tag, &[s.as_bytes()])
            }
            fn put_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
                put_pair_in(self, tag, name, value)
            }
            fn put_fact(&mut self, key: u32, value: u64) -> Result<(), Full> {
                put_fact_in(self, key, value)
            }
            fn put_fact_text(&mut self, key: u32, value: &str) -> Result<(), Full> {
                put_fact_text_in(self, key, value)
            }
            fn put_metric(
                &mut self,
                id: u32,
                op: u32,
                value: f64,
                labels: &[&str],
            ) -> Result<(), Full> {
                put_metric_in(self, id, op, value, labels)
            }
            fn put_nested(
                &mut self,
                tag: u16,
                f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
            ) -> Result<(), Full> {
                put_nested_in(self, tag, f)
            }
        }
    };
}
owned_writer!(Reply);

impl Drop for Reply {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Moves `buf` into a fresh block of capacity `cap`: the bytes copied over byte by byte, the old block wiped
/// whole (`Zeroize` on a Vec wipes its capacity, volatile) before it is freed; never `reserve`, which could move
/// the bytes and leave a copy (I11). The one growth of every owned record buffer.
fn regrow(buf: &mut Vec<u8>, cap: usize) {
    let mut grown = Vec::with_capacity(cap);
    grown.resize(buf.len(), 0);
    crate::secure::copy_bytes(&mut grown, buf);
    let mut old = core::mem::replace(buf, grown);
    old.zeroize();
}

/// Records appended to a caller's own buffer, which may already hold bytes (a key prefix, a credential): the
/// bytes it held stay first, each record follows framed as every `Writer` frames it, and growth wipes the old
/// block as `Reply` does. No cap but the allocation's; [`Appender::into_vec`] hands the buffer back, and a
/// dropped `Appender` wipes it. Core's own record encoders (a store's R0 cells) write with it, so a record core
/// writes is framed by the same code as one a plugin writes.
pub struct Appender {
    buf: Vec<u8>,
}

impl Appender {
    /// Takes `buf` over; its bytes stay first.
    pub fn adopt(buf: Vec<u8>) -> Self {
        Appender { buf }
    }
    /// Room for `additional` more bytes in one growth, so a caller that knows its size grows at most once.
    pub fn reserve(&mut self, additional: usize) -> Result<(), Full> {
        let want = self.buf.len().checked_add(additional).ok_or(Full)?;
        if want > self.buf.capacity() {
            regrow(&mut self.buf, want);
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
            );
        }
        Ok(())
    }
    fn append(&mut self, bytes: &[u8]) {
        assert!(
            self.buf.capacity() - self.buf.len() >= bytes.len(),
            "a record write past the room it made"
        );
        let at = self.buf.len();
        self.buf.resize(at + bytes.len(), 0);
        crate::secure::copy_bytes(&mut self.buf[at..], bytes);
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        crate::secure::copy_bytes(&mut self.buf[at..at + bytes.len()], bytes);
    }
    fn truncate(&mut self, len: usize) {
        if let Some(tail) = self.buf.get_mut(len..) {
            tail.zeroize();
        }
        self.buf.truncate(len);
    }
}
owned_writer!(Appender);

impl Drop for Appender {
    fn drop(&mut self) {
        self.buf.zeroize();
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
