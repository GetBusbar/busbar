// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin lifecycle trait (`Open`), `Describe`, `Endpoints`, `BootLines`, and the `plugin!` macro.

use crate::bridge::{self, Inbox};
use crate::fail::{Fail, failed, refused};
use crate::host::Host;
use crate::need::Destination;
use crate::need::{ChainBytes, need_flag, op};
use crate::records::put_parts_iter;
use crate::records::{
    BOOT_LINE_INFO, BOOT_LINE_STDERR, BootLineRec, EndpointRec, FormatsRec, Full, InstanceRec,
    MaskRec, MetricDecl, Nested, Out, PairRec, Records, Reply, U64Rec, Writer, tag,
};
use crate::slots::{ChainBox, Slots};
use crate::types::{Bytes, Status};
use zerocopy::IntoBytes;

/// Re-exported plugin header, entry symbols, and open flags from `busbar-ffi`.
pub use crate::ffi::header::{
    ENTRIES_MAX, EntryFn, OPEN_DRY_RUN, OPEN_NARRATE, PLUGIN_CANCEL_AT, PLUGIN_CLOSE_AT,
    PLUGIN_DESCRIBE_AT, PLUGIN_DRAIN_AT, PLUGIN_ENTRIES_AT, PLUGIN_FORMER_NAMES_AT,
    PLUGIN_HEALTH_AT, PLUGIN_OPEN_AT, PLUGIN_RESUME_AT, PLUGIN_SIZE_AT, PLUGIN_STAMP_AT,
    PLUGIN_TABLE_AT, Plugin, SYMBOL,
};

/// What the macros name, under one hidden path, so a plugin crate needs no busbar-ffi dependency of its own.
#[doc(hidden)]
pub mod __rt {
    pub use crate::ffi::shim::{self, ChainFut};
    pub use crate::ffi::{
        Args, Call, ChainArgs, ChainRef, Kind, LinkedPlugin, Out, Slots, StampBytes, Table, kind,
        plugin,
    };
    #[cfg(feature = "host")]
    pub use crate::ffi::{host, image};
    pub use zerocopy;
}

/// Lifecycle and discovery trait implemented by every plugin alongside its kind trait.
pub trait Open: Sized + Send + Sync + 'static {
    /// Open and migrate a plugin instance from bound JSON `config`.
    /// Retain `SecretHandle`/`TrustHandle` values rather than resolved secret bytes (or use `SecureVec` if required per call).
    fn open(
        h: &'static Host,
        config: ChainBytes,
    ) -> impl Future<Output = Result<Self, Fail>> + Send;
    /// Optional trailing records emitted after `INSTANCE` in `open` (`CONFIG`, `CORE_CFG*`, or kind `START_FACTS`).
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let _ = w;
        Ok(())
    }
    /// Pure `check`-time equivalent of [`Open::settled`] (requires `FMT_CHECK_SETTLES` in `D_FORMATS`).
    fn check_settled(h: &'static Host, config: &[u8], w: &mut Out<'_>) -> Result<(), Full> {
        let _ = (h, config, w);
        Ok(())
    }
    /// Pure config validation (`OPEN_DRY_RUN`, no I/O); declare every endpoint this config will `OPEN` or `FETCH`.
    fn check(h: &'static Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail>;
    /// Pure pre-open boot narration (`OPEN_DRY_RUN | OPEN_NARRATE`; requires `FMT_NARRATES` in `D_FORMATS`).
    fn narrate(
        h: &Host,
        config: &[u8],
        lanes: Lanes<'_>,
        lines: &mut BootLines<'_>,
    ) -> Result<(), Full> {
        let _ = (h, config, lanes, lines);
        Ok(())
    }
    /// Declare methods, facts, schema, and kind-specific describe items (defaults to the kind's `REQUIRED` methods).
    fn describe(d: &mut Describe<'_>) {
        let _ = d;
    }
    /// Synchronous health report from existing instance state (no I/O or Needs; reason capped at `HEALTH_REASON_MAX`).
    fn health(&self, h: &Host) -> Health {
        let _ = h;
        Health::Ok
    }
    /// Begin draining background work before `close` within `deadline_ms` (sync, idempotent, no Needs).
    fn drain(&self, h: &Host, deadline_ms: u64) {
        let _ = (h, deadline_ms);
    }
}

/// Instance health returned by [`Open::health`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Ok,
    Degraded(&'static str),
    Down(&'static str),
}

/// Lane metadata passed to [`Open::narrate`] (`base_url` has userinfo stripped).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Lane<'a> {
    pub name: &'a str,
    pub base_url: &'a str,
}

// Redact base_url in Debug output even with userinfo stripped.
impl core::fmt::Debug for Lane<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Lane")
            .field("name", &self.name)
            .field("base_url", &"<redacted>")
            .finish()
    }
}

/// Borrowed iterator view over lane `PAIR` records passed to [`Open::narrate`].
#[derive(Clone, Copy)]
pub struct Lanes<'a> {
    recs: &'a [u8],
}
impl<'a> Lanes<'a> {
    pub fn iter(&self) -> impl Iterator<Item = Lane<'a>> + 'a {
        Records::new(self.recs).filter_map(|rec| lane_of(&rec.ok()?))
    }
}

fn lane_of<'a>(rec: &crate::records::Rec<'a>) -> Option<Lane<'a>> {
    if rec.tag != tag::PAIR {
        return None;
    }
    let (head, tail) = rec.pod_tail::<PairRec>().ok()?;
    let name_len = usize::try_from(head.name_len).ok()?;
    let (name, url) = (tail.get(..name_len)?, tail.get(name_len..)?);
    Some(Lane {
        name: core::str::from_utf8(name).ok()?,
        base_url: core::str::from_utf8(url).ok()?,
    })
}

/// Writer for `BOOT_LINE` records emitted by [`Open::narrate`].
pub struct BootLines<'a> {
    out: Out<'a>,
}
impl BootLines<'_> {
    pub fn stderr(&mut self, line: &str) -> Result<(), Full> {
        self.line(BOOT_LINE_STDERR, line)
    }
    pub fn info(&mut self, line: &str) -> Result<(), Full> {
        self.line(BOOT_LINE_INFO, line)
    }
    fn line(&mut self, kind: u32, line: &str) -> Result<(), Full> {
        let head = BootLineRec { kind, _r: 0 };
        self.out
            .put_parts(tag::BOOT_LINE, &[head.as_bytes(), line.as_bytes()])
    }
}

/// Maximum `ENDPOINT` records allowed per `check`.
pub const ENDPOINTS_MAX: usize = 16;
/// Maximum byte length of an `ENDPOINT` destination (`host:port`, `unix:/abs`, or URL).
pub const ENDPOINT_DEST_MAX: usize = 2_048;

/// Writer for `ENDPOINT` declarations emitted during [`Open::check`].
pub struct Endpoints<'a> {
    out: Out<'a>,
    count: usize,
    bad: Option<&'static str>,
}
impl Endpoints<'_> {
    /// One endpoint this config will OPEN: dest and TLS mode exactly as the OPEN states them.
    pub fn open(&mut self, dest: &str, tls: u32, egress: u32) -> &mut Self {
        match flags_of(tls, egress) {
            Some(flags) => self.put_destination(op::OPEN, flags, Destination::One(dest)),
            None => self.refuse("an endpoint states a TLS mode or an egress class out of range"),
        }
    }
    /// One OPEN endpoint from borrowed destination segments, under the same check-time limits.
    pub fn open_parts(&mut self, dest: &[&str], tls: u32, egress: u32) -> &mut Self {
        match flags_of(tls, egress) {
            Some(flags) => self.put_destination(op::OPEN, flags, Destination::Parts(dest)),
            None => self.refuse("an endpoint states a TLS mode or an egress class out of range"),
        }
    }
    /// One URL this config will FETCH (`https://` = TLS, `http://` = none).
    pub fn fetch(&mut self, url: &str, egress: u32) -> &mut Self {
        let tls = if scheme_is(url, "https://") {
            need_flag::TLS_REQUIRED
        } else if scheme_is(url, "http://") {
            need_flag::TLS_NONE
        } else {
            return self.refuse("a FETCH endpoint is not an http:// or https:// URL");
        };
        match flags_of(tls, egress) {
            Some(flags) => self.put(op::FETCH, flags, url),
            None => self.refuse("an endpoint states an egress class out of range"),
        }
    }
    fn put(&mut self, op: u32, flags: u32, dest: &str) -> &mut Self {
        self.put_destination(op, flags, Destination::One(dest))
    }
    fn put_destination(&mut self, op: u32, flags: u32, dest: Destination<'_>) -> &mut Self {
        if self.bad.is_some() {
            return self;
        }
        if self.count == ENDPOINTS_MAX {
            return self.refuse("check stated more than 16 endpoints");
        }
        if !dest
            .checked_len()
            .is_some_and(|len| len <= ENDPOINT_DEST_MAX)
        {
            return self.refuse("an endpoint is over 2,048 bytes");
        }
        let rec = EndpointRec { op, flags };
        if put_parts_iter(
            &mut self.out,
            tag::ENDPOINT,
            std::iter::once(rec.as_bytes()).chain(dest.parts()),
        )
        .is_err()
        {
            return self.refuse("the endpoints do not fit the answer");
        }
        self.count += 1;
        self
    }
    fn refuse(&mut self, why: &'static str) -> &mut Self {
        if self.bad.is_none() {
            self.bad = Some(why);
        }
        self
    }
}

/// NeedRec.flags as OPEN/FETCH state them: the TLS mode in bits 0..=3, the egress class in bits 16..=19.
fn flags_of(tls: u32, egress: u32) -> Option<u32> {
    let class = egress.checked_shl(need_flag::EGRESS_SHIFT)?;
    (tls & !need_flag::TLS_MASK == 0
        && class & !need_flag::EGRESS_MASK == 0
        && class >> need_flag::EGRESS_SHIFT == egress)
        .then_some(tls | class)
}

fn scheme_is(url: &str, scheme: &str) -> bool {
    url.get(..scheme.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
}

pub struct Describe<'a> {
    out: Out<'a>,
    /// The kind's REQUIRED mask: the D_METHODS a plugin that never calls `methods` declares.
    required: u64,
    methods: bool,
    /// A write did not fit: nothing more is written and the shim answers FAILED F_LIMIT.
    full: bool,
}
impl Describe<'_> {
    /// Method bitmask from the kind's `M_*` constants (replaces the default `REQUIRED` mask).
    pub fn methods(&mut self, mask: u64) -> &mut Self {
        self.methods = true;
        self.write(|w| w.put_pod(tag::D_METHODS, &MaskRec { mask }))
    }
    /// Kind fact bitmask (`FB_*` / `F_*`).
    pub fn facts(&mut self, mask: u64) -> &mut Self {
        self.write(|w| w.put_pod(tag::D_FACTS, &MaskRec { mask }))
    }
    /// Config JSON Schema for operator UIs; runtime validation is performed by `check` and `open`.
    pub fn schema(&mut self, json_schema: &'static str) -> &mut Self {
        self.write(|w| w.put_text(tag::D_SCHEMA, json_schema))
    }
    /// Per-call output cap in bytes (clamped to core's ceiling).
    pub fn max_out(&mut self, bytes: u64) -> &mut Self {
        self.write(|w| w.put_pod(tag::D_MAX_OUT, &U64Rec { value: bytes }))
    }
    /// Watchdog wall-clock ceiling in microseconds for `method` (or `CEIL_OPEN`), clamped by core.
    pub fn ceiling_us(&mut self, method: u64, micros: u64) -> &mut Self {
        let rec = crate::records::CeilingRec { method, micros };
        self.write(|w| w.put_pod(tag::D_CEILING, &rec))
    }
    /// Config pointer holding a secret reference (`D_SECRET_PATH`).
    pub fn secret_path(&mut self, pointer: &'static str) -> &mut Self {
        self.write(|w| w.put_text(tag::D_SECRET_PATH, pointer))
    }
    /// Config pointer holding an operator PEM CA (`D_TRUST_PATH`).
    pub fn trust_path(&mut self, pointer: &'static str) -> &mut Self {
        self.write(|w| w.put_text(tag::D_TRUST_PATH, pointer))
    }
    /// Config pointer whose plain string value may be supplied as a secret reference (`D_REF_PATH`).
    pub fn ref_path(&mut self, pointer: &'static str) -> &mut Self {
        self.write(|w| w.put_text(tag::D_REF_PATH, pointer))
    }
    /// Config pointer holding an operator-written host/URL and its `endpoint_purpose` (`D_ENDPOINT_PATH`, max 16).
    pub fn endpoint_path(&mut self, purpose: u32, pointer: &'static str) -> &mut Self {
        let rec = crate::records::EndpointPathRec { purpose, _r: 0 };
        self.write(|w| w.put_pod_tail(tag::D_ENDPOINT_PATH, &rec, pointer.as_bytes()))
    }
    /// Declare a plugin-emitted metric (`D_METRIC`, `kind` = `metric::MX_*`).
    pub fn metric(
        &mut self,
        id: u32,
        kind: u32,
        name: &'static str,
        help: &'static str,
        label_keys: &[&'static str],
    ) -> &mut Self {
        let mut tail = Reply::new();
        let built = tail
            .put_text(tag::TEXT, name)
            .and_then(|()| tail.put_text(tag::TEXT, help))
            .and_then(|()| {
                label_keys
                    .iter()
                    .try_for_each(|key| tail.put_text(tag::TEXT, key))
            });
        let decl = MetricDecl { id, kind };
        self.write(|w| built.and_then(|()| w.put_pod_tail(tag::D_METRIC, &decl, tail.as_bytes())))
    }
    /// Declare a ledger class emitted in `LEDGER` rows (`D_LEDGER`).
    pub fn ledger(&mut self, thing: &str) -> &mut Self {
        self.write(|w| w.put_text(tag::D_LEDGER, thing))
    }
    /// Declare a composite ledger sum name over `things` (`D_LEDGER_SUM`).
    pub fn ledger_sum(&mut self, name: &str, things: &[&str]) -> &mut Self {
        let body = crate::unit_sum::body(name, things);
        self.write(|w| body.ok_or(Full).and_then(|b| w.put(tag::D_LEDGER_SUM, &b)))
    }
    /// Declare strictly ascending diagnostic error numbers (`1..=9999`, max 256) emitted via `D_ERRORS`.
    pub fn errors(&mut self, numbers: &'static [u16]) -> &mut Self {
        let body: Vec<u8> = numbers.iter().flat_map(|n| n.to_le_bytes()).collect();
        self.write(|w| w.put(tag::D_ERRORS, &body))
    }
    /// Declare supported settings/data format versions and capability flags (`D_FORMATS`).
    pub fn formats(&mut self, formats: FormatsRec) -> &mut Self {
        self.write(|w| w.put_pod(tag::D_FORMATS, &formats))
    }
    /// Write a kind-specific describe item (`0x0180..=0x01FF` or `0x4000..=0x4FFF`).
    pub fn item(&mut self, tag: u16, body: &[u8]) -> &mut Self {
        self.write(|w| w.put(tag, body))
    }
    /// Write a kind-specific describe item from borrowed body segments.
    pub fn item_parts(&mut self, tag: u16, parts: &[&[u8]]) -> &mut Self {
        self.write(|w| w.put_parts(tag, parts))
    }
    /// Write a POD-prefixed nested describe item, rolling back on `Full`.
    pub fn item_pod_nested<T: crate::records::Pod>(
        &mut self,
        tag: u16,
        prefix: &T,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> &mut Self {
        self.write(|w| w.put_pod_nested(tag, prefix, fill))
    }
    pub fn item_text(&mut self, tag: u16, text: &str) -> &mut Self {
        self.write(|w| w.put_text(tag, text))
    }
    /// Write a nested-records describe item.
    pub fn item_nested(
        &mut self,
        tag: u16,
        f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> &mut Self {
        self.write(|w| w.put_nested(tag, f))
    }
    /// Fails the whole describe: an item that cannot be stated must not go missing.
    pub(crate) fn refuse(&mut self) -> &mut Self {
        self.write(|_| Err(Full))
    }
    fn write(&mut self, f: impl FnOnce(&mut Out<'_>) -> Result<(), Full>) -> &mut Self {
        if !self.full && f(&mut self.out).is_err() {
            self.full = true;
        }
        self
    }
}

#[doc(hidden)]
pub enum Done<P> {
    Reply(Reply),
    Opened(P),
}

#[doc(hidden)]
pub type Outcome<P> = Result<Done<P>, Fail>;

#[doc(hidden)]
pub type Slab<P> = Slots<ChainBox<Outcome<P>, Inbox>>;

#[doc(hidden)]
pub trait Glue: Open {
    fn global() -> &'static Slab<Self>;
    fn instance(self, out: &mut crate::ffi::Out<'_>) -> Result<(), Full>;
}

impl<P: Glue> bridge::Answer for Done<P> {
    fn answer(self, out: &mut crate::ffi::Out<'_>) -> Result<(), Full> {
        match self {
            Done::Reply(reply) => <Reply as bridge::Answer>::answer(reply, out),
            Done::Opened(plugin) => plugin.instance(out),
        }
    }
}

#[doc(hidden)]
pub fn sync(
    out: &mut crate::ffi::Out<'_>,
    call: impl FnOnce(&mut Out<'_>) -> Result<(), Fail>,
) -> Status {
    let done = call(&mut Out::from(out.reborrow()));
    bridge::answer_sync(out, done)
}

// Reserve 16 bytes at offset 0 for the session TOKEN written once the session enters the slot table.
#[doc(hidden)]
pub fn opener<S>(
    out: &mut crate::ffi::Out<'_>,
    call: impl FnOnce(&mut Out<'_>) -> Result<S, Fail>,
) -> Result<S, Status> {
    let opened = match bridge::reserve_token(out) {
        Ok(()) => call(&mut Out::from(out.reborrow())),
        Err(full) => Err(Fail::from(full)),
    };
    opened.map_err(|fail| bridge::answer_sync(out, Err(fail)))
}

#[doc(hidden)]
pub fn chain<'i, P: 'static>(
    method: impl Future<Output = Result<Reply, Fail>> + Send + 'i,
) -> (crate::ffi::shim::ChainFut<'i, Outcome<P>>, Inbox) {
    (
        Box::pin(async move { method.await.map(Done::Reply) }),
        Inbox::new(),
    )
}

#[doc(hidden)]
pub fn describe<T: Open>(required: u64, out: &mut crate::ffi::Out<'_>) -> Status {
    describe_inner(required, out, T::describe)
}

fn describe_inner(
    required: u64,
    out: &mut crate::ffi::Out<'_>,
    fill: fn(&mut Describe<'_>),
) -> Status {
    let full = {
        let mut d = Describe {
            out: Out::from(out.reborrow()),
            required,
            methods: false,
            full: false,
        };
        fill(&mut d);
        if !d.methods {
            let required = d.required;
            d.methods(required);
        }
        d.full
    };
    if full {
        bridge::answer_sync(out, Err(Fail::failed(failed::F_LIMIT)))
    } else {
        Status::OK
    }
}

#[doc(hidden)]
pub fn open<T: Open>(
    h: &'static Host,
    config: Bytes<'_>,
    chained: ChainBytes,
    flags: u32,
    out: &mut crate::ffi::Out<'_>,
) -> crate::ffi::shim::Opening<Outcome<T>, Inbox> {
    use crate::ffi::shim::Opening;
    if flags & OPEN_DRY_RUN != 0 {
        if flags & OPEN_NARRATE != 0 {
            return Opening::Done(narrate::<T>(h, config.get(), out));
        }
        return Opening::Done(check::<T>(h, config.get(), out));
    }
    Opening::Chain(
        Box::pin(async move { T::open(h, chained).await.map(Done::Opened) }),
        Inbox::new(),
    )
}

fn check<T: Open>(h: &'static Host, config: &[u8], out: &mut crate::ffi::Out<'_>) -> Status {
    check_inner(h, config, out, T::check, T::check_settled)
}

fn check_inner(
    h: &'static Host,
    config: &[u8],
    out: &mut crate::ffi::Out<'_>,
    check_fn: fn(&'static Host, &[u8], &mut Endpoints<'_>) -> Result<(), Fail>,
    settled_fn: fn(&'static Host, &[u8], &mut Out<'_>) -> Result<(), Full>,
) -> Status {
    let (checked, bad) = {
        let mut ends = Endpoints {
            out: Out::from(out.reborrow()),
            count: 0,
            bad: None,
        };
        let checked = crate::fail::in_check(|| check_fn(h, config, &mut ends));
        if checked.is_ok() && ends.bad.is_none() && settled_fn(h, config, &mut ends.out).is_err() {
            ends.bad = Some("check's settled records do not fit the answer");
        }
        (checked, ends.bad)
    };
    let answer = match (checked, bad) {
        (Err(fail), _) => Err(fail),
        (Ok(()), Some(why)) => Err(Fail::refused_because(refused::R_INVALID, why)),
        (Ok(()), None) => Ok(()),
    };
    bridge::answer_sync(out, answer)
}

fn narrate<T: Open>(h: &Host, request: &[u8], out: &mut crate::ffi::Out<'_>) -> Status {
    narrate_inner(h, request, out, T::narrate)
}

fn narrate_inner(
    h: &Host,
    request: &[u8],
    out: &mut crate::ffi::Out<'_>,
    narrate_fn: fn(&Host, &[u8], Lanes<'_>, &mut BootLines<'_>) -> Result<(), Full>,
) -> Status {
    let mut recs = Records::new(request);
    let config = match recs.next() {
        Some(Ok(rec)) if rec.tag == tag::CONFIG => rec.body,
        _ => {
            let why = "a narrate request starts with its CONFIG record";
            return bridge::answer_sync(out, Err(Fail::refused_because(refused::R_INVALID, why)));
        }
    };
    let lanes = &request[request.len() - recs.rest().len()..];
    if Records::new(lanes).any(|rec| rec.ok().as_ref().and_then(lane_of).is_none()) {
        let why = "a narrate lane is one PAIR of UTF-8 name and base URL";
        return bridge::answer_sync(out, Err(Fail::refused_because(refused::R_INVALID, why)));
    }
    let written = {
        let mut lines = BootLines {
            out: Out::from(out.reborrow()),
        };
        crate::fail::in_check(|| narrate_fn(h, config, Lanes { recs: lanes }, &mut lines))
    };
    bridge::answer_sync(out, written.map_err(Fail::from))
}

#[doc(hidden)]
pub fn health<T: Open>(p: &T, h: &Host, out: &mut crate::ffi::Out<'_>) -> Status {
    write_health(p.health(h), out)
}

fn write_health(health: Health, out: &mut crate::ffi::Out<'_>) -> Status {
    use crate::records::{HEALTH_DEGRADED, HEALTH_DOWN, HEALTH_OK, HEALTH_REASON_MAX, HealthRec};
    let (state, reason) = match health {
        Health::Ok => (HEALTH_OK, ""),
        Health::Degraded(why) => (HEALTH_DEGRADED, why),
        Health::Down(why) => (HEALTH_DOWN, why),
    };
    let mut cut = reason.len().min(HEALTH_REASON_MAX);
    while !reason.is_char_boundary(cut) {
        cut -= 1;
    }
    let rec = HealthRec { state, _r: 0 };
    if Out::from(out.reborrow())
        .put_pod_tail(tag::HEALTH, &rec, &reason.as_bytes()[..cut])
        .is_ok()
    {
        Status::OK
    } else {
        bridge::answer_sync(out, Err(Fail::failed(failed::F_LIMIT)))
    }
}

#[doc(hidden)]
pub fn drain<T: Open>(
    p: &T,
    h: &Host,
    args: crate::ffi::Args<'_>,
    _out: &mut crate::ffi::Out<'_>,
) -> Status {
    match decode_drain_ms(args) {
        Some(deadline_ms) => {
            p.drain(h, deadline_ms);
            Status::OK
        }
        None => Status::FAULT,
    }
}

fn decode_drain_ms(args: crate::ffi::Args<'_>) -> Option<u64> {
    Some(u64::from_le_bytes(args.head().get(..8)?.try_into().ok()?))
}

const BODY_AT: usize = size_of::<crate::records::RecHead>();

// Write INSTANCE placeholder then `Open::settled`; patch the boxed address only if both fit so `Full` drops cleanly.
#[doc(hidden)]
pub fn instance<I>(plugin: I::Plugin, out: &mut crate::ffi::Out<'_>) -> Result<(), Full>
where
    I: crate::ffi::shim::Image,
    I::Plugin: Open,
{
    let inst = Box::new(crate::ffi::shim::InstOf::<I>::new(plugin));
    let at = out.written() + BODY_AT;
    {
        let mut w = Out::from(out.reborrow());
        w.put_pod(tag::INSTANCE, &InstanceRec { inst: 0 })?;
        inst.plugin().settled(&mut w)?;
    }
    let address = inst.into_instance();
    let patched = out.patch(at, &address.to_le_bytes());
    debug_assert!(patched, "INSTANCE's body was written above");
    Ok(())
}

/// Emit a plugin's stamp, kind vtable, `Glue` impl, and `pub static PLUGIN` header.
///
/// Optional arms in fixed order: `engine_min`, `engine_max`, `out_of_process`, `former_names`, `name`.
#[macro_export]
macro_rules! plugin {
    (Store, $T:ty $(, $($arm:tt)*)?) => { $crate::plugin! { @kind [$crate::store] $T $(, $($arm)*)? } };
    (Secret, $T:ty $(, $($arm:tt)*)?) => { $crate::plugin! { @kind [$crate::secret] $T $(, $($arm)*)? } };
    (Auth, $T:ty $(, $($arm:tt)*)?) => { $crate::plugin! { @kind [$crate::auth] $T $(, $($arm)*)? } };
    (Hook, $T:ty $(, $($arm:tt)*)?) => { $crate::plugin! { @kind [$crate::hook] $T $(, $($arm)*)? } };
    (Export, $T:ty $(, $($arm:tt)*)?) => { $crate::plugin! { @kind [$crate::export] $T $(, $($arm)*)? } };
    (Plane, $T:ty $(, $($arm:tt)*)?) => { $crate::plugin! { @kind [$crate::plane] $T $(, $($arm)*)? } };
    (Transport, $T:ty $(, $($arm:tt)*)?) => { $crate::plugin! { @kind [$crate::transport] $T $(, $($arm)*)? } };
    (@kind [$($k:tt)*] $T:ty $(, $($arm:tt)*)?) => {
        $crate::plugin! { @arms [$($k)*] [$T] [] [] [] [] [] $(, $($arm)*)? }
    };
    // The optional arms, in the frozen order; each fills its slot once.
    (@arms $k:tt $T:tt [] $emax:tt $oop:tt $former:tt $name:tt , engine_min: $v:literal $($rest:tt)*) => {
        $crate::plugin! { @arms $k $T [$v] $emax $oop $former $name $($rest)* }
    };
    (@arms $k:tt $T:tt $emin:tt [] $oop:tt $former:tt $name:tt , engine_max: $v:literal $($rest:tt)*) => {
        $crate::plugin! { @arms $k $T $emin [$v] $oop $former $name $($rest)* }
    };
    (@arms $k:tt $T:tt $emin:tt $emax:tt [] $former:tt $name:tt , out_of_process $($rest:tt)*) => {
        $crate::plugin! { @arms $k $T $emin $emax [out_of_process] $former $name $($rest)* }
    };
    (@arms $k:tt $T:tt $emin:tt $emax:tt $oop:tt [] $name:tt , former_names: $v:literal $($rest:tt)*) => {
        $crate::plugin! { @arms $k $T $emin $emax $oop [$v] $name $($rest)* }
    };
    (@arms $k:tt $T:tt $emin:tt $emax:tt $oop:tt $former:tt [] , name: $v:literal $($rest:tt)*) => {
        $crate::plugin! { @arms $k $T $emin $emax $oop $former [$v] $($rest)* }
    };
    (@arms [$($k:tt)*] [$T:ty] [$($emin:literal)?] [$($emax:literal)?] [$($oop:ident)?] [$($former:literal)?] [$($name:literal)?] $(,)?) => {
        impl $crate::plugin::Glue for $T {
            fn global() -> &'static $crate::plugin::Slab<Self> {
                static GLOBAL: $crate::plugin::Slab<$T> = $crate::plugin::__rt::Slots::new();
                &GLOBAL
            }
            fn instance(
                self,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> ::core::result::Result<(), $crate::records::Full> {
                $crate::plugin::instance::<$($k)*::Shim<$T>>(self, out)
            }
        }

        /// Static plugin descriptor registered by linked builds and returned by `export!`.
        pub static PLUGIN: $crate::plugin::__rt::LinkedPlugin = {
            static STAMP: $crate::plugin::__rt::StampBytes = $crate::stamp::emit(&$crate::stamp::Spec {
                kind: $($k)*::KIND,
                kind_abi: $($k)*::ABI,
                kind_minor: $($k)*::MINOR,
                layout: $($k)*::FP,
                out_of_process: $crate::plugin!(@if [$($oop)?] true false),
                engine_min: $crate::plugin!(@option [$($emin)?]),
                engine_max: $crate::plugin!(@option [$($emax)?]),
                name: $crate::stamp::pick_name(
                    $crate::plugin!(@option [$($name)?]),
                    ::core::option_env!("BUSBAR_PLUGIN_NAME"),
                    ::core::env!("CARGO_PKG_NAME"),
                ),
                version: $crate::stamp::pick_version(
                    ::core::env!("CARGO_PKG_VERSION"),
                    ::core::option_env!("BUSBAR_RELEASE_VERSION"),
                ),
                build_id: ::core::option_env!("BUSBAR_BUILD_ID"),
                crypto: $crate::plugin!(@if [$($oop)?] { ::core::env!("BUSBAR_PLUGIN_CRYPTO") } { "host" }),
            });
            static TABLE: $crate::plugin::__rt::Table<$($k)*::Shim<$T>, { $($k)*::ENTRIES }> =
                $($k)*::table::<$T>();
            $crate::plugin::__rt::plugin::<$($k)*::Shim<$T>, $($k)*::Marker, { $($k)*::ENTRIES }>(
                &TABLE,
                &STAMP,
                $crate::stamp::former_names($crate::plugin!(@option [$($former)?])),
            )
        };
    };
    (@option []) => { ::core::option::Option::None };
    (@option [$v:literal]) => { ::core::option::Option::Some($v) };
    (@if [] $yes:tt $no:tt) => { $no };
    (@if [$flag:ident] $yes:tt $no:tt) => { $yes };
}

#[cfg(all(test, feature = "host"))]
#[path = "plugin_parts_tests.rs"]
mod parts_tests;

#[cfg(all(test, feature = "host"))]
#[path = "plugin_narrate_tests.rs"]
mod narrate_tests;
