// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WIRE GOLDEN RECORDER: drives a linked image through its real entries (busbar-ffi's safe host API, the same
//! crossings core makes) and records every answer byte for byte, one line per crossing: `<label> <status> <hex>`.
//! Equal transcripts are identical wire bytes: a port records before and compares after, and a typed source is held
//! to its hand-written twin. NEEDs are answered by the caller (`need_res` builds one answer); each step is recorded,
//! an open that asks NEEDs (a credential proof, a dial) as `open.N` and `check.N`.
use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{
    ChainBufs, Instance, OpenAnswer, OutLease, Resumed, Session, Started,
};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::{Kind, LinkedPlugin};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::secret as wire;
use busbar_plugin_sdk::transport as tp;
use busbar_plugin_sdk::types::{Bytes, Call, Slice, Status};

/// Answers every crypto call "unsupported": a transcript never depends on keys or randomness.
struct NoCrypto;

impl HostCrypto for NoCrypto {
    fn crypto(_: &Req<'_>) -> CryptoOut {
        CryptoOut::written(0, |_| Err(1))
    }
    fn random(_: &mut [u8]) -> Result<(), u32> {
        Err(1)
    }
    fn hmac_sha256_parts(_: &[u8], _: &[&[u8]]) -> Result<[u8; 32], u32> {
        Err(1)
    }
    fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(1)
    }
}

static HOST: Host = host::<NoCrypto>();

/// The answer block every crossing writes into (16 MiB, the reply cap).
const MAX_OUT: usize = 16 << 20;

/// The INSTANCE record (an open's answer): its 8-byte body is the opened instance's address in this process, which
/// the shim patches in after the plugin wrote its answer. Two images never share it, so a transcript records it as
/// zeros; every byte the plugin itself wrote is kept.
const INSTANCE_TAG: u16 = 0x0009;

/// `bytes` with every INSTANCE record's 8-byte body zeroed (records: tag u16, reserved u16, length u32, the body padded
/// to 8). A malformed tail is kept as it is.
fn transcript_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let mut at = 0usize;
    while let Some(head) = out.get(at..at + 8) {
        let tag = u16::from_ne_bytes([head[0], head[1]]);
        let len = u32::from_ne_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let body = at + 8;
        if tag == INSTANCE_TAG && len == 8 {
            if let Some(b) = out.get_mut(body..body + 8) {
                b.fill(0);
            }
        }
        let Some(next) = len.checked_add(7).map(|l| body + (l & !7)) else {
            break;
        };
        if next > out.len() {
            break;
        }
        at = next;
    }
    out
}

/// The slot and entry every recorded crossing runs as, inside the SDK entry guard.
const GOLDEN_SLOT: u32 = 0x00D1_0601;
const GOLDEN_ENTRY: u8 = 1;

/// One crossing, recorded as a line (an INSTANCE address as zeros, [`transcript_bytes`]). Returns its answer bytes.
/// It runs inside the SDK entry guard (`entry::guard_fixed`), as core runs every entry: host `crypto` and `random`
/// answer only there (outside an entry they answer RNG), log lines are attributed, and the outermost exit wipes the
/// thread's crypto arena.
fn cross(log: &mut String, label: &str, f: impl FnOnce(&mut OutLease) -> Status) -> Vec<u8> {
    let mut out = vec![0; MAX_OUT];
    let (status, bytes) = entry::guard_fixed(GOLDEN_SLOT, GOLDEN_ENTRY, &mut out, |lease| {
        let status = f(lease);
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("the entry guard runs the crossing");
    let _ = write!(log, "{label} {} ", status.0);
    for b in transcript_bytes(&bytes) {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}

/// A secret image's transcript: describe; check, then open, with `settings`; resolve each of `refs` (a reference's
/// settings JSON, sent as core sends it: one CONFIG record), answering each NEED step with `answer(need records)`.
pub fn secret(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    refs: &[&[u8]],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", |lease| image.describe(&HOST, lease));
    let open = |label: &str, flags, log: &mut String, answer: &mut dyn FnMut(&[u8]) -> Vec<u8>| {
        let (mut inst, mut chain) = (None, None);
        let mut need = cross(log, label, |lease| {
            match image.open::<wire::Marker>(&HOST, settings.to_vec(), flags, lease) {
                OpenAnswer::Done(status, opened) => {
                    inst = opened;
                    status
                }
                OpenAnswer::Chain(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for step in 1..=16 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(log, &format!("{label}.{step}"), |lease| {
                match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, opened) => {
                        done = true;
                        inst = opened;
                        status
                    }
                }
            });
            if done {
                chain = None;
            }
        }
        inst
    };
    open("check", OPEN_DRY_RUN, &mut log, &mut answer);
    let inst = open("open", 0, &mut log, &mut answer);
    let Some(inst) = inst else { return log };
    for (n, reference) in refs.iter().enumerate() {
        let mut request = Reply::new();
        request
            .put(tag::CONFIG, reference)
            .expect("a reference record");
        let mut bufs = ChainBufs::new();
        let at = bufs.push(request.as_bytes().to_vec());
        let mut chain = None;
        let mut need = cross(&mut log, &format!("resolve.{n}"), |lease| {
            let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
                wire::pack::resolve(0, b.get(at), |c| f(c))
            };
            match inst.start(wire::slot::resolve, bufs, pack, lease) {
                Started::Done(status) => status,
                Started::Need(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for step in 1..=16 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(&mut log, &format!("resolve.{n}.{step}"), |lease| {
                match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, _) => {
                        done = true;
                        status
                    }
                }
            });
            if done {
                chain = None;
            }
        }
    }
    log
}

/// One NEED_RES record as core's need router writes it: `op`, `status`, `a`, data0, then data1's header pairs (a
/// non-OK answer carries only its status). Every field native-endian, the record padded to 8.
pub fn need_res(op: u32, status: u32, a: u64, data0: &[u8], pairs1: &[(&str, &[u8])]) -> Vec<u8> {
    let ok = status == 0;
    let mut data1 = Vec::new();
    for (name, value) in pairs1.iter().filter(|_| ok) {
        let body = 8 + name.len() + value.len();
        data1.extend_from_slice(&tag::PAIR.to_ne_bytes());
        data1.extend_from_slice(&[0, 0]);
        data1.extend_from_slice(&(body as u32).to_ne_bytes());
        data1.extend_from_slice(&(name.len() as u32).to_ne_bytes());
        data1.extend_from_slice(&[0; 4]);
        data1.extend_from_slice(name.as_bytes());
        data1.extend_from_slice(value);
        data1.resize(data1.len().next_multiple_of(8), 0);
    }
    let (a, data0) = if ok { (a, data0) } else { (0, &[][..]) };
    let mut out = Vec::new();
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&((40 + data0.len() + data1.len()) as u32).to_ne_bytes());
    for word in [op, status] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for word in [a, 0] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for len in [data0.len(), data1.len()] {
        out.extend_from_slice(&(len as u32).to_ne_bytes());
    }
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(data0);
    out.extend_from_slice(&data1);
    out.resize(out.len().next_multiple_of(8), 0);
    out
}

/// Describe, then check and open with `settings` (each open NEED step answered with `answer(need records)`), every
/// crossing recorded: the opened instance of kind `K`, if any.
fn admit<K: Kind>(
    log: &mut String,
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    answer: &mut impl FnMut(&[u8]) -> Vec<u8>,
) -> Option<Instance<K>> {
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(log, "describe", |lease| image.describe(&HOST, lease));
    let mut open = |label: &str, flags, log: &mut String| {
        let (mut inst, mut chain) = (None, None);
        let mut need = cross(log, label, |lease| {
            match image.open::<K>(&HOST, settings.to_vec(), flags, lease) {
                OpenAnswer::Done(status, opened) => {
                    inst = opened;
                    status
                }
                OpenAnswer::Chain(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for step in 1..=16 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(log, &format!("{label}.{step}"), |lease| {
                match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, opened) => {
                        done = true;
                        inst = opened;
                        status
                    }
                }
            });
            if done {
                chain = None;
            }
        }
        inst
    };
    open("check", OPEN_DRY_RUN, log);
    open("open", 0, log)
}

/// One async call over `bufs` and each NEED step after it (at most 16), every crossing recorded.
fn chain<K: Kind>(
    log: &mut String,
    label: &str,
    inst: &Instance<K>,
    slot: usize,
    bufs: ChainBufs,
    pack: impl FnOnce(&ChainBufs, &mut dyn FnMut(&Call<'_>) -> Status) -> Status,
    answer: &mut impl FnMut(&[u8]) -> Vec<u8>,
) {
    let mut chain = None;
    let mut need = cross(log, label, |lease| {
        match inst.start(slot, bufs, pack, lease) {
            Started::Done(status) => status,
            Started::Need(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for step in 1..=16 {
        let Some(c) = chain.as_mut() else { break };
        let results = answer(&need);
        let mut done = false;
        need = cross(log, &format!("{label}.{step}"), |lease| {
            match c.resume(results, lease) {
                Resumed::Need => Status::NEED,
                Resumed::Done(status, _) => {
                    done = true;
                    status
                }
            }
        });
        if done {
            chain = None;
        }
    }
}

/// A hook image's transcript: describe; check, then open, with `settings`; then each `(point, view)` of `calls`
/// through `on` and through `on_io` (whichever the image serves, the other answers its refusal), answering each NEED
/// step of `on_io` with `answer(need records)`.
pub fn hook(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    calls: &[(u32, &[u8])],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    use busbar_plugin_sdk::hook as kind;
    let mut log = String::new();
    let Some(inst) = admit::<kind::Marker>(&mut log, plugin, settings, &mut answer) else {
        return log;
    };
    for (n, &(point, view)) in calls.iter().enumerate() {
        cross(&mut log, &format!("on.{n}"), |lease| {
            kind::pack::on(0, point, Bytes::new(view), |c| {
                inst.call(kind::slot::on, c, lease)
            })
        });
        let mut bufs = ChainBufs::new();
        let at = bufs.push(view.to_vec());
        let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
            kind::pack::on_io(0, point, b.get(at), |c| f(c))
        };
        chain(
            &mut log,
            &format!("on_io.{n}"),
            &inst,
            kind::slot::on_io,
            bufs,
            pack,
            &mut answer,
        );
    }
    log
}

/// One deliver core makes: stream, delivery id, attempt, and the batch's lines (sent as one TEXT record each, the
/// line count stated as core states it).
pub struct Deliver<'a> {
    pub stream: u32,
    pub delivery: u64,
    pub attempt: u32,
    pub lines: &'a [&'a [u8]],
}

/// An export image's transcript: describe; check, then open, with `settings`; each of `delivers` (and its NEED steps,
/// answered with `answer(need records)`); each `(scope, snapshot records)` of `renders`; each delivery id of
/// `confirms`.
pub fn export(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    delivers: &[Deliver<'_>],
    renders: &[(u32, &[u8])],
    confirms: &[u64],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    use busbar_plugin_sdk::export as kind;
    let mut log = String::new();
    let Some(inst) = admit::<kind::Marker>(&mut log, plugin, settings, &mut answer) else {
        return log;
    };
    for (n, d) in delivers.iter().enumerate() {
        let mut batch = Reply::new();
        for line in d.lines {
            batch.put(tag::TEXT, line).expect("a line record");
        }
        let mut bufs = ChainBufs::new();
        let at = bufs.push(batch.as_bytes().to_vec());
        let lines = u32::try_from(d.lines.len()).expect("a line count");
        let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
            kind::pack::deliver(0, d.stream, d.delivery, d.attempt, lines, b.get(at), |c| {
                f(c)
            })
        };
        chain(
            &mut log,
            &format!("deliver.{n}"),
            &inst,
            kind::slot::deliver,
            bufs,
            pack,
            &mut answer,
        );
    }
    for (n, &(scope, snapshot)) in renders.iter().enumerate() {
        cross(&mut log, &format!("render.{n}"), |lease| {
            kind::pack::render(0, scope, Bytes::new(snapshot), |c| {
                inst.call(kind::slot::render, c, lease)
            })
        });
    }
    for (n, &delivery) in confirms.iter().enumerate() {
        let pack = |_: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
            kind::pack::confirm(0, delivery, |c| f(c))
        };
        chain(
            &mut log,
            &format!("confirm.{n}"),
            &inst,
            kind::slot::confirm,
            ChainBufs::new(),
            pack,
            &mut answer,
        );
    }
    log
}

/// One crossing of an auth transcript.
pub enum AuthCall<'a> {
    /// The sync `verify` over an `AuthReq` view: method, path, authority, headers, body, issued, flags, now_s.
    Verify {
        method: &'a str,
        path: &'a str,
        authority: &'a str,
        headers: &'a [(&'a str, &'a [u8])],
        body: &'a [u8],
        issued: &'a [u8],
        flags: u32,
        now_s: u64,
    },
    /// An async method over its request records, as core encodes them.
    VerifyIo(Vec<u8>),
    Login(u32, Vec<u8>),
    Outbound(Vec<u8>),
    Frame(Vec<u8>),
    Serve(Vec<u8>),
    Refresh,
}

/// An auth image's transcript: describe; check, then open, with `settings`; then each of `calls`, answering each
/// NEED step of an async one (and of an open that asks NEEDs) with `answer(need records)`.
pub fn auth(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    calls: &[AuthCall<'_>],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    use busbar_plugin_sdk::auth as aw;
    use busbar_plugin_sdk::types::{Bytes, Pair, Slice, Str};
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", |lease| image.describe(&HOST, lease));
    let open = |label: &str, flags, log: &mut String, answer: &mut dyn FnMut(&[u8]) -> Vec<u8>| {
        let (mut inst, mut chain) = (None, None);
        let mut need = cross(log, label, |lease| {
            match image.open::<aw::Marker>(&HOST, settings.to_vec(), flags, lease) {
                OpenAnswer::Done(status, opened) => {
                    inst = opened;
                    status
                }
                OpenAnswer::Chain(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for step in 1..=16 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(log, &format!("{label}.{step}"), |lease| {
                match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, opened) => {
                        done = true;
                        inst = opened;
                        status
                    }
                }
            });
            if done {
                chain = None;
            }
        }
        inst
    };
    open("check", OPEN_DRY_RUN, &mut log, &mut answer);
    let inst = open("open", 0, &mut log, &mut answer);
    let Some(inst) = inst else { return log };
    for (n, call) in calls.iter().enumerate() {
        let (label, slot, request, step) = match call {
            AuthCall::Verify {
                method,
                path,
                authority,
                headers,
                body,
                issued,
                flags,
                now_s,
            } => {
                let pairs: Vec<Pair<'_>> = headers
                    .iter()
                    .map(|(name, value)| Pair {
                        name: Str::new(name),
                        value: Bytes::new(value),
                    })
                    .collect();
                let req = aw::AuthReq {
                    flags: *flags,
                    _r: 0,
                    method: Str::new(method),
                    path: Str::new(path),
                    query: Str::new(""),
                    authority: Str::new(authority),
                    headers: Slice::new(&pairs),
                    peer: Str::new("192.0.2.7"),
                    tls_peer_cert: Bytes::new(b""),
                    body: Bytes::new(body),
                    issued: Bytes::new(issued),
                    now_s: *now_s,
                };
                cross(&mut log, &format!("verify.{n}"), |lease| {
                    aw::pack::verify(0, &req, |c| inst.call(aw::slot::verify, c, lease))
                });
                continue;
            }
            AuthCall::VerifyIo(r) => ("verify_io", aw::slot::verify_io, r.clone(), 0),
            AuthCall::Login(step, r) => ("login", aw::slot::login, r.clone(), *step),
            AuthCall::Outbound(r) => ("outbound", aw::slot::outbound, r.clone(), 0),
            AuthCall::Frame(r) => ("frame", aw::slot::frame, r.clone(), 0),
            AuthCall::Serve(r) => ("serve", aw::slot::serve, r.clone(), 0),
            AuthCall::Refresh => ("refresh", aw::slot::refresh, Vec::new(), 0),
        };
        let mut bufs = ChainBufs::new();
        let at = bufs.push(request);
        let mut chain = None;
        let mut need = cross(&mut log, &format!("{label}.{n}"), |lease| {
            let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| match call {
                AuthCall::Login(..) => aw::pack::login(0, step, b.get(at), |c| f(c)),
                AuthCall::Outbound(_) => aw::pack::outbound(0, b.get(at), |c| f(c)),
                AuthCall::Frame(_) => aw::pack::frame(0, b.get(at), |c| f(c)),
                AuthCall::Serve(_) => aw::pack::serve(0, b.get(at), |c| f(c)),
                AuthCall::VerifyIo(_) => aw::pack::verify_io(0, b.get(at), |c| f(c)),
                _ => aw::pack::refresh(0, |c| f(c)),
            };
            match inst.start(slot, bufs, pack, lease) {
                Started::Done(status) => status,
                Started::Need(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for i in 1..=16 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(&mut log, &format!("{label}.{n}.{i}"), |lease| {
                match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, _) => {
                        done = true;
                        status
                    }
                }
            });
            if done {
                chain = None;
            }
        }
    }
    log
}

/// A deterministic host: a fixed clock, a counter for randomness (reset per transcript), a stable mix for every
/// digest and MAC. A store transcript then depends only on the image and the requests.
pub mod det {
    use std::cell::Cell;

    use busbar_plugin_sdk::ffi::{Ctx, HostFns};
    use busbar_plugin_sdk::host::{alg, Host};
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};

    /// The clock every crossing reads: 2026-01-01T00:00:00Z, in nanoseconds.
    pub const NOW_NS: u64 = 1_767_225_600_000_000_000;

    std::thread_local! {
        static DRAWS: Cell<u64> = const { Cell::new(0) };
    }

    /// Restart the random counter (each transcript starts at the same draw).
    pub fn reset() {
        DRAWS.set(0);
    }

    fn mix(alg: u32, key: &[u8], data: &[u8], out: &mut [u8]) {
        for (lane, chunk) in out.chunks_mut(8).enumerate() {
            let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ lane as u64;
            for byte in alg
                .to_le_bytes()
                .iter()
                .chain(key)
                .chain(&[0xff])
                .chain(data)
            {
                hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
            chunk.copy_from_slice(&hash.to_le_bytes()[..chunk.len()]);
        }
    }

    fn out_len(number: u32) -> usize {
        match number {
            alg::SHA1 | alg::HMAC_SHA1 => 20,
            alg::SHA384 | alg::HMAC_SHA384 => 48,
            alg::SHA512 | alg::HMAC_SHA512 => 64,
            _ => 32,
        }
    }

    /// The `n`th 16-byte draw of a transcript (1 is the first), as `random` answers it.
    pub fn draw(n: u64) -> [u8; 16] {
        let mut out = [0; 16];
        mix(0, &n.to_le_bytes(), b"random", &mut out);
        out
    }

    pub struct Det;

    impl HostCrypto for Det {
        fn crypto(r: &Req<'_>) -> CryptoOut {
            CryptoOut::written(out_len(r.alg), |out| {
                mix(r.alg, r.key, r.data, out);
                Ok(())
            })
        }
        fn random(out: &mut [u8]) -> Result<(), u32> {
            let draw = DRAWS.get() + 1;
            DRAWS.set(draw);
            mix(0, &draw.to_le_bytes(), b"random", out);
            Ok(())
        }
        fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
            let mut out = [0; 32];
            mix(alg::HMAC_SHA256, key, &parts.concat(), &mut out);
            Ok(out)
        }
        fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(1)
        }
    }

    extern "C" fn now(_: Ctx<'_>) -> u64 {
        NOW_NS
    }

    const BASE: Host = host::<Det>();

    /// The host table: `host::<Det>()` with the fixed clock.
    pub static HOST: Host = Host::new(
        0,
        HostFns {
            now: Some(now),
            mono: Some(now),
            random: BASE.fns().random,
            crypto: BASE.fns().crypto,
            log: BASE.fns().log,
            log_level: BASE.fns().log_level,
            grow: BASE.fns().grow,
            deployment: BASE.fns().deployment,
            service: BASE.fns().service,
        },
    );
}

/// One store request, as core encodes it (the method's request bytes).
#[derive(Clone, Copy)]
pub enum StoreOp<'a> {
    Read(&'a [u8]),
    Scan(&'a [u8]),
    Commit(&'a [u8]),
    Clock(&'a [u8]),
}

/// A store image's transcript over the deterministic host ([`det`]): describe; check, then open, with `settings`
/// (answering each NEED step of the open with `answer`); info; then each of `ops` with every NEED step. The open's
/// NEED steps are recorded as `open.<n>`.
pub fn store(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    ops: &[StoreOp<'_>],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    use busbar_plugin_sdk::store as kind;
    det::reset();
    let host: &'static Host = &det::HOST;
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", |lease| image.describe(host, lease));
    cross(&mut log, "check", |lease| {
        match image.open::<kind::Marker>(host, settings.to_vec(), OPEN_DRY_RUN, lease) {
            OpenAnswer::Done(status, _) => status,
            OpenAnswer::Chain(_) => Status::FAULT,
        }
    });
    let mut inst = None;
    let mut chain = None;
    let mut need = cross(&mut log, "open", |lease| {
        match image.open::<kind::Marker>(host, settings.to_vec(), 0, lease) {
            OpenAnswer::Done(status, opened) => {
                inst = opened;
                status
            }
            OpenAnswer::Chain(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for step in 1..=64 {
        let Some(c) = chain.as_mut() else { break };
        let results = answer(&need);
        let mut done = false;
        need = cross(&mut log, &format!("open.{step}"), |lease| {
            match c.resume(results, lease) {
                Resumed::Need => Status::NEED,
                Resumed::Done(status, opened) => {
                    done = true;
                    inst = opened;
                    status
                }
            }
        });
        if done {
            chain = None;
        }
    }
    let Some(inst) = inst else { return log };
    cross(&mut log, "info", |lease| {
        kind::pack::info(0, |call| inst.call(kind::slot::info, call, lease))
    });
    for (n, op) in ops.iter().enumerate() {
        let (label, slot, bytes) = match *op {
            StoreOp::Read(b) => ("read", kind::slot::read, b),
            StoreOp::Scan(b) => ("scan", kind::slot::scan, b),
            StoreOp::Commit(b) => ("commit", kind::slot::commit, b),
            StoreOp::Clock(b) => ("clock", kind::slot::clock, b),
        };
        let mut bufs = ChainBufs::new();
        let at = bufs.push(bytes.to_vec());
        let mut chain = None;
        let mut need = cross(&mut log, &format!("{label}.{n}"), |lease| {
            let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| match *op {
                StoreOp::Read(_) => kind::pack::read(0, b.get(at), |c| f(c)),
                StoreOp::Scan(_) => kind::pack::scan(0, b.get(at), |c| f(c)),
                StoreOp::Commit(_) => kind::pack::commit(0, b.get(at), |c| f(c)),
                StoreOp::Clock(_) => kind::pack::clock(0, b.get(at), |c| f(c)),
            };
            match inst.start(slot, bufs, pack, lease) {
                Started::Done(status) => status,
                Started::Need(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for step in 1..=64 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(&mut log, &format!("{label}.{n}.{step}"), |lease| {
                match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, _) => {
                        done = true;
                        status
                    }
                }
            });
            if done {
                chain = None;
            }
        }
    }
    log
}

/// The clock a transport transcript reads: fixed, so WAKE_AT and clock-derived bytes never vary between runs.
extern "C" fn fixed_clock(_: busbar_plugin_sdk::ffi::Ctx<'_>) -> u64 {
    1_000_000_000
}

/// The host a transport transcript runs on: `HOST`'s table with both clocks fixed.
static FIXED: Host = {
    let base = host::<NoCrypto>();
    Host::new(
        0,
        busbar_plugin_sdk::ffi::HostFns {
            now: Some(fixed_clock),
            mono: Some(fixed_clock),
            ..*base.fns()
        },
    )
};

/// One crossing of a transport transcript (the session ones go to the session the last `Begin` opened).
pub enum Step<'a> {
    Offer(u32),
    Begin(tp::ConnInfo<'a>),
    Ingest(&'a [u8]),
    Emit {
        stream: u64,
        pieces: u32,
        arg: u32,
        credit: u64,
        parts: &'a [&'a [u8]],
    },
    Timer,
    Datagram {
        path: u32,
        flags: u32,
        bytes: &'a [u8],
    },
    Event {
        ev: u32,
        arg: &'a [u8],
    },
    /// Drop the session (core's cancel), recorded as its own line.
    Drop,
}

/// A transport image's transcript: describe; check, then open, with `settings`; then every step, one line each,
/// on a fixed clock (`mono_ns` 1e9 in every call and from the host).
pub fn transport(plugin: &'static LinkedPlugin, settings: &[u8], steps: &[Step<'_>]) -> String {
    const NOW: u64 = 1_000_000_000;
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", |lease| image.describe(&FIXED, lease));
    let open =
        |flags, lease: &mut OutLease, inst: &mut Option<Instance<tp::Marker>>| match image
            .open::<tp::Marker>(&FIXED, settings.to_vec(), flags, lease)
        {
            OpenAnswer::Done(status, opened) => {
                *inst = opened;
                status
            }
            OpenAnswer::Chain(_) => Status::FAULT,
        };
    cross(&mut log, "check", |lease| {
        open(OPEN_DRY_RUN, lease, &mut None)
    });
    let mut inst = None;
    cross(&mut log, "open", |lease| open(0, lease, &mut inst));
    let Some(inst) = inst.map(std::sync::Arc::new) else {
        return log;
    };
    let mut session: Option<Session<tp::Marker>> = None;
    for (n, step) in steps.iter().enumerate() {
        let on = |session: &mut Option<Session<tp::Marker>>,
                  slot: usize,
                  lease: &mut OutLease,
                  call: &Call<'_>| match session.as_mut() {
            Some(s) => s.call(slot, call, lease),
            None => Status::FAULT,
        };
        match step {
            Step::Offer(role) => cross(&mut log, &format!("{n}.offer"), |lease| {
                tp::pack::offer(NOW, *role, |c| inst.call(tp::slot::offer, c, lease))
            }),
            Step::Begin(conn) => cross(&mut log, &format!("{n}.begin"), |lease| {
                let (status, opened) =
                    tp::pack::begin(NOW, conn, |c| inst.open_session(tp::slot::begin, c, lease));
                session = opened;
                status
            }),
            Step::Ingest(bytes) => cross(&mut log, &format!("{n}.ingest"), |lease| {
                tp::pack::ingest(NOW, Bytes::new(bytes), |c| {
                    on(&mut session, tp::slot::ingest, lease, c)
                })
            }),
            Step::Emit {
                stream,
                pieces,
                arg,
                credit,
                parts,
            } => cross(&mut log, &format!("{n}.emit"), |lease| {
                let blobs: Vec<Bytes<'_>> = parts.iter().map(|p| Bytes::new(p)).collect();
                tp::pack::emit(
                    NOW,
                    *stream,
                    *pieces,
                    *arg,
                    *credit,
                    Slice::new(&blobs),
                    |c| on(&mut session, tp::slot::emit, lease, c),
                )
            }),
            Step::Timer => cross(&mut log, &format!("{n}.timer"), |lease| {
                tp::pack::timer(NOW, |c| on(&mut session, tp::slot::timer, lease, c))
            }),
            Step::Datagram { path, flags, bytes } => {
                cross(&mut log, &format!("{n}.datagram"), |lease| {
                    tp::pack::datagram(NOW, *path, *flags, Bytes::new(bytes), |c| {
                        on(&mut session, tp::slot::datagram, lease, c)
                    })
                })
            }
            Step::Event { ev, arg } => cross(&mut log, &format!("{n}.event"), |lease| {
                tp::pack::event(NOW, *ev, Bytes::new(arg), |c| {
                    on(&mut session, tp::slot::event, lease, c)
                })
            }),
            Step::Drop => {
                session = None;
                let _ = writeln!(log, "{n}.drop");
                Vec::new()
            }
        };
    }
    log
}

/// A client request as core hands a plane (`golden::plane`).
#[derive(Clone, Copy)]
pub struct PlaneRequest<'a> {
    pub route: u32,
    pub flags: u32,
    pub auth: u32,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(&'a str, &'a [u8])],
    pub body: &'a [u8],
}

/// A member core chose for a plane's attempt (`golden::plane`).
#[derive(Clone, Copy)]
pub struct PlaneMember<'a> {
    pub attempt: u32,
    pub flags: u32,
    pub protocol: &'a str,
    pub member: &'a str,
    pub upstream: &'a str,
    pub provider: &'a str,
}

/// One crossing of a plane scenario (`golden::plane`).
pub enum PlaneOp<'a> {
    /// Open a session (`request`).
    Request(PlaneRequest<'a>),
    /// Open a probe session.
    Probe(PlaneMember<'a>),
    Upstream(PlaneMember<'a>),
    /// from, exchange, flags, bytes.
    Piece(u32, u32, u32, Vec<u8>),
    Rewrite(&'a [u8]),
    End,
    /// Sessionless: request, what, arg.
    Render(PlaneRequest<'a>, u32, Vec<u8>),
    /// Instance work: op, arg (a NEED is recorded as the step's status and not answered).
    Admin(u32, Vec<u8>),
}

/// The one monotonic reading every plane call carries.
const PLANE_MONO_NS: u64 = 1_000_000_000;

fn with_plane_req<R>(
    r: &PlaneRequest<'_>,
    f: impl FnOnce(&busbar_plugin_sdk::plane::PlaneReq<'_>) -> R,
) -> R {
    use busbar_plugin_sdk::types::{Bytes, Pair, Slice, Str};
    let pairs: Vec<Pair<'_>> = r
        .headers
        .iter()
        .map(|(n, v)| Pair {
            name: Str::new(n),
            value: Bytes::new(v),
        })
        .collect();
    f(&busbar_plugin_sdk::plane::PlaneReq {
        route: r.route,
        flags: r.flags,
        auth: r.auth,
        _r: 0,
        method: Str::new(r.method),
        path: Str::new(r.path),
        query: Str::new(r.query),
        headers: Slice::new(&pairs),
        identity: Bytes::new(&[]),
        request_id: 7,
        carrier: 0,
        work: Str::new(""),
        ticket_record: Bytes::new(&[]),
    })
}

fn with_plane_target<R>(
    m: &PlaneMember<'_>,
    f: impl FnOnce(&busbar_plugin_sdk::plane::Target<'_>) -> R,
) -> R {
    use busbar_plugin_sdk::types::{Bytes, Slice, Str};
    f(&busbar_plugin_sdk::plane::Target {
        attempt: m.attempt,
        flags: m.flags,
        protocol: Str::new(m.protocol),
        member: Str::new(m.member),
        base_path: Str::new(""),
        upstream: Str::new(m.upstream),
        provider: Str::new(m.provider),
        params: Slice::new(&[]),
        admission: Bytes::new(&[]),
    })
}

/// A plane image's transcript: describe; check, then open, with `settings`; then each scenario in turn, each on its
/// own session (`End` ends it; an unended session is dropped). One line per crossing, labelled `<scenario>.<n>`.
pub fn plane(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    scenarios: &[(&str, Vec<PlaneOp<'_>>)],
) -> String {
    use busbar_plugin_sdk::ffi::host::{Instance, Session};
    use busbar_plugin_sdk::plane::{pack, slot, Marker};
    use busbar_plugin_sdk::types::Bytes;
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", |lease| image.describe(&HOST, lease));
    let open = |flags, lease: &mut OutLease, inst: &mut Option<Instance<Marker>>| match image
        .open::<Marker>(&HOST, settings.to_vec(), flags, lease)
    {
        OpenAnswer::Done(status, opened) => {
            *inst = opened;
            status
        }
        OpenAnswer::Chain(_) => Status::FAULT,
    };
    cross(&mut log, "check", |lease| {
        open(OPEN_DRY_RUN, lease, &mut None)
    });
    let mut inst = None;
    cross(&mut log, "open", |lease| open(0, lease, &mut inst));
    let Some(inst) = inst.map(std::sync::Arc::new) else {
        return log;
    };
    for (name, ops) in scenarios {
        let mut session: Option<Session<Marker>> = None;
        for (n, op) in ops.iter().enumerate() {
            cross(&mut log, &format!("{name}.{n}"), |lease| match op {
                PlaneOp::Request(r) => with_plane_req(r, |req| {
                    pack::request(PLANE_MONO_NS, req, Bytes::new(r.body), |call| {
                        let (status, s) = inst.open_session(slot::request, call, lease);
                        session = s;
                        status
                    })
                }),
                PlaneOp::Probe(m) => with_plane_target(m, |t| {
                    pack::probe(PLANE_MONO_NS, t, |call| {
                        let (status, s) = inst.open_session(slot::probe, call, lease);
                        session = s;
                        status
                    })
                }),
                PlaneOp::Upstream(m) => match session.as_mut() {
                    Some(s) => with_plane_target(m, |t| {
                        pack::upstream(PLANE_MONO_NS, t, |call| s.call(slot::upstream, call, lease))
                    }),
                    None => Status::FAULT,
                },
                PlaneOp::Piece(from, exchange, flags, bytes) => match session.as_mut() {
                    Some(s) => pack::piece(
                        PLANE_MONO_NS,
                        *from,
                        *exchange,
                        *flags,
                        Bytes::new(bytes),
                        |call| s.call(slot::piece, call, lease),
                    ),
                    None => Status::FAULT,
                },
                PlaneOp::Rewrite(conversation) => match session.as_mut() {
                    Some(s) => pack::rewrite(PLANE_MONO_NS, Bytes::new(conversation), |call| {
                        s.call(slot::rewrite, call, lease)
                    }),
                    None => Status::FAULT,
                },
                PlaneOp::End => match session.take() {
                    Some(s) => pack::end(PLANE_MONO_NS, |call| s.end(slot::end, call, lease)),
                    None => Status::FAULT,
                },
                PlaneOp::Render(r, what, arg) => with_plane_req(r, |req| {
                    pack::render(PLANE_MONO_NS, req, *what, Bytes::new(arg), |call| {
                        inst.call(slot::render, call, lease)
                    })
                }),
                PlaneOp::Admin(op, arg) => {
                    let mut bufs = ChainBufs::new();
                    let at = bufs.push(arg.clone());
                    let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
                        pack::admin(PLANE_MONO_NS, *op, b.get(at), |c| f(c))
                    };
                    match inst.start(slot::admin, bufs, pack, lease) {
                        Started::Done(status) => status,
                        Started::Need(_) => Status::NEED,
                    }
                }
            });
        }
    }
    log
}
