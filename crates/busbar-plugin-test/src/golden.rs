// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WIRE GOLDEN RECORDER: drives a linked image through its real entries (busbar-ffi's safe host API, the same
//! crossings core makes) and records every answer byte for byte, one line per crossing: `<label> <status> <hex>`.
//! Equal transcripts are identical wire bytes: a port records before and compares after, and a typed source is held
//! to its hand-written twin. NEEDs are answered by the caller (`need_res` builds one answer); each step is recorded,
//! an open that asks NEEDs (a licence, a credential proof, a dial) as `open.N` and `check.N`.
use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{ChainBufs, Instance, OpenAnswer, OutLease, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::{Kind, LinkedPlugin};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::secret as wire;
use busbar_plugin_sdk::types::{Bytes, Call, Status};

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

/// One crossing, recorded as a line. Returns its answer bytes.
fn cross(log: &mut String, label: &str, f: impl FnOnce(&mut OutLease) -> Status) -> Vec<u8> {
    let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
    let status = f(&mut lease);
    let bytes = lease.with_answer(<[u8]>::to_vec);
    let _ = write!(log, "{label} {} ", status.0);
    for b in &bytes {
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
