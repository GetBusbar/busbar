// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WIRE GOLDEN RECORDER: drives a linked image through its real entries (busbar-ffi's safe host API, the same
//! crossings core makes) and records every answer byte for byte, one line per crossing: `<label> <status> <hex>`.
//! Equal transcripts are identical wire bytes: a port records before and compares after, and a typed source is held
//! to its hand-written twin. NEEDs are answered by the caller (`need_res` builds one answer); each step is recorded,
//! an open that asks NEEDs (a licence, a credential proof, a dial) as `open.N` and `check.N`.
use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{ChainBufs, OpenAnswer, OutLease, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::secret as wire;
use busbar_plugin_sdk::types::{Call, Status};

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
