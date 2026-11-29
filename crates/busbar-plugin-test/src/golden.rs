// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WIRE GOLDEN RECORDER: drives a linked image through its real entries (busbar-ffi's safe host API, the same
//! crossings core makes) and records every answer byte for byte, one line per crossing: `<label> <status> <hex>`.
//! Equal transcripts are identical wire bytes: a port records before and compares after, and a typed source is held
//! to its hand-written twin. NEEDs are answered by the caller (`need_res` builds one answer); each step is recorded,
//! an open that asks NEEDs (a licence, a credential proof, a dial) as `open.N` and `check.N`.
use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{
    ChainBufs, Instance, OpenAnswer, OutLease, Resumed, Session, Started,
};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::Host;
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
