// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The typed store adapter is the legacy wire, byte for byte: one small store written twice, once on the legacy
//! `Open` + `Store` traits and records (as the rc.2 store plugins are) and once on `typed`, and the golden
//! recorder's transcripts of the two images (describe, check, open, info, every read, scan, commit and clock, and
//! the refusals of malformed ones) are equal.

use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_test::golden::{store as transcript, StoreOp};

const SCHEMA: &str = r#"{"type":"object"}"#;
const DATASET: [u8; 16] = *b"dataset-0123456.";
const AUTHORITY: [u8; 16] = *b"authority-01234.";
const NS: [u8; 16] = *b"namespace-01234.";

fn info() -> wire::InfoRec {
    wire::InfoRec {
        dataset: DATASET,
        atomic_domain: *b"domain-012345678",
        clock_authority: AUTHORITY,
        physical_version: 3,
        durability: wire::DUR_EPHEMERAL,
    }
}

/// The fixed contents: keys a, b, c in NS.
fn lookup(ns: &[u8; 16], key: &[u8]) -> Option<&'static [u8]> {
    match (ns == &NS, key) {
        (true, b"a") => Some(b"alpha"),
        (true, b"b") => Some(b"bravo"),
        (true, b"c") => Some(b"charlie"),
        _ => None,
    }
}

const ROWS: [(&[u8], &[u8]); 3] = [(b"a", b"alpha"), (b"b", b"bravo"), (b"c", b"charlie")];

fn refuse_slot() -> busbar_plugin_sdk::fail::Fail {
    busbar_plugin_sdk::fail::Fail::refused_because(
        busbar_plugin_sdk::fail::refused::R_INVALID,
        "twin: the slot and sequence of the candidate are not a valid pair",
    )
}

/// The committed answer: applied when the fingerprint's first byte is even, else a conflict.
fn committed(fp: [u8; 32], mutations: usize) -> wire::Committed {
    wire::Committed {
        code: if fp[0].is_multiple_of(2) && mutations > 0 {
            wire::COMMIT_APPLIED
        } else {
            wire::COMMIT_CONDITION_CONFLICT
        },
        _r: 0,
        observed_at: 1_767_225_600,
        authority: AUTHORITY,
    }
}

mod legacy {
    use busbar_plugin_sdk::fail::{refused, Fail};
    use busbar_plugin_sdk::host::{Digest, Hash, Host, HostExt};
    use busbar_plugin_sdk::kinds::store::plumbing::{self, CommitErr};
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag, Out, Rec, RecErr, Records, Reply, Writer};
    use busbar_plugin_sdk::store as wire;
    use busbar_plugin_sdk::Store;

    pub struct Twin;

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

    fn one<'a>(recs: &mut Records<'a>, want: u16) -> Result<Rec<'a>, Fail> {
        let rec = next(recs)?.ok_or(RecErr::Truncated)?;
        if rec.tag == want {
            Ok(rec)
        } else {
            Err(RecErr::Unknown(rec.tag).into())
        }
    }

    impl Open for Twin {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(Twin)
        }
        fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.facts(wire::FB_EPHEMERAL | wire::FB_ATOMIC_COMMIT)
                .schema(super::SCHEMA)
                .max_out(16 << 20);
        }
    }

    impl Store for Twin {
        async fn read(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            req.with(|bytes| {
                let mut recs = Records::new(bytes);
                let head = one(&mut recs, wire::tag::READ_HEAD)?.pod::<wire::ReadHead>()?;
                let mut keys = Vec::new();
                while let Some(rec) = next(&mut recs)? {
                    if rec.tag != wire::tag::ADDRESS {
                        return Err(RecErr::Unknown(rec.tag).into());
                    }
                    let (at, key) = rec.pod_tail::<wire::AddressRec>()?;
                    keys.push((at.namespace, key));
                }
                let mut reply = Reply::new();
                let guard_failed = head.guard.flags != 0;
                let done = |code| wire::ReadDone {
                    code,
                    _r: 0,
                    observed_at: 1_767_225_600,
                    authority: super::AUTHORITY,
                };
                if guard_failed {
                    reply.put_pod(wire::tag::READ_DONE, &done(wire::READ_TIME_GUARD_FAILED))?;
                    return Ok(reply);
                }
                reply.put_pod(wire::tag::READ_DONE, &done(wire::READ_VALUES))?;
                for (ns, key) in keys {
                    match super::lookup(&ns, key) {
                        Some(v) => reply.put_pod_tail(
                            wire::tag::VALUE,
                            &wire::ValueRec { found: 1, _r: 0 },
                            v,
                        )?,
                        None => {
                            reply.put_pod(wire::tag::VALUE, &wire::ValueRec { found: 0, _r: 0 })?
                        }
                    }
                }
                Ok(reply)
            })
        }

        async fn scan(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            req.with(|bytes| {
                let mut recs = Records::new(bytes);
                let head = one(&mut recs, wire::tag::SCAN_HEAD)?.pod::<wire::ScanHead>()?;
                let prefix = one(&mut recs, wire::tag::SCAN_PREFIX)?.body;
                let after = if head.flags & wire::SCAN_FLAG_AFTER != 0 {
                    Some(one(&mut recs, wire::tag::SCAN_AFTER)?.body)
                } else {
                    None
                };
                if let Some(rec) = next(&mut recs)? {
                    return Err(RecErr::Unknown(rec.tag).into());
                }
                if head.max_rows == 0 {
                    return Err(Fail::refused_because(
                        refused::R_INVALID,
                        "a scan needs a page",
                    ));
                }
                let rows: Vec<_> = super::ROWS
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix) && after.is_none_or(|a| *k > a))
                    .collect();
                let page = &rows[..rows.len().min(head.max_rows as usize)];
                let more = page.len() < rows.len();
                let mut reply = Reply::new();
                reply.put_pod(
                    wire::tag::SCAN_DONE,
                    &wire::ScanDone {
                        code: wire::SCAN_PAGE,
                        continuation: if more {
                            wire::SCAN_CONTINUE
                        } else {
                            wire::SCAN_EXHAUSTED
                        },
                        generation: 7,
                    },
                )?;
                let mut scratch = busbar_plugin_sdk::secure::SecureVec::new();
                for (k, v) in page {
                    plumbing::write_row(&mut reply, &mut scratch, k, v)
                        .map_err(|_| Fail::failed(busbar_plugin_sdk::fail::failed::F_LIMIT))?;
                }
                if more {
                    if let Some((last, _)) = page.last() {
                        reply.put(wire::tag::NEXT, last)?;
                    }
                }
                Ok(reply)
            })
        }

        async fn commit(&self, h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
            let done = cand.with(|bytes| {
                let mut digest = Digest::empty();
                h.digest_into(Hash::Sha256, bytes, &mut digest)?;
                let fp = <[u8; 32]>::try_from(digest.as_slice())
                    .map_err(|_| Fail::failed(busbar_plugin_sdk::fail::failed::F_INTERNAL))?;
                let c = plumbing::try_decode_commit(Records::new(bytes)).map_err(|e| match e {
                    plumbing::PrepareErr::Commit(CommitErr::Fault(e)) => Fail::from(e),
                    plumbing::PrepareErr::Commit(CommitErr::Refused) => super::refuse_slot(),
                    plumbing::PrepareErr::Allocation => {
                        Fail::failed(busbar_plugin_sdk::fail::failed::F_LIMIT)
                    }
                })?;
                Ok::<_, Fail>(super::committed(fp, c.mutations.len()))
            })?;
            let mut reply = Reply::new();
            reply.put_pod(wire::tag::COMMITTED, &done)?;
            Ok(reply)
        }

        async fn clock(&self, _h: &'static Host, dataset: ChainBytes) -> Result<Reply, Fail> {
            let dataset = dataset.with(|bytes| {
                <[u8; 16]>::try_from(bytes)
                    .map_err(|_| Fail::refused_because(refused::R_INVALID, "a dataset is 16 bytes"))
            })?;
            if dataset != super::DATASET {
                return Err(Fail::refused(refused::R_NOT_FOUND));
            }
            let mut reply = Reply::new();
            reply.put_pod(
                wire::tag::CLOCK,
                &wire::ClockRec {
                    observed_at: 1_767_225_600,
                    authority: super::AUTHORITY,
                },
            )?;
            Ok(reply)
        }

        fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
            out.put_pod(wire::tag::INFO, &super::info())?;
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Store, Twin, name: "twin");
}

mod typed {
    use busbar_plugin_sdk::typed::store::{
        Bad, ClockRec, CommitReq, Committed, InfoRec, ReadDone, ReadReq, Rows, ScanDone, ScanReq,
        Store, Values, READ_TIME_GUARD_FAILED, READ_VALUES, SCAN_CONTINUE, SCAN_EXHAUSTED,
        SCAN_PAGE,
    };
    use busbar_plugin_sdk::typed::{refused, Ctx, Fail, Plugin};

    pub struct Twin;

    impl Plugin for Twin {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| Twin)
        }
        fn describe(d: &mut busbar_plugin_sdk::typed::Describe<'_>) {
            d.max_out(16 << 20);
        }
    }

    impl Store for Twin {
        const EPHEMERAL: bool = true;
        const ATOMIC_COMMIT: bool = true;

        fn refuse(bad: Bad) -> Fail {
            match bad {
                Bad::Slot => super::refuse_slot(),
                other => other.fail(),
            }
        }

        fn info(&self) -> InfoRec {
            super::info()
        }

        async fn read(&self, _cx: Ctx<'static>, q: ReadReq, out: &mut Values) -> Result<(), Fail> {
            q.with(|r| {
                let done = |code| ReadDone {
                    code,
                    _r: 0,
                    observed_at: 1_767_225_600,
                    authority: super::AUTHORITY,
                };
                if r.guard.flags != 0 {
                    return out.done(&done(READ_TIME_GUARD_FAILED));
                }
                out.done(&done(READ_VALUES))?;
                for (ns, key) in r.addresses() {
                    out.value(super::lookup(&ns, key))?;
                }
                Ok(())
            })
        }

        async fn scan(&self, _cx: Ctx<'static>, q: ScanReq, out: &mut Rows) -> Result<(), Fail> {
            q.with(|s| {
                if s.max_rows == 0 {
                    return Err(Fail::refused_because(
                        refused::R_INVALID,
                        "a scan needs a page",
                    ));
                }
                let rows = || {
                    super::ROWS
                        .iter()
                        .filter(|(k, _)| k.starts_with(s.prefix) && s.after.is_none_or(|a| *k > a))
                };
                let total = rows().count();
                let take = total.min(s.max_rows as usize);
                let more = take < total;
                out.done(&ScanDone {
                    code: SCAN_PAGE,
                    continuation: if more { SCAN_CONTINUE } else { SCAN_EXHAUSTED },
                    generation: 7,
                })?;
                let mut last: &[u8] = b"";
                for (k, v) in rows().take(take) {
                    out.row(k, v)?;
                    last = *k;
                }
                if more && take > 0 {
                    out.next(last)?;
                }
                Ok(())
            })
        }

        async fn commit(&self, _cx: Ctx<'static>, c: CommitReq) -> Result<Committed, Fail> {
            let fp = c.fingerprint()?;
            c.with(|commit| Ok(super::committed(fp, commit.mutations.len())))
        }

        async fn clock(&self, _cx: Ctx<'static>, dataset: [u8; 16]) -> Result<ClockRec, Fail> {
            if dataset != super::DATASET {
                return Err(Fail::refused(refused::R_NOT_FOUND));
            }
            Ok(ClockRec {
                observed_at: 1_767_225_600,
                authority: super::AUTHORITY,
            })
        }
    }

    busbar_plugin_sdk::typed_plugin!(Store, Twin, name: "twin");
}

fn opened(settings: &[u8]) -> Result<(), busbar_plugin_sdk::fail::Fail> {
    match settings {
        b"" | b"{}" => Ok(()),
        _ => Err(busbar_plugin_sdk::fail::Fail::refused_because(
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "takes no settings",
        )),
    }
}

fn read(flags: u32, keys: &[&[u8]]) -> Vec<u8> {
    let mut r = Reply::new();
    let guard = wire::TimeGuard {
        flags,
        _r: 0,
        not_before: 0,
        before: 0,
    };
    r.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard,
        },
    )
    .expect("head");
    for key in keys {
        r.put_pod_tail(wire::tag::ADDRESS, &wire::AddressRec { namespace: NS }, key)
            .expect("address");
    }
    r.as_bytes().to_vec()
}

fn scan(max_rows: u32, prefix: &[u8], after: Option<&[u8]>) -> Vec<u8> {
    let mut r = Reply::new();
    let flags = if after.is_some() {
        wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_ALLOW_CHANGE
    } else {
        0
    };
    let head = wire::ScanHead {
        dataset: DATASET,
        namespace: NS,
        flags,
        max_rows,
        generation: 0,
        max_bytes: 1 << 20,
    };
    r.put_pod(wire::tag::SCAN_HEAD, &head).expect("head");
    r.put(wire::tag::SCAN_PREFIX, prefix).expect("prefix");
    if let Some(after) = after {
        r.put(wire::tag::SCAN_AFTER, after).expect("after");
    }
    r.as_bytes().to_vec()
}

fn commit(slot: u32, seq: u64, puts: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut r = Reply::new();
    let head = wire::CandHead {
        id: wire::AttemptId {
            dataset: DATASET,
            writer: [1; 16],
            operation: [2; 16],
            writer_epoch: 1,
            execution_epoch: 1,
        },
        codec: wire::CODEC_VERSION,
        slot,
        seq,
        guard: wire::TimeGuard {
            flags: 0,
            _r: 0,
            not_before: 0,
            before: 0,
        },
    };
    r.put_pod(wire::tag::CAND_HEAD, &head).expect("head");
    for (key, value) in puts {
        let m = wire::MutationRec {
            namespace: NS,
            tag: wire::MUTATION_PUT,
            key_len: key.len() as u32,
            exact_length: 0,
        };
        r.put_pod_tail(wire::tag::MUTATION, &m, &[*key, *value].concat())
            .expect("mutation");
    }
    r.put(wire::tag::RESULT, b"").expect("result");
    r.as_bytes().to_vec()
}

#[test]
fn a_typed_store_is_the_legacy_wire_byte_for_byte() {
    let reads = [
        read(0, &[b"a", b"zz", b"c"]),
        read(0, &[]),
        read(wire::TIME_NOT_BEFORE, &[b"a"]),
        b"\x01\x02\x03".to_vec(),
        scan(1, b"", None)[..24].to_vec(),
    ];
    let scans = [
        scan(2, b"", None),
        scan(5, b"", None),
        scan(2, b"", Some(b"a")),
        scan(0, b"", None),
        read(0, &[b"a"]),
    ];
    let commits = [
        commit(0, 1, &[(b"k", b"v")]),
        commit(3, 9, &[(b"k", b"v2"), (b"j", b"w")]),
        commit(wire::SLOT_SELF_FENCED, 0, &[]),
        commit(7, 0, &[(b"k", b"v")]),
        b"\x05".to_vec(),
    ];
    let clocks: [&[u8]; 3] = [&DATASET, b"other-dataset-16", b"short"];
    let mut ops = Vec::new();
    ops.extend(reads.iter().map(|b| StoreOp::Read(b)));
    ops.extend(scans.iter().map(|b| StoreOp::Scan(b)));
    ops.extend(commits.iter().map(|b| StoreOp::Commit(b)));
    ops.extend(clocks.iter().map(|b| StoreOp::Clock(b)));
    let legacy = transcript(&legacy::PLUGIN, b"{}", &ops, |_| Vec::new());
    let typed = transcript(&typed::PLUGIN, b"{}", &ops, |_| Vec::new());
    assert_eq!(typed, legacy);
    assert!(legacy.lines().count() > ops.len(), "{legacy}");
    let refused = transcript(&typed::PLUGIN, br#"{"x":1}"#, &[], |_| Vec::new());
    assert_eq!(
        refused,
        transcript(&legacy::PLUGIN, br#"{"x":1}"#, &[], |_| Vec::new())
    );
}

/// The recorder runs every crossing inside the SDK entry guard, as core does: the deterministic host's digest
/// answers there (outside an entry, host `crypto` and `random` answer RNG), so a commit's fingerprint is taken and
/// the commit is answered, by both images alike.
#[test]
fn a_recorded_commit_reads_the_deterministic_hosts_digest() {
    let candidate = commit(0, 1, &[(b"k", b"v")]);
    let ops = [StoreOp::Commit(&candidate)];
    for plugin in [&legacy::PLUGIN, &typed::PLUGIN] {
        let log = transcript(plugin, b"{}", &ops, |_| Vec::new());
        let line = log
            .lines()
            .find(|line| line.starts_with("commit.0 "))
            .unwrap_or_else(|| panic!("a commit crossing: {log}"));
        assert!(
            line.starts_with("commit.0 0 "),
            "the commit is answered: {log}"
        );
    }
}
