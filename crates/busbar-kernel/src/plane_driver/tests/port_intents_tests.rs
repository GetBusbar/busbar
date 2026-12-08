// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §8.6, §12.5, §12.9, §12.24 (PLANE-DRIVER slice 6): the intents a plane answers with, resolved by core in
//! answer order and delivered back as one `piece(FROM_CORE)` per result kind, through a scripted plane and a
//! scripted host. The plane itself is exercised by the image arms; these run the part core owns.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::fail::refused::{R_DENIED, R_INVALID, R_NOT_FOUND, R_UNSUPPORTED};
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::plane::{
    CommittedRec, IssuedRec, LookupHit, RefusalRec, TrustAns, TrustItemState, WorkAns,
    DEST_ALLOWED, DEST_INTERNAL, DISTRUST_CHANGED, DISTRUST_NONE, DISTRUST_NOT_APPROVED,
    DISTRUST_UNSIGHTED, FROM_CORE, ISSUE_ONCE, JUDGE_REFUSE_PRIVATE, JUDGE_RESOLVE, LK_CALLER,
    LK_PREFIX, P_COMMITTED, P_ENTITLE, P_ISSUED, P_JUDGED, P_LOOKUP, P_RENDEZVOUS, P_RV_FAILED,
    P_SIGNED, P_STORE_FAILED, P_TRUST, P_WORK, RV_ACCEPT, RV_REMOTE, SIGNED_ALGORITHM,
    SIGNED_VERIFIED, TRUST_SERVES, TRUST_STATE, TS_APPROVED, TS_SIGHTED, WORK_FIND, WORK_LIVE,
    WORK_OPEN, WORK_SETTLE, WORK_SETTLED,
};
use busbar_plugin_sdk::records::{commit, tag as g, RecPredRec, RecPutRec, Records, Reply, Writer};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;

use super::{
    DurableDecider, DurableWork, IntentHost, IssueRecord, KernelIntents, Looked, Namespace,
    Resolver, RunCaller, RunOwned, RunStated, RunStatement, RunUsageSink, TrustItems, WorkDecider,
    WorkIntent, WorkOutcome,
};
use crate::plane_driver::port_channels::Held;
use crate::plane_driver::port_session::{
    finish, Calls, Effects, MediaRule, SessionError, Task, ToClient, Violation,
};
use crate::plane_grants::TicketMint;
use crate::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};

/// A held media bridge: writes what the resolver asks of it into the host's call log.
struct Bridge {
    log: std::sync::Arc<Mutex<Vec<String>>>,
    mirrored: Option<&'static str>,
}

impl Held for Bridge {
    fn send<'a>(&'a mut self, _: &'a [u8], _: bool) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Invalid)))
    }
    fn ready(&mut self, _: &[u8]) -> Result<(), RecordsDenied> {
        Ok(())
    }
    fn remote<'a>(&'a mut self, description: &'a str) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.log
            .lock()
            .unwrap()
            .push(format!("remote {description}"));
        Box::pin(std::future::ready(match self.mirrored {
            Some(_) => Err(RecordsDenied::Invalid),
            None => Ok(()),
        }))
    }
    fn refusal(&self) -> Option<&str> {
        self.mirrored
    }
}

/// One scripted sink item, owned.

#[derive(Clone)]
enum It {
    Respond(u16),
    Lookup {
        flags: u32,
        limit: u32,
        key: Vec<u8>,
    },
    Store {
        flags: u32,
        ttl_s: u64,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        flags: u32,
        key: Vec<u8>,
    },
    Commit {
        ops: Vec<u8>,
    },
    Work {
        op: u32,
        target: Option<&'static str>,
    },
    Push {
        ttl_s: u64,
        recs: Vec<u8>,
    },
    WakeAt(u64),
    Detach {
        ttl_s: u64,
        key: Vec<u8>,
    },
    Signal {
        flags: u32,
        key: Vec<u8>,
    },
    Entitle(&'static str),
    Sight {
        catalog: Option<[u8; 32]>,
        items: Vec<(&'static str, [u8; 32])>,
    },
    TrustServes {
        item: Option<(&'static str, Option<[u8; 32]>)>,
    },
    TrustState,
    TrustVerify,
    /// A TRUST record whose `op` is not one the plane vocabulary admits (a decision a plane tries to relay).
    TrustOp {
        op: u32,
    },
    Rendezvous {
        exchange: u32,
        flags: u32,
        description: &'static str,
    },
    /// A datagram leg on the default exchange (UP_CARRIER CARRIER_DATAGRAM) opened by `mirror` = this value.
    Leg {
        mirror: &'static str,
    },
    /// RUN_USAGE naming this run (WK_REF text), evidence digest [5; 32].
    RunUsage(&'static str),
    /// LEDGER row of `class` (one of the script's declared classes).
    Usage {
        class: &'static str,
        amount: u64,
    },
    /// I_ISSUE_FOR_RESOURCE for `resource`, single use.
    Issue {
        resource: &'static str,
        record: Option<&'static [u8]>,
    },
    Judge {
        dest: &'static str,
        class: u32,
        flags: u32,
    },
    /// EMIT: `bytes` for line carrier `carrier` (§12.23).
    Emit {
        carrier: u64,
        bytes: &'static [u8],
    },
    /// PUSH_TARGET (check 6, ttl 60): `flags` 0 = SET, PT_DELETE = DELETE; `recs` = its nested records.
    PushTarget {
        flags: u32,
        recs: Vec<u8>,
    },
}

fn play(items: &[It], sink: &mut dyn FnMut(PlaneOut<'_>)) {
    for it in items {
        match it {
            It::Respond(status) => sink(PlaneOut::Respond { status: *status }),
            It::Lookup { flags, limit, key } => sink(PlaneOut::Lookup {
                flags: *flags,
                limit: *limit,
                key,
            }),
            It::Store {
                flags,
                ttl_s,
                key,
                value,
            } => sink(PlaneOut::Store {
                flags: *flags,
                ttl_s: *ttl_s,
                key,
                value,
            }),
            It::Delete { flags, key } => sink(PlaneOut::Delete { flags: *flags, key }),
            It::Commit { ops } => sink(PlaneOut::Commit {
                check: 5,
                ops: Records::new(ops),
            }),
            It::Work { op, target } => sink(PlaneOut::Work {
                check: 9,
                op: *op,
                target: *target,
                reference: None,
                lifetime_s: None,
            }),
            It::Push { ttl_s, recs } => sink(PlaneOut::Push {
                ttl_s: *ttl_s,
                recs: Records::new(recs),
            }),
            It::WakeAt(ns) => sink(PlaneOut::WakeAt(*ns)),
            It::Detach { ttl_s, key } => sink(PlaneOut::Detach {
                ttl_s: *ttl_s,
                flags: 0,
                key,
            }),
            It::Signal { flags, key } => sink(PlaneOut::Signal { flags: *flags, key }),
            It::Entitle(grant) => sink(PlaneOut::Entitle { check: 3, grant }),
            It::Sight { catalog, items } => {
                let mut nested = Reply::new();
                for (name, digest) in items {
                    nested
                        .put_pair(busbar_plugin_sdk::plane::tag::TR_ITEM, name, digest)
                        .unwrap();
                }
                sink(PlaneOut::Sight {
                    party: "example",
                    catalog: *catalog,
                    items: Records::new(nested.as_bytes()),
                });
            }
            It::TrustServes { item } => sink(PlaneOut::Trust {
                check: 8,
                op: TRUST_SERVES,
                party: "example",
                item: *item,
            }),
            It::TrustState => sink(PlaneOut::Trust {
                check: 9,
                op: TRUST_STATE,
                party: "example",
                item: None,
            }),
            It::TrustOp { op } => sink(PlaneOut::Trust {
                check: *op,
                op: *op,
                party: "example",
                item: Some(("tool", Some([4; 32]))),
            }),
            It::Rendezvous {
                exchange,
                flags,
                description,
            } => sink(PlaneOut::Rendezvous {
                exchange: *exchange,
                flags: *flags,
                description,
            }),
            It::Leg { mirror } => {
                sink(PlaneOut::UpCarrier {
                    carrier: busbar_plugin_sdk::plane::CARRIER_DATAGRAM,
                    outbound: 0,
                });
                sink(PlaneOut::Header("mirror", mirror.as_bytes()));
            }
            It::RunUsage(run) => sink(PlaneOut::RunUsage(busbar_ports::plane::RunUsage {
                run,
                evidence: [5; 32],
            })),
            It::Usage { class, amount } => sink(PlaneOut::Ledger {
                thing: class,
                total_micros: *amount * 1_000_000,
            }),
            It::TrustVerify => sink(PlaneOut::TrustVerify {
                check: 10,
                party: "example",
                payload: b"doc",
                signatures: b"[]",
            }),
            It::Issue { resource, record } => sink(PlaneOut::IssueForResource {
                check: 9,
                flags: ISSUE_ONCE,
                ttl_s: 600,
                resource,
                record: *record,
            }),
            It::Judge { dest, class, flags } => sink(PlaneOut::Judge {
                check: 4,
                class: *class,
                flags: *flags,
                dest,
            }),
            It::Emit { carrier, bytes } => sink(PlaneOut::Emit {
                carrier: *carrier,
                bytes,
            }),
            It::PushTarget { flags, recs } => sink(PlaneOut::PushTarget {
                check: 6,
                flags: *flags,
                ttl_s: 60,
                recs: Records::new(recs),
            }),
        }
    }
}

/// A handle with nothing in it: the script has no real session.
struct Live;

/// The plane: the request answer, then one answer per `piece`, and every piece it was handed.
#[derive(Default)]
struct Script {
    request: Vec<It>,
    answers: Mutex<VecDeque<Vec<It>>>,
    pieces: Mutex<Vec<(u32, u32, Vec<u8>)>>,
    /// What the session's route says of media sessions (`Calls::route_media`); default closed.
    media: MediaRule,
    /// The plane's declared usage classes (`Calls::usage_metadata`); none by default.
    classes: Arc<[busbar_ports::plane::UsageClass]>,
}

impl Script {
    fn answering(self, answers: Vec<Vec<It>>) -> Self {
        *self.answers.lock().unwrap() = answers.into();
        self
    }

    fn got(&self) -> Vec<(u32, u32, Vec<u8>)> {
        self.pieces.lock().unwrap().clone()
    }
}

fn refused() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl Calls for Script {
    type Session = Live;

    fn usage_metadata(&self) -> crate::plane_driver::port_session::UsageMetadata {
        (0, Arc::clone(&self.classes))
    }

    fn route_media(&self, _: u32) -> MediaRule {
        self.media
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        play(&self.request, sink);
        Ok(Live)
    }

    fn piece(
        &self,
        _: &mut Live,
        from: u32,
        _: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.pieces
            .lock()
            .unwrap()
            .push((from, flags, bytes.to_vec()));
        let items = self.answers.lock().unwrap().pop_front().unwrap_or_default();
        play(&items, sink);
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut Live,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }

    fn end(&self, _: Live, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Ok(())
    }

    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<Live, PortError> {
        Err(refused())
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }

    fn upstream(
        &self,
        _: &mut Live,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
}

struct Quiet;

impl Effects for Quiet {
    fn emit(&self, _: u64, _: &[u8]) {}
}

/// The host: records what it was asked, in order, and answers from its fields.
#[derive(Default)]
struct Host {
    calls: std::sync::Arc<Mutex<Vec<String>>>,
    present: Vec<(Vec<u8>, Vec<u8>)>,
    /// A LOOKUP hands over its hits and then fails.
    lookup_torn: bool,
    store_denied: bool,
    conflict_at: Option<u32>,
    commit_denied: bool,
    work: Option<WorkOutcome<'static>>,
    granted: Vec<&'static str>,
    verdict: u32,
    refuse: Option<u32>,
    distrust: u32,
    signed: (u32, &'static str),
    state_items: Vec<busbar_ports::plane::TrustItem<'static>>,
    sight_denied: bool,
    rendezvous: Option<RecordsDenied>,
    mirrored: Option<&'static str>,
    /// The routes the host holds a media declaration for (`IntentHost::route_media`); none by default.
    media_routes: Vec<u32>,
    /// What `IntentHost::run_usage` answers; None = the dark default, Refused.
    run_stated: Option<RunStated>,
    /// Who stated each RUN_USAGE the host was asked about (`RunStatement::caller`), in order.
    run_callers: Mutex<Vec<String>>,
    work_identity: Mutex<Vec<u8>>,
    /// The issue outcomes recorded (`IntentHost::issue_recorded`): `outcome reason resource principal`.
    audited: std::sync::Arc<Mutex<Vec<String>>>,
    /// What a PUSH_TARGET is answered: None = the target's reference `ref-1`, else this refusal.
    push_refused: Option<u32>,
}

impl Host {
    fn note(&self, what: impl Into<String>) {
        self.calls.lock().unwrap().push(what.into());
    }

    fn seen(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn audited(&self) -> Vec<String> {
        self.audited.lock().unwrap().clone()
    }
}

impl IntentHost for Host {
    fn lookup<'a>(
        &'a self,
        scope: Scope,
        flags: u32,
        limit: u32,
        key: &'a [u8],
        looked: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move { self.lookup_now(scope, flags, limit, key, looked) })
    }

    fn store<'a>(
        &'a self,
        scope: Scope,
        flags: u32,
        ttl_s: u64,
        key: &'a [u8],
        value: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move { self.store_now(scope, flags, ttl_s, key, value) })
    }

    fn delete<'a>(&'a self, scope: Scope, key: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move { self.delete_now(scope, key) })
    }

    fn commit<'a>(
        &'a self,
        scope: Scope,
        ops: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
        Box::pin(async move { self.commit_now(scope, ops) })
    }

    fn work<'a>(&'a self, w: &'a WorkIntent<'a>) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(async move { self.work_now(w) })
    }

    fn push<'a>(&'a self, ttl_s: u64, recs: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move { self.push_now(ttl_s, recs) })
    }

    fn signal(&self, key: &[u8], subject: Option<[u8; 32]>) {
        self.signal_now(key, subject);
    }

    fn signal_command(&self, authority: &crate::channels::authority::ChannelAuthority, key: &[u8]) {
        self.signal_command_now(authority, key);
    }

    fn entitle(&self, identity: &[u8], grant: &str) -> bool {
        self.entitle_now(identity, grant)
    }

    fn judge<'a>(&'a self, dest: &'a str, class: u32, flags: u32) -> BoxFut<'a, u32> {
        Box::pin(async move { self.judge_now(dest, class, flags) })
    }

    fn mint<'a>(&'a self, m: TicketMint<'a>) -> BoxFut<'a, Result<(Box<str>, u64), u32>> {
        Box::pin(async move { self.mint_now(m) })
    }

    /// A PUSH_TARGET set or deleted at once: the write, noted as `push_target set <flags>`.
    fn push_target<'a>(
        &'a self,
        _setter: Option<crate::push::held::Setter<'a>>,
        flags: u32,
        _ttl_s: u64,
        _recs: &'a [u8],
    ) -> BoxFut<'a, Result<Option<Box<str>>, u32>> {
        self.note(format!("push_target set {flags}"));
        Box::pin(std::future::ready(match self.push_refused {
            Some(code) => Err(code),
            None => Ok(Some("ref-1".into())),
        }))
    }

    /// A PUSH_TARGET judged at a pending admission's screen: noted as `push_target judged <flags>`, nothing
    /// written; answered as `push_target` answers.
    fn judge_push_target<'a>(
        &'a self,
        _setter: Option<crate::push::held::Setter<'a>>,
        flags: u32,
        _ttl_s: u64,
        _recs: &'a [u8],
    ) -> BoxFut<'a, Result<crate::push::held::JudgedTarget, u32>> {
        self.note(format!("push_target judged {flags}"));
        Box::pin(std::future::ready(match self.push_refused {
            Some(code) => Err(code),
            None => Ok(crate::push::held::JudgedTarget::by_host(Some("ref-1"))),
        }))
    }

    /// The judged target's write, at admission: noted as `push_target set`.
    fn write_push_target(
        &self,
        _judged: crate::push::held::JudgedTarget,
    ) -> BoxFut<'_, Result<(), u32>> {
        self.note("push_target set");
        Box::pin(std::future::ready(Ok(())))
    }

    fn issue_recorded(&self, issue: &IssueRecord<'_>) {
        self.audited.lock().unwrap().push(format!(
            "{} {} {} {}",
            issue.outcome, issue.reason, issue.resource, issue.principal
        ));
    }

    fn sight<'a>(
        &'a self,
        party: &'a str,
        catalog: Option<[u8; 32]>,
        items: &'a [(&'a str, [u8; 32])],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move { self.sight_now(party, catalog, items) })
    }

    fn trust_serves(&self, party: &str, item: Option<(&str, Option<[u8; 32]>)>) -> u32 {
        self.trust_serves_now(party, item)
    }

    fn trust_state(&self, party: &str, items: &mut TrustItems) -> (u32, Option<[u8; 32]>) {
        self.trust_state_now(party, items)
    }

    fn trust_verify(
        &self,
        party: &str,
        payload: &[u8],
        signatures: &[u8],
        named: &mut String,
    ) -> u32 {
        self.trust_verify_now(party, payload, signatures, named)
    }

    fn route_media(&self, route: u32) -> Option<busbar_ports::plane::RouteMedia> {
        self.media_routes.contains(&route).then_some(CALL)
    }

    fn rendezvous_accept<'a>(
        &'a self,
        route: u32,
        offer: &'a str,
    ) -> BoxFut<'a, Result<(Box<str>, Box<dyn Held>), RecordsDenied>> {
        Box::pin(async move { self.rendezvous_accept_now(route, offer) })
    }

    fn run_usage<'a>(&'a self, statement: &'a RunStatement<'a>) -> BoxFut<'a, RunStated> {
        Box::pin(async move { self.run_usage_now(statement) })
    }
}

/// The host's answers, worked out at once (the seam awaits them).
impl Host {
    fn lookup_now(
        &self,
        scope: Scope,
        flags: u32,
        limit: u32,
        key: &[u8],
        looked: &mut Looked,
    ) -> Result<(), RecordsDenied> {
        self.note(format!(
            "lookup {} subject={}",
            String::from_utf8_lossy(key),
            scope.subject.is_some()
        ));
        self.present
            .iter()
            .filter(|(k, _)| {
                if flags & LK_PREFIX != 0 {
                    k.starts_with(key)
                } else {
                    k == key
                }
            })
            .take(limit as usize)
            .for_each(|(k, v)| looked.push(&[k.as_slice()], v));
        if self.lookup_torn {
            return Err(RecordsDenied::Unavailable);
        }
        Ok(())
    }

    fn store_now(
        &self,
        scope: Scope,
        _: u32,
        ttl_s: u64,
        key: &[u8],
        _: &[u8],
    ) -> Result<(), RecordsDenied> {
        self.note(format!(
            "store {} ttl={ttl_s} subject={}",
            String::from_utf8_lossy(key),
            scope.subject.is_some()
        ));
        if self.store_denied {
            return Err(RecordsDenied::Quota);
        }
        Ok(())
    }

    fn delete_now(&self, _: Scope, key: &[u8]) -> Result<(), RecordsDenied> {
        self.note(format!("delete {}", String::from_utf8_lossy(key)));
        Ok(())
    }

    fn commit_now(&self, _: Scope, ops: &[CommitOp<'_>]) -> Result<CommitOutcome, RecordsDenied> {
        self.note(format!("commit {}", ops.len()));
        if self.commit_denied {
            return Err(RecordsDenied::TooLarge);
        }
        Ok(match self.conflict_at {
            Some(failed) => CommitOutcome::Conflict { failed },
            None => CommitOutcome::Applied,
        })
    }

    fn work_now<'a>(&self, w: &WorkIntent<'a>) -> WorkOutcome<'a> {
        *self.work_identity.lock().unwrap() = w.identity.to_vec();
        self.note(format!("work op={} target={:?}", w.op, w.target));
        self.work.clone().unwrap_or_else(WorkOutcome::unsupported)
    }

    fn push_now(&self, ttl_s: u64, recs: &[u8]) -> Result<(), RecordsDenied> {
        self.note(format!("push ttl={ttl_s} bytes={}", recs.len()));
        Ok(())
    }

    fn signal_now(&self, key: &[u8], subject: Option<[u8; 32]>) {
        self.note(format!(
            "signal {} subject={}",
            String::from_utf8_lossy(key),
            subject.is_some()
        ));
    }

    fn signal_command_now(
        &self,
        authority: &crate::channels::authority::ChannelAuthority,
        key: &[u8],
    ) {
        assert!(authority.is_live());
        self.note(format!("command signal {}", String::from_utf8_lossy(key)));
    }

    fn entitle_now(&self, identity: &[u8], grant: &str) -> bool {
        self.note(format!(
            "entitle {grant} identity={}",
            String::from_utf8_lossy(identity)
        ));
        self.granted.contains(&grant)
    }

    fn judge_now(&self, dest: &str, class: u32, flags: u32) -> u32 {
        self.note(format!("judge {dest} class={class} flags={flags}"));
        self.verdict
    }

    fn mint_now(&self, m: TicketMint<'_>) -> Result<(Box<str>, u64), u32> {
        self.note(format!(
            "mint subject={} scope={} aud={} ttl={} once={} prefix={} record={}",
            m.subject,
            m.scope,
            m.audience,
            m.ttl_s,
            m.once,
            m.prefix,
            m.record.len()
        ));
        match self.refuse {
            Some(code) => Err(code),
            None => Ok((format!("{}bbt1.xyz", m.prefix).into(), 1234)),
        }
    }

    fn sight_now(
        &self,
        party: &str,
        catalog: Option<[u8; 32]>,
        items: &[(&str, [u8; 32])],
    ) -> Result<(), RecordsDenied> {
        self.note(format!(
            "sight {party} catalog={} items={}",
            catalog.is_some(),
            items.len()
        ));
        if self.sight_denied {
            return Err(RecordsDenied::Unavailable);
        }
        Ok(())
    }

    fn trust_serves_now(&self, party: &str, item: Option<(&str, Option<[u8; 32]>)>) -> u32 {
        self.note(format!(
            "trust_serves {party} item={:?}",
            item.map(|(name, digest)| (name, digest.is_some()))
        ));
        self.distrust
    }

    fn trust_state_now(&self, party: &str, items: &mut TrustItems) -> (u32, Option<[u8; 32]>) {
        self.note(format!("trust_state {party}"));
        for item in &self.state_items {
            items.push(item);
        }
        (self.distrust, None)
    }

    fn trust_verify_now(
        &self,
        party: &str,
        payload: &[u8],
        signatures: &[u8],
        named: &mut String,
    ) -> u32 {
        self.note(format!(
            "trust_verify {party} {} {}",
            String::from_utf8_lossy(payload),
            String::from_utf8_lossy(signatures)
        ));
        named.push_str(self.signed.1);
        self.signed.0
    }

    fn rendezvous_accept_now(
        &self,
        route: u32,
        offer: &str,
    ) -> Result<(Box<str>, Box<dyn Held>), RecordsDenied> {
        self.note(format!("accept route={route} offer={offer}"));
        match self.rendezvous.clone() {
            Some(denied) => Err(denied),
            None => Ok((
                "local-answer".into(),
                Box::new(Bridge {
                    log: self.calls.clone(),
                    mirrored: self.mirrored,
                }),
            )),
        }
    }

    fn run_usage_now(&self, statement: &RunStatement<'_>) -> RunStated {
        let rows: Vec<(&str, u64)> = statement
            .rows
            .iter()
            .map(|row| (&*row.class, row.amount))
            .collect();
        self.note(format!(
            "run_usage run={} evidence={} rows={rows:?}",
            statement.run,
            statement.evidence == [5; 32]
        ));
        self.run_callers
            .lock()
            .unwrap()
            .push(match statement.caller {
                RunCaller::Principal(identity) => {
                    format!("principal {}", String::from_utf8_lossy(identity))
                }
                RunCaller::Recovery { polled } => format!("recovery {polled}"),
            });
        self.run_stated.unwrap_or(RunStated::Refused)
    }
}

fn req() -> PlaneIn<'static> {
    PlaneIn {
        route: 1,
        flags: 0,
        auth: 1,
        method: "POST",
        path: "/x",
        query: "",
        headers: &[],
        identity: &[],
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

fn lookup(key: &[u8]) -> It {
    It::Lookup {
        flags: 0,
        limit: 4,
        key: key.to_vec(),
    }
}

const SUBJECT: Option<[u8; 32]> = Some([7; 32]);

/// Runs the request answer's intents; every answer, first to last.
fn run(
    script: &Script,
    host: &Host,
    subject: Option<[u8; 32]>,
) -> Result<Vec<crate::plane_driver::port_session::Answer>, SessionError> {
    let (mut task, first) = Task::begin(script, &req(), b"", &Quiet)?;
    let mut answers = Vec::new();
    finish(task.resolve(first, &mut answers, &Resolver::new(host, subject), &Quiet))?;
    Ok(answers)
}

fn hits_of(bytes: &[u8]) -> Vec<(u32, Vec<u8>, Vec<u8>)> {
    Records::new(bytes)
        .map(|rec| {
            let rec = rec.unwrap();
            assert_eq!(rec.tag, busbar_plugin_sdk::plane::tag::LOOKUP_HIT);
            let (head, tail) = rec.pod_tail::<LookupHit>().unwrap();
            let (key, value) = tail.split_at(head.key_len as usize);
            (head.lookup, key.to_vec(), value.to_vec())
        })
        .collect()
}

#[test]
fn a_lookup_hit_comes_back_as_one_p_lookup_piece() {
    let script = Script {
        request: vec![lookup(b"k")],
        ..Script::default()
    };
    let host = Host {
        present: vec![(b"k".to_vec(), b"v".to_vec())],
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    let got = script.got();
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].0, got[0].1), (FROM_CORE, P_LOOKUP));
    assert_eq!(hits_of(&got[0].2), vec![(0, b"k".to_vec(), b"v".to_vec())]);
}

/// A read that fails after the host handed hits over is a miss: none of its hits reach the plane.
#[test]
fn a_lookup_that_fails_part_way_reads_as_a_miss_with_none_of_its_hits() {
    let script = Script {
        request: vec![lookup(b"k")],
        ..Script::default()
    };
    let host = Host {
        present: vec![(b"k".to_vec(), b"v".to_vec())],
        lookup_torn: true,
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    let got = script.got();
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].0, got[0].1), (FROM_CORE, P_LOOKUP));
    assert!(hits_of(&got[0].2).is_empty());
}

/// The task's read buffer is cleared between the LOOKUPs of one answer: a miss after a hit repeats nothing.
#[test]
fn a_miss_after_a_hit_in_one_answer_carries_none_of_the_earlier_hits() {
    let script = Script {
        request: vec![
            It::Lookup {
                flags: LK_PREFIX,
                limit: 4,
                key: b"a/".to_vec(),
            },
            lookup(b"none"),
        ],
        ..Script::default()
    };
    let host = Host {
        present: vec![
            (b"a/1".to_vec(), b"x".to_vec()),
            (b"a/2".to_vec(), b"y".to_vec()),
        ],
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    let got = script.got();
    assert_eq!(got.len(), 1);
    assert_eq!(
        hits_of(&got[0].2),
        vec![
            (0, b"a/1".to_vec(), b"x".to_vec()),
            (0, b"a/2".to_vec(), b"y".to_vec()),
        ]
    );
}

/// The read buffer hands back exactly what was pushed, in order, and forgets what a rewind or a clear drops.
#[test]
fn the_lookup_read_buffer_keeps_hits_in_order_and_rewinds_to_a_mark() {
    let mut looked = Looked::default();
    looked.push(&[b"ch".as_slice(), 7u64.to_be_bytes().as_slice()], b"one");
    let mark = looked.mark();
    looked.push(&[b"k".as_slice()], b"");
    assert_eq!(looked.len(), 2);
    let all: Vec<(Vec<u8>, Vec<u8>)> = looked
        .hits()
        .map(|(key, value)| (key.to_vec(), value.to_vec()))
        .collect();
    assert_eq!(
        all,
        vec![
            (
                [b"ch".as_slice(), 7u64.to_be_bytes().as_slice()].concat(),
                b"one".to_vec()
            ),
            (b"k".to_vec(), Vec::new()),
        ]
    );
    looked.rewind(mark);
    assert_eq!(looked.len(), 1);
    assert_eq!(
        looked.hits().next().map(|(_, value)| value),
        Some(&b"one"[..])
    );
    looked.chain = Some((3, 0));
    looked.clear();
    assert!(looked.is_empty());
    assert_eq!(looked.chain, None);
    assert_eq!(looked.hits().count(), 0);
}

/// The trust item buffer hands back each item as it was pushed, in order, and a clear empties it.
#[test]
fn the_trust_item_buffer_keeps_items_in_order() {
    let mut items = TrustItems::default();
    assert!(items.is_empty());
    items.push(&busbar_ports::plane::TrustItem {
        name: "tool",
        verdict: DISTRUST_NONE,
        approved: Some([5; 32]),
        sighted: None,
    });
    items.push(&busbar_ports::plane::TrustItem {
        name: "",
        verdict: DISTRUST_UNSIGHTED,
        approved: None,
        sighted: Some([6; 32]),
    });
    /// An item's name, verdict, approved digest and sighted digest, owned.
    type Row = (String, u32, Option<[u8; 32]>, Option<[u8; 32]>);
    let all: Vec<Row> = items
        .iter()
        .map(|i| (i.name.to_owned(), i.verdict, i.approved, i.sighted))
        .collect();
    assert_eq!(
        all,
        vec![
            ("tool".to_owned(), DISTRUST_NONE, Some([5; 32]), None),
            (String::new(), DISTRUST_UNSIGHTED, None, Some([6; 32])),
        ]
    );
    items.clear();
    assert!(items.is_empty());
    assert_eq!(items.iter().count(), 0);
}

#[test]
fn a_prefix_lookup_is_a_list_and_the_index_is_the_lookups_place_in_the_answer() {
    let script = Script {
        request: vec![
            lookup(b"none"),
            It::Lookup {
                flags: LK_PREFIX,
                limit: 2,
                key: b"a/".to_vec(),
            },
        ],
        ..Script::default()
    };
    let host = Host {
        present: vec![
            (b"a/1".to_vec(), b"x".to_vec()),
            (b"a/2".to_vec(), b"y".to_vec()),
            (b"a/3".to_vec(), b"z".to_vec()),
        ],
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    let got = script.got();
    assert_eq!(got.len(), 1, "one piece for the whole kind");
    let hits = hits_of(&got[0].2);
    assert_eq!(hits.len(), 2, "limit applies per lookup");
    assert!(
        hits.iter().all(|h| h.0 == 1),
        "the second LOOKUP of the answer"
    );
}

#[test]
fn a_lookup_that_misses_still_answers_with_a_piece() {
    let script = Script {
        request: vec![lookup(b"gone")],
        ..Script::default()
    };
    run(&script, &Host::default(), None).unwrap();
    let got = script.got();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, P_LOOKUP);
    assert!(
        got[0].2.is_empty(),
        "no hit, no bytes: the plane reads that as a miss"
    );
}

#[test]
fn store_delete_and_commit_apply_before_the_lookups_of_the_same_answer_resolve() {
    let mut ops = Reply::new();
    ops.put_pod_tail(
        g::REC_PUT,
        &RecPutRec {
            flags: 0,
            key_len: 1,
            ttl_s: 0,
        },
        b"cv",
    )
    .unwrap();
    let script = Script {
        request: vec![
            lookup(b"k"),
            It::Store {
                flags: 0,
                ttl_s: 30,
                key: b"s".to_vec(),
                value: b"1".to_vec(),
            },
            It::Delete {
                flags: 0,
                key: b"d".to_vec(),
            },
            It::Commit {
                ops: ops.as_bytes().to_vec(),
            },
        ],
        ..Script::default()
    };
    let host = Host::default();
    run(&script, &host, None).unwrap();
    assert_eq!(
        host.seen(),
        [
            "store s ttl=30 subject=false",
            "delete d",
            "commit 1",
            "lookup k subject=false"
        ]
    );
}

#[test]
fn a_store_that_is_not_applied_is_a_store_failed_piece_naming_the_key() {
    let script = Script {
        request: vec![It::Store {
            flags: 0,
            ttl_s: 0,
            key: b"s".to_vec(),
            value: b"1".to_vec(),
        }],
        ..Script::default()
    };
    let host = Host {
        store_denied: true,
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    assert_eq!(
        script.got(),
        vec![(FROM_CORE, P_STORE_FAILED, b"s".to_vec())]
    );
}

#[test]
fn an_enforcing_hook_holds_a_mutation_before_a_local_response() {
    let script = Script {
        request: vec![
            It::Store {
                flags: 0,
                ttl_s: 30,
                key: b"s".to_vec(),
                value: b"secret".to_vec(),
            },
            It::Respond(200),
        ],
        ..Script::default()
    };
    let host = Host::default();
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    let mut held = Vec::new();
    finish(task.resolve_before_hooks(first, &mut held, &Resolver::new(&host, None), &Quiet))
        .unwrap();
    assert!(
        host.seen().is_empty(),
        "a hook refusal must leave the Store untouched"
    );
    assert_eq!(
        held[0].intents.len(),
        1,
        "the accepted stage releases the original intent once"
    );
}

#[test]
fn a_hook_prerequisite_never_reads_before_its_held_mutation() {
    let script = Script {
        request: vec![
            It::Store {
                flags: 0,
                ttl_s: 30,
                key: b"s".to_vec(),
                value: b"new".to_vec(),
            },
            lookup(b"s"),
        ],
        ..Script::default()
    };
    let host = Host::default();
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    assert!(finish(task.resolve_before_hooks(
        first,
        &mut Vec::new(),
        &Resolver::new(&host, None),
        &Quiet
    ))
    .is_err());
    assert!(
        host.seen().is_empty(),
        "neither mutation nor stale read may escape the barrier"
    );
}

/// The one path's Verify step precedes Admit: a request answer that asks its grant (ENTITLE), the
/// operator's approval of its destination (TRUST, TRUST_VERIFY) and a record (LOOKUP) is answered
/// whole by the pending admission's screen, before any unit is opened. A TRUST read is no write
/// the screen holds: held, it left the request un-admittable and every such call failed.
#[test]
fn the_admission_screen_answers_a_destination_verification_beside_the_grant() {
    let script = Script {
        request: vec![
            It::Entitle("mcp_tool:search"),
            It::TrustServes {
                item: Some(("search", None)),
            },
            It::TrustState,
            It::TrustVerify,
            lookup(b"k"),
        ],
        ..Script::default()
    };
    let host = Host {
        distrust: DISTRUST_NONE,
        ..Host::default()
    };
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    let resolver = Resolver::new(&host, None).with_principal("alice", b"ID");
    let screened = finish(task.resolve_before_hooks(first, &mut Vec::new(), &resolver, &Quiet));
    assert!(screened.is_ok(), "{screened:?}");
    let seen = host.seen();
    for read in [
        "entitle",
        "trust_serves example",
        "trust_state example",
        "lookup k",
    ] {
        assert!(
            seen.iter().any(|call| call.starts_with(read)),
            "{read} is asked at the screen: {seen:?}"
        );
    }
    assert!(
        seen.iter().any(|call| call.starts_with("trust_verify")),
        "the signature check is asked at the screen: {seen:?}"
    );
    let kinds: Vec<u32> = script.got().iter().map(|piece| piece.1).collect();
    assert!(
        kinds.contains(&P_TRUST),
        "TRUST_ANS reached the plane: {kinds:?}"
    );
}

#[test]
fn a_commit_answers_applied_conflict_or_a_refusal_in_committed() {
    let mut ops = Reply::new();
    ops.put_pod_tail(
        g::REC_PRED,
        &RecPredRec {
            flags: commit::PRED_ABSENT,
            key_len: 1,
        },
        b"k",
    )
    .unwrap();
    ops.put_pod_tail(
        g::REC_PUT,
        &RecPutRec {
            flags: 0,
            key_len: 1,
            ttl_s: 0,
        },
        b"kv",
    )
    .unwrap();
    let ops = ops.as_bytes().to_vec();
    let committed = |host: Host| {
        let script = Script {
            request: vec![It::Commit { ops: ops.clone() }],
            ..Script::default()
        };
        run(&script, &host, None).unwrap();
        let got = script.got();
        assert_eq!((got[0].0, got[0].1), (FROM_CORE, P_COMMITTED));
        let rec = Records::new(&got[0].2).next().unwrap().unwrap();
        rec.pod::<CommittedRec>().unwrap()
    };
    let applied = committed(Host::default());
    assert_eq!(
        (applied.check, applied.outcome, applied.status),
        (5, commit::APPLIED, 0)
    );
    let conflict = committed(Host {
        conflict_at: Some(0),
        ..Host::default()
    });
    assert_eq!((conflict.outcome, conflict.failed), (commit::CONFLICT, 0));
    let denied = committed(Host {
        commit_denied: true,
        ..Host::default()
    });
    assert_eq!(denied.outcome, 0, "nothing applied");
    assert_ne!(denied.status, 0, "a REFUSED code");
}

#[test]
fn a_caller_scoped_record_needs_a_verified_subject_and_without_one_nothing_runs() {
    let script = Script {
        request: vec![
            It::Lookup {
                flags: LK_CALLER,
                limit: 1,
                key: b"mine".to_vec(),
            },
            It::Store {
                flags: LK_CALLER,
                ttl_s: 0,
                key: b"mine".to_vec(),
                value: b"1".to_vec(),
            },
        ],
        ..Script::default()
    };
    let host = Host::default();
    run(&script, &host, None).unwrap();
    assert!(
        host.seen().is_empty(),
        "never answered from the shared namespace: {:?}",
        host.seen()
    );
    let got = script.got();
    assert!(got.iter().any(|p| p.1 == P_STORE_FAILED && p.2 == b"mine"));

    let host = Host::default();
    let script = Script {
        request: vec![It::Lookup {
            flags: LK_CALLER,
            limit: 1,
            key: b"mine".to_vec(),
        }],
        ..Script::default()
    };
    run(&script, &host, SUBJECT).unwrap();
    assert_eq!(host.seen(), ["lookup mine subject=true"]);
}

#[test]
fn work_without_a_recovery_runtime_is_refused_unsupported_and_with_one_it_is_answered() {
    let work = |host: Host| {
        let script = Script {
            request: vec![It::Work {
                op: WORK_OPEN,
                target: Some("/poll?id=1"),
            }],
            ..Script::default()
        };
        run(&script, &host, SUBJECT).unwrap();
        let got = script.got();
        assert_eq!((got[0].0, got[0].1), (FROM_CORE, P_WORK));
        let (answer, tail) = Records::new(&got[0].2)
            .next()
            .unwrap()
            .unwrap()
            .pod_tail::<WorkAns>()
            .unwrap();
        (answer, tail.to_vec())
    };
    let (none, _) = work(Host::default());
    assert_eq!((none.check, none.status, none.state), (9, R_UNSUPPORTED, 0));
    let (live, tail) = work(Host {
        work: Some(WorkOutcome {
            status: 0,
            state: busbar_plugin_sdk::plane::WORK_LIVE,
            reference: "ref1".into(),
            target: "".into(),
        }),
        ..Host::default()
    });
    assert_eq!(
        (live.status, live.state),
        (0, busbar_plugin_sdk::plane::WORK_LIVE)
    );
    let nested = Records::new(&tail).next().unwrap().unwrap();
    assert_eq!(nested.tag, busbar_plugin_sdk::plane::tag::WK_REF);
    assert_eq!(nested.text().unwrap(), "ref1");
}

#[test]
fn work_with_no_verified_subject_is_denied_before_the_host_hears_of_it() {
    let script = Script {
        request: vec![It::Work {
            op: WORK_OPEN,
            target: Some("/poll"),
        }],
        ..Script::default()
    };
    let host = Host::default();
    run(&script, &host, None).unwrap();
    assert!(host.seen().is_empty());
    let got = script.got();
    let (ans, _) = Records::new(&got[0].2)
        .next()
        .unwrap()
        .unwrap()
        .pod_tail::<WorkAns>()
        .unwrap();
    assert_eq!(ans.status, R_DENIED);
}

/// A2-VERIFY-USE (review 2, item 2): a principal admitted on a delegated `bbd_` token opens no
/// recoverable work. Its subject names the root key: a recovery binding captured for it would be
/// the root's row, and recovery would restore the root's scopes. The WORK_OPEN is refused before
/// the host (and so the recovery binder) hears of it; FIND and SETTLE are the host's to judge.
#[test]
fn a_work_open_of_a_principal_admitted_on_a_delegated_token_is_denied_before_the_host_hears_of_it()
{
    let host = Host {
        work: Some(WorkOutcome {
            status: 0,
            state: busbar_plugin_sdk::plane::WORK_LIVE,
            reference: "ref1".into(),
            target: "".into(),
        }),
        ..Host::default()
    };
    let script = Script {
        request: vec![It::Work {
            op: WORK_OPEN,
            target: Some("/poll"),
        }],
        ..Script::default()
    };
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    finish(task.resolve(
        first,
        &mut Vec::new(),
        &Resolver::new(&host, SUBJECT).with_delegated(true),
        &Quiet,
    ))
    .unwrap();
    assert!(
        host.seen().is_empty(),
        "the host was asked to open work for a delegate: {:?}",
        host.seen()
    );
    let got = script.got();
    let (ans, _) = Records::new(&got[0].2)
        .next()
        .unwrap()
        .unwrap()
        .pod_tail::<WorkAns>()
        .unwrap();
    assert_eq!((ans.status, ans.state), (R_DENIED, 0));
}

#[test]
fn a_push_is_queued_with_its_nested_records_and_answers_nothing() {
    let script = Script {
        request: vec![It::Push {
            ttl_s: 60,
            recs: b"AAAAAAAA".to_vec(),
        }],
        ..Script::default()
    };
    let host = Host::default();
    let answers = run(&script, &host, None).unwrap();
    assert_eq!(host.seen(), ["push ttl=60 bytes=8"]);
    assert!(
        script.got().is_empty(),
        "no piece: the plane learns nothing back"
    );
    assert_eq!(answers.len(), 1);
}

#[test]
fn a_signal_goes_to_the_host_scoped_to_the_subject_only_when_asked() {
    let script = Script {
        request: vec![
            It::Signal {
                flags: 0,
                key: b"all".to_vec(),
            },
            It::Signal {
                flags: LK_CALLER,
                key: b"mine".to_vec(),
            },
        ],
        ..Script::default()
    };
    let host = Host::default();
    run(&script, &host, SUBJECT).unwrap();
    assert_eq!(
        host.seen(),
        ["signal all subject=false", "signal mine subject=true"]
    );
}

#[tokio::test]
async fn admitted_command_signal_never_falls_back_to_subject_or_instance_broadcast() {
    use crate::upstreams::{ProgramPin, StdioCommand, UpstreamDef, UpstreamTls};
    let definition = Arc::new(UpstreamDef {
        name: "tool".into(),
        resource: None,
        allow_private: false,
        insecure_transport: None,
        url: None,
        auth: None,
        tls: UpstreamTls {
            pin_spki: Vec::new(),
            client_identity: None,
            trust: None,
        },
        command: Some(StdioCommand {
            argv: vec!["unused-fixture-command".into()],
            env: Vec::new(),
            cwd: None,
            pin: ProgramPin::Unpinned,
            idle_s: 300,
        }),
    });
    let fixture =
        crate::plane_driver::request_admission::CommandAdmissionFixture::new(definition).await;
    let host = Host::default();
    for flags in [0, LK_CALLER] {
        super::signal_admitted(&host, &fixture.request, flags, b"key", Some([3; 32]));
    }
    assert_eq!(host.seen(), ["command signal key", "command signal key"]);
    fixture.request.context().retire();
    super::signal_admitted(&host, &fixture.request, 0, b"late", None);
    assert_eq!(host.seen().len(), 2);
}

#[test]
fn wake_at_and_detach_are_kept_on_the_answer_for_the_session_loop() {
    let script = Script {
        request: vec![
            It::WakeAt(5_000),
            It::Detach {
                ttl_s: 90,
                key: b"task/1".to_vec(),
            },
        ],
        ..Script::default()
    };
    let answers = run(&script, &Host::default(), None).unwrap();
    assert_eq!(answers[0].wake_at, Some(5_000));
    let detach = answers[0].detach.as_ref().unwrap();
    assert_eq!(
        (detach.ttl_s, detach.keys.as_slice()),
        (90, &[Box::<[u8]>::from(&b"task/1"[..])][..])
    );
    assert!(
        script.got().is_empty(),
        "core answers WAKE_AT when the time passes, not now"
    );
}

#[test]
fn the_answer_to_a_piece_may_carry_intents_and_client_items_in_order() {
    let script = Script {
        request: vec![lookup(b"first")],
        ..Script::default()
    }
    .answering(vec![
        vec![lookup(b"second"), It::Respond(404)],
        vec![It::Respond(200)],
    ]);
    let host = Host {
        present: vec![
            (b"first".to_vec(), b"1".to_vec()),
            (b"second".to_vec(), b"2".to_vec()),
        ],
        ..Host::default()
    };
    let answers = run(&script, &host, None).unwrap();
    assert_eq!(
        host.seen(),
        ["lookup first subject=false", "lookup second subject=false"]
    );
    assert_eq!(script.got().len(), 2);
    let statuses: Vec<u16> = answers
        .iter()
        .flat_map(|a| a.client.iter())
        .filter_map(|c| match c {
            ToClient::Head { status, .. } => Some(*status),
            _ => None,
        })
        .collect();
    assert_eq!(statuses, vec![404, 200]);
}

#[test]
fn an_intent_loop_that_never_settles_is_a_violation_not_a_hang() {
    let script = Script {
        request: vec![lookup(b"k")],
        ..Script::default()
    }
    .answering((0..1_000).map(|_| vec![lookup(b"k")]).collect());
    let err = run(&script, &Host::default(), None).unwrap_err();
    assert!(matches!(
        err,
        SessionError::Violation(crate::plane_driver::port_session::Violation::IntentStorm)
    ));
}

/// Runs the request answer's intents for a request with a verified principal: its ID_SUBJECT text and the
/// identity records the route admitted it with.
fn run_as(
    script: &Script,
    host: &Host,
    identity: &[u8],
) -> Result<Vec<crate::plane_driver::port_session::Answer>, SessionError> {
    let (mut task, first) = Task::begin(script, &req(), b"", &Quiet)?;
    // A request its route's chain verified, holding its own seat at its instance's ticket desk.
    let resolver = Resolver::new(host, None)
        .with_principal("alice", identity)
        .with_own_seat(true);
    let mut answers = Vec::new();
    finish(task.resolve(first, &mut answers, &resolver, &Quiet))?;
    Ok(answers)
}

fn entitle_answers(bytes: &[u8]) -> Vec<(u32, u32)> {
    Records::new(bytes)
        .map(|rec| {
            let rec = rec.unwrap();
            assert_eq!(rec.tag, busbar_plugin_sdk::plane::tag::ENTITLE_ANS);
            let ans = rec.pod::<busbar_plugin_sdk::plane::EntitleAns>().unwrap();
            (ans.check, ans.granted)
        })
        .collect()
}

#[test]
fn entitle_asks_the_host_with_the_requests_identity_and_answers_one_ans_per_intent() {
    let script = Script {
        request: vec![It::Entitle("mcp_tool:search"), It::Entitle("pool:realtime")],
        ..Script::default()
    };
    let host = Host {
        granted: vec!["pool:realtime"],
        ..Host::default()
    };
    run_as(&script, &host, b"ID").unwrap();
    assert_eq!(
        host.seen(),
        [
            "entitle mcp_tool:search identity=ID",
            "entitle pool:realtime identity=ID"
        ]
    );
    let got = script.got();
    assert_eq!(got.len(), 1, "one piece for the whole kind");
    assert_eq!((got[0].0, got[0].1), (FROM_CORE, P_ENTITLE));
    assert_eq!(entitle_answers(&got[0].2), [(3, 0), (3, 1)]);
}

#[test]
fn entitle_with_no_verified_principal_is_not_granted_and_the_host_is_never_asked() {
    let script = Script {
        request: vec![It::Entitle("pool:realtime")],
        ..Script::default()
    };
    let host = Host {
        granted: vec!["pool:realtime"],
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    assert!(host.seen().is_empty());
    let got = script.got();
    assert_eq!(got[0].1, P_ENTITLE);
    assert_eq!(entitle_answers(&got[0].2), [(3, 0)]);
}

#[test]
fn judge_hands_the_destination_to_the_host_and_answers_the_verdict_as_p_judged() {
    let script = Script {
        request: vec![It::Judge {
            dest: "http://10.0.0.1/x",
            class: 1,
            flags: JUDGE_REFUSE_PRIVATE,
        }],
        ..Script::default()
    };
    let host = Host {
        verdict: DEST_INTERNAL,
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    assert_eq!(
        host.seen(),
        [format!(
            "judge http://10.0.0.1/x class=1 flags={JUDGE_REFUSE_PRIVATE}"
        )]
    );
    let got = script.got();
    assert_eq!((got[0].0, got[0].1), (FROM_CORE, P_JUDGED));
    let rec = Records::new(&got[0].2).next().unwrap().unwrap();
    assert_eq!(rec.tag, busbar_plugin_sdk::plane::tag::JUDGE_ANS);
    let ans = rec.pod::<busbar_plugin_sdk::plane::JudgeAns>().unwrap();
    assert_eq!((ans.check, ans.verdict), (4, DEST_INTERNAL));
}

#[test]
fn judge_with_a_class_past_four_or_an_unknown_flag_is_the_planes_fault_and_asks_nothing() {
    for (class, flags) in [(5, 0), (0, 4), (0, JUDGE_RESOLVE | 8)] {
        let script = Script {
            request: vec![It::Judge {
                dest: "example.com",
                class,
                flags,
            }],
            ..Script::default()
        };
        let host = Host::default();
        let err = run(&script, &host, None).unwrap_err();
        assert!(
            matches!(err, SessionError::Violation(Violation::BadJudge)),
            "class {class} flags {flags}: {err:?}"
        );
        assert!(host.seen().is_empty());
    }
}

/// Every WARN line's `diag` field, in order (this thread's subscriber only).
#[derive(Clone, Default)]
struct DiagWarns(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for DiagWarns {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        struct Diag(Option<String>);
        impl tracing::field::Visit for Diag {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "diag" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut diag = Diag(None);
        event.record(&mut diag);
        if let Some(diag) = diag.0 {
            self.0.lock().unwrap().push(diag);
        }
    }
}

/// The operator-infrastructure class (2) is a property of an operator-configured target, never a plane's
/// to state: a plane JUDGE in it is refused (BUSBAR-6014) before the host is asked, so a plane is never
/// told "allowed" for a private address (class 2 does not refuse private literals) and a future intent
/// that takes a host cannot inherit that answer. Classes 0, 1, 3 and 4 are judged as before.
#[test]
fn judge_in_the_operator_infrastructure_class_is_refused_busbar_6014_and_asks_nothing() {
    use busbar_contract::conn::codes::EGRESS_OPERATOR_INFRASTRUCTURE;
    use tracing_subscriber::layer::SubscriberExt as _;
    let warns = DiagWarns::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(warns.clone()));
    for flags in [0, JUDGE_RESOLVE, JUDGE_REFUSE_PRIVATE] {
        let script = Script {
            request: vec![It::Judge {
                dest: "http://10.0.0.5/",
                class: EGRESS_OPERATOR_INFRASTRUCTURE,
                flags,
            }],
            ..Script::default()
        };
        let host = Host::default();
        let err = run(&script, &host, None).unwrap_err();
        assert!(
            matches!(err, SessionError::Violation(Violation::BadJudge)),
            "flags {flags}: {err:?}"
        );
        assert!(host.seen().is_empty(), "the host is never asked");
    }
    assert!(
        warns.0.lock().unwrap().iter().any(|d| d == "BUSBAR-6014"),
        "the refusal keeps its published code: {:?}",
        warns.0.lock().unwrap()
    );
    for class in [0, 1, 3, 4] {
        let script = Script {
            request: vec![It::Judge {
                dest: "http://10.0.0.5/",
                class,
                flags: 0,
            }],
            ..Script::default()
        };
        let host = Host {
            verdict: DEST_INTERNAL,
            ..Host::default()
        };
        run(&script, &host, None).unwrap();
        assert_eq!(host.seen().len(), 1, "class {class} is still judged");
    }
}

#[test]
fn entitle_and_judge_pieces_follow_the_lookup_piece_in_the_if_order() {
    let script = Script {
        request: vec![
            It::Judge {
                dest: "example.com",
                class: 0,
                flags: 0,
            },
            It::Entitle("g"),
            lookup(b"k"),
        ],
        ..Script::default()
    };
    run_as(&script, &Host::default(), b"ID").unwrap();
    let kinds: Vec<u32> = script.got().iter().map(|p| p.1).collect();
    assert_eq!(kinds, [P_LOOKUP, P_ENTITLE, P_JUDGED]);
}

fn only_piece(script: &Script, flags: u32) -> Vec<u8> {
    let got = script.got();
    assert_eq!(got.len(), 1, "one piece for the whole kind");
    assert_eq!((got[0].0, got[0].1), (FROM_CORE, flags));
    got[0].2.clone()
}

/// The resource the issue intents of these tests name: a member of a plane-declared kind.
const RESOURCE: &str = "streams:test-model";

fn issue(record: Option<&'static [u8]>) -> Script {
    Script {
        request: vec![It::Issue {
            resource: RESOURCE,
            record,
        }],
        ..Script::default()
    }
}

/// The one I_ISSUED of the one P_ISSUED piece: (check, status, expires_at_s, credential text).
fn issued(script: &Script) -> (u32, u32, u64, Vec<u8>) {
    let bytes = only_piece(script, P_ISSUED);
    let mut records = Records::new(&bytes);
    let rec = records.next().unwrap().unwrap();
    assert!(records.next().is_none(), "one I_ISSUED per intent");
    assert_eq!(rec.tag, busbar_plugin_sdk::plane::tag::I_ISSUED);
    let (ans, text) = rec.pod_tail::<IssuedRec>().unwrap();
    (ans.check, ans.status, ans.expires_at_s, text.to_vec())
}

#[test]
fn a_caller_granted_the_resource_is_issued_a_single_use_credential_scoped_to_it() {
    let script = issue(Some(b"rec"));
    let host = Host {
        granted: vec![RESOURCE],
        ..Host::default()
    };
    run_as(&script, &host, b"ID").unwrap();
    assert_eq!(
        host.seen(),
        [
            "entitle streams:test-model identity=ID",
            "mint subject=alice scope=streams:test-model aud=ticket ttl=600 once=true prefix= record=3"
        ],
        "core judges the grant of the very resource, then seals the credential to the caller and it"
    );
    assert_eq!(issued(&script), (9, 0, 1234, b"bbt1.xyz".to_vec()));
}

#[test]
fn a_caller_not_granted_the_resource_is_denied_and_nothing_is_issued() {
    let script = issue(Some(b"rec"));
    let host = Host {
        granted: vec!["streams:other-model"],
        ..Host::default()
    };
    run_as(&script, &host, b"ID").unwrap();
    assert_eq!(
        host.seen(),
        ["entitle streams:test-model identity=ID"],
        "the ticket store is never asked for a resource the caller is not granted"
    );
    assert_eq!(issued(&script), (9, R_DENIED, 0, Vec::new()));
}

#[test]
fn an_issue_with_no_verified_caller_is_denied_and_the_host_is_never_asked() {
    let script = issue(None);
    let host = Host {
        granted: vec![RESOURCE],
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    assert!(host.seen().is_empty());
    assert_eq!(issued(&script), (9, R_DENIED, 0, Vec::new()));
}

#[test]
fn the_anonymous_principal_is_never_issued_a_credential() {
    let script = issue(None);
    let host = Host {
        granted: vec![RESOURCE],
        ..Host::default()
    };
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    let resolver =
        Resolver::new(&host, None).with_principal(crate::auth::native_chain::ANONYMOUS, b"ID");
    finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    assert!(
        host.seen().iter().all(|call| !call.starts_with("mint")),
        "no credential is minted for the shared anonymous principal: {:?}",
        host.seen()
    );
    assert_eq!(issued(&script), (9, R_DENIED, 0, Vec::new()));
}

/// A credential is issued only for a request that holds its own seat at its plane instance's ticket
/// desk. The seat is keyed by subject, so without this a request a ticket admitted (which holds
/// none) would be issued one whenever another request of its subject is served on the instance: a
/// ticket would mint the next one. Refused before the grant or the ticket store is asked, audited.
#[test]
fn a_request_without_its_own_seat_is_denied_and_nothing_is_minted() {
    let script = issue(Some(b"rec"));
    let host = Host {
        granted: vec![RESOURCE],
        ..Host::default()
    };
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    let resolver = Resolver::new(&host, None)
        .with_principal("alice", b"ID")
        .with_own_seat(false);
    finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    assert!(
        host.seen().is_empty(),
        "neither the grant nor the ticket store is asked: {:?}",
        host.seen()
    );
    assert_eq!(issued(&script), (9, R_DENIED, 0, Vec::new()));
    assert_eq!(
        host.audited(),
        ["denied no_own_seat streams:test-model alice"]
    );
}

/// Every issue is recorded (`IntentHost::issue_recorded`: its audit row and its metric), the
/// credential issued and each refusal alike, never the credential text.
#[test]
fn an_issued_credential_and_each_refused_one_are_recorded() {
    let host = Host {
        granted: vec![RESOURCE],
        ..Host::default()
    };
    run_as(&issue(Some(b"rec")), &host, b"ID").unwrap();
    assert_eq!(host.audited(), ["issued issued streams:test-model alice"]);

    let host = Host {
        granted: vec!["streams:other-model"],
        ..Host::default()
    };
    run_as(&issue(Some(b"rec")), &host, b"ID").unwrap();
    assert_eq!(
        host.audited(),
        ["denied not_granted streams:test-model alice"]
    );

    let host = Host {
        granted: vec![RESOURCE],
        refuse: Some(R_UNSUPPORTED),
        ..Host::default()
    };
    run_as(&issue(None), &host, b"ID").unwrap();
    assert_eq!(
        host.audited(),
        ["denied store_refused streams:test-model alice"]
    );

    let host = Host {
        granted: vec![RESOURCE],
        ..Host::default()
    };
    let script = issue(None);
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    let anonymous = Resolver::new(&host, None)
        .with_principal(crate::auth::native_chain::ANONYMOUS, b"ID")
        .with_own_seat(true);
    finish(task.resolve(first, &mut Vec::new(), &anonymous, &Quiet)).unwrap();
    assert_eq!(
        host.audited(),
        [format!(
            "denied anonymous streams:test-model {}",
            crate::auth::native_chain::ANONYMOUS
        )]
    );
}

/// The recorded `busbar_credential_issues_total` for `outcome` and `reason`.
fn issues_counted(outcome: &str, reason: &str) -> u64 {
    crate::snapshot::snapshot()
        .expect("the actual recorder is installed")
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| {
            sample.name == "busbar_credential_issues_total"
                && sample
                    .labels
                    .iter()
                    .any(|(k, v)| k == "outcome" && v == outcome)
                && sample
                    .labels
                    .iter()
                    .any(|(k, v)| k == "reason" && v == reason)
        })
        .map(|sample| {
            sample
                .value
                .parse::<f64>()
                .expect("a numeric sample")
                .round() as u64
        })
        .sum()
}

/// An issue's record is one audit row in the audit sink (action `credential.issue`, the resource,
/// the outcome, the subject) and one count on `busbar_credential_issues_total` by outcome and
/// reason: for the credential issued, for core's own refusal, and for a DATA unit's not-trusted one.
#[test]
fn an_issue_record_writes_its_audit_row_and_counts_it() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    #[derive(Default)]
    struct Rows(Mutex<Vec<String>>);
    impl crate::plane_driver::AuditSink for Rows {
        fn record(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
            self.0
                .lock()
                .unwrap()
                .push(format!("{action} {resource} {outcome} {principal}"));
        }
    }
    let rows = Rows::default();
    for (outcome, reason) in [
        ("issued", "issued"),
        ("denied", "no_own_seat"),
        ("not_trusted", "before_forward"),
    ] {
        let before = issues_counted(outcome, reason);
        super::record_issue(
            &rows,
            &IssueRecord {
                resource: RESOURCE,
                principal: "alice",
                outcome,
                reason,
            },
        );
        assert!(
            issues_counted(outcome, reason) > before,
            "{outcome} {reason}: counted"
        );
    }
    assert_eq!(
        *rows.0.lock().unwrap(),
        [
            "credential.issue streams:test-model issued alice",
            "credential.issue streams:test-model denied alice",
            "credential.issue streams:test-model not_trusted alice",
        ]
    );
}

#[test]
fn an_issue_the_ticket_store_refuses_answers_its_generic_code_and_no_credential() {
    let script = issue(None);
    let host = Host {
        granted: vec![RESOURCE],
        refuse: Some(R_UNSUPPORTED),
        ..Host::default()
    };
    run_as(&script, &host, b"ID").unwrap();
    assert_eq!(issued(&script), (9, R_UNSUPPORTED, 0, Vec::new()));
}

/// INTERFACE-MOVE row 8 (doctor-authorised change of `sign_answers_...` and of the signed-piece order case):
/// host signing left the plane interface. An answer's grant and judge results still arrive in the IF order,
/// and no piece is ever a signing answer (its retired bit, P_SIGNED, is never set).
#[test]
fn results_come_in_the_if_order_and_none_is_a_signing_answer() {
    let script = Script {
        request: vec![
            It::Judge {
                dest: "example.com",
                class: 0,
                flags: 0,
            },
            It::Entitle("g"),
        ],
        ..Script::default()
    };
    run_as(&script, &Host::default(), b"ID").unwrap();
    let kinds: Vec<u32> = script.got().iter().map(|p| p.1).collect();
    assert_eq!(kinds, [P_ENTITLE, P_JUDGED]);
    assert!(kinds.iter().all(|k| k & P_SIGNED == 0));
}

fn trust_answers(bytes: &[u8]) -> Vec<(u32, u32, Vec<u8>)> {
    Records::new(bytes)
        .map(|rec| {
            let rec = rec.unwrap();
            assert_eq!(rec.tag, busbar_plugin_sdk::plane::tag::TRUST_ANS);
            let (ans, tail) = rec.pod_tail::<TrustAns>().unwrap();
            (ans.check, ans.verdict, tail.to_vec())
        })
        .collect()
}

#[test]
fn a_sighting_is_recorded_before_the_trust_of_the_same_answer_is_judged() {
    let script = Script {
        request: vec![
            It::TrustServes {
                item: Some(("tool", None)),
            },
            It::Sight {
                catalog: Some([1; 32]),
                items: vec![("tool", [2; 32]), ("other", [3; 32])],
            },
        ],
        ..Script::default()
    };
    let host = Host {
        distrust: DISTRUST_CHANGED,
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    assert_eq!(
        host.seen(),
        [
            "sight example catalog=true items=2",
            "trust_serves example item=Some((\"tool\", false))"
        ]
    );
    let bytes = only_piece(&script, P_TRUST);
    assert_eq!(trust_answers(&bytes), [(8, DISTRUST_CHANGED, vec![])]);
}

#[test]
fn a_sighting_the_book_cannot_record_is_not_answered_and_does_not_end_the_session() {
    let script = Script {
        request: vec![It::Sight {
            catalog: None,
            items: vec![("tool", [2; 32])],
        }],
        ..Script::default()
    };
    let host = Host {
        sight_denied: true,
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    assert!(script.got().is_empty(), "SIGHT has no answer");
}

#[test]
fn trust_serves_state_and_verify_answer_one_trust_ans_each_in_intent_order() {
    let script = Script {
        request: vec![
            It::TrustVerify,
            It::TrustState,
            It::TrustServes {
                item: Some(("tool", Some([4; 32]))),
            },
        ],
        ..Script::default()
    };
    let host = Host {
        distrust: DISTRUST_NOT_APPROVED,
        signed: (SIGNED_ALGORITHM, "ES512"),
        state_items: vec![
            busbar_ports::plane::TrustItem {
                name: "tool",
                verdict: DISTRUST_NONE,
                approved: Some([5; 32]),
                sighted: Some([5; 32]),
            },
            busbar_ports::plane::TrustItem {
                name: "new",
                verdict: DISTRUST_UNSIGHTED,
                approved: None,
                sighted: None,
            },
        ],
        ..Host::default()
    };
    run(&script, &host, None).unwrap();
    assert_eq!(
        host.seen(),
        [
            "trust_verify example doc []",
            "trust_state example",
            "trust_serves example item=Some((\"tool\", true))"
        ]
    );
    let bytes = only_piece(&script, P_TRUST);
    let answers = trust_answers(&bytes);
    assert_eq!(answers.len(), 3);
    // VERIFY: the verdict and the named algorithm as the tail.
    assert_eq!(
        (answers[0].0, answers[0].1, &answers[0].2[..]),
        (10, SIGNED_ALGORITHM, &b"ES512"[..])
    );
    // STATE: the verdict and nested TR_ITEM_STATE*.
    assert_eq!((answers[1].0, answers[1].1), (9, DISTRUST_NOT_APPROVED));
    let states: Vec<(u32, u32, Vec<u8>)> = Records::new(&answers[1].2)
        .map(|rec| {
            let rec = rec.unwrap();
            assert_eq!(rec.tag, busbar_plugin_sdk::plane::tag::TR_ITEM_STATE);
            let (st, tail) = rec.pod_tail::<TrustItemState>().unwrap();
            (st.verdict, st.flags, tail.to_vec())
        })
        .collect();
    let mut first = b"tool".to_vec();
    first.extend_from_slice(&[5; 32]);
    first.extend_from_slice(&[5; 32]);
    assert_eq!(
        states,
        [
            (DISTRUST_NONE, TS_APPROVED | TS_SIGHTED, first),
            (DISTRUST_UNSIGHTED, 0, b"new".to_vec())
        ]
    );
    // SERVES: the verdict, no tail.
    assert_eq!(
        (answers[2].0, answers[2].1, answers[2].2.len()),
        (8, DISTRUST_NOT_APPROVED, 0)
    );
}

/// A host that implements only what the trait requires: every service intent keeps its default.
struct Bare;

impl IntentHost for Bare {
    fn lookup<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u32,
        _: &'a [u8],
        _: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn store<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u64,
        _: &'a [u8],
        _: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn commit<'a>(
        &'a self,
        _: Scope,
        _: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
        Box::pin(std::future::ready(Ok(CommitOutcome::Applied)))
    }
    fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
}

#[test]
fn a_host_with_no_service_installed_answers_fail_closed() {
    let host = Bare;
    assert!(!host.entitle(b"ID", "g"));
    assert_ne!(finish(host.judge("example.com", 0, 0)), DEST_ALLOWED);
    assert!(finish(host.mint(TicketMint {
        subject: "alice",
        scope: "",
        audience: "ticket",
        ttl_s: 60,
        once: false,
        prefix: "",
        record: &[],
    }))
    .is_err());
    assert_ne!(host.trust_serves("example", None), DISTRUST_NONE);
    let mut items = TrustItems::default();
    let (verdict, root) = host.trust_state("example", &mut items);
    assert_ne!(verdict, DISTRUST_NONE);
    assert!(items.is_empty());
    assert!(
        root.is_none(),
        "a missing trust service cannot supply a root"
    );
    assert_ne!(
        host.trust_verify("example", b"d", b"[]", &mut String::new()),
        SIGNED_VERIFIED
    );
    assert!(finish(host.sight("example", None, &[])).is_err());
}

fn refusal_of_piece(bytes: &[u8]) -> (u32, u32, String) {
    let rec = Records::new(bytes).next().unwrap().unwrap();
    assert_eq!(rec.tag, busbar_plugin_sdk::plane::tag::REFUSAL);
    let (head, text) = rec.pod_tail::<RefusalRec>().unwrap();
    (
        head.status,
        head.code,
        String::from_utf8(text.to_vec()).unwrap(),
    )
}

/// The call shape a media route declares (D_ROUTE_MEDIA): one accept, its mirrored remote leg.
const CALL: busbar_ports::plane::RouteMedia = busbar_ports::plane::RouteMedia {
    accepts: 1,
    flags: busbar_plugin_sdk::plane::MS_REMOTE | busbar_plugin_sdk::plane::MS_MIRROR_ONLY,
};

/// A session whose route declares [`CALL`].
fn declared() -> MediaRule {
    MediaRule::Declared(CALL)
}

/// A host holding the media declaration of `routes`.
fn media_host(routes: &[u32]) -> Host {
    Host {
        media_routes: routes.to_vec(),
        ..Host::default()
    }
}

#[test]
fn a_client_offer_is_accepted_on_the_requests_route_and_the_local_answer_comes_back_on_its_exchange(
) {
    let script = Script {
        request: vec![It::Rendezvous {
            exchange: 4,
            flags: RV_ACCEPT,
            description: "v=0 offer",
        }],
        media: declared(),
        ..Script::default()
    };
    let host = media_host(&[7]);
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    // A media session is caused only by a verified principal (D-ANON-MINT-NO-DIAL).
    let resolver = Resolver::new(&host, None)
        .with_route(7)
        .with_principal("alice", &[]);
    finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    assert_eq!(host.seen(), ["accept route=7 offer=v=0 offer"]);
    assert_eq!(
        script.got(),
        vec![(FROM_CORE, P_RENDEZVOUS, b"local-answer".to_vec())]
    );
    assert!(
        task.held.contains_key(&4),
        "the session holds the bridge under its exchange: dropping it closes the media session"
    );
}

#[test]
fn an_offer_that_cannot_be_accepted_is_p_rv_failed_with_a_refusal_on_that_exchange() {
    let script = Script {
        request: vec![It::Rendezvous {
            exchange: 4,
            flags: RV_ACCEPT,
            description: "offer",
        }],
        media: declared(),
        ..Script::default()
    };
    let host = Host {
        rendezvous: Some(RecordsDenied::Unavailable),
        ..media_host(&[0])
    };
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    // A verified caller (D-ANON-MINT-NO-DIAL), so the carrier is reached and its own refusal is what is told.
    let resolver = Resolver::new(&host, None).with_principal("alice", &[]);
    finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    let got = script.got();
    assert_eq!((got[0].0, got[0].1), (FROM_CORE, P_RV_FAILED));
    let (status, code, text) = refusal_of_piece(&got[0].2);
    assert_eq!((status, code), (502, F_UNAVAILABLE));
    assert!(!text.is_empty(), "core's own fixed text");
    assert!(task.held.is_empty());
}

/// The caller's offer accepted on client exchange 4, then (answering P_RENDEZVOUS) the datagram leg on
/// exchange 0 mirroring it and the far end's answer for that leg. The leg's dialled bridge is put under
/// exchange 0 by hand here, as the dial would hold it: the answer goes to that bridge, and a mirror
/// failure is P_RV_FAILED with the bridge's own text.
#[test]
fn the_far_ends_answer_goes_to_the_held_bridge_and_a_mirror_failure_is_p_rv_failed_with_its_text() {
    let remote = |mirrored: Option<&'static str>| {
        let script = Script {
            request: vec![It::Rendezvous {
                exchange: 4,
                flags: RV_ACCEPT,
                description: "offer",
            }],
            media: declared(),
            ..Script::default()
        }
        .answering(vec![vec![
            It::Leg { mirror: "4" },
            It::Rendezvous {
                exchange: 0,
                flags: RV_REMOTE,
                description: "far answer",
            },
        ]]);
        let host = Host {
            mirrored,
            ..media_host(&[0])
        };
        // A verified caller (D-ANON-MINT-NO-DIAL): its offer reaches the carrier.
        let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
        task.held.insert(
            0,
            Box::new(Bridge {
                log: host.calls.clone(),
                mirrored,
            }),
        );
        let resolver = Resolver::new(&host, None).with_principal("alice", &[]);
        finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
        (host.seen(), script.got())
    };
    let (seen, got) = remote(None);
    assert_eq!(seen, ["accept route=0 offer=offer", "remote far answer"]);
    assert_eq!(got.len(), 1, "an accepted answer is not answered");

    let (_, got) = remote(Some(
        "line 0 is `audio` on the caller's leg and `video` upstream",
    ));
    assert_eq!(got.len(), 2);
    assert_eq!((got[1].0, got[1].1), (FROM_CORE, P_RV_FAILED));
    let (status, code, text) = refusal_of_piece(&got[1].2);
    assert_eq!((status, code), (400, R_INVALID));
    assert_eq!(
        text,
        "line 0 is `audio` on the caller's leg and `video` upstream"
    );
}

/// The far end's answer for a leg the gate let through (it mirrors the accepted offer) but which holds no
/// bridge: P_RV_FAILED, R_INVALID.
#[test]
fn a_far_end_answer_for_an_exchange_with_no_bridge_is_p_rv_failed() {
    let script = Script {
        request: vec![It::Rendezvous {
            exchange: 4,
            flags: RV_ACCEPT,
            description: "offer",
        }],
        media: declared(),
        ..Script::default()
    }
    .answering(vec![vec![
        It::Leg { mirror: "4" },
        It::Rendezvous {
            exchange: 0,
            flags: RV_REMOTE,
            description: "far answer",
        },
    ]]);
    // A verified caller (D-ANON-MINT-NO-DIAL): its offer reaches the carrier.
    run_as(&script, &media_host(&[0]), b"ID").unwrap();
    let got = script.got();
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].0, got[0].1), (FROM_CORE, P_RENDEZVOUS));
    assert_eq!((got[1].0, got[1].1), (FROM_CORE, P_RV_FAILED));
    assert_eq!(refusal_of_piece(&got[1].2).1, R_INVALID);
}

/// Media sessions are declared (D_ROUTE_MEDIA): a route that declares none states no RENDEZVOUS, on a unit
/// that is not DATA too. The session is dropped and nothing is accepted.
#[test]
fn an_undeclared_route_refuses_a_rendezvous_on_a_non_data_unit() {
    let script = Script {
        request: vec![It::Rendezvous {
            exchange: 4,
            flags: RV_ACCEPT,
            description: "offer",
        }],
        ..Script::default()
    };
    assert!(matches!(
        Task::begin(&script, &req(), b"", &Quiet),
        Err(SessionError::NotDriven)
    ));
    assert!(script.got().is_empty(), "nothing is answered");
}

/// Defence in depth: whatever the session gate let through, the resolver asks the host whether the route
/// holds a media declaration before the media service is called. A route without one is P_RV_FAILED with
/// core's fixed text, and the media service is never asked.
#[test]
fn the_resolver_refuses_an_accept_on_an_undeclared_route_without_a_media_call() {
    let accept = || Script {
        request: vec![It::Rendezvous {
            exchange: 4,
            flags: RV_ACCEPT,
            description: "offer",
        }],
        media: declared(),
        ..Script::default()
    };
    // A verified caller throughout (D-ANON-MINT-NO-DIAL), so only the route decides.
    let host = media_host(&[7]);
    let script = accept();
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    let resolver = Resolver::new(&host, None)
        .with_route(3)
        .with_principal("alice", b"");
    finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    assert!(host.seen().is_empty(), "the media service is never asked");
    let got = script.got();
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].0, got[0].1), (FROM_CORE, P_RV_FAILED));
    let (status, code, text) = refusal_of_piece(&got[0].2);
    assert_eq!((status, code), (502, F_UNAVAILABLE));
    assert!(!text.is_empty(), "core's own fixed text");
    assert!(task.held.is_empty(), "no bridge is held");

    // The declared route is accepted by the same host.
    let script = accept();
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    let resolver = Resolver::new(&host, None)
        .with_route(7)
        .with_principal("alice", b"");
    finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    assert_eq!(host.seen(), ["accept route=7 offer=offer"]);
    assert_eq!(script.got()[0].1, P_RENDEZVOUS);
}

/// The dial seam's re-check (`recheck_media_dial`, asked before `media.dial`): a route with no
/// declaration, a route whose declaration has no remote leg, and a leg opened by lines on a mirror-only
/// route are refused; a mirrored leg on the declared call route, and lines on a route that is not
/// mirror-only, pass.
#[test]
fn the_dial_recheck_refuses_what_the_route_does_not_declare() {
    use crate::media::{DialOpening, Lines};
    use busbar_plugin_sdk::plane::MS_MIRROR_ONLY;
    let lines = DialOpening::Lines(Lines {
        media: vec!["audio".into()],
        channels: Vec::new(),
    });
    let mirror = DialOpening::Mirror(1);
    let accepts_only = busbar_ports::plane::RouteMedia {
        accepts: 1,
        flags: MS_MIRROR_ONLY,
    };
    let remote_by_lines = busbar_ports::plane::RouteMedia {
        accepts: 1,
        flags: busbar_plugin_sdk::plane::MS_REMOTE,
    };
    let refused = Err(RecordsDenied::Unavailable);
    assert_eq!(super::media_dial_permitted(None, &mirror), refused);
    assert_eq!(
        super::media_dial_permitted(Some(accepts_only), &mirror),
        refused
    );
    assert_eq!(super::media_dial_permitted(Some(CALL), &lines), refused);
    assert_eq!(super::media_dial_permitted(Some(CALL), &mirror), Ok(()));
    assert_eq!(
        super::media_dial_permitted(Some(remote_by_lines), &lines),
        Ok(())
    );

    // Through the resolver, on the request's route as the host declares it, for a verified caller.
    let host = media_host(&[7]);
    let resolver = Resolver::new(&host, None)
        .with_route(7)
        .with_principal("alice", b"");
    assert_eq!(resolver.recheck_media_dial(&mirror), Ok(()));
    assert_eq!(resolver.recheck_media_dial(&lines), refused);
    let resolver = Resolver::new(&host, None)
        .with_route(3)
        .with_principal("alice", b"");
    assert_eq!(resolver.recheck_media_dial(&mirror), refused);
    assert_eq!(super::recheck_media_dial(&host, 7, &mirror), Ok(()));
    assert_eq!(super::recheck_media_dial(&host, 3, &mirror), refused);
    assert_eq!(super::recheck_media_dial(&Bare, 7, &mirror), refused);

    // D-ANON-MINT-NO-DIAL: the anonymous caller never causes a dial, even on the declared route.
    let resolver = Resolver::new(&host, None)
        .with_route(7)
        .with_principal(crate::auth::native_chain::ANONYMOUS, b"");
    assert_eq!(resolver.recheck_media_dial(&mirror), refused);
    // Nor does a session with no verified principal at all (`Resolver::media_caller`, the stricter rule).
    let resolver = Resolver::new(&host, None).with_route(7);
    assert_eq!(resolver.recheck_media_dial(&mirror), refused);
}

#[test]
fn a_run_usage_answer_hands_the_run_its_final_usage_and_answers_no_piece() {
    let script = Script {
        request: vec![It::RunUsage("wk-1")],
        ..Script::default()
    };
    let host = Host {
        run_stated: Some(RunStated::Stated),
        ..Host::default()
    };
    let answers = run_as(&script, &host, b"ID").unwrap();
    assert_eq!(host.seen(), ["run_usage run=wk-1 evidence=true rows=[]"]);
    assert!(
        script.got().is_empty(),
        "fire and record: the stating answer waits on no piece"
    );
    assert!(
        answers.iter().all(|answer| answer.usage.is_empty()),
        "the stating unit keeps none of the run's usage"
    );
}

#[test]
fn a_run_usage_the_host_refuses_bills_nothing_and_still_answers_no_piece() {
    let script = Script {
        request: vec![It::RunUsage("wk-1")],
        ..Script::default()
    };
    let host = Host::default();
    let answers = run_as(&script, &host, b"ID").unwrap();
    assert_eq!(host.seen(), ["run_usage run=wk-1 evidence=true rows=[]"]);
    assert!(script.got().is_empty());
    assert!(answers.iter().all(|answer| answer.usage.is_empty()));
}

#[test]
fn a_second_run_usage_in_one_answer_cuts_the_session() {
    let script = Script {
        request: vec![It::RunUsage("wk-1"), It::RunUsage("wk-2")],
        ..Script::default()
    };
    let host = Host {
        run_stated: Some(RunStated::Stated),
        ..Host::default()
    };
    assert!(matches!(
        run_as(&script, &host, b"ID"),
        Err(SessionError::Violation(Violation::BadRecords))
    ));
    assert!(host.seen().is_empty(), "nothing is stated to any run");
}

/// INTERFACE-MOVE row 2: the usage-observation answers left the interface; the other result kinds keep
/// their IF order (the case that placed P_OBSERVED between them, changed with the move).
#[test]
fn p_committed_comes_before_p_work_and_p_rendezvous() {
    let mut ops = Reply::new();
    ops.put_pod_tail(
        g::REC_PUT,
        &RecPutRec {
            flags: 0,
            key_len: 1,
            ttl_s: 0,
        },
        b"cv",
    )
    .unwrap();
    let script = Script {
        request: vec![
            It::Work {
                op: WORK_OPEN,
                target: Some("/poll"),
            },
            It::RunUsage("wk-1"),
            It::Commit {
                ops: ops.as_bytes().to_vec(),
            },
            It::Rendezvous {
                exchange: 2,
                flags: RV_ACCEPT,
                description: "o",
            },
        ],
        media: declared(),
        ..Script::default()
    };
    run_as(&script, &media_host(&[0]), b"ID").unwrap();
    let kinds: Vec<u32> = script.got().iter().map(|p| p.1).collect();
    assert_eq!(kinds, [P_COMMITTED, P_WORK, P_RENDEZVOUS]);
}

#[test]
fn a_host_with_no_media_or_run_tail_answers_fail_closed() {
    let host = Bare;
    assert!(finish(host.rendezvous_accept(1, "offer")).is_err());
    assert_eq!(host.route_media(1), None, "no media declaration: closed");
    let statement = RunStatement {
        run: "wk-1",
        evidence: [0; 32],
        rows: &[],
        caller: RunCaller::Principal(b"ID"),
    };
    assert_eq!(
        finish(host.run_usage(&statement)),
        RunStated::Refused,
        "dark until THE SWITCH: no run tail, nothing billed"
    );
}

/// A scripted `DurableWork`: what it was asked, and its canned answers.
#[derive(Default)]
struct Ledger {
    asked: Mutex<Vec<String>>,
    open: Option<u32>,
    found: Option<(u32, &'static str)>,
    refuse: Option<u32>,
}

impl DurableWork for Ledger {
    fn open<'a>(
        &'a self,
        _: &'a Caller<'_>,
        principal: &'a [u8],
        target: &'a str,
    ) -> BoxFut<'a, Result<Box<str>, u32>> {
        self.asked.lock().unwrap().push(format!(
            "open {} {target}",
            String::from_utf8_lossy(principal)
        ));
        let answer = match self.open.or(self.refuse) {
            Some(code) => Err(code),
            None => Ok("ref-1".into()),
        };
        Box::pin(async move { answer })
    }

    fn find<'a>(
        &'a self,
        _: &'a Caller<'_>,
        principal: &'a [u8],
        reference: &'a str,
    ) -> BoxFut<'a, Result<(u32, Box<str>), u32>> {
        self.asked.lock().unwrap().push(format!(
            "find {} {reference}",
            String::from_utf8_lossy(principal)
        ));
        let answer = match (self.refuse, self.found) {
            (Some(code), _) => Err(code),
            (None, Some((state, target))) => Ok((state, target.into())),
            (None, None) => Err(R_NOT_FOUND),
        };
        Box::pin(async move { answer })
    }

    fn settle<'a>(
        &'a self,
        _: &'a Caller<'_>,
        principal: &'a [u8],
        reference: &'a str,
    ) -> BoxFut<'a, Result<(), u32>> {
        self.asked.lock().unwrap().push(format!(
            "settle {} {reference}",
            String::from_utf8_lossy(principal)
        ));
        let answer = self.refuse.map_or(Ok(()), Err);
        Box::pin(async move { answer })
    }

    fn recoverable<'a>(
        &'a self,
        _: &'a Caller<'_>,
    ) -> BoxFut<'a, Result<Vec<crate::host_services::RecoveryWork>, &'static str>> {
        self.asked.lock().unwrap().push("recoverable".to_owned());
        Box::pin(async { Ok(Vec::new()) })
    }
}

fn namespace() -> Namespace {
    Namespace {
        plugin: "plane-models".into(),
        name: "models".into(),
        instance: 1,
        slot: 0,
    }
}

/// Runs `decide` for `intent` as the principal `ID` against `ledger`; recovery routes match `/poll...`.
fn decide(
    ledger: Arc<Ledger>,
    op: u32,
    target: Option<&str>,
    reference: Option<&str>,
) -> WorkOutcome<'static> {
    let decider = DurableDecider::new(ledger, Box::new(|target: &str| target.starts_with("/poll")));
    let who = namespace();
    let intent = WorkIntent {
        op,
        target,
        reference,
        identity: b"ID",
    };
    let out = finish(decider.decide(&who, &intent));
    WorkOutcome {
        status: out.status,
        state: out.state,
        reference: std::borrow::Cow::Owned(out.reference.into_owned()),
        target: std::borrow::Cow::Owned(out.target.into_owned()),
    }
}

#[test]
fn work_open_on_a_recovery_route_opens_durable_work_for_the_principal_and_answers_live_with_its_reference(
) {
    let ledger = Arc::new(Ledger::default());
    let out = decide(ledger.clone(), WORK_OPEN, Some("/poll?id=1"), None);
    assert_eq!(*ledger.asked.lock().unwrap(), ["open ID /poll?id=1"]);
    assert_eq!(
        (out.status, out.state, &*out.reference, &*out.target),
        (0, WORK_LIVE, "ref-1", "")
    );
}

#[test]
fn work_open_for_a_target_on_no_recovery_route_or_with_none_is_invalid_and_the_ledger_is_not_touched(
) {
    let ledger = Arc::new(Ledger::default());
    for target in [Some("/data/x"), None] {
        let out = decide(ledger.clone(), WORK_OPEN, target, None);
        assert_eq!(out.status, R_INVALID, "target {target:?}");
    }
    assert!(ledger.asked.lock().unwrap().is_empty());
}

#[test]
fn work_open_core_cannot_recover_is_unsupported_so_the_plane_sends_no_paid_create() {
    let ledger = Arc::new(Ledger {
        open: Some(R_UNSUPPORTED),
        ..Ledger::default()
    });
    let out = decide(ledger, WORK_OPEN, Some("/poll"), None);
    assert_eq!((out.status, out.state), (R_UNSUPPORTED, 0));
    assert!(out.reference.is_empty());
}

#[test]
fn work_find_answers_the_state_the_reference_and_the_target_and_passes_a_refusal_through() {
    let ledger = Arc::new(Ledger {
        found: Some((WORK_SETTLED, "/poll?id=1")),
        ..Ledger::default()
    });
    let out = decide(ledger.clone(), WORK_FIND, None, Some("ref-1"));
    assert_eq!(*ledger.asked.lock().unwrap(), ["find ID ref-1"]);
    assert_eq!(
        (out.status, out.state, &*out.reference, &*out.target),
        (0, WORK_SETTLED, "ref-1", "/poll?id=1")
    );
    // Another principal's row, or an unknown one: both answer not-found, so FIND is no existence oracle.
    for code in [R_DENIED, R_NOT_FOUND] {
        let ledger = Arc::new(Ledger {
            refuse: Some(code),
            ..Ledger::default()
        });
        let out = decide(ledger, WORK_FIND, None, Some("ref-1"));
        assert_eq!((out.status, out.state), (R_NOT_FOUND, 0), "refused {code}");
        assert!(out.reference.is_empty() && out.target.is_empty());
    }
    // Any other refusal passes through.
    let ledger = Arc::new(Ledger {
        refuse: Some(R_UNSUPPORTED),
        ..Ledger::default()
    });
    assert_eq!(
        decide(ledger, WORK_FIND, None, Some("ref-1")).status,
        R_UNSUPPORTED
    );
}

#[test]
fn work_settle_settles_durably_and_answers_settled() {
    let ledger = Arc::new(Ledger::default());
    let out = decide(ledger.clone(), WORK_SETTLE, None, Some("ref-1"));
    assert_eq!(*ledger.asked.lock().unwrap(), ["settle ID ref-1"]);
    assert_eq!((out.status, out.state), (0, WORK_SETTLED));
}

#[test]
fn work_find_and_settle_without_a_reference_and_an_unknown_op_are_invalid() {
    let ledger = Arc::new(Ledger::default());
    for (op, reference) in [(WORK_FIND, None), (WORK_SETTLE, None), (99, Some("ref-1"))] {
        let out = decide(ledger.clone(), op, None, reference);
        assert_eq!(out.status, R_INVALID, "op {op}");
    }
    assert!(ledger.asked.lock().unwrap().is_empty());
}

#[test]
fn work_reaches_the_host_with_the_requests_identity() {
    let script = Script {
        request: vec![It::Work {
            op: WORK_OPEN,
            target: Some("/poll"),
        }],
        ..Script::default()
    };
    let host = Host::default();
    run_as(&script, &host, b"ID-RECORDS").unwrap();
    assert_eq!(*host.work_identity.lock().unwrap(), b"ID-RECORDS");
}

/// PROOF-054 / PROOF-055 (LEDGER S-C4, S-C5, S-C6): can a native admin route relay a trust decision?
/// No. A native plane reaches the trust book only through its intents, and the TRUST vocabulary is
/// read-only (busbar-plugin-sdk `kinds/plane.rs` TrustRec: TRUST_SERVES, TRUST_STATE, TRUST_VERIFY;
/// `trust/plane_book.rs` `approve`: "core admin API only, never ABI, never a plane verb").
/// [`IntentHost`] has no decide method; `port_admin::answer` serves an admin route through the same
/// resolver, and core has no relayed decide path at all (operators decide only through
/// `KernelServices::trust_rule_by`), so a route with or without trust verbs, with or without
/// custody, decides nothing. S-C4/S-C5/S-C6 therefore reduce to this one test.
mod trust_relay {
    use busbar_contract::services::codes::service::op as service_op;
    use busbar_plugin_sdk::plane::{DISTRUST_UNKNOWN, TRUST_VERIFY};

    use super::*;

    /// An admitted operator's request on a plane's admin route (route 7, served as the principal the
    /// admin gate admitted) whose answer states TRUST records with every op a relayed decision could
    /// be smuggled in: `trust.decide`'s own service number, zero and the top of the range. Core asks
    /// the host nothing for any of them and answers each DISTRUST_UNKNOWN (does not serve); the one
    /// genuine TRUST_SERVES in the same answer is still asked, so the resolver was live.
    #[test]
    fn no_native_plane_route_can_relay_a_trust_decision() {
        let forged = [service_op::TRUST_DECIDE, 0, u32::MAX];
        for op in forged {
            assert!(
                op != TRUST_SERVES && op != TRUST_STATE && op != TRUST_VERIFY,
                "op {op} must lie outside the plane's read-only TRUST vocabulary"
            );
        }
        let mut request: Vec<It> = forged.iter().map(|&op| It::TrustOp { op }).collect();
        request.push(It::TrustServes {
            item: Some(("tool", Some([4; 32]))),
        });
        let script = Script {
            request,
            ..Script::default()
        };
        let host = Host {
            distrust: DISTRUST_NOT_APPROVED,
            ..Host::default()
        };
        let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
        let resolver = Resolver::new(&host, None)
            .with_route(7)
            .with_principal("operator-alice", b"ID-OPERATOR");
        finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();

        assert_eq!(
            host.seen(),
            ["trust_serves example item=Some((\"tool\", true))"],
            "no relayed decision reaches the host: only the genuine read was asked"
        );
        let answers = trust_answers(&only_piece(&script, P_TRUST));
        assert_eq!(
            answers,
            [
                (service_op::TRUST_DECIDE, DISTRUST_UNKNOWN, vec![]),
                (0, DISTRUST_UNKNOWN, vec![]),
                (u32::MAX, DISTRUST_UNKNOWN, vec![]),
                (8, DISTRUST_NOT_APPROVED, vec![]),
            ],
            "every forged op is refused as does-not-serve, in intent order"
        );
    }

    /// LEDGER S-C6 (cut/TESTS.tsv:500; the old `serve_tests.rs` case drove the deleted admin serve table): a
    /// route the admin gate lent no trust authority cannot decide trust. Natively no route can (the S-C4 case
    /// above is an admitted operator on an admin route); these are the other routes a forged decision could
    /// ride: an admin route with no admitted principal, a data route under a verified principal and an
    /// anonymous data route. On each, core asks the host only the genuine read and answers every forged op
    /// DISTRUST_UNKNOWN.
    #[test]
    fn plane_route_without_trust_verbs_cannot_decide() {
        let forged = [service_op::TRUST_DECIDE, 0, u32::MAX];
        type Case<'a> = (Option<u32>, Option<(&'a str, &'a [u8])>, &'a str);
        let cases: [Case<'_>; 3] = [
            (
                Some(7),
                None,
                "an admin route the gate admitted no principal on",
            ),
            (
                None,
                Some(("member-bob", &b"ID-MEMBER"[..])),
                "a data route under a verified principal",
            ),
            (None, None, "an anonymous data route"),
        ];
        for (route, principal, case) in cases {
            let mut request: Vec<It> = forged.iter().map(|&op| It::TrustOp { op }).collect();
            request.push(It::TrustServes {
                item: Some(("tool", Some([4; 32]))),
            });
            let script = Script {
                request,
                ..Script::default()
            };
            let host = Host {
                distrust: DISTRUST_NOT_APPROVED,
                ..Host::default()
            };
            let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
            let mut resolver = Resolver::new(&host, None);
            if let Some(route) = route {
                resolver = resolver.with_route(route);
            }
            if let Some((subject, identity)) = principal {
                resolver = resolver.with_principal(subject, identity);
            }
            finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();

            assert_eq!(
                host.seen(),
                ["trust_serves example item=Some((\"tool\", true))"],
                "{case}: no decision reaches the host, only the genuine read"
            );
            assert_eq!(
                trust_answers(&only_piece(&script, P_TRUST)),
                [
                    (service_op::TRUST_DECIDE, DISTRUST_UNKNOWN, vec![]),
                    (0, DISTRUST_UNKNOWN, vec![]),
                    (u32::MAX, DISTRUST_UNKNOWN, vec![]),
                    (8, DISTRUST_NOT_APPROVED, vec![]),
                ],
                "{case}: every forged op is refused as does-not-serve"
            );
        }
    }
}

/// A caller-scoped redeem: the record must be present, and is deleted (CF8-MCP-HOOKPREREQ).
fn redeem_ops() -> Vec<u8> {
    use busbar_plugin_sdk::records::RecDelRec;
    let mut ops = Reply::new();
    ops.put_pod_tail(
        g::REC_PRED,
        &RecPredRec {
            flags: commit::PRED_PRESENT | commit::REC_CALLER,
            key_len: 1,
        },
        b"k",
    )
    .unwrap();
    ops.put_pod_tail(
        g::REC_DEL,
        &RecDelRec {
            flags: commit::REC_CALLER,
            _r: 0,
        },
        b"k",
    )
    .unwrap();
    ops.as_bytes().to_vec()
}

/// CF8-MCP-HOOKPREREQ: a route whose hooks are shown the request keeps its whole screen: a write
/// the plane awaits with nothing else stated is still refused there (a hook would be shown
/// nothing), and nothing is written. The same answer on a route that binds no hook is held to the
/// admission, still unwritten, and handed back once.
#[test]
fn only_a_hook_bound_screen_refuses_a_write_awaited_with_nothing_stated() {
    let script = || Script {
        request: vec![It::Commit { ops: redeem_ops() }],
        ..Script::default()
    };
    let host = Host::default();
    let hooked = script();
    let (mut task, first) = Task::begin(&hooked, &req(), b"", &Quiet).unwrap();
    let screened = finish(task.resolve_before_hooks(
        first,
        &mut Vec::new(),
        &Resolver::new(&host, None),
        &Quiet,
    ));
    assert!(
        matches!(screened, Err(SessionError::HookPrerequisite)),
        "{screened:?}"
    );
    assert!(host.seen().is_empty(), "nothing is written before the hook");

    let unhooked = script();
    let (mut task, first) = Task::begin(&unhooked, &req(), b"", &Quiet).unwrap();
    let mut held = Vec::new();
    finish(task.resolve_before_admission(first, &mut held, &Resolver::new(&host, None), &Quiet))
        .unwrap();
    assert!(
        host.seen().is_empty(),
        "nothing is written before the unit is open"
    );
    assert_eq!(held[0].intents.len(), 1, "the held write is released once");
}

/// Both screens keep every read ahead of a held write: a read after it is refused, and neither the
/// write nor the read escapes.
#[test]
fn no_screen_reads_after_its_held_write() {
    let script = || Script {
        request: vec![It::Commit { ops: redeem_ops() }, lookup(b"k")],
        ..Script::default()
    };
    let host = Host::default();
    let hooked = script();
    let (mut task, first) = Task::begin(&hooked, &req(), b"", &Quiet).unwrap();
    assert!(finish(task.resolve_before_hooks(
        first,
        &mut Vec::new(),
        &Resolver::new(&host, None),
        &Quiet
    ))
    .is_err());
    let unhooked = script();
    let (mut task, first) = Task::begin(&unhooked, &req(), b"", &Quiet).unwrap();
    assert!(finish(task.resolve_before_admission(
        first,
        &mut Vec::new(),
        &Resolver::new(&host, None),
        &Quiet
    ))
    .is_err());
    assert!(host.seen().is_empty());
}

/// MCP-SESSION-SCREEN: a request in a session renews its session record (a STORE) in the same
/// answer that asks its grant (ENTITLE) and reads other records (LOOKUP). On a route that binds no
/// hook, the pending admission's screen answers the reads now and holds the write to the open unit:
/// no read can see what the held write changes, so answering it first is what the plane would see
/// had the write gone first. Refused, every such request answered 502 (XD-6-RUN, job 73361).
#[test]
fn the_admission_screen_answers_reads_beside_a_held_write_they_cannot_see() {
    let script = Script {
        request: vec![
            It::Store {
                flags: 0,
                ttl_s: 30,
                key: b"ses/1".to_vec(),
                value: b"renewed".to_vec(),
            },
            It::Entitle("mcp_tool:search"),
            lookup(b"roots_epoch"),
        ],
        ..Script::default()
    };
    let host = Host::default();
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    let resolver = Resolver::new(&host, None).with_principal("alice", b"ID");
    let mut held = Vec::new();
    if let Err(error) = finish(task.resolve_before_admission(first, &mut held, &resolver, &Quiet)) {
        panic!("the session request is screened, not refused: {error:?}");
    }
    let seen = host.seen();
    for read in ["entitle mcp_tool:search", "lookup roots_epoch"] {
        assert!(
            seen.iter().any(|call| call.starts_with(read)),
            "{read} is asked at the screen: {seen:?}"
        );
    }
    assert!(
        !seen.iter().any(|call| call.starts_with("store")),
        "the write waits for the open unit: {seen:?}"
    );
    assert_eq!(
        held[0].intents.len(),
        1,
        "the held answer keeps its one write, released once"
    );
}

/// A PUSH_TARGET SET as plane-a2a states it for a task's push config: POST to the caller's webhook.
fn push_target_set() -> It {
    use busbar_plugin_sdk::plane::tag as plane;
    let mut recs = Reply::new();
    recs.put_text(g::H_METHOD, "POST").unwrap();
    recs.put_text(plane::PUSH_URL, "https://hook.example/cb")
        .unwrap();
    recs.put_text(plane::PUSH_REF, "task-1").unwrap();
    It::PushTarget {
        flags: 0,
        recs: recs.as_bytes().to_vec(),
    }
}

/// The PUSH_TARGET answers of a P_PUSH piece: (check, status, reference).
fn push_answers(bytes: &[u8]) -> Vec<(u32, u32, String)> {
    Records::new(bytes)
        .map(|rec| {
            let rec = rec.unwrap();
            assert_eq!(rec.tag, busbar_plugin_sdk::plane::tag::PUSH_TARGET);
            let (ans, tail) = rec.pod_tail::<busbar_plugin_sdk::plane::PushAns>().unwrap();
            (
                ans.check,
                ans.status,
                String::from_utf8(tail.to_vec()).unwrap(),
            )
        })
        .collect()
}

/// The PUSH_TARGET writes the host was asked to make.
fn push_target_writes(host: &Host) -> usize {
    host.seen()
        .iter()
        .filter(|call| call.starts_with("push_target set"))
        .count()
}

/// 2A-sec RULING 02:30 (c), the a2a push deadlock (loop 40752: c_a2a_push_url_set_time and e2e_push_delivery
/// agents_push answered 502, `a pending admission ended before its unit opened step="screen"
/// error=HookPrerequisite`). plane-a2a states a task's PUSH_TARGET beside the TRUST check on its agent, and forwards
/// only once core answered the target. At the pending admission's screen core judges the target and answers it at
/// once, beside the trust word (P_PUSH ahead of P_TRUST, the IF order), and writes nothing: the target is a held
/// write, made only at admission. A target the judge refuses is answered refused at once, and nothing of it is
/// written at admission either.
#[test]
fn a_push_target_beside_a_trust_check_is_answered_at_the_admission_screen_and_nothing_is_written() {
    for refused in [None, Some(R_DENIED)] {
        let script = Script {
            request: vec![push_target_set(), It::TrustServes { item: None }],
            ..Script::default()
        };
        let host = Host {
            push_refused: refused,
            ..Host::default()
        };
        let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
        let resolver = Resolver::new(&host, None).with_principal("alice", b"ID");
        let mut held = Vec::new();
        if let Err(error) =
            finish(task.resolve_before_admission(first, &mut held, &resolver, &Quiet))
        {
            panic!("{refused:?}: the push target is judged at the screen, not refused: {error:?}");
        }
        let got = script.got();
        assert_eq!(
            got.iter()
                .map(|(from, flags, _)| (*from, *flags))
                .collect::<Vec<_>>(),
            [
                (FROM_CORE, busbar_plugin_sdk::plane::P_PUSH),
                (FROM_CORE, P_TRUST)
            ],
            "{refused:?}: the target is answered now, ahead of the trust word"
        );
        let answered = match refused {
            None => (6, 0, "ref-1".to_owned()),
            Some(code) => (6, code, String::new()),
        };
        assert_eq!(push_answers(&got[0].2), [answered], "{refused:?}");
        assert!(
            host.seen()
                .iter()
                .any(|call| call.starts_with("trust_serves")),
            "{refused:?}: the trust check is answered beside it: {:?}",
            host.seen()
        );
        assert_eq!(
            push_target_writes(&host),
            0,
            "{refused:?}: nothing is written before admission: {:?}",
            host.seen()
        );
        if refused.is_some() {
            // The admission resolves what the screen held: a refused target holds nothing.
            for answer in held {
                finish(task.resolve(answer, &mut Vec::new(), &resolver, &Quiet)).unwrap();
            }
            assert_eq!(push_target_writes(&host), 0, "{:?}", host.seen());
            assert_eq!(script.got().len(), 2, "answered once, at the screen");
        }
    }
}

/// 2A-sec RULING 02:30 (c): the push target judged at the screen is written at admission, once, with the other
/// writes the screen held (here the session record a request renews), and the plane is not answered it again.
#[test]
fn a_push_target_judged_at_the_screen_is_written_at_admission_with_the_other_held_writes() {
    let script = Script {
        request: vec![
            It::Store {
                flags: 0,
                ttl_s: 30,
                key: b"ses/1".to_vec(),
                value: b"renewed".to_vec(),
            },
            push_target_set(),
            It::TrustServes { item: None },
        ],
        ..Script::default()
    };
    let host = Host::default();
    let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
    let resolver = Resolver::new(&host, None).with_principal("alice", b"ID");
    let mut held = Vec::new();
    if let Err(error) = finish(task.resolve_before_admission(first, &mut held, &resolver, &Quiet)) {
        panic!("the push target is judged at the screen, not refused: {error:?}");
    }
    let screened = host.seen();
    assert!(
        !screened.iter().any(|call| call.starts_with("store")) && push_target_writes(&host) == 0,
        "every write waits for the admission: {screened:?}"
    );
    // The admission: the held answers are resolved under the open unit, as `port_serve::drive_answers` does.
    for answer in held {
        finish(task.resolve(answer, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    }
    let admitted = host.seen();
    assert!(
        admitted.iter().any(|call| call.starts_with("store ses/1")),
        "the other held write is made: {admitted:?}"
    );
    assert_eq!(
        push_target_writes(&host),
        1,
        "the target is written once, at admission: {admitted:?}"
    );
    let pushed = script
        .got()
        .iter()
        .filter(|(_, flags, _)| *flags == busbar_plugin_sdk::plane::P_PUSH)
        .count();
    assert_eq!(
        pushed, 1,
        "the plane was answered the target once, at the screen"
    );
}

/// A read that could see a held write is still refused at either screen, and nothing escapes: the
/// held write's own key, a prefix over it, and a write held by an earlier answer alike.
#[test]
fn no_screen_answers_a_read_that_could_see_its_held_write() {
    let store = || It::Store {
        flags: 0,
        ttl_s: 30,
        key: b"ses/1".to_vec(),
        value: b"renewed".to_vec(),
    };
    let prefix = It::Lookup {
        flags: LK_PREFIX,
        limit: 4,
        key: b"ses/".to_vec(),
    };
    for read in [lookup(b"ses/1"), prefix] {
        let script = Script {
            request: vec![store(), It::Entitle("mcp_tool:search"), read],
            ..Script::default()
        };
        let host = Host::default();
        let (mut task, first) = Task::begin(&script, &req(), b"", &Quiet).unwrap();
        let resolver = Resolver::new(&host, None).with_principal("alice", b"ID");
        let screened =
            finish(task.resolve_before_admission(first, &mut Vec::new(), &resolver, &Quiet));
        assert!(
            matches!(screened, Err(SessionError::HookPrerequisite)),
            "{screened:?}"
        );
        assert!(host.seen().is_empty(), "{:?}", host.seen());
    }
}

// INTERFACE-MOVE J1 (designer 1A-SWITCH ruling (d), 15:28): a RUN_USAGE carries the unit's verified principal,
// as WORK does; an anonymous or delegated principal is refused with no lookup; core takes it only for a run its
// own plugin instance opened, and with a caller only when that caller finds the run (WORK_FIND's predicate); a
// recovery poll has no caller and is checked by instance alone.

/// Runs the request answer's intents through `resolver`.
fn resolve_with(
    script: &Script,
    resolver: &Resolver<'_>,
) -> Vec<crate::plane_driver::port_session::Answer> {
    finish(resolve_in(script, resolver))
}

/// [`resolve_with`] on the caller's own runtime.
async fn resolve_in(
    script: &Script,
    resolver: &Resolver<'_>,
) -> Vec<crate::plane_driver::port_session::Answer> {
    let (mut task, first) = Task::begin(script, &req(), b"", &Quiet).expect("the session opens");
    let mut answers = Vec::new();
    task.resolve(first, &mut answers, resolver, &Quiet)
        .await
        .expect("the answer resolves");
    answers
}

fn states_wk1() -> Script {
    Script {
        request: vec![It::RunUsage("wk-1")],
        ..Script::default()
    }
}

fn taking_host() -> Host {
    Host {
        run_stated: Some(RunStated::Stated),
        ..Host::default()
    }
}

#[test]
fn j1_a_verified_callers_run_usage_carries_its_identity_as_work_does() {
    let host = taking_host();
    let resolver = Resolver::new(&host, None).with_principal("alice", b"ID");
    resolve_with(&states_wk1(), &resolver);
    assert_eq!(*host.run_callers.lock().unwrap(), ["principal ID"]);
}

#[test]
fn j1_an_anonymous_callers_run_usage_is_refused_and_the_host_is_never_asked() {
    let host = taking_host();
    let script = states_wk1();
    let resolver =
        Resolver::new(&host, None).with_principal(crate::auth::native_chain::ANONYMOUS, b"ID");
    let answers = resolve_with(&script, &resolver);
    assert!(host.seen().is_empty(), "no lookup: {:?}", host.seen());
    assert!(script.got().is_empty(), "still no piece");
    assert!(answers.iter().all(|answer| answer.usage.is_empty()));
}

#[test]
fn j1_a_delegated_callers_run_usage_is_refused_and_the_host_is_never_asked() {
    let host = taking_host();
    let resolver = Resolver::new(&host, None)
        .with_principal("alice", b"ID")
        .with_delegated(true);
    resolve_with(&states_wk1(), &resolver);
    assert!(host.seen().is_empty(), "no lookup: {:?}", host.seen());
}

#[test]
fn j1_a_run_usage_with_no_verified_principal_is_refused_and_the_host_is_never_asked() {
    let host = taking_host();
    resolve_with(&states_wk1(), &Resolver::new(&host, None));
    assert!(host.seen().is_empty(), "no lookup: {:?}", host.seen());
}

#[test]
fn j1_a_recovery_poll_states_its_run_with_no_caller() {
    let host = taking_host();
    // The poll runs as the row's restored principal, but it is no caller's request.
    let resolver = Resolver::new(&host, None)
        .with_principal("alice", b"ID")
        .with_recovery(Some("wk-1"));
    resolve_with(&states_wk1(), &resolver);
    assert_eq!(*host.run_callers.lock().unwrap(), ["recovery wk-1"]);
}

// R13-RUNBILL (Q1, 2A-move c1): the session routes an answer's USAGE by the instance's declared fee units its
// resolver carries (`Resolver::with_fee_units`, as `drive_session` builds it from the driver). Executor: the
// first answer is checked synchronously (`Task::begin_booked`); the intents resolve under `finish` (block_on).

/// Books that keep nothing: the session's own usage is read off the task.
struct NoBooks;

impl crate::plane_driver::port_serve::Books for NoBooks {
    fn ended(
        &self,
        _: crate::plane_driver::usage::Ending,
        _: &crate::plane_driver::usage::SessionUsage,
    ) {
    }
    fn audit(&self, _: &crate::plane_driver::port_money::AuditRow) {}
}

/// The instance declares its fee unit at index 0, then `widgets`.
const R13_FEE_UNITS: &[u32] = &[0];

/// A create that answers its run's final at once: its fee-unit row, the run's usage, and RUN_USAGE.
fn r13_final_at_once() -> Script {
    Script {
        request: vec![
            It::Usage {
                class: busbar_contract::plane::PER_REQUEST,
                amount: 1,
            },
            It::Usage {
                class: "widgets",
                amount: 18,
            },
            It::RunUsage("wk-1"),
        ],
        classes: [busbar_contract::plane::PER_REQUEST, "widgets"]
            .into_iter()
            .map(|class| busbar_ports::plane::UsageClass {
                class: class.into(),
                expected_units: None,
            })
            .collect(),
        ..Script::default()
    }
}

#[test]
fn r13_a_run_usage_answer_keeps_its_fee_unit_row_on_the_unit_and_hands_the_run_only_the_rest() {
    let host = taking_host();
    let script = r13_final_at_once();
    let resolver = Resolver::new(&host, None)
        .with_principal("alice", b"ID")
        .with_fee_units(R13_FEE_UNITS);
    let (mut task, first) =
        Task::begin_booked(&script, &req(), b"", &Quiet, &NoBooks, &resolver).expect("opens");
    let fee = crate::plane_driver::port_session::UsageItem {
        class: busbar_contract::plane::PER_REQUEST.into(),
        amount: 1_000_000,
    };
    assert_eq!(
        first.usage,
        vec![fee],
        "the fee-unit row stays on the stating answer"
    );
    // The unit's own usage holds its fee report, so its fee is kept (`FeeRefund::PlaneFeeUnits` reads it).
    let kept: Vec<(&str, u64)> = task
        .usage()
        .last()
        .iter()
        .map(|row| (&*row.class, row.amount))
        .collect();
    assert_eq!(kept, [(busbar_contract::plane::PER_REQUEST, 1_000_000)]);
    let mut answers = Vec::new();
    finish(task.resolve(first, &mut answers, &resolver, &Quiet)).expect("resolves");
    // The run's statement (what its receipt digest is taken over) carries no fee-unit row.
    assert_eq!(
        host.seen(),
        [r#"run_usage run=wk-1 evidence=true rows=[("widgets", 18000000)]"#]
    );
}

#[test]
fn r13_a_recovery_answer_stating_a_fee_unit_row_is_bad_records() {
    let host = taking_host();
    let script = r13_final_at_once();
    let resolver = Resolver::new(&host, None)
        .with_principal("alice", b"ID")
        .with_recovery(Some("wk-1"))
        .with_fee_units(R13_FEE_UNITS);
    assert!(matches!(
        Task::begin_booked(&script, &req(), b"", &Quiet, &NoBooks, &resolver),
        Err(SessionError::Violation(Violation::BadRecords))
    ));
    assert!(host.seen().is_empty(), "nothing is stated to any run");
}

/// The durable runs of two plane instances: `widgets-a` opened `wk-1` for the principal `alice-id`; nothing
/// else exists. Every FIND it is asked is recorded (`instance principal reference`).
#[derive(Default)]
struct Runs {
    asked: Mutex<Vec<String>>,
}

impl DurableWork for Runs {
    fn open<'a>(
        &'a self,
        _: &'a Caller<'_>,
        _: &'a [u8],
        _: &'a str,
    ) -> BoxFut<'a, Result<Box<str>, u32>> {
        Box::pin(async { Err(R_UNSUPPORTED) })
    }

    fn find<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        reference: &'a str,
    ) -> BoxFut<'a, Result<(u32, Box<str>), u32>> {
        self.asked.lock().unwrap().push(format!(
            "find {} {} {reference}",
            plane.name,
            String::from_utf8_lossy(principal)
        ));
        let found = plane.name == "widgets-a" && principal == b"alice-id" && reference == "wk-1";
        let answer = if found {
            Ok((WORK_LIVE, Box::from("/poll")))
        } else {
            Err(R_NOT_FOUND)
        };
        Box::pin(async move { answer })
    }

    fn settle<'a>(
        &'a self,
        _: &'a Caller<'_>,
        _: &'a [u8],
        _: &'a str,
    ) -> BoxFut<'a, Result<(), u32>> {
        Box::pin(async { Err(R_UNSUPPORTED) })
    }

    fn recoverable<'a>(
        &'a self,
        _: &'a Caller<'_>,
    ) -> BoxFut<'a, Result<Vec<crate::host_services::RecoveryWork>, &'static str>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// A run tail that takes every statement handed to it: `instance run`.
#[derive(Default)]
struct Tail {
    stated: Mutex<Vec<String>>,
}

impl RunUsageSink for Tail {
    fn bills(&self) -> bool {
        true
    }

    fn bind(
        &self,
        _run: crate::governance::batch::run_tail::RunId,
        _binding: crate::governance::batch::run_tail::RunBinding,
    ) -> bool {
        false
    }

    fn unsent(&self, _run: crate::governance::batch::run_tail::RunId) -> bool {
        false
    }

    fn state<'a>(
        &'a self,
        who: &'a Namespace,
        statement: &'a RunStatement<'a>,
        owned: RunOwned<'a>,
    ) -> BoxFut<'a, RunStated> {
        Box::pin(async move {
            if !owned.await {
                return RunStated::Refused;
            }
            self.stated
                .lock()
                .unwrap()
                .push(format!("{} {}", who.name, statement.run));
            RunStated::Stated
        })
    }
}

/// The PRODUCTION intent host of the plane instance `name` over a real store, WORK decided by the production
/// [`DurableDecider`] over `runs`, with `tail` installed as its run tail (none: the dark default).
async fn production(
    name: &str,
    runs: &Arc<Runs>,
    tail: Option<&Arc<Tail>>,
) -> KernelIntents<crate::plugin_records::StoreRecords> {
    let core = crate::real_store::core().await;
    let host = KernelIntents::new(
        Arc::new(crate::plugin_records::StoreRecords::new(Arc::clone(&core))),
        Arc::new(crate::push::StorePushQueue::new(
            core,
            Arc::new(crate::retry::Policy::default()),
        )),
        crate::channels::signals::SignalRegistry::new(),
        Namespace {
            plugin: "plane-widgets".into(),
            name: name.into(),
            instance: 1,
            slot: 0,
        },
    )
    .with_work(Arc::new(DurableDecider::new(
        Arc::clone(runs) as Arc<dyn DurableWork>,
        Box::new(|_: &str| false),
    )));
    match tail {
        Some(tail) => host.with_run_usage(Arc::clone(tail) as Arc<dyn RunUsageSink>),
        None => host,
    }
}

fn stated<'a>(run: &'a str, caller: RunCaller<'a>) -> RunStatement<'a> {
    RunStatement {
        run,
        evidence: [5; 32],
        rows: &[],
        caller,
    }
}

#[test]
fn j1_the_production_host_takes_a_run_usage_only_from_a_caller_who_finds_its_own_instances_run() {
    finish(async {
        let runs = Arc::new(Runs::default());
        let tail = Arc::new(Tail::default());
        let a = production("widgets-a", &runs, Some(&tail)).await;
        let b = production("widgets-b", &runs, Some(&tail)).await;
        let alice = RunCaller::Principal(b"alice-id");
        assert_eq!(
            a.run_usage(&stated("wk-1", alice)).await,
            RunStated::Stated,
            "the caller who finds the run, on the instance that opened it"
        );
        assert_eq!(
            a.run_usage(&stated("wk-1", RunCaller::Principal(b"bob-id")))
                .await,
            RunStated::Refused,
            "a caller who cannot find the run"
        );
        assert_eq!(
            b.run_usage(&stated("wk-1", alice)).await,
            RunStated::Refused,
            "another plugin instance's run"
        );
        assert_eq!(
            a.run_usage(&stated("wk-2", alice)).await,
            RunStated::Refused,
            "no such run"
        );
        assert_eq!(*tail.stated.lock().unwrap(), ["widgets-a wk-1"]);
        assert_eq!(
            *runs.asked.lock().unwrap(),
            [
                "find widgets-a alice-id wk-1",
                "find widgets-a bob-id wk-1",
                "find widgets-b alice-id wk-1",
                "find widgets-a alice-id wk-2",
            ],
            "with a caller, WORK_FIND's predicate decides, on the stating instance"
        );
    });
}

#[test]
fn j1_the_production_host_checks_a_recovery_polls_run_usage_by_instance_alone() {
    finish(async {
        let runs = Arc::new(Runs::default());
        let tail = Arc::new(Tail::default());
        let a = production("widgets-a", &runs, Some(&tail)).await;
        assert_eq!(
            a.run_usage(&stated("wk-1", RunCaller::Recovery { polled: "wk-1" }))
                .await,
            RunStated::Stated,
            "the instance's own polled run"
        );
        assert_eq!(
            a.run_usage(&stated("wk-2", RunCaller::Recovery { polled: "wk-1" }))
                .await,
            RunStated::Refused,
            "a run the poll was not for"
        );
        assert_eq!(
            a.run_usage(&stated("", RunCaller::Recovery { polled: "" }))
                .await,
            RunStated::Refused,
            "no polled run"
        );
        assert_eq!(*tail.stated.lock().unwrap(), ["widgets-a wk-1"]);
        assert!(
            runs.asked.lock().unwrap().is_empty(),
            "no caller: no WORK_FIND is asked"
        );
    });
}

#[test]
fn j1_the_production_host_refuses_anonymous_and_delegated_run_usage_with_no_lookup() {
    finish(async {
        let runs = Arc::new(Runs::default());
        let tail = Arc::new(Tail::default());
        let a = production("widgets-a", &runs, Some(&tail)).await;
        let script = states_wk1();
        let anonymous = Resolver::new(&a, None)
            .with_principal(crate::auth::native_chain::ANONYMOUS, b"alice-id");
        resolve_in(&script, &anonymous).await;
        let delegated = Resolver::new(&a, None)
            .with_principal("alice", b"alice-id")
            .with_delegated(true);
        resolve_in(&script, &delegated).await;
        resolve_in(&script, &Resolver::new(&a, None)).await;
        assert!(tail.stated.lock().unwrap().is_empty(), "nothing is billed");
        assert!(
            runs.asked.lock().unwrap().is_empty(),
            "refused with no lookup: {:?}",
            runs.asked.lock().unwrap()
        );
        let alice = Resolver::new(&a, None).with_principal("alice", b"alice-id");
        resolve_in(&script, &alice).await;
        assert_eq!(*tail.stated.lock().unwrap(), ["widgets-a wk-1"]);
        assert_eq!(
            *runs.asked.lock().unwrap(),
            ["find widgets-a alice-id wk-1"]
        );
    });
}

#[test]
fn j1_the_production_host_with_no_run_tail_refuses_every_run_usage_with_no_lookup() {
    finish(async {
        let runs = Arc::new(Runs::default());
        let dark = production("widgets-a", &runs, None).await;
        assert_eq!(
            dark.run_usage(&stated("wk-1", RunCaller::Principal(b"alice-id")))
                .await,
            RunStated::Refused,
            "dark until THE SWITCH"
        );
        assert_eq!(
            dark.run_usage(&stated("wk-1", RunCaller::Recovery { polled: "wk-1" }))
                .await,
            RunStated::Refused
        );
        assert!(runs.asked.lock().unwrap().is_empty());
    });
}

/// J1b: every refused RUN_USAGE statement of one instance is counted on that instance, and the instance's window
/// reports one line (BUSBAR-7117) however many it held; a new window reports the repeats it held.
#[test]
fn j1b_the_run_refusals_window_reports_one_line_per_window_with_the_count_of_repeats() {
    let refusals = super::RunRefusals::new("widgets-a");
    assert_eq!(refusals.instance(), "widgets-a");
    let reports: Vec<Option<u64>> = (0..5).map(|i| refusals.refused(1_000 + i)).collect();
    assert_eq!(
        reports,
        [Some(1), None, None, None, None],
        "one line for five refusals in one window"
    );
    assert_eq!(refusals.count(), 5, "all five are counted");
    assert_eq!(
        refusals.refused(1_000 + crate::push::held::REPORT_MS),
        Some(5),
        "the next window's line carries the repeats it held (4 held, and this one)"
    );
    assert_eq!(refusals.count(), 6);
}

/// J1b: N refused statements from one instance in one window produce one line and a count of N, whichever way each
/// was refused (no verified principal, or the production host with no run tail); another instance counts its own.
#[test]
fn j1b_n_refused_run_statements_from_one_instance_in_one_window_log_one_line_and_count_n() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let warns = DiagWarns::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(warns.clone()));
    finish(async {
        let runs = Arc::new(Runs::default());
        let a = production("widgets-a", &runs, None).await;
        let b = production("widgets-b", &runs, None).await;
        let with_principal = Resolver::new(&a, None).with_principal("alice", b"ID");
        let without_principal = Resolver::new(&a, None);
        for _ in 0..3 {
            resolve_in(&states_wk1(), &with_principal).await;
        }
        for _ in 0..2 {
            resolve_in(&states_wk1(), &without_principal).await;
        }
        assert_eq!(
            a.run_refusals().map(super::RunRefusals::count),
            Some(5),
            "five refused statements from one instance, counted on it"
        );
        assert_eq!(
            b.run_refusals().map(super::RunRefusals::count),
            Some(0),
            "another instance's count is its own"
        );
    });
    let lines = warns
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|diag| *diag == "BUSBAR-7117")
        .count();
    assert_eq!(lines, 1, "one line for the window, not one per statement");
}

#[path = "accept_read_screen_tests.rs"]
mod accept_read_screen_tests;

#[path = "emit_after_writes_tests.rs"]
mod emit_after_writes_tests;

/// §8.6 round 16: the highest egress class a JUDGE may name is 4: a JUDGE in class 4 is asked of the host, one
/// in class 5 is the plane's fault (BadJudge) and asks nothing.
#[test]
fn judge_in_egress_class_four_is_asked_and_in_class_five_is_the_planes_fault() {
    let at_four = Script {
        request: vec![It::Judge {
            dest: "http://10.0.0.5/",
            class: 4,
            flags: 0,
        }],
        ..Script::default()
    };
    let host = Host {
        verdict: DEST_INTERNAL,
        ..Host::default()
    };
    run(&at_four, &host, None).unwrap();
    assert_eq!(host.seen().len(), 1, "class 4 is judged");

    let past = Script {
        request: vec![It::Judge {
            dest: "http://10.0.0.5/",
            class: 5,
            flags: 0,
        }],
        ..Script::default()
    };
    let host = Host::default();
    let err = run(&past, &host, None).unwrap_err();
    assert!(
        matches!(err, SessionError::Violation(Violation::BadJudge)),
        "class 5: {err:?}"
    );
    assert!(host.seen().is_empty(), "class 5 asks the host nothing");
}

/// MAX_ROUNDS: a stage resolves 64 rounds of intents (the request's own and each answer's); the 65th
/// is refused as an intent storm. Round 1 is the request's lookup, each answer carrying a lookup is
/// one round more.
#[test]
fn max_rounds_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::MAX_ROUNDS, 64);
    for (answers, settles) in [(63usize, true), (64, false)] {
        let script = Script {
            request: vec![lookup(b"k")],
            ..Script::default()
        }
        .answering((0..answers).map(|_| vec![lookup(b"k")]).collect());
        let outcome = run(&script, &Host::default(), None);
        if settles {
            assert!(outcome.is_ok(), "64 rounds are admitted");
        } else {
            assert!(
                matches!(
                    outcome,
                    Err(SessionError::Violation(
                        crate::plane_driver::port_session::Violation::IntentStorm
                    ))
                ),
                "the 65th round is refused as an intent storm"
            );
        }
    }
}

/// C-45: the far end's description is refused by core in the answer that accepted the session (its plane
/// states RV_REMOTE and the session fee together, then ends in order). Nothing was metered, so the hold is
/// released; a metered unit stated in that same answer, or a description core takes, keeps the fee. So does a
/// leg that had simply ended before the description came, whether core still holds it or let it go.
#[tokio::test]
async fn a_remote_description_core_refuses_before_any_metered_unit_releases_the_hold() {
    use crate::plane_driver::port_serve::{Books, UnitBooks};
    use crate::plane_driver::port_upstream::tests::SessionMoney;
    use crate::plane_driver::usage::{Ending, SessionUsage};
    use busbar_contract::plane::PER_SESSION;

    /// The session's usage goes to the money as the session loop shows it.
    struct Shown<'a>(&'a UnitBooks<'a>);
    impl Effects for Shown<'_> {
        fn emit(&self, _: u64, _: &[u8]) {}
        fn observed_usage(&self, usage: &SessionUsage) {
            let _ = self.0.running(usage);
        }
    }

    /// A leg that ended while core still held it: it takes no description (`DatagramLeg`: a closed leg).
    struct Ended;
    impl Held for Ended {
        fn send<'a>(&'a mut self, _: &'a [u8], _: bool) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn ready(&mut self, _: &[u8]) -> Result<(), RecordsDenied> {
            Ok(())
        }
        fn remote<'a>(&'a mut self, _: &'a str) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Leg {
        Takes,
        Refuses,
        Ended,
        LetGo,
    }
    let both = SessionMoney::FEE + SessionMoney::SEVENTY_TOKENS;
    for (leg, metered, charged) in [
        (Leg::Refuses, false, 0),
        (Leg::Refuses, true, both),
        (Leg::Takes, false, SessionMoney::FEE),
        (Leg::Ended, false, SessionMoney::FEE),
        (Leg::LetGo, false, SessionMoney::FEE),
    ] {
        for native in [false, true] {
            let mut accepted = vec![
                It::Leg { mirror: "4" },
                It::Rendezvous {
                    exchange: 0,
                    flags: RV_REMOTE,
                    description: "far answer",
                },
                It::Usage {
                    class: PER_SESSION,
                    amount: 1,
                },
            ];
            if metered {
                accepted.push(It::Usage {
                    class: "text_tokens_in",
                    amount: 70,
                });
            }
            let script = Script {
                request: vec![It::Rendezvous {
                    exchange: 4,
                    flags: RV_ACCEPT,
                    description: "offer",
                }],
                media: declared(),
                classes: ["text_tokens_in", PER_SESSION]
                    .into_iter()
                    .map(|class| busbar_ports::plane::UsageClass {
                        class: class.into(),
                        expected_units: None,
                    })
                    .collect(),
                ..Script::default()
            }
            .answering(vec![accepted]);
            let host = media_host(&[0]);
            let rig = SessionMoney::new(native).await;
            {
                let books = rig.books();
                let effects = Shown(&books);
                let (mut task, first) = Task::begin(&script, &req(), b"", &effects).unwrap();
                let bridge = |mirrored| {
                    Box::new(Bridge {
                        log: host.calls.clone(),
                        mirrored,
                    })
                };
                let held: Option<Box<dyn Held>> = match leg {
                    Leg::Takes => Some(bridge(None)),
                    Leg::Refuses => Some(bridge(Some("the lines do not mirror"))),
                    Leg::Ended => Some(Box::new(Ended)),
                    Leg::LetGo => None,
                };
                if let Some(held) = held {
                    task.held.insert(0, held);
                }
                let resolver = Resolver::new(&host, None)
                    .with_principal("alice", &[])
                    .with_books(&books);
                task.resolve(first, &mut Vec::new(), &resolver, &effects)
                    .await
                    .unwrap();
                let told = script.got().iter().any(|piece| piece.1 == P_RV_FAILED);
                assert_eq!(told, leg != Leg::Takes, "{leg:?}: the plane is told");
                books.ended(Ending::End, task.usage());
            }
            let spent = rig.settle(201).await;
            assert_eq!(
                spent, charged,
                "leg={leg:?} metered={metered} native={native}"
            );
        }
    }
}
