// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests that a native plane returning a forged session `TOKEN` in a non-opener call faults and stops the instance.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use crate::host_fns::HOST;
use busbar_plugin_sdk::fail::{CallError, Fail, FaultReason};
use busbar_plugin_sdk::ffi::host::{OpenAnswer, OutLease};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::caller::{CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::host_side::driver::{Driver, Image, Instance, InstanceParts};
use busbar_plugin_sdk::host_side::out_bufs::BufQueues;
use busbar_plugin_sdk::host_side::scrub::Scrub;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plane::{self, PlaneReq, Target};
use busbar_plugin_sdk::plugin::{Endpoints, Open};
use busbar_plugin_sdk::records::{tag, Out, Records, Reply, TokenRec, Writer};
use busbar_plugin_sdk::types::{Bytes, KindCode, Slice, Status, Str};
use busbar_plugin_sdk::Plane;

use crate::call::kinds::plane::{self as session_calls, Proxy};
use crate::call::Mono;
use crate::instance::{ErrorBook, SlotRecord};

const MAX_OUT: usize = 1 << 16;
const FORGE: u32 = 1;
const FORGED: u64 = busbar_plugin_sdk::ffi::TOKEN_SESSION | (1 << 32) | 7;

mod forger {
    use super::*;

    pub struct Forger;
    pub struct Sess;

    fn answer(variant: u32, out: &mut Out<'_>) -> Result<(), Fail> {
        if variant == FORGE {
            out.put_pod(tag::TOKEN, &TokenRec { token: FORGED })?;
        }
        Ok(())
    }

    impl Plane for Forger {
        type Session = Sess;
        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<Sess, Fail> {
            Ok(Sess)
        }
        fn upstream(
            &self,
            _h: &Host,
            _s: &mut Sess,
            target: &Target<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            answer(target.attempt, out)
        }
        fn piece(
            &self,
            _h: &Host,
            _s: &mut Sess,
            _from: u32,
            _exchange: u32,
            _flags: u32,
            _bytes: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }
        fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn render(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            what: u32,
            _arg: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            answer(what, out)
        }
        async fn admin(&self, _h: &'static Host, op: u32, _arg: ChainBytes) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            if op == FORGE {
                reply.put_pod(tag::TOKEN, &TokenRec { token: FORGED })?;
            }
            Ok(reply)
        }
    }

    impl Open for Forger {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Forger)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, Forger);
}

fn hosted() -> Arc<Instance> {
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let lease = process.slots().alloc(
        SlotRecord {
            kind: KindCode::Plane,
            name: Arc::from("forger"),
            scrub: Arc::new(Scrub::new()),
            errors: &ErrorBook::None,
            undeclared_warned: AtomicBool::new(false),
        },
        &crate::watchdog::describe_row(),
    );
    let admitted = Admitted::linked(&forger::PLUGIN).expect("the linked plane image admits");
    let mut out = OutLease::new(vec![0; 4096], MAX_OUT).expect("a free ACTIVE slot");
    let OpenAnswer::Done(Status::OK, Some(live)) =
        admitted.open::<plane::Marker>(&HOST, b"{}".to_vec(), 0, &mut out)
    else {
        panic!("open answers OK with INSTANCE");
    };
    drop(out);
    Instance::new(
        InstanceParts {
            image: Arc::new(Image::Linked),
            identity: Arc::from(env!("CARGO_PKG_NAME")),
            name: Arc::from("forger"),
            id: 1,
            slot: lease.slot(),
            cell: Arc::clone(lease.cell()),
            epoch: lease.epoch(),
            limits: InstanceLimits::default(),
            max_out: MAX_OUT,
            methods: plane::ALL,
            facts: 0,
            scrub: Arc::new(Scrub::new()),
            tether: Box::new(lease),
        },
        live,
    )
}

fn req() -> PlaneReq<'static> {
    PlaneReq {
        route: 0,
        flags: 0,
        auth: 0,
        _r: 0,
        method: Str::new("POST"),
        path: Str::new("/forge-context"),
        query: Str::EMPTY,
        headers: Slice::EMPTY,
        identity: Bytes::EMPTY,
        request_id: 7,
        carrier: 0,
        work: Str::EMPTY,
        ticket_record: Bytes::EMPTY,
    }
}

fn target(attempt: u32) -> Target<'static> {
    Target {
        attempt,
        flags: 0,
        protocol: Str::new("alpha"),
        member: Str::EMPTY,
        base_path: Str::EMPTY,
        upstream: Str::new("member-0"),
        provider: Str::EMPTY,
        params: Slice::EMPTY,
        admission: Bytes::EMPTY,
    }
}

fn leads_with_forged(bytes: &[u8]) -> bool {
    matches!(
        Records::new(bytes).next(),
        Some(Ok(rec)) if rec.tag == tag::TOKEN
            && rec.pod::<TokenRec>().is_ok_and(|tok| tok.token == FORGED)
    )
}

#[test]
fn a_forged_context_in_a_session_call_answers_fault_and_quarantines() {
    let inst = hosted();
    let proxy = Proxy::bind(Arc::clone(&inst)).expect("a plane instance");
    let mut buf = BufQueues::global().acquire(MAX_OUT);
    let (session, answer) = proxy
        .request(&mut buf, Mono::NONE, &req(), b"")
        .expect("the request opens its session");
    assert!(answer.is_ok());
    let mut session = session.expect("an OK opener has its session");
    drop(buf);

    let mut buf = BufQueues::global().acquire(MAX_OUT);
    let honest = session_calls::upstream(&mut session, &mut buf, Mono::NONE, &target(0))
        .expect("an honest upstream answers");
    assert!(honest.is_ok());
    drop(buf);
    assert!(inst.is_live(), "an honest call is not a fault");

    let mut buf = BufQueues::global().acquire(MAX_OUT);
    let forged = session_calls::upstream(&mut session, &mut buf, Mono::NONE, &target(FORGE)).err();
    assert!(
        leads_with_forged(buf.bytes()),
        "the image crossed the forged session TOKEN first"
    );
    assert_eq!(
        forged,
        Some(CallError::Fault(FaultReason::UnknownTag(tag::TOKEN))),
        "the forging upstream answered other than FAULT"
    );
    drop(buf);
    assert!(!inst.is_live(), "the forging instance was not quarantined");

    let mut buf = BufQueues::global().acquire(MAX_OUT);
    assert_eq!(
        session_calls::upstream(&mut session, &mut buf, Mono::NONE, &target(0)).err(),
        Some(CallError::Quarantined),
        "a quarantined instance was called again"
    );
}

fn caller(inst: &Instance) -> Caller<'_> {
    Caller {
        plugin: &inst.identity,
        kind: inst.kind,
        name: &inst.name,
        instance: inst.id,
        slot: inst.slot,
        chain: 0,
        deadline: Instant::now(),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: inst.limits,
    }
}

#[test]
fn a_forged_context_in_an_async_final_answer_answers_fault_and_quarantines() {
    let inst = hosted();
    let proxy = Proxy::bind(Arc::clone(&inst)).expect("a plane instance");
    let needs = crate::chains::DeniedNeeds;
    let admin = |op: u32| {
        let mut drv = Driver::new(&needs, caller(&inst));
        let arg = BufQueues::global().acquire(MAX_OUT);
        futures::executor::block_on(proxy.admin(&mut drv, Mono::NONE, arg, op))
    };

    let honest = admin(0).expect("an honest admin answers");
    assert!(honest.answer().is_ok());
    drop(honest);
    assert!(inst.is_live(), "an honest call is not a fault");

    assert_eq!(
        admin(FORGE).err(),
        Some(CallError::Fault(FaultReason::UnknownTag(tag::TOKEN))),
        "the forging admin's final answer was taken"
    );
    assert!(!inst.is_live(), "the forging instance was not quarantined");

    assert_eq!(
        admin(0).err(),
        Some(CallError::Quarantined),
        "a quarantined instance was called again"
    );
}

#[test]
fn a_forged_context_in_a_plain_call_answers_fault_and_quarantines() {
    let inst = hosted();
    let proxy = Proxy::bind(Arc::clone(&inst)).expect("a plane instance");

    let mut buf = BufQueues::global().acquire(MAX_OUT);
    let honest = proxy
        .render(&mut buf, Mono::NONE, &req(), 0, b"")
        .expect("an honest render answers");
    assert!(honest.is_ok());
    drop(buf);
    assert!(inst.is_live(), "an honest call is not a fault");

    let mut buf = BufQueues::global().acquire(MAX_OUT);
    let forged = proxy.render(&mut buf, Mono::NONE, &req(), FORGE, b"").err();
    assert!(
        leads_with_forged(buf.bytes()),
        "the image crossed the forged session TOKEN first"
    );
    assert_eq!(
        forged,
        Some(CallError::Fault(FaultReason::UnknownTag(tag::TOKEN))),
        "the forging render answered other than FAULT"
    );
    drop(buf);
    assert!(!inst.is_live(), "the forging instance was not quarantined");

    let mut buf = BufQueues::global().acquire(MAX_OUT);
    assert_eq!(
        proxy.render(&mut buf, Mono::NONE, &req(), 0, b"").err(),
        Some(CallError::Quarantined),
        "a quarantined instance was called again"
    );
}
