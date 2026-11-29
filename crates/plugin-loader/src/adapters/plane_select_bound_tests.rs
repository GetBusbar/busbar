// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OUT-BUF-MAX-OUT-2 (designer 1B, 19:04): every writable window is min(cap, max_out), so the buffer bound
//! `resource_facts` lends `select_resources` is floored at the 4 KiB first class: a FAIL record (<= 3,096
//! bytes, records.rs `Full`) always fits, even under a `byte_limit` below 4 KiB. `byte_limit` is judged on
//! the answer: an answer longer than it is refused F_LIMIT, as when the buffer itself stopped it.
//!
//! A real linked plane image and a real `PlaneAdapter`, as `plane_answer_differential_tests.rs` builds them.

use super::*;

use crate::host_fns::HOST;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::ffi::host::{OpenAnswer, OutLease};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::caller::InstanceLimits;
use busbar_plugin_sdk::host_side::driver::{Image, Instance, InstanceParts};
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Endpoints, Open};
use busbar_plugin_sdk::records::Out;
use busbar_plugin_sdk::resource_admission::{decode_selection, write_selection, Scope};
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::Plane;

use crate::instance::SlotRecord;

const MAX_OUT: usize = 1 << 16;
/// Under the 4 KiB floor, and under the FAIL record the image answers with.
const BYTE_LIMIT: usize = 512;
/// The image answers FAILED with a 2,000-byte detail: a FAIL record over `BYTE_LIMIT`, under 4 KiB.
const LONG_FAIL: u64 = 1;
/// The image answers OK with four 200-byte selections: an answer over `BYTE_LIMIT`, under 4 KiB.
const OVER_LIMIT: u64 = 2;
/// The image answers OK with one short selection, under `BYTE_LIMIT`.
const SHORT: u64 = 3;
const FAIL_DETAIL: usize = 2_000;

mod image {
    use super::*;

    pub struct Selector;
    pub struct Sess;

    impl Plane for Selector {
        type Session = Sess;
        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<Sess, Fail> {
            Err(Fail::unsupported())
        }
        fn upstream(
            &self,
            _h: &Host,
            _s: &mut Sess,
            _target: &Target<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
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
            _what: u32,
            _arg: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }
        async fn admin(
            &self,
            _h: &'static Host,
            _op: u32,
            _arg: ChainBytes,
        ) -> Result<Reply, Fail> {
            Ok(Reply::new())
        }
        fn select_resources(
            &self,
            _h: &Host,
            _mode: u32,
            req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            match req.request_id {
                LONG_FAIL => Err(Fail::failed_because(
                    failed::F_UPSTREAM,
                    "x".repeat(FAIL_DETAIL),
                )),
                OVER_LIMIT => {
                    let values: Vec<String> =
                        ["a", "b", "c", "d"].iter().map(|c| c.repeat(200)).collect();
                    let scopes: Vec<Scope<'_>> = values
                        .iter()
                        .map(|v| Scope {
                            kind: "pool",
                            value: v,
                        })
                        .collect();
                    write_selection(out, &scopes)?;
                    Ok(())
                }
                _ => {
                    write_selection(
                        out,
                        &[Scope {
                            kind: "pool",
                            value: "blue",
                        }],
                    )?;
                    Ok(())
                }
            }
        }
    }

    impl Open for Selector {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Selector)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, Selector);
}

/// A fresh instance of the selecting image (max_out 64 KiB) and the adapter over it, with route 1 opted into
/// the `pool` resource kind.
fn adapter() -> PlaneAdapter<crate::chains::DeniedNeeds> {
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let lease = process.slots().alloc(
        SlotRecord {
            kind: KindCode::Plane,
            name: Arc::from("selector"),
            scrub: Arc::new(Scrub::new()),
            errors: &ErrorBook::None,
            undeclared_warned: AtomicBool::new(false),
        },
        &crate::watchdog::describe_row(),
    );
    let admitted = Admitted::linked(&image::PLUGIN).expect("the linked plane image admits");
    let mut out = OutLease::new(vec![0; 4096], MAX_OUT).expect("a free ACTIVE slot");
    let OpenAnswer::Done(Status::OK, Some(live)) =
        admitted.open::<p::Marker>(&HOST, b"{}".to_vec(), 0, &mut out)
    else {
        panic!("open answers OK with INSTANCE");
    };
    drop(out);
    let inst = Instance::new(
        InstanceParts {
            image: Arc::new(Image::Linked),
            identity: Arc::from(env!("CARGO_PKG_NAME")),
            name: Arc::from("selector"),
            id: 1,
            slot: lease.slot(),
            cell: Arc::clone(lease.cell()),
            epoch: lease.epoch(),
            limits: InstanceLimits::default(),
            max_out: MAX_OUT,
            methods: p::ALL,
            facts: 0,
            scrub: Arc::new(Scrub::new()),
            tether: Box::new(lease),
        },
        live,
    );
    let proxy = Proxy::bind(inst).expect("a plane instance");
    let describe = PlaneDescribe {
        routes: vec![RouteInfo {
            route: 1,
            methods: POST,
            flags: 0,
            auth: 0,
            pattern: "/select".into(),
            cred_header: None,
            resource_kinds: Arc::from(vec![Box::<str>::from("pool")]),
        }],
        ..PlaneDescribe::default()
    };
    PlaneAdapter::new(
        proxy,
        Arc::new(crate::chains::DeniedNeeds),
        describe,
        &ErrorBook::None,
    )
}

/// `resource_facts` in SELECT mode on route 1 under `BYTE_LIMIT`, the image answering as `request_id` says.
fn select(request_id: u64) -> Result<Vec<u8>, PortError> {
    let req = PlaneIn {
        route: 1,
        flags: 0,
        auth: 0,
        method: "POST",
        path: "/select",
        query: "",
        headers: &[],
        identity: &[],
        request_id,
        carrier: 0,
        work: "",
        ticket_record: &[],
    };
    adapter().resource_facts(p::RESOURCE_SELECT, &req, b"", BYTE_LIMIT)
}

#[test]
fn a_fail_record_gets_through_under_a_byte_limit_below_4_kib() {
    let answer = select(LONG_FAIL);
    assert!(
        matches!(
            answer,
            Err(PortError::Failed {
                code: failed::F_UPSTREAM,
                ..
            })
        ),
        "the image's FAIL record ({FAIL_DETAIL}-byte detail, under 4 KiB) reaches core as its FAILED answer \
         under a {BYTE_LIMIT}-byte limit: {answer:?}"
    );
}

#[test]
fn an_answer_over_the_byte_limit_is_still_refused() {
    let answer = select(OVER_LIMIT);
    assert!(
        matches!(
            answer,
            Err(PortError::Failed {
                code: failed::F_LIMIT,
                ..
            })
        ),
        "an answer over the {BYTE_LIMIT}-byte limit is refused F_LIMIT, though it fits the 4 KiB buffer: \
         {answer:?}"
    );
}

#[test]
fn an_answer_under_the_byte_limit_is_handed_on() {
    let bytes = select(SHORT).expect("a short selection is handed on");
    assert_eq!(
        decode_selection(&bytes),
        Ok(vec![Scope {
            kind: "pool",
            value: "blue",
        }])
    );
}
