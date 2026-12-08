// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CF8-MCP-ERRID: a refusal of a request whose session the plane opened is rendered with the
//! request's body lent after the REFUSAL (`refuse_request`), so the plane can answer it as that
//! request's own error (JSON-RPC 2.0 section 5: the id it was asked under). A refusal of a request
//! the plane never read (`refuse`) lends nothing.

use std::sync::Mutex;

use busbar_plugin_sdk::plane::tag;
use busbar_plugin_sdk::records::Records;
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;

use super::{refuse, refuse_request};
use crate::plane_driver::port_session::{Calls, Effects, ToClient};
use crate::refusal::ClientRefusal;

/// A plane that keeps each RENDER_REFUSAL arg it is handed and answers a fixed rendering.
#[derive(Default)]
struct Kept(Mutex<Vec<Vec<u8>>>);

fn no() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl Calls for Kept {
    type Session = ();

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(no())
    }
    fn piece(
        &self,
        _: &mut (),
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(no())
    }
    fn rewrite(
        &self,
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(no())
    }
    fn end(&self, _: (), _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(no())
    }
    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(no())
    }
    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        arg: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.lock().unwrap().push(arg.to_vec());
        sink(PlaneOut::Respond { status: 502 });
        sink(PlaneOut::Body(b"rendered"));
        sink(PlaneOut::End);
        Ok(())
    }
    fn upstream(
        &self,
        _: &mut (),
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(no())
    }
}

struct Quiet;
impl Effects for Quiet {
    fn emit(&self, _: u64, _: &[u8]) {}
}

fn req() -> PlaneIn<'static> {
    PlaneIn {
        route: 2,
        flags: 0,
        auth: 1,
        method: "POST",
        path: "/mcp",
        query: "",
        headers: &[],
        identity: &[],
        request_id: 9,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

fn failed() -> ClientRefusal {
    ClientRefusal {
        status: 502,
        code: busbar_plugin_sdk::fail::failed::F_INTERNAL,
        text: "the request failed".into(),
    }
}

/// The tags of one kept arg, in order, and its BODY record's bytes.
fn read(arg: &[u8]) -> (Vec<u16>, Option<Vec<u8>>) {
    let mut tags = Vec::new();
    let mut body = None;
    for rec in Records::new(arg) {
        let rec = rec.unwrap();
        tags.push(rec.tag);
        if rec.tag == tag::BODY {
            body = Some(rec.body.to_vec());
        }
    }
    (tags, body)
}

#[test]
fn a_refused_request_lends_its_body_after_the_refusal() {
    let plane = Kept::default();
    let body = br#"{"jsonrpc":"2.0","id":401,"method":"tools/call"}"#;
    let items = refuse_request(&plane, &req(), body, &failed(), &Quiet);
    assert_eq!(
        items[1],
        ToClient::Body(bytes::Bytes::from_static(b"rendered")),
        "the plane rendered it"
    );
    let kept = plane.0.lock().unwrap();
    let (tags, lent) = read(&kept[0]);
    assert_eq!(
        tags,
        [tag::REFUSAL, tag::BODY],
        "REFUSAL first, found by its tag as before"
    );
    assert_eq!(
        lent.as_deref(),
        Some(&body[..]),
        "the body exactly as the plane was handed it"
    );
}

#[test]
fn a_refusal_of_an_unread_request_or_an_empty_body_lends_nothing() {
    let plane = Kept::default();
    refuse(&plane, &req(), &failed(), &Quiet);
    refuse_request(&plane, &req(), &[], &failed(), &Quiet);
    for arg in plane.0.lock().unwrap().iter() {
        assert_eq!(read(arg), (vec![tag::REFUSAL], None));
    }
}

#[test]
fn a_large_admitted_render_argument_keeps_the_original_body() {
    use crate::limits::process_admission::{AdmissionClass, ProcessAdmission, RequestLease};
    struct Funded(RequestLease);
    impl Effects for Funded {
        fn emit(&self, _: u64, _: &[u8]) {}
        fn render_request(&self) -> Option<&RequestLease> {
            Some(&self.0)
        }
    }
    let budget = ProcessAdmission::with_limits(1, 32 << 20, 1);
    let request = Funded(budget.try_enter(AdmissionClass::Data).unwrap());
    let plane = Kept::default();
    let body = vec![b'x'; 16 << 20];
    let items = refuse_request(&plane, &req(), &body, &failed(), &request);
    assert_eq!(
        items[1],
        ToClient::Body(bytes::Bytes::from_static(b"rendered"))
    );
    let kept = plane.0.lock().unwrap();
    let mut records = Records::new(&kept[0]);
    assert_eq!(records.next().unwrap().unwrap().tag, tag::REFUSAL);
    let record = records.next().unwrap().unwrap();
    assert_eq!(record.tag, tag::BODY);
    assert!(record.body == body.as_slice());
    assert!(records.next().is_none());
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn an_unfunded_large_request_uses_the_complete_plain_refusal() {
    let plane = Kept::default();
    let body = vec![b'x'; 16 << 20];
    let decision = failed();
    let items = refuse_request(&plane, &req(), &body, &decision, &Quiet);
    assert_eq!(items, super::plain_refusal(&decision));
    assert!(plane.0.lock().unwrap().is_empty());
}
