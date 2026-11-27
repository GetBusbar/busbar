// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 N7: while a plane's instance is OPEN its port answers `CallError::Quarantined` before
//! any plugin entry. The request is answered 503 (temporarily unavailable, never 502), in core's own words since
//! the plane cannot render it, with `Retry-After` = the open plane's remaining cooldown (at least 1 s). Any other
//! port error keeps its answer and states no wait.

use busbar_plugin_abi::fail::failed::{F_INTERNAL, F_UNAVAILABLE};
use busbar_plugin_abi::fail::CallError;
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;

use super::port_refused;
use crate::plane_driver::port_session::{Calls, Effects, ToClient};
use crate::refusal::CoreRefusals;

/// A plane whose instance is open: every call, its rendering of a refusal included, is refused.
struct Open;

fn quarantined() -> PortError {
    PortError::Call(CallError::Quarantined)
}

impl Calls for Open {
    type Session = ();

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(quarantined())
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
        Err(quarantined())
    }
    fn rewrite(
        &self,
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(quarantined())
    }
    fn end(&self, _: (), _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(quarantined())
    }
    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(quarantined())
    }
    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(quarantined())
    }
    fn upstream(
        &self,
        _: &mut (),
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(quarantined())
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
        path: "/v1/chat/completions",
        query: "",
        headers: &[],
        identity: &[],
        request_id: 9,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

/// A head's fields: (name, value).
type Fields = Vec<(Vec<u8>, Vec<u8>)>;

fn head(items: &[ToClient]) -> (u16, Fields) {
    match items.first() {
        Some(ToClient::Head { status, fields }) => (*status, fields.clone()),
        other => panic!("the refusal starts with a head: {other:?}"),
    }
}

fn retry_after(fields: &[(Vec<u8>, Vec<u8>)]) -> Option<String> {
    fields
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(b"retry-after"))
        .map(|(_, value)| String::from_utf8_lossy(value).into_owned())
}

#[test]
fn an_open_plane_answers_503_with_its_remaining_cooldown() {
    crate::refusal::set_open_plane_cooldown(|| Some(7));
    let (refusal, items) = port_refused(
        2,
        &Open,
        &req(),
        b"{}",
        &quarantined(),
        &CoreRefusals::new(),
        &Quiet,
    );
    assert_eq!((refusal.status, refusal.code), (503, F_UNAVAILABLE));
    let (status, fields) = head(&items);
    assert_eq!(
        status, 503,
        "an open plane is temporarily unavailable, never 502"
    );
    assert_eq!(
        retry_after(&fields).as_deref(),
        Some("7"),
        "Retry-After is the open plane's remaining cooldown"
    );
}

#[test]
fn another_port_error_keeps_its_answer_and_states_no_wait() {
    let failed = PortError::Failed {
        code: F_INTERNAL,
        text: "".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    };
    let (refusal, items) = port_refused(
        2,
        &Open,
        &req(),
        b"{}",
        &failed,
        &CoreRefusals::new(),
        &Quiet,
    );
    assert_eq!(refusal.status, 502);
    let (status, fields) = head(&items);
    assert_eq!(status, 502);
    assert_eq!(
        retry_after(&fields),
        None,
        "only an open instance states a wait"
    );
}
