// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row 21 (designer 2 (h)): `audit: { to: <export instance> }` names only an instance whose image carries the
//! audit stream; any other is refused with the published BUSBAR-3131.

use crate::export::audit_destination::{audit_to, declares_audit, AuditTo};
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_ports::export::{
    AuditBatch, AuditBounds, AuditError, Custody, Delivered, ExportPort, FamilyIn, RecorderNeeds,
    ScopeInfo,
};
use busbar_ports::{CallCx, PortError};

/// An export instance that carries the audit stream (`audit` Some) or not.
struct Sink {
    audit: Option<AuditBounds>,
}

impl ExportPort for Sink {
    fn streams(&self) -> u32 {
        1 << busbar_plugin_sdk::export::STREAM_LOGS
    }
    fn scopes(&self) -> &[ScopeInfo] {
        &[]
    }
    fn recorder(&self) -> Option<RecorderNeeds> {
        None
    }
    fn span_records(&self) -> bool {
        false
    }
    fn deliver<'a>(
        &'a self,
        _: CallCx,
        _: u32,
        _: u64,
        _: u32,
        _: &'a [&'a [u8]],
    ) -> BoxFut<'a, Result<Delivered, PortError>> {
        unreachable!("the config rule never delivers")
    }
    fn custody_ceiling(&self) -> Option<u32> {
        None
    }
    fn pending_capacity(&self) -> Option<u64> {
        None
    }
    fn confirm(&self, _: CallCx, _: u64) -> BoxFut<'_, Result<Custody, PortError>> {
        unreachable!("the config rule never confirms")
    }
    fn render(
        &self,
        _: u32,
        _: &[FamilyIn<'_>],
        _: &mut dyn FnMut(&str, &[u8]),
    ) -> Result<(), PortError> {
        unreachable!("the config rule never renders")
    }
    fn audit_bounds(&self) -> Option<AuditBounds> {
        self.audit
    }
}

const BOUNDS: AuditBounds = AuditBounds {
    max_bytes: 1 << 20,
    max_lines: 1024,
};

/// The two configured instances: `siem` carries the audit stream, `logs` does not.
fn lookup(name: &str) -> Option<bool> {
    let siem = Sink {
        audit: Some(BOUNDS),
    };
    let logs = Sink { audit: None };
    match name {
        "siem" => Some(declares_audit(&siem)),
        "logs" => Some(declares_audit(&logs)),
        _ => None,
    }
}

#[test]
fn an_exporter_without_the_audit_stream_is_refused_as_audit_to() {
    let refused = audit_to("logs", lookup).expect_err("an exporter that declares no audit stream");
    assert_eq!(
        refused.code(),
        3131,
        "the published config-export-invalid code"
    );
    let text = refused.to_string();
    assert!(
        text.starts_with("BUSBAR-3131: audit.to: export instance `logs`"),
        "{text}"
    );
    assert!(text.contains("does not carry the audit stream"), "{text}");
}

#[test]
fn an_exporter_that_declares_the_audit_stream_is_the_destination() {
    assert_eq!(audit_to("siem", lookup).unwrap(), AuditTo::Export("siem"));
}

#[test]
fn store_is_the_store_and_an_unknown_name_is_refused() {
    assert_eq!(
        audit_to("store", |_| panic!("`store` is not looked up")).unwrap(),
        AuditTo::Store
    );
    let refused = audit_to("nowhere", lookup).expect_err("no such instance");
    assert_eq!(refused.code(), 3131);
    assert!(refused
        .to_string()
        .contains("neither `store` nor an instance under `export:`"));
}

#[test]
fn a_port_that_states_nothing_carries_no_audit_stream_and_refuses_a_batch() {
    let sink = Sink { audit: None };
    assert!(!declares_audit(&sink));
    assert!(sink.audit_heads().is_empty());
    let lines: [&[u8]; 2] = [b"{}", b"{}"];
    let batch = AuditBatch {
        node: [1; 16],
        first: 1,
        last: 2,
        prev_hash: [0; 32],
        last_hash: [2; 32],
        lines: &lines,
    };
    let cx = CallCx {
        deadline: std::time::Instant::now(),
        request_id: 0,
        stack: Default::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    let answer = futures::executor::block_on(sink.audit(cx, &batch));
    assert!(matches!(
        answer,
        Err(AuditError::Port(PortError::Call(
            busbar_plugin_sdk::fail::CallError::NotDeclared
        )))
    ));
}
