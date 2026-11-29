// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLAINTEXT RULE FOR A CREDENTIAL, both ways (`docs/configuration.md` "The plaintext rule": "Credentials are
//! never sent in clear to a host that is not loopback, whatever an entry says (BUSBAR-3146)"; outbound-guard M12).
//! A credential's open (`require_secure`) on a connection that is not secured is admitted only when the opener's
//! own judged acceptance admits plaintext AND every located address of the dial is loopback; the admission is
//! audited once per (instance, dialled address) per declaration of the need, not per dial. Every other case is
//! refused `AuthRefused` and nothing reaches the far end: no acceptance, a private or link-local address, a name
//! that also resolves to a public address, a proxied dial.
//! The owner-wide switch never stands in for the opener's acceptance.

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::conn::codes::{DIRECTION_OUTBOUND, EGRESS_DEFAULT, KEEP_NAMED};
use busbar_contract::conn::{
    ConnError, Conns, DeclaredConns, InstanceId, NeedId, NeedRefusal, OpenDesc,
};
use busbar_contract::rendering::{ReadBlob, ReadNeed};
use busbar_ports::plane::core_carrier;
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

use super::{audited, loopback_clear};
use crate::conns::native_dial::NativeCarrier;
use crate::conns::reuse::ReusePosture;
use crate::conns::{refusal_text, DialJudge, Judged, JudgedAll, Verdict};
use crate::Connector;

const OWNER: InstanceId = InstanceId(7);
const NEED: NeedId = NeedId(3);

/// How long a refused open is given to have dialled anyway.
const SETTLE: Duration = Duration::from_millis(200);

/// How long an admitted open's connect is given to land at its far end.
const LANDS: Duration = Duration::from_secs(10);

/// A transport port no session is begun on: the connector's judgement and dial are what is proved here.
struct Unbegun;

fn unbegun() -> PortError {
    PortError::Refused {
        code: 0,
        text: Box::from("no session is begun in these tests"),
        error: None,
    }
}

impl TransportPort for Unbegun {
    fn alpn(&self, _: u32) -> &[Box<str>] {
        &[]
    }
    fn defaults(&self, _: u32) -> &[(Box<str>, Box<str>)] {
        &[]
    }
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }
    fn listener_slots(&self) -> &[Box<str>] {
        &[]
    }
    fn facts(&self) -> u64 {
        busbar_plugin_sdk::transport::FB_CLIENT
    }
    fn begin(
        &self,
        _: &ConnIn<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        Err(unbegun())
    }
    fn ingest(
        &self,
        _: &mut TransportSession,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn emit(
        &self,
        _: &mut TransportSession,
        _: u64,
        _: u32,
        _: u32,
        _: u64,
        _: EmitParts<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn timer(
        &self,
        _: &mut TransportSession,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn datagram(
        &self,
        _: &mut TransportSession,
        _: u32,
        _: bool,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
    fn event(
        &self,
        _: &mut TransportSession,
        _: TransportEvent<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(unbegun())
    }
}

/// The judge: an address literal is admitted as itself (the rule under test is the connector's, not the
/// guard's); a name pends, its answer (the address and the name's other addresses) given by the test.
#[derive(Default)]
struct Judge {
    asked: Mutex<Vec<String>>,
    pended: Mutex<Vec<(String, JudgedAll)>>,
}

impl Judge {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("asked").clone()
    }

    /// Answer the pended judgement of `dest`: `at` to dial, `also` the name's other addresses.
    fn answer(&self, dest: &str, at: SocketAddr, also: Vec<SocketAddr>) {
        let done = {
            let mut pended = self.pended.lock().expect("pended");
            let found = pended
                .iter()
                .position(|(asked, _)| asked == dest)
                .expect("the name's judgement pended");
            pended.remove(found).1
        };
        // The judge hands the other addresses on the pinned port: their IPs.
        done(Ok(at), also.iter().map(SocketAddr::ip).collect());
    }
}

impl DialJudge for Judge {
    fn judge_dial(&self, dest: &str, _: u32, _: Judged) -> Option<Result<SocketAddr, Verdict>> {
        self.asked.lock().expect("asked").push(dest.to_owned());
        Some(
            dest.parse::<SocketAddr>()
                .map_err(|_| busbar_contract::services::codes::service::DEST_UNRESOLVABLE),
        )
    }

    fn judge_dial_all(
        &self,
        dest: &str,
        class: u32,
        _: bool,
        done: JudgedAll,
    ) -> Option<Result<SocketAddr, Verdict>> {
        if dest.parse::<SocketAddr>().is_ok() {
            return self.judge_dial(dest, class, Box::new(|_| {}));
        }
        self.asked.lock().expect("asked").push(dest.to_owned());
        self.pended
            .lock()
            .expect("pended")
            .push((dest.to_owned(), done));
        None
    }
}

/// A connector judging through `judge`, keeping no idle connection (every admitted open dials), its `http`
/// carrier handed over, and its owner holding the owner-wide plaintext acceptance (which never admits a
/// credential in clear by itself).
fn connector(judge: &Arc<Judge>) -> Connector {
    let connector = Connector::serving(
        Arc::clone(judge) as Arc<dyn DialJudge>,
        None,
        Arc::new(|_, _| {}),
    )
    .pooling(ReusePosture::NONE);
    connector
        .carry_natively(
            vec![NativeCarrier {
                instance: Arc::from("unbegun"),
                port: Arc::new(Unbegun),
                carrier: core_carrier::HTTP,
                stall_ms: None,
                messages: false,
                owned_head: Arc::from([]),
            }],
            {
                use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
                ProcessAdmission::new(0).connection_storage(AdmissionClass::Data)
            },
        )
        .expect("the hand-over");
    DeclaredConns::accept_plaintext(&connector, OWNER);
    declare(&connector);
    connector
}

/// `OWNER`'s `NEED` declared (again: as a new configuration declares it), outbound over `http`.
fn declare(connector: &Connector) {
    DeclaredConns::declare(
        connector,
        OWNER,
        NEED,
        &ReadNeed {
            direction: DIRECTION_OUTBOUND,
            egress_class: EGRESS_DEFAULT,
            transport: "http".into(),
            auth: String::new(),
            target_from: String::new(),
            trust_from: String::new(),
            details: ReadBlob {
                fmt: 0,
                flags: 0,
                bytes: Vec::new(),
            },
            timeout_ms: 0,
            keep_mode: KEEP_NAMED,
            keep_response_headers: Vec::new(),
            deny_response_headers: Vec::new(),
        },
        None,
        None,
    )
    .expect("the need");
}

/// The open of `target`; `accepted` = the opener's own judged plaintext acceptance (the instance's
/// `insecure_transport.accept: plaintext`).
fn desc(target: &str, accepted: bool) -> OpenDesc<'_> {
    OpenDesc {
        target,
        method: b"POST",
        head_target: b"/v1/messages",
        timeout_ms: 5_000,
        plaintext_accepted: accepted,
        ..OpenDesc::default()
    }
}

/// A credential's open (`require_secure`) of `desc`.
fn credential_open(
    connector: &Connector,
    desc: &OpenDesc<'_>,
) -> Result<busbar_contract::conn::ConnId, ConnError> {
    DeclaredConns::open_request(connector, OWNER, NEED, desc, true, 5_000)
}

/// A listening far end that has not been dialled.
fn far_end() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a far end");
    listener.set_nonblocking(true).expect("non-blocking");
    let addr = listener.local_addr().expect("its address");
    (listener, addr)
}

/// Whether `listener` is handed a connection within `wait`.
fn dialled(listener: &TcpListener, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    loop {
        if listener.accept().is_ok() {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn at(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

/// Loopback, by the rule's narrow reading of the LOCATED addresses: 127.0.0.0/8, `::1` and an IPv4-mapped
/// loopback; never a private, link-local, unspecified or IPv4-compatible address, and never a set holding one.
#[test]
fn plaintext_loopback_is_judged_on_every_located_address_narrowly() {
    for loopback in [
        "127.0.0.1:80",
        "127.5.6.7:80",
        "[::1]:80",
        "[::ffff:127.0.0.1]:80",
    ] {
        assert!(loopback_clear(at(loopback), &[]), "{loopback}");
    }
    for other in [
        "10.0.0.5:80",
        "172.16.0.1:80",
        "192.168.1.2:80",
        "169.254.1.1:80",
        "0.0.0.0:80",
        "203.0.113.7:80",
        "[fe80::1]:80",
        "[fc00::1]:80",
        "[::]:80",
        "[::127.0.0.1]:80",
        "[::ffff:10.0.0.5]:80",
    ] {
        assert!(!loopback_clear(at(other), &[]), "{other}");
    }
    assert!(loopback_clear(at("127.0.0.1:80"), &[at("[::1]:80")]));
    assert!(
        !loopback_clear(at("127.0.0.1:80"), &[at("203.0.113.7:80")]),
        "a fall-back address that is not loopback refuses the whole dial"
    );
}

/// Accepted and loopback: the credential's open is admitted, dialled to the loopback far end, and the
/// admission is audited once with the instance and the address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plaintext_loopback_with_the_acceptance_presents_the_credential_and_audits_it() {
    let (listener, addr) = far_end();
    let judge = Arc::new(Judge::default());
    let connector = connector(&judge);
    let target = format!("http://{addr}/v1");

    let conn = credential_open(&connector, &desc(&target, true))
        .expect("a credential in clear to loopback under the instance's acceptance");
    assert!(dialled(&listener, LANDS), "the loopback far end is dialled");
    let records = audited::naming(&addr.to_string());
    assert_eq!(
        records.len(),
        1,
        "one audit record for the dial: {records:?}"
    );
    assert!(
        records[0].contains(&format!("instance:{}", OWNER.0)),
        "the record names the instance: {records:?}"
    );
    assert_eq!(connector.refusal(OWNER, NEED), None);
    connector.close(OWNER, conn).expect("the close");
}

/// Accepted, but a private, link-local or other non-loopback address: refused BUSBAR-3146 at the judged
/// address, as the credential's refusal, with nothing dialled and nothing audited as admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plaintext_loopback_refuses_a_private_address_even_with_the_acceptance() {
    let judge = Arc::new(Judge::default());
    let connector = connector(&judge);
    for address in [
        "10.0.0.5:8080",
        "192.168.1.2:8080",
        "169.254.1.1:8080",
        "[fe80::1]:8080",
    ] {
        let target = format!("http://{address}/v1");
        assert_eq!(
            credential_open(&connector, &desc(&target, true)).map(drop),
            Err(ConnError::AuthRefused),
            "{address}"
        );
        assert_eq!(
            connector.refusal(OWNER, NEED),
            Some(NeedRefusal::Policy(refusal_text::PLAINTEXT)),
            "{address}"
        );
        assert!(
            audited::naming(address).is_empty(),
            "{address}: no admission audited"
        );
    }
}

/// No acceptance on the open, loopback all the same: refused before the target is judged or dialled. The
/// owner-wide switch the connector holds for the owner does not stand in for it; the same open without a
/// credential is dialled under that switch (the control).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plaintext_loopback_without_the_acceptance_is_refused() {
    let (listener, addr) = far_end();
    let judge = Arc::new(Judge::default());
    let connector = connector(&judge);
    let target = format!("http://{addr}/v1");

    assert_eq!(
        credential_open(&connector, &desc(&target, false)).map(drop),
        Err(ConnError::AuthRefused)
    );
    assert!(judge.asked().is_empty(), "the refusal reached no judge");
    assert!(!dialled(&listener, SETTLE), "nothing was dialled");
    assert!(audited::naming(&addr.to_string()).is_empty());

    let conn =
        DeclaredConns::open_request(&connector, OWNER, NEED, &desc(&target, false), false, 5_000)
            .expect("the same open with no credential, under the owner-wide switch");
    assert!(dialled(&listener, LANDS));
    assert!(
        audited::naming(&addr.to_string()).is_empty(),
        "no credential rode it: nothing audited"
    );
    connector.close(OWNER, conn).expect("the close");
}

/// A name that resolves to loopback AND a public address: refused once its judgement answers, never on the
/// name; the same name resolving to loopback alone is admitted and audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plaintext_loopback_refuses_a_name_that_also_resolves_to_a_public_address() {
    let (listener, addr) = far_end();
    let judge = Arc::new(Judge::default());
    let connector = connector(&judge);
    let port = addr.port();
    let mixed = format!("mixed.test:{port}");
    let target = format!("http://{mixed}/v1");

    let conn = credential_open(&connector, &desc(&target, true))
        .expect("the open is taken while its judgement pends");
    judge.answer(
        &mixed,
        addr,
        vec![SocketAddr::new(at("203.0.113.7:1").ip(), port)],
    );
    assert_eq!(
        connector.write(OWNER, conn, b"", false, false),
        Err(ConnError::AuthRefused),
        "refused at the judged addresses"
    );
    assert!(!dialled(&listener, SETTLE), "nothing was dialled");
    assert!(audited::naming(&addr.to_string()).is_empty());
    connector.close(OWNER, conn).expect("the close");

    let only = format!("only.test:{port}");
    let target = format!("http://{only}/v1");
    let conn = credential_open(&connector, &desc(&target, true))
        .expect("the open is taken while its judgement pends");
    judge.answer(&only, addr, vec![SocketAddr::new(at("[::1]:1").ip(), port)]);
    let _ = connector.write(OWNER, conn, b"", false, false);
    assert!(dialled(&listener, LANDS), "loopback alone is dialled");
    assert_eq!(audited::naming(&addr.to_string()).len(), 1);
    connector.close(OWNER, conn).expect("the close");
}

/// A dial the operator's proxy would carry is never loopback-clear: refused at the open, neither the proxy nor
/// the target dialled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plaintext_loopback_is_never_admitted_through_the_proxy() {
    let (listener, addr) = far_end();
    let (proxy, proxy_at) = far_end();
    let judge = Arc::new(Judge::default());
    let connector = connector(&judge).proxying(Some(crate::proxy::test_config(
        "127.0.0.1",
        proxy_at.port(),
        None,
        "",
    )));
    let target = format!("http://{addr}/v1");

    assert_eq!(
        credential_open(&connector, &desc(&target, true)).map(drop),
        Err(ConnError::AuthRefused)
    );
    assert_eq!(
        connector.refusal(OWNER, NEED),
        Some(NeedRefusal::Policy(refusal_text::PLAINTEXT))
    );
    assert!(!dialled(&proxy, SETTLE), "the proxy was not dialled");
    assert!(!dialled(&listener, SETTLE), "the target was not dialled");
    assert!(audited::naming(&addr.to_string()).is_empty());
}

/// THE ADMISSION IS DECIDED ONCE (designer 1B, V-40490-REUSE-KEY): that this instance sends its credential in clear
/// to this loopback address is one fact per configuration, so it is audited once per (instance, dialled address)
/// per declaration of the need, never once per dial (a row per dial is a store write per served request). Every
/// dial below is its own connection (a credential in clear is never lent); only the first to an address writes.
/// A second address has its own record; the need declared again (a new configuration) audits its first dial again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plaintext_loopback_audits_each_instance_and_address_once_per_declaration() {
    const DIALS: usize = 4;
    let (listener, addr) = far_end();
    let (other, other_at) = far_end();
    let judge = Arc::new(Judge::default());
    let connector = connector(&judge);
    let dial = |listener: &TcpListener, addr: SocketAddr| {
        let target = format!("http://{addr}/v1");
        let conn = credential_open(&connector, &desc(&target, true))
            .expect("a credential in clear to loopback under the instance's acceptance");
        assert!(
            dialled(listener, LANDS),
            "every open dials its own connection"
        );
        connector.close(OWNER, conn).expect("the close");
    };
    // The record's own field (`addr:<address> `), so no other test's port can match it.
    let records = |addr: SocketAddr| audited::naming(&format!("addr:{addr} "));

    for _ in 0..DIALS {
        dial(&listener, addr);
    }
    let held = records(addr);
    assert_eq!(
        held.len(),
        1,
        "{DIALS} dials of one instance to one address leave one record: {held:?}"
    );
    assert!(
        held[0].contains(&format!("instance:{}", OWNER.0)),
        "the record names the instance: {held:?}"
    );

    dial(&other, other_at);
    dial(&other, other_at);
    assert_eq!(
        records(other_at).len(),
        1,
        "a second address has its own one record"
    );
    assert_eq!(records(addr).len(), 1, "and adds none to the first");

    declare(&connector);
    dial(&listener, addr);
    dial(&listener, addr);
    assert_eq!(
        records(addr).len(),
        2,
        "the need declared again (a new configuration): its first dial is audited again, once"
    );
}
