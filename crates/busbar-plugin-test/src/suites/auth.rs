// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth suite body (IF §14). Owned by auth kind work: this is the only file it edits. Drive the plugin with
//! [`super::harness::Harness`].
//!
//! What it runs, over the plugin image admitted into a `Registry<FakeNeeds>` (real `HOST`, `MemBinder`):
//!
//! 1. admit: the stamp names the auth kind;
//! 2. `check` (DRY_RUN) and `open` of the operator `config`, both answered OK, with no refusal recorded;
//! 3. the described surface the port reads: credential headers are non-empty lowercase, a declared issued kind
//!    is non-empty;
//! 4. every [`AuthCase`] through the port's `verify`, with `Expect::Subject` (an identity whose subject
//!    matches), `Expect::NotMine` (the plugin declines the request) or `Expect::Rejected` (a rejection with that
//!    kind code), a `verify_io` plugin's boxed chain included. `Expect::IssuedWanted` is the raw first answer; for
//!    every other expectation a first ISSUED_WANTED gets core's second call, with the credential scripted by
//!    [`FakeNeeds::issued`] under the plugin's D_ISSUED_KIND (empty when none was), and a second ISSUED_WANTED is
//!    BAD_CREDENTIAL. A plugin failure (`PortError`) or a verdict the case did not expect fails the suite and
//!    names the case. A responder (D_RESPONDER, A4) gets no second call: its every answer is `Responded` (decoded
//!    under the field rule; RSP_STATUS only on a method in its mask, `Expect::Responded`) or NOT_MINE, never an
//!    identity, and a head that carries no request field is NOT_MINE on every method;
//! 5. a plugin that does not declare FB_PROVISION answers `serve` as unsupported without a call;
//! 6. a config that is not JSON is refused by `check` (never an instance, never a fault);
//! 7. the instance closes (drops) and nothing the harness collected is a refusal the suite did not expect.
//!
//! [`super::auth_migrated`] runs the same steps on settings core migrated from older ones: the older bag opened and
//! settled as the migrate suite's first case checks it, each CORE_CFG(LIFT) literal moved into custody, then 2 to 7
//! on what core persisted.

use std::time::{Duration, Instant};

use super::Source;
use busbar_plugin_sdk::auth as abi;
use busbar_plugin_sdk::fail::refused::R_UNSUPPORTED;
use busbar_plugin_sdk::host_side::caller::CallStack;
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::auth::{
    AuthIn, AuthPort, FrameIn, FrameOut, OutboundAnswer, ServeIn, UpstreamIn, Verify, VerifyAnswer,
};
use busbar_ports::{CallCx, PortError};

use super::harness::Harness;
use super::{AuthCase, Expect, MigrateCase, MigrateExpect};
use crate::fake_needs::FakeNeeds;

/// The instance name every suite instance opens under.
const NAME: &str = "suite";

fn cx(n: u64) -> CallCx {
    CallCx {
        deadline: Instant::now() + Duration::from_secs(10),
        request_id: n,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

/// What a verdict says, for failure messages. Never prints secret bytes: identity records stay out.
fn describe(verdict: &Result<VerifyAnswer, PortError>) -> String {
    match verdict {
        Ok(VerifyAnswer::Identity(id)) => match id.replay() {
            Some((key, ttl_s)) => format!(
                "identity (subject {:?}) with a REPLAY record (key of {} bytes, ttl_s {ttl_s})",
                id.subject(),
                key.len()
            ),
            None => format!(
                "identity (subject {:?}) without a REPLAY record",
                id.subject()
            ),
        },
        Ok(VerifyAnswer::NotMine) => "not mine".to_owned(),
        Ok(VerifyAnswer::Refused { code, text }) => format!("rejected (code {code}, {text:?})"),
        Ok(VerifyAnswer::IssuedWanted(id)) => format!("issued wanted {id:?}"),
        Ok(VerifyAnswer::Responded(r)) => format!(
            "responded (status {:?}, {} fields)",
            r.status(),
            r.fields().count()
        ),
        Ok(VerifyAnswer::KeysStale) => "keys stale".to_owned(),
        Err(e) => format!("port error {e:?}"),
    }
}

fn expected(expect: &Expect<'_>) -> String {
    match expect {
        Expect::Subject(s) => format!("identity (subject {s:?})"),
        Expect::SubjectReplay {
            subject,
            key,
            ttl_s,
        } => format!(
            "identity (subject {subject:?}) with a REPLAY record (key of {} bytes, ttl_s {ttl_s})",
            key.len()
        ),
        Expect::IssuedWanted(id) => format!("issued wanted {id:?}"),
        Expect::KeysStale => "keys stale".to_owned(),
        Expect::NotMine => "not mine".to_owned(),
        Expect::Rejected(code) => format!("rejected (code {code})"),
        Expect::Responded { status, fields } => {
            format!("responded (status {status:?}, {} fields)", fields.len())
        }
    }
}

fn matches(expect: &Expect<'_>, verdict: &Result<VerifyAnswer, PortError>) -> bool {
    match (expect, verdict) {
        (Expect::Subject(want), Ok(VerifyAnswer::Identity(id))) => id.subject() == *want,
        (
            Expect::SubjectReplay {
                subject,
                key,
                ttl_s,
            },
            Ok(VerifyAnswer::Identity(id)),
        ) => id.subject() == *subject && id.replay() == Some((*key, *ttl_s)),
        (Expect::IssuedWanted(want), Ok(VerifyAnswer::IssuedWanted(id))) => id.as_ref() == *want,
        (Expect::KeysStale, Ok(VerifyAnswer::KeysStale)) => true,
        (Expect::NotMine, Ok(VerifyAnswer::NotMine)) => true,
        (Expect::Rejected(want), Ok(VerifyAnswer::Refused { code, .. })) => code == want,
        (Expect::Responded { status, fields }, Ok(VerifyAnswer::Responded(said))) => {
            said.status() == *status && said.fields().eq(fields.iter().copied())
        }
        _ => false,
    }
}

/// Every method of the route vocabulary (`busbar_contract` route `METHOD_*`): a responder's bare-head probes.
const METHODS: [&str; 9] = [
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
];

/// A4 design 3: what a responder (D_RESPONDER `mask`) said to case `n`. Its OK answer decodes as `Responded` under
/// the field rule (the port's decoder: a forbidden or malformed field, an ID_*, STRIP, REPLAY or ISSUED_WANTED is a
/// FAULT, so never an identity), names RSP_STATUS only on a head whose method is in its mask, and anything else
/// it says is NOT_MINE, which core reads as nothing.
fn responder_said(
    mask: u32,
    req: &AuthIn<'_>,
    verdict: &Result<VerifyAnswer, PortError>,
    n: usize,
) {
    use busbar_contract::route::method_bit;
    match verdict {
        Ok(VerifyAnswer::NotMine) => {}
        Ok(VerifyAnswer::Responded(said)) => assert!(
            said.status().is_none() || mask & method_bit(req.method) != 0,
            "auth suite: case {n} ({} {}): a responder names RSP_STATUS only on a method in its D_RESPONDER \
             mask {mask:#x}",
            req.method,
            req.path
        ),
        other => panic!(
            "auth suite: case {n} ({} {}): a responder (D_RESPONDER) answers response fields or NOT_MINE, \
             never {}",
            req.method,
            req.path,
            describe(other)
        ),
    }
}

/// One plugin `verify` invocation, driven to its answer. As in core (busbar-kernel `auth::chain_run::verify`), an
/// instance that declares a credential header and no need of the body is handed its declared headers and the cookie
/// lines only, and no body.
fn call(
    harness: &Harness,
    port: &dyn AuthPort,
    request_id: u64,
    req: &AuthIn<'_>,
    issued: Option<&[u8]>,
) -> Result<VerifyAnswer, PortError> {
    let mut handed = AuthIn { ..*req };
    let covers_body = port.facts() & (abi::FB_NEEDS_BODY | abi::FB_NEEDS_BODY_HASH) != 0;
    let names = port.cred_headers();
    let declared: Vec<_> = req
        .headers
        .iter()
        .filter(|pair| {
            let name = pair.name.get();
            name.eq_ignore_ascii_case("cookie")
                || names.iter().any(|n| n.eq_ignore_ascii_case(name))
        })
        .copied()
        .collect();
    if !names.is_empty() && !covers_body {
        handed.headers = &declared;
        handed.body = &[];
    }
    match port.verify(cx(request_id), &handed, issued) {
        Verify::Done(done) => done,
        Verify::Io(chain) => harness.block_on(chain),
    }
}

/// What core answers after a first ISSUED_WANTED (busbar-kernel `auth::chain_run::settle`): with no D_ISSUED_KIND,
/// BAD_CREDENTIAL; else the id looked up under that kind (here [`FakeNeeds::issued`], empty for an id nothing was
/// issued under) and `verify` called once more with it, where a second ISSUED_WANTED is BAD_CREDENTIAL.
fn looked_up(
    harness: &Harness,
    port: &dyn AuthPort,
    request_id: u64,
    req: &AuthIn<'_>,
    id: &str,
) -> Result<VerifyAnswer, PortError> {
    let rejected = || {
        Ok(VerifyAnswer::Refused {
            code: abi::BAD_CREDENTIAL,
            text: "auth admission refused".into(),
        })
    };
    let Some(kind) = port.issued_kind() else {
        return rejected();
    };
    let value = harness.needs().issued_value(kind, id);
    match call(harness, port, request_id, req, Some(&value)) {
        Ok(VerifyAnswer::IssuedWanted(_)) => rejected(),
        second => second,
    }
}

/// The plugin admitted under `needs`; its stamp must name the auth kind.
fn admitted(source: &Source, needs: FakeNeeds) -> Harness {
    let harness = match source.admit(needs) {
        Ok(h) => h,
        Err(refusal) => panic!("auth suite: admit refused the image: {refusal:?}"),
    };
    assert_eq!(
        harness.kind(),
        KindCode::Auth,
        "auth suite: the stamp of {} names kind {:?}, not auth",
        harness.identity(),
        harness.kind()
    );
    harness
}

pub(super) fn run(source: &Source, config: &[u8], needs: FakeNeeds, cases: &[AuthCase<'_>]) {
    run_on(&admitted(source, needs), config, cases);
}

/// The older `case.bag` opened and settled as the migrate suite's case 1 checks it (with the legacy marker at
/// `legacy`, if any), each CORE_CFG(LIFT) literal moved into custody as core moves it, then every step of [`run`]
/// on the settings core persisted: a literal secret in older settings verifies through the reference core wrote.
pub(super) fn migrated(
    source: &Source,
    case: &MigrateCase<'_>,
    legacy: &[&str],
    needs: FakeNeeds,
    expect: MigrateExpect<'_>,
    cases: &[AuthCase<'_>],
) {
    let MigrateExpect::Settled { config, core_cfg } = expect else {
        panic!("auth suite: an auth case runs on settings that open; a refused migration is the migrate suite's");
    };
    let harness = admitted(source, needs);
    if !legacy.is_empty() {
        harness.mark_legacy("migrate", legacy);
    }
    let persisted = super::migrate::persisted(&harness, case, config, core_cfg);
    run_on(&harness, &persisted, cases);
}

fn run_on(harness: &Harness, config: &[u8], cases: &[AuthCase<'_>]) {
    // check (DRY_RUN) and open of the operator config.
    if let Err(e) = harness.check(NAME, config) {
        panic!("auth suite: check refused the config: {e:?}");
    }
    let port = match harness.open_auth(NAME, config) {
        Ok(port) => port,
        Err(e) => panic!("auth suite: open refused the config: {e:?}"),
    };
    // The settled answer of open (canonical CONFIG, CORE_CFG*) is for the migrate suite; drain it so a later
    // open of the same name starts clean.
    let _ = harness.settled(NAME);

    // The described surface the adapter reads.
    for header in port.cred_headers() {
        assert!(
            !header.is_empty() && header.bytes().all(|b| !b.is_ascii_uppercase()),
            "auth suite: D_CARRIER header field {header:?} must be non-empty lowercase"
        );
    }
    if let Some(kind) = port.issued_kind() {
        assert!(!kind.is_empty(), "auth suite: D_ISSUED_KIND is empty");
    }

    // A4: a responder (D_RESPONDER) answers response fields or nothing; it never identifies.
    let responder = port.responder();

    // Every case through verify: the raw first answer for an ISSUED_WANTED case, else core's final verdict.
    for (n, case) in cases.iter().enumerate() {
        let request_id = u64::try_from(n).unwrap_or(u64::MAX).saturating_add(1);
        let first = call(harness, &*port, request_id, &case.req, None);
        let verdict = match (&case.expect, first) {
            (Expect::IssuedWanted(_), first) => first,
            (_, first) if responder.is_some() => first,
            (_, Ok(VerifyAnswer::IssuedWanted(id))) => {
                looked_up(harness, &*port, request_id, &case.req, &id)
            }
            (_, first) => first,
        };
        if let Some(mask) = responder {
            responder_said(mask, &case.req, &verdict, n);
        }
        assert!(
            matches(&case.expect, &verdict),
            "auth suite: case {n} ({} {}): expected {}, got {}",
            case.req.method,
            case.req.path,
            expected(&case.expect),
            describe(&verdict)
        );
    }

    // A4: a responder answers only what a request asks: a head that carries no request field is NOT_MINE on
    // every method, whatever the operator's cases cover.
    if responder.is_some() {
        for (n, method) in METHODS.into_iter().enumerate() {
            let req = AuthIn {
                method,
                path: "/",
                query: "",
                authority: "suite",
                headers: &[],
                peer: "",
                tls_peer_cert: &[],
                body: &[],
                now_s: 0,
            };
            let request_id = (u64::MAX - 1).saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
            let said = call(harness, &*port, request_id, &req, None);
            assert!(
                matches!(said, Ok(VerifyAnswer::NotMine)),
                "auth suite: a responder answers only what a request asks: a head that carries no request \
                 field ({method} /) must be NOT_MINE, got {}",
                describe(&said)
            );
        }
    }

    // A plugin without FB_PROVISION answers serve as unsupported, without a call.
    if port.facts() & abi::FB_PROVISION == 0 {
        let req = ServeIn {
            method: "GET",
            path: "/",
            query: "",
            headers: &[],
            body: &[],
            client: "suite",
        };
        let answer = harness.block_on(port.serve(cx(u64::MAX), &req));
        assert!(
            matches!(&answer, Err(PortError::Refused { code, .. }) if *code == R_UNSUPPORTED),
            "auth suite: serve on a plugin without FB_PROVISION must be REFUSED R_UNSUPPORTED, got {}",
            match &answer {
                Ok(_) => "an answer".to_owned(),
                Err(e) => format!("{e:?}"),
            }
        );
    }

    // A1: every frame style (STYLE_FRAME) of the image runs the frame conformance.
    let identity = harness.identity();
    let styles = harness.registry().outbound_styles();
    let framed = styles
        .iter()
        .filter(|(image, _)| *image == identity)
        .flat_map(|(_, words)| words.iter())
        .filter(|style| harness.registry().style_flags(identity, style) & abi::STYLE_FRAME != 0);
    for style in framed {
        frame_conformance(harness, &*port, style);
    }

    // A config that is not JSON is refused as a config, never opened.
    assert!(
        harness.check("suite-bad", b"\xff not json").is_err(),
        "auth suite: check accepted a config that is not JSON"
    );
    let expected_refusals = 1;

    // Close: drop the port (and with it the instance's last reference).
    drop(port);
    let refusals = harness.refusals();
    assert_eq!(
        refusals.len(),
        expected_refusals,
        "auth suite: refusals beyond the bad-config probe: {refusals:?}"
    );
    harness.assert_needs_declared("auth");
}

/// What a frame answer says, for failure messages. Never prints the wrapped bytes or the state.
fn said(answer: &Result<FrameOut, PortError>) -> String {
    match answer {
        Ok(out) => format!(
            "an answer (FR_OUT {} bytes, FR_CHAIN_NEXT {} bytes)",
            out.out.len(),
            out.chain_next.len()
        ),
        Err(e) => format!("{e:?}"),
    }
}

/// A1 design 4.1, the frame conformance of one STYLE_FRAME `style`: its `outbound` answers CHAIN_SEED (the port's
/// decoder holds it to 1..=1024 bytes); a frame answer is within its bounds (FR_OUT at most payload + 4 KiB,
/// FR_CHAIN_NEXT 1..=1024 bytes, any other tag a FAULT, all enforced by the port's decoder); the state is only
/// what core passes (the same state and message give the same answer, so a failed call that core does not
/// apply leaves nothing behind) and advances on an OK answer; FRAME_LAST with an empty payload is answered; a
/// zero-length payload without FRAME_LAST is answered or refused, never failed.
fn frame_conformance(harness: &Harness, port: &dyn AuthPort, style: &str) {
    let head = UpstreamIn {
        method: "POST",
        url: "https://suite.invalid/stream",
        headers: busbar_ports::auth::Head::default(),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: true,
    };
    let seed = match harness.block_on(port.outbound(cx(u64::MAX - 20), &head)) {
        Ok(OutboundAnswer {
            chain_seed: Some(seed),
            ..
        }) => seed,
        Ok(_) => panic!("auth suite: frame style {style:?}: outbound answered without CHAIN_SEED"),
        Err(e) => {
            panic!("auth suite: frame style {style:?}: outbound must answer CHAIN_SEED, got {e:?}")
        }
    };
    let now_s = 1_700_000_000;
    let frame = |n: u64, chain: &[u8], payload: &[u8], last: bool| {
        let req = FrameIn {
            chain,
            payload,
            last,
            now_s,
        };
        harness.block_on(port.frame(cx(u64::MAX - 20 + n), &req))
    };
    let ok = |what: &str, answer: Result<FrameOut, PortError>| match answer {
        Ok(out) => out,
        Err(e) => panic!("auth suite: frame style {style:?}: {what} must be answered, got {e:?}"),
    };
    let first = ok(
        "a message on the seed",
        frame(1, seed.as_slice(), b"one", false),
    );
    let again = ok(
        "the same message again",
        frame(2, seed.as_slice(), b"one", false),
    );
    assert!(
        first.out == again.out && first.chain_next.as_slice() == again.chain_next.as_slice(),
        "auth suite: frame style {style:?}: the chain state is only what core passes: the same state and message \
         must give the same answer"
    );
    let second = ok(
        "the next message",
        frame(3, first.chain_next.as_slice(), b"two", false),
    );
    assert!(
        second.chain_next.as_slice() != first.chain_next.as_slice(),
        "auth suite: frame style {style:?}: an OK answer advances the chain state"
    );
    let large = vec![0x5a; 64 * 1024];
    ok(
        "a 64 KiB message",
        frame(4, second.chain_next.as_slice(), &large, false),
    );
    let empty = frame(5, second.chain_next.as_slice(), b"", false);
    assert!(
        matches!(&empty, Ok(_) | Err(PortError::Refused { .. })),
        "auth suite: frame style {style:?}: a zero-length payload without FRAME_LAST is answered or refused, got {}",
        said(&empty)
    );
    ok(
        "FRAME_LAST",
        frame(6, second.chain_next.as_slice(), b"", true),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::auth::{tag, AuthReq};
    use busbar_plugin_sdk::fail::{refused::R_CONFIG, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Writer};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// One D_CARRIER: the request header `field` this fixture reads its credential from.
    fn header_carrier(d: &mut Describe<'_>, field: &str) {
        d.item_pod_nested(
            tag::D_CARRIER,
            &busbar_plugin_sdk::auth::CarrierRec {
                place: busbar_plugin_sdk::auth::CF_HEADER,
                flags: 0,
            },
            |w| w.put_text(tag::DC_FIELD, field),
        );
    }

    static VERIFIES: AtomicUsize = AtomicUsize::new(0);
    static REFRESHES: AtomicUsize = AtomicUsize::new(0);
    pub struct RawAuth;
    impl Open for RawAuth {
        async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_: &Host, config: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            busbar_contract::json::parse_value(config)
                .map(|_| ())
                .map_err(|_| Fail::refused(R_CONFIG))
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            d.methods(abi::M_VERIFY | abi::M_REFRESH);
            header_carrier(d, "authorization");
        }
    }
    impl busbar_plugin_sdk::Auth for RawAuth {
        fn verify(&self, _: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            VERIFIES.fetch_add(1, Ordering::SeqCst);
            match req.path.get() {
                "/issued" => {
                    out.put_text(tag::ISSUED_WANTED, "key")
                        .map_err(|_| Fail::refused(R_CONFIG))?;
                    Ok(())
                }
                _ => Err(Fail::refused(abi::KEYS_STALE)),
            }
        }
        async fn refresh(
            &self,
            _: &'static Host,
        ) -> Result<busbar_plugin_sdk::records::Reply, Fail> {
            REFRESHES.fetch_add(1, Ordering::SeqCst);
            Ok(busbar_plugin_sdk::records::Reply::new())
        }
    }
    busbar_plugin_sdk::plugin!(Auth, RawAuth, name: "fixture-raw-auth");

    #[test]
    fn suite_observes_issued_wanted_and_keys_stale_without_host_retries() {
        let request = |path| busbar_ports::auth::AuthIn {
            method: "GET",
            path,
            query: "",
            authority: "example",
            headers: &[],
            peer: "",
            tls_peer_cert: &[],
            body: &[],
            now_s: 1000,
        };
        let cases = [
            AuthCase {
                req: request("/issued"),
                expect: Expect::IssuedWanted("key"),
            },
            AuthCase {
                req: request("/stale"),
                expect: Expect::KeysStale,
            },
        ];
        run(&Source::Header(&PLUGIN), b"{}", FakeNeeds::new(), &cases);
        assert_eq!(
            VERIFIES.load(Ordering::SeqCst),
            2,
            "one port call makes one plugin call"
        );
        assert_eq!(
            REFRESHES.load(Ordering::SeqCst),
            0,
            "the loader never refreshes a raw answer"
        );
    }

    /// An auth plugin that answers an identity with a REPLAY record on `/signed` and without one on `/plain`.
    mod replay {
        use super::*;
        use busbar_plugin_sdk::auth::ReplayRec;

        pub(super) const KEY: &[u8] = b"standard-webhooks/1700000000/msg_1";
        pub(super) const TTL_S: u64 = 300;
        pub(super) const SUBJECT: &str = "hook";

        pub struct ReplayAuth;
        impl Open for ReplayAuth {
            async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
                Ok(Self)
            }
            fn check(_: &Host, config: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
                busbar_contract::json::parse_value(config)
                    .map(|_| ())
                    .map_err(|_| Fail::refused(R_CONFIG))
            }
            fn describe(d: &mut Describe<'_>) {
                d.schema(r#"{"type":"object"}"#);
                d.methods(abi::M_VERIFY);
                header_carrier(d, "webhook-signature");
            }
        }
        impl busbar_plugin_sdk::Auth for ReplayAuth {
            fn verify(&self, _: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let full = |_| Fail::refused(R_CONFIG);
                out.put_text(busbar_plugin_sdk::records::tag::ID_SUBJECT, SUBJECT)
                    .map_err(full)?;
                if req.path.get() == "/signed" {
                    out.put_pod_tail(tag::REPLAY, &ReplayRec { ttl_s: TTL_S }, KEY)
                        .map_err(full)?;
                }
                Ok(())
            }
        }
        busbar_plugin_sdk::plugin!(Auth, ReplayAuth, name: "fixture-replay-auth");

        pub(super) fn run_one(path: &str, expect: Expect<'_>) {
            let req = busbar_ports::auth::AuthIn {
                method: "POST",
                path,
                query: "",
                authority: "example",
                headers: &[],
                peer: "",
                tls_peer_cert: &[],
                body: &[],
                now_s: 1000,
            };
            run(
                &Source::Header(&PLUGIN),
                b"{}",
                FakeNeeds::new(),
                &[AuthCase { req, expect }],
            );
        }
    }

    #[test]
    fn replay_expect_passes_on_the_right_key_and_ttl() {
        replay::run_one(
            "/signed",
            Expect::SubjectReplay {
                subject: replay::SUBJECT,
                key: replay::KEY,
                ttl_s: replay::TTL_S,
            },
        );
    }

    #[test]
    fn replay_expect_is_not_asserted_by_a_plain_subject() {
        replay::run_one("/signed", Expect::Subject(replay::SUBJECT));
        replay::run_one("/plain", Expect::Subject(replay::SUBJECT));
    }

    #[test]
    #[should_panic(expected = "expected identity (subject \"hook\") with a REPLAY record")]
    fn replay_expect_fails_on_a_wrong_key() {
        replay::run_one(
            "/signed",
            Expect::SubjectReplay {
                subject: replay::SUBJECT,
                key: b"standard-webhooks/1700000000/msg_2",
                ttl_s: replay::TTL_S,
            },
        );
    }

    #[test]
    #[should_panic(expected = "expected identity (subject \"hook\") with a REPLAY record")]
    fn replay_expect_fails_on_a_wrong_ttl() {
        replay::run_one(
            "/signed",
            Expect::SubjectReplay {
                subject: replay::SUBJECT,
                key: replay::KEY,
                ttl_s: replay::TTL_S + 1,
            },
        );
    }

    #[test]
    #[should_panic(expected = "got identity (subject \"hook\") without a REPLAY record")]
    fn replay_expect_fails_on_a_missing_record() {
        replay::run_one(
            "/plain",
            Expect::SubjectReplay {
                subject: replay::SUBJECT,
                key: replay::KEY,
                ttl_s: replay::TTL_S,
            },
        );
    }

    /// An auth plugin that answers ISSUED_WANTED and judges the credential core looked up for it.
    mod issued {
        use super::*;
        use busbar_plugin_sdk::auth::{IssuedShapeRec, BAD_CREDENTIAL, REQ_ISSUED_LOOKED_UP};
        use busbar_plugin_sdk::records::{tag as rec, Full, Nested};

        pub(super) const KIND: &str = "fixture-key";
        pub(super) const ID: &str = "AKIAFIXTURE000000001";
        pub(super) const KEY: &[u8] = b"fixture/secret+KEY0000000000000000000000";
        pub(super) const SUBJECT: &str = "issued-subject";

        pub(super) static VERIFIES: AtomicUsize = AtomicUsize::new(0);

        fn shape_texts(w: &mut Nested<'_>) -> Result<(), Full> {
            for text in [
                "AKIA",
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
            ] {
                w.put_text(rec::TEXT, text)?;
            }
            Ok(())
        }

        pub struct IssuedAuth;
        impl Open for IssuedAuth {
            async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
                Ok(Self)
            }
            fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.schema(r#"{"type":"object"}"#);
                d.methods(abi::M_VERIFY);
                header_carrier(d, "authorization");
                d.item_text(tag::D_ISSUED_KIND, KIND);
                d.item_pod_nested(
                    tag::D_ISSUED_SHAPE,
                    &IssuedShapeRec {
                        id_len: 20,
                        secret_len: 40,
                    },
                    shape_texts,
                );
            }
        }
        impl busbar_plugin_sdk::Auth for IssuedAuth {
            /// `/known` and `/unknown` ask for an id, then judge what core looked up; `/again` asks a second
            /// time, which core rejects.
            fn verify(&self, _: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                VERIFIES.fetch_add(1, Ordering::SeqCst);
                let looked_up = req.flags & REQ_ISSUED_LOOKED_UP != 0;
                let wanted = match req.path.get() {
                    "/known" => ID,
                    "/unknown" => "AKIAUNKNOWN000000001",
                    "/again" => ID,
                    _ => return Err(Fail::refused(abi::NOT_MINE)),
                };
                if !looked_up || req.path.get() == "/again" {
                    return out
                        .put_text(tag::ISSUED_WANTED, wanted)
                        .map_err(|_| Fail::refused(R_CONFIG));
                }
                if req.issued.get() == KEY {
                    out.put_text(rec::ID_SUBJECT, SUBJECT)
                        .map_err(|_| Fail::refused(R_CONFIG))
                } else {
                    Err(Fail::refused(BAD_CREDENTIAL))
                }
            }
        }
        busbar_plugin_sdk::plugin!(Auth, IssuedAuth, name: "fixture-issued-auth");
    }

    /// An auth plugin whose older settings held its bearer key as a literal at `/token`: a converting open takes the
    /// literal and names it CORE_CFG(LIFT); every later open reads the key through the reference core wrote there.
    mod lift {
        use super::*;
        use busbar_contract::json::{self, JsonValueTrait};
        use busbar_plugin_sdk::need::{need, SecretHandle};
        use busbar_plugin_sdk::records::{core_cfg, settled, tag as rec, Full};
        use busbar_plugin_sdk::secure::SecureVec;

        pub(super) const BAG: &[u8] = br#"{"token":"lifted-bearer-key"}"#;
        pub(super) const SUBJECT: &str = "lifted-subject";

        /// The settings it opened with, the key, and whether the key came as a literal.
        pub struct LiftAuth(Vec<u8>, SecureVec, bool);

        impl Open for LiftAuth {
            async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
                let config = config.to_vec();
                let value = json::parse_value(&config).map_err(|_| Fail::refused(R_CONFIG))?;
                let token = value.get("token").ok_or_else(|| Fail::refused(R_CONFIG))?;
                if let Some(literal) = token.as_str() {
                    let key = SecureVec::from(literal.as_bytes());
                    return Ok(Self(config, key, true));
                }
                let handle = token
                    .get("$secret")
                    .and_then(|n| n.as_u64())
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| Fail::refused(R_CONFIG))?;
                let key = need::secret(SecretHandle(handle)).await?;
                Ok(Self(config, key, false))
            }
            fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.schema(r#"{"type":"object"}"#).secret_path("/token");
                d.methods(abi::M_VERIFY);
                header_carrier(d, "authorization");
            }
            fn settled(&self, out: &mut Out<'_>) -> Result<(), Full> {
                settled::config(out, &self.0)?;
                if self.2 {
                    settled::core_cfg(out, core_cfg::LIFT, "", br#""/token""#)?;
                }
                Ok(())
            }
        }
        impl busbar_plugin_sdk::Auth for LiftAuth {
            /// `authorization: Bearer <key>` is the subject; another bearer is BAD_CREDENTIAL; none is not mine.
            fn verify(&self, _: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let Some(line) = req
                    .headers
                    .get()
                    .iter()
                    .find(|p| p.name.get() == "authorization")
                else {
                    return Err(Fail::refused(abi::NOT_MINE));
                };
                let presented = line.value.get().strip_prefix(b"Bearer ".as_slice());
                if presented == Some(&self.1[..]) {
                    out.put_text(rec::ID_SUBJECT, SUBJECT)
                        .map_err(|_| Fail::refused(R_CONFIG))
                } else {
                    Err(Fail::refused(abi::BAD_CREDENTIAL))
                }
            }
        }
        busbar_plugin_sdk::plugin!(Auth, LiftAuth, name: "fixture-lift-auth");
    }

    /// Older settings with a literal key at a secret position: the converting open lifts it, and the auth cases run
    /// on the settings core persisted, where the key is the reference core wrote, resolved by custody to the literal.
    #[test]
    fn a_migrated_literal_secret_verifies_through_the_reference_core_wrote() {
        use super::super::{auth_migrated, harness::OpenPurpose, MigrateCase, MigrateExpect};
        use busbar_plugin_sdk::records::core_cfg::LIFT;
        use busbar_plugin_sdk::types::{Bytes, Pair, Str};
        let line = |value: &'static str| Pair {
            name: Str::new("authorization"),
            value: Bytes::new(value.as_bytes()),
        };
        fn with<'a>(headers: &'a [Pair<'a>]) -> busbar_ports::auth::AuthIn<'a> {
            busbar_ports::auth::AuthIn {
                headers,
                ..request("/")
            }
        }
        let good = [line("Bearer lifted-bearer-key")];
        let bad = [line("Bearer another-key")];
        let cases = [
            AuthCase {
                req: with(&good),
                expect: Expect::Subject(lift::SUBJECT),
            },
            AuthCase {
                req: with(&bad),
                expect: Expect::Rejected(abi::BAD_CREDENTIAL),
            },
            AuthCase {
                req: request("/"),
                expect: Expect::NotMine,
            },
        ];
        auth_migrated(
            &lift::PLUGIN,
            MigrateCase {
                bag: lift::BAG,
                purpose: OpenPurpose::ConvertUnstamped,
                limits: Default::default(),
            },
            &[],
            FakeNeeds::new(),
            MigrateExpect::Settled {
                config: Some(lift::BAG),
                core_cfg: &[(LIFT, "", br#""/token""#)],
            },
            &cases,
        );
    }

    fn request(path: &str) -> busbar_ports::auth::AuthIn<'_> {
        busbar_ports::auth::AuthIn {
            method: "GET",
            path,
            query: "",
            authority: "example",
            headers: &[],
            peer: "",
            tls_peer_cert: &[],
            body: &[],
            now_s: 1000,
        }
    }

    /// A case that expects a final verdict from a plugin that first answers ISSUED_WANTED gets core's second
    /// call: the id looked up under D_ISSUED_KIND in `FakeNeeds::issued` (empty when none is scripted), and a
    /// second ISSUED_WANTED rejected BAD_CREDENTIAL. A case that expects ISSUED_WANTED stays one raw call.
    #[test]
    fn the_second_verify_after_issued_wanted_is_driven_with_the_scripted_credential() {
        use busbar_plugin_sdk::auth::BAD_CREDENTIAL;
        let cases = [
            AuthCase {
                req: request("/known"),
                expect: Expect::Subject(issued::SUBJECT),
            },
            AuthCase {
                req: request("/unknown"),
                expect: Expect::Rejected(BAD_CREDENTIAL),
            },
            AuthCase {
                req: request("/again"),
                expect: Expect::Rejected(BAD_CREDENTIAL),
            },
            AuthCase {
                req: request("/known"),
                expect: Expect::IssuedWanted(issued::ID),
            },
        ];
        let mut needs = FakeNeeds::new();
        needs.issued(issued::KIND, issued::ID, issued::KEY);
        run(&Source::Header(&issued::PLUGIN), b"{}", needs, &cases);
        assert_eq!(
            issued::VERIFIES.load(Ordering::SeqCst),
            7,
            "two calls for each final verdict after ISSUED_WANTED, one for the raw ISSUED_WANTED case"
        );
    }

    /// A4 responder fixtures (D_RESPONDER = OPTIONS). Each answers `vary: origin` to a head carrying `origin`, and
    /// RSP_STATUS 204 on such an OPTIONS head; what each does besides is its name.
    mod responder {
        use super::*;
        use busbar_contract::route::METHOD_OPTIONS;
        use busbar_plugin_sdk::records::U32Rec;

        fn describe_responder(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            d.methods(abi::M_VERIFY);
            d.item_pod_nested(
                tag::D_RESPONDER,
                &busbar_plugin_sdk::records::MaskRec {
                    mask: u64::from(METHOD_OPTIONS),
                },
                |_| Ok(()),
            );
        }

        fn check_json(config: &[u8]) -> Result<(), Fail> {
            busbar_contract::json::parse_value(config)
                .map(|_| ())
                .map_err(|_| Fail::refused(R_CONFIG))
        }

        /// The stamp of a head that carries `origin` (or of every head, with `always`); NOT_MINE otherwise.
        fn stamp(req: &AuthReq<'_>, out: &mut Out<'_>, always: bool) -> Result<(), Fail> {
            let full = |_| Fail::refused(R_CONFIG);
            let origin = req
                .headers
                .get()
                .iter()
                .any(|pair| pair.name.get() == "origin");
            if !origin && !always {
                return Err(Fail::refused(abi::NOT_MINE));
            }
            out.put_pair(tag::RSP_FIELD, "vary", b"origin")
                .map_err(full)?;
            if origin && req.method.get() == "OPTIONS" {
                out.put_pod(tag::RSP_STATUS, &U32Rec { value: 204, _r: 0 })
                    .map_err(full)?;
            }
            Ok(())
        }

        /// Conforming: nothing (NOT_MINE) on a head without `origin`.
        pub mod conforming {
            use super::*;
            pub struct Conforming;
            impl Open for Conforming {
                async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
                    Ok(Self)
                }
                fn check(_: &Host, config: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
                    check_json(config)
                }
                fn describe(d: &mut Describe<'_>) {
                    describe_responder(d);
                }
            }
            impl busbar_plugin_sdk::Auth for Conforming {
                fn verify(
                    &self,
                    _: &Host,
                    req: &AuthReq<'_>,
                    out: &mut Out<'_>,
                ) -> Result<(), Fail> {
                    stamp(req, out, false)
                }
            }
            busbar_plugin_sdk::plugin!(Auth, Conforming, name: "fixture-responder-auth");
        }

        /// Stamps every head, one that carries no request field included: a responder answers only what a request
        /// asks, so the suite refuses it.
        pub mod stamps_every_head {
            use super::*;
            pub struct Always;
            impl Open for Always {
                async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
                    Ok(Self)
                }
                fn check(_: &Host, config: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
                    check_json(config)
                }
                fn describe(d: &mut Describe<'_>) {
                    describe_responder(d);
                }
            }
            impl busbar_plugin_sdk::Auth for Always {
                fn verify(
                    &self,
                    _: &Host,
                    req: &AuthReq<'_>,
                    out: &mut Out<'_>,
                ) -> Result<(), Fail> {
                    stamp(req, out, true)
                }
            }
            busbar_plugin_sdk::plugin!(Auth, Always, name: "fixture-responder-always-auth");
        }
    }

    /// The one request field a responder fixture answers to.
    fn origin() -> [busbar_plugin_sdk::types::Pair<'static>; 1] {
        [busbar_plugin_sdk::types::Pair {
            name: busbar_plugin_sdk::types::Str::new("origin"),
            value: busbar_plugin_sdk::types::Bytes::new(b"https://app.example"),
        }]
    }

    fn from_origin<'a>(
        method: &'a str,
        headers: &'a [busbar_plugin_sdk::types::Pair<'a>],
    ) -> busbar_ports::auth::AuthIn<'a> {
        busbar_ports::auth::AuthIn {
            method,
            headers,
            ..request("/plane-a")
        }
    }

    /// A conforming responder's cases: an OK answer is `Responded` under the field rule (RSP_STATUS only on its
    /// masked OPTIONS), and a head with no `origin` is NOT_MINE.
    #[test]
    fn suite_passes_a_conforming_responder() {
        let origin = origin();
        let vary: &[(&str, &[u8])] = &[("vary", b"origin".as_slice())];
        let cases = [
            AuthCase {
                req: from_origin("OPTIONS", &origin),
                expect: Expect::Responded {
                    status: Some(204),
                    fields: vary,
                },
            },
            AuthCase {
                req: from_origin("POST", &origin),
                expect: Expect::Responded {
                    status: None,
                    fields: vary,
                },
            },
            AuthCase {
                req: request("/plane-a"),
                expect: Expect::NotMine,
            },
        ];
        run(
            &Source::Header(&responder::conforming::PLUGIN),
            b"{}",
            FakeNeeds::new(),
            &cases,
        );
    }

    /// A responder that stamps a head carrying no request field fails the suite, whatever its own cases say.
    #[test]
    #[should_panic(expected = "a head that carries no request field")]
    fn suite_refuses_a_responder_that_stamps_a_bare_head() {
        let origin = origin();
        let cases = [AuthCase {
            req: from_origin("POST", &origin),
            expect: Expect::Responded {
                status: None,
                fields: &[("vary", b"origin".as_slice())],
            },
        }];
        run(
            &Source::Header(&responder::stamps_every_head::PLUGIN),
            b"{}",
            FakeNeeds::new(),
            &cases,
        );
    }
}
