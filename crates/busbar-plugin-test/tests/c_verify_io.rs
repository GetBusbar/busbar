// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-VERIFY-IO (D-AUTH-VERIFY-IO): an auth image that verifies with `verify_io` (M_VERIFY_IO) is admitted, opened
//! and judged end to end: the loader's adapter answers `Verify::Io`, the chain crosses the image's `verify_io`
//! slot with the Q_* request in the contract's order, and the answer (identity, NOT_MINE, BAD_CREDENTIAL, or
//! ISSUED_WANTED with core's second call carrying Q_ISSUED) comes back through the port. The other side is the
//! reference I/O auth (`fixtures/ref_auth_io.rs`), which refuses any request whose records are missing, reordered
//! or extra. Three shipping enterprise images (auth-scim, auth-entra, auth-google-workspace) implement this
//! method; this case is what keeps it from being deleted as "named by no image" again.

use std::time::{Duration, Instant};

use busbar_plugin_sdk::auth::BAD_CREDENTIAL;
use busbar_plugin_sdk::host_side::caller::CallStack;
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::{self, AuthCase, Expect};
use busbar_ports::auth::{AuthIn, Verify, VerifyAnswer};
use busbar_ports::CallCx;

use crate::ref_auth_io;

const CONFIG: &[u8] = br#"{"token":"reference-io-bearer","subject":"ref-io"}"#;
/// What the reference spells for `request(..)` with the right bearer: every field it read, in order.
const SPELLED: &str = "ref-io|POST|gw.example|/v1/x|a=1|10.0.0.1:443|4|2|1700000000";
const ID: &str = "RIOFIXTURE0000000001";
const SECRET: &[u8] = b"ReferenceIoSecret000000000000001";

fn header<'a>(name: &'a str, value: &'a [u8]) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value),
    }
}

fn request<'a>(headers: &'a [Pair<'a>]) -> AuthIn<'a> {
    AuthIn {
        method: "POST",
        path: "/v1/x",
        query: "a=1",
        authority: "gw.example",
        headers,
        peer: "10.0.0.1:443",
        tls_peer_cert: b"cert",
        body: b"{}",
        now_s: 1_700_000_000,
    }
}

fn issued_header() -> Vec<u8> {
    let mut v = b"Issued ".to_vec();
    v.extend_from_slice(ID.as_bytes());
    v.push(b':');
    v.extend_from_slice(SECRET);
    v
}

fn cx(n: u64) -> CallCx {
    CallCx {
        deadline: Instant::now() + Duration::from_secs(10),
        request_id: n,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

/// The auth suite over a verify_io image: every verdict the method can give, the ISSUED_WANTED round trip included.
#[test]
fn a_verify_io_image_passes_the_auth_suite() {
    let bearer = [header("authorization", b"Bearer reference-io-bearer")];
    let wrong = [header("authorization", b"Bearer not-the-token")];
    let other = [header("x-other", b"value")];
    let issued = issued_header();
    let issued_ok = [header("authorization", &issued)];
    let wrong_secret = [header(
        "authorization",
        b"Issued RIOFIXTURE0000000001:ReferenceIoSecret000000000000002",
    )];
    let unknown_id = [header(
        "authorization",
        b"Issued RIOUNKNOWN0000000001:ReferenceIoSecret000000000000001",
    )];
    let cases = [
        AuthCase {
            req: request(&bearer),
            expect: Expect::Subject(SPELLED),
        },
        AuthCase {
            req: request(&wrong),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request(&other),
            expect: Expect::NotMine,
        },
        AuthCase {
            req: request(&issued_ok),
            expect: Expect::IssuedWanted(ID),
        },
        AuthCase {
            req: request(&issued_ok),
            expect: Expect::Subject("issued:RIOFIXTURE0000000001"),
        },
        AuthCase {
            req: request(&wrong_secret),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
        AuthCase {
            req: request(&unknown_id),
            expect: Expect::Rejected(BAD_CREDENTIAL),
        },
    ];
    let mut needs = FakeNeeds::new();
    needs.issued(ref_auth_io::KIND, ID, SECRET);
    suites::auth(ref_auth_io::PLUGIN.plugin(), CONFIG, needs, &cases);
}

/// The port answers a verify_io image with a chain (`Verify::Io`), never inline, and the second call after a lookup
/// carries the looked-up credential to the image as Q_ISSUED.
#[test]
fn the_port_dispatches_verify_io_as_a_chain() {
    let h = Harness::admit(ref_auth_io::PLUGIN.plugin(), FakeNeeds::new()).expect("admitted");
    let port = h.open_auth("io", CONFIG).expect("opened");

    let bearer = [header("authorization", b"Bearer reference-io-bearer")];
    let said = match port.verify(cx(1), &request(&bearer), None) {
        Verify::Io(chain) => h.block_on(chain),
        Verify::Done(_) => panic!("a verify_io image answers through a chain, never inline"),
    };
    match said {
        Ok(VerifyAnswer::Identity(id)) => assert_eq!(id.subject(), SPELLED),
        other => panic!("expected an identity, got {other:?}"),
    }

    let issued = issued_header();
    let issued_req = [header("authorization", &issued)];
    let first = match port.verify(cx(2), &request(&issued_req), None) {
        Verify::Io(chain) => h.block_on(chain),
        Verify::Done(_) => panic!("a verify_io image answers through a chain, never inline"),
    };
    assert!(
        matches!(&first, Ok(VerifyAnswer::IssuedWanted(id)) if id.as_ref() == ID),
        "the first call asks for the issued credential: {first:?}"
    );
    let second = match port.verify(cx(3), &request(&issued_req), Some(SECRET)) {
        Verify::Io(chain) => h.block_on(chain),
        Verify::Done(_) => panic!("a verify_io image answers through a chain, never inline"),
    };
    match second {
        Ok(VerifyAnswer::Identity(id)) => assert_eq!(id.subject(), "issued:RIOFIXTURE0000000001"),
        other => panic!("expected the issued identity, got {other:?}"),
    }
}
