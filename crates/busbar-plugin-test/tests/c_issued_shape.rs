// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ISSUED-SHAPE (ABI-MIN3-INTERFACE §14): D_ISSUED_SHAPE describe rules, `Registry::issued_shapes`,
//! malformed describe refusal, and issued-credential verification over the admitted auth port.
//! Production minting over `IssuedShape` is additionally covered in `busbar-engine::authn`
//! (`an_issued_credential_is_drawn_in_its_shape_and_looked_up_by_its_owner`) and wired via
//! `busbar-admin::with_images` and `busbar-host::Auth::open_granted`.

use std::time::{Duration, Instant};

use busbar_plugin_loader::refusal::RefusalCode;
use busbar_plugin_sdk::auth::{self, IssuedShapeRec, BAD_CREDENTIAL};
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::caller::CallStack;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as record, Full, Nested, Writer};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_plugin_sdk::Auth;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::auth::{AuthIn, IssuedShape, Verify, VerifyAnswer};
use busbar_ports::CallCx;

use crate::ref_auth_io;

const CONFIG: &[u8] = br#"{"token":"reference-io-bearer","subject":"ref-io"}"#;

fn header<'a>(name: &'a str, value: &'a [u8]) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value),
    }
}

fn request<'a>(headers: &'a [Pair<'a>]) -> AuthIn<'a> {
    AuthIn {
        method: "POST",
        path: "/v1/issued",
        query: "",
        authority: "gw.example",
        headers,
        peer: "10.0.0.1:443",
        tls_peer_cert: b"cert",
        body: b"{}",
        now_s: 1_700_000_000,
    }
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

struct BadShapeAuth;

impl Open for BadShapeAuth {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(out: &mut Describe<'_>) {
        // Declares D_ISSUED_SHAPE without D_ISSUED_KIND (and id_len < id_prefix.len()).
        out.item_pod_nested(
            auth::tag::D_ISSUED_SHAPE,
            &IssuedShapeRec {
                id_len: 2,
                secret_len: 32,
            },
            |w: &mut Nested<'_>| -> Result<(), Full> {
                for text in ["LONGPREFIX", "ABC", "XYZ"] {
                    w.put_text(record::TEXT, text)?;
                }
                Ok(())
            },
        );
    }
}

impl Auth for BadShapeAuth {}

busbar_plugin_sdk::plugin!(
    Auth,
    BadShapeAuth,
    former_names: "bad-shape-auth",
    name: "bad-shape-auth"
);

/// Synthesize a deterministic credential strictly within `shape` (matching production `mint_issuing`
/// invariants: prefix + id_alphabet to id_len, secret_alphabet to secret_len).
fn draw_in_shape(shape: &IssuedShape) -> (String, String) {
    let id_chars: Vec<char> = shape.id_alphabet.chars().collect();
    let secret_chars: Vec<char> = shape.secret_alphabet.chars().collect();
    let mut id = String::from(&*shape.id_prefix);
    while id.len() < shape.id_len {
        id.push(id_chars[id.len() % id_chars.len()]);
    }
    let mut secret = String::with_capacity(shape.secret_len);
    for i in 0..shape.secret_len {
        secret.push(secret_chars[i % secret_chars.len()]);
    }
    (id, secret)
}

#[test]
fn issued_shapes_and_minting() {
    // 1. Admitting an auth plugin with a valid D_ISSUED_KIND + D_ISSUED_SHAPE exposes its exact
    //    IssuedShape through Registry::issued_shapes.
    let h = Harness::admit(ref_auth_io::PLUGIN.plugin(), FakeNeeds::new())
        .expect("reference auth-io image must be admitted");
    let shapes = h.registry().issued_shapes();
    assert_eq!(shapes.len(), 1, "one declared issued shape");
    let (kind, shape) = &shapes[0];
    assert_eq!(*kind, ref_auth_io::KIND);
    assert_eq!(&*shape.id_prefix, "RIO");
    assert_eq!(shape.id_len, 20);
    assert_eq!(&*shape.id_alphabet, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
    assert_eq!(shape.secret_len, 32);
    assert_eq!(
        &*shape.secret_alphabet,
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    );

    // 2. Malformed D_ISSUED_SHAPE declarations are refused at admission as DescribeInvalid.
    let bad = Harness::admit(PLUGIN.plugin(), FakeNeeds::new())
        .err()
        .expect("malformed D_ISSUED_SHAPE must be refused at admission");
    assert_eq!(bad.code, RefusalCode::DescribeInvalid);
    assert_eq!(bad.field, "describe.issued_shape");

    // 3. A credential drawn in the declared shape triggers ISSUED_WANTED and verifies on the second
    //    call with Q_ISSUED, while a mismatched secret is rejected with BAD_CREDENTIAL.
    let (id, secret) = draw_in_shape(shape);
    assert_eq!(id.len(), shape.id_len);
    assert!(id.starts_with(&*shape.id_prefix));
    assert_eq!(secret.len(), shape.secret_len);

    let port = h.open_auth("issued-shape", CONFIG).expect("open auth port");
    let auth_val = format!("Issued {id}:{secret}");
    let headers = [header("authorization", auth_val.as_bytes())];

    let first = match port.verify(cx(1), &request(&headers), None) {
        Verify::Io(chain) => h.block_on(chain),
        Verify::Done(_) => panic!("verify_io auth plugin must answer via Verify::Io"),
    };
    assert!(
        matches!(&first, Ok(VerifyAnswer::IssuedWanted(wanted)) if wanted.as_ref() == id),
        "expected IssuedWanted({id}), got {first:?}"
    );

    let second = match port.verify(cx(2), &request(&headers), Some(secret.as_bytes())) {
        Verify::Io(chain) => h.block_on(chain),
        Verify::Done(_) => panic!("verify_io auth plugin must answer via Verify::Io"),
    };
    match second {
        Ok(VerifyAnswer::Identity(ident)) => assert_eq!(ident.subject(), format!("issued:{id}")),
        other => panic!("expected verified identity for issued:{id}, got {other:?}"),
    }

    let wrong = match port.verify(cx(3), &request(&headers), Some(b"wrong-secret-bytes")) {
        Verify::Io(chain) => h.block_on(chain),
        Verify::Done(_) => panic!("verify_io auth plugin must answer via Verify::Io"),
    };
    assert!(
        matches!(
            wrong,
            Ok(VerifyAnswer::Refused { code, .. }) if code == BAD_CREDENTIAL
        ),
        "wrong Q_ISSUED secret must be rejected with BAD_CREDENTIAL, got {wrong:?}"
    );
}
