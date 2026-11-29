// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SECRET-CROSSING CANARY on the crossing recorder hook (LEDGER S-R39, finding F-4, PROOF-080).
//!
//! The process's crossing recorder (`busbar_plugin_loader::call::record`, armed through
//! `abi_crossings::arm`) is the one hook on the one crossing place: every call the loader makes toward a
//! plugin, the `open` that hands it its configuration, and every chain start passes it, so it sees every
//! byte a plugin is let read. Secrets are planted with the instances allowed to read them; a planted
//! secret (as given, hex or base64) found in any crossing toward another instance is a leak.
//!
//! The run: an inbound caller is verified by `auth-first` (the caller credential is LENT to its verifier,
//! nobody else); the kernel's native outbound binding (`auth_bindings::native::NativeBinding`, the engine's
//! own policy) mints the upstream credentials through `auth-first` (a provider key it was configured with)
//! and `auth-second` (its own key material and the access token it presents); the engine refuses to hand the
//! caller's credential to an own-credential binding; and the HTTP transport is handed the request head in
//! the engine's SEALED form, a name and a length per credential, never the value. The verdict: no
//! provider credential, caller credential or key material crossed toward `auth-first`, `auth-second` or
//! `http` outside its sealed or lent form.
//!
//! The self-test: a credential deliberately handed in the clear to a transport, and a caller credential
//! lent to an auth instance that does not own it, through the same real call path, are each recorded as a
//! leak, named by label, kind, instance and place, and never printed. A recorder that saw nothing would
//! fail the self-test, so the clean verdict above cannot pass for the wrong reason.
//!
//! The recorder is process-wide and keeps every leak; the two tests take turns (`ONE_AT_A_TIME`) and each
//! judges only what its own run added.
#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_contract::dest::DestinationId;
use busbar_kernel::auth_bindings::native::{NativeBinding, NativeBindingSpec, SelectedRouteKey};
use busbar_kernel::custody::{CredCache, CredPolicy};
use busbar_kernel::retry::Retry;
use busbar_plugin_loader::abi_crossings::{self, Verdict};
use busbar_plugin_loader::call::record::{Crossings, Leak, Place};
use busbar_plugin_sdk::host_side::caller::CallStack;
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::transport as tp;
use busbar_plugin_sdk::types::{Bytes, KindCode, Pair, Str};
use busbar_plugin_sdk::vocab::head1::SealedPairRec;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::FakeNeeds;
use busbar_ports::auth::{AuthIn, AuthPort, UpstreamIn, Verify, VerifyAnswer};
use busbar_ports::transport::{ConnIn, EmitParts, TransportOut, TransportPort};
use busbar_ports::{CallCx, PortError};

/// The provider key `auth-first` presents upstream (configured on it; the transport may never hold it).
const PROVIDER_KEY: &[u8] = b"sk-canary-provider-3f9a1c7e5b2d4086-upstream-key";
/// The inbound caller's bearer token, lent to its verifier `auth-first` only.
const CALLER_TOKEN: &[u8] = b"caller-canary-8d2e6f1a9c3b5074-bearer-token";
/// `auth-second`'s own key material (what it verifies with), never shown to another instance.
const SECOND_KEY: &[u8] = b"second-canary-key-material-41c7a9e2f05d6b38";
/// The access token `auth-second` presents upstream.
const SECOND_TOKEN: &[u8] = b"second-canary-access-token-6b0e3d9f2a7c1548";

/// The self-test's credential, handed to a transport in the clear on purpose.
const PLANTED_IN_CLEAR: &[u8] = b"sk-selftest-planted-9e4b17c0d3a5f286-in-the-clear";
/// The self-test's caller token, lent to an auth instance that does not own it on purpose.
const PLANTED_CALLER: &[u8] = b"caller-selftest-planted-27f5c1e09ab4d863-token";

/// The recorder is one per process: each test judges only the leaks and drifts its own run added.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// A canary auth image: `verify` accepts `authorization: Bearer <verify_with>`; `outbound` presents
/// `<header>: <present>`. Everything it knows came to it in its configuration.
mod canary_auth {
    use std::collections::HashMap;

    use busbar_plugin_sdk::auth::{self, AuthReq};
    use busbar_plugin_sdk::fail::refused::R_CONFIG;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as record, Out, Reply, Writer};
    use busbar_plugin_sdk::Auth;

    pub const SUBJECT: &str = "canary-caller";

    pub struct CanaryAuth {
        verify_with: Vec<u8>,
        header: String,
        present: Vec<u8>,
    }

    fn read(config: &[u8]) -> Result<CanaryAuth, Fail> {
        let refused = || {
            Fail::refused_because(
                R_CONFIG,
                "config must be {\"verify_with\", \"header\", \"present\"}, all non-empty text",
            )
        };
        let mut bag = busbar_contract::json::parse::<HashMap<String, String>>(config)
            .map_err(|_| refused())?;
        match (
            bag.remove("verify_with"),
            bag.remove("header"),
            bag.remove("present"),
        ) {
            (Some(verify_with), Some(header), Some(present))
                if bag.is_empty()
                    && !verify_with.is_empty()
                    && !header.is_empty()
                    && !present.is_empty() =>
            {
                Ok(CanaryAuth {
                    verify_with: verify_with.into_bytes(),
                    header,
                    present: present.into_bytes(),
                })
            }
            _ => Err(refused()),
        }
    }

    impl Open for CanaryAuth {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(read)
        }

        fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            read(config).map(|_| ())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            d.methods(auth::M_VERIFY | auth::M_OUTBOUND);
            d.item_pod_nested(
                auth::tag::D_CARRIER,
                &auth::CarrierRec {
                    place: auth::CF_HEADER,
                    flags: 0,
                },
                |nested| nested.put_text(auth::tag::DC_FIELD, "authorization"),
            );
        }
    }

    impl Auth for CanaryAuth {
        fn verify(&self, _h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            let Some(presented) = req
                .headers
                .get()
                .iter()
                .find(|pair| pair.name.get().eq_ignore_ascii_case("authorization"))
                .map(|pair| pair.value.get())
            else {
                return Err(Fail::refused(auth::NOT_MINE));
            };
            match presented.strip_prefix(b"Bearer ".as_slice()) {
                Some(token) if token == self.verify_with.as_slice() => out
                    .put_text(record::ID_SUBJECT, SUBJECT)
                    .map_err(Fail::from),
                _ => Err(Fail::refused(auth::BAD_CREDENTIAL)),
            }
        }

        async fn outbound(&self, _h: &'static Host, _req: ChainBytes) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            reply
                .put_pair(auth::tag::SET_HEADER, &self.header, &self.present)
                .map_err(Fail::from)?;
            reply.put_fact(auth::F_CACHE_S, 60).map_err(Fail::from)?;
            Ok(reply)
        }
    }

    busbar_plugin_sdk::plugin!(Auth, CanaryAuth, name: "fixture-canary-auth");
}

/// A canary dial transport: on the engine's E_HEAD it opens stream 1 and writes the request head, marking
/// a WIRE_SEALED for every H_SEALED_PAIR slot the head declares. It never holds a sealed value.
mod canary_transport {
    use busbar_plugin_sdk::fail::{failed, refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as head_tag, Out, Records, Writer};
    use busbar_plugin_sdk::transport::{self as tp, tag, ConnInfo, StreamFlow};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::vocab::head1::SealedPairRec;
    use busbar_plugin_sdk::Transport;

    pub struct Dial;

    pub struct DialSession {
        opened: bool,
    }

    fn full<T>(_: T) -> Fail {
        Fail::failed(failed::F_LIMIT)
    }

    fn control(out: &mut Out<'_>, bytes: &[u8]) -> Result<(), Fail> {
        let part = tp::WirePart {
            stream: 1,
            class: tp::WIRE_CONTROL,
            _r: 0,
        };
        out.put_pod_tail(tag::WIRE_PART, &part, bytes).map_err(full)
    }

    impl Open for Dial {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Dial)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_OFFER)
                .facts(tp::FB_CLIENT)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for Dial {
        type Session = DialSession;

        fn begin(
            &self,
            _h: &Host,
            conn: &ConnInfo<'_>,
            out: &mut Out<'_>,
        ) -> Result<DialSession, Fail> {
            if conn.role != tp::ROLE_CLIENT {
                return Err(Fail::refused(refused::R_UNSUPPORTED));
            }
            out.put_pod(
                tag::SESSION,
                &tp::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )
            .map_err(full)?;
            Ok(DialSession { opened: false })
        }

        fn ingest(
            &self,
            _h: &Host,
            _s: &mut DialSession,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            // Row 18: the fixture consumes every byte it is given.
            let taken = u32::try_from(bytes.get().len()).unwrap_or(u32::MAX);
            out.put_pod(
                busbar_plugin_sdk::transport::tag::TAKEN,
                &busbar_plugin_sdk::records::U32Rec {
                    value: taken,
                    _r: 0,
                },
            )
            .map_err(full)
        }

        fn emit(
            &self,
            _h: &Host,
            s: &mut DialSession,
            stream: u64,
            pieces: u32,
            _arg: u32,
            _credit: u64,
            parts: Slice<'_, Bytes<'_>>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let (true, Some(head)) = (
                pieces & tp::E_HEAD != 0 && stream == 0,
                parts.get().first().copied(),
            ) else {
                return Ok(());
            };
            if s.opened {
                return Err(Fail::refused(refused::R_INVALID));
            }
            let mut authority = None;
            let mut sealed: Vec<(&str, u32)> = Vec::new();
            for rec in Records::new(head.get()) {
                let rec = rec.map_err(|_| Fail::refused(refused::R_INVALID))?;
                match rec.tag {
                    head_tag::H_AUTHORITY => authority = rec.text().ok(),
                    head_tag::H_SEALED_PAIR => {
                        let (fixed, name) = rec
                            .pod_tail::<SealedPairRec>()
                            .map_err(|_| Fail::refused(refused::R_INVALID))?;
                        let name = core::str::from_utf8(name)
                            .map_err(|_| Fail::refused(refused::R_INVALID))?;
                        sealed.push((name, fixed.len));
                    }
                    _ => {}
                }
            }
            let authority = authority
                .filter(|text| !text.is_empty())
                .ok_or_else(|| Fail::refused(refused::R_INVALID))?;
            s.opened = true;
            out.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: 1 })
                .map_err(full)?;
            control(
                out,
                format!("GET / HTTP/1.1\r\nhost: {authority}\r\n").as_bytes(),
            )?;
            for (slot, (name, len)) in sealed.into_iter().enumerate() {
                control(out, format!("{name}: ").as_bytes())?;
                let mark = tp::WireSealed {
                    stream: 1,
                    slot: u32::try_from(slot).map_err(full)?,
                    offset: 0,
                    len,
                    _r: 0,
                };
                out.put_pod(tag::WIRE_SEALED, &mark).map_err(full)?;
                control(out, b"\r\n")?;
            }
            control(out, b"\r\n")
        }

        fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            match role {
                tp::ROLE_CLIENT => out.put_text(tag::ALPN, "http/1.1").map_err(full),
                tp::ROLE_SERVER => Ok(()),
                _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
            }
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Dial, name: "fixture-canary-transport");
}

fn cx() -> CallCx {
    CallCx {
        deadline: Instant::now() + Duration::from_secs(30),
        request_id: 1,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

fn text(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes).expect("the canary values are text")
}

/// The armed recorder; a run whose recorder another installer took cannot be judged.
fn armed() -> &'static Crossings {
    abi_crossings::arm().expect("the crossing recorder is ours: no other recorder was installed")
}

fn snapshot() -> Verdict {
    abi_crossings::verdict().expect("the crossing recorder is armed")
}

fn auth_config(verify_with: &[u8], header: &str, present: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"verify_with":"{}","header":"{header}","present":"{}"}}"#,
        text(verify_with),
        text(present)
    )
    .into_bytes()
}

/// One inbound request carrying `authorization: Bearer <token>`.
fn bearer(token: &[u8]) -> Vec<u8> {
    let mut value = b"Bearer ".to_vec();
    value.extend_from_slice(token);
    value
}

fn verify(port: &dyn AuthPort, headers: &[Pair<'_>]) -> Result<VerifyAnswer, PortError> {
    let req = AuthIn {
        method: "POST",
        path: "/v1/messages",
        query: "",
        authority: "busbar.example",
        headers,
        peer: "192.0.2.1:50000",
        tls_peer_cert: &[],
        body: &[],
        now_s: 1_800_000_000,
    };
    match port.verify(cx(), &req, None) {
        Verify::Done(answer) => answer,
        Verify::Io(_) => panic!("auth 3.0 verifies synchronously"),
    }
}

/// One upstream request to the provider, as the kernel hands it to a binding.
fn upstream<'a>(headers: &'a [Pair<'a>], caller_cred: &'a [Pair<'a>]) -> UpstreamIn<'a> {
    UpstreamIn {
        method: "POST",
        url: "https://provider.example/v1/messages",
        headers: headers.into(),
        body_sha256: None,
        caller_cred,
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
    }
}

/// The kernel's own-credential binding over `port` (a per-request style: one mint per call, no cache in
/// the way of the crossing it makes).
fn binding(port: Arc<dyn AuthPort>, auth_instance: u64, member: &str) -> NativeBinding {
    let mut policy = CredPolicy::DEFAULT;
    policy.min_mint_interval_s = 1;
    let cache = Arc::new(CredCache::new(policy, |_, _| Retry::Stop, |_, _| {}));
    let spec = NativeBindingSpec {
        key: SelectedRouteKey {
            plane: "models".into(),
            member_set: "providers".into(),
            member: member.into(),
        },
        destination: DestinationId::new(auth_instance),
        upstream: "provider".into(),
        auth_instance,
        credential_namespace: auth_instance,
        style_flags: busbar_plugin_sdk::auth::STYLE_PER_REQUEST,
        source: busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource::Operator,
        cache_max_s: None,
    };
    NativeBinding::new(spec, port, cache)
        .unwrap_or_else(|e| panic!("the native binding is admitted: {e:?}"))
}

/// What one transport answer wrote: each WIRE_PART's bytes and each WIRE_SEALED's (slot, len).
#[derive(Default)]
struct Written {
    parts: Vec<Vec<u8>>,
    sealed: Vec<(u32, u32)>,
}

/// The client head of a request to the provider, the way the engine hands it to a transport.
fn client_head(sealed: &[(String, u32)], clear: &[(&str, &[u8])]) -> Reply {
    let mut head = Reply::new();
    head.put_text(tag::H_METHOD, "POST").expect("head");
    head.put_text(tag::H_PATH, "/v1/messages").expect("head");
    head.put_text(tag::H_AUTHORITY, "provider.example")
        .expect("head");
    head.put_pair(tag::PAIR, "content-type", b"application/json")
        .expect("head");
    for (name, value) in clear {
        head.put_pair(tag::PAIR, name, value).expect("head");
    }
    for (name, len) in sealed {
        let fixed = SealedPairRec {
            name_len: u32::try_from(name.len()).expect("a short name"),
            len: *len,
        };
        head.put_pod_tail(tag::H_SEALED_PAIR, &fixed, name.as_bytes())
            .expect("head");
    }
    head
}

/// Open a client session on `port` and hand it `head` (E_HEAD on stream 0, as the engine dials).
fn dial(port: &dyn TransportPort, head: &Reply) -> Written {
    let conn = ConnIn {
        role: tp::ROLE_CLIENT,
        flags: 0,
        alpn: "http/1.1",
        sni: "provider.example",
        peer: "198.51.100.7:443",
        local: "192.0.2.2:50001",
        tls_peer_cert: &[],
        leftover: &[],
        head: &[],
        local_fingerprint: "",
        mono_ns: 1,
    };
    let mut session = port
        .begin(&conn, &mut |_o: TransportOut<'_>| {})
        .unwrap_or_else(|e| panic!("begin: {e:?}"));
    let mut written = Written::default();
    port.emit(
        &mut session,
        0,
        tp::E_HEAD,
        0,
        0,
        EmitParts {
            head: Some(head.as_bytes()),
            ..EmitParts::default()
        },
        &mut |o: TransportOut<'_>| match o {
            TransportOut::WirePart { bytes, .. } => written.parts.push(bytes.to_vec()),
            TransportOut::WireSealed { slot, len, .. } => written.sealed.push((slot, len)),
            _ => {}
        },
    )
    .unwrap_or_else(|e| panic!("emit: {e:?}"));
    written
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|window| window == needle)
}

/// What a run added to the recorder, from the snapshot taken before it.
fn added<'v>(before: &Verdict, after: &'v Verdict) -> (&'v [Leak], &'v [String]) {
    (
        &after.leaks[before.leaks.len()..],
        &after.drifts[before.drifts.len()..],
    )
}

fn toward(before: &Verdict, after: &Verdict, kind: KindCode) -> u64 {
    let at = kind as usize - 1;
    after.by_kind[at] - before.by_kind[at]
}

/// THE CANARY. Every credential of the run reaches only the instance that owns it, lent; the transport
/// is told names and lengths, and the engine writes the values.
#[test]
fn crossing_canary_no_credential_reaches_auth_or_the_transport_outside_its_sealed_or_lent_form() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let recorder = armed();
    for (label, secret, owners) in [
        ("provider-key", PROVIDER_KEY, ["auth-first"]),
        ("caller-credential", CALLER_TOKEN, ["auth-first"]),
        ("second-key-material", SECOND_KEY, ["auth-second"]),
        ("second-access-token", SECOND_TOKEN, ["auth-second"]),
    ] {
        assert!(
            recorder.plant(label, secret, &owners),
            "{label} is long enough to plant"
        );
    }
    let before = snapshot();

    // The auth instances, each opened with only its own secrets.
    let auths = Harness::admit(canary_auth::PLUGIN.plugin(), FakeNeeds::default())
        .unwrap_or_else(|r| panic!("admit the auth image: {r:?}"));
    let header = auths
        .open_auth(
            "auth-first",
            &auth_config(CALLER_TOKEN, "x-api-key", PROVIDER_KEY),
        )
        .unwrap_or_else(|e| panic!("open auth-first: {e:?}"));
    let second_token = bearer(SECOND_TOKEN);
    let second = auths
        .open_auth(
            "auth-second",
            &auth_config(SECOND_KEY, "authorization", &second_token),
        )
        .unwrap_or_else(|e| panic!("open auth-second: {e:?}"));

    // Inbound: the caller's credential is lent to its verifier.
    let caller = bearer(CALLER_TOKEN);
    let inbound = [
        Pair {
            name: Str::new("authorization"),
            value: Bytes::new(&caller),
        },
        Pair {
            name: Str::new("content-type"),
            value: Bytes::new(b"application/json"),
        },
    ];
    match verify(&*header, &inbound) {
        Ok(VerifyAnswer::Identity(identity)) => {
            assert_eq!(identity.subject(), canary_auth::SUBJECT)
        }
        other => panic!("auth-first verifies its caller: {other:?}"),
    }

    // Outbound: the kernel's own-credential bindings mint through each auth instance.
    let upstream_headers = [Pair {
        name: Str::new("content-type"),
        value: Bytes::new(b"application/json"),
    }];
    let header_binding = binding(Arc::clone(&header), 1, "header-member");
    let second_binding = binding(Arc::clone(&second), 2, "second-member");

    // The caller's credential offered to an own-credential binding is refused before it crosses.
    let caller_cred = [inbound[0]];
    let refused = auths.block_on(second_binding.credential(
        cx(),
        &upstream(&upstream_headers, &caller_cred),
        None,
    ));
    assert!(
        matches!(
            refused,
            Err(
                busbar_kernel::auth_bindings::native::CredentialRefusal::Port(
                    PortError::Refused { .. }
                )
            )
        ),
        "the engine never hands a caller credential to an own-credential binding"
    );

    let mut sealed: Vec<(String, u32)> = Vec::new();
    let mut held: Vec<Vec<u8>> = Vec::new();
    for (name, binding) in [
        ("auth-first", &header_binding),
        ("auth-second", &second_binding),
    ] {
        let credential =
            match auths.block_on(binding.credential(cx(), &upstream(&upstream_headers, &[]), None))
            {
                Ok(credential) => credential,
                Err(e) => panic!("{name} mints its upstream credential: {e:?}"),
            };
        assert!(
            credential.require_secure(),
            "{name}'s credential is sealed onto a secured connection"
        );
        for (header_name, value) in &credential.answer().headers {
            sealed.push((
                header_name.to_ascii_lowercase(),
                u32::try_from(value.len()).expect("a short credential"),
            ));
            held.push(value.to_vec());
        }
    }
    assert_eq!(
        held,
        [PROVIDER_KEY.to_vec(), second_token.clone()],
        "each binding presents the credential of the instance it was opened on"
    );

    // The transport: the head names each credential and its length; the value never crosses.
    let transports = Harness::admit(canary_transport::PLUGIN.plugin(), FakeNeeds::default())
        .unwrap_or_else(|r| panic!("admit the transport image: {r:?}"));
    let http = transports
        .open_transport("http", b"{}")
        .unwrap_or_else(|e| panic!("open http: {e:?}"));
    let written = dial(&*http, &client_head(&sealed, &[]));
    assert_eq!(
        written.sealed,
        [(0, sealed[0].1), (1, sealed[1].1)],
        "every credential is a sealed mark the engine fills"
    );
    for part in &written.parts {
        for secret in [PROVIDER_KEY, CALLER_TOKEN, SECOND_KEY, SECOND_TOKEN] {
            assert!(
                !contains(part, secret),
                "the transport wrote a credential it was never given"
            );
        }
    }

    // The verdict of this run.
    let after = snapshot();
    let (leaks, drifts) = added(&before, &after);
    assert!(
        toward(&before, &after, KindCode::Auth) >= 4,
        "the run crossed toward auth: open, verify and two mints"
    );
    assert!(
        toward(&before, &after, KindCode::Transport) >= 2,
        "the run crossed toward the transport: begin and emit"
    );
    let lines: Vec<String> = leaks
        .iter()
        .map(|leak| {
            format!(
                "LEAK: secret '{}' crossed toward {} instance '{}' in table entry {}, at {:?}",
                leak.label,
                leak.kind.word(),
                leak.name,
                leak.method,
                leak.place
            )
        })
        .chain(drifts.iter().map(|drift| format!("SHAPE: {drift}")))
        .collect();
    assert!(
        lines.is_empty(),
        "{}\n{}",
        after.summary(),
        lines.join("\n")
    );
    println!("{}", after.summary());
}

/// THE SELF-TEST. A planted crossing on the real call path is recorded: a credential handed to a
/// transport in the clear, and a caller credential lent to an auth instance that does not own it. Each
/// is named by label, kind, instance and place, and no failure line prints the secret.
#[test]
fn crossing_recorder_self_test_records_a_planted_crossing() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let recorder = armed();
    assert!(recorder.plant("self-test-provider-key", PLANTED_IN_CLEAR, &["auth-first"]));
    assert!(recorder.plant(
        "self-test-caller-credential",
        PLANTED_CALLER,
        &["auth-first"]
    ));
    let before = snapshot();

    // A transport handed a provider credential in the clear: the leak the sealed form exists to stop.
    let transports = Harness::admit(canary_transport::PLUGIN.plugin(), FakeNeeds::default())
        .unwrap_or_else(|r| panic!("admit the transport image: {r:?}"));
    let http = transports
        .open_transport("http-witness", b"{}")
        .unwrap_or_else(|e| panic!("open http-witness: {e:?}"));
    let written = dial(
        &*http,
        &client_head(&[], &[("x-api-key", PLANTED_IN_CLEAR)]),
    );
    assert!(written.sealed.is_empty());

    // An auth instance that is not the caller's verifier, lent the caller's credential.
    let auths = Harness::admit(canary_auth::PLUGIN.plugin(), FakeNeeds::default())
        .unwrap_or_else(|r| panic!("admit the auth image: {r:?}"));
    let second = auths
        .open_auth(
            "auth-witness",
            // Its own values, planted nowhere: the only planted bytes this run crosses are the two below.
            &auth_config(b"witness-verifier", "authorization", b"witness-presented"),
        )
        .unwrap_or_else(|e| panic!("open auth-witness: {e:?}"));
    let caller = bearer(PLANTED_CALLER);
    let lent = [Pair {
        name: Str::new("authorization"),
        value: Bytes::new(&caller),
    }];
    assert!(
        !matches!(verify(&*second, &lent), Ok(VerifyAnswer::Identity(_))),
        "a token auth-second does not hold is not its caller"
    );

    let after = snapshot();
    let (leaks, _) = added(&before, &after);
    let to_transport: Vec<&Leak> = leaks
        .iter()
        .filter(|leak| &*leak.label == "self-test-provider-key")
        .collect();
    assert!(
        !to_transport.is_empty()
            && to_transport
                .iter()
                .all(|leak| leak.kind == KindCode::Transport
                    && &*leak.name == "http-witness"
                    && matches!(leak.place, Place::Blob(_))),
        "the recorder missed a credential handed to a transport in the clear: {leaks:?}"
    );
    let to_auth: Vec<&Leak> = leaks
        .iter()
        .filter(|leak| &*leak.label == "self-test-caller-credential")
        .collect();
    assert!(
        !to_auth.is_empty()
            && to_auth.iter().all(|leak| leak.kind == KindCode::Auth
                && &*leak.name == "auth-witness"
                && matches!(
                    leak.place,
                    Place::PairValue(_) | Place::Blob(_) | Place::Text(_)
                )),
        "the recorder missed a caller credential lent to an auth instance that does not own it: {leaks:?}"
    );
    assert_eq!(
        leaks.len(),
        to_transport.len() + to_auth.len(),
        "only the planted crossings are leaks: {leaks:?}"
    );

    // The verdict names them and never prints the secret.
    let failures = after.failures(&[KindCode::Auth, KindCode::Transport]);
    assert!(failures.iter().any(|line| line.starts_with(
        "LEAK: secret 'self-test-provider-key' crossed toward transport instance 'http-witness'"
    )));
    assert!(failures.iter().any(|line| line.starts_with(
        "LEAK: secret 'self-test-caller-credential' crossed toward auth instance 'auth-witness'"
    )));
    for line in &failures {
        assert!(!line.contains(text(PLANTED_IN_CLEAR)) && !line.contains(text(PLANTED_CALLER)));
        assert!(!line.contains("9e4b17c0d3a5f286") && !line.contains("27f5c1e09ab4d863"));
    }
}
