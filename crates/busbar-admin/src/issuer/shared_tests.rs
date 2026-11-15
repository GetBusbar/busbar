// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for issuer store layout, AEAD sealing, PAR consent handling, and DPoP sender constraints.

use std::time::SystemTime;

use super::shared::{atomic, body, digest, kind, lapse, tombstone, Bucket, Cell, Swap};

#[test]
fn the_stored_names_are_rc1s() {
    assert_eq!(atomic("bucket"), "\u{1}oauth_as\u{1}bucket.atomic.v1");
    assert_eq!(atomic("ix.tok"), "\u{1}oauth_as\u{1}ix.tok.atomic.v1");
    assert_eq!(kind("session"), "\u{1}oauth_as\u{1}session");
    assert_eq!(
        digest("a"),
        "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
    );
}

#[test]
fn a_cell_is_written_in_rc1s_field_order() {
    let cell = Cell {
        v: 2,
        b: 0u8,
        at: 5,
        id: "x".to_owned(),
        e: "y".to_owned(),
    };
    let text = busbar_plugin_sdk::json::to_string(&cell).unwrap_or_default();
    assert_eq!(text, r#"{"v":2,"b":0,"at":5,"id":"x","e":"y"}"#);
}

#[test]
fn a_retired_cell_is_a_dash_and_a_32_digit_nonce() {
    let retired = tombstone().unwrap_or_default();
    assert_eq!(retired.len(), 33);
    assert!(body(&retired).is_ok_and(|live| live.is_none()));
    assert!(body(b"-short").is_err());
    assert!(body(b"").is_err());
    assert!(body(b"{}").is_ok_and(|live| live == Some(b"{}".as_slice())));
}

#[test]
fn a_bucket_holding_nothing_retires_and_an_empty_one_changes_nothing() {
    let mut empty = Bucket::default();
    let swept = lapse(&mut empty, 0, SystemTime::now());
    assert!(matches!(swept, Swap::Retire(0, false)));
}

#[test]
fn issuer_refuses_without_at_rest_key_even_with_issuer_signing_key() {
    let der = super::sign::Es256Key::generate_pkcs8().expect("es256 key");
    let b64 = busbar_plugin_sdk::codec::base64_encode(&der);
    let doc = format!(
        "config_version: 1\n\
         public_url: \"http://127.0.0.1:8080\"\n\
         store: {{module: memory}}\n\
         auth: {{chain: [anonymous]}}\n\
         issuer:\n  signing_key: \"{b64}\"\n"
    );
    let settled = busbar_config::load::read(&doc).expect("config parses");
    let refusals = super::judge(&settled);
    assert!(
        refusals
            .iter()
            .any(|r| r.contains("auth.signing_key") && r.contains("at-rest key")),
        "issuer without auth.signing_key must fail closed even when issuer.signing_key is set: {refusals:?}"
    );
}

pub(crate) mod fixture {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, PoisonError};

    use busbar_engine::store::CoreStore;
    use busbar_plugin_sdk::fail::{failed, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::kinds::store::plumbing::{decode_commit, holds, CommitSlot};
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Records, Reply, Writer};
    use busbar_plugin_sdk::store as wire;
    use busbar_plugin_sdk::Store;

    const AUTHORITY: [u8; 16] = [7; 16];
    pub const OBSERVED_AT: u64 = 1_800_000_000;

    #[derive(Default)]
    pub struct Mem {
        pub rows: BTreeMap<([u8; 16], Vec<u8>), Vec<u8>>,
        verdicts: BTreeMap<(u32, u64), u32>,
        pub read_calls: u64,
        pub commit_calls: u64,
        pub clock_calls: u64,
        /// The calls answered before every later one fails; `None` fails none.
        pub calls_left: Option<u64>,
    }

    impl Mem {
        /// Answers a call, unless the test's calls are used up.
        fn up(&mut self) -> Result<(), Fail> {
            match &mut self.calls_left {
                None => Ok(()),
                Some(0) => Err(down()),
                Some(left) => {
                    *left -= 1;
                    Ok(())
                }
            }
        }
    }

    pub type Held = Arc<Mutex<Mem>>;

    static ALL: Mutex<BTreeMap<Vec<u8>, Held>> = Mutex::new(BTreeMap::new());

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn down() -> Fail {
        Fail::failed_because(failed::F_UNAVAILABLE, "fixture unavailable")
    }

    struct MemStore(Held);

    impl Open for MemStore {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let held = config.with(|id| lock(&ALL).get(id).cloned());
            held.map(Self).ok_or_else(down)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            d.facts(wire::FB_EPHEMERAL | wire::FB_ATOMIC_COMMIT);
        }
    }

    impl Store for MemStore {
        async fn read(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let mut kept = lock(&self.0);
            kept.read_calls += 1;
            kept.up()?;
            let mut reply = Reply::new();
            reply.put_pod(
                wire::tag::READ_DONE,
                &wire::ReadDone {
                    code: wire::READ_VALUES,
                    _r: 0,
                    observed_at: OBSERVED_AT,
                    authority: AUTHORITY,
                },
            )?;
            req.with(|request| -> Result<(), Fail> {
                for rec in Records::new(request).flatten() {
                    if rec.tag != wire::tag::ADDRESS {
                        continue;
                    }
                    let (at, key) = rec.pod_tail::<wire::AddressRec>()?;
                    let row = kept.rows.get(&(at.namespace, key.to_vec()));
                    let found = wire::ValueRec {
                        found: u32::from(row.is_some()),
                        _r: 0,
                    };
                    reply.put_pod_tail(
                        wire::tag::VALUE,
                        &found,
                        row.map_or(&[][..], Vec::as_slice),
                    )?;
                }
                Ok(())
            })?;
            Ok(reply)
        }

        async fn scan(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let mut kept = lock(&self.0);
            kept.up()?;
            let (ns, prefix, after) = req.with(|request| {
                let (mut ns, mut prefix, mut after) = ([0u8; 16], Vec::new(), None);
                for rec in Records::new(request).flatten() {
                    match rec.tag {
                        wire::tag::SCAN_HEAD => {
                            if let Ok(h) = rec.pod::<wire::ScanHead>() {
                                ns = h.namespace;
                            }
                        }
                        wire::tag::SCAN_PREFIX => prefix = rec.body.to_vec(),
                        wire::tag::SCAN_AFTER => after = Some(rec.body.to_vec()),
                        _ => {}
                    }
                }
                (ns, prefix, after)
            });
            let mut reply = Reply::new();
            reply.put_pod(
                wire::tag::SCAN_DONE,
                &wire::ScanDone {
                    code: wire::SCAN_PAGE,
                    continuation: wire::SCAN_EXHAUSTED,
                    generation: 0,
                },
            )?;
            for ((row_ns, key), val) in &kept.rows {
                if *row_ns != ns
                    || !key.starts_with(&prefix)
                    || after.as_deref().is_some_and(|a| key.as_slice() <= a)
                {
                    continue;
                }
                let head = wire::RowRec {
                    key_len: u32::try_from(key.len()).unwrap_or(u32::MAX),
                    _r: 0,
                };
                let mut tail = Vec::with_capacity(key.len() + val.len());
                tail.extend_from_slice(key);
                tail.extend_from_slice(val);
                reply.put_pod_tail(wire::tag::ROW, &head, &tail)?;
            }
            Ok(reply)
        }

        async fn commit(&self, _h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
            let code = cand.with(|request| -> Result<u32, Fail> {
                let commit = decode_commit(Records::new(request)).map_err(|_| down())?;
                let CommitSlot::Slotted { slot, seq } = commit.head.slot else {
                    return Err(down());
                };
                let mut kept = lock(&self.0);
                kept.commit_calls += 1;
                kept.up()?;
                let code = match kept.verdicts.get(&(slot, seq)) {
                    Some(code) => *code,
                    None => {
                        let held = commit.predicates.iter().all(|c| {
                            let row = kept.rows.get(&(c.namespace, c.key.to_vec()));
                            holds(c.tag, c.expected, row.map(Vec::as_slice))
                        });
                        if held {
                            for m in &commit.mutations {
                                let at = (m.namespace, m.key.to_vec());
                                if m.tag == wire::MUTATION_PUT {
                                    kept.rows.insert(at, m.value.to_vec());
                                } else {
                                    kept.rows.remove(&at);
                                }
                            }
                            wire::COMMIT_APPLIED
                        } else {
                            wire::COMMIT_CONDITION_CONFLICT
                        }
                    }
                };
                kept.verdicts.insert((slot, seq), code);
                Ok(code)
            })?;
            let mut reply = Reply::new();
            reply.put_pod(
                wire::tag::COMMITTED,
                &wire::Committed {
                    code,
                    _r: 0,
                    observed_at: OBSERVED_AT,
                    authority: AUTHORITY,
                },
            )?;
            Ok(reply)
        }

        async fn clock(&self, _h: &'static Host, _dataset: ChainBytes) -> Result<Reply, Fail> {
            {
                let mut kept = lock(&self.0);
                kept.clock_calls += 1;
                kept.up()?;
            }
            let mut reply = Reply::new();
            reply.put_pod(
                wire::tag::CLOCK,
                &wire::ClockRec {
                    observed_at: OBSERVED_AT,
                    authority: AUTHORITY,
                },
            )?;
            Ok(reply)
        }

        fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
            out.put_pod(
                wire::tag::INFO,
                &wire::InfoRec {
                    dataset: [1; 16],
                    atomic_domain: [2; 16],
                    clock_authority: AUTHORITY,
                    physical_version: 1,
                    durability: wire::DUR_EPHEMERAL,
                },
            )?;
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Store, MemStore, name: "admin-oauth-fixture-store");

    pub fn store(id: &str) -> (Arc<CoreStore>, Held) {
        let settings = format!(r#"{{"id":"{id}"}}"#);
        let held = Held::default();
        lock(&ALL).insert(settings.clone().into_bytes(), Arc::clone(&held));
        let linked = busbar_host::Linked {
            alias: "admin-oauth-fixture-store",
            plugin: &PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("admitted");
        let opened = busbar_host::store::Store::open(
            &image,
            settings.as_bytes(),
            busbar_host::egress::Accept::default(),
        )
        .expect("opens");
        (Arc::new(CoreStore::new(opened).expect("writer")), held)
    }

    pub fn rows_snapshot(held: &Held) -> Vec<(Vec<u8>, Vec<u8>)> {
        lock(held)
            .rows
            .iter()
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect()
    }
}

#[test]
fn sealed_oauth_store_hashes_keys_and_encrypts_all_cells() {
    use std::time::{Duration, UNIX_EPOCH};

    use busbar_engine::atrest::Sealer;
    use oauth_as::authorization::AuthorizationCodeRecord;
    use oauth_as::client::ClientId;
    use oauth_as::scope::ScopeSet;
    use oauth_as::store::{Storage as _, WriteOutcome};
    use oauth_as::token::{IssuedToken, RefreshTokenRecord};

    use super::shared::Kept;

    let (store, held) = fixture::store("sealed-roundtrip");
    let sealer = Sealer::of_material(&[0x11u8; 32]).expect("sealer");
    let kept = Kept::sealed(store, sealer).expect("sealed kept");

    let access_secret = "tok_live_plaintext_secret_9a8b7c";
    let refresh_secret = "rt_live_plaintext_secret_1d2e3f";
    let code_secret = "code_live_plaintext_secret_4f5e6d";
    let now = UNIX_EPOCH + Duration::from_secs(fixture::OBSERVED_AT);
    let exp = now + Duration::from_secs(600);
    let cid = ClientId::new("client-sealed");
    let scope = ScopeSet::from_tokens(["read".to_owned()]).expect("scope");

    let tok = IssuedToken::new(
        access_secret,
        cid.clone(),
        Some("sub-1".to_owned()),
        scope.clone(),
        now,
        exp,
    );
    let mut rt = RefreshTokenRecord::new(
        refresh_secret,
        cid.clone(),
        Some("sub-1".to_owned()),
        scope.clone(),
        "fam-1",
    );
    rt.expires_at = Some(exp);
    let code = AuthorizationCodeRecord::new(
        code_secret,
        cid,
        "https://app.example/cb",
        scope,
        "sub-1",
        "challenge-s256",
        exp,
    );

    let rt_run = busbar_host::rt::current_thread().expect("runtime");

    rt_run.block_on(async {
        assert_eq!(
            kept.put_token(tok).await.expect("put_token"),
            WriteOutcome::Applied
        );
        assert_eq!(
            kept.put_refresh_token(rt).await.expect("put_refresh_token"),
            WriteOutcome::Applied
        );
        kept.put_authorization_code(code)
            .await
            .expect("put_authorization_code");

        // Every persisted raw key and raw value must NEVER contain plaintext tokens or auth codes,
        // and every persisted cell body must be AES-256-GCM sealed (`v1:aead:`).
        let snapshot = fixture::rows_snapshot(&held);
        assert!(!snapshot.is_empty(), "store must hold persisted rows");
        for (raw_key, raw_val) in &snapshot {
            for secret in [access_secret, refresh_secret, code_secret] {
                assert!(
                    !raw_key
                        .windows(secret.len())
                        .any(|w| w == secret.as_bytes()),
                    "plaintext secret leaked into raw store key"
                );
                assert!(
                    !raw_val
                        .windows(secret.len())
                        .any(|w| w == secret.as_bytes()),
                    "plaintext secret leaked into raw store value"
                );
            }
            assert!(
                raw_val.starts_with(b"v1:aead:"),
                "every live OAuth cell must be sealed with v1:aead:, got {:?}",
                String::from_utf8_lossy(raw_val)
            );
        }

        // Open the sealed bucket cell directly and verify map keys are SHA-256 digests, not plaintext.
        let verify_sealer = Sealer::of_material(&[0x11u8; 32]).expect("sealer");
        let bucket_id = digest("client-sealed");
        let bucket_schema = atomic("bucket");
        let bucket_raw = snapshot
            .iter()
            .find(|(k, _)| k.ends_with(bucket_id.as_bytes()))
            .map(|(_, v)| v.as_slice())
            .expect("bucket row present");
        let bucket_text = std::str::from_utf8(bucket_raw).expect("utf-8 envelope");
        let plain = verify_sealer
            .open_credential(
                ["oauth-as", &bucket_schema, &bucket_id, "cell"],
                bucket_text,
            )
            .expect("bucket opens with exact schema + cell id AAD");
        let bucket_json: busbar_plugin_sdk::json::Value =
            busbar_plugin_sdk::json::parse_value(plain.as_slice()).expect("bucket json");
        let body_obj = bucket_json.get("b").expect("cell body");
        let tokens_map = body_obj.get("tokens").expect("tokens map");
        let refresh_map = body_obj.get("refresh").expect("refresh map");
        let codes_map = body_obj.get("codes").expect("codes map");
        assert!(tokens_map.get(digest(access_secret)).is_some());
        assert!(tokens_map.get(access_secret).is_none());
        assert!(refresh_map.get(digest(refresh_secret)).is_some());
        assert!(refresh_map.get(refresh_secret).is_none());
        assert!(codes_map.get(digest(code_secret)).is_some());
        assert!(codes_map.get(code_secret).is_none());

        // Full read/take/sweep round-trip works through the sealed store.
        let got_tok = kept
            .get_token(access_secret)
            .await
            .expect("get_token")
            .expect("token found");
        assert_eq!(got_tok.access_token, access_secret);
        let got_rt = kept
            .get_refresh_token(refresh_secret)
            .await
            .expect("get_refresh_token")
            .expect("refresh found");
        assert_eq!(got_rt.refresh_token, refresh_secret);
        let got_code = kept
            .take_authorization_code(code_secret)
            .await
            .expect("take_authorization_code")
            .expect("code found");
        assert_eq!(got_code.code, code_secret);
        assert!(kept
            .take_authorization_code(code_secret)
            .await
            .expect("second take")
            .is_none());

        let swept = kept
            .sweep_expired(exp + Duration::from_secs(10))
            .await
            .expect("sweep_expired");
        assert!(swept >= 2, "sweep must expire sealed tokens: {swept}");
    });
}

#[test]
fn sealed_oauth_store_fails_closed_on_tamper_wrong_aad_wrong_key_and_plaintext() {
    use std::time::{Duration, UNIX_EPOCH};

    use busbar_engine::atrest::Sealer;
    use oauth_as::client::ClientId;
    use oauth_as::scope::ScopeSet;
    use oauth_as::store::{Storage as _, WriteOutcome};
    use oauth_as::token::IssuedToken;

    use super::shared::Kept;

    let (store, held) = fixture::store("sealed-fail-closed");
    let sealer = Sealer::of_material(&[0x22u8; 32]).expect("sealer");
    let kept = Kept::sealed(std::sync::Arc::clone(&store), sealer).expect("sealed kept");
    let wrong_key_kept = Kept::sealed(
        store,
        Sealer::of_material(&[0x33u8; 32]).expect("other sealer"),
    )
    .expect("other kept");

    let now = UNIX_EPOCH + Duration::from_secs(fixture::OBSERVED_AT);
    let exp = now + Duration::from_secs(600);
    let scope = ScopeSet::from_tokens(["read".to_owned()]).expect("scope");
    let tok_a = IssuedToken::new(
        "tok-a",
        ClientId::new("client-a"),
        Some("sub-a".to_owned()),
        scope.clone(),
        now,
        exp,
    );
    let tok_b = IssuedToken::new(
        "tok-b",
        ClientId::new("client-b"),
        Some("sub-b".to_owned()),
        scope,
        now,
        exp,
    );

    let rt = busbar_host::rt::current_thread().expect("runtime");

    rt.block_on(async {
        assert_eq!(
            kept.put_token(tok_a).await.expect("put a"),
            WriteOutcome::Applied
        );
        assert_eq!(
            kept.put_token(tok_b).await.expect("put b"),
            WriteOutcome::Applied
        );

        // 1. Wrong at-rest key fails closed.
        assert!(
            wrong_key_kept.get_token("tok-a").await.is_err(),
            "reading with a different at-rest key must fail closed"
        );

        let key_a_suffix = digest("client-a");
        let key_b_suffix = digest("client-b");

        // 2. Wrong AAD (swapping sealed bucket bytes from client-b into client-a's key) fails closed.
        let orig_a = {
            let mut guard = held.lock().unwrap();
            let k_a = guard
                .rows
                .keys()
                .find(|(_, k)| k.ends_with(key_a_suffix.as_bytes()))
                .cloned()
                .expect("bucket a");
            let k_b = guard
                .rows
                .keys()
                .find(|(_, k)| k.ends_with(key_b_suffix.as_bytes()))
                .cloned()
                .expect("bucket b");
            let val_b = guard.rows.get(&k_b).cloned().expect("val b");
            guard.rows.insert(k_a.clone(), val_b).expect("orig a")
        };
        assert!(
            kept.get_token("tok-a").await.is_err(),
            "replaying a sealed cell under a different cell id (wrong AAD) must fail closed"
        );

        // 3. Tampered ciphertext (mid-body byte flip -> AEAD tag check) fails closed.
        {
            let mut guard = held.lock().unwrap();
            let k_a = guard
                .rows
                .keys()
                .find(|(_, k)| k.ends_with(key_a_suffix.as_bytes()))
                .cloned()
                .expect("bucket a");
            let mut tampered = orig_a.clone();
            let mid = tampered.len() / 2;
            tampered[mid] = if tampered[mid] == b'A' { b'B' } else { b'A' };
            guard.rows.insert(k_a, tampered);
        }
        assert!(
            kept.get_token("tok-a").await.is_err(),
            "tampered ciphertext must fail closed"
        );

        // 4. Plaintext JSON injected into the store fails closed.
        {
            let mut guard = held.lock().unwrap();
            let k_a = guard
                .rows
                .keys()
                .find(|(_, k)| k.ends_with(key_a_suffix.as_bytes()))
                .cloned()
                .expect("bucket a");
            guard.rows.insert(
                k_a,
                br#"{"v":1,"b":{"id":"client-a"},"at":1,"id":"x","e":"y"}"#.to_vec(),
            );
        }
        assert!(
            kept.get_token("tok-a").await.is_err(),
            "unsealed plaintext JSON must fail closed"
        );
    });
}

/// An idle transport, for what only holds one.
pub(super) mod parts {
    use std::sync::Arc;

    use busbar_host::kinds::Transport;
    use busbar_host::{admit, Linked};

    mod idle_transport {
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Endpoints, Open};
        use busbar_plugin_sdk::records::Out;
        use busbar_plugin_sdk::transport::ConnInfo;
        use busbar_plugin_sdk::Transport;

        pub struct Idle;

        impl Open for Idle {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Idle)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        impl Transport for Idle {
            type Session = Idle;

            fn begin(
                &self,
                _h: &Host,
                _conn: &ConnInfo<'_>,
                _out: &mut Out<'_>,
            ) -> Result<Idle, Fail> {
                Ok(Idle)
            }
        }

        busbar_plugin_sdk::plugin!(Transport, Idle, name: "admin-issuer-idle-transport");
    }

    pub fn transport() -> Arc<Transport> {
        let linked = Linked {
            alias: "admin-issuer-idle-transport",
            plugin: &idle_transport::PLUGIN,
        };
        let image = admit(linked, 0).expect("the transport is admitted");
        Arc::new(Transport::open(&image, "idle-transport").expect("the transport opens"))
    }
}

/// A request carrying the head `fields` and `body`.
pub(super) fn request_with(
    fields: &[(&str, &str)],
    body: Vec<u8>,
) -> busbar_host::carriers::Request {
    use busbar_plugin_sdk::records::{tag as g, Reply, Writer as _};
    let mut head = Reply::new();
    for (name, value) in fields {
        head.put_pair(g::PAIR, name, value.as_bytes())
            .expect("pair");
    }
    busbar_host::carriers::Request {
        head: head.as_bytes().to_vec(),
        body,
        ..bare_request()
    }
}

/// `text` percent-encoded whole, as a query or form value.
pub(super) fn encoded(text: &str) -> String {
    let mut out = String::new();
    busbar_plugin_sdk::codec::push_percent_encoded(&mut out, text.as_bytes(), b"");
    out
}

pub(super) fn pending_par(uri: &str) -> oauth_as::par::PushedAuthorizationRequest {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    // Live by the store's fixed clock and by the system clock oauth-as judges a pushed request with.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("now")
        .as_secs();
    let exp = UNIX_EPOCH + Duration::from_secs(fixture::OBSERVED_AT.max(now) + 600);
    let client = oauth_as::client::ClientId::new("client-par");
    let mut par = oauth_as::par::PushedAuthorizationRequest::new(uri, client, exp);
    par.response_type = Some("code".to_owned());
    par.scope = Some("api:read".to_owned());
    par.redirect_uri = Some("https://app.example/cb".to_owned());
    par
}

pub(super) fn runtime() -> tokio::runtime::Runtime {
    busbar_host::rt::current_thread().expect("runtime")
}

#[test]
fn a_pushed_request_is_read_without_spending_it_and_its_first_showing_is_claimed_once() {
    use oauth_as::store::Storage as _;

    let (store, _held) = fixture::store("par-pending");
    let sealer = busbar_engine::atrest::Sealer::of_material(&[0x44u8; 32]).expect("sealer");
    let kept = super::shared::Kept::sealed(store, sealer).expect("sealed kept");
    let uri = "urn:ietf:params:oauth:request_uri:pending-1";
    runtime().block_on(async {
        let _ = kept
            .put_pushed_authorization_request(pending_par(uri))
            .await
            .expect("pushed");
        for _ in 0..2 {
            let read = kept.pushed(uri).await.expect("read").expect("pending");
            assert_eq!(read.client_id.as_str(), "client-par");
            assert_eq!(read.scope.as_deref(), Some("api:read"));
        }
        let exp = pending_par(uri).expires_at;
        assert!(!kept.mark_pushed_shown(uri, exp).await.expect("first"));
        assert!(kept.mark_pushed_shown(uri, exp).await.expect("again"));
        // The one-time handle is still the library's to spend, exactly once.
        assert!(kept
            .take_pushed_authorization_request(uri)
            .await
            .expect("take")
            .is_some());
        assert!(kept.pushed(uri).await.expect("read").is_none());
        assert!(kept.pushed("urn:unknown").await.expect("read").is_none());
    });
}

pub(super) fn fapi_issuer(id: &str) -> super::Issuer {
    fapi_issuer_with_held(id).0
}

fn fapi_issuer_with_held(id: &str) -> (super::Issuer, fixture::Held) {
    issuer_over(id, true)
}

pub(super) fn issuer_over(id: &str, fapi2: bool) -> (super::Issuer, fixture::Held) {
    use std::time::Duration;
    let (store, held) = fixture::store(id);
    let sealer = busbar_engine::atrest::Sealer::of_material(&[0x55u8; 32]).expect("sealer");
    let der = super::sign::Es256Key::generate_pkcs8().expect("es256 key");
    let key = super::sign::Es256Key::from_pkcs8_der("k1", &der).expect("key");
    let cfg = super::Settings {
        issuer: None,
        signing_key: None,
        key_id: "k1".to_owned(),
        default_grant: vec!["api:read".to_owned()],
        access_ttl: Duration::from_secs(300),
        refresh_ttl: Duration::from_secs(3600),
        fapi2,
        clients: Vec::new(),
    };
    let resources = vec!["http://127.0.0.1:8080/api".to_owned()];
    let admin = Some("http://127.0.0.1:9090".to_owned());
    let issuer = super::Issuer::over(
        "http://127.0.0.1:8080",
        &cfg,
        key,
        resources,
        admin,
        store,
        sealer,
    )
    .expect("issuer");
    (issuer, held)
}

pub(super) fn bare_request() -> busbar_host::carriers::Request {
    busbar_host::carriers::Request {
        stream: 0,
        head: Vec::new(),
        body: Vec::new(),
        over: false,
        budget_exhausted: false,
        peer: None,
        tls_peer_cert: None,
        budget_charge: Default::default(),
    }
}

pub(super) fn field<'o>(
    opened: &'o busbar_engine::pipeline::Opened,
    name: &str,
) -> Option<&'o str> {
    opened
        .fields
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
}

#[test]
fn an_unanswered_pushed_request_goes_to_consent_without_spending_its_request_uri() {
    use oauth_as::store::Storage as _;

    let issuer = fapi_issuer("par-authorize");
    let uri = "urn:ietf:params:oauth:request_uri:pending-2";
    let target = format!("/authorize?client_id=client-par&request_uri={uri}");
    runtime().block_on(async {
        let store = issuer.server.store();
        let _ = store
            .put_pushed_authorization_request(pending_par(uri))
            .await
            .expect("pushed");
        let opened = issuer.authorize("GET", &target, &bare_request()).await;
        assert_eq!(opened.status, 302, "{}", opened.body);
        let location = field(&opened, "location").expect("a redirect");
        assert!(
            location.starts_with("http://127.0.0.1:9090/oauth/consent?return=%2Fauthorize"),
            "{location}"
        );
        assert!(location.contains("&ref="), "{location}");
        let cookie = field(&opened, "set-cookie").expect("the start cookie");
        assert!(cookie.starts_with("busbar_as_start="), "{cookie}");
        assert!(cookie.contains("Path=/authorize"), "{cookie}");
        // The one-time handle is untouched: the browser comes back with it once the operator answered.
        let kept = store
            .pushed(uri)
            .await
            .expect("read")
            .expect("still pending");
        assert_eq!(kept.client_id.as_str(), "client-par");
        // Another client naming the handle is refused by the gate (400), never handed to the library's take.
        let other = format!("/authorize?client_id=client-other&request_uri={uri}");
        let refused = issuer.authorize("GET", &other, &bare_request()).await;
        assert_eq!(refused.status, 400, "{}", refused.body);
        // ... as the issuer's authorization error page (the OIDF FAPI 2.0 browser waits for it), never a bare one.
        assert!(
            refused.body.contains("Authorization error"),
            "{}",
            refused.body
        );
        assert!(
            refused.body.contains("invalid_request_uri"),
            "{}",
            refused.body
        );
        assert_ne!(
            field(&refused, "location").map(|l| l.contains("/oauth/consent")),
            Some(true)
        );
        // ... and never spends the rightful client's handle.
        assert!(store.pushed(uri).await.expect("read").is_some());
        // A request object beside the handle (RFC 9126 s4) is refused too, as an authorization error, spending nothing.
        let both = format!("/authorize?client_id=client-par&request_uri={uri}&request=e30");
        let refused = issuer.authorize("GET", &both, &bare_request()).await;
        assert_eq!(refused.status, 400, "{}", refused.body);
        assert!(
            refused.body.contains("Authorization error"),
            "{}",
            refused.body
        );
        assert!(refused.body.contains("invalid_request"), "{}", refused.body);
        assert!(store.pushed(uri).await.expect("read").is_some());
    });
}

#[test]
fn the_consent_page_names_the_pushed_scope_and_redirect_and_marks_a_revisit() {
    use oauth_as::store::Storage as _;

    let issuer = fapi_issuer("par-consent");
    let uri = "urn:ietf:params:oauth:request_uri:pending-3";
    let back = format!("/authorize?client_id=client-par&request_uri={uri}");
    let mut encoded = String::new();
    busbar_plugin_sdk::codec::push_percent_encoded(&mut encoded, back.as_bytes(), b"");
    let target = format!("/oauth/consent?return={encoded}&ref={}", "a".repeat(64));
    runtime().block_on(async {
        let _ = issuer
            .server
            .store()
            .put_pushed_authorization_request(pending_par(uri))
            .await
            .expect("pushed");
        let first = issuer
            .operator("GET", &target, &bare_request())
            .await
            .expect("the consent page");
        assert_eq!(first.status, 200, "{}", first.body);
        assert!(
            first.body.contains("<code>api:read</code>"),
            "{}",
            first.body
        );
        assert!(
            first.body.contains("<code>app.example</code>"),
            "{}",
            first.body
        );
        assert!(!first.body.contains("id=\"revisit\""), "{}", first.body);
        let again = issuer
            .operator("GET", &target, &bare_request())
            .await
            .expect("the consent page");
        assert_eq!(again.status, 200, "{}", again.body);
        assert!(again.body.contains("id=\"revisit\""), "{}", again.body);
        assert!(issuer
            .server
            .store()
            .pushed(uri)
            .await
            .expect("read")
            .is_some());
    });
}

#[test]
fn a_staked_answer_passes_the_par_gate_and_spends_the_request_uri_once() {
    use oauth_as::client::{Client, ClientAuth, ClientId};
    use oauth_as::grant::GrantType;
    use oauth_as::scope::ScopeSet;
    use oauth_as::store::Storage as _;

    let issuer = fapi_issuer("par-approved");
    let uri = "urn:ietf:params:oauth:request_uri:pending-4";
    let target = format!("/authorize?client_id=client-par&request_uri={uri}");
    let mut par = pending_par(uri);
    par.state = Some("s1".to_owned());
    par.code_challenge = Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned());
    par.code_challenge_method = Some("S256".to_owned());
    runtime().block_on(async {
        let store = issuer.server.store();
        let scope = ScopeSet::from_tokens(["api:read".to_owned()]).expect("scope");
        store
            .put_client(Client {
                client_id: ClientId::new("client-par"),
                auth: ClientAuth::Public,
                grant_types: vec![GrantType::AuthorizationCode],
                redirect_uris: vec!["https://app.example/cb".to_owned()],
                allowed_scopes: scope.clone(),
                default_scopes: scope,
                name: Some("client-par".to_owned()),
                registration: None,
            })
            .await
            .expect("client");
        let _ = store
            .put_pushed_authorization_request(par)
            .await
            .expect("pushed");
        let start = issuer.authorize("GET", &target, &bare_request()).await;
        assert_eq!(start.status, 302, "{}", start.body);
        let consent_loc = field(&start, "location").expect("consent redirect");
        let start_cookie = field(&start, "set-cookie")
            .expect("start cookie")
            .split(';')
            .next()
            .expect("cookie kv");
        let consent_path = consent_loc
            .strip_prefix("http://127.0.0.1:9090")
            .expect("admin origin");
        let screen = issuer
            .operator("GET", consent_path, &bare_request())
            .await
            .expect("consent screen");
        assert_eq!(screen.status, 200, "{}", screen.body);
        let form_cookie = field(&screen, "set-cookie")
            .expect("form cookie")
            .split(';')
            .next()
            .expect("form kv");
        let csrf = screen
            .body
            .split("name=\"csrf_token\" value=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("csrf token");
        let reference = consent_path.split("&ref=").nth(1).expect("ref param");
        let form = format!(
            "return={}&ref={reference}&csrf_token={csrf}&answer=approve",
            encoded(&target)
        );
        let submit = issuer
            .operator(
                "POST",
                super::CONSENT_PATH,
                &request_with(
                    &[("origin", "http://127.0.0.1:9090"), ("cookie", form_cookie)],
                    form.into_bytes(),
                ),
            )
            .await
            .expect("consent submit");
        assert_eq!(submit.status, 302, "{}", submit.body);
        let returned_loc = field(&submit, "location").expect("return redirect");
        let returned_path = returned_loc
            .strip_prefix("http://127.0.0.1:8080")
            .expect("issuer origin");
        assert!(returned_path.contains("busbar_consent="), "{returned_path}");
        // Still pending before the browser comes back with the staked handle.
        assert!(store.pushed(uri).await.expect("read").is_some());
        let done = issuer
            .authorize(
                "GET",
                returned_path,
                &request_with(&[("cookie", start_cookie)], Vec::new()),
            )
            .await;
        assert_eq!(done.status, 302, "{}", done.body);
        let redirect = field(&done, "location").expect("the client's redirect");
        assert!(
            redirect.starts_with("https://app.example/cb?") && redirect.contains("state=s1"),
            "an approved request goes back to its client: {redirect}"
        );
        let code = redirect
            .split(['?', '&'])
            .find_map(|pair| pair.strip_prefix("code="));
        assert!(
            code.is_some_and(|code| !code.is_empty()),
            "an approved request carries a code: {redirect}"
        );
        assert!(
            store.pushed(uri).await.expect("read").is_none(),
            "request_uri must be spent once after passing the PAR gate"
        );
    });
}

pub(super) fn held_token(access: &str, jkt: Option<&str>) -> oauth_as::token::IssuedToken {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("now")
        .as_secs();
    let exp = UNIX_EPOCH + Duration::from_secs(fixture::OBSERVED_AT.max(now) + 600);
    let scope = oauth_as::scope::ScopeSet::from_tokens(["api:read".to_owned()]).expect("scope");
    let client = oauth_as::client::ClientId::new("client-dpop");
    let issued_at = UNIX_EPOCH + Duration::from_secs(now);
    let sub = Some("sub-1".to_owned());
    let mut token = oauth_as::token::IssuedToken::new(access, client, sub, scope, issued_at, exp);
    token.resource = vec!["http://127.0.0.1:8080/api".to_owned()];
    token.jkt = jkt.map(Box::from);
    token
}

/// RFC 9449 s7.2: bound tokens are rejected as Bearer while unbound tokens pass.
#[test]
fn a_dpop_bound_token_is_never_admitted_as_a_bearer() {
    use busbar_engine::pipeline::Door as _;
    use oauth_as::store::Storage as _;

    let issuer = fapi_issuer("dpop-bearer");
    runtime().block_on(async {
        let store = issuer.server.store();
        let unbound = held_token("at-unbound", None);
        let _ = store.put_token(unbound).await.expect("unbound");
        let bound = held_token("at-bound", Some("jkt-of-the-client-key"));
        let _ = store.put_token(bound).await.expect("bound");
        let verified = issuer
            .verify("at-unbound")
            .await
            .expect("read")
            .expect("an unbound bearer");
        assert_eq!(verified.subject, "sub-1");
        assert_eq!(
            verified.audience.as_deref(),
            Some("http://127.0.0.1:8080/api")
        );
        assert!(
            matches!(issuer.verify("at-bound").await, Ok(None)),
            "a DPoP-bound token presented as a bearer must be refused (RFC 9449 s7.2)"
        );
    });
}

/// A store that does not answer says nothing about a token: neither a bearer nor a proven one is called unknown.
#[test]
fn a_token_the_store_cannot_look_up_is_left_unjudged() {
    use busbar_engine::authn::Constraint;
    use busbar_engine::pipeline::Door as _;
    use oauth_as::store::Storage as _;

    let (issuer, held) = fapi_issuer_with_held("token-store-away");
    let client = ProofKey::new();
    let token = access_token(ISSUER, Some(client.jkt.as_str()));
    let proof = client.proof("GET", AT, &token, "jti-unjudged-1");
    let scheme = format!("DPoP {token}");
    let fields = [("authorization", scheme.as_str()), ("dpop", proof.as_str())];
    let head = head_of("GET", "/api/x", &fields);
    runtime().block_on(async {
        let unbound = held_token("at-unbound", None);
        let kept = issuer.server.store().put_token(unbound).await;
        let _ = kept.expect("held");
        held.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .calls_left = Some(0);
        let bearer = issuer.verify("at-unbound").await;
        assert!(bearer.is_err(), "not looked up");
        let proven = read_head(&issuer, "GET", "/api/x", &head).await;
        assert!(matches!(proven, Constraint::Unavailable));
    });
}

struct ProofKey {
    key: super::sign::Es256Key,
    jkt: String,
    jwk: String,
}

impl ProofKey {
    fn new() -> Self {
        use oauth_as::jwt::{Jwk, JwsSigner as _};
        let der = super::sign::Es256Key::generate_pkcs8().expect("es256 key");
        let key = super::sign::Es256Key::from_pkcs8_der("dpop", &der).expect("key");
        let public = key.public_jwk();
        let jkt = public.thumbprint_with_crypto(&super::sign::Facade);
        let Jwk::Ec { x, y, .. } = public else {
            panic!("an EC key");
        };
        let jwk = format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}"}}"#);
        Self { key, jkt, jwk }
    }

    fn proof(&self, htm: &str, htu: &str, token: &str, jti: &str) -> String {
        use oauth_as::jwt::{JwsSignature, JwsSigner as _};
        let iat = fixture::OBSERVED_AT;
        let ath =
            busbar_plugin_sdk::codec::base64url_encode(&busbar_crypto::sha256(token.as_bytes()));
        let header = format!(r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{}}}"#, self.jwk);
        let payload =
            format!(r#"{{"htm":"{htm}","htu":"{htu}","iat":{iat},"jti":"{jti}","ath":"{ath}"}}"#);
        oauth_as::jwt::compact_jws(header.as_bytes(), payload.as_bytes(), |input| {
            let signed = runtime().block_on(self.key.sign(input.as_bytes()));
            match signed.expect("signed") {
                JwsSignature::Es256(signature) => signature.to_vec(),
                _ => panic!("an ES256 signature"),
            }
        })
    }
}

fn access_token(iss: &str, jkt: Option<&str>) -> String {
    let cnf = jkt.map_or_else(String::new, |jkt| format!(r#","cnf":{{"jkt":"{jkt}"}}"#));
    let payload = format!(r#"{{"iss":"{iss}","sub":"sub-1"{cnf}}}"#);
    oauth_as::jwt::compact_jws(br#"{"alg":"ES256"}"#, payload.as_bytes(), |_| vec![7; 64])
}

fn head_of(method: &str, path: &str, fields: &[(&str, &str)]) -> busbar_plugin_sdk::records::Reply {
    use busbar_plugin_sdk::records::{tag as g, Writer as _};
    let mut head = busbar_plugin_sdk::records::Reply::new();
    let _ = head.put_text(g::H_METHOD, method);
    let _ = head.put_text(g::H_PATH, path);
    for (name, value) in fields {
        let _ = head.put_pair(g::PAIR, name, value.as_bytes());
    }
    head
}

async fn read_head<D: busbar_engine::authn::SenderConstraint + ?Sized>(
    door: &D,
    method: &str,
    path: &str,
    head: &busbar_plugin_sdk::records::Reply,
) -> busbar_engine::authn::Constraint {
    let records = busbar_plugin_sdk::records::Records::new(head.as_bytes());
    door.constraint(method, path, records).await
}

const ISSUER: &str = "http://127.0.0.1:8080";
const AT: &str = "http://127.0.0.1:8080/api/x";

/// RFC 9449 s7.1: valid DPoP proofs are admitted once; replayed or mismatched proofs are rejected.
#[test]
fn a_dpop_presentation_is_admitted_once_only_with_its_whole_proof() {
    use busbar_engine::authn::Constraint;
    use oauth_as::store::Storage as _;

    let issuer = fapi_issuer("dpop-resource");
    let client = ProofKey::new();
    let other = ProofKey::new();
    let token = access_token(ISSUER, Some(client.jkt.as_str()));
    let scheme = format!("DPoP {token}");
    let good = client.proof("GET", AT, &token, "jti-1");
    let wrong_htm = client.proof("POST", AT, &token, "jti-2");
    let wrong_htu = client.proof("GET", "http://127.0.0.1:8080/api/y", &token, "jti-3");
    let wrong_ath = client.proof("GET", AT, "another-token", "jti-4");
    let wrong_key = other.proof("GET", AT, &token, "jti-5");
    let fresh = client.proof("GET", AT, &token, "jti-6");
    runtime().block_on(async {
        let held = held_token(&token, Some(client.jkt.as_str()));
        let _ = issuer.server.store().put_token(held).await.expect("held");
        for refused in [&wrong_htm, &wrong_htu, &wrong_ath, &wrong_key] {
            let head = head_of(
                "GET",
                "/api/x",
                &[
                    ("authorization", scheme.as_str()),
                    ("dpop", refused.as_str()),
                ],
            );
            let read = read_head(&issuer, "GET", "/api/x", &head).await;
            assert!(
                matches!(read, Constraint::Refused(_)),
                "a wrong proof is refused"
            );
        }
        let head = head_of(
            "GET",
            "/api/x",
            &[("authorization", scheme.as_str()), ("dpop", good.as_str())],
        );
        let Constraint::Proven(verified) = read_head(&issuer, "GET", "/api/x", &head).await else {
            panic!("a whole proof is proven");
        };
        assert!(verified.bound);
        assert_eq!(verified.subject, "sub-1");
        assert_eq!(
            verified.audience.as_deref(),
            Some("http://127.0.0.1:8080/api")
        );
        let again = read_head(&issuer, "GET", "/api/x", &head).await;
        let Constraint::Refused(challenge) = again else {
            panic!("a replayed proof is refused");
        };
        assert!(challenge.starts_with(b"DPoP error=\"invalid_dpop_proof\""));
        // No proof, or two: never admitted.
        let bare = head_of("GET", "/api/x", &[("authorization", scheme.as_str())]);
        let read = read_head(&issuer, "GET", "/api/x", &bare).await;
        assert!(matches!(read, Constraint::Refused(_)));
        let fields = [
            ("authorization", scheme.as_str()),
            ("dpop", fresh.as_str()),
            ("dpop", fresh.as_str()),
        ];
        let read = read_head(&issuer, "GET", "/api/x", &head_of("GET", "/api/x", &fields)).await;
        assert!(matches!(read, Constraint::Refused(_)));
    });
}

/// A presentation the store cannot be asked about is not the caller's fault: no challenge sends it for another token.
#[test]
fn a_dpop_presentation_is_not_refused_while_the_store_does_not_answer() {
    use busbar_engine::authn::Constraint;
    use oauth_as::store::Storage as _;

    let (issuer, held) = fapi_issuer_with_held("dpop-store-away");
    let client = ProofKey::new();
    let token = access_token(ISSUER, Some(client.jkt.as_str()));
    let scheme = format!("DPoP {token}");
    let heads = ["jti-away-1", "jti-away-2"].map(|jti| {
        let proof = client.proof("GET", AT, &token, jti);
        let fields = [("authorization", scheme.as_str()), ("dpop", proof.as_str())];
        head_of("GET", "/api/x", &fields)
    });
    let rt = runtime();
    let bound = held_token(&token, Some(client.jkt.as_str()));
    let kept = rt.block_on(issuer.server.store().put_token(bound));
    let _ = kept.expect("held");
    // Presents `heads[at]` to a store that answers `calls` more calls (`None`: all).
    let shown = |at: usize, calls: Option<u64>| {
        let mut store = held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        store.calls_left = calls;
        drop(store);
        rt.block_on(read_head(&issuer, "GET", "/api/x", &heads[at]))
    };
    let away = shown(0, Some(0));
    assert!(!matches!(away, Constraint::Refused(_)), "not looked up");
    let back = shown(0, None);
    assert!(matches!(back, Constraint::Proven(_)), "nothing was spent");
    // The token and its grant are read, and the store is gone before the proof is claimed.
    let unclaimed = shown(1, Some(2));
    assert!(!matches!(unclaimed, Constraint::Refused(_)), "unclaimed");
}

/// RFC 9449 s7.2: bound bearers are refused before verifiers; unbound bearers and foreign DPoP pass through.
#[test]
fn a_bound_bearer_is_refused_and_every_other_head_goes_on_untouched() {
    use busbar_engine::authn::Constraint;

    let issuer = fapi_issuer("dpop-bearer-head");
    let client = ProofKey::new();
    let bound = format!("Bearer {}", access_token(ISSUER, Some(client.jkt.as_str())));
    let unbound = format!("Bearer {}", access_token(ISSUER, None));
    let foreign = access_token("https://idp.example", Some(client.jkt.as_str()));
    let foreign_proof = client.proof("GET", AT, &foreign, "jti-f");
    let foreign = format!("DPoP {foreign}");
    let dormant = super::door(None);
    runtime().block_on(async {
        let head = head_of("GET", "/api/x", &[("authorization", bound.as_str())]);
        let Constraint::Refused(challenge) = read_head(&issuer, "GET", "/api/x", &head).await
        else {
            panic!("a bound bearer is refused");
        };
        assert!(challenge.starts_with(b"DPoP error=\"invalid_token\""));
        let Constraint::Refused(challenge) = read_head(&*dormant, "GET", "/api/x", &head).await
        else {
            panic!("a dormant door refuses a bound bearer");
        };
        assert!(challenge.starts_with(b"Bearer error=\"invalid_token\""));
        for value in [unbound.as_str(), "Bearer bbk_not.a.jwt", "Bearer ek_ticket"] {
            let head = head_of("GET", "/api/x", &[("authorization", value)]);
            let read = read_head(&issuer, "GET", "/api/x", &head).await;
            assert!(matches!(read, Constraint::Unbound), "{value}");
            let read = read_head(&*dormant, "GET", "/api/x", &head).await;
            assert!(matches!(read, Constraint::Unbound), "{value}");
        }
        let fields = [
            ("authorization", foreign.as_str()),
            ("dpop", foreign_proof.as_str()),
        ];
        let head = head_of("GET", "/api/x", &fields);
        let read = read_head(&issuer, "GET", "/api/x", &head).await;
        assert!(
            matches!(read, Constraint::Unbound),
            "another issuer's token is the chain's"
        );
    });
}

#[test]
fn durable_groups_and_generation_survive_restart() {
    use std::sync::Arc;

    use busbar_plugin_sdk::json;

    let (store, _held) = fixture::store("h3-h4-groups-gen-restart");
    let settled = busbar_config::load::read(concat!(
        "config_version: 1\n",
        "providers: {}\n",
        "auth: {chain: [anonymous]}\n",
    ))
    .expect("settled");
    let signer1 = busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer1");
    let node1 = Arc::new(
        busbar_engine::Node::default()
            .storing(Some(Arc::clone(&store)))
            .signing(signer1),
    );
    node1
        .keys()
        .attach_store(Arc::clone(&store))
        .expect("attach store1");
    let admin1 = crate::Admin::new(
        Arc::clone(&node1),
        busbar_engine::Chain(vec![busbar_engine::Link::Keys]),
        &settled,
        "1.6.0",
        false,
    );
    let (_, tok) = {
        let asked = busbar_engine::authn::Mint {
            name: "op".into(),
            admin: Some("full".into()),
            ..busbar_engine::authn::Mint::default()
        };
        node1.keys().mint(asked).expect("mint")
    };
    let rt = busbar_host::rt::current_thread().expect("rt");
    let (st, created) = crate::tests::test_call(
        &admin1,
        &rt,
        &tok,
        "POST",
        "/api/v1/admin/groups",
        br#"{"name":"team-persist","config":{"limits":[{"budget":500,"per":"day"}]}}"#,
    );
    assert_eq!(st, 201, "{created}");
    let (ist1, info1) =
        crate::tests::test_call(&admin1, &rt, &tok, "GET", "/api/v1/admin/info", b"");
    assert_eq!(ist1, 200, "{info1}");
    let gen_before = json::parse_value(info1.as_bytes())
        .ok()
        .and_then(|v| v.get("config_generation").and_then(|g| g.as_u64()))
        .expect("config_generation");
    assert!(gen_before > 0);

    // Simulated restart: fresh Admin on a fresh Node sharing the same durable Store.
    let signer2 = busbar_engine::tokens::Signer::of_secret(&[7; 32]).expect("signer2");
    let node2 = Arc::new(
        busbar_engine::Node::default()
            .storing(Some(Arc::clone(&store)))
            .signing(signer2),
    );
    node2
        .keys()
        .attach_store(Arc::clone(&store))
        .expect("attach store2");
    let admin2 = crate::Admin::new(
        node2,
        busbar_engine::Chain(vec![busbar_engine::Link::Keys]),
        &settled,
        "1.6.0",
        false,
    );
    let (ist2, info2) =
        crate::tests::test_call(&admin2, &rt, &tok, "GET", "/api/v1/admin/info", b"");
    assert_eq!(ist2, 200, "{info2}");
    let gen_after = json::parse_value(info2.as_bytes())
        .ok()
        .and_then(|v| v.get("config_generation").and_then(|g| g.as_u64()))
        .expect("config_generation");
    assert!(
        gen_after > gen_before,
        "generation must advance monotonically across restart (before={gen_before}, after={gen_after})",
    );
    let (fst, fetched) = crate::tests::test_call(
        &admin2,
        &rt,
        &tok,
        "GET",
        "/api/v1/admin/groups/team-persist",
        b"",
    );
    assert_eq!(fst, 200, "persisted group must survive restart: {fetched}");
    assert!(fetched.contains(r#""amount":500"#), "{fetched}");
}

#[test]
fn s9_dpop_prove_uses_zero_clocks_and_three_store_calls() {
    use busbar_engine::authn::Constraint;
    use busbar_engine::pipeline::Door as _;
    use oauth_as::store::Storage as _;

    let (issuer, held) = fapi_issuer_with_held("dpop-single-ask");
    let client = ProofKey::new();
    let token = access_token(ISSUER, Some(client.jkt.as_str()));
    let scheme = format!("DPoP {token}");
    let proof = client.proof("GET", AT, &token, "jti-single-ask-1");
    runtime().block_on(async {
        let tok = held_token(&token, Some(client.jkt.as_str()));
        let _ = issuer.server.store().put_token(tok).await.expect("held");
        // The first token this process sees settles `issuer.clients`; every later one costs what is counted here.
        assert!(matches!(issuer.verify(&token).await, Ok(None)));
        {
            let mut m = held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            m.read_calls = 0;
            m.commit_calls = 0;
            m.clock_calls = 0;
        }
        let head = head_of(
            "GET",
            "/api/x",
            &[("authorization", scheme.as_str()), ("dpop", proof.as_str())],
        );
        let Constraint::Proven(verified) = read_head(&issuer, "GET", "/api/x", &head).await else {
            panic!("valid DPoP presentation must be proven");
        };
        assert!(verified.bound);
        let (reads, commits, clocks) = {
            let m = held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (m.read_calls, m.commit_calls, m.clock_calls)
        };
        assert_eq!(
            clocks, 0,
            "S9: Issuer::prove must reuse observed_at from M_READ with 0 M_CLOCK calls"
        );
        assert_eq!(
            reads, 2,
            "S9+S4: Issuer::prove must take 2 reads (index + bucket) and 0 redeem pre-reads"
        );
        assert_eq!(
            commits, 1,
            "S4: Issuer::prove replay claim must take 1 commit"
        );
    });
}
