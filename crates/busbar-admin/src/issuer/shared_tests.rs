// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer store's rc1 layout (issuer/shared.rs): its stored names, its cell envelope and retired cells, its
//! digests, and the sweep's judgement of a client's bucket.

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

mod fixture {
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
            let kept = lock(&self.0);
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
            let kept = lock(&self.0);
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

    let rt_run = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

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
        use busbar_plugin_sdk::json::JsonValueTrait as _;
        let body_obj = bucket_json.get("b").expect("cell body");
        let tokens_map = body_obj.get("tokens").expect("tokens map");
        let refresh_map = body_obj.get("refresh").expect("refresh map");
        let codes_map = body_obj.get("codes").expect("codes map");
        assert!(tokens_map.get(&digest(access_secret)).is_some());
        assert!(tokens_map.get(access_secret).is_none());
        assert!(refresh_map.get(&digest(refresh_secret)).is_some());
        assert!(refresh_map.get(refresh_secret).is_none());
        assert!(codes_map.get(&digest(code_secret)).is_some());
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

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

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
