// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Store claim row address and value tests.

use busbar_host::store::{Observed, Verdict};

use super::{claim_address, claim_expiry, claim_logical, claim_of, claim_value, Claim};

#[test]
fn a_claim_is_addressed_where_rc1_keeps_it() {
    let (namespace, key) =
        claim_address("oauth-as", "\u{1}oauth_as\u{1}spent", "t").unwrap_or_default();
    let mut expected = vec![b'C'];
    for part in [
        b"busbar.claims1\0\0".as_slice(),
        b"oauth-as".as_slice(),
        "\u{1}oauth_as\u{1}spent".as_bytes(),
        b"t".as_slice(),
    ] {
        expected.extend_from_slice(&u32::try_from(part.len()).unwrap_or(0).to_be_bytes());
        expected.extend_from_slice(part);
    }
    assert_eq!(key, expected);
    let (again, _) = claim_address("oauth-as", "\u{1}oauth_as\u{1}spent", "u").unwrap_or_default();
    assert_eq!(namespace, again, "one namespace per owner and kind");
    let (other, _) = claim_address("oauth-as", "\u{1}oauth_as\u{1}replay", "t").unwrap_or_default();
    assert_ne!(namespace, other);
}

#[test]
fn a_claim_value_is_one_and_its_expiry() {
    assert_eq!(claim_value(5), [1, 0, 0, 0, 0, 0, 0, 0, 5]);
    assert_eq!(claim_expiry(&claim_value(u64::MAX)), Some(u64::MAX));
    assert_eq!(claim_expiry(&[2, 0, 0, 0, 0, 0, 0, 0, 5]), None);
    assert_eq!(claim_expiry(&[1, 0, 5]), None);
}

#[test]
fn a_claims_logical_identity_is_rc1s_attempt_digest() {
    let lens = |p: &str| u64::try_from(p.len()).unwrap_or(0).to_be_bytes();
    let (owner, kind, token) = ("oauth-as", "\u{1}oauth_as\u{1}spent", "t");
    let expected = busbar_crypto::sha256_parts(&[
        b"busbar.claim-attempt.v1".as_slice(),
        &lens(owner),
        owner.as_bytes(),
        &lens(kind),
        kind.as_bytes(),
        &lens(token),
        token.as_bytes(),
        &9u64.to_be_bytes(),
    ]);
    assert_eq!(claim_logical(owner, kind, token, 9), expected);
    assert_ne!(
        claim_logical(owner, kind, token, 10),
        expected,
        "the expiry is part of it"
    );
}

#[test]
fn a_claim_commits_verdict_reads_as_rc1s_outcome() {
    let at = |unix_seconds| Verdict::TimeGuardFailed {
        observed_at: Observed {
            authority: [1; 16],
            unix_seconds,
        },
    };
    assert!(matches!(
        claim_of(Verdict::Applied, 10),
        Ok(Some(Claim::Claimed))
    ));
    assert!(matches!(claim_of(Verdict::ConditionConflict, 10), Ok(None)));
    assert!(matches!(claim_of(at(11), 10), Ok(Some(Claim::Expired))));
    assert!(matches!(
        claim_of(at(10), 10),
        Ok(Some(Claim::AlreadyClaimed))
    ));
    assert!(claim_of(Verdict::Fenced, 10).is_err());
}

mod admission_and_format {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use busbar_plugin_sdk::fail::{failed, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::kinds::store::plumbing::{decode_commit, holds, CommitSlot};
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Records, Reply, Writer};
    use busbar_plugin_sdk::store::{self as wire, HostExt as _};
    use busbar_plugin_sdk::Store;

    use crate::lock_of;

    const AUTHORITY: [u8; 16] = [7; 16];
    const DATASET: [u8; 16] = [9; 16];
    const OBSERVED_AT: u64 = 1_800_000_000;
    const FORMAT_NS: [u8; 16] = *b"busbar.recfmt1\0\0";
    const RETIRED_NS: [u8; 16] = *b"busbar.format1\0\0";
    const IMPORT_NS: [u8; 16] = wire::IMPORT_NS;

    #[derive(Default)]
    struct State {
        rows: BTreeMap<([u8; 16], Vec<u8>), Vec<u8>>,
        verdicts: BTreeMap<([u8; 16], u64, u32, u64), u32>,
        recover: Option<u64>,
        built: u32,
        force_conflict: bool,
        /// Every commit holding a delete conflicts.
        refuse_deletes: bool,
    }

    static CASES: Mutex<BTreeMap<String, Arc<Mutex<State>>>> = Mutex::new(BTreeMap::new());

    struct AdmitStore(Arc<Mutex<State>>);

    fn down() -> Fail {
        Fail::failed_because(failed::F_UNAVAILABLE, "fixture unavailable")
    }

    impl Open for AdmitStore {
        async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let state = config.with(|raw| {
                let text = std::str::from_utf8(raw).ok()?;
                let id = text.split("\"id\":\"").nth(1)?.split('"').next()?;
                lock_of(&CASES).get(id).cloned()
            });
            let state = state.ok_or_else(down)?;
            let recover = lock_of(&state).recover;
            if let Some(count) = recover {
                h.migrate_admit(count)?;
            }
            lock_of(&state).built += 1;
            Ok(Self(state))
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            d.facts(wire::FB_EPHEMERAL | wire::FB_ATOMIC_COMMIT);
        }
    }

    impl Store for AdmitStore {
        async fn read(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let state = lock_of(&self.0);
            let mut reply = Reply::new();
            let done = wire::ReadDone {
                code: wire::READ_VALUES,
                _r: 0,
                observed_at: OBSERVED_AT,
                authority: AUTHORITY,
            };
            reply.put_pod(wire::tag::READ_DONE, &done)?;
            req.with(|request| -> Result<(), Fail> {
                for rec in Records::new(request).flatten() {
                    if rec.tag != wire::tag::ADDRESS {
                        continue;
                    }
                    let (at, key) = rec.pod_tail::<wire::AddressRec>()?;
                    let row = state.rows.get(&(at.namespace, key.to_vec()));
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
            let state = lock_of(&self.0);
            let mut ns = [0u8; 16];
            let mut prefix: Vec<u8> = Vec::new();
            let mut after: Option<Vec<u8>> = None;
            req.with(|request| -> Result<(), Fail> {
                for rec in Records::new(request).flatten() {
                    match rec.tag {
                        wire::tag::SCAN_HEAD => {
                            let head = rec.pod::<wire::ScanHead>()?;
                            ns = head.namespace;
                        }
                        wire::tag::SCAN_PREFIX => prefix = rec.body.to_vec(),
                        wire::tag::SCAN_AFTER => after = Some(rec.body.to_vec()),
                        _ => {}
                    }
                }
                Ok(())
            })?;
            let mut reply = Reply::new();
            let done = wire::ScanDone {
                code: wire::SCAN_PAGE,
                continuation: wire::SCAN_EXHAUSTED,
                generation: 0,
            };
            reply.put_pod(wire::tag::SCAN_DONE, &done)?;
            for ((row_ns, key), value) in &state.rows {
                if *row_ns != ns || !key.starts_with(&prefix) {
                    continue;
                }
                if after.as_ref().is_some_and(|a| key <= a) {
                    continue;
                }
                let mut payload = Vec::with_capacity(key.len() + value.len());
                payload.extend_from_slice(key);
                payload.extend_from_slice(value);
                let head = wire::RowRec {
                    key_len: u32::try_from(key.len()).map_err(|_| down())?,
                    _r: 0,
                };
                reply.put_pod_tail(wire::tag::ROW, &head, &payload)?;
            }
            Ok(reply)
        }

        async fn commit(&self, _h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
            let code = cand.with(|request| -> Result<u32, Fail> {
                let commit = decode_commit(Records::new(request)).map_err(|_| down())?;
                let CommitSlot::Slotted { slot, seq } = commit.head.slot else {
                    return Err(down());
                };
                let key = (
                    commit.head.id.writer,
                    commit.head.id.writer_epoch,
                    slot,
                    seq,
                );
                let mut state = lock_of(&self.0);
                let deletes = commit.mutations.iter().any(|m| m.tag != wire::MUTATION_PUT);
                let refused = state.force_conflict || (state.refuse_deletes && deletes);
                let code = match state.verdicts.get(&key) {
                    Some(c) => *c,
                    None if refused => wire::COMMIT_CONDITION_CONFLICT,
                    None => {
                        let ok = commit.predicates.iter().all(|c| {
                            let row = state.rows.get(&(c.namespace, c.key.to_vec()));
                            holds(c.tag, c.expected, row.map(Vec::as_slice))
                        });
                        if ok {
                            for m in &commit.mutations {
                                let at = (m.namespace, m.key.to_vec());
                                if m.tag == wire::MUTATION_PUT {
                                    state.rows.insert(at, m.value.to_vec());
                                } else {
                                    state.rows.remove(&at);
                                }
                            }
                            wire::COMMIT_APPLIED
                        } else {
                            wire::COMMIT_CONDITION_CONFLICT
                        }
                    }
                };
                state.verdicts.insert(key, code);
                Ok(code)
            })?;
            let mut reply = Reply::new();
            let done = wire::Committed {
                code,
                _r: 0,
                observed_at: OBSERVED_AT,
                authority: AUTHORITY,
            };
            reply.put_pod(wire::tag::COMMITTED, &done)?;
            Ok(reply)
        }

        async fn clock(&self, _h: &'static Host, _dataset: ChainBytes) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            let clock = wire::ClockRec {
                observed_at: OBSERVED_AT,
                authority: AUTHORITY,
            };
            reply.put_pod(wire::tag::CLOCK, &clock)?;
            Ok(reply)
        }

        fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
            let info = wire::InfoRec {
                dataset: DATASET,
                atomic_domain: [2; 16],
                clock_authority: AUTHORITY,
                physical_version: 1,
                durability: wire::DUR_EPHEMERAL,
            };
            out.put_pod(wire::tag::INFO, &info)?;
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Store, AdmitStore, name: "admit-fixture-store");

    fn image() -> busbar_host::Image {
        let linked = busbar_host::Linked {
            alias: "admit-fixture-store",
            plugin: &PLUGIN,
        };
        busbar_host::admit(linked, 0).expect("admit fixture store")
    }

    fn manifest(format: u32, tail: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 80];
        bytes[..8].copy_from_slice(b"BSCFMT1\0");
        for at in [8, 12, 16, 20] {
            bytes[at..at + 4].copy_from_slice(&format.to_le_bytes());
        }
        bytes[24..40].copy_from_slice(&DATASET);
        bytes[40..48].copy_from_slice(&1u64.to_le_bytes());
        bytes[48..64].copy_from_slice(&[5u8; 16]);
        bytes[64..72].copy_from_slice(&1u64.to_le_bytes());
        bytes[72..76].copy_from_slice(&tail.to_le_bytes());
        bytes
    }

    fn settled_for(id: &str, signing_file: Option<&std::path::Path>) -> busbar_config::Settled {
        let auth = match signing_file {
            Some(p) => format!(
                "auth:\n  chain: [keys]\n  signing_key: {{ file: \"{}\" }}\n",
                p.display()
            ),
            None => "auth:\n  chain: [anonymous]\n".to_owned(),
        };
        let yaml = format!(
            "config_version: 1\nstore:\n  module: admit-fixture-store\n  settings:\n    id: \"{id}\"\n{auth}"
        );
        busbar_config::load::read(&yaml).expect("parse test config")
    }

    #[test]
    fn store_migration_admission_tracks_signing_key_resolution() {
        let dir = std::env::temp_dir().join(format!("busbar-store-admit-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let key_path = dir.join("signing.key");
        std::fs::write(
            &key_path,
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .expect("write signing key");

        let img = image();

        // (a) Recoverable rows > 0 with signing_key resolved -> admitted.
        let s_keyed = Arc::new(Mutex::new(State {
            recover: Some(2),
            ..State::default()
        }));
        lock_of(&CASES).insert("admit-keyed".into(), Arc::clone(&s_keyed));
        let opened = crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("admit-keyed", Some(&key_path)),
            None,
        )
        .expect("recoverable migration must be admitted when auth.signing_key resolves");
        assert!(opened.is_some());
        assert_eq!(lock_of(&s_keyed).built, 1);

        // (b) Recoverable rows > 0 without signing_key -> refused before building.
        let s_nokey = Arc::new(Mutex::new(State {
            recover: Some(2),
            ..State::default()
        }));
        lock_of(&CASES).insert("admit-nokey".into(), Arc::clone(&s_nokey));
        let err = crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("admit-nokey", None),
            None,
        )
        .expect_err("recoverable migration without auth.signing_key must be refused");
        assert!(
            err.to_string().contains("auth.signing_key"),
            "refusal should guide operator to set auth.signing_key: {err}"
        );
        assert_eq!(lock_of(&s_nokey).built, 0);

        // (c) Zero recoverable rows without signing_key -> admitted (count == 0).
        let s_zero = Arc::new(Mutex::new(State {
            recover: Some(0),
            ..State::default()
        }));
        lock_of(&CASES).insert("admit-zero".into(), Arc::clone(&s_zero));
        let opened = crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("admit-zero", None),
            None,
        )
        .expect("zero recoverable rows must be admitted even without auth.signing_key");
        assert!(opened.is_some());
        assert_eq!(lock_of(&s_zero).built, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_format_admission_refuses_prerelease_newer_corrupt_and_1_5_5_import() {
        let img = image();

        // 1. Fresh empty store stamps format-1 manifest and reopens cleanly.
        let fresh = Arc::new(Mutex::new(State::default()));
        lock_of(&CASES).insert("fmt-fresh".into(), Arc::clone(&fresh));
        assert!(crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("fmt-fresh", None),
            None,
        )
        .expect("fresh store opens")
        .is_some());
        assert!(
            lock_of(&fresh)
                .rows
                .contains_key(&(FORMAT_NS, b"active".to_vec())),
            "fresh store must stamp format-1 manifest"
        );
        assert!(crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("fmt-fresh", None),
            None,
        )
        .expect("format-1 store reopens cleanly")
        .is_some());

        // 2. Pre-release manifest under RETIRED_FORMAT_NAMESPACE is refused with BUSBAR-9029.
        let prerelease = Arc::new(Mutex::new(State::default()));
        lock_of(&prerelease)
            .rows
            .insert((RETIRED_NS, b"active".to_vec()), manifest(1, 0));
        lock_of(&CASES).insert("fmt-prerelease".into(), Arc::clone(&prerelease));
        let err = crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("fmt-prerelease", None),
            None,
        )
        .expect_err("pre-release store must be refused");
        assert_eq!(err.code, 9029, "unexpected pre-release code: {err}");
        assert!(
            err.to_string().contains("pre-release"),
            "unexpected pre-release refusal: {err}"
        );
        assert!(
            !lock_of(&prerelease)
                .rows
                .contains_key(&(FORMAT_NS, b"active".to_vec())),
            "nothing may be written to a refused pre-release store"
        );

        // 3. Newer format (format 2) under FORMAT_NAMESPACE is refused with NEWER.
        let newer = Arc::new(Mutex::new(State::default()));
        lock_of(&newer)
            .rows
            .insert((FORMAT_NS, b"active".to_vec()), manifest(2, 0));
        lock_of(&CASES).insert("fmt-newer".into(), Arc::clone(&newer));
        let err = crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("fmt-newer", None),
            None,
        )
        .expect_err("newer format store must be refused");
        assert_eq!(err.code, 9007, "unexpected newer code: {err}");
        assert!(
            err.to_string().contains("NEWER"),
            "unexpected newer refusal: {err}"
        );

        // 4. Corrupt manifest (nonzero reserved byte) is refused with CORRUPT and left untouched.
        let mut bad_bytes = manifest(1, 0);
        bad_bytes[76] = 1;
        let corrupt = Arc::new(Mutex::new(State::default()));
        lock_of(&corrupt)
            .rows
            .insert((FORMAT_NS, b"active".to_vec()), bad_bytes.clone());
        lock_of(&CASES).insert("fmt-corrupt".into(), Arc::clone(&corrupt));
        let err = crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("fmt-corrupt", None),
            None,
        )
        .expect_err("corrupt manifest store must be refused");
        assert_eq!(err.code, 9007, "unexpected corrupt code: {err}");
        assert!(
            err.to_string().contains("CORRUPT"),
            "unexpected corrupt refusal: {err}"
        );
        assert_eq!(
            lock_of(&corrupt).rows.get(&(FORMAT_NS, b"active".to_vec())),
            Some(&bad_bytes),
            "corrupt manifest bytes must stay untouched"
        );

        // 5. Non-empty 1.5.5 IMPORT_NS dataset is refused loudly and left untouched.
        let import_state = Arc::new(Mutex::new(State::default()));
        lock_of(&import_state)
            .rows
            .insert((IMPORT_NS, vec![wire::R0_KEY, 1, 2, 3]), vec![4, 5, 6]);
        lock_of(&CASES).insert("fmt-import".into(), Arc::clone(&import_state));
        let err = crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("fmt-import", None),
            None,
        )
        .expect_err("non-empty 1.5.5 IMPORT_NS dataset must be refused loudly");
        assert_eq!(err.code, 9007, "unexpected 1.5.5 import code: {err}");
        assert!(
            err.to_string().contains("1.5.5") && err.to_string().contains("busbar-migrate --store"),
            "unexpected 1.5.5 import refusal: {err}"
        );
        assert!(
            lock_of(&import_state)
                .rows
                .contains_key(&(IMPORT_NS, vec![wire::R0_KEY, 1, 2, 3])),
            "IMPORT_NS rows must remain untouched on refusal"
        );
        assert!(
            !lock_of(&import_state)
                .rows
                .contains_key(&(FORMAT_NS, b"active".to_vec())),
            "format manifest must not be stamped over an unimported 1.5.5 dataset"
        );
    }

    #[test]
    fn host_put_sync_fails_when_commit_conflicts() {
        let img = image();
        let state = Arc::new(Mutex::new(State::default()));
        lock_of(&CASES).insert("put-conflict".into(), Arc::clone(&state));
        let store = crate::store::open_with(
            std::slice::from_ref(&img),
            &settled_for("put-conflict", None),
            None,
        )
        .expect("store opens")
        .expect("core store");
        lock_of(&state).force_conflict = true;
        let res = crate::store::host_put_sync(&store, "busbar.test", "s.v1", b"k", b"v");
        assert!(
            res.is_err(),
            "host_put_sync must return Err when commit returns Outcome::Conflict"
        );
    }

    #[test]
    fn a_retained_write_whose_eviction_is_refused_changes_nothing() {
        use busbar_plugin_sdk::plane::LK_RETAIN as KEEP;
        let img = image();
        let state = Arc::new(Mutex::new(State::default()));
        lock_of(&CASES).insert("retain-evict".into(), Arc::clone(&state));
        let settled = settled_for("retain-evict", None);
        let store = crate::store::open_with(std::slice::from_ref(&img), &settled, None)
            .expect("store opens")
            .expect("core store");
        let precs = Arc::new(crate::store::PluginRecords::new(store, None));
        let records = crate::records::Records::in_store(precs, "p", "i").retaining(Some(1));
        crate::journal::fixture::run(async {
            assert!(records.put(KEEP, 0, b"a", b"v", None).await);
            lock_of(&state).refuse_deletes = true;
            assert!(!records.put(KEEP, 0, b"b", b"v", None).await);
            assert_eq!(records.find(0, 1, b"a", None).await.len(), 1);
            assert!(records.find(0, 1, b"b", None).await.is_empty());
            lock_of(&state).refuse_deletes = false;
            assert!(records.put(KEEP, 0, b"c", b"v", None).await);
            assert!(records.find(0, 1, b"a", None).await.is_empty());
            assert!(records.find(0, 1, b"b", None).await.is_empty());
            assert_eq!(records.find(0, 1, b"c", None).await.len(), 1);
        });
    }

    struct BoundStore(AdmitStore);

    impl Open for BoundStore {
        async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            AdmitStore::open(h, config).await.map(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            AdmitStore::describe(d);
            d.secret_path("/password");
        }
    }

    impl Store for BoundStore {
        async fn read(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            self.0.read(h, req).await
        }
        async fn scan(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            self.0.scan(h, req).await
        }
        async fn commit(&self, h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
            self.0.commit(h, cand).await
        }
        async fn clock(&self, h: &'static Host, dataset: ChainBytes) -> Result<Reply, Fail> {
            self.0.clock(h, dataset).await
        }
        fn info(&self, h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
            self.0.info(h, out)
        }
    }

    mod bound_fx {
        use super::*;
        busbar_plugin_sdk::plugin!(Store, BoundStore, name: "bound-fixture-store");
    }

    struct FakeFileSecret;

    impl Open for FakeFileSecret {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
        }
    }

    impl busbar_plugin_sdk::Secret for FakeFileSecret {
        async fn resolve(&self, _h: &'static Host, _r: ChainBytes) -> Result<Reply, Fail> {
            Err(Fail::failed_because(failed::F_UNAVAILABLE, "unused"))
        }
    }

    mod file_sec_fx {
        use super::*;
        busbar_plugin_sdk::plugin!(Secret, FakeFileSecret, name: "file");
    }

    #[test]
    fn store_declaring_bindings_opens_without_unloaded_dropin_secret_when_no_module_ref() {
        let store_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "bound-fixture-store",
                plugin: &bound_fx::PLUGIN,
            },
            0,
        )
        .expect("admit bound store");
        let state = Arc::new(Mutex::new(State::default()));
        lock_of(&CASES).insert("dropin-secret-static".into(), state);
        let yaml = "config_version: 1\n\
            secrets:\n  file: { module: file }\n\
            store:\n  module: bound-fixture-store\n  settings:\n    id: \"dropin-secret-static\"\n\
            auth:\n  chain: [anonymous]\n";
        let settled = busbar_config::load::read(yaml).expect("settles");
        let images = [store_img];
        assert!(
            !crate::store::needs_secret_bootstrap(&images, &settled),
            "store with no Key::Module ref must not require pre-store secret bootstrap"
        );
        let opening = busbar_host::needs::Opening::network_only(Arc::new(settled.outbound.clone()));
        let opened = crate::store::open_with(&images, &settled, Some(&opening))
            .expect("store must open before drop-in secret plugins load");
        assert!(opened.is_some());
    }

    #[test]
    fn store_referencing_module_secret_requests_bootstrap_until_secret_admitted() {
        let store_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "bound-fixture-store",
                plugin: &bound_fx::PLUGIN,
            },
            0,
        )
        .expect("admit bound store");
        let secret_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "file",
                plugin: &file_sec_fx::PLUGIN,
            },
            1,
        )
        .expect("admit secret");
        let yaml = "config_version: 1\n\
            secrets:\n  file: { module: file }\n\
            store:\n  module: bound-fixture-store\n  settings:\n    id: \"mod-ref\"\n    password:\n      module: file\n      settings:\n        path: \"/tmp/pw\"\n\
            auth:\n  chain: [anonymous]\n";
        let settled = busbar_config::load::read(yaml).expect("settles");
        assert!(
            crate::store::needs_secret_bootstrap(std::slice::from_ref(&store_img), &settled),
            "store referencing unadmitted secret module must request secret bootstrap"
        );
        assert!(
            !crate::store::needs_secret_bootstrap(&[store_img, secret_img], &settled),
            "bootstrap is not needed once the referenced secret module is admitted"
        );
    }

    #[test]
    fn a_static_binding_that_cannot_be_read_is_named() {
        let store_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "bound-fixture-store",
                plugin: &bound_fx::PLUGIN,
            },
            0,
        )
        .expect("admit bound store");
        let images = [store_img];
        for (id, password, named) in [
            (
                "static-unset-env",
                "{ env: BUSBAR_STORE_TEST_UNSET }",
                "BUSBAR_STORE_TEST_UNSET",
            ),
            (
                "static-unread-file",
                "{ file: /nonexistent/pw }",
                "/nonexistent/pw",
            ),
        ] {
            let state = Arc::new(Mutex::new(State::default()));
            lock_of(&CASES).insert(id.into(), state);
            let yaml = format!(
                "config_version: 1\n\
                store:\n  module: bound-fixture-store\n  settings:\n    id: \"{id}\"\n    password: {password}\n\
                auth:\n  chain: [anonymous]\n"
            );
            let settled = busbar_config::load::read(&yaml).expect("settles");
            let refused = crate::store::open_with(&images, &settled, None)
                .expect_err("an unreadable binding refuses")
                .to_string();
            assert!(refused.contains(named), "{refused}");
            assert!(!refused.contains("did not declare"), "{refused}");
        }
    }

    #[test]
    fn an_unused_secrets_entry_not_yet_admitted_still_asks_for_the_bootstrap() {
        let store_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "bound-fixture-store",
                plugin: &bound_fx::PLUGIN,
            },
            0,
        )
        .expect("admit bound store");
        let secret_img = busbar_host::admit(
            busbar_host::Linked {
                alias: "file",
                plugin: &file_sec_fx::PLUGIN,
            },
            1,
        )
        .expect("admit secret");
        let yaml = "config_version: 1\n\
            secrets:\n  file: { module: file }\n  vault: { module: vault }\n\
            store:\n  module: bound-fixture-store\n  settings:\n    id: \"unused-ref\"\n    password:\n      module: file\n      settings:\n        path: \"/tmp/pw\"\n\
            auth:\n  chain: [anonymous]\n";
        let settled = busbar_config::load::read(yaml).expect("settles");
        assert!(
            crate::store::needs_secret_bootstrap(&[store_img, secret_img], &settled),
            "the custody opens every `secrets:` entry's module"
        );
    }
}

#[test]
fn fix1_more_than_64_commits_are_in_flight_at_once() {
    let (store, _held) = crate::journal::fixture::store("fix1-store-slots");
    let held: Vec<_> = (0..64)
        .map(|_| store.commit_attempt(&[]).expect("a slot"))
        .collect();
    let next = store.commit_attempt(&[]);
    assert!(next.is_ok(), "{next:?} beside {}", held.len());
}

#[test]
fn fix1_uncertain_claims_leave_slots_to_ordinary_commits() {
    use super::{Op, Outcome, Scope, StoreError};
    let (store, held) = crate::journal::fixture::store("fix1-store-uncertain");
    let scope = Scope::host_private("fix1").expect("scope");
    let exp = 1_800_000_100;
    crate::journal::fixture::run(async {
        crate::audit::lock(&held).lose = u32::MAX;
        for i in 0..64 {
            let token = format!("t{i}");
            let lost = store.redeem("owner", "kind", &token, exp, &[]).await;
            assert!(matches!(lost, Err(StoreError::Unavailable(_))), "{lost:?}");
        }
        crate::audit::lock(&held).lose = 0;
        let put = Op::Put {
            scope: &scope,
            schema: "s",
            key: b"k",
            value: b"v",
        };
        assert_eq!(store.commit(&[put]).await, Ok(Outcome::Applied));
        let first = store.redeem("owner", "kind", "t0", exp, &[]).await;
        assert_eq!(first, Ok(Claim::Claimed), "its kept attempt still resolves");
    });
}

#[test]
fn fix1_a_configured_store_that_is_not_admitted_refuses_the_open() {
    let read = |store: &str| {
        let auth = "auth:\n  chain: [anonymous]\n";
        let yaml = format!("config_version: 1\n{store}{auth}");
        busbar_config::load::read(&yaml).expect("parse test config")
    };
    let named = read("store:\n  module: ghost\n  settings:\n    id: \"x\"\n");
    let refused = super::open_with(&[], &named, None).expect_err("a named store is required");
    assert!(refused.to_string().contains("ghost"), "{refused}");
    let unnamed = super::open_with(&[], &read(""), None).expect("no store is asked for");
    assert!(unnamed.is_none());
}

#[test]
fn fix1_a_sweep_deletes_expired_claims_and_never_a_renewed_one() {
    use super::{host_claim_replay, host_get, host_put_sync};
    let (store, _held) = crate::journal::fixture::store("fix1-store-sweep");
    let (gone, renewed) = ([1; 32], [2; 32]);
    for (digest, until) in [(gone, 10u64), (renewed, 99)] {
        let until = until.to_be_bytes();
        host_put_sync(&store, "busbar.replay", "replay.v1", &digest, &until).expect("seeds");
    }
    crate::journal::fixture::run(async {
        let sweeps = [vec![(gone, 10), (renewed, 11)], vec![(gone, 10)]];
        for (digest, expired) in [[3; 32], [4; 32]].into_iter().zip(sweeps) {
            let won = host_claim_replay(&store, digest, 50, 60, expired).await;
            assert_eq!(won, Ok(true), "a sweep never decides the claim");
        }
        let kept = host_get(&store, "busbar.replay", "replay.v1", &gone).await;
        assert_eq!(kept, Ok(None), "the expired one is swept");
        let kept = host_get(&store, "busbar.replay", "replay.v1", &renewed).await;
        assert_eq!(kept, Ok(Some(99u64.to_be_bytes().to_vec())));
    });
}

fn park(store: &super::CoreStore, id: u32) -> Result<bool, super::StoreError> {
    let mut logical = [0; 32];
    logical[..4].copy_from_slice(&id.to_be_bytes());
    let time = busbar_host::store::TimeGuard {
        not_before: None,
        before: Some(2_000_000_000),
    };
    let value = busbar_plugin_sdk::secure::SecureVec::from(&b"v"[..]);
    let write = ([9; 16], logical.to_vec(), Some(value));
    store.park(logical, time, Vec::new(), vec![write])
}

#[test]
fn a_parked_claim_is_in_flight_for_everyone_but_its_parker() {
    let (store, _held) = crate::journal::fixture::store("park-in-flight");
    assert_eq!(park(&store, 0), Ok(true));
    assert_eq!(park(&store, 0), Ok(false), "one attempt per claim");
    crate::journal::fixture::run(async {
        let other = store.resume([0; 32], &[], &[], false).await;
        assert!(
            matches!(&other, Err(super::StoreError::Unavailable(why)) if why.contains("in flight"))
        );
        let mine = store.resume([0; 32], &[], &[], true).await;
        assert!(matches!(mine, Ok(Some((Verdict::Applied, _)))));
    });
}

#[test]
fn parked_claims_never_take_every_slot() {
    let (store, _held) = crate::journal::fixture::store("park-cap");
    let cap = u32::try_from(super::PARKED_MAX).expect("fits");
    for id in 0..cap {
        assert_eq!(park(&store, id), Ok(true));
    }
    assert_eq!(park(&store, cap), Err(super::StoreError::Busy));
    assert!(store.commit_attempt(&[]).is_ok());
}

#[test]
fn an_aged_parked_claim_is_kept_while_slots_are_free() {
    let (store, _held) = crate::journal::fixture::store("park-aged");
    let past = std::time::Duration::from_secs(121);
    let Some(aged) = std::time::Instant::now().checked_sub(past) else {
        return;
    };
    assert_eq!(park(&store, 0), Ok(true));
    for kept in crate::lock_of(&store.parked).values_mut() {
        (kept.sending, kept.parked_at) = (false, aged);
    }
    assert!(store.commit_attempt(&[]).is_ok());
    assert_eq!(crate::lock_of(&store.parked).len(), 1);
    store.reclaim_parked();
    assert_eq!(crate::lock_of(&store.parked).len(), 0);
}

#[test]
fn persisted_hold_tombstones_hydrate_across_restart() {
    use super::{Op, Outcome, Scope};
    let (store, _held) = crate::journal::fixture::store("holds-hydrate");
    let scope = Scope::host_private("busbar.holds.v1").expect("holds scope");
    let key = b"scim\0user-42";
    crate::journal::fixture::run(async {
        let outcome = store
            .commit(&[Op::Put {
                scope: &scope,
                schema: "busbar.holds.v1",
                key,
                value: b"1",
            }])
            .await
            .expect("commit hold");
        assert_eq!(outcome, Outcome::Applied);
    });
    let hydrated = crate::directory::hydrate_holds(&store).expect("hydrate holds");
    let set = crate::directory::HoldSet::default();
    set.replace(hydrated);
    assert!(set.holds("scim", "user-42"));
    assert!(!set.holds("scim", "user-99"));
}

#[test]
fn resumed_claim_with_different_effect_returns_already_claimed() {
    use super::{host_get, Op, Scope, StoreError};
    let (store, held) = crate::journal::fixture::store("resumed-claim-diff-effect");
    let scope = Scope::host_private("claim-test").expect("scope");
    let exp = 1_800_000_100;
    crate::audit::lock(&held).lose = 3;
    let a = crate::journal::fixture::run(store.redeem(
        "owner",
        "kind",
        "tok-1",
        exp,
        &[Op::Put {
            scope: &scope,
            schema: "s",
            key: b"kA",
            value: b"vA",
        }],
    ));
    assert!(
        matches!(a, Err(StoreError::Unavailable(_))),
        "caller A must end uncertain with parked attempt: {a:?}"
    );
    let b = crate::journal::fixture::run(store.redeem(
        "owner",
        "kind",
        "tok-1",
        exp,
        &[Op::Put {
            scope: &scope,
            schema: "s",
            key: b"kB",
            value: b"vB",
        }],
    ))
    .expect("caller B resolves");
    assert!(
        matches!(b, Claim::AlreadyClaimed),
        "resumed claim belonging to caller A's effect must not acknowledge caller B: {b:?}"
    );
    assert_eq!(
        crate::journal::fixture::run(host_get(&store, "claim-test", "s", b"kB")).expect("get kB"),
        None,
        "caller B's effect must not be written"
    );
}

#[test]
fn restore_raw_ns_ops_guards_unchanged_rows_and_restores_cleanly() {
    use super::Outcome;
    let (store, _held) = crate::journal::fixture::store("restore-raw-ns-guards");
    let ns_a = *b"busbar.testnsA\0\0";
    let ns_b = *b"busbar.testnsB\0\0";
    crate::journal::fixture::run(async {
        assert_eq!(
            store
                .commit_raw(
                    &[],
                    &[
                        (ns_a, b"same".to_vec(), Some(b"v1".as_slice())),
                        (ns_b, b"mut".to_vec(), Some(b"orig".as_slice())),
                    ],
                )
                .await
                .expect("seed"),
            Outcome::Applied
        );
        let snap = store.snapshot_raw_ns(&[ns_a, ns_b]).await.expect("snap");
        // Mutate ns_b and insert an extra key into ns_a.
        assert_eq!(
            store
                .commit_raw(
                    &[],
                    &[
                        (ns_b, b"mut".to_vec(), Some(b"dirty".as_slice())),
                        (ns_a, b"extra".to_vec(), Some(b"temp".as_slice())),
                    ],
                )
                .await
                .expect("mutate"),
            Outcome::Applied
        );
        // Restore must revert ns_b and remove ns_a/extra cleanly.
        assert_eq!(
            store.restore_raw_ns_ops(&snap, &[]).await.expect("restore"),
            Outcome::Applied
        );
        let after = store.snapshot_raw_ns(&[ns_a, ns_b]).await.expect("after");
        assert_eq!(after, snap);
    });
}

#[test]
fn restore_raw_ns_ops_conflicts_with_a_row_written_after_its_own_snapshot() {
    use super::Outcome;
    let (store, held) = crate::journal::fixture::store("restore-raw-ns-race");
    let ns = *b"busbar.testnsC\0\0";
    let put = |key: &str, value: &'static [u8]| (ns, key.as_bytes().to_vec(), Some(value));
    let snap = crate::journal::fixture::run(async {
        let seed = [put("same", b"v1"), put("mut", b"orig")];
        store.commit_raw(&[], &seed).await.expect("seed");
        let snap = store.snapshot_raw_ns(&[ns]).await.expect("snap");
        let dirty = [put("mut", b"dirty")];
        store.commit_raw(&[], &dirty).await.expect("mutate");
        snap
    });
    let (arrived, go) = crate::audit::lock(&held).hold();
    let restoring = std::thread::spawn(move || {
        crate::journal::fixture::run(store.restore_raw_ns_ops(&snap, &[]))
    });
    arrived.recv().expect("the restore reached the store");
    let same = (ns, b"same".to_vec());
    let theirs = b"theirs".to_vec();
    crate::audit::lock(&held).rows.insert(same.clone(), theirs);
    go.send(()).expect("the restore is let go");
    let said = restoring.join().expect("ran").expect("answered");
    assert_eq!(said, Outcome::Conflict, "an unchanged row is guarded too");
    let kept = crate::audit::lock(&held).rows.get(&same).cloned();
    assert_eq!(kept.as_deref(), Some(b"theirs".as_slice()));
}

#[test]
fn a_sealed_claim_without_an_at_rest_key_is_denied_over_a_taken_key() {
    use super::{PluginRecords, RecordsDenied};
    let (store, _held) = crate::journal::fixture::store("claim-sealed-no-key");
    let records = PluginRecords::new(store, None);
    let who = ("p", "i");
    crate::journal::fixture::run(async {
        let kept = Some((&b"v"[..], 0, false));
        let wrote = records.write(who, None, b"k", kept).await;
        assert_eq!(wrote, Ok(()));
        let sealed = records.claim(who, b"k", b"w", 60, true).await;
        assert_eq!(sealed, Err(RecordsDenied::Denied));
        let plain = records.claim(who, b"k", b"w", 60, false).await;
        assert_eq!(plain, Ok(false));
    });
}

#[test]
fn a_listed_prefix_sheds_its_lapsed_rows_and_reaches_the_live_one() {
    use super::PluginRecords;
    let (store, held) = crate::journal::fixture::store("list-drops-lapsed");
    let records = PluginRecords::new(store, None);
    let who = ("p", "i");
    crate::journal::fixture::run(async {
        for n in 0..70 {
            let key = format!("k/{n:03}");
            let lapsing = Some((&b"v"[..], 1, false));
            let wrote = records.write(who, None, key.as_bytes(), lapsing).await;
            assert_eq!(wrote, Ok(()));
        }
        {
            let mut kept = crate::audit::lock(&held);
            for row in kept.rows.values_mut() {
                row[1..9].copy_from_slice(&1u64.to_be_bytes());
            }
            kept.page_cap = Some(1);
        }
        let live = Some((&b"v"[..], 0, false));
        let wrote = records.write(who, None, b"k/zzz", live).await;
        assert_eq!(wrote, Ok(()));
        // The first walk may stop at its page limit, having shed what it passed.
        let _ = records.list(who, None, b"k/", 10).await;
        let hits = records.list(who, None, b"k/", 10).await;
        let hits = hits.expect("the lapsed rows no longer stand in the way");
        let keys: Vec<&[u8]> = hits.iter().map(|(key, _)| key.as_slice()).collect();
        assert_eq!(keys, [b"k/zzz".as_slice()]);
        assert_eq!(crate::audit::lock(&held).rows.len(), 1);
    });
}

#[test]
fn large_lapsed_rows_are_shed_as_one_commit_holds_them() {
    use super::PluginRecords;
    let (store, held) = crate::journal::fixture::store("list-drops-large-lapsed");
    let records = PluginRecords::new(store, None);
    let who = ("p", "i");
    let value = vec![0; 64 * 1024];
    let lapsing = Some((&value[..], 1, false));
    crate::journal::fixture::run(async {
        for n in 0..16 {
            let wrote = records.write(who, None, &[b'k', n], lapsing).await;
            assert_eq!(wrote, Ok(()));
        }
        for row in crate::audit::lock(&held).rows.values_mut() {
            row[1..9].copy_from_slice(&1u64.to_be_bytes());
        }
        let hits = records.list(who, None, b"k", 10).await.expect("lists");
        assert!(hits.is_empty(), "every row lapsed");
        let left = crate::audit::lock(&held).rows.len();
        assert!(left < 16, "{left} of 16 lapsed rows are left");
    });
}

#[test]
fn a_claim_sweep_the_store_refuses_says_so() {
    let (store, held) = crate::journal::fixture::store("claim-sweep-refused");
    let (owner, kind) = ("owner", "kind");
    let exp = 1_800_000_100;
    crate::journal::fixture::run(async {
        let redeemed = store.redeem(owner, kind, "t", exp, &[]).await;
        assert!(redeemed.is_ok(), "{redeemed:?}");
        {
            let mut kept = crate::audit::lock(&held);
            for row in kept.rows.values_mut() {
                *row = super::claim_value(1);
            }
            kept.on_commit = Some(Box::new(|_: &[Vec<u8>]| {
                let why = "down";
                let code = busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
                let down = busbar_plugin_sdk::fail::Fail::failed_because(code, why);
                Some(Err(down))
            }));
        }
        let swept = store.sweep_claims(owner, kind).await;
        assert!(swept.is_err(), "{swept:?}");
        crate::audit::lock(&held).on_commit = None;
        assert_eq!(store.sweep_claims(owner, kind).await, Ok(1));
    });
}

/// Lapsed claims are shed many to a commit: a round trip each would fall behind the claims a busy node leaves.
#[test]
fn a_claim_sweep_sheds_a_page_in_a_few_commits() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (store, held) = crate::journal::fixture::store("claim-sweep-batched");
    let (owner, kind) = ("owner", "kind");
    let exp = 1_800_000_100;
    let commits = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = std::sync::Arc::clone(&commits);
    crate::journal::fixture::run(async {
        for n in 0..100 {
            let token = format!("t{n}");
            let redeemed = store.redeem(owner, kind, &token, exp, &[]).await;
            assert!(redeemed.is_ok(), "{redeemed:?}");
        }
        {
            let mut kept = crate::audit::lock(&held);
            for row in kept.rows.values_mut() {
                *row = super::claim_value(1);
            }
            kept.on_commit = Some(Box::new(move |_: &[Vec<u8>]| {
                seen.fetch_add(1, Ordering::SeqCst);
                None
            }));
        }
        assert_eq!(store.sweep_claims(owner, kind).await, Ok(100));
    });
    assert!(crate::audit::lock(&held).rows.is_empty());
    assert_eq!(commits.load(Ordering::SeqCst), 2, "64 rows, then 36");
}

#[test]
fn the_replay_sweep_deletes_long_lapsed_claims_only() {
    use super::{host_get, host_put_sync, sweep_replays};
    let (store, held) = crate::journal::fixture::store("replay-sweep");
    // The fixture's clock reads 1_800_000_000; a claim is kept five minutes past its expiry.
    let seeds: [([u8; 32], u64); 3] = [
        ([1; 32], 10),
        ([2; 32], 1_799_999_990),
        ([3; 32], 1_800_000_060),
    ];
    for (digest, until) in seeds {
        let until = until.to_be_bytes();
        host_put_sync(&store, "busbar.replay", "replay.v1", &digest, &until).expect("seeds");
    }
    crate::audit::lock(&held).page_cap = Some(1);
    crate::journal::fixture::run(async {
        assert_eq!(sweep_replays(&store).await, Ok(()));
        for (digest, until) in seeds {
            let kept = host_get(&store, "busbar.replay", "replay.v1", &digest).await;
            let want = (until > 10).then(|| until.to_be_bytes().to_vec());
            assert_eq!(kept, Ok(want), "claim lapsing at {until}");
        }
        assert_eq!(sweep_replays(&store).await, Ok(()));
    });
}

#[test]
fn a_record_rewritten_plainly_leaves_no_place_in_the_write_order() {
    use busbar_plugin_sdk::fail::{refused, Fail};
    use busbar_plugin_sdk::plane::LK_RETAIN as KEEP;

    let (store, held) = crate::journal::fixture::store("records-marker-goes-along");
    let precs = std::sync::Arc::new(super::PluginRecords::new(store, None));
    let open = || crate::records::Records::in_store(precs.clone(), "p", "i").retaining(Some(2));
    crate::journal::fixture::run(async {
        let records = open();
        assert!(records.put(KEEP, 0, b"r", b"v", None).await);
        let mut commits = 0;
        crate::audit::lock(&held).on_commit = Some(Box::new(move |_| {
            commits += 1;
            (commits == 2).then(|| Err(Fail::refused_because(refused::R_DENIED, "read-only")))
        }));
        records.put(0, 0, b"r", b"plain", None).await;
        crate::audit::lock(&held).on_commit = None;
        // A restart reads the write order from the store again.
        let records = open();
        for key in [b"x", b"y", b"z"] {
            assert!(records.put(KEEP, 0, key, b"v", None).await);
        }
        assert_eq!(records.find(0, 1, b"r", None).await.len(), 1);
        assert!(records.find(0, 1, b"x", None).await.is_empty());
    });
}

/// One plane COMMIT writing (`Some`) or deleting `key`.
fn one_commit(key: &[u8], value: Option<&[u8]>) -> busbar_plugin_sdk::records::Reply {
    use busbar_plugin_sdk::records::{tag, RecDelRec, RecPutRec, Reply, Writer as _};

    let mut raw = Reply::new();
    let wrote = match value {
        Some(value) => {
            let head = RecPutRec {
                flags: 0,
                key_len: u32::try_from(key.len()).expect("a short key"),
                ttl_s: 0,
            };
            raw.put_pod_tail(tag::REC_PUT, &head, &[key, value].concat())
        }
        None => raw.put_pod_tail(tag::REC_DEL, &RecDelRec { flags: 0, _r: 0 }, key),
    };
    wrote.expect("fits");
    raw
}

#[test]
fn a_commit_in_memory_takes_its_records_out_of_the_write_order() {
    use busbar_plugin_sdk::plane::LK_RETAIN as KEEP;
    use busbar_plugin_sdk::records::commit::APPLIED;

    crate::journal::fixture::run(async {
        let plain = crate::records::Records::default().retaining(Some(2));
        assert!(plain.put(KEEP, 0, b"r", b"v", None).await);
        let raw = one_commit(b"r", Some(b"plain"));
        assert_eq!(plain.commit(raw.as_bytes(), None).await, (APPLIED, 0, 0));
        for key in [b"x", b"y"] {
            assert!(plain.put(KEEP, 0, key, b"v", None).await);
        }
        assert_eq!(plain.find(0, 1, b"r", None).await.len(), 1);

        let deleted = crate::records::Records::default().retaining(Some(2));
        for key in [b"a", b"b"] {
            assert!(deleted.put(KEEP, 0, key, b"v", None).await);
        }
        let raw = one_commit(b"b", None);
        assert_eq!(deleted.commit(raw.as_bytes(), None).await, (APPLIED, 0, 0));
        assert!(deleted.put(KEEP, 0, b"c", b"v", None).await);
        assert_eq!(deleted.find(0, 1, b"a", None).await.len(), 1);
    });
}
