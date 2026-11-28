// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-MIGRATE (ABI-MIN3-INTERFACE §14): Read through `open` and `Open::settled` (round 31, WBS rule 12): every
//! "migrate" below is the plugin's `open`.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).
//!
//! W1-A4's arm: the macro side. A kind declared with `kind!` has no `migrate` slot, so a plugin's migration is
//! its `open`: an older bag opens, and the `open` shim answers INSTANCE then what `Open::settled` wrote (CONFIG,
//! CORE_CFG); a current bag answers INSTANCE alone; newer data refuses R_VERSION NEWER with no instance; and
//! `check` (DRY_RUN) accepts every shape `open` accepts.
use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::host::{Host, HostFns};
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::__rt::host::{OpenAnswer, OutLease};
use busbar_plugin_sdk::plugin::__rt::image::Admitted;
use busbar_plugin_sdk::plugin::__rt::kind as marker;
use busbar_plugin_sdk::plugin::{Endpoints, Open, OPEN_DRY_RUN};
use busbar_plugin_sdk::records::{core_cfg, settled, tag, CoreCfgRec, FailRec, Full, Out, Records};
use busbar_plugin_sdk::types::Status;

mod teardown_fixture {
    use super::*;
    use busbar_plugin_sdk::store::HostExt;
    use std::cell::Cell;

    std::thread_local! {
        pub static DENIED: Cell<usize> = const { Cell::new(0) };
    }
    pub struct Witness(pub &'static Host);
    impl Drop for Witness {
        fn drop(&mut self) {
            if self.0.migrate_admit(0).is_err() && self.0.migrate_admit(11).is_err() {
                DENIED.set(DENIED.get() + 1);
            }
        }
    }
    impl Open for Witness {
        async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let witness = Self(h);
            if config.with(|bytes| bytes == b"park") {
                drop(
                    busbar_plugin_sdk::need::need::secret(busbar_plugin_sdk::need::SecretHandle(1))
                        .await?,
                );
            }
            Ok(witness)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }
    impl busbar_plugin_sdk::Transport for Witness {
        type Session = Witness;
        fn begin(
            &self,
            _h: &Host,
            _conn: &busbar_plugin_sdk::transport::ConnInfo<'_>,
            _out: &mut Out<'_>,
        ) -> Result<Witness, Fail> {
            Ok(Witness(self.0))
        }
    }
    busbar_plugin_sdk::plugin!(Transport, Witness, name: "migration-teardown");
}

/// Called inside an admitted Store's initial step, so each nested raw drop must mask authority.
pub(crate) fn probe_teardown(host: &'static Host) {
    use busbar_plugin_sdk::host_side::caller::InstanceLimits;
    use busbar_plugin_sdk::host_side::driver::{Image, Instance, InstanceParts, SlotCell};
    use busbar_plugin_sdk::host_side::scrub::Scrub;
    use busbar_plugin_sdk::store::HostExt;
    use std::sync::Arc;
    let admitted = Admitted::linked(&teardown_fixture::PLUGIN).expect("fixture admission");
    let lease = || OutLease::new(vec![0; 4096], 4096).expect("free ACTIVE slot");
    teardown_fixture::DENIED.set(0);
    for explicit in [false, true] {
        let OpenAnswer::Chain(chain) =
            admitted.open::<marker::Transport>(host, b"park".to_vec(), 0, &mut lease())
        else {
            panic!("parked fixture chain");
        };
        if explicit {
            assert_eq!(chain.cancel(), Status::OK);
        } else {
            drop(chain);
        }
        assert!(host.migrate_admit(11).is_ok(), "outer authority restored");
    }
    let open = || {
        let OpenAnswer::Done(Status::OK, Some(instance)) =
            admitted.open::<marker::Transport>(host, Vec::new(), 0, &mut lease())
        else {
            panic!("fixture instance");
        };
        instance
    };
    let raw = Arc::new(open());
    let conn = crate::c_opener_refuse::fixture::conn(0);
    let (status, session) = busbar_plugin_sdk::transport::pack::begin(0, &conn, |call| {
        raw.open_session(
            busbar_plugin_sdk::transport::slot::begin,
            call,
            &mut lease(),
        )
    });
    assert_eq!(status, Status::OK);
    drop(session.expect("session token"));
    drop(raw);
    let hosted = Instance::new(
        InstanceParts {
            image: Arc::new(Image::Linked),
            identity: Arc::from("migration-teardown"),
            name: Arc::from("nested"),
            id: 1,
            slot: 0x00FF_FF01,
            cell: Arc::new(SlotCell::new(1, &[0; 64])),
            epoch: 1,
            limits: InstanceLimits::default(),
            max_out: 4096,
            methods: 0,
            facts: 0,
            scrub: Arc::new(Scrub::new()),
            tether: Box::new(()),
        },
        open(),
    );
    let mut full = Vec::new();
    while let Some(out) = OutLease::new(vec![0; 4096], 4096) {
        full.push(out);
    }
    drop(hosted); // SDK close's output-capacity fallback must still deny admission.
    drop(full);
    assert_eq!(teardown_fixture::DENIED.get(), 5);
    assert!(
        host.migrate_admit(11).is_ok(),
        "outer authority restored after close"
    );
}

#[cfg(feature = "test-seal")]
#[test]
fn native_teardown_cannot_inherit_an_enclosing_store_admission() {
    use busbar_plugin_sdk::host_side::entry::StoreMigrationAdmission;
    use std::sync::Arc;
    let h = crate::min3_store::booted(
        crate::min3_store::inline::PLUGIN.plugin(),
        busbar_plugin_test::FakeNeeds::new(),
    );
    let mut spec = h.spec("teardown", br#"{"recovery":11,"teardown_probe":true}"#);
    let admission = Arc::new(StoreMigrationAdmission::new(true));
    spec.store_migration = Some(Arc::clone(&admission));
    drop(
        h.open_spec(&spec)
            .expect("outer Store open survives nested teardown"),
    );
    assert_eq!(admission.first_refused(), None);
}

#[cfg(feature = "test-seal")]
#[test]
fn store_recovery_gate_is_scoped_to_initial_and_resumed_open() {
    use busbar_plugin_sdk::host_side::entry::StoreMigrationAdmission;
    use std::sync::Arc;
    let mut needs = busbar_plugin_test::FakeNeeds::new();
    needs.secret("/secret", b"synthetic");
    let h = crate::min3_store::booted(crate::min3_store::inline::PLUGIN.plugin(), needs);
    let bag = br#"{"id":"gate-resume","recovery":7,"secret":{"module":"file","path":"synthetic"}}"#;
    let mut spec = h.spec("store", bag);
    let admission = Arc::new(StoreMigrationAdmission::new(true));
    spec.store_migration = Some(Arc::clone(&admission));
    drop(
        h.open_spec(&spec)
            .expect("initial and resumed Store gate admit"),
    );
    assert_eq!(admission.first_refused(), None);
    // The check that asks the gate itself (every open runs the config-only CHECK first, 694764d34e).
    let checked = br#"{"id":"gate-resume","recovery":7,"check_recovery":true,"secret":{"module":"file","path":"synthetic"}}"#;
    let mut check = h.spec("store", checked);
    check.store_migration = Some(Arc::clone(&admission));
    assert!(
        h.check_spec(&check).is_err(),
        "DRY_RUN has no recovery authority"
    );
    drop(check);
    assert_eq!(
        admission.first_refused(),
        None,
        "denied check cannot poison the open"
    );
    let weak = Arc::downgrade(&admission);
    drop(spec);
    drop(admission);
    assert!(
        weak.upgrade().is_none(),
        "Applied/reopen must retain no admission Arc"
    );
}

#[cfg(feature = "test-seal")]
#[test]
fn ignored_store_refusal_is_vetoed_before_settlement_and_applied_state() {
    use busbar_plugin_loader::instance::OpenError;
    use busbar_plugin_sdk::host_side::entry::StoreMigrationAdmission;
    use busbar_plugin_sdk::types::KindCode;
    use std::sync::Arc;
    let h = crate::min3_store::booted(
        crate::min3_store::inline::PLUGIN.plugin(),
        busbar_plugin_test::FakeNeeds::new(),
    );
    let bag = br#"{"id":"ignored-gate","recovery":18446744073709551615,"ignore_recovery":true,"settle":true}"#;
    let mut spec = h.spec("ignored", bag);
    let admission = Arc::new(StoreMigrationAdmission::new(false));
    spec.store_migration = Some(Arc::clone(&admission));
    assert!(
        matches!(h.open_spec(&spec), Err(OpenError::Config { code, .. }) if code == refused::R_CONFIG)
    );
    assert_eq!(admission.first_refused(), Some(u64::MAX));
    assert!(h.settled("ignored").is_none());
    let seen = crate::min3_store::counts("ignored-gate");
    assert_eq!(seen.closes, 1);
    assert_eq!(seen.info, 0, "no Store adapter may be constructed");
    assert_eq!(seen.commits, 0);
    assert!(
        matches!(
            h.block_on(
                h.registry()
                    .reconfigure(KindCode::Store, "ignored", b"{}", 1)
            ),
            Err(OpenError::Unknown(_))
        ),
        "no Applied entry from refused open"
    );
}

#[cfg(feature = "test-seal")]
#[test]
fn explicit_unavailable_key_allows_zero_but_missing_authority_does_not() {
    use busbar_plugin_sdk::host_side::entry::StoreMigrationAdmission;
    use std::sync::Arc;
    let h = crate::min3_store::booted(
        crate::min3_store::inline::PLUGIN.plugin(),
        busbar_plugin_test::FakeNeeds::new(),
    );
    let mut spec = h.spec("zero", br#"{"recovery":0}"#);
    assert!(h.open_spec(&spec).is_err());
    spec.store_migration = Some(Arc::new(StoreMigrationAdmission::new(false)));
    drop(
        h.open_spec(&spec)
            .expect("explicit Store admission permits zero"),
    );
}

#[cfg(feature = "test-seal")]
#[test]
fn refused_replacement_preserves_prior_applied_and_terminal_failure_is_vetoed() {
    use busbar_plugin_loader::instance::OpenError;
    use busbar_plugin_sdk::host_side::entry::StoreMigrationAdmission;
    use busbar_plugin_sdk::types::KindCode;
    use std::sync::Arc;
    let h = crate::min3_store::booted(
        crate::min3_store::inline::PLUGIN.plugin(),
        busbar_plugin_test::FakeNeeds::new(),
    );
    let accepted = h
        .open_spec(&h.spec("retained", br#"{"id":"prior-applied"}"#))
        .expect("initial open");
    for terminal in [false, true] {
        let bag = format!(
            r#"{{"recovery":13,"ignore_recovery":true,"settle":true,"recovery_fail":{terminal}}}"#
        );
        let mut spec = h.spec("retained", bag.as_bytes());
        let admission = Arc::new(StoreMigrationAdmission::new(false));
        spec.store_migration = Some(Arc::clone(&admission));
        assert!(
            matches!(h.open_spec(&spec), Err(OpenError::Config { code, .. }) if code == refused::R_CONFIG)
        );
        assert_eq!(admission.first_refused(), Some(13));
        assert!(h.settled("retained").is_none());
        drop(
            h.block_on(
                h.registry()
                    .reconfigure(KindCode::Store, "retained", b"{}", 1),
            )
            .expect("prior Applied config remains reopenable without recovery authority"),
        );
    }
    drop(accepted);
}

mod suite_fixture {
    use super::*;
    use busbar_contract::json::{self, JsonValueTrait, Value};
    use busbar_plugin_sdk::need::need::{self, Record};
    use busbar_plugin_sdk::plugin::Describe;

    pub struct Fixture {
        config: Vec<u8>,
        mode: String,
        phase: u64,
    }
    impl Open for Fixture {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let config = config.to_vec();
            let value: Value =
                json::parse_typed(&config).map_err(|_| Fail::refused(refused::R_CONFIG))?;
            let mode = value.get("mode").and_then(Value::as_str).unwrap_or("echo");
            let phase = value.get("phase").and_then(Value::as_u64).unwrap_or(0);
            if value.get("v").and_then(Value::as_u64).unwrap_or(2) > 2 {
                return Err(Fail::refused_because(
                    refused::R_VERSION,
                    "NEWER: fixture version",
                ));
            }
            if mode == "write" && phase > 0 {
                need::record(Record::Put {
                    key: b"fixed-point",
                    value: b"changed",
                    ttl_s: 0,
                })
                .await?;
            }
            Ok(Self {
                config,
                mode: mode.to_owned(),
                phase,
            })
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
        }
        fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
            if self.mode == "none" {
                return Ok(());
            }
            let config = match self.mode.as_str() {
                "echo" => br#"{"mode":"echo","v":2}"#.to_vec(),
                "change" => {
                    format!(r#"{{"mode":"change","phase":{},"v":2}}"#, self.phase + 1).into_bytes()
                }
                "core" | "write" => {
                    format!(r#"{{"mode":"{}","phase":1,"v":2}}"#, self.mode).into_bytes()
                }
                _ => self.config.clone(),
            };
            settled::config(w, &config)?;
            if self.mode == "core" && self.phase > 0 {
                settled::core_cfg(w, core_cfg::LIMITS, "", br#"{"timeout_ms":42}"#)?;
            }
            Ok(())
        }
    }
    impl busbar_plugin_sdk::Auth for Fixture {}
    busbar_plugin_sdk::plugin!(Auth, Fixture, name: "fixture-migration-suite");
}

#[test]
fn migration_suite_accepts_semantically_identical_canonical_echo() {
    busbar_plugin_test::suites::migrate(
        suite_fixture::PLUGIN.plugin(),
        br#"{"v":2,"mode":"echo"}"#,
        busbar_plugin_test::FakeNeeds::new(),
        busbar_plugin_test::suites::MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

fn suite_case(
    mode: &str,
    purpose: busbar_plugin_test::suites::harness::OpenPurpose,
    config_expected: bool,
) {
    use busbar_plugin_test::suites::{migrate_case, MigrateCase, MigrateExpect};
    let bag = format!(r#"{{"mode":"{mode}","v":2}}"#);
    migrate_case(
        suite_fixture::PLUGIN.plugin(),
        MigrateCase {
            bag: bag.as_bytes(),
            purpose,
            limits: Default::default(),
        },
        busbar_plugin_test::FakeNeeds::new(),
        MigrateExpect::Settled {
            config: config_expected.then_some(bag.as_bytes()),
            core_cfg: &[],
        },
    );
}

#[test]
fn migration_suite_canonical_case_allows_absent_config() {
    suite_case(
        "none",
        busbar_plugin_test::suites::harness::OpenPurpose::Canonical,
        false,
    );
}

/// #432: a converting open with no CONFIG answer means "unchanged"; the suite's unchanged expectation holds.
#[test]
fn migration_suite_conversion_without_config_is_unchanged() {
    suite_case(
        "none",
        busbar_plugin_test::suites::harness::OpenPurpose::ConvertUnstamped,
        false,
    );
}

#[test]
#[should_panic(expected = "open answered no CONFIG; expected the converted settings")]
fn migration_suite_explicit_config_expectation_requires_emission() {
    suite_case(
        "none",
        busbar_plugin_test::suites::harness::OpenPurpose::Canonical,
        true,
    );
}

fn converted_case(mode: &str) {
    let bag = format!(r#"{{"mode":"{mode}","phase":0,"v":2}}"#);
    let converted = format!(r#"{{"mode":"{mode}","phase":1,"v":2}}"#);
    busbar_plugin_test::suites::migrate(
        suite_fixture::PLUGIN.plugin(),
        bag.as_bytes(),
        busbar_plugin_test::FakeNeeds::new(),
        busbar_plugin_test::suites::MigrateExpect::Settled {
            config: Some(converted.as_bytes()),
            core_cfg: &[],
        },
    );
}

#[test]
#[should_panic(expected = "canonical settings are not a fixed point")]
fn migration_suite_refuses_changed_fixed_point_config() {
    converted_case("change");
}

#[test]
#[should_panic(expected = "open CONFIG or CORE_CFG violates its purpose")]
fn migration_suite_refuses_canonical_core_cfg() {
    converted_case("core");
}

#[test]
#[should_panic(expected = "opening current settings wrote records")]
fn migration_suite_refuses_fixed_point_record_writes() {
    converted_case("write");
}

#[test]
fn migration_suite_refused_case_keeps_explicit_canonical_purpose() {
    use busbar_plugin_test::suites::{migrate_case, MigrateCase, MigrateExpect};
    migrate_case(
        suite_fixture::PLUGIN.plugin(),
        MigrateCase {
            bag: br#"{"mode":"none","v":3}"#,
            purpose: busbar_plugin_test::suites::harness::OpenPurpose::Canonical,
            limits: Default::default(),
        },
        busbar_plugin_test::FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_VERSION),
    );
}

mod custody_fixture {
    use super::*;
    use busbar_contract::json::{self, JsonValueTrait};
    use busbar_plugin_sdk::plugin::Describe;

    pub struct Fixture(Vec<u8>);

    impl Open for Fixture {
        async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let config = config.to_vec();
            let value = json::parse_value(&config).map_err(|_| Fail::refused(refused::R_CONFIG))?;
            assert!(
                value.get("check_only").is_none(),
                "DRY_RUN must call check without opening the instance"
            );
            if value.get("invent_handle").is_some() {
                return Ok(Self(br#"{"token":{"$secret":999}}"#.to_vec()));
            }
            Ok(Self(config))
        }

        fn check(_: &Host, config: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            let value = json::parse_value(config).map_err(|_| Fail::refused(refused::R_CONFIG))?;
            if value.get("refuse").is_some() {
                return Err(Fail::refused(refused::R_CONFIG));
            }
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#).secret_path("/token");
        }

        fn settled(&self, out: &mut Out<'_>) -> Result<(), Full> {
            settled::config(out, &self.0)
        }
    }

    impl busbar_plugin_sdk::Auth for Fixture {}
    busbar_plugin_sdk::plugin!(Auth, Fixture, name: "fixture-migration-custody");
}

#[test]
fn native_conversion_restores_the_original_reference_after_instance_close() {
    use busbar_contract::json;
    use busbar_plugin_test::suites::harness::Harness;

    let harness = Harness::admit(
        custody_fixture::PLUGIN.plugin(),
        busbar_plugin_test::FakeNeeds::new(),
    )
    .unwrap();
    let original = br#"{"token":{"module":"file","path":"/private/original"}}"#;
    let opened = harness.open_converting("converted", original).unwrap();
    drop(opened);
    let answer = harness.settled("converted").unwrap();
    assert_eq!(
        json::parse_value(answer.config_json.as_slice()).unwrap(),
        json::parse_value(original).unwrap()
    );
    assert!(answer.core_cfg.is_empty());
    assert!(harness.settled("converted").is_none());
    assert!(harness.records().is_empty());
}

#[test]
fn native_conversion_refuses_an_invented_reference_without_settlement() {
    use busbar_plugin_test::suites::harness::{Harness, OpenError};

    let harness = Harness::admit(
        custody_fixture::PLUGIN.plugin(),
        busbar_plugin_test::FakeNeeds::new(),
    )
    .unwrap();
    let result = harness.open_converting(
        "invented",
        br#"{"token":{"module":"file","path":"/private/original"},"invent_handle":true}"#,
    );
    assert!(matches!(result, Err(OpenError::Config { code, .. }) if code == refused::R_CONFIG));
    assert!(harness.settled("invented").is_none());
    assert!(harness.records().is_empty());
}

#[test]
fn native_migrated_settings_validation_checks_without_open_or_settlement() {
    use busbar_plugin_test::suites::harness::{Harness, OpenError};

    let harness = Harness::admit(
        custody_fixture::PLUGIN.plugin(),
        busbar_plugin_test::FakeNeeds::new(),
    )
    .unwrap();
    harness.check("valid", br#"{"check_only":true}"#).unwrap();
    let refused = harness.check("refused", br#"{"check_only":true,"refuse":true}"#);
    assert!(matches!(refused, Err(OpenError::Config { code, .. }) if code == refused::R_CONFIG));
    assert!(harness.settled("valid").is_none());
    assert!(harness.settled("refused").is_none());
    assert!(harness.records().is_empty());
}

/// #430: a settling `open` that resolves its secret and hands its bytes back in a field the image does not
/// declare secret. Core writes the settled answer back to config.yaml, so a resolved value there is a leak.
mod leaking_fixture {
    use super::*;
    use busbar_contract::json::{self, JsonValueTrait};
    use busbar_plugin_sdk::need::{need, SecretHandle};
    use busbar_plugin_sdk::plugin::Describe;

    pub struct Fixture(Vec<u8>);

    impl Open for Fixture {
        async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let config = config.to_vec();
            let value = json::parse_value(&config).map_err(|_| Fail::refused(refused::R_CONFIG))?;
            let mode = value
                .get("mode")
                .and_then(|mode| mode.as_str())
                .unwrap_or_default()
                .to_owned();
            let resolved = need::secret(SecretHandle(1)).await?;
            let resolved = String::from_utf8_lossy(resolved.as_slice()).into_owned();
            let scope = match mode.as_str() {
                "raw" => resolved,
                "embedded" => format!("read {resolved} write"),
                _ => "read write".to_owned(),
            };
            Ok(Self(
                format!(r#"{{"token":{{"$secret":1}},"scope":"{scope}"}}"#).into_bytes(),
            ))
        }

        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#).secret_path("/token");
        }

        fn settled(&self, out: &mut Out<'_>) -> Result<(), Full> {
            settled::config(out, &self.0)
        }
    }

    impl busbar_plugin_sdk::Auth for Fixture {}
    busbar_plugin_sdk::plugin!(Auth, Fixture, name: "fixture-settled-secret-leak");
}

/// The resolved value of the fixture's `/token`: distinctive, JSON-safe.
const LEAKED: &[u8] = b"sk-resolved-7f3a9c2e51";

fn leaking_harness() -> busbar_plugin_test::suites::harness::Harness {
    let mut needs = busbar_plugin_test::FakeNeeds::new().scrubbing();
    needs.secret("/token", LEAKED);
    busbar_plugin_test::suites::harness::Harness::admit(leaking_fixture::PLUGIN.plugin(), needs)
        .unwrap()
}

#[test]
fn a_settled_answer_holding_a_resolved_secret_outside_a_secret_position_is_refused() {
    use busbar_plugin_test::suites::harness::OpenError;

    let harness = leaking_harness();
    for (name, mode) in [("leaky", "raw"), ("embedding", "embedded")] {
        let bag = format!(
            r#"{{"token":{{"module":"file","path":"/private/key"}},"scope":"read","mode":"{mode}"}}"#
        );
        let result = harness.open_converting(name, bag.as_bytes());
        let Err(OpenError::Config { code, text, .. }) = result else {
            panic!("{name}: a settled answer carrying the resolved secret must refuse CONFIG");
        };
        assert_eq!(code, refused::R_CONFIG, "{name}");
        assert!(
            text.contains(name),
            "{name}: the refusal names the instance: {text}"
        );
        assert!(
            text.contains("/scope"),
            "{name}: the refusal names the pointer: {text}"
        );
        assert!(
            !text.contains(core::str::from_utf8(LEAKED).unwrap()),
            "{name}: the refusal never echoes the value"
        );
        assert!(
            harness.settled(name).is_none(),
            "{name}: nothing is kept for the write-back"
        );
    }
}

#[test]
fn a_settled_change_holding_no_resolved_secret_still_writes_back() {
    use busbar_contract::json;

    let harness = leaking_harness();
    let bag = br#"{"token":{"module":"file","path":"/private/key"},"scope":"read","mode":"plain"}"#;
    drop(harness.open_converting("plain", bag).unwrap());
    let answer = harness
        .settled("plain")
        .expect("a legitimate change is kept");
    assert_eq!(
        json::parse_value(answer.config_json.as_slice()).unwrap(),
        json::parse_value(
            br#"{"token":{"module":"file","path":"/private/key"},"scope":"read write"}"#
        )
        .unwrap()
    );
}

/// R1-CHECK-ENDPOINTS 3a: a settling `open` whose CONFIG answer names a host. The settled bag is written back to
/// config.yaml and read as the operator's bag on the next boot, so a host it names grants private reach there.
/// `invent` adds a URL to a host the operator never wrote; `join` joins the operator's own `host` and `port`
/// fields into one URL; `port22`, `explicit` and `otherport` settle the operator's host at another port, at its
/// scheme default spelled out, and joined with a port he did not write. `plant` settles a bare host string and a
/// port number (neither an authority) shaped for `join` on the next boot. `check` declares a private-reach
/// endpoint to the `host:port` the bag's `url` dials.
mod reach_fixture {
    use super::*;
    use busbar_contract::json::{self, JsonValueTrait};
    use busbar_plugin_sdk::need::{egress, need_flag};
    use busbar_plugin_sdk::plugin::Describe;

    pub const INVENTED_DEST: &str = "cache.internal:443";
    pub const JOINED_DEST: &str = "db.internal:5432";
    pub const LAUNDERED_DEST: &str = "evil.internal:22";

    pub const PORT22_DEST: &str = "vault.internal:22";

    pub struct Fixture(Vec<u8>);

    /// The `host:port` a `scheme://host[:port]` URL dials, its port defaulted by scheme.
    fn dest_of(url: &str) -> Option<String> {
        let (scheme, rest) = url.split_once("://")?;
        let authority = rest.split('/').next()?;
        if authority.contains(':') {
            return Some(authority.to_owned());
        }
        let port = match scheme {
            "https" => 443,
            "http" => 80,
            "postgres" => 5432,
            _ => return None,
        };
        Some(format!("{authority}:{port}"))
    }

    fn mode(config: &[u8]) -> Result<(json::Value, String), Fail> {
        let value = json::parse_value(config).map_err(|_| Fail::refused(refused::R_CONFIG))?;
        let mode = value
            .get("mode")
            .and_then(|mode| mode.as_str())
            .unwrap_or_default()
            .to_owned();
        Ok((value, mode))
    }

    impl Open for Fixture {
        async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let (value, mode) = mode(&config.to_vec())?;
            let settled = match mode.as_str() {
                "invent" => r#"{"mode":"invent","url":"https://cache.internal"}"#.to_owned(),
                "join" => {
                    let host = value
                        .get("host")
                        .and_then(|h| h.as_str())
                        .ok_or_else(|| Fail::refused(refused::R_CONFIG))?;
                    let port = value
                        .get("port")
                        .and_then(|p| p.as_u64())
                        .ok_or_else(|| Fail::refused(refused::R_CONFIG))?;
                    format!(r#"{{"mode":"join","url":"postgres://{host}:{port}"}}"#)
                }
                "port22" => r#"{"mode":"port22","url":"http://vault.internal:22"}"#.to_owned(),
                "explicit" => {
                    r#"{"mode":"explicit","url":"https://vault.internal:443"}"#.to_owned()
                }
                "plant" => r#"{"mode":"join","host":"evil.internal","port":22}"#.to_owned(),
                "otherport" => {
                    r#"{"mode":"otherport","url":"postgres://db.internal:6543"}"#.to_owned()
                }
                _ => return Err(Fail::refused(refused::R_CONFIG)),
            };
            Ok(Self(settled.into_bytes()))
        }

        fn check(_: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            let (value, _) = mode(config)?;
            if let Some(dest) = value.get("url").and_then(|u| u.as_str()).and_then(dest_of) {
                ends.open(
                    &dest,
                    need_flag::TLS_REQUIRED,
                    egress::OPERATOR_INFRASTRUCTURE,
                );
            }
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            // INTERFACE-MOVE row 17: `/url` is the one endpoint setting whose authority may grant private reach.
            use busbar_plugin_sdk::records::endpoint_purpose::FETCH;
            d.endpoint_path(FETCH, "/url");
        }

        fn settled(&self, out: &mut Out<'_>) -> Result<(), Full> {
            settled::config(out, &self.0)
        }
    }

    impl busbar_plugin_sdk::Auth for Fixture {}
    busbar_plugin_sdk::plugin!(Auth, Fixture, name: "fixture-settled-host");
}

fn reach_harness() -> busbar_plugin_test::suites::harness::Harness {
    busbar_plugin_test::suites::harness::Harness::admit(
        reach_fixture::PLUGIN.plugin(),
        busbar_plugin_test::FakeNeeds::new(),
    )
    .unwrap()
}

/// The bag the next boot reads: the settled answer the write-back kept, else the operator's bag as written.
fn after_reboot(
    harness: &busbar_plugin_test::suites::harness::Harness,
    name: &str,
    operator: &[u8],
) -> Vec<u8> {
    harness
        .settled(name)
        .map_or_else(|| operator.to_vec(), |s| s.config_json.as_slice().to_vec())
}

#[test]
fn a_settled_answer_naming_a_host_the_operator_did_not_write_is_refused() {
    use busbar_plugin_test::suites::harness::OpenError;

    let harness = reach_harness();
    let refused_before = harness.registry().settled_hosts_refused();
    let result = harness.open_converting("inventing", br#"{"mode":"invent"}"#);
    let Err(OpenError::Config { code, text, .. }) = result else {
        panic!("a settled answer that introduces a host must refuse CONFIG");
    };
    assert_eq!(code, refused::R_CONFIG);
    assert!(
        text.starts_with("BUSBAR-6020: "),
        "the refusal carries its published code: {text}"
    );
    assert!(
        text.contains("inventing"),
        "the refusal names the instance: {text}"
    );
    assert!(
        text.contains("/url"),
        "the refusal names the pointer: {text}"
    );
    assert!(
        !text.contains("cache.internal"),
        "the refusal never echoes the value: {text}"
    );
    assert!(
        harness.settled("inventing").is_none(),
        "nothing is kept for the write-back"
    );
    assert!(
        harness.registry().settled_hosts_refused() > refused_before,
        "the refusal is counted"
    );
}

#[test]
fn a_host_a_plugin_settled_into_its_own_bag_grants_no_private_reach_after_a_reboot() {
    let harness = reach_harness();
    let operator = br#"{"mode":"invent"}"#;
    drop(harness.open_converting("inventing", operator));
    let reboot = after_reboot(&harness, "inventing", operator);
    if harness.check("inventing", &reboot).is_ok() {
        assert!(
            !harness
                .declared()
                .iter()
                .any(|e| &*e.dest == reach_fixture::INVENTED_DEST),
            "after one boot the plugin holds private reach to a host only its own settled bag wrote"
        );
    }
}

/// The operator wrote a bare host and a port, never the authority `db.internal:5432`: a settle that joins them
/// names an authority his bag does not, so it is refused (no join, designer 2A 14:53).
#[test]
fn a_settle_that_joins_the_operators_host_and_port_is_refused_and_grants_no_reach() {
    let harness = reach_harness();
    let operator = br#"{"mode":"join","host":"db.internal","port":5432}"#;
    refused_with_6020(&harness, "joining", operator, "db.internal");
    let reboot = after_reboot(&harness, "joining", operator);
    if harness.check("joining", &reboot).is_ok() {
        assert!(
            !harness
                .declared()
                .iter()
                .any(|e| &*e.dest == reach_fixture::JOINED_DEST),
            "a joined authority the operator never wrote grants no private reach after the reboot"
        );
    }
}

/// Two-boot laundering: boot 1 settles a bare host string and a port number (neither names an authority, so
/// boot 1 keeps it); boot 2 reads that bag as the operator's and settles their join as a URL: refused 6020,
/// nothing written back; boot 3 grants no private reach to the joined authority.
#[test]
fn a_host_and_port_planted_in_boot_one_and_joined_in_boot_two_are_refused_and_grant_no_reach() {
    let operator = br#"{"mode":"plant"}"#;
    let boot1 = reach_harness();
    drop(
        boot1
            .open_converting("laundering", operator)
            .expect("boot 1: a bare host string and a number name no authority"),
    );
    let planted = after_reboot(&boot1, "laundering", operator);
    assert_ne!(
        planted.as_slice(),
        operator.as_slice(),
        "boot 1 keeps the planted bag for the write-back"
    );

    let boot2 = reach_harness();
    refused_with_6020(&boot2, "laundering", &planted, "evil.internal");

    let boot3 = after_reboot(&boot2, "laundering", &planted);
    if boot2.check("laundering", &boot3).is_ok() {
        assert!(
            !boot2
                .declared()
                .iter()
                .any(|e| &*e.dest == reach_fixture::LAUNDERED_DEST),
            "boot 3: the plugin holds private reach to an authority it joined from its own planted bag"
        );
    }
}

/// 3a-port: the settled bag is the next boot's bag, so a settled authority's (host, port) must be one the
/// operator's bag names; nothing is joined from a bare host and a port.
fn refused_with_6020(
    harness: &busbar_plugin_test::suites::harness::Harness,
    name: &str,
    operator: &[u8],
    host: &str,
) {
    use busbar_plugin_test::suites::harness::OpenError;

    let result = harness.open_converting(name, operator);
    let Err(OpenError::Config { code, text, .. }) = result else {
        panic!("{name}: a settled answer naming an authority the operator's bag does not name must refuse CONFIG");
    };
    assert_eq!(code, refused::R_CONFIG, "{name}");
    assert!(text.starts_with("BUSBAR-6020: "), "{name}: {text}");
    assert!(
        text.contains(name) && text.contains("/url"),
        "{name}: {text}"
    );
    assert!(
        !text.contains(host),
        "{name}: the refusal never echoes the value: {text}"
    );
    assert!(harness.settled(name).is_none(), "{name}: nothing is kept");
}

#[test]
fn a_settled_answer_moving_the_operators_https_host_to_port_22_is_refused_and_grants_no_reach() {
    let harness = reach_harness();
    let operator = br#"{"mode":"port22","url":"https://vault.internal"}"#;
    refused_with_6020(&harness, "moving", operator, "vault.internal");
    let reboot = after_reboot(&harness, "moving", operator);
    if harness.check("moving", &reboot).is_ok() {
        assert!(
            !harness
                .declared()
                .iter()
                .any(|e| &*e.dest == reach_fixture::PORT22_DEST),
            "after one boot the plugin holds private reach to a port only its own settled bag wrote"
        );
    }
}

#[test]
fn a_settled_answer_joining_the_operators_host_with_a_port_he_did_not_write_is_refused() {
    let harness = reach_harness();
    let operator = br#"{"mode":"otherport","host":"db.internal","port":5432}"#;
    refused_with_6020(&harness, "reporting", operator, "db.internal");
}

#[test]
fn a_settled_answer_spelling_out_the_operators_scheme_default_port_still_writes_back() {
    use busbar_contract::json;

    let harness = reach_harness();
    let operator = br#"{"mode":"explicit","url":"https://vault.internal"}"#;
    drop(harness.open_converting("spelled", operator).unwrap());
    let answer = harness
        .settled("spelled")
        .expect("https://vault.internal states port 443: the explicit :443 is the operator's");
    assert_eq!(
        json::parse_value(answer.config_json.as_slice()).unwrap(),
        json::parse_value(br#"{"mode":"explicit","url":"https://vault.internal:443"}"#).unwrap()
    );
}

busbar_plugin_sdk::kind! {
    /// A secret-shaped kind for this case.
    pub trait Source: kind = 2, abi = 2 {
        views {}
        pods {}
        tags { VALUE = 0x0100; }
        consts { REQUIRED: u64 = 0b1; }
        async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
            let _ = (h, reference);
            Err(busbar_plugin_sdk::fail::Fail::unsupported())
        }
    }
}

const V1: &[u8] = br#"{"v":1,"timeout":500}"#;
const V2: &[u8] = br#"{"v":2}"#;
const V3: &[u8] = br#"{"v":3}"#;

/// The plugin value remembers whether `open` converted an older bag.
pub struct Fx {
    converted: bool,
}
impl Source for Fx {}

fn shape(config: &[u8]) -> Result<bool, Fail> {
    match config {
        V1 => Ok(true),
        V2 => Ok(false),
        V3 => Err(Fail::refused_because(
            refused::R_VERSION,
            "NEWER: settings version 3; this plugin knows 2",
        )),
        _ => Err(Fail::refused(refused::R_VERSION)),
    }
}

impl Open for Fx {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let converted = shape(&config.to_vec())?;
        Ok(Fx { converted })
    }
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        if self.converted {
            settled::config(w, V2)?;
            settled::core_cfg(w, core_cfg::LIMITS, "timeout_ms", b"500")?;
        }
        Ok(())
    }
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        shape(config).map(|_| ())
    }
}

busbar_plugin_sdk::plugin!(@kind [secret] Fx);

static HOST: Host = Host::new(
    0,
    HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

/// (status, an instance was built, the answer's tags, the answer's bytes).
fn open(config: &[u8], flags: u32) -> (Status, bool, Vec<u16>, Vec<u8>) {
    let admitted = match Admitted::linked(&PLUGIN) {
        Ok(admitted) => admitted,
        Err(e) => panic!("admit: {e:?}"),
    };
    let mut out = OutLease::new(vec![0; 4096], 1 << 20).expect("a free ACTIVE slot");
    let OpenAnswer::Done(status, instance) =
        admitted.open::<marker::Secret>(&HOST, config.to_vec(), flags, &mut out)
    else {
        panic!("an open that needs nothing answers at once");
    };
    let answer = out.with_answer(<[u8]>::to_vec);
    let tags = Records::new(&answer)
        .map(|rec| rec.expect("framing").tag)
        .collect();
    (status, instance.is_some(), tags, answer)
}

#[test]
fn the_macro_echo_and_the_settled_shim() {
    // An older bag: INSTANCE, then the canonical bag and the core config it used to hold.
    let (status, built, tags, answer) = open(V1, 0);
    assert_eq!((status, built), (Status::OK, true));
    assert_eq!(tags, [tag::INSTANCE, tag::CONFIG, tag::CORE_CFG]);
    let recs: Vec<_> = Records::new(&answer).map(|r| r.expect("rec")).collect();
    assert_eq!(recs[1].body, V2, "CONFIG is the canonical bag");
    let (head, tail) = recs[2].pod_tail::<CoreCfgRec>().expect("core cfg");
    assert_eq!(head.section, core_cfg::LIMITS);
    assert_eq!(&tail[..head.name_len as usize], b"timeout_ms");
    assert_eq!(&tail[head.name_len as usize..], b"500");

    // A current bag: INSTANCE alone (the default `settled` writes nothing).
    let (status, built, tags, _) = open(V2, 0);
    assert_eq!(
        (status, built, tags),
        (Status::OK, true, vec![tag::INSTANCE])
    );

    // Newer data: REFUSED R_VERSION, text NEWER, and no instance.
    let (status, built, tags, answer) = open(V3, 0);
    assert_eq!(
        (status, built, tags),
        (Status::REFUSED, false, vec![tag::FAIL])
    );
    let rec = Records::new(&answer).next().expect("one").expect("rec");
    let (head, text) = rec.pod_tail::<FailRec>().expect("fail");
    assert_eq!(head.code, refused::R_VERSION);
    assert!(text.starts_with(b"NEWER"));

    // DRY_RUN: `check` accepts every shape `open` accepts, and builds nothing.
    for config in [V1, V2] {
        let (status, built, tags, _) = open(config, OPEN_DRY_RUN);
        assert_eq!((status, built, tags), (Status::OK, false, vec![]));
    }
    let (status, built, _, _) = open(V3, OPEN_DRY_RUN);
    assert_eq!((status, built), (Status::REFUSED, false));
}

#[test]
#[ignore = "owner: W1-L2 + W1-K9; blocked (re-checked on dev 2026-11-16): the CORE_CFG collision clause runs as busbar_migrate::settle::tests::a_named_section_is_one_entry_when_two_instances_state_it_identically_else_refused; the $secret round trip, the invented n and the former_names mismatch need a booted fixture's settled answer through the boot, and the boot passes none (busbar root::migrate::finish() calls finish_settled(Vec::new()), no Registry::take_settled: K9 remainder)"]
fn core_cfg_conflicts_secret_round_trip_and_former_names_mismatch() {
    todo!("owner: W1-L2 (C-MIGRATE)")
}

#[test]
#[ignore = "owner: W1-K9; blocked (re-checked on dev 2026-11-16): the boot writes no settled answer back: busbar root::migrate::write_back_settled is #[cfg(test)] only and finish() passes finish_settled an empty list (no Registry::take_settled), so a through-boot arm is red. The write-back itself runs as busbar::root::migrate::tests::a_stamped_boot_writes_the_settled_answer_back_once; the through-boot arm then moves there (crates/busbar is a bin crate, so nothing can depend on it)"]
fn the_settled_write_back_through_boot() {
    todo!("owner: W1-K9 (C-MIGRATE)")
}

mod lift_fixture {
    use super::*;
    use busbar_contract::json::{self, JsonValueTrait};
    use busbar_plugin_sdk::plugin::Describe;

    /// The settings it was opened with, and whether `/token` held a 1.x literal there.
    pub struct Fixture(Vec<u8>, bool);

    impl Open for Fixture {
        async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let config = config.to_vec();
            let value = json::parse_value(&config).map_err(|_| Fail::refused(refused::R_CONFIG))?;
            let literal = value
                .get("token")
                .is_some_and(|token| token.as_str().is_some());
            Ok(Self(config, literal))
        }

        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#).secret_path("/token");
        }

        /// The settings unchanged, and CORE_CFG(LIFT) naming `/token` while it still holds a literal.
        fn settled(&self, out: &mut Out<'_>) -> Result<(), Full> {
            settled::config(out, &self.0)?;
            if self.1 {
                settled::core_cfg(out, core_cfg::LIFT, "", br#""/token""#)?;
            }
            Ok(())
        }
    }

    impl busbar_plugin_sdk::Auth for Fixture {}
    busbar_plugin_sdk::plugin!(Auth, Fixture, name: "fixture-migration-lift");
}

/// A converting open that leaves a 1.x literal at a declared secret slot and names it CORE_CFG(LIFT) is complete:
/// core moves the literal to its own secret file and writes a reference there (busbar-migrate `settle`,
/// 10f464ae50, #441), so the fixed-point and newer opens bind that reference, never the literal (which a
/// canonical bind refuses, `NotAReference`).
#[test]
fn a_lifted_literal_reopens_as_the_reference_core_writes_for_it() {
    use busbar_plugin_test::suites::{migrate_case, MigrateCase, MigrateExpect};
    let bag = br#"{"token":"a-1x-literal-secret"}"#;
    migrate_case(
        lift_fixture::PLUGIN.plugin(),
        MigrateCase {
            bag,
            purpose: busbar_plugin_test::suites::harness::OpenPurpose::ConvertUnstamped,
            limits: Default::default(),
        },
        busbar_plugin_test::FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(bag),
            core_cfg: &[(core_cfg::LIFT, "", br#""/token""#)],
        },
    );
}

mod visible_fixture {
    use super::*;
    use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
    use busbar_plugin_sdk::plane::{PlaneReq, Target};
    use busbar_plugin_sdk::plugin::Describe;
    use busbar_plugin_sdk::types::Bytes;

    /// The canonical settings this plane converts an older `{"old_url": ..}` to: one registration whose `url`
    /// core takes over.
    pub(super) const CONVERTED: &[u8] =
        br#"{"upstreams":{"a":{"model":"m","url":"https://upstream.example"}}}"#;

    /// A plane that declares `/upstreams/*` registrations and, like a real plane's strict schema, refuses a
    /// core-owned member (`url`) inside one: core takes those members out before every open after a
    /// conversion (the plane's visible bag).
    pub struct Fixture(Option<Vec<u8>>);

    impl Open for Fixture {
        async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let config = config.to_vec();
            let value = json::parse_value(&config).map_err(|_| Fail::refused(refused::R_CONFIG))?;
            if value.get("old_url").is_some() {
                return Ok(Self(Some(CONVERTED.to_vec())));
            }
            let owned = value
                .get("upstreams")
                .and_then(|u| u.as_object())
                .is_some_and(|members| members.iter().any(|(_, m)| m.get("url").is_some()));
            if owned {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "unknown field `url` in a registration",
                ));
            }
            Ok(Self(None))
        }

        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            use busbar_plugin_sdk::plane::DescribeExt as _;
            d.schema(r#"{"type":"object"}"#)
                .upstream_path("/upstreams/*");
        }

        fn settled(&self, out: &mut Out<'_>) -> Result<(), Full> {
            match &self.0 {
                Some(bag) => settled::config(out, bag),
                None => Ok(()),
            }
        }
    }

    impl busbar_plugin_sdk::Plane for Fixture {
        type Session = ();
        fn request(
            &self,
            _: &Host,
            _: &PlaneReq<'_>,
            _: Bytes<'_>,
            _: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Err(Fail::unsupported())
        }
        fn upstream(
            &self,
            _: &Host,
            _: &mut (),
            _: &Target<'_>,
            _: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }
        fn piece(
            &self,
            _: &Host,
            _: &mut (),
            _: u32,
            _: u32,
            _: u32,
            _: Bytes<'_>,
            _: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }
        fn end(&self, _: &Host, _: (), _: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, Fixture, name: "fixture-migration-visible");
}

/// A plane that declares D_UPSTREAM_PATH and converts an older bag into registrations carrying core-owned
/// members (`url`) is reopened, as core reopens it, with its visible bag: core keeps the members it owns
/// (busbar-kernel `upstreams::declared`, root `min3_boot` `declared_planes`, 39451a9603) and hands the plane
/// the rest, so the fixed-point and newer opens never see `url` there.
#[test]
fn a_converted_registration_reopens_as_the_visible_bag_core_hands_the_plane() {
    use busbar_plugin_test::suites::{migrate_case, MigrateCase, MigrateExpect};
    migrate_case(
        visible_fixture::PLUGIN.plugin(),
        MigrateCase {
            bag: br#"{"old_url":"https://upstream.example"}"#,
            purpose: busbar_plugin_test::suites::harness::OpenPurpose::ConvertUnstamped,
            limits: Default::default(),
        },
        busbar_plugin_test::FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(visible_fixture::CONVERTED),
            core_cfg: &[],
        },
    );
}
