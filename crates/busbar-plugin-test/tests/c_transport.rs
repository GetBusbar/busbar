// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-TRANSPORT (ABI-MIN3-INTERFACE §14): TRANSPORT-SECURITY-POLICY §8 tests 1-15 (replaces C-TLS-REFUSED, rule
//! 14). Test 11 is W1-X1's source check, busbar-ci-checks `c-transport` (core_src.rs) and the plugin
//! repos' loopback lint (plugin_rules.rs). The generic ENDPOINT match is `FakeNeeds::undeclared`, run by every
//! suite.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).
//!
//! Core halves that need no booted fixture: the one verdict every kind shares (arms 2, 3, 6 and 15 at
//! `transport_verdict`) and the `insecure_transport` setting grammar (arm 7). Booted arms admit a `plugin!`-built
//! fixture per kind (`fixtures/min3_endpoints.rs`: store, auth, secret, export, hook, transport, each declaring
//! the ENDPOINTs its config names) into the suite harness (`Registry<FakeNeeds>`) and judge them at `check`, where
//! core refuses BUSBAR-3160/3163 before any open and any dial. Arm 10 reaches the loader's ENDPOINT decode through
//! a hand-wired image whose CHECK answer carries records the SDK writer will not emit. Where only part of an arm
//! runs here, the arm stays ignored naming what is missing and a sibling test carries the part that runs.
//!
//! The Need halves run in busbar-core-connector beside `HostNeeds` (this crate has no `Registry<HostNeeds>`
//! harness): test 4's later OPEN TLS_NONE DENIED and audited, `busbar_core_connector::need::need_host::transport_in_process_needs_nothing`;
//! test 5's self-signed dial under `accept: unverified_tls` (TLS_NONE refused, the waived conn never lent to a
//! verifying instance), `busbar_core_connector::need::need_host::transport_accept_unverified_tls`; test 13's kept acceptance applied at the
//! Need (TLS_NONE under plaintext, a TLS_INBAND upgrade to the self-signed end under unverified_tls),
//! `busbar_core_connector::need::need_host::transport_undeclared_acceptance_kept`. Their check halves run here
//! (`transport_in_process_needs_nothing_at_check`, `transport_undeclared_acceptance_kept_at_check`).

use busbar_plugin_loader::instance::{DeclaredEndpoint, InstanceSpec, OpenError};
use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::host_side::caller::{transport_verdict, Accept, InstanceLimits, Verdict};
use busbar_plugin_sdk::need::need_flag::{
    TLS_INBAND, TLS_MASK, TLS_MUTUAL, TLS_NONE, TLS_REQUIRED,
};
use busbar_plugin_sdk::plugin::Plugin;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;

use crate::min3_endpoints as fixture;

const NOTHING: Accept = Accept(0);
const PLAINTEXT: Accept = Accept(Accept::PLAINTEXT);
const UNVERIFIED: Accept = Accept(Accept::UNVERIFIED_TLS);
const BOTH: Accept = Accept(Accept::PLAINTEXT | Accept::UNVERIFIED_TLS);

#[test]
fn case_spec_preserves_explicit_limits_and_endpoint_observations() {
    use busbar_plugin_test::suites::harness::{Accept, InstanceLimits, OpenPurpose};

    let h = admit(fixture::hook::PLUGIN.plugin());
    let config = declaring(&["none 0 localhost:8080"]);
    let mut spec = h.spec("explicit-limits", &config);
    spec.purpose = OpenPurpose::ConvertUnstamped;
    assert!(
        h.check_spec(&spec).is_err(),
        "plaintext requires explicit acceptance"
    );
    spec.limits = InstanceLimits {
        accept: Accept(Accept::PLAINTEXT),
        ..InstanceLimits::default()
    };
    h.check_spec(&spec).expect("explicit plaintext acceptance");
    assert_eq!(
        h.declared().len(),
        1,
        "public check keeps endpoint observations"
    );
    spec.purpose = OpenPurpose::Canonical;
    drop(h.open_spec(&spec).expect("canonical hook open"));
    spec.name = "missing-config";
    spec.purpose = OpenPurpose::ConvertUnstamped;
    // #432: a converting open that answers no CONFIG is "unchanged"; core settles the bag as bound.
    drop(
        h.open_spec(&spec)
            .expect("a converting open with no CONFIG is unchanged"),
    );
    let settled = h
        .settled("missing-config")
        .expect("core settles the unchanged bag");
    assert_eq!(settled.config_json.as_slice(), config.as_slice());
    assert!(settled.core_cfg.is_empty());
    assert!(!settled.answered, "the plugin answered no CONFIG");
}

/// One endpoint-declaring fixture per kind, with an instance name of that kind ("no kind changes the verdict").
fn kinds() -> [(&'static str, &'static Plugin); 6] {
    [
        ("store", fixture::store::PLUGIN.plugin()),
        ("auth.corp", fixture::auth::PLUGIN.plugin()),
        ("secrets.vault", fixture::secret::PLUGIN.plugin()),
        ("export.siem", fixture::export::PLUGIN.plugin()),
        ("hooks.web", fixture::hook::PLUGIN.plugin()),
        ("transports.example", fixture::transport::PLUGIN.plugin()),
    ]
}

fn admit(plugin: &'static Plugin) -> Harness {
    Harness::admit(plugin, FakeNeeds::new())
        .unwrap_or_else(|refusal| panic!("the fixture is admitted: {refusal}"))
}

/// The fixture config that declares `entries` as OPEN endpoints (`<tls> <egress> <dest>`). Its `hosts` list
/// writes each entry's dest, as an operator names the address of their infrastructure in the instance's settings
/// (OPERATOR-INFRASTRUCTURE R1); the fixture's `check` reads only `open` and `fetch`.
fn declaring(entries: &[&str]) -> Vec<u8> {
    let quoted: Vec<String> = entries.iter().map(|e| format!("\"{e}\"")).collect();
    let hosts: Vec<String> = entries
        .iter()
        .filter_map(|e| e.splitn(3, ' ').nth(2))
        .map(|dest| format!("\"{dest}\""))
        .collect();
    format!(
        "{{\"open\":[{}],\"hosts\":[{}]}}",
        quoted.join(","),
        hosts.join(",")
    )
    .into_bytes()
}

/// `check` of instance `name` under `accept` (the instance's parsed `insecure_transport.accept`), returning the
/// declared endpoints it admitted.
fn check_with(
    h: &Harness,
    name: &str,
    config: &[u8],
    accept: Accept,
) -> Result<Vec<DeclaredEndpoint>, OpenError> {
    let spec = InstanceSpec {
        store_migration: None,
        purpose: busbar_plugin_loader::instance::OpenPurpose::Canonical,
        identity: h.identity(),
        name,
        config_json: config,
        limits: InstanceLimits {
            accept,
            ..InstanceLimits::default()
        },
        public_url: None,
        caller_upstreams: &[],
        token_exchange_upstreams: &[],
        route_auth: None,
        expected_units: None,
        private_reach: &[],
    };
    h.block_on(h.registry().check_endpoints(&spec))
}

/// The text of a CONFIG refusal (R_CONFIG); anything else fails the arm.
fn config_text(refused: &OpenError) -> &str {
    match refused {
        OpenError::Config { code, text, .. } if *code == R_CONFIG => text,
        other => panic!("not a CONFIG refusal: {other:?}"),
    }
}

/// The opening of core's BUSBAR-3160 refusal for `dest` (TRANSPORT-SECURITY-POLICY §6).
fn refusal_3160(name: &str, h: &Harness, dest: &str) -> String {
    format!(
        "BUSBAR-3160: {name} (module {}) would connect to {dest} without TLS",
        h.identity()
    )
}

#[test]
fn the_verdict_has_no_loopback_exemption() {
    for dest in [
        "127.0.0.1:5432",
        "[::1]:5432",
        "localhost:5432",
        "127.1.2.3:80",
    ] {
        assert_eq!(
            transport_verdict(NOTHING, TLS_NONE, dest),
            Verdict::Refuse,
            "{dest}"
        );
        assert_eq!(
            transport_verdict(UNVERIFIED, TLS_NONE, dest),
            Verdict::Refuse,
            "{dest}: unverified_tls does not admit plaintext"
        );
        assert_eq!(
            transport_verdict(PLAINTEXT, TLS_NONE, dest),
            Verdict::Plain,
            "{dest}: only an acceptance does"
        );
    }
    assert_eq!(
        transport_verdict(NOTHING, TLS_NONE, "http://localhost:8080/x"),
        Verdict::Refuse
    );
}

#[test]
fn the_verdict_has_no_unix_exemption() {
    for dest in ["unix:/var/run/db.sock", "UNIX:/tmp/x.sock"] {
        for tls in [TLS_NONE, TLS_REQUIRED] {
            assert_eq!(
                transport_verdict(NOTHING, tls, dest),
                Verdict::Refuse,
                "{dest} {tls}"
            );
            assert_eq!(
                transport_verdict(PLAINTEXT, tls, dest),
                Verdict::Plain,
                "{dest} {tls}: admitted with accept: plaintext, whatever the kind"
            );
        }
    }
}

#[test]
fn each_acceptance_bit_admits_exactly_what_it_names() {
    for tls in [TLS_REQUIRED, TLS_MUTUAL, TLS_INBAND] {
        assert_eq!(
            transport_verdict(NOTHING, tls, "db.internal:5432"),
            Verdict::Verify
        );
        assert_eq!(
            transport_verdict(UNVERIFIED, tls, "db.internal:5432"),
            Verdict::WaiveVerify
        );
        assert_eq!(
            transport_verdict(PLAINTEXT, tls, "db.internal:5432"),
            Verdict::Verify,
            "plaintext does not waive verification"
        );
    }
    assert_eq!(
        transport_verdict(UNVERIFIED, TLS_NONE, "db.internal:5432"),
        Verdict::Refuse,
        "unverified_tls does not admit TLS_NONE"
    );
    assert_eq!(
        transport_verdict(
            Accept(Accept::PLAINTEXT | Accept::UNVERIFIED_TLS),
            TLS_NONE,
            "db:1"
        ),
        Verdict::Plain
    );
}

#[test]
#[ignore = "owner: W1-K7 (W1-K8C for the admin half). Re-checked 2026-11-21: the booted registry half runs as `transport_plaintext_refused_at_check_every_kind`, the frame (both fixes and the printed line, plugin-loader instance.rs `plaintext_refusal`) as busbar-plugin-loader `transport_endpoint_tests::transport_plaintext_refused_at_check`, boot calls `Registry::check` (root boot/walk.rs) and `--check-config` refuses BUSBAR-3160 (dist/default cli_validate.rs). Remaining: the frame names the instance block but not the config file (`<config path>`, policy §6: no caller passes it to `plaintext_refusal`), and no admin DRY_RUN path calls `Registry::check`/`check_endpoints`"]
fn transport_plaintext_refused_at_check() {
    todo!("owner: W1-K7 (C-TRANSPORT)")
}

#[test]
#[ignore = "owner: W1-C1A (W1-K8C for the admin half). Re-checked 2026-11-21: BUSBAR-3162 at every boot and kept reload for every non-plane kind runs as busbar-kernel `config::min3::tests::a_store_acceptance_is_logged_and_audited` and its siblings; `config.insecure_transport_accepted` is catalogued (`audit_actions_catalogue`). Remaining: `inst.runtime.transport` and the `transport` health check (status degraded under an acceptance) are absent from busbar-core-admin (v1/json/kinds.rs `runtime_of`, `health_of`), and the self-signed TLS dial of the same instance fails with no BUSBAR-3161 text (rendered nowhere)"]
fn transport_accept_plaintext_visible() {
    todo!("owner: W1-C1A (C-TRANSPORT)")
}

#[test]
#[ignore = "owner: W1-K8C. Re-checked 2026-11-21: the three audit actions are catalogued (`audit_actions_catalogue`). Remaining: `inst.runtime.transport` and the `transport` health check are absent from busbar-core-admin (v1/json/kinds.rs `runtime_of`, `health_of`), and no admin DRY_RUN calls `Registry::check_endpoints`"]
fn admin_dry_run_runtime_transport_and_health() {
    todo!("owner: W1-K8C (C-TRANSPORT)")
}

/// TRANSPORT-SECURITY-POLICY §8 test 7, the config arms (W1-K7): a missing, empty or placeholder `reason`, a
/// `reason` over 256 characters or with a newline, an `accept` that is not `plaintext`/`unverified_tls` (or an
/// empty or repeated list) and an unknown key each refuse the load with BUSBAR-3163 naming the key; a valid
/// acceptance becomes the instance's `InstanceLimits.accept`. The unused-acceptance arm needs the instance's
/// declared ENDPOINTs, so it is judged at `check` (W1-L2's refusal), not at parse.
#[test]
fn transport_setting_validation() {
    use busbar_kernel::config::min3::parse_min3;
    use busbar_kernel::config::{deploy_from_yaml_str, resolve, Grammar};
    use busbar_plugin_sdk::host_side::caller::Accept;
    let deploy = |block: &str| {
        let yaml =
            format!("providers: {{}}\nstore:\n  module: example\n  insecure_transport: {block}\n");
        deploy_from_yaml_str(&yaml, &Grammar::empty())
            .unwrap_or_else(|e| panic!("{block}: `insecure_transport` is config grammar: {e}"))
    };
    let long = format!("{{ accept: plaintext, reason: \"{}\" }}", "x".repeat(257));
    for (block, key) in [
        ("{ accept: plaintext }", "reason"),
        ("{ accept: plaintext, reason: \"\" }", "reason"),
        (
            "{ accept: plaintext, reason: \"<why this is acceptable>\" }",
            "reason",
        ),
        (long.as_str(), "reason"),
        ("{ accept: plaintext, reason: \"two\\nlines\" }", "reason"),
        ("{ accept: yes, reason: \"legacy db\" }", "accept"),
        ("{ accept: [], reason: \"legacy db\" }", "accept"),
        (
            "{ accept: [plaintext, plaintext], reason: \"legacy db\" }",
            "accept",
        ),
        (
            "{ accept: plaintext, reason: \"legacy db\", until: 2027 }",
            "until",
        ),
    ] {
        let refused = parse_min3(&deploy(block)).err().expect(block);
        let want = format!("BUSBAR-3163: store.insecure_transport.{key}");
        assert!(
            refused.iter().any(|r| r.starts_with(&want)),
            "{block}: {refused:?}"
        );
    }

    let ok = deploy("{ accept: [plaintext, unverified_tls], reason: \"pg sidecar, INFRA-142\" }");
    let cfg = resolve(&ok, &Default::default()).expect("a valid acceptance loads");
    assert_eq!(
        busbar_kernel::appbuild::instance_limits(&cfg, "store", "store").accept,
        Accept(Accept::PLAINTEXT | Accept::UNVERIFIED_TLS)
    );
}

/// The registry half of arm 1 (TRANSPORT-SECURITY-POLICY §8 test 1), booted: a TLS_NONE endpoint `db:5432` that
/// `check` declares refuses CONFIG with BUSBAR-3160 naming the instance, its module and the dest, with zero connects,
/// for a store, an auth, a secret, an export, a hook and a transport fixture, in identical words once the instance
/// and module are set aside (no kind changes the verdict). The same endpoint over TLS passes `check`.
#[test]
fn transport_plaintext_refused_at_check_every_kind() {
    let mut texts = Vec::new();
    for (name, plugin) in kinds() {
        let h = admit(plugin);
        let refused = h
            .check(name, &declaring(&["none 2 db:5432"]))
            .expect_err(name);
        let text = config_text(&refused);
        assert!(
            text.starts_with(&refusal_3160(name, &h, "db:5432")),
            "{name}: {text}"
        );
        texts.push(
            text.replace(h.identity(), "<module>")
                .replace(name, "<instance>"),
        );
        h.check(name, &declaring(&["required 2 db:5432"]))
            .unwrap_or_else(|e| panic!("{name}: verified TLS needs no acceptance: {e:?}"));
        assert!(h.seen().is_empty(), "{name}: zero connects");
    }
    assert!(
        texts.windows(2).all(|pair| pair[0] == pair[1]),
        "every kind refuses in the same words: {texts:?}"
    );
}

/// TRANSPORT-SECURITY-POLICY §8 test 2: `127.0.0.1`, `[::1]` and `localhost` are refused at `check` exactly as
/// `db:5432` is (the same refusal with the dest in its place), for every kind, even under the loopback egress
/// class, with zero connects. The verdict half is `the_verdict_has_no_loopback_exemption`.
#[test]
fn transport_no_loopback_exemption() {
    for (name, plugin) in kinds() {
        let h = admit(plugin);
        let remote = h
            .check(name, &declaring(&["none 2 db:5432"]))
            .expect_err(name);
        let remote = config_text(&remote).to_owned();
        for dest in ["127.0.0.1:5432", "[::1]:5432", "localhost:5432"] {
            for class in [2, 4] {
                let entry = format!("none {class} {dest}");
                let refused = h
                    .check(name, &declaring(&[entry.as_str()]))
                    .expect_err(dest);
                // 86156571aa's BUSBAR-3160 frame names the destination twice: whole (`{dest}`) and
                // as the pin's `match:` host.
                let host = dest.rsplit_once(':').map_or(dest, |(host, _)| host);
                assert_eq!(
                    config_text(&refused),
                    remote
                        .replace("db:5432", dest)
                        .replace("(match: db,", &format!("(match: {host},")),
                    "{name} {dest} (egress {class})"
                );
            }
        }
        assert!(h.seen().is_empty(), "{name}: zero connects");
    }
}

/// TRANSPORT-SECURITY-POLICY §8 test 3: a `unix:` endpoint is refused at `check` without an acceptance (whatever
/// TLS mode it states, and under `accept: unverified_tls`) and admitted with `accept: plaintext`, for the store and
/// every non-store fixture alike. The verdict half is `the_verdict_has_no_unix_exemption`.
#[test]
fn transport_no_unix_exemption() {
    const SOCKET: &str = "unix:/var/run/db.sock";
    for (name, plugin) in kinds() {
        let h = admit(plugin);
        let plain = declaring(&["none 2 unix:/var/run/db.sock"]);
        let stated_tls = declaring(&["required 2 unix:/var/run/db.sock"]);
        for (config, accept) in [
            (&plain, NOTHING),
            (&plain, UNVERIFIED),
            (&stated_tls, NOTHING),
        ] {
            let refused = check_with(&h, name, config, accept).expect_err(name);
            let text = config_text(&refused);
            assert!(
                text.starts_with(&refusal_3160(name, &h, SOCKET)),
                "{name} {accept:?}: {text}"
            );
        }
        let admitted = check_with(&h, name, &plain, PLAINTEXT)
            .unwrap_or_else(|e| panic!("{name}: accept: plaintext admits the socket: {e:?}"));
        assert_eq!(admitted.len(), 1, "{name}");
        assert_eq!(&*admitted[0].dest, SOCKET, "{name}");
        assert_eq!(admitted[0].flags & TLS_MASK, TLS_NONE, "{name}");
        assert!(h.seen().is_empty(), "{name}: zero connects");
    }
}

/// The boot half of arm 4 (TRANSPORT-SECURITY-POLICY §8 test 4): an instance that declares no endpoint passes
/// `check` with no `insecure_transport` for every kind (nothing to judge, and no kind or plugin list is consulted),
/// and opens.
#[test]
fn transport_in_process_needs_nothing_at_check() {
    for (name, plugin) in kinds() {
        let h = admit(plugin);
        let declared = check_with(&h, name, b"{}", NOTHING)
            .unwrap_or_else(|e| panic!("{name}: no endpoint, no setting: {e:?}"));
        assert!(declared.is_empty(), "{name}: {declared:?}");
    }
    let h = admit(fixture::secret::PLUGIN.plugin());
    h.open_secret("secrets.env", b"{}")
        .unwrap_or_else(|e| panic!("an in-process instance opens with no setting: {e:?}"));
    assert!(h.seen().is_empty(), "no connect");
}

/// The booted clause of arm 7 that parse cannot judge (TRANSPORT-SECURITY-POLICY §4 "unused acceptance"): an
/// acceptance none of the instance's declared endpoints needs refuses CONFIG at `check` with BUSBAR-3163 naming the
/// instance and its module; an acceptance a declared endpoint does need is admitted.
#[test]
fn transport_unused_acceptance_refused_at_check() {
    for (name, plugin) in kinds() {
        let h = admit(plugin);
        let tls = declaring(&["required 2 db.internal:5432"]);
        let plain = declaring(&["none 2 db.internal:5432"]);
        let both = declaring(&["required 2 db.internal:5432", "none 2 db.internal:5433"]);
        let unused = format!(
            "BUSBAR-3163: {name} (module {}) sets insecure_transport, but none of its declared endpoints needs it",
            h.identity()
        );
        for (config, accept) in [(&tls, PLAINTEXT), (&plain, BOTH)] {
            let refused = check_with(&h, name, config, accept).expect_err(name);
            assert!(
                config_text(&refused).starts_with(&unused),
                "{name} {accept:?}: {refused:?}"
            );
        }
        for (config, accept) in [(&tls, UNVERIFIED), (&plain, PLAINTEXT), (&both, BOTH)] {
            check_with(&h, name, config, accept)
                .unwrap_or_else(|e| panic!("{name} {accept:?}: a needed acceptance: {e:?}"));
        }
    }
}

/// The check half of arm 15 (TRANSPORT-SECURITY-POLICY §8 test 15): an instance that declares no endpoint keeps an
/// acceptance (no BUSBAR-3163: with nothing declared it cannot be unused), and the kernel's BUSBAR-3162 line over
/// what it declared says "no declared endpoint uses this yet".
#[test]
fn transport_undeclared_acceptance_kept_at_check() {
    use busbar_kernel::config::min3::InsecureTransport;
    for (name, plugin) in kinds() {
        let h = admit(plugin);
        for accept in [PLAINTEXT, UNVERIFIED, BOTH] {
            let declared = check_with(&h, name, b"{}", accept)
                .unwrap_or_else(|e| panic!("{name} {accept:?}: the acceptance is kept: {e:?}"));
            assert!(declared.is_empty(), "{name}: {declared:?}");
            let kept = InsecureTransport {
                accept,
                reason: "legacy sidecar, INFRA-142".into(),
            };
            let shown: Vec<String> = declared.iter().map(|e| e.dest.to_string()).collect();
            let line = kept.warning_line(name, h.identity(), &shown);
            assert!(
                line.starts_with(&format!("BUSBAR-3162: {name} (module {})", h.identity())),
                "{line}"
            );
            assert!(
                line.contains("no declared endpoint uses this yet"),
                "{line}"
            );
        }
    }
}

/// TRANSPORT-SECURITY-POLICY §8 test 10 (C-NEED-DECODE's ENDPOINT rows): more than 16 ENDPOINT records, a dest over
/// 2,048 bytes, an op other than OPEN/FETCH, an egress class above 4 or the retired bit 0x200 in a CHECK answer is
/// INVALID, and core refuses CONFIG naming the instance. The bounds themselves (16 records, a 2,048-byte dest)
/// decode. The SDK writer refuses all but one of these before they reach the wire; the egress class above 4 it
/// lets through (four bits) is refused by core's decode.
#[test]
fn endpoint_record_decode() {
    const NAME: &str = "secrets.raw";
    let h = admit(fixture::raw::PLUGIN.plugin());
    // The settings name every host the raw image's cases declare (OPERATOR-INFRASTRUCTURE R1): db0-db15.internal
    // and the 2,048-byte dest's host. The image reads only the case word.
    let mut hosts: Vec<String> = (0..16)
        .map(|i| format!("\"db{i}.internal:5432\""))
        .collect();
    hosts.push(format!("\"{}:5432\"", "d".repeat(2_048 - ":5432".len())));
    let hosts = hosts.join(",");
    let config_of =
        |named: &str| format!("{{\"case\":\"{named}\",\"hosts\":[{hosts}]}}").into_bytes();
    for (named, why) in [
        ("seventeen", "more than 16"),
        ("long-dest", "dest over 2,048 bytes"),
        ("bad-op", "op"),
        ("egress-five", "flags"),
        ("bit-200", "flags"),
    ] {
        let refused = h.check(NAME, &config_of(named)).expect_err(named);
        let text = config_text(&refused);
        assert!(
            text.starts_with(&format!("{NAME}: the plugin declared an invalid ENDPOINT")),
            "{named}: {text}"
        );
        assert!(text.contains(&format!("({why})")), "{named}: {text}");
    }
    let sixteen = check_with(&h, NAME, &config_of("sixteen"), NOTHING)
        .unwrap_or_else(|e| panic!("16 records decode: {e:?}"));
    assert_eq!(sixteen.len(), 16);
    let longest = check_with(&h, NAME, &config_of("max-dest"), NOTHING)
        .unwrap_or_else(|e| panic!("a 2,048-byte dest decodes: {e:?}"));
    assert_eq!(longest.len(), 1);
    assert_eq!(longest[0].dest.len(), 2_048);
    assert!(h.seen().is_empty(), "zero connects");

    let sdk = admit(fixture::secret::PLUGIN.plugin());
    let refused = sdk
        .check(NAME, &declaring(&["required 5 db.internal:5432"]))
        .expect_err("egress class 5");
    let text = config_text(&refused);
    assert!(
        text.starts_with(&format!("{NAME}: the plugin declared an invalid ENDPOINT")),
        "{text}"
    );
    assert!(text.contains("(flags)"), "{text}");
    for tls in ["required", "mutual", "inband"] {
        let entry = format!("{tls} 4 db.internal:5432");
        let declared = check_with(&sdk, NAME, &declaring(&[entry.as_str()]), NOTHING)
            .unwrap_or_else(|e| panic!("{tls} at egress class 4 decodes: {e:?}"));
        let want = match tls {
            "required" => TLS_REQUIRED,
            "mutual" => TLS_MUTUAL,
            _ => TLS_INBAND,
        };
        assert_eq!(declared[0].flags & TLS_MASK, want, "{tls}");
    }
}

#[test]
#[ignore = "owner: W1-C1A. Re-checked 2026-11-21: (a), a declared-TLS_INBAND instance's TLS_NONE OPEN DENIED before DNS, audited, no connect, runs as busbar_core_connector::need::need_host::transport_need_time_refusal_is_the_gates. Remaining: (b) core turning a Need refusal during `open` into its own BUSBAR-3160 CONFIG refusal (policy §3 \"At the Need\"): the loader's open path (plugin-loader instance.rs) returns the plugin's answer, and BUSBAR-3160 is rendered only at check (`plaintext_refusal`)"]
fn transport_need_time_authoritative() {
    todo!("owner: W1-C1A (C-TRANSPORT)")
}

#[test]
#[ignore = "owner: W1-C1A. Re-checked 2026-11-21: `destinations[].verify: pin` parses and refuses an empty pin set (busbar-kernel config tls_cfg_tests) and the dial verifies the pin (connector tls/client.rs `PinnedKeyVerifier`). Remaining: the BUSBAR-3161 refusal (policy §6, the TLS-dial twin of BUSBAR-3160 with the rustls reason and the `accept: unverified_tls` line) is rendered nowhere; a self-signed dial during open fails with the connector's text"]
fn transport_verify_options() {
    todo!("owner: W1-C1A (C-TRANSPORT)")
}

/// TRANSPORT-SECURITY-POLICY §8 test 12: the three transport actions (`config.insecure_transport_accepted`,
/// `config.insecure_transport_removed`, `egress.insecure_transport_refused`) are in the kernel's closed audit
/// catalogue and in the committed admin document's `x-busbar-audit-actions`, each with its noun and a `data`
/// schema.
#[test]
fn audit_actions_catalogue() {
    use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
    const ACTIONS: [(&str, &str); 3] = [
        ("config.insecure_transport_accepted", "config"),
        ("config.insecure_transport_removed", "config"),
        ("egress.insecure_transport_refused", "egress"),
    ];
    let kernel = busbar_kernel::audit::auditlog::AUDIT_ACTIONS;
    let document = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../dist/default/openapi.json"
    ))
    .expect("the committed admin document");
    let document = json::parse_value(&document).expect("the admin document is JSON");
    let published = document
        .get("components")
        .and_then(|c| c.get("x-busbar-audit-actions"))
        .and_then(|t| t.as_object())
        .expect("components.x-busbar-audit-actions");
    for (action, noun) in ACTIONS {
        assert!(
            kernel.contains(&action),
            "{action} is in the kernel's AUDIT_ACTIONS"
        );
        let entry = published
            .get(&action)
            .unwrap_or_else(|| panic!("{action} is published in x-busbar-audit-actions"));
        assert_eq!(
            entry.get("noun").and_then(|n| n.as_str()),
            Some(noun),
            "{action}"
        );
        assert!(
            entry
                .get("data_schema")
                .and_then(|s| s.as_object())
                .is_some(),
            "{action} has a data schema"
        );
    }
}

#[test]
#[ignore = "owner: W1-K9. Re-checked 2026-11-21: the plan, stamp and byte-for-byte carry half runs in busbar-migrate's own `src/tests/steps_tests.rs::upgrade_from_155_shape_carries_acceptance` over its public `plan` (base config 1d, overlay hook 1c, overlay named map). Remaining: the \"boots\" half, a root-crate test booting the planned config (beside root tests/migrate_seam.rs); this crate has no busbar-migrate edge"]
fn upgrade_from_155_shape_carries_acceptance() {
    todo!("owner: W1-K9 (C-TRANSPORT)")
}

#[test]
#[ignore = "owner: W1-C1A. Re-checked 2026-11-21: `check_endpoints` (plugin-loader instance.rs) judges only the ENDPOINT records the plugin's own `check` declared; the transport instance's core-known client endpoints (its plaintext and TLS upstreams from core config) are listed nowhere at check, and BUSBAR-3161 for the self-signed TLS dial is rendered nowhere. The transport fixture (`min3_endpoints::transport`) is ready"]
fn transport_instance_client_dial() {
    todo!("owner: W1-C1A (C-TRANSPORT)")
}
