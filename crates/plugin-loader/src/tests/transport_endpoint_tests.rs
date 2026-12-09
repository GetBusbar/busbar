// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TRANSPORT-SECURITY-POLICY §8 tests 1, 2, 3, 10 and 15 at the loader seam: the CHECK answer's ENDPOINT
//! records are decoded (`decode_endpoints`) and judged with `transport_verdict` (`judge_endpoints`) before any
//! `open`, whatever the kind. Neither function takes a kind, so one table of cases stands for the store, auth,
//! secret, export and hook fixtures alike (the rule-14 "no kind changes the verdict" arm lives here as the
//! absence of a kind parameter).

use super::*;
use busbar_plugin_sdk::need::need_flag::{TLS_INBAND, TLS_MUTUAL, TLS_NONE, TLS_REQUIRED};
use busbar_plugin_sdk::records::{Reply, Writer};

const VERIFIED: Accept = Accept(0);
const PLAINTEXT: Accept = Accept(Accept::PLAINTEXT);
const UNVERIFIED: Accept = Accept(Accept::UNVERIFIED_TLS);

fn ep(flags: u32, dest: &str) -> DeclaredEndpoint {
    DeclaredEndpoint {
        op: op::OPEN,
        flags,
        dest: dest.into(),
    }
}

/// The text of a CONFIG refusal; anything else (or an admission) fails the test.
fn config_text(r: Result<(), OpenError>) -> String {
    match r {
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(code, refused::R_CONFIG);
            text
        }
        Err(_) => panic!("refused, but not as CONFIG"),
        Ok(()) => panic!("admitted"),
    }
}

fn answer(records: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut reply = Reply::new();
    for (op, flags, dest) in records {
        reply
            .put_pod_tail(
                tag::ENDPOINT,
                &EndpointRec {
                    op: *op,
                    flags: *flags,
                },
                dest,
            )
            .unwrap();
    }
    reply.as_bytes().to_vec()
}

fn decoded(records: &[(u32, u32, &[u8])]) -> Result<Vec<DeclaredEndpoint>, OpenError> {
    decode_endpoints(&answer(records), "store.main")
}

/// Test 1: a TLS_NONE endpoint refuses the check with BUSBAR-3160, the printed line included, before any open.
#[test]
fn transport_plaintext_refused_at_check() {
    let text = config_text(judge_endpoints(
        "store.main",
        "postgres",
        VERIFIED,
        &[ep(TLS_NONE, "db:5432")],
    ));
    assert!(
        text.starts_with(
            "BUSBAR-3160: store.main (module postgres) would connect to db:5432 without TLS (tcp, plaintext).\n\
             busbar 1.6.0 connects only over verified TLS, and nothing is exempt: not loopback, not unix sockets.\n"
        ),
        "{text}"
    );
    assert!(text.contains("outbound.tls.trust_anchors"), "{text}");
    assert!(text.contains("(match: db, verify: pin)"), "{text}");
    assert!(
        text.contains("Add this line to the store.main\n     block of your configuration"),
        "{text}"
    );
    assert!(
        text.contains(
            "insecure_transport: { accept: plaintext, reason: \"<why this is acceptable>\" }"
        ),
        "{text}"
    );
    assert!(
        text.ends_with(
            "See https://getbusbar.com/docs/1.6/errors/BUSBAR-3160 and docs/migration-1.6.md#transport-security"
        ),
        "{text}"
    );
    // Verified TLS, in any of its three forms, is admitted with no setting at all.
    for tls in [TLS_REQUIRED, TLS_MUTUAL, TLS_INBAND] {
        assert!(judge_endpoints("store.main", "postgres", VERIFIED, &[ep(tls, "db:5432")]).is_ok());
    }
}

/// Test 2: no loopback exemption. Every loopback spelling refuses exactly as test 1, and only `plaintext` admits it.
#[test]
fn transport_no_loopback_exemption() {
    for dest in ["127.0.0.1:5432", "[::1]:5432", "localhost:6379"] {
        let text = config_text(judge_endpoints(
            "auth.corp",
            "ldap",
            VERIFIED,
            &[ep(TLS_NONE, dest)],
        ));
        assert!(
            text.starts_with(&format!(
                "BUSBAR-3160: auth.corp (module ldap) would connect to {dest} without TLS (tcp, plaintext)."
            )),
            "{text}"
        );
        // An unverified-TLS acceptance does not admit plaintext; the plaintext one does.
        config_text(judge_endpoints(
            "auth.corp",
            "ldap",
            UNVERIFIED,
            &[ep(TLS_NONE, dest)],
        ));
        assert!(judge_endpoints("auth.corp", "ldap", PLAINTEXT, &[ep(TLS_NONE, dest)]).is_ok());
    }
    // The printed match names the host without its port or brackets' port.
    let text = config_text(judge_endpoints(
        "auth.corp",
        "ldap",
        VERIFIED,
        &[ep(TLS_NONE, "[::1]:5432")],
    ));
    assert!(text.contains("(match: [::1], verify: pin)"), "{text}");
}

/// Test 3: no unix exemption, for a store and a non-store instance alike (no kind reaches the verdict). A unix
/// socket carries no TLS, so even a TLS mode on it is refused without `accept: plaintext`.
#[test]
fn transport_no_unix_exemption() {
    for (name, module) in [("store.main", "valkey"), ("hooks.wr", "webrequest")] {
        for flags in [TLS_NONE, TLS_REQUIRED] {
            let text = config_text(judge_endpoints(
                name,
                module,
                VERIFIED,
                &[ep(flags, "unix:/run/valkey.sock")],
            ));
            assert!(
                text.starts_with(&format!(
                    "BUSBAR-3160: {name} (module {module}) would connect to unix:/run/valkey.sock without TLS (unix socket, plaintext)."
                )),
                "{text}"
            );
            assert!(judge_endpoints(
                name,
                module,
                PLAINTEXT,
                &[ep(flags, "unix:/run/valkey.sock")]
            )
            .is_ok());
        }
    }
}

/// Test 15 (check-time half): an instance that declares no endpoint keeps an acceptance, so its printed line
/// still pastes; an acceptance that none of its declared endpoints needs is BUSBAR-3163; each bit admits only
/// what it names.
#[test]
fn transport_undeclared_acceptance_kept() {
    for accept in [VERIFIED, PLAINTEXT, UNVERIFIED, Accept(3)] {
        assert!(judge_endpoints("export.x", "otlp", accept, &[]).is_ok());
    }
    let text = config_text(judge_endpoints(
        "export.x",
        "otlp",
        PLAINTEXT,
        &[ep(TLS_REQUIRED, "collector:4318")],
    ));
    assert!(
        text.starts_with("BUSBAR-3163: export.x (module otlp) sets insecure_transport"),
        "{text}"
    );
    // unverified_tls over a TLS_INBAND upgrade is used; over a plaintext-only instance it is unused AND plaintext is refused.
    assert!(judge_endpoints(
        "store.main",
        "postgres",
        UNVERIFIED,
        &[ep(TLS_INBAND, "db:5432")]
    )
    .is_ok());
    config_text(judge_endpoints(
        "store.main",
        "postgres",
        UNVERIFIED,
        &[ep(TLS_NONE, "db:5432")],
    ));
    // Both bits over one TLS and one plaintext endpoint: both are used.
    assert!(judge_endpoints(
        "store.main",
        "postgres",
        Accept(3),
        &[ep(TLS_INBAND, "a:1"), ep(TLS_NONE, "b:2")]
    )
    .is_ok());
}

/// A refused request list, named by what is wrong with it.
type BadCase<'a> = (&'a str, Vec<(u32, u32, &'a [u8])>);

/// Test 10: the ENDPOINT records decode in answer order; more than 16, an over-long dest, an unknown op, an
/// egress class above 4, the retired bit 0x200, any stray flag bit or a dest that is not UTF-8 is INVALID, which
/// refuses CONFIG naming the instance.
#[test]
fn endpoint_record_decode() {
    let ok = decoded(&[
        (
            op::OPEN,
            TLS_INBAND | (egress::OPERATOR_INFRASTRUCTURE << 16),
            b"db:5432",
        ),
        (op::FETCH, TLS_REQUIRED, b"https://vault:8200/"),
    ])
    .unwrap();
    assert_eq!(
        ok,
        [
            ep(
                TLS_INBAND | (egress::OPERATOR_INFRASTRUCTURE << 16),
                "db:5432"
            ),
            DeclaredEndpoint {
                op: op::FETCH,
                flags: TLS_REQUIRED,
                dest: "https://vault:8200/".into()
            }
        ]
    );
    assert!(decoded(&[]).unwrap().is_empty());
    let sixteen: Vec<(u32, u32, &[u8])> = (0..16)
        .map(|_| (op::OPEN, TLS_REQUIRED, &b"h:1"[..]))
        .collect();
    assert_eq!(decoded(&sixteen).unwrap().len(), 16);
    let seventeen: Vec<(u32, u32, &[u8])> = (0..17)
        .map(|_| (op::OPEN, TLS_REQUIRED, &b"h:1"[..]))
        .collect();
    let long = vec![b'a'; 2_049];
    let max = vec![b'a'; 2_048];
    assert!(decoded(&[(op::OPEN, TLS_REQUIRED, &max[..])]).is_ok());
    let bad: [BadCase<'_>; 7] = [
        ("more than 16", seventeen),
        (
            "dest over 2,048 bytes",
            vec![(op::OPEN, TLS_REQUIRED, &long[..])],
        ),
        ("op", vec![(0xdead, TLS_REQUIRED, &b"h:1"[..])]),
        (
            "flags",
            vec![(op::OPEN, TLS_REQUIRED | (5 << 16), &b"h:1"[..])],
        ),
        ("flags", vec![(op::OPEN, TLS_REQUIRED | 0x200, &b"h:1"[..])]),
        (
            "flags",
            vec![(op::OPEN, TLS_REQUIRED | 0x4000_0000, &b"h:1"[..])],
        ),
        (
            "dest not UTF-8",
            vec![(op::OPEN, TLS_REQUIRED, &[0xffu8, 0xfe][..])],
        ),
    ];
    for (why, records) in bad {
        let text = config_text(decoded(&records).map(drop));
        assert!(
            text.starts_with("store.main: the plugin declared an invalid ENDPOINT (")
                && text.contains(why),
            "{why}: {text}"
        );
    }
}

/// KA-F34 (security): a declared endpoint on a cloud metadata host is refused at open for every plugin, by name,
/// by address and as a URL, whatever its TLS and whatever the instance accepts; an ordinary host is not.
#[test]
fn a_declared_cloud_metadata_endpoint_is_refused_at_open() {
    for dest in [
        "169.254.169.254:80",
        "metadata.google.internal:443",
        "https://169.254.169.254/latest/api/token",
        "http://metadata.google.internal/computeMetadata/v1/token",
        "[fe80::1]:443",
    ] {
        for accept in [VERIFIED, PLAINTEXT, UNVERIFIED] {
            let text = config_text(judge_endpoints(
                "auth.example",
                "oauth",
                accept,
                &[ep(TLS_REQUIRED, dest)],
            ));
            assert!(
                text.starts_with("BUSBAR-3132: auth.example (module oauth)"),
                "{dest}: {text}"
            );
            assert!(text.contains("cloud-metadata"), "{dest}: {text}");
        }
    }
    assert!(judge_endpoints(
        "auth.example",
        "oauth",
        VERIFIED,
        &[ep(TLS_REQUIRED, "https://api.example.com/token")]
    )
    .is_ok());
}

/// PLUGIN-URL-CREDENTIAL (core side): what `freeze_check_answer` runs on a CHECK answer, in its order, for every
/// kind alike: decode the ENDPOINT records, judge them, canonicalize each for the binder. The refusal text, or
/// `Ok` when the binder would be handed the endpoint.
fn declare(name: &str, module: &str, op: u32, flags: u32, dest: &str) -> Result<(), String> {
    let text = |r: Result<(), OpenError>| match r {
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(code, refused::R_CONFIG);
            Err(text)
        }
        Err(_) => panic!("refused, but not as CONFIG"),
        Ok(()) => Ok(()),
    };
    let declared = match decode_endpoints(&answer(&[(op, flags, dest.as_bytes())]), name) {
        Ok(d) => d,
        Err(e) => return text(Err(e)),
    };
    text(judge_endpoints(name, module, VERIFIED, &declared))?;
    for e in &declared {
        if busbar_ports::binder::NetworkEndpoint::new(e.op, e.flags, &e.dest).is_none() {
            return Err(format!(
                "{name}: CHECK declared an invalid network endpoint"
            ));
        }
    }
    Ok(())
}

/// PLUGIN-URL-CREDENTIAL (core side, binding ruling): a plugin hands core a destination with no userinfo. A
/// declared destination that holds userinfo, or an '@' after its authority would end, is refused at CHECK for
/// the named instance, before the binder is handed anything, with the one core text naming the rule and never
/// echoing the destination or the credential in it. The same destination without them is admitted, and so is a
/// percent-encoded `%40` in the path.
fn a_destination_with_userinfo_is_refused_at_check(name: &str, module: &str) {
    for (op, dest) in [
        (op::FETCH, "https://CANARY:s3kr1t@vault.example/v1/"),
        (op::FETCH, "https://CANARY@vault.example/v1/"),
        (op::FETCH, "https://CANARY/s3kr1t@vault.example/v1/"),
        (op::FETCH, "https://vault.example?CANARY@s3kr1t.example"),
        (op::FETCH, "https://vault.example#CANARY@s3kr1t.example"),
        (op::OPEN, "CANARY:s3kr1t@db.example:5432"),
    ] {
        let text = declare(name, module, op, TLS_REQUIRED, dest)
            .expect_err("a destination with userinfo or a later '@' is refused at CHECK");
        assert!(text.starts_with(&format!("{name}: ")), "{dest}: {text}");
        assert!(text.contains("userinfo"), "{dest}: {text}");
        assert!(
            !text.contains("CANARY") && !text.contains("s3kr1t") && !text.contains("example"),
            "{dest}: the refusal echoes the destination: {text}"
        );
    }
    for (op, dest) in [
        (op::FETCH, "https://vault.example/v1/"),
        (op::FETCH, "https://vault.example/v1/en%40vault.example/"),
        (op::FETCH, "https://vault.example/v1?x%40y"),
        (op::OPEN, "db.example:5432"),
    ] {
        assert_eq!(
            declare(name, module, op, TLS_REQUIRED, dest),
            Ok(()),
            "{dest}"
        );
    }
}

/// One test per kind. The loader's CHECK judgement takes no kind (every kind's open and dry run reach it through
/// `freeze_check_answer`), so each kind is named by an instance of that kind.
macro_rules! userinfo_refused_per_kind {
    ($($test:ident: $name:literal, $module:literal;)*) => {$(
        #[test]
        fn $test() {
            a_destination_with_userinfo_is_refused_at_check($name, $module);
        }
    )*};
}

userinfo_refused_per_kind! {
    store_destination_with_userinfo_is_refused_at_check: "store.main", "postgres";
    secret_destination_with_userinfo_is_refused_at_check: "secrets.vault", "vault";
    auth_destination_with_userinfo_is_refused_at_check: "auth.corp", "oauth";
    hook_destination_with_userinfo_is_refused_at_check: "hooks.wr", "webrequest";
    export_destination_with_userinfo_is_refused_at_check: "export.otel", "otlp";
    plane_destination_with_userinfo_is_refused_at_check: "plane.edge", "plane";
    transport_destination_with_userinfo_is_refused_at_check: "transport.tcp", "tcp";
}

/// H-MCP-AUTHZ §3.10, RED (entry not declared at check → config refusal): every `private_reach` entry must
/// be the origin of a FETCH or OPEN endpoint the check declares (exact authority and secure flag; the loopback
/// any-port form needs a declared target on its host), else the configuration is refused as BUSBAR-3166,
/// naming the instance, its module and the entry.
#[test]
fn a_private_reach_entry_the_check_does_not_declare_is_refused() {
    use busbar_ports::binder::ReachOrigin;
    let reach = |entries: &[&str]| -> Vec<ReachOrigin> {
        entries
            .iter()
            .map(|entry| ReachOrigin::parse(entry).expect("an origin"))
            .collect()
    };
    let fetch = |flags: u32, dest: &str| DeclaredEndpoint {
        op: op::FETCH,
        flags,
        dest: dest.into(),
    };
    let declared = [
        fetch(
            TLS_REQUIRED | (egress::PROVIDER << 16),
            "https://as.internal.test/token",
        ),
        fetch(
            TLS_REQUIRED | (egress::OPEN_WEB << 16),
            "https://member.internal.test:8443/mcp",
        ),
        fetch(
            TLS_NONE | (egress::PROVIDER << 16),
            "http://localhost:5555/cb",
        ),
        ep(TLS_REQUIRED, "db.internal.test:5432"),
    ];
    for admitted in [
        &[][..],
        &["https://as.internal.test"][..],
        &[
            "https://member.internal.test:8443",
            "https://db.internal.test:5432",
        ][..],
        &["http://localhost:5555"][..],
        &["http://localhost:*"][..],
    ] {
        assert!(
            judge_private_reach("auth.mcp", "oauth", &reach(admitted), &declared).is_ok(),
            "{admitted:?}"
        );
    }
    for refused in [
        "https://other.internal.test",
        "https://as.internal.test:444",
        "https://member.internal.test",
        "http://localhost:6000",
        "http://127.0.0.1:*",
        "https://localhost:*",
    ] {
        let text = config_text(judge_private_reach(
            "auth.mcp",
            "oauth",
            &reach(&["https://as.internal.test", refused]),
            &declared,
        ));
        assert!(
            text.starts_with(&format!(
                "BUSBAR-3166: auth.mcp (module oauth) sets private_reach entry `{}`",
                ReachOrigin::parse(refused).unwrap()
            )),
            "{text}"
        );
    }
}

/// An export instance's webhook URL that the endpoint judgement refuses is refused as CONFIG, naming the
/// instance and its module, before any open: plaintext (loopback and private hosts included) is BUSBAR-3160
/// unless the instance accepts it, and a cloud-metadata host is BUSBAR-3132 whatever it accepts. The refusal
/// does not disable the exporter: it refuses the configuration (`--validate` and boot).
#[test]
fn an_export_webhook_url_the_judgement_refuses_refuses_the_configuration_naming_the_instance() {
    for dest in [
        "http://127.0.0.1:8080/hook",
        "http://10.0.0.7/hook",
        "http://localhost/hook",
    ] {
        let text = config_text(judge_endpoints(
            "siem",
            "request-log-webhook",
            VERIFIED,
            &[ep(TLS_NONE, dest)],
        ));
        assert!(
            text.starts_with(&format!(
                "BUSBAR-3160: siem (module request-log-webhook) would connect to {dest} without TLS"
            )),
            "{dest}: {text}"
        );
        assert!(
            judge_endpoints(
                "siem",
                "request-log-webhook",
                PLAINTEXT,
                &[ep(TLS_NONE, dest)]
            )
            .is_ok(),
            "{dest}: the explicit plaintext acceptance admits it"
        );
    }
    let text = config_text(judge_endpoints(
        "siem",
        "request-log-webhook",
        PLAINTEXT,
        &[ep(TLS_NONE, "http://169.254.169.254/hook")],
    ));
    assert!(
        text.starts_with("BUSBAR-3132: siem (module request-log-webhook)"),
        "{text}"
    );
}
