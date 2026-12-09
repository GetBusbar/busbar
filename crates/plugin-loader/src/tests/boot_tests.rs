// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::path::PathBuf;
use std::sync::Arc;

use busbar_artifact_metadata::rendering::{write, ReadBlob};
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::plugin_settings::sugar_words::{SECTION_CONSUMED, SECTION_DECLARING};

use super::*;

fn doc(json: &str) -> serde_json::Value {
    serde_json::from_str(json).unwrap()
}

fn cand(kind: KindCode, name: &str, aliases: &[&str], sugar: &[&str], verbs: &[&str]) -> Candidate {
    Candidate {
        kind,
        name: name.into(),
        version: "1.0.0".into(),
        aliases: aliases.iter().map(|s| s.to_string()).collect(),
        sugar: sugar.iter().map(|s| s.to_string()).collect(),
        verbs: verbs.iter().map(|s| s.to_string()).collect(),
        selecting: Vec::new(),
        schemes: Vec::new(),
        needs: Vec::new(),
        stated: Vec::new(),
        origin: Origin::Dropped {
            file: format!("{name}.tar.gz"),
            bytes: Arc::new(Vec::new()),
        },
        disk: false,
        orders: true,
    }
}

fn picked(sel: &[Selected], cands: &[Candidate]) -> Vec<(String, String)> {
    sel.iter()
        .map(|s| (cands[s.candidate].name.clone(), s.instance.clone()))
        .collect()
}

/// The Statement rendering of a `kind` plugin `name` 1.0.0 stating `sections`, `secret_refs` and the
/// `extensions` blob (each list omitted when empty).
fn rendered(
    kind: KindCode,
    name: &str,
    sections: &[(&str, u32)],
    secret_refs: &[&str],
    extensions: &[u8],
) -> Vec<u8> {
    let mut st = stated(kind, name);
    st.sections = sections
        .iter()
        .map(|(section, flags)| ((*section).to_owned(), *flags))
        .collect();
    st.secret_refs = secret_refs.iter().map(|r| (*r).to_owned()).collect();
    if !extensions.is_empty() {
        st.extensions = octets(extensions);
    }
    render(&st)
}

/// The Statement rendering of a plane plugin `p` 1.0.0 stating `needs`.
fn rendered_needs(needs: Vec<ReadNeed>) -> Vec<u8> {
    let mut st = stated(KindCode::Plane, "p");
    st.needs = needs;
    render(&st)
}

/// The blob `fmt` with no flags and no bytes (`BLOB_ABSENT` is the absent blob).
fn empty_blob(fmt: u32) -> ReadBlob {
    ReadBlob {
        fmt,
        flags: 0,
        bytes: Vec::new(),
    }
}

/// The payload format word for opaque octets.
const BLOB_OCTETS: u32 = 3;

/// An octets blob carrying `bytes`.
fn octets(bytes: &[u8]) -> ReadBlob {
    ReadBlob {
        fmt: BLOB_OCTETS,
        flags: 0,
        bytes: bytes.to_vec(),
    }
}

/// The statement of a `kind` plugin `name` 1.0.0 with an in-flight bound of 1 and every list empty
/// (what the fixtures' plugins state unless a fixture sets a list).
fn stated(kind: KindCode, name: &str) -> Read {
    Read {
        mechanism_version: busbar_artifact_metadata::versions::MECHANISM.raw(),
        kind: kind as u32,
        kind_abi: 0,
        max_inflight: 1,
        name: name.into(),
        version: "1.0.0".into(),
        families: Vec::new(),
        diag_ids: Vec::new(),
        kind_tail_size: 0,
        kind_tail: Vec::new(),
        extensions: empty_blob(busbar_artifact_metadata::BLOB_ABSENT),
        secret_refs: Vec::new(),
        settings_schema: empty_blob(busbar_artifact_metadata::BLOB_ABSENT),
        marks: 0,
        mark_words: Vec::new(),
        rewrites: Vec::new(),
        sections: Vec::new(),
        needs: Vec::new(),
        target_from: String::new(),
        trust_from: String::new(),
        answers: Vec::new(),
        claims: Vec::new(),
        measurement_classes: Vec::new(),
    }
}

/// The canonical Statement rendering of `st`, by the writer the native renderer
/// (`crate::native_statement::render`) renders with.
fn render(st: &Read) -> Vec<u8> {
    write(st).unwrap()
}

/// A need stating only `transport` and `details` (every other field zero or empty).
fn need_with_details(transport: &str, details: ReadBlob) -> ReadNeed {
    ReadNeed {
        direction: 0,
        egress_class: 0,
        transport: transport.into(),
        auth: String::new(),
        target_from: String::new(),
        trust_from: String::new(),
        details,
        keep_response_headers: Vec::new(),
        timeout_ms: 0,
        keep_mode: 0,
        deny_response_headers: Vec::new(),
    }
}

/// `PluginRows`' slots over admitted dropped-in archives (their renderings are this file's).
#[path = "rows_tests.rs"]
mod rows_tests;

#[test]
fn uses_reads_each_class_of_root_key() {
    let u = Uses::of(&doc(r#"{
          "store": {"module": "mem"},
          "secrets": {"vaultish": {"addr": "https://v.example"}},
          "identity-providers": {"corp": {"module": "sso"}},
          "hooks": {"rank": {"module": "ranker"}},
          "export": {"metrics": {"module": "scrape"}},
          "providers": {"up": {"base_url": "wss://u.example/x", "api_key": {"envy": "K"}}},
          "tools": {}
        }"#));
    assert!(u.roots.contains("tools") && u.roots.contains("store"));
    assert_eq!(
        u.modules,
        vec![
            (KindCode::Store, "store".into(), "mem".into()),
            (KindCode::Secret, "vaultish".into(), "vaultish".into()),
            (KindCode::Auth, "corp".into(), "sso".into()),
            (KindCode::Hook, "rank".into(), "ranker".into()),
            (KindCode::Export, "metrics".into(), "scrape".into()),
        ]
    );
    assert!(
        u.refs.contains("envy"),
        "a one-key mapping is a reference: {:?}",
        u.refs
    );
    assert!(u.schemes.contains("wss") && u.schemes.contains("https"));
}

#[test]
fn select_follows_the_classes() {
    let u = Uses::of(&doc(
        r#"{"tools": {}, "export": {"metrics": {"module": "old-scrape"}, "logs": {"module": "file-sink"}},
            "providers": {"up": {"base_url": "https://u", "api_key": {"envy": "K"}}}}"#,
    ));
    let mut t = cand(KindCode::Transport, "tls-web", &[], &[], &[]);
    t.schemes = vec!["https".into()];
    let mut idle_t = cand(KindCode::Transport, "unix", &[], &[], &[]);
    idle_t.schemes = vec!["unix".into()];
    let cands = vec![
        cand(KindCode::Plane, "p-tools", &[], &[], &["tools"]),
        cand(KindCode::Plane, "p-agents", &[], &[], &["agents"]),
        cand(KindCode::Export, "scrape", &["old-scrape"], &[], &[]),
        cand(KindCode::Export, "file-sink", &[], &[], &[]),
        cand(KindCode::Export, "unused-sink", &[], &[], &[]),
        cand(KindCode::Secret, "envy-secret", &[], &["envy"], &[]),
        cand(KindCode::Secret, "filey", &[], &["filey"], &[]),
        t,
        idle_t,
    ];
    assert_eq!(
        picked(&select(&u, &cands), &cands),
        vec![
            ("p-tools".into(), "tools".into()),
            ("scrape".into(), "metrics".into()),
            ("file-sink".into(), "logs".into()),
            ("envy-secret".into(), "envy-secret".into()),
            ("tls-web".into(), "tls-web".into()),
        ]
    );
}

#[test]
fn a_module_of_another_kind_selects_nothing_and_the_first_candidate_answers() {
    let u = Uses::of(&doc(r#"{"hooks": {"h": {"module": "twin"}}}"#));
    let cands = vec![
        cand(KindCode::Export, "twin", &[], &[], &[]),
        cand(KindCode::Hook, "twin", &[], &[], &[]),
        cand(KindCode::Hook, "twin", &[], &[], &[]),
    ];
    let sel = select(&u, &cands);
    assert_eq!(
        sel,
        vec![Selected {
            candidate: 1,
            instance: "h".into()
        }]
    );
}

/// The rendering of a secret plugin `the-plugin` 1.0.0 with one alias rewrite, one sugar rewrite, a
/// declaring section `verb` and a consumed section `read-only`.
fn the_plugin_rendering() -> Vec<u8> {
    let mut st = stated(KindCode::Secret, "the-plugin");
    st.rewrites = vec![
        (
            busbar_contract::plugin_settings::sugar_words::REWRITE_ALIAS,
            "old".into(),
            String::new(),
        ),
        (
            busbar_contract::plugin_settings::sugar_words::REWRITE_SUGAR,
            "sug".into(),
            String::new(),
        ),
    ];
    st.sections = vec![
        ("verb".into(), SECTION_DECLARING),
        ("read-only".into(), SECTION_CONSUMED),
    ];
    render(&st)
}

#[test]
fn a_candidate_reads_its_facts_off_its_rendering() {
    let c = Candidate::from_rendering(
        the_plugin_rendering(),
        Some("manifest-alias"),
        Origin::Dropped {
            file: "f".into(),
            bytes: Arc::new(Vec::new()),
        },
    )
    .unwrap();
    assert_eq!(c.kind, KindCode::Secret);
    assert_eq!(c.name, "the-plugin");
    assert_eq!(
        c.aliases,
        vec!["old".to_string(), "manifest-alias".to_string()]
    );
    assert_eq!(c.sugar, vec!["sug".to_string()]);
    assert_eq!(c.verbs, vec!["verb".to_string()]);
    assert!(Candidate::from_rendering(
        b"not a rendering".to_vec(),
        None,
        Origin::Dropped {
            file: "f".into(),
            bytes: Arc::new(Vec::new())
        }
    )
    .is_err());
}

#[test]
fn a_dropped_transport_is_selected_by_the_claims_its_rendering_states() {
    let mut st = stated(KindCode::Transport, "sockets");
    st.claims = vec!["tele".into(), "teles".into()];
    let dropped = |st: &Read| {
        Candidate::from_rendering(
            render(st),
            None,
            Origin::Dropped {
                file: "sockets.tar.gz".into(),
                bytes: Arc::new(Vec::new()),
            },
        )
        .unwrap()
    };
    let c = dropped(&st);
    assert_eq!(c.schemes, vec!["tele".to_string(), "teles".to_string()]);
    let u = Uses::of(&doc(
        r#"{"providers": {"up": {"base_url": "teles://u.example"}}}"#,
    ));
    let cands = vec![c];
    assert_eq!(
        picked(&select(&u, &cands), &cands),
        vec![("sockets".to_string(), "sockets".to_string())]
    );

    let cands = vec![dropped(&Read {
        claims: Vec::new(),
        ..st
    })];
    assert!(select(&u, &cands).is_empty());
}

/// ABI-MECH: the pack tool's renderer stamps busbar-plugin-sdk's `versions::CORE` (the mechanism a
/// native stamp carries and `crates/busbar-plugin-sdk/abi.pin` pins), and admission reads back only that exact number: a
/// rendering stamped with the previous or the next mechanism is refused.
#[test]
fn a_rendering_stamped_with_another_mechanism_is_refused_and_core_is_admitted() {
    use busbar_plugin_sdk::versions::CORE;
    let stated = the_plugin_rendering();
    assert_eq!(
        stated[8..12],
        CORE.to_le_bytes(),
        "the renderer stamps CORE"
    );
    let stamped = |mechanism: u32| {
        let mut bytes = stated.clone();
        bytes[8..12].copy_from_slice(&mechanism.to_le_bytes());
        Candidate::from_rendering(
            bytes,
            None,
            Origin::Dropped {
                file: "f".into(),
                bytes: Arc::new(Vec::new()),
            },
        )
    };
    assert!(stamped(CORE).is_ok_and(|c| c.name == "the-plugin"));
    for wrong in [CORE - 1, CORE + 1] {
        let refused = stamped(wrong);
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("the current mechanism version")),
            "mechanism {wrong}: {:?}",
            refused.map(|c| c.name)
        );
    }
}

fn example_cdylib(name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("the test binary's path");
    let path = exe
        .parent()
        .and_then(|deps| deps.parent())
        .expect("the test binary sits in <profile>/deps")
        .join("examples")
        .join(format!(
            "{}{name}{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        ));
    if !path.exists() {
        crate::both_ways::missing(name, crate::both_ways::BUILD_EXAMPLES);
    }
    path
}

#[test]
#[should_panic(expected = "is not built: run")]
fn red_an_absent_example_cdylib_panics_with_its_build_command() {
    example_cdylib("no_such_example");
}

#[test]
fn a_dropped_plane_is_selected_by_a_section_that_selects_it() {
    use busbar_contract::plugin_settings::sugar_words::{SECTION_REQUIRED, SECTION_SELECTS};
    const SECTIONS: &[(&str, u32)] = &[
        ("pools", SECTION_DECLARING),
        ("providers", SECTION_CONSUMED | SECTION_REQUIRED),
        (
            "models",
            SECTION_CONSUMED | SECTION_REQUIRED | SECTION_SELECTS,
        ),
    ];
    let stated = rendered(KindCode::Plane, "routing-plane", SECTIONS, &[], &[]);
    let c = Candidate::from_rendering(
        stated,
        None,
        Origin::Dropped {
            file: "routing-plane.tar.gz".into(),
            bytes: Arc::new(Vec::new()),
        },
    )
    .unwrap();
    assert_eq!(c.verbs, vec!["pools".to_string()]);
    assert_eq!(c.selecting, vec!["models".to_string()]);
    let cands = vec![c];
    let direct = Uses::of(&doc(r#"{"providers": {}, "models": {}}"#));
    assert_eq!(plane_use(&direct, &cands[0]), Some("models"));
    assert_eq!(
        picked(&select(&direct, &cands), &cands),
        vec![("routing-plane".into(), "pools".into())],
        "selected by its selecting section, under its verb"
    );
    let pooled = Uses::of(&doc(r#"{"pools": {}}"#));
    assert_eq!(plane_use(&pooled, &cands[0]), Some("pools"));

    let catalog_only = Uses::of(&doc(r#"{"providers": {}}"#));
    assert_eq!(plane_use(&catalog_only, &cands[0]), None);
    assert!(select(&catalog_only, &cands).is_empty());
}

fn need(direction: u32, transport: &str, target_from: &str) -> ReadNeed {
    ReadNeed {
        direction,
        egress_class: 0,
        transport: transport.into(),
        auth: String::new(),
        target_from: target_from.into(),
        trust_from: String::new(),
        details: busbar_contract::rendering::ReadBlob {
            fmt: 0,
            flags: 0,
            bytes: Vec::new(),
        },
        timeout_ms: 0,
        keep_mode: busbar_contract::conn::codes::KEEP_NAMED,
        keep_response_headers: Vec::new(),
        deny_response_headers: Vec::new(),
    }
}

fn listening(kind: KindCode, name: &str, verbs: &[&str], needs: Vec<ReadNeed>) -> Candidate {
    Candidate {
        needs,
        ..cand(kind, name, &[], &[], verbs)
    }
}

fn sel(candidate: usize, instance: &str) -> Selected {
    Selected {
        candidate,
        instance: instance.into(),
    }
}

use busbar_contract::conn::codes::DIRECTION_OUTBOUND;

#[test]
fn inbound_needs_are_collected_with_their_binds_from_instance_settings() {
    let d = doc(r#"{
        "agents": {"ingress": {"edge": {"listen": "127.0.0.1:9443",
            "tls": {"cert": {"module":"source","settings":{"id":"c"}}, "key": {"module":"source","settings":{"id":"k"}}}}}},
        "export": {"scrape": {"module": "sink",
            "settings": {"serve": {"listen": "0.0.0.0:9100", "max_conns": 8}}}}
    }"#);
    let cands = vec![
        listening(
            KindCode::Plane,
            "p1",
            &["agents"],
            vec![
                need(DIRECTION_OUTBOUND, "scheme-c", ""),
                need(DIRECTION_INBOUND, "scheme-a", "ingress.edge"),
            ],
        ),
        listening(
            KindCode::Export,
            "sink",
            &[],
            vec![need(DIRECTION_INBOUND, "scheme-b", "serve")],
        ),
        listening(
            KindCode::Plane,
            "unused",
            &["tools"],
            vec![need(DIRECTION_INBOUND, "scheme-b", "nowhere")],
        ),
    ];
    let got = inbound(
        &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
        &d,
        &cands,
        &[sel(0, "agents"), sel(1, "scrape")],
        Vec::new(),
    )
    .unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(
        got[0].owner,
        BindOwner::Need {
            instance: "agents".into(),
            kind: KindCode::Plane,
            need: 1,
        },
        "the need's index in its Statement"
    );
    assert_eq!(got[0].transport, "scheme-a");
    assert_eq!(got[0].at, "agents.ingress.edge");
    assert_eq!(got[0].listen, "127.0.0.1:9443".parse().unwrap());
    assert_eq!(
        got[0].max_conns,
        u64::MAX,
        "unset: the host derives the cap from its open-files limit"
    );
    assert_eq!(
        got[0].tls,
        Some(serde_json::from_value(doc(r#"{"cert": {"module":"source","settings":{"id":"c"}}, "key": {"module":"source","settings":{"id":"k"}}}"#)).unwrap()),
        "TLS carries typed references which resolve at stage 3f"
    );
    assert_eq!(got[1].at, "export.scrape.settings.serve");
    assert_eq!(got[1].max_conns, 8);
    assert_eq!(got[1].tls, None);
}

#[test]
fn red_an_inbound_need_without_a_usable_bind_is_refused_by_its_setting() {
    let one = |settings: &str, target_from: &str| {
        let d = doc(&format!(r#"{{"agents": {settings}}}"#));
        let c = vec![listening(
            KindCode::Plane,
            "p1",
            &["agents"],
            vec![need(DIRECTION_INBOUND, "scheme-a", target_from)],
        )];
        inbound(
            &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
            &d,
            &c,
            &[sel(0, "agents")],
            Vec::new(),
        )
        .unwrap_err()
    };
    assert!(one("{}", "").contains("names no settings block"));
    assert_eq!(
        one("{}", "ingress"),
        "agents.ingress: not set; an inbound listener needs `listen`"
    );
    assert_eq!(
        one(r#"{"ingress": {}}"#, "ingress"),
        "agents.ingress.listen: not set"
    );
    assert_eq!(
        one(r#"{"ingress": {"listen": "localhost"}}"#, "ingress"),
        "agents.ingress.listen: not an ip:port address"
    );
    assert_eq!(
        one(
            r#"{"ingress": {"listen": "127.0.0.1:1", "max_conns": 0}}"#,
            "ingress"
        ),
        "agents.ingress.max_conns: not a positive whole number"
    );
}

#[test]
fn red_two_listeners_on_one_address_are_refused() {
    let d = doc(r#"{
        "agents": {"a": {"listen": "0.0.0.0:9000"}, "b": {"listen": "127.0.0.1:9000"}}
    }"#);
    let c = vec![listening(
        KindCode::Plane,
        "p1",
        &["agents"],
        vec![
            need(DIRECTION_INBOUND, "scheme-a", "a"),
            need(DIRECTION_INBOUND, "scheme-b", "b"),
        ],
    )];
    assert_eq!(
        inbound(
            &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
            &d,
            &c,
            &[sel(0, "agents")],
            Vec::new()
        )
        .unwrap_err(),
        "agents.b.listen: 127.0.0.1:9000 is already taken by `agents.a.listen`"
    );
    let d = doc(r#"{"agents": {"a": {"listen": "127.0.0.1:8080"}}}"#);
    let c = vec![listening(
        KindCode::Plane,
        "p1",
        &["agents"],
        vec![need(DIRECTION_INBOUND, "scheme-a", "a")],
    )];
    let root = vec![InboundBind {
        owner: BindOwner::Root,
        transport: String::new(),
        at: "listen".into(),
        listen: "0.0.0.0:8080".parse().unwrap(),
        tls: None,
        max_conns: u64::MAX,
    }];
    assert_eq!(
        inbound(
            &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
            &d,
            &c,
            &[sel(0, "agents")],
            root
        )
        .unwrap_err(),
        "agents.a.listen: 127.0.0.1:8080 is already taken by `listen`"
    );
    let d = doc(r#"{"agents": {"a": {"listen": "127.0.0.1:0"}, "b": {"listen": "127.0.0.1:0"}}}"#);
    let c = vec![listening(
        KindCode::Plane,
        "p1",
        &["agents"],
        vec![
            need(DIRECTION_INBOUND, "scheme-a", "a"),
            need(DIRECTION_INBOUND, "scheme-b", "b"),
        ],
    )];
    assert_eq!(
        inbound(
            &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
            &d,
            &c,
            &[sel(0, "agents")],
            Vec::new()
        )
        .unwrap()
        .len(),
        2,
        "port 0 asks for a free one and never collides"
    );
}

#[test]
fn a_candidate_carries_its_statements_needs() {
    use busbar_contract::conn::codes::KEEP_NAMED;
    let needs = vec![ReadNeed {
        direction: DIRECTION_INBOUND,
        egress_class: 0,
        transport: "scheme-a".into(),
        auth: String::new(),
        target_from: "ingress".into(),
        trust_from: String::new(),
        details: empty_blob(0),
        keep_response_headers: Vec::new(),
        timeout_ms: 0,
        keep_mode: KEEP_NAMED,
        deny_response_headers: Vec::new(),
    }];
    let c = Candidate::from_rendering(
        rendered_needs(needs),
        None,
        Origin::Dropped {
            file: "f".into(),
            bytes: Arc::new(Vec::new()),
        },
    )
    .unwrap();
    assert_eq!(
        c.needs,
        vec![need(DIRECTION_INBOUND, "scheme-a", "ingress")]
    );
}

struct Resolver;

impl busbar_contract::secret::SecretResolve for Resolver {
    fn resolve(
        &self,
        r: &busbar_contract::secret_ref::SecretRef,
    ) -> Result<busbar_contract::redacted::Secret<Vec<u8>>, String> {
        let admitted: busbar_contract::secret_ref::SecretRef = serde_json::from_value(
            serde_json::json!({"module":"ready-secret-source", "settings":{"slot":"available"}}),
        )
        .unwrap();
        if r == &admitted {
            Ok(busbar_contract::redacted::Secret::new(b"s3cret".to_vec()))
        } else {
            Err(format!("{} is not set", r.describe()))
        }
    }

    fn resolve_string(
        &self,
        r: &busbar_contract::secret_ref::SecretRef,
    ) -> Result<busbar_contract::redacted::Secret<String>, String> {
        self.resolve(r)?
            .into_text()
            .map_err(|e| format!("{} is not text: {e:?}", r.describe()))
    }
}

#[test]
fn a_literal_at_a_wildcard_declared_secret_path_is_refused_as_an_exact_one_is() {
    let scope = busbar_contract::config_time::ConfigScope::config_time();
    for (keys, block, at) in [
        (
            vec!["client_secret".to_string()],
            doc(r#"{"client_secret": "pasted-pw-7b"}"#),
            "settings.client_secret",
        ),
        (
            vec!["hosts.*.password".to_string()],
            doc(r#"{"hosts": [{"password": "pasted-pw-7b"}]}"#),
            "settings.hosts.0.password",
        ),
    ] {
        let block = busbar_contract::plugin_settings::ResolvedSettings::from(block);
        let Err(e) = busbar_contract::auth_calls::prepare_references(
            &block,
            &keys,
            &busbar_contract::secret_ref::Sugars::default(),
            "test-owner",
            "settings",
            &Resolver,
            &scope,
        ) else {
            panic!("a literal at {at} refuses");
        };
        assert!(
            e.starts_with(&format!("{at}: not a secret reference")),
            "{at}: {e}"
        );
        assert!(!e.contains("pasted-pw-7b"), "the value is echoed: {e}");
    }
}

#[test]
fn a_dropped_listener_binding_selects_its_exact_declared_claim_without_a_url() {
    use busbar_contract::transport::listener_bindings::EXT_LISTENER_BINDINGS;
    let read_candidate = |binding: &[u8]| {
        let extensions = busbar_contract::extensions::encode(&[(EXT_LISTENER_BINDINGS, binding)]);
        let mut st = stated(KindCode::Transport, "foreign-listener");
        st.claims = vec!["foreign-wire".into()];
        st.extensions = octets(&extensions);
        Candidate::from_rendering(
            render(&st),
            None,
            Origin::Dropped {
                file: "foreign-listener.tar.gz".into(),
                bytes: Arc::new(Vec::new()),
            },
        )
    };
    let candidate = read_candidate(br#"[{"slot":"listen","claim":"foreign-wire"}]"#).unwrap();
    assert!(candidate.serves(&Uses::default()));
    let candidates = [candidate];
    assert_eq!(select(&Uses::default(), &candidates).len(), 1);
    let unrelated = read_candidate(br#"[{"slot":"another-slot","claim":"foreign-wire"}]"#).unwrap();
    assert!(!unrelated.serves(&Uses::default()));
    assert!(read_candidate(br#"[{"slot":"listen","claim":"undeclared"}]"#).is_err());
    assert!(read_candidate(br#"[{"slot":"listen","claim":"foreign-wire","priority":0}]"#).is_err());
}

/// PROOF-093-A:5. A plane the configuration does not use is never opened and refuses nothing: a dropped-in,
/// signed and trusted plane whose bytes are not a library (opening them would refuse) is admitted by the scan
/// and the registry build refuses nothing; selection does not pick it for a configuration without its verb;
/// and the admission the native boot runs over every scanned row refuses it at the stamp scan with nothing
/// staged for opening. Once the configuration carries its verb it is picked (the fixture is reachable).
#[test]
fn a_plane_config_does_not_use_is_never_opened() {
    const NOT_A_LIBRARY: &[u8] = b"not a library: opening this refuses the load";
    let dir = rows_tests::scratch("unused-plane");
    rows_tests::drop_signed(
        &dir,
        &crate::test_native::test_key(),
        "unused-plane.tar.gz",
        crate::sign::Manifest {
            name: "unused-plane".into(),
            alias: "unused-plane-alias".into(),
            kind: "plane".into(),
            version: "1.0.0".into(),
            publisher: crate::test_native::TEST_PUBLISHER.into(),
            abi_version: crate::supported_abi("plane").expect("the engine loads planes"),
            ..crate::sign::Manifest::default()
        },
        NOT_A_LIBRARY,
    );
    let staged = crate::stage::STAGED_HERE.with(std::cell::Cell::get);
    let policy = rows_tests::trusting(&["unused-plane"]);
    let registry = registry(
        Build {
            scan: Some(Scan {
                policy: policy.clone(),
                data_dir: None,
                dir: Some(&dir),
            }),
        },
        &mut |_| {},
    )
    .expect("a plane the configuration does not use refuses nothing");
    let row = registry
        .resolve("unused-plane")
        .expect("the scan admits the dropped-in plane");
    assert_eq!(row.lib_bytes.as_slice(), NOT_A_LIBRARY);
    let cands = vec![Candidate {
        origin: Origin::Dropped {
            file: row.file.clone(),
            bytes: Arc::clone(&row.lib_bytes),
        },
        ..cand(KindCode::Plane, "unused-plane", &[], &[], &["unused"])
    }];
    for config in [
        r#"{"providers": {}}"#,
        r#"{"tools": {}, "models": {}, "export": {"m": {"module": "unused-plane"}}}"#,
    ] {
        assert!(
            select(&Uses::of(&doc(config)), &cands).is_empty(),
            "{config}: the unused plane is not selected"
        );
    }
    #[cfg(target_os = "linux")]
    {
        let refused = crate::admit::admit_bytes(&row.lib_bytes, &row.manifest, &policy)
            .expect_err("bytes that are not an image are never admitted");
        assert_eq!(
            refused.code,
            crate::refusal::RefusalCode::StampMissing,
            "refused before any open: {refused}"
        );
    }
    assert_eq!(
        crate::stage::STAGED_HERE.with(std::cell::Cell::get),
        staged,
        "nothing was staged for opening"
    );
    assert_eq!(
        picked(
            &select(&Uses::of(&doc(r#"{"unused": {}}"#)), &cands),
            &cands
        ),
        vec![("unused-plane".to_string(), "unused".to_string())],
        "a configuration carrying its verb selects it"
    );
    std::fs::remove_dir_all(dir).expect("remove the scratch directory");
}

/// THREAT_MODEL.md:256-258 (T9 off by default): with `plugins.enabled` false nothing in the plugins
/// directory is read. The root's boot passes `Scan { dir: None, .. }` then (`root/boot.rs`
/// `scanned_registry`: `plugins.enabled.then_some(..)`), and the registry it builds over a
/// directory holding a signed, trusted plugin archive admits no row and notes the subsystem off,
/// never a scan; the same build with `dir: Some(that directory)` admits the archive (the fixture
/// is reachable).
#[test]
fn with_plugins_off_the_registry_scans_nothing_and_admits_no_dropped_in_plugin() {
    let dir = rows_tests::scratch("plugins-off");
    rows_tests::drop_signed(
        &dir,
        &crate::test_native::test_key(),
        "off-plane.tar.gz",
        crate::sign::Manifest {
            name: "off-plane".into(),
            alias: "off-plane-alias".into(),
            kind: "plane".into(),
            version: "1.0.0".into(),
            publisher: crate::test_native::TEST_PUBLISHER.into(),
            abi_version: crate::supported_abi("plane").expect("the engine loads planes"),
            ..crate::sign::Manifest::default()
        },
        b"off-plane: library bytes this test never opens",
    );
    let policy = rows_tests::trusting(&["off-plane"]);

    let (mut off, mut scanned) = (0usize, 0usize);
    let disabled = registry(
        Build {
            scan: Some(Scan {
                policy: policy.clone(),
                data_dir: None,
                dir: None,
            }),
        },
        &mut |note| match note {
            Note::Off => off += 1,
            Note::Scanned(_) => scanned += 1,
            _ => {}
        },
    )
    .expect("with plugins off the registry builds");
    assert!(
        disabled.loadable().is_empty() && disabled.skipped().is_empty(),
        "with plugins off no row is admitted or even described: {disabled:?}"
    );
    assert!(disabled.resolve("off-plane").is_none());
    assert_eq!(
        (off, scanned),
        (1, 0),
        "with plugins off the subsystem is noted off and the directory is never scanned"
    );

    let (mut off, mut scanned) = (0usize, 0usize);
    let enabled = registry(
        Build {
            scan: Some(Scan {
                policy,
                data_dir: None,
                dir: Some(&dir),
            }),
        },
        &mut |note| match note {
            Note::Off => off += 1,
            Note::Scanned(_) => scanned += 1,
            _ => {}
        },
    )
    .expect("with plugins on the same directory scans");
    assert!(
        enabled.resolve("off-plane").is_some(),
        "the same directory scanned with plugins on admits the dropped-in archive"
    );
    assert_eq!((off, scanned), (0, 1));
    std::fs::remove_dir_all(dir).expect("remove the scratch directory");
}

/// A native-stamped store image `name` at `version`: only its stamp, which is all the scan reads.
fn stamped_store(name: &str, version: &str) -> Vec<u8> {
    busbar_plugin_sdk::stamp::emit(&busbar_plugin_sdk::stamp::Spec {
        kind: busbar_plugin_sdk::types::KindCode::Store,
        kind_abi: busbar_plugin_sdk::versions::STORE,
        kind_minor: busbar_plugin_sdk::versions::STORE_MINOR,
        layout: busbar_plugin_sdk::kinds::store::store::FP,
        out_of_process: false,
        engine_min: None,
        engine_max: None,
        name,
        version,
        build_id: None,
        crypto: "host",
    })
    .0
    .to_vec()
}

/// The signed native manifest of [`stamped_store`] `name` answering `words` (its alias first).
fn native_store(name: &str, version: &str, words: &[&str]) -> crate::sign::Manifest {
    crate::sign::Manifest {
        name: name.into(),
        alias: words[0].into(),
        former_names: words.iter().map(|w| (*w).to_string()).collect(),
        kind: "store".into(),
        version: version.into(),
        publisher: crate::test_native::TEST_PUBLISHER.into(),
        abi_version: busbar_plugin_sdk::versions::STORE,
        ..crate::sign::Manifest::default()
    }
}

/// PROOF-093-A:25 (SECRET-SHORTHAND-BOOT §3.10 G4 on the native path). A claim conflict (an identity or a
/// `former_names` word answered twice) names where each claimant comes from, so the operator knows which archive
/// to remove: both archives' files when both are dropped in, `linked` for an image this build compiles in.
#[test]
fn a_claim_conflict_names_both_files() {
    use crate::admit::Signer;
    use crate::instance::{Ceilings, Described, ImagesBuilder, SlotTable};
    use crate::refusal::RefusalCode;

    // The scan: two dropped-in native archives answering one identity, then one former name.
    for (tag, first, second) in [
        (
            "identity",
            ("same-owner", "1.0.0", vec!["first-alias"]),
            ("same-owner", "1.1.0", vec!["second-alias"]),
        ),
        (
            "word",
            ("first-owner", "1.0.0", vec!["first-alias", "shared-word"]),
            ("second-owner", "1.0.0", vec!["second-alias", "shared-word"]),
        ),
    ] {
        let dir = rows_tests::scratch(&format!("claim-{tag}"));
        for (file, (name, version, words)) in [
            ("first-claim.tar.gz", &first),
            ("second-claim.tar.gz", &second),
        ] {
            rows_tests::drop_signed(
                &dir,
                &crate::test_native::test_key(),
                file,
                native_store(name, version, words),
                &stamped_store(name, version),
            );
        }
        let refused = crate::scan_and_validate(&dir, &rows_tests::trusting(&[first.0, second.0]))
            .err()
            .unwrap_or_else(|| panic!("{tag}: two archives answering one word never both load"));
        assert_eq!(refused.len(), 1, "{tag}: one conflict: {refused:?}");
        assert!(
            refused[0].contains("first-claim.tar.gz") && refused[0].contains("second-claim.tar.gz"),
            "{tag}: the conflict names both archives: {}",
            refused[0]
        );
        std::fs::remove_dir_all(dir).expect("remove the scratch directory");
    }

    // The admission: a dropped-in image answering a word an admitted image already answers to.
    let described = || Described {
        kind: busbar_plugin_sdk::types::KindCode::Store,
        methods: 0,
        facts: 0,
        items: Vec::new(),
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    };
    let dropped = || Signer::Dropped {
        verdict: crate::sign::Verdict::Trusted {
            publisher: crate::test_native::TEST_PUBLISHER.into(),
            first_party: false,
        },
        proof: busbar_artifact_metadata::rows::Verification::default(),
    };
    for (owner, owner_signer, owner_file) in [
        ("compiled-owner", Signer::Linked, "linked"),
        ("first-owner", dropped(), "first-owner.tar.gz"),
    ] {
        let mut images = ImagesBuilder::new(
            &crate::host_fns::HOST,
            Arc::new(SlotTable::new()),
            Ceilings::DEFAULT,
        );
        images
            .admit_described(
                owner,
                &[0; 64],
                &[format!("{owner}-alias").as_str(), "shared-word"],
                owner_signer,
                described(),
            )
            .expect("the first claimant admits");
        for words in [
            vec!["claimant-alias", "shared-word"],
            vec!["claimant-alias", owner],
        ] {
            let refused = images
                .admit_described("claimant", &[0; 64], &words, dropped(), described())
                .expect_err("a second image answering an admitted word is refused");
            assert_eq!(refused.code, RefusalCode::NameConflict);
            // What the native boot prints for it (`root::boot::images::prepare`).
            let line = claim_conflict(&refused, &dropped(), &images, &|identity| {
                Some(format!("{identity}.tar.gz"))
            });
            assert!(
                line.contains("claimant.tar.gz") && line.contains(owner_file),
                "{owner} {words:?}: the conflict names both claimants' origins: {line}"
            );
        }
    }
}

/// I15: `Need::details` is reserved. No transport reads it, so a plugin's Statement that puts
/// anything there (bytes, a format or flags) is refused when its needs are admitted; the zero
/// blob every `Need` constructor makes is admitted.
#[test]
fn a_need_that_states_details_is_refused_and_a_zero_one_is_admitted() {
    let with_bytes = vec![need_with_details("scheme-a", octets(b"opaque"))];
    let with_format = vec![need_with_details("scheme-a", empty_blob(BLOB_OCTETS))];
    let zero = vec![need_with_details(
        "scheme-a",
        empty_blob(busbar_artifact_metadata::BLOB_ABSENT),
    )];
    let admitted = |needs: Vec<ReadNeed>| {
        Candidate::from_rendering(
            rendered_needs(needs),
            None,
            Origin::Dropped {
                file: "f".into(),
                bytes: Arc::new(Vec::new()),
            },
        )
    };
    for (case, needs) in [("bytes", with_bytes), ("a format", with_format)] {
        let refused = admitted(needs).map(|c| c.name);
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("need 0") && why.contains("details")),
            "a need whose details carry {case} is refused: {refused:?}"
        );
    }
    let c = admitted(zero).expect("a need with zero details is admitted");
    assert_eq!(c.needs.len(), 1);
}
