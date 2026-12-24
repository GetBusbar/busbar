// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-LOADER-JUDGEMENT: what the plugin loader accepts on an image's word. Which secret sources may authorize
//! operator private reach, which answers count against an instance's breaker, which describes and settings
//! schemas are refused, and how the `secrets:` block and a plane's section key are read.

use busbar_contract::json;
use busbar_plugin_loader::boot::{listener_settings, Uses};
use busbar_plugin_loader::instance::plane_sections::{plane_sections, InstanceNameRefusal};
use busbar_plugin_loader::settings_schema::validate_secret_fields;
use busbar_plugin_sdk::fail::{CallError, Fail, FaultReason};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::Out;
use busbar_plugin_sdk::types::{Bytes, KindCode};
use busbar_plugin_test::suites::harness::{Harness, OpenError};
use busbar_plugin_test::{call_cx, FakeNeeds};
use busbar_ports::hook::{HookCall, HookView};
use busbar_ports::plane::PlaneIn;
use busbar_ports::PortError;

use crate::ref_secret;

/// An auth whose one endpoint is a loopback address the operator must name at `/url`, a reference position.
mod reach_fixture {
    use super::*;
    use busbar_plugin_sdk::need::egress;
    use busbar_plugin_sdk::records::endpoint_purpose;

    pub const ENDPOINT: &str = "https://127.0.0.1:9443";

    pub struct Fixture;
    impl Open for Fixture {
        async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_: &Host, _: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            ends.fetch(ENDPOINT, egress::LOOPBACK_ALLOWED);
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#)
                .ref_path("/url")
                .endpoint_path(endpoint_purpose::FETCH, "/url");
        }
    }
    impl busbar_plugin_sdk::Auth for Fixture {}
    busbar_plugin_sdk::plugin!(Auth, Fixture, name: "fixture-judged-reach");
}

fn open_reaching(config: &[u8]) -> Result<(), OpenError> {
    let mut needs = FakeNeeds::new();
    needs.secret("/url", reach_fixture::ENDPOINT.as_bytes());
    Harness::admit_all(
        &[reach_fixture::PLUGIN.plugin(), ref_secret::PLUGIN.plugin()],
        needs,
    )
    .expect("the fixtures are admitted")
    .open("reach", config)
    .map(drop)
}

/// The binder resolves a reference at a `D_REF_PATH` before the reach is judged. The resolved text authorizes
/// private reach only when the reference's source is an image that may.
#[test]
fn a_resolved_reference_authorizes_private_reach_only_from_a_trusted_source() {
    open_reaching(br#"{"url":{"module":"reference-secret","settings":{}}}"#)
        .expect("a compiled-in secret source may name the endpoint");

    let refused = open_reaching(br#"{"url":{"module":"no-such-source","settings":{}}}"#)
        .expect_err("a source no admitted image answers to authorizes nothing");
    assert!(
        matches!(&refused, OpenError::Config { text, .. } if text.contains("BUSBAR-3164")),
        "{refused:?}"
    );
}

/// A hook whose every answer frames but holds a verdict no hook may give.
mod malformed_hook {
    use super::*;
    use busbar_plugin_sdk::hook::{self, Verdict};
    use busbar_plugin_sdk::records::Writer as _;

    pub struct Fixture;
    impl Open for Fixture {
        async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            let mut points = [0u8; 8];
            points[..4].copy_from_slice(&(1u32 << hook::POINT_NOTIFY).to_le_bytes());
            d.schema(r#"{"type":"object"}"#)
                .methods(hook::M_ON)
                .item(hook::tag::D_POINTS, &points);
        }
    }
    impl busbar_plugin_sdk::Hook for Fixture {
        fn on(&self, _: &Host, _: u32, _: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            let verdict = Verdict {
                verb: u32::MAX,
                reject_status: 0,
            };
            out.put_pod(hook::tag::VERDICT, &verdict)
                .map_err(Fail::from)
        }
    }
    busbar_plugin_sdk::plugin!(Hook, Fixture, name: "fixture-malformed-hook");
}

#[test]
fn a_malformed_kind_answer_counts_against_the_instance() {
    const NAME: &str = "judged-malformed-hook";
    let h = Harness::admit(malformed_hook::PLUGIN.plugin(), FakeNeeds::new())
        .expect("the fixture is admitted");
    let port = h.open_hook(NAME, b"{}").expect("opens");
    let faults = || {
        let process = busbar_plugin_loader::test_host::shared_process().expect("process");
        let views = process.slots().breakers();
        let view = views.iter().find(|view| &*view.instance == NAME);
        view.expect("the open instance has a breaker").err
    };
    assert_eq!(faults(), 0);
    let view = HookView {
        signals: &[],
        fields: &[],
        candidates: &[],
        budgets: &[],
        conversation: None,
        content_type: None,
        body: None,
        identity: None,
    };
    let cx = call_cx(std::time::Duration::from_secs(30));
    let answer = match port.on(cx, busbar_plugin_sdk::hook::POINT_NOTIFY, &view) {
        HookCall::Done(answer) => answer.map(drop),
        HookCall::Io(future) => h.block_on(future).map(drop),
    };
    assert!(
        matches!(answer, Err(PortError::Call(CallError::Fault(_)))),
        "{answer:?}"
    );
    assert_eq!(faults(), 1, "the refused answer is charged once");
}

/// A plane whose `request` writes a whole local answer but neither keeps a session nor says it closed one.
mod tokenless_plane {
    use super::*;
    use busbar_plugin_sdk::plane::{self, tag, PlaneReq, Target};
    use busbar_plugin_sdk::records::Writer as _;

    pub struct Fixture;
    impl Open for Fixture {
        async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
        }
    }
    impl busbar_plugin_sdk::Plane for Fixture {
        type Session = ();
        fn request(
            &self,
            _: &Host,
            _: &PlaneReq<'_>,
            _: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let respond = plane::Respond {
                status: 200,
                flags: 0,
            };
            out.put_pod(tag::RESPOND, &respond)?;
            out.put(tag::BODY, b"local")?;
            out.put(tag::END, b"")?;
            out.mark_session_closed();
            Ok(())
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
    busbar_plugin_sdk::plugin!(Plane, Fixture, name: "fixture-tokenless-plane");
}

#[test]
fn an_opener_answer_that_disagrees_with_its_token_delivers_nothing() {
    let h = Harness::admit(tokenless_plane::PLUGIN.plugin(), FakeNeeds::new())
        .expect("the fixture is admitted");
    let port = h.open_plane("judged-tokenless", b"{}").expect("opens");
    let request = PlaneIn {
        route: 1,
        flags: 0,
        auth: 0,
        method: "POST",
        path: "/v1/op",
        query: "",
        headers: &[],
        identity: &[],
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    };
    let mut delivered = 0usize;
    let answer = port
        .request(&request, b"", &mut |_| delivered += 1)
        .map(drop);
    assert_eq!(
        answer,
        Err(PortError::Call(CallError::Fault(FaultReason::Panic)))
    );
    assert_eq!(delivered, 0, "a refused answer has no effect");
}

/// One auth fixture per describe item an admission must refuse.
macro_rules! refused_describe {
    ($module:ident, $name:literal, $describe:expr) => {
        mod $module {
            use super::*;
            pub struct Fixture;
            impl Open for Fixture {
                async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
                    Ok(Self)
                }
                fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
                    Ok(())
                }
                fn describe(d: &mut Describe<'_>) {
                    let describe: fn(&mut Describe<'_>) = $describe;
                    d.schema(r#"{"type":"object"}"#);
                    describe(d);
                }
            }
            impl busbar_plugin_sdk::Auth for Fixture {}
            busbar_plugin_sdk::plugin!(Auth, Fixture, name: $name);
        }
    };
}

refused_describe!(short_ceiling, "fixture-short-ceiling", |d| {
    d.item(busbar_plugin_sdk::records::tag::D_CEILING, b"short");
});
refused_describe!(short_max_out, "fixture-short-max-out", |d| {
    d.item(busbar_plugin_sdk::records::tag::D_MAX_OUT, b"short");
});
refused_describe!(short_style_flags, "fixture-short-style-flags", |d| {
    d.item(busbar_plugin_sdk::auth::tag::D_STYLE_FLAGS, b"s");
});
refused_describe!(repeated_label, "fixture-repeated-label", |d| {
    let counter = busbar_plugin_sdk::records::metric::MX_COUNTER;
    d.metric(1, counter, "calls_total", "calls", &["route", "route"]);
});

#[test]
fn a_malformed_describe_item_refuses_the_image() {
    for (plugin, field) in [
        (short_ceiling::PLUGIN.plugin(), "describe.ceiling"),
        (short_max_out::PLUGIN.plugin(), "describe.max_out"),
        (short_style_flags::PLUGIN.plugin(), "describe.style_flags"),
        (repeated_label::PLUGIN.plugin(), "describe.metric"),
    ] {
        match Harness::admit(plugin, FakeNeeds::new()) {
            Err(refusal) => assert_eq!(refusal.field, field, "{refusal:?}"),
            Ok(_) => panic!("an image with a malformed {field} item was admitted"),
        }
    }
}

fn schema(text: &str) -> Result<(), String> {
    validate_secret_fields(&json::parse_value(text.as_bytes()).expect("the case is JSON"))
}

#[test]
fn a_settings_schema_reference_is_an_rfc_6901_pointer() {
    schema(
        r##"{"$defs":{"group":{"$defs":{"inner":{"type":"string"}}},"a/b":{"type":"string"}},
            "properties":{"x":{"$ref":"#/$defs/group/$defs/inner"},"y":{"$ref":"#/$defs/a~1b"}}}"##,
    )
    .expect("nested and escaped local pointers resolve");
    schema(r##"{"properties":{"x":{"$ref":"#/$defs/missing"}}}"##)
        .expect_err("a pointer to nothing is refused");
}

#[test]
fn a_draft_07_dependency_schema_is_held_to_the_secret_rules() {
    let refused = schema(
        r#"{"properties":{"mode":{"type":"string"}},
            "dependencies":{"mode":{"properties":{"api_key":{"type":"string"}}}}}"#,
    )
    .expect_err("an unmarked credential field under `dependencies` is refused");
    assert!(refused.contains("api_key"), "{refused}");
    schema(
        r#"{"properties":{"mode":{"type":"string"},"level":{"type":"string"}},
            "dependencies":{"mode":["level"]}}"#,
    )
    .expect("a property-name dependency holds no schema");
}

/// `secrets.<instance>` names its plugin in `module:` and hands it `settings:` (docs/plugins.md).
#[test]
fn a_secrets_entry_is_read_as_module_and_settings() {
    let doc = json::parse_value(
        br#"{"secrets":{"prod":{"module":"vault","settings":{"address":"https://vault.example"}}}}"#,
    )
    .expect("the case is JSON");
    assert_eq!(
        Uses::of(&doc).modules,
        [(KindCode::Secret, "prod".to_owned(), "vault".to_owned())]
    );
    let (_, base) = listener_settings(&doc, KindCode::Secret, "prod")
        .expect("the settings are an object")
        .expect("the entry has settings");
    assert_eq!(base, "secrets.prod.settings");
}

#[test]
fn a_plane_section_key_may_not_be_a_core_section() {
    let sections = |root_term| {
        plane_sections(
            [("fixture-plane", "fixture", root_term)],
            |key| key == "store",
            |root_term, word| root_term.unwrap_or(word),
        )
    };
    sections(Some("fixtures")).expect("a section key of its own");
    let refused = sections(Some("store")).expect_err("a core section's key");
    assert!(
        matches!(&refused, InstanceNameRefusal::CoreKey { word, .. } if word == "store"),
        "{refused}"
    );
}
