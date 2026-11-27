// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-DESCRIBE-PATHS: the `Describe` methods a plugin calls to say where in its config core must act, driven the
//! way a plugin drives them (`busbar_plugin_sdk::plugin::Describe`) and judged by what the host did because the
//! plugin called them: `trust_path` (a PEM CA becomes a trust handle), `ref_path` (a secret reference is resolved
//! before open), `public_url_path` and `caller_upstreams_path` (core writes its values only there) and
//! `protocol_auth` (a nested binding reaches the registry typed).
use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Endpoints, Open};
use busbar_plugin_sdk::records::{Full, Out};
use busbar_plugin_test::suites::harness::{Harness, OpenError};
use busbar_plugin_test::FakeNeeds;

mod paths_fixture {
    use super::*;
    use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
    use busbar_plugin_sdk::plugin::Describe;

    /// Opens only when the node at `ca_cert_pem` is a trust handle (`{"$trust": n}`) and the node at `url` is the
    /// resolved reference text.
    pub struct Fixture;

    impl Open for Fixture {
        async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let value = json::parse_value(&config.to_vec())
                .map_err(|_| Fail::refused(refused::R_CONFIG))?;
            let trust = value
                .get("ca_cert_pem")
                .and_then(|n| n.as_object())
                .is_some_and(|n| n.get(&"$trust").is_some());
            if !trust {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "ca_cert_pem is not a trust handle",
                ));
            }
            if value.get("url").and_then(|n| n.as_str()) != Some("https://resolved.example") {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "url is not the resolved text",
                ));
            }
            Ok(Self)
        }

        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#)
                .trust_path("/ca_cert_pem")
                .ref_path("/url");
        }

        fn settled(&self, _: &mut Out<'_>) -> Result<(), Full> {
            Ok(())
        }
    }

    impl busbar_plugin_sdk::Auth for Fixture {}
    busbar_plugin_sdk::plugin!(Auth, Fixture, name: "fixture-describe-paths");
}

mod plane_fixture {
    use super::*;
    use busbar_contract::json::{self, JsonValueMutTrait, JsonValueTrait};
    use busbar_plugin_sdk::plane::{PlaneReq, Target};
    use busbar_plugin_sdk::plugin::Describe;
    use busbar_plugin_sdk::types::Bytes;

    pub const CALLERS: &str = "/plane~1settings/caller~0upstreams";

    /// Echoes its bag with a record of the binding names it actually received.
    pub struct Fixture(Vec<u8>);

    impl Open for Fixture {
        async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let value = json::parse_value(&config.to_vec())
                .map_err(|_| Fail::refused(refused::R_CONFIG))?;
            if value.get("public_url").and_then(|n| n.as_str()) != Some("https://busbar.example") {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "public_url is not core's value",
                ));
            }
            let facts =
                json::pointer(&value, CALLERS).ok_or_else(|| Fail::refused(refused::R_CONFIG))?;
            let names = facts
                .get("caller_upstreams")
                .cloned()
                .ok_or_else(|| Fail::refused(refused::R_CONFIG))?;
            let exchanges = facts
                .get("token_exchange_upstreams")
                .cloned()
                .ok_or_else(|| Fail::refused(refused::R_CONFIG))?;
            let mut echo = value.get("settle_as").cloned().unwrap_or(value);
            let map = echo
                .as_object_mut()
                .ok_or_else(|| Fail::refused(refused::R_CONFIG))?;
            map.insert("seen", names);
            map.insert("seen_exchanges", exchanges);
            Ok(Self(
                json::to_vec(&echo).map_err(|_| Fail::refused(refused::R_CONFIG))?,
            ))
        }

        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            use busbar_plugin_sdk::plane::tag as pt;
            use busbar_plugin_sdk::plane::DescribeExt as _;
            d.schema(r#"{"type":"object"}"#)
                .public_url_path("/public_url")
                .caller_upstreams_path(CALLERS)
                .facts(busbar_plugin_sdk::plane::FB_UPSTREAM_BINDING_FACTS)
                .item_text(pt::D_PROVIDER_PROTOCOL, "fixture-protocol")
                .protocol_auth(
                    "fixture-protocol",
                    "api-key",
                    r#"{"header":"x-fixture-key"}"#,
                );
        }

        fn settled(&self, out: &mut Out<'_>) -> Result<(), Full> {
            busbar_plugin_sdk::records::settled::config(out, &self.0)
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

    busbar_plugin_sdk::plugin!(Plane, Fixture, name: "fixture-describe-plane");
}

const TRUSTED: &[u8] = br#"{"ca_cert_pem":"PEM","url":"https://resolved.example"}"#;

fn paths_harness(needs: FakeNeeds) -> Harness {
    Harness::admit(paths_fixture::PLUGIN.plugin(), needs)
        .unwrap_or_else(|refusal| panic!("the fixture is admitted: {refusal:?}"))
}

fn plane_harness() -> Harness {
    Harness::admit_linked(&plane_fixture::PLUGIN, FakeNeeds::new())
        .unwrap_or_else(|refusal| panic!("the fixture is admitted: {refusal:?}"))
}

fn is_config(result: &Result<(), OpenError>) -> bool {
    matches!(result, Err(OpenError::Config { code, .. }) if *code == refused::R_CONFIG)
}

#[test]
fn a_declared_trust_path_reaches_open_as_a_handle() {
    let h = paths_harness(FakeNeeds::new());
    h.open("t", TRUSTED)
        .map(drop)
        .expect("the PEM at the declared path is a trust handle");
}

#[test]
fn an_undeclared_trust_node_is_not_bound() {
    let h = paths_harness(FakeNeeds::new());
    let result = h
        .open("t", br#"{"other":"PEM","url":"https://resolved.example"}"#)
        .map(drop);
    assert!(is_config(&result), "{result:?}");
}

#[test]
fn a_declared_ref_path_is_resolved_before_open() {
    let mut needs = FakeNeeds::new();
    needs.secret("/url", b"https://resolved.example");
    let h = paths_harness(needs);
    h.open(
        "t",
        br#"{"ca_cert_pem":"PEM","url":{"module":"file","path":"/x"}}"#,
    )
    .map(drop)
    .expect("the reference at the declared path is resolved");
}

#[test]
fn echoed_binding_names_stay_out_of_the_document_and_reopen_with_new_bindings() {
    use busbar_contract::json::{self, json};
    use busbar_plugin_test::suites::harness::OpenPurpose;
    let h = plane_harness();
    let names = [Box::from("alpha"), Box::from("beta")];
    let exchanges = [Box::from("gamma")];
    for purpose in [OpenPurpose::Canonical, OpenPurpose::ConvertUnstamped] {
        let mut spec = h.spec("p", br#"{"plane/settings":{"keep":42}}"#);
        spec.purpose = purpose;
        spec.public_url = Some("https://busbar.example");
        spec.caller_upstreams = &names;
        spec.token_exchange_upstreams = &exchanges;
        drop(
            h.open_spec(&spec)
                .expect("the plane opens and echoes its bag"),
        );
        let normalized = h.settled("p").expect("the plane's canonical settings");
        let bag = json::parse_value(normalized.config_json.as_slice()).unwrap();
        assert_eq!(bag["seen"], json!(["alpha", "beta"]));
        assert_eq!(bag["seen_exchanges"], json!(["gamma"]));
        assert_eq!(bag["plane/settings"], json!({"keep": 42}));

        let mut reopened = h.spec("p", normalized.config_json.as_slice());
        reopened.public_url = spec.public_url;
        drop(
            h.open_spec(&reopened)
                .expect("the changed binding supplies an empty caller list"),
        );
        let next = h.settled("p").unwrap();
        let bag = json::parse_value(next.config_json.as_slice()).unwrap();
        assert_eq!(bag["seen"], json!([]));
        assert_eq!(bag["seen_exchanges"], json!([]));
        assert_eq!(bag["plane/settings"], json!({"keep": 42}));
    }
}

#[test]
fn normalization_respects_authored_caller_slots_and_rejects_conflicting_answers() {
    use busbar_contract::json::{self, json};
    let h = plane_harness();
    let names = [Box::from("alpha")];
    for slot in [
        json!(null),
        json!(["alpha"]),
        json!({"caller_upstreams":["alpha"], "token_exchange_upstreams":[]}),
    ] {
        let authored = json!({"caller~upstreams":slot.clone()});
        for config in [
            json!({"plane/settings": authored.clone()}),
            json!({"plane/settings": authored.clone(), "settle_as": {"plane/settings": {}}}),
        ] {
            let bag = json::to_vec(&config).unwrap();
            let mut spec = h.spec("p", &bag);
            spec.public_url = Some("https://busbar.example");
            spec.caller_upstreams = &names;
            drop(
                h.open_spec(&spec)
                    .expect("the plane can echo or omit the caller slot"),
            );
            let answer = h.settled("p").unwrap();
            let normalized = json::parse_value(answer.config_json.as_slice()).unwrap();
            assert_eq!(
                json::pointer(&normalized, plane_fixture::CALLERS),
                Some(&slot)
            );
        }
    }

    let mut omitted = h.spec(
        "p",
        br#"{"plane/settings":{}, "settle_as":{"plane/settings":{"keep":42}}}"#,
    );
    omitted.public_url = Some("https://busbar.example");
    omitted.caller_upstreams = &names;
    drop(
        h.open_spec(&omitted)
            .expect("a plane may omit the caller field"),
    );
    let answer = h.settled("p").unwrap();
    assert_eq!(
        json::parse_value(answer.config_json.as_slice()).unwrap()["plane/settings"],
        json!({"keep": 42})
    );

    for (written, why) in [
        (br#"{"plane/settings":{}, "settle_as":{"plane/settings":{"caller~upstreams":["forged"]}}}"#.as_slice(), "open CONFIG changed core's caller upstreams"),
        (br#"{"plane/settings":{}, "settle_as":{"plane/settings":{"caller~upstreams":{"caller_upstreams":["alpha"],"token_exchange_upstreams":["service"]}}}}"#.as_slice(), "open CONFIG changed core's caller upstreams"),
        (br#"{"plane/settings":{"caller~upstreams":[]}}"#.as_slice(), "the operator's config already holds that position"),
        (br#"{"plane/settings":{}, "settle_as":{}}"#.as_slice(), "no such parent"),
    ] {
        let mut spec = h.spec("p", written);
        spec.public_url = Some("https://busbar.example");
        spec.caller_upstreams = &names;
        let result = h.open_spec(&spec).map(drop);
        assert!(matches!(&result, Err(OpenError::Config { text, .. }) if text.contains(why)), "{result:?}");
        assert!(h.settled("p").is_none());
    }
}

#[test]
fn a_nested_describe_item_reaches_the_registry_typed() {
    use busbar_plugin_sdk::plane::tag as pt;
    use busbar_plugin_sdk::records::{tag as rt, Records};
    let h = plane_harness();
    let described = h
        .registry()
        .described("fixture-describe-plane")
        .expect("the fixture plane is admitted");
    let rows: Vec<&Vec<u8>> = described
        .items
        .iter()
        .filter(|(tag, _)| *tag == pt::D_PROTOCOL_AUTH)
        .map(|(_, body)| body)
        .collect();
    assert_eq!(rows.len(), 1, "one D_PROTOCOL_AUTH item for the one word");
    let nested = Records::new(rows[0]);
    let mut texts = Vec::new();
    for rec in nested {
        let rec = rec.expect("a well-formed nested record");
        assert_eq!(rec.tag, rt::TEXT);
        texts.push(rec.text().expect("utf-8 text").to_owned());
    }
    assert_eq!(
        texts,
        vec![
            "fixture-protocol".to_owned(),
            "api-key".to_owned(),
            r#"{"header":"x-fixture-key"}"#.to_owned(),
        ]
    );
}
