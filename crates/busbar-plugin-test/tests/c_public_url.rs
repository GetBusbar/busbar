            use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
            let (text, value) = operator_config(&config)?;
            // Exactly the operator's two nodes, and exactly the one node under `endpoint`.
            let top = value.as_object().map(|o| o.len());
            let endpoint = json::pointer(&value, "/endpoint")
                .and_then(|n| n.as_object())
                .map(|o| o.len());
            if text.contains(URL) || top != Some(2) || endpoint != Some(1) {// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-PUBLIC-URL (ABI-MIN3-INTERFACE §14): `public_url` written at D_PUBLIC_URL_PATH only (§12.7; K7 with L2).
//!
//! Core's half, judged by what the plane is opened with: a plane that declares `public_url_path` (here a nested
//! pointer) is opened with the deployment's public URL at exactly that node, once, its operator's own nodes beside it
//! kept; a plane that declares none is opened with its operator's configuration untouched, the URL nowhere in it.
//! The control: the declaring plane refuses to open when core has no public URL to write, so its check is live.
//! Each plane's comparison of its own outputs against its repo's goldens (plane-a2a, plane-mcp, plane-streaming) is
//! that plane's P suite.

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Endpoints, Open};
use busbar_plugin_abi::records::{Full, Out};
use busbar_plugin_test::suites::harness::{Harness, OpenError};
use busbar_plugin_test::FakeNeeds;

/// The deployment's public URL core writes.
const URL: &str = "https://gateway.example/base";
/// The operator's configuration of both planes: its own nodes, one beside the declared path's parent.
const OPERATOR: &[u8] = br#"{"label":"kept","endpoint":{"other":1}}"#;

/// The checks both fixtures share: the configuration as text, parsed, and the operator's own nodes kept.
fn operator_config(config: &ChainBytes) -> Result<(String, busbar_contract::json::Value), Fail> {
    use busbar_contract::json::{self, JsonValueTrait};
    let text = String::from_utf8(config.to_vec()).map_err(|_| Fail::refused(refused::R_CONFIG))?;
    let value = json::parse_value(text.as_bytes()).map_err(|_| Fail::refused(refused::R_CONFIG))?;
    let kept = value.get("label").and_then(|n| n.as_str()) == Some("kept")
        && json::pointer(&value, "/endpoint/other").and_then(|n| n.as_u64()) == Some(1);
    if !kept {
        return Err(Fail::refused_because(
            refused::R_CONFIG,
            "the operator's own nodes were not kept",
        ));
    }
    Ok((text, value))
}

/// The plane fixture both modules build, differing in `describe` and the check in `open`.
macro_rules! plane_fixture {
    ($name:literal, |$config:ident| $check:block, |$describe:ident| $declare:block) => {
        use super::*;
        use busbar_plugin_abi::plane::{PlaneReq, Target};
        use busbar_plugin_abi::plugin::Describe;
        use busbar_plugin_abi::records::Writer;
        use busbar_plugin_abi::types::Bytes;

        pub struct Fixture;

        impl Open for Fixture {
            async fn open(_: &'static Host, $config: ChainBytes) -> Result<Self, Fail> {
                $check
                Ok(Self)
            }

            fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }

            fn describe($describe: &mut Describe<'_>) {
                use busbar_plugin_abi::plane::tag as pt;
                use busbar_plugin_abi::records::tag as rt;
                $declare
                $describe
                    .item_text(pt::D_DIALECT, "fixture-dialect")
                    .item_nested(pt::D_DIALECT_AUTH, |n| {
                        n.put_text(rt::TEXT, "fixture-dialect")?;
                        n.put_text(rt::TEXT, "header")?;
                        n.put_text(pt::DA_KEY_HEADER, "x-fixture-key")
                    });
            }

            fn settled(&self, _: &mut Out<'_>) -> Result<(), Full> {
                Ok(())
            }
        }

        impl busbar_plugin_abi::Plane for Fixture {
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

        busbar_plugin_abi::plugin!(Plane, Fixture, name: $name);
    };
}

/// Declares `public_url_path` at `/endpoint/base`; opens only when the URL is at that node and nowhere else.
mod declared {
    plane_fixture!(
        "fixture-public-url-declared",
        |config| {
            use busbar_contract::json::{self, JsonValueTrait};
            let (text, value) = operator_config(&config)?;
            let at = json::pointer(&value, "/endpoint/base").and_then(|n| n.as_str());
            if at != Some(URL) {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "the public URL is not at the declared path",
                ));
            }
            if text.matches(URL).count() != 1 {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "the public URL was written beside the declared path",
                ));
            }
        },
        |d| {
            d.schema(r#"{"type":"object"}"#)
                .public_url_path("/endpoint/base");
        }
    );
}

/// Declares no `public_url_path`; opens only when its configuration is the operator's, the URL nowhere in it.
mod undeclared {
    plane_fixture!(
        "fixture-public-url-undeclared",
        |config| {
            use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
            let (text, value) = operator_config(&config)?;
            // Exactly the operator's two nodes, and exactly the one node under `endpoint`.
            let top = value.as_object().map(|o| o.len());
            let endpoint = json::pointer(&value, "/endpoint")
                .and_then(|n| n.as_object())
                .map(|o| o.len());
            if text.contains(URL) || top != Some(2) || endpoint != Some(1) {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "core wrote into a plane that declared no public_url_path",
                ));
            }
        },
        |d| {
            d.schema(r#"{"type":"object"}"#);
        }
    );
}

fn harness(plugin: &'static busbar_plugin_abi::plugin::Plugin) -> Harness {
    Harness::admit(plugin, FakeNeeds::new())
        .unwrap_or_else(|refusal| panic!("the fixture is admitted: {refusal:?}"))
}

#[test]
fn public_url_at_its_declared_path_only() {
    // The declaring plane: the URL at its declared node, once, the operator's nodes kept.
    let h = harness(declared::PLUGIN.plugin());
    let mut spec = h.spec("declared", OPERATOR);
    spec.public_url = Some(URL);
    h.open_spec(&spec)
        .map(drop)
        .expect("core wrote the public URL at the declared path and nowhere else");

    // The control: with no public URL to write, the declaring plane's check refuses.
    let spec = h.spec("declared-without", OPERATOR);
    let without = h.open_spec(&spec).map(drop);
    assert!(
        matches!(&without, Err(OpenError::Config { code, .. }) if *code == refused::R_CONFIG),
        "the declaring fixture opened with no public URL written: {without:?}"
    );

    // The plane that declares no path: opened with the operator's configuration untouched.
    let h = harness(undeclared::PLUGIN.plugin());
    let mut spec = h.spec("undeclared", OPERATOR);
    spec.public_url = Some(URL);
    h.open_spec(&spec)
        .map(drop)
        .expect("core wrote nothing into a plane that declared no public_url_path");
}
