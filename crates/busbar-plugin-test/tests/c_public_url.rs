// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-PUBLIC-URL (ABI-MIN3-INTERFACE §14): `public_url` written at D_PUBLIC_URL_PATH only (§12.7; K7 with L2).
//!
//! Core's half, judged by what the plane is opened with: a plane that declares `public_url_path` (here a nested
//! pointer) is opened with the deployment's public URL at exactly that node, once, its operator's own nodes beside it
//! kept; a plane that declares none is opened with its operator's configuration untouched, the URL nowhere in it.
//! The control: the declaring plane refuses to open when core has no public URL to write, so its check is live.
//! Each plane's comparison of its own outputs against its repo's goldens is that plane's own P suite.

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Endpoints, Open};
use busbar_plugin_sdk::records::{Full, Out};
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
        use busbar_plugin_sdk::plane::{PlaneReq, Target};
        use busbar_plugin_sdk::plugin::Describe;
        use busbar_plugin_sdk::records::Writer;
        use busbar_plugin_sdk::types::Bytes;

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
                use busbar_plugin_sdk::plane::tag as pt;
                use busbar_plugin_sdk::records::tag as rt;
                $declare
                $describe
                    .item_text(pt::D_PROVIDER_PROTOCOL, "fixture-dialect")
                    .item_nested(pt::D_PROTOCOL_AUTH, |n| {
                        n.put_text(rt::TEXT, "fixture-dialect")?;
                        n.put_text(rt::TEXT, "api-key")?;
                        n.put_text(rt::TEXT, r#"{"header":"x-fixture-key"}"#)
                    });
            }

            fn settled(&self, _: &mut Out<'_>) -> Result<(), Full> {
                Ok(())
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

        busbar_plugin_sdk::plugin!(Plane, Fixture, name: $name);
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
            use busbar_plugin_sdk::plane::DescribeExt as _;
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
            use busbar_contract::json::{self, JsonContainerTrait};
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

fn harness(plugin: &'static busbar_plugin_sdk::plugin::Plugin) -> Harness {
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

    // The control: with no public URL to write, the declaring plane does not open (its check is live).
    let spec = h.spec("declared-without", OPERATOR);
    let without: Result<(), OpenError> = h.open_spec(&spec).map(drop);
    assert!(
        without.is_err(),
        "the declaring fixture opened with no public URL written"
    );

    // The plane that declares no path: opened with the operator's configuration untouched.
    let h = harness(undeclared::PLUGIN.plugin());
    let mut spec = h.spec("undeclared", OPERATOR);
    spec.public_url = Some(URL);
    h.open_spec(&spec)
        .map(drop)
        .expect("core wrote nothing into a plane that declared no public_url_path");
}

/// PUBLIC-URL-ECHO-PERSISTED: a plane that answers CONFIG on every open with its bag as received (core's
/// `public_url` written at its D_PUBLIC_URL_PATH `/public_url` included). Its operator's bag with `"settle":
/// "other"` settles another URL on the same host at that position instead.
mod echo {
    use super::*;
    use busbar_contract::json::{self, JsonValueTrait};
    use busbar_plugin_sdk::plane::{PlaneReq, Target};
    use busbar_plugin_sdk::plugin::Describe;
    use busbar_plugin_sdk::records::{settled, Writer};
    use busbar_plugin_sdk::types::Bytes;

    /// The other value the fixture settles at `/public_url` when its bag asks it to.
    pub const OTHER: &str = "https://gateway.example/elsewhere";

    pub struct Fixture(Vec<u8>);

    impl Open for Fixture {
        async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let bag = config.to_vec();
            let mut value =
                json::parse_value(&bag).map_err(|_| Fail::refused(refused::R_CONFIG))?;
            if value.get("settle").and_then(|s| s.as_str()) != Some("other") {
                return Ok(Self(bag));
            }
            let at = json::pointer_mut(&mut value, "/public_url")
                .ok_or_else(|| Fail::refused(refused::R_CONFIG))?;
            *at = json::Value::from(OTHER);
            json::to_vec(&value)
                .map(Self)
                .map_err(|_| Fail::refused(refused::R_CONFIG))
        }

        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            use busbar_plugin_sdk::plane::tag as pt;
            use busbar_plugin_sdk::plane::DescribeExt as _;
            use busbar_plugin_sdk::records::tag as rt;
            d.schema(r#"{"type":"object"}"#)
                .public_url_path("/public_url");
            d.item_text(pt::D_PROVIDER_PROTOCOL, "fixture-dialect")
                .item_nested(pt::D_PROTOCOL_AUTH, |n| {
                    n.put_text(rt::TEXT, "fixture-dialect")?;
                    n.put_text(rt::TEXT, "api-key")?;
                    n.put_text(rt::TEXT, r#"{"header":"x-fixture-key"}"#)
                });
        }

        fn settled(&self, out: &mut Out<'_>) -> Result<(), Full> {
            settled::config(out, &self.0)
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

    busbar_plugin_sdk::plugin!(Plane, Fixture, name: "fixture-public-url-echo");
}

/// The deployment's public URL after the operator changed only the top-level value.
const URL_AFTER: &str = "https://gateway-after.example/base";

/// Open the echoing plane as instance `name` on `bag` with core's `public_url`: the open's outcome and the bag
/// the write-back keeps (the next boot's operator bag), if any.
fn echo_open(
    h: &Harness,
    name: &str,
    bag: &[u8],
    public_url: &str,
) -> (Result<(), OpenError>, Option<busbar_contract::json::Value>) {
    let mut spec = h.spec(name, bag);
    spec.public_url = Some(public_url);
    let opened = h.open_spec(&spec).map(drop);
    let kept = h.settled(name).map(|s| {
        busbar_contract::json::parse_value(s.config_json.as_slice()).expect("the kept bag is JSON")
    });
    (opened, kept)
}

fn json_of(bytes: &[u8]) -> busbar_contract::json::Value {
    busbar_contract::json::parse_value(bytes).expect("the fixture bag is JSON")
}

/// (a) The bag written back holds what the operator wrote, not core's `public_url` the plane echoed.
#[test]
fn an_echoed_public_url_is_not_written_back_into_the_section() {
    let h = harness(echo::PLUGIN.plugin());
    let operator = br#"{"label":"kept"}"#;
    let (opened, kept) = echo_open(&h, "agents", operator, URL);
    opened.expect("the echoing plane opens");
    let kept = kept.expect("the plane's CONFIG answer is kept for the write-back");
    assert!(
        busbar_contract::json::pointer(&kept, "/public_url").is_none(),
        "core's public_url is core's value, never written into the plane's section: {kept:?}"
    );
    assert_eq!(
        kept,
        json_of(operator),
        "the write-back is the operator's bag"
    );
}

/// (b) Boot, change only the top-level `public_url`, boot again on what the first boot wrote: it serves.
#[test]
fn a_changed_top_level_public_url_opens_on_the_bag_the_first_boot_wrote() {
    let h = harness(echo::PLUGIN.plugin());
    let operator = br#"{"label":"kept"}"#;
    let (opened, kept) = echo_open(&h, "agents", operator, URL);
    opened.expect("the first boot opens");
    let reboot = kept.map_or_else(
        || operator.to_vec(),
        |kept| busbar_contract::json::to_vec(&kept).expect("re-encode"),
    );
    let (opened, _) = echo_open(&h, "agents", &reboot, URL_AFTER);
    assert!(
        opened.is_ok(),
        "a top-level public_url change refuses the next boot: {opened:?}"
    );
}

/// (c) An operator who wrote the same value in the section himself keeps booting, the key as he wrote it.
#[test]
fn an_operator_written_identical_public_url_stays_as_he_wrote_it() {
    let h = harness(echo::PLUGIN.plugin());
    let operator = format!(r#"{{"label":"kept","public_url":"{URL}"}}"#);
    let (opened, kept) = echo_open(&h, "agents", operator.as_bytes(), URL);
    opened.expect("the operator's identical value opens");
    assert_eq!(
        kept.expect("the answer is kept"),
        json_of(operator.as_bytes()),
        "the operator's own key stays as he wrote it"
    );
}

/// (d) A plane that settles another value at its D_PUBLIC_URL_PATH is refused naming the pointer, nothing
/// written back, never echoing the value.
#[test]
fn a_plane_settling_another_public_url_is_refused_naming_the_pointer() {
    let h = harness(echo::PLUGIN.plugin());
    let (opened, kept) = echo_open(&h, "agents", br#"{"settle":"other"}"#, URL);
    let text = match opened {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => text,
        other => panic!("a plane changing core's public_url must refuse CONFIG: {other:?}"),
    };
    assert!(
        text.contains("open CONFIG changed core's public_url at /public_url"),
        "the refusal names the pointer: {text}"
    );
    assert!(
        !text.contains(echo::OTHER) && !text.contains(URL),
        "the refusal never echoes a value: {text}"
    );
    assert!(kept.is_none(), "nothing is kept for the write-back");
}

/// (f) The operator wrote a differing value in the section himself: refused, saying so.
#[test]
fn an_operator_public_url_differing_from_the_top_level_is_refused_naming_the_section() {
    let h = harness(echo::PLUGIN.plugin());
    let (opened, kept) = echo_open(
        &h,
        "agents",
        br#"{"label":"kept","public_url":"https://old.example"}"#,
        URL,
    );
    let text = match opened {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => text,
        other => panic!("two answers to one fact must refuse CONFIG: {other:?}"),
    };
    assert!(
        text.contains(
            "agents.public_url differs from the top-level public_url; remove it from the section"
        ),
        "the refusal says what the operator wrote twice: {text}"
    );
    assert!(
        !text.contains("old.example") && !text.contains(URL),
        "the refusal never echoes a value: {text}"
    );
    assert!(kept.is_none(), "nothing is kept for the write-back");
}

/// PUBLIC-URL-ECHO-PERSISTED (g, 19:06 supplement R3): an export that answers CONFIG on every open with its bag as
/// received, core's pull scopes (written at its D_SCOPES_PATH `/scopes`) included.
mod scopes_echo {
    use super::*;
    use busbar_plugin_sdk::export::{tag, M_RENDER, STREAM_METRICS};
    use busbar_plugin_sdk::plugin::Describe;
    use busbar_plugin_sdk::records::settled;

    pub struct Fixture(Vec<u8>);

    impl Open for Fixture {
        async fn open(_: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self(config.to_vec()))
        }

        fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            use busbar_plugin_sdk::export::DescribeExt as _;
            d.schema(r#"{"type":"object"}"#)
                .methods(M_RENDER)
                .scopes_path("/scopes")
                .item(tag::D_STREAMS, &[STREAM_METRICS as u8]);
        }

        fn settled(&self, out: &mut Out<'_>) -> Result<(), Full> {
            settled::config(out, &self.0)
        }
    }

    impl busbar_plugin_sdk::Export for Fixture {}

    busbar_plugin_sdk::plugin!(Export, Fixture, name: "fixture-scopes-echo");
}

/// (g) The pull scopes are a fact of the BINARY: the bag written back holds what the operator wrote, never core's
/// scopes, so the next open (a later release with another producer set included) writes its own and serves.
#[test]
fn echoed_pull_scopes_are_not_written_back_and_the_next_open_serves() {
    let h = harness(scopes_echo::PLUGIN.plugin());
    let operator = br#"{"label":"kept"}"#;
    h.open_spec(&h.spec("prom", operator))
        .map(drop)
        .expect("the echoing export opens");
    let kept = h
        .settled("prom")
        .map(|s| busbar_contract::json::parse_value(s.config_json.as_slice()).expect("JSON"))
        .expect("the export's CONFIG answer is kept for the write-back");
    assert!(
        busbar_contract::json::pointer(&kept, "/scopes").is_none(),
        "core's pull scopes are core's value, never written into the export's section: {kept:?}"
    );
    assert_eq!(
        kept,
        json_of(operator),
        "the write-back is the operator's bag"
    );
    let reboot = busbar_contract::json::to_vec(&kept).expect("re-encode");
    h.open_spec(&h.spec("prom", &reboot))
        .map(drop)
        .expect("the next open on what the write-back kept serves");
}
