// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plane::{PlaneReq, Target};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::Out;
use busbar_plugin_sdk::types::Bytes;
use busbar_plugin_sdk::Plane;

struct Fixture<const CALLERS: bool>;

impl<const CALLERS: bool> Open for Fixture<CALLERS> {
    async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
        Err(Fail::unsupported())
    }

    fn describe(d: &mut Describe<'_>) {
        use busbar_plugin_sdk::plane::DescribeExt as _;
        d.schema(r#"{"type":"object","properties":{"callers":{"type":"array","items":{"type":"string"}}}}"#)
            .upstream_path("/members/*");
        if CALLERS {
            d.caller_upstreams_path("/callers");
        }
    }

    fn check(_: &Host, config: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
        use busbar_contract::json::JsonValueTrait as _;
        use busbar_plugin_sdk::fail::refused::R_CONFIG;
        let bag =
            busbar_contract::json::parse_value(config).map_err(|_| Fail::refused(R_CONFIG))?;
        let expected = CALLERS.then(|| busbar_contract::json::json!(["member"]));
        if bag.get("callers") != expected.as_ref() {
            return Err(Fail::refused_because(
                R_CONFIG,
                "unexpected caller registrations",
            ));
        }
        Ok(())
    }
}

impl<const CALLERS: bool> Plane for Fixture<CALLERS> {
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
    fn upstream(&self, _: &Host, _: &mut (), _: &Target<'_>, _: &mut Out<'_>) -> Result<(), Fail> {
        Err(Fail::unsupported())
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
        Err(Fail::unsupported())
    }
    fn end(&self, _: &Host, _: (), _: &mut Out<'_>) -> Result<(), Fail> {
        Err(Fail::unsupported())
    }
}

mod declaring {
    type Fixture = super::Fixture<true>;
    busbar_plugin_sdk::plugin!(Plane, Fixture, name: "fixture-with-callers");
}

mod undeclaring {
    type Fixture = super::Fixture<false>;
    busbar_plugin_sdk::plugin!(Plane, Fixture, name: "fixture-without-callers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn the_offline_check_receives_only_its_own_resolved_caller_registrations() {
    use crate::root::{boot::images, min3_boot::ValidateOpened};
    use std::sync::Arc;

    let mut cfg = super::Doc::new().cfg();
    // No store image is staged here, and a named store must now resolve before any plane is judged.
    cfg.store = None;
    cfg.identity_providers.insert(
        "per-user".into(),
        busbar_contract::json::from_value(&busbar_contract::json::json!({
            "module": "oauth", "settings": {"style": "caller-connection"}
        }))
        .unwrap(),
    );
    let section = |name: &'static str, members: busbar_contract::json::Value| {
        let bag =
            busbar_contract::yaml::to_value(busbar_contract::json::json!({ "members": members }))
                .unwrap();
        Arc::new((name, bag)) as Arc<dyn std::any::Any + Send + Sync>
    };
    let with = "fixture-with-callers";
    let without = "fixture-without-callers";
    cfg.endpoint_resources.insert(with, section(with, busbar_contract::json::json!({
        "member": { "url": "https://example.org", "auth": "per-user", "upstream_credentials": "connection" },
        "service": { "url": "https://example.org" }
    })));
    // This unrelated plane's binding is outside the new caller-list judgement.
    cfg.endpoint_resources.insert(
        without,
        section(
            without,
            busbar_contract::json::json!({"member": { "url": "https://example.org", "auth": "absent" }}),
        ),
    );
    let process = images::process().unwrap();
    let mut files = cfg
        .grammar
        .prepared()
        .unwrap()
        .context::<images::FileImages>()
        .unwrap()
        .clone();
    let mut builder = files.images.extend();
    for (name, plugin) in [(with, &declaring::PLUGIN), (without, &undeclaring::PLUGIN)] {
        builder
            .admit(busbar_plugin_loader::admit::admit_linked(plugin).unwrap())
            .unwrap();
        files.aliases.push((name.into(), String::new()));
    }
    files.images = builder.finish();
    let guard = crate::root::connector::dest_judge(&cfg).guard().clone();
    let opened = ValidateOpened::open(&process, files.images.clone(), &cfg, guard)
        .await
        .unwrap();
    let refusals = opened.plane_refusals(&cfg, &files).await;
    assert!(refusals.is_empty(), "{refusals:?}");

    cfg.endpoint_resources.insert(
        with,
        section(
            with,
            busbar_contract::json::json!({"member": { "url": "https://example.org" }}),
        ),
    );
    let refusals = opened.plane_refusals(&cfg, &files).await;
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(
        refusals[0].contains("unexpected caller registrations"),
        "{refusals:?}"
    );
}
