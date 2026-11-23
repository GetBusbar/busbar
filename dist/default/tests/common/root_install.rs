// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_kernel::config::PluginsCfg;
use busbar_plugin_loader::sign::{SigningKey, TrustPolicy};

#[must_use]
pub fn release_key() -> SigningKey {
    SigningKey::from_bytes(&[0x5a; 32])
}

pub fn trust_policy(cfg: &PluginsCfg) -> Result<TrustPolicy, String> {
    crate::root::boot::trust_policy(cfg, env!("CARGO_PKG_VERSION"))
}

pub fn install() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::env::set_var(
            "BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY",
            hex::encode(release_key().verifying_key().as_bytes()),
        );
        let destinations = busbar_kernel::config::Destinations {
            block_private_addresses: busbar_kernel::config::sections::OutboundCfg::default()
                .block_private_addresses,
            blocked: Vec::new(),
            // The deployment below states no listen addresses: the engine's own are the defaults.
            listens: vec![
                busbar_kernel::config::DEFAULT_LISTEN_ADDR.to_owned(),
                busbar_kernel::config::DEFAULT_ADMIN_LISTEN_ADDR.to_owned(),
            ],
        };
        let judge = crate::root::connector::guard_for(&destinations)
            .expect("the fixture's default destination policy");
        crate::root::linked::register_stores();
        // main's register_root order: the native image prepare publishes before any read.
        crate::root::test_plugins::publish_linked_start();
        crate::register_protocols();
        crate::register_diagnostics();
        // main's registration of its OAuth owner (the hosted login and core's issuer seam, whose
        // sender-constraint reading every native route consults), once per process: the seam is
        // process-wide and registers once, so every test that needs it takes it from here.
        busbar_core_oauth2::install::<crate::root::connector::AuthServerConns>();
        // main's install of this build's admin API document, before any admin surface serves.
        crate::install_admin_openapi();
        let deploy = busbar_kernel::config::deploy_from_yaml_str(
            "providers: {}\n",
            &crate::root::boot::axis_test_grammar(),
        )
        .expect("the loopback IdP deployment");
        let cfg = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the loopback IdP deployment resolves");
        // The deployment's own listeners join its destinations as addresses never dialled; the
        // fixture serves no listener, so its guard matches the deployment's dialling policy.
        let deployed = cfg.destinations();
        assert_eq!(
            (deployed.block_private_addresses, &deployed.blocked),
            (destinations.block_private_addresses, &destinations.blocked),
            "the fixture guard matches its deployment's dialling policy"
        );
        static IO: std::sync::OnceLock<crate::root::boot::process::ProcessIo> =
            std::sync::OnceLock::new();
        let io = IO.get_or_init(|| {
            crate::root::boot::process::ProcessIo::new().expect("fixture I/O executor")
        });
        crate::root::connector::boot(
            io.handle(),
            &crate::root::policy::client_settings(&cfg.limits),
            judge,
            &[],
        );
    });
}

/// The provider dialects the distribution's plane images declare, read as boot reads them: the start
/// stage's prepare of the linked images (no `plugins:` block, as `main`'s `register_root` runs it), then
/// each admitted plane image that states a provider schema contributes its `D_PROVIDER_PROTOCOL` words
/// (`root::min3_provider_plan::descriptors`, the same list every configuration read binds). Each word
/// once, in image order. The kernel's old-interface row list is not consulted: no plane registers there.
/// The provider planes the distribution links, as boot describes them: each plane image's instance, its
/// `D_PROVIDER_PROTOCOL` words and its `D_PROVIDER_SCHEMA` text.
pub fn provider_planes() -> &'static [busbar_kernel::plane_driver::provider_catalog::ProviderPlane]
{
    static PLANES: std::sync::OnceLock<
        Vec<busbar_kernel::plane_driver::provider_catalog::ProviderPlane>,
    > = std::sync::OnceLock::new();
    PLANES.get_or_init(|| {
        install();
        let process = crate::root::boot::images::process().expect("the process plugin resources");
        let plugins = busbar_kernel::config::PluginsCfg {
            enabled: false,
            ..Default::default()
        };
        let files = crate::root::boot::images::prepare(
            &process,
            &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
        )
        .map_err(|refusal| refusal.0)
        .expect("the linked images prepare as the start stage prepares them");
        crate::root::min3_provider_plan::descriptors(&files)
            .expect("the linked plane images describe their provider planes")
    })
}

/// Every linked plane image's instance and the protocol words it declares (`D_PROVIDER_PROTOCOL`), read from the
/// start stage's prepare as [`provider_planes`] reads them, but including the planes that state no
/// provider schema (a plane declaring a word owns the library entries speaking it whether or not it
/// owns provider keys: such a plane takes none). Image order.
pub fn plane_words() -> &'static [(String, Vec<String>)] {
    static WORDS: std::sync::OnceLock<Vec<(String, Vec<String>)>> = std::sync::OnceLock::new();
    WORDS.get_or_init(|| {
        install();
        let process = crate::root::boot::images::process().expect("the process plugin resources");
        let plugins = busbar_kernel::config::PluginsCfg {
            enabled: false,
            ..Default::default()
        };
        let files = crate::root::boot::images::prepare(
            &process,
            &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
        )
        .map_err(|refusal| refusal.0)
        .expect("the linked images prepare as the start stage prepares them");
        files
            .aliases
            .iter()
            .filter_map(|(identity, alias)| {
                let described = files.images.described(identity)?;
                if described.kind != busbar_plugin_abi::types::KindCode::Plane {
                    return None;
                }
                let instance = if alias.is_empty() { identity } else { alias };
                let words: Vec<String> = described
                    .paths(busbar_plugin_abi::plane::tag::D_PROVIDER_PROTOCOL)
                    .map(str::to_owned)
                    .collect();
                Some((instance.clone(), words))
            })
            .collect()
    })
}

fn plane_dialects() -> impl Iterator<Item = &'static std::collections::BTreeSet<String>> {
    provider_planes().iter().map(|plane| &plane.protocols)
}

/// The provider dialects the distribution's plane images declare, read as boot reads them (`provider_planes`).
/// Each word once, in image order. The kernel's old-interface row list is not consulted: no plane registers there.
pub fn provider_protocols() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for dialect in plane_dialects().flatten() {
        if !out.contains(&dialect.as_str()) {
            out.push(dialect);
        }
    }
    out
}

/// The dialects the llm pools speak: the words of the one plane image that declares `anthropic` (the
/// LLM plane's word set; the decisions and streaming planes declare their own and are not pool
/// dialects). Fixtures that need "a protocol a model can resolve to" take theirs from here, not from
/// the all-plane list, whose first word belongs to whichever plane image is linked first.
pub fn llm_dialects() -> Vec<&'static str> {
    plane_dialects()
        .find(|words| words.iter().any(|w| w.as_str() == "anthropic"))
        .map(|words| words.iter().map(String::as_str).collect())
        .expect("the distribution links the llm plane image")
}
