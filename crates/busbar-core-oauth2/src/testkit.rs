// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub(crate) fn install_test_seam() {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(crate::install::<crate::NoConnections>);
}

/// The admin origin the default `admin_listen` (`127.0.0.1:8081`, no `admin_tls`) derives.
pub(crate) const ADMIN_ORIGIN: &str = "http://127.0.0.1:8081";

/// The deployment's `public_url` in tests: the issuer's identity.
pub(crate) const PUBLIC_URL: &str = "https://as.example.com";

/// A resource the tests' routes admit core-issued credentials on.
pub(crate) const RESOURCE: &str = "https://gw.example.com/resource/a";

/// Core's at-rest custody in tests: a fixed test key.
pub(crate) fn custody() -> busbar_kernel::governance::at_rest::AtRestKeys {
    busbar_kernel::governance::at_rest::AtRestKeys::new(&[7_u8; 32], None)
}

/// The issuer identity `cfg` validates to under [`PUBLIC_URL`].
pub(crate) fn identity(cfg: &crate::config::OauthAsCfg) -> crate::config::AsIdentity {
    crate::config::AsIdentity::from_cfg(cfg, PUBLIC_URL).expect("a valid issuer identity")
}

/// Everything a generation is built from, every precondition met: `block`, [`PUBLIC_URL`], the
/// core `store`, `resources`, `prior`, and the loopback admin origin.
pub(crate) fn awake(
    block: Option<&crate::config::OauthAsCfg>,
    resources: Vec<String>,
    prior: Option<busbar_kernel::issuer::seam::IssuerHandle>,
    store: std::sync::Arc<busbar_kernel::persistence::facade::CoreStore>,
) -> busbar_kernel::issuer::seam::IssuerBuild {
    busbar_kernel::issuer::seam::IssuerBuild {
        block: block.map(|cfg| {
            busbar_contract::yaml::to_value(cfg.authoring(&busbar_kernel::test_hooks::tokens::seal()))
                .expect("the owner config serializes")
        }),
        secrets: Vec::new(),
        public_url: Some(PUBLIC_URL.to_string()),
        resources,
        prior,
        store: Some(store),
        admin_origin: Ok(ADMIN_ORIGIN.to_string()),
    }
}

/// One generation built from `build` with [`custody`], as core's handle.
pub(crate) async fn generation(
    build: busbar_kernel::issuer::seam::IssuerBuild,
) -> busbar_kernel::issuer::seam::IssuerHandle {
    let custody: std::sync::Arc<dyn crate::issuer::KeyCustody> = std::sync::Arc::new(custody());
    std::sync::Arc::new(crate::issuer::generation::<crate::NoConnections>(build, Some(custody)).await)
}

/// The serving issuer of a handle [`generation`] built, owned for the test.
pub(crate) fn serving_of(
    handle: &busbar_kernel::issuer::seam::IssuerHandle,
) -> &crate::issuer::Issuer {
    crate::issuer::serving(handle).expect("every precondition holds, so the issuer serves")
}

#[path = "tests/memory_store.rs"]
mod memory;
pub(crate) use memory::{lose_next_reply, memory_store, memory_store_on, MemoryBackend};
