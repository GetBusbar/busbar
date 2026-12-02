// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_kernel::config;
use std::sync::Arc;

/// Fixture store opener with complete per-open custody and store authority.
pub(crate) struct RegistryStore<N: busbar_plugin_sdk::host_side::needs::Needs> {
    pub(crate) registry: Arc<busbar_plugin_loader::instance::Registry>,
    pub(crate) needs: Arc<N>,
    pub(crate) refs: Arc<dyn busbar_ports::binder::RefSource>,
    pub(crate) seal: busbar_plugin_loader::instance::StoreSeal,
}

impl<N: busbar_plugin_sdk::host_side::needs::Needs> StoreOpener for RegistryStore<N> {
    fn open_store<'a>(
        &'a self,
        spec: &'a busbar_plugin_loader::instance::InstanceSpec<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::store::StoreHandle, busbar_plugin_loader::instance::OpenError>,
    > {
        self.registry
            .open_store(spec, &self.needs, &self.refs, Arc::clone(&self.seal))
    }
}

/// The fixture's MIN-3 store open (W2-SW-STORE; IF §11.2 `Registry::open_store`, §11.3).
/// The answer's backend is the store adapter, the kernel's own
/// `PersistenceBackend` over the proxy (on the store lane for a blocking-file store); there is no other store
/// port. The store converts its own bag in that `open` (WBS rule 12): no migrate call is made here.
pub trait StoreOpener: Send + Sync {
    /// `Registry::open_store` for `spec`.
    fn open_store<'a>(
        &'a self,
        spec: &'a busbar_plugin_loader::instance::InstanceSpec<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::store::StoreHandle, busbar_plugin_loader::instance::OpenError>,
    >;
}

pub async fn bootstrap_config_store(
    cfg: &config::RootCfg,
    plugins: &config::PluginsCfg,
    opener: &dyn StoreOpener,
    resolver: &config::secret::SecretResolver,
) -> Result<busbar_contract::persistence::axis::OpenedBackend, String> {
    // The root supplies its opened S5 view; this projection never opens secret instances.
    busbar_kernel::appbuild::bootstrap_store_inputs(cfg, plugins, resolver).await?;
    open_config_store(cfg, opener).await
}
/// The configured store, opened through the MIN-3 registry (W2-SW-STORE; IF §11.2 `Registry::open_store`).
/// The bag goes in operator form (secret references with their `module`): the registry's binder binds it, the
/// store converts an older shape inside its own `open` and the registry keeps the settled bag for the boot's
/// write-back (`Registry::take_settled`, step 5 / 5W). The instance name is the section key, `store`.
async fn open_config_store(
    cfg: &config::RootCfg,
    opener: &dyn StoreOpener,
) -> Result<busbar_contract::persistence::axis::OpenedBackend, String> {
    let store = cfg.store.as_ref().ok_or_else(config::store_required)?;
    let failed = |error: String| format!("store '{}' plugin load failed: {error}", store.module);
    // The operator's bag stays in custody (wiped on drop) while the open borrows it.
    let config_json = busbar_contract::secure::SecureVec::from(
        store
            .settings
            .encode()
            .map_err(|error| failed(error.to_string()))?
            .into_exposed(&busbar_kernel::seal::lend()),
    );
    let reach = busbar_kernel::appbuild::instance_reach(
        cfg,
        busbar_kernel::appbuild::STORE_INSTANCE,
        busbar_kernel::appbuild::STORE_INSTANCE,
    );
    let spec = busbar_plugin_loader::instance::InstanceSpec {
        store_migration: None,
        purpose: busbar_plugin_loader::instance::OpenPurpose::Canonical,
        identity: &store.module,
        name: busbar_kernel::appbuild::STORE_INSTANCE,
        config_json: config_json.as_slice(),
        limits: busbar_kernel::appbuild::instance_limits(
            cfg,
            busbar_kernel::appbuild::STORE_INSTANCE,
            busbar_kernel::appbuild::STORE_INSTANCE,
        ),
        public_url: None,
        caller_upstreams: &[],
        token_exchange_upstreams: &[],
        route_auth: None,
        expected_units: None,
        private_reach: &reach,
    };
    opener
        .open_store(&spec)
        .await
        .map(|handle| handle.backend)
        .map_err(|error| failed(store_open_refusal(&error)))
}

/// A refused store open in the words every other instance's refused open uses ([`super::walk::OpenText`]): its code
/// and, when the store itself declined to load (OWNER: settings > validate > load or fail), the store's own reason,
/// scrubbed and cut as every plugin text, never core's substitute. The decline itself is logged and audited once
/// by the loader's decline sink as `plugin declined to load: <reason>`.
fn store_open_refusal(error: &busbar_plugin_loader::instance::OpenError) -> String {
    match error {
        busbar_plugin_loader::instance::OpenError::Call(_) => "its open faulted".to_owned(),
        other => super::walk::OpenText(other).to_string(),
    }
}
