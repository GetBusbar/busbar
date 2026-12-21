// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Safe test host for admitting and driving plugins without `unsafe`.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

const DROPPED_IN_PLUGINS_SKIP: &str = "skipped: this platform does not load dropped-in plugins \
     (busbar_plugin_loader::admit::LOADS_DROPPED_IN_PLUGINS is false)";

pub(crate) fn end_early(line: &str, exit: fn(i32) -> !) -> ! {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
    drop(out);
    exit(0)
}

/// Skip and exit 0 on platforms without dropped-in plugin support (requires `--exact` so a
/// multi-test process is not terminated early).
pub fn needs_dropped_in_plugins(needs: &str, exit: fn(i32) -> !) {
    if crate::admit::LOADS_DROPPED_IN_PLUGINS {
        return;
    }
    let line = format!("{DROPPED_IN_PLUGINS_SKIP}: this test needs {needs}");
    assert!(
        std::env::args_os().any(|arg| arg.as_os_str() == "--exact"),
        "{line}; run it alone (cargo nextest, or `-- --exact <test>`) to skip it"
    );
    end_early(&line, exit)
}

/// Read the built cdylib bytes for `lib_name` from env overrides or the target profile directory.
#[must_use]
pub fn cdylib_bytes(lib_name: &str) -> Vec<u8> {
    let path = locate(lib_name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn locate(lib_name: &str) -> PathBuf {
    let file = crate::plugin_library_filename(lib_name);
    let var = format!(
        "BUSBAR_PLUGIN_CDYLIB_{}",
        lib_name.to_ascii_uppercase().replace('-', "_")
    );
    if let Some(p) = std::env::var_os(&var) {
        return PathBuf::from(p);
    }
    if let Some(p) = std::env::var_os("BUSBAR_PLUGIN_CDYLIB")
        .map(PathBuf::from)
        .filter(|p| p.file_name().is_some_and(|n| *n == *file))
    {
        return p;
    }
    let profile = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.parent()?.to_path_buf()))
        .unwrap_or_default();
    let tried = [profile.join(&file), profile.join("examples").join(&file)];
    tried.iter().find(|p| p.is_file()).cloned().unwrap_or_else(|| {
        panic!(
            "no cdylib for `{lib_name}`: set {var} or BUSBAR_PLUGIN_CDYLIB, or build it to {} or {}",
            tried[0].display(),
            tried[1].display()
        )
    })
}

#[cfg(any(unix, windows))]
pub use crate::test_native::admit_bytes;
pub use crate::test_native::{test_key, test_manifest, test_sign, test_trust, TEST_PUBLISHER};

/// Admit a compiled-in plugin for testing.
pub fn admit_linked(
    plugin: &'static busbar_plugin_sdk::ffi::LinkedPlugin,
) -> Result<crate::admit::Admitted, crate::refusal::Refusal> {
    crate::admit::admit_linked(plugin)
}

/// Single-image store registry for tests outside a full composition root.
pub struct NativeStores {
    registry: crate::instance::Registry,
}

/// Process-wide shared plugin resources for tests.
pub fn shared_process() -> Result<&'static crate::process::ProcessResources, &'static String> {
    static PROCESS: std::sync::OnceLock<Result<crate::process::ProcessResources, String>> =
        std::sync::OnceLock::new();
    PROCESS
        .get_or_init(crate::process::ProcessResources::new)
        .as_ref()
}

impl NativeStores {
    pub fn new(
        admitted: crate::admit::Admitted,
        binder: Arc<dyn busbar_ports::binder::ConfigBinder>,
    ) -> Result<Self, crate::refusal::Refusal> {
        let process = shared_process().map_err(|error| {
            crate::refusal::Refusal::new(
                crate::refusal::RefusalCode::Integrity,
                "process",
                error.clone(),
                "process resources",
            )
        })?;
        let mut images = crate::instance::ImagesBuilder::new(
            &crate::host_fns::HOST,
            Arc::clone(process.slots()),
            crate::instance::Ceilings::DEFAULT,
        );
        images.admit(admitted)?;
        Ok(Self {
            registry: crate::instance::Registry::new(
                images.finish(),
                binder,
                Arc::clone(process.ids()),
            ),
        })
    }

    pub async fn open(
        &self,
        spec: &crate::instance::InstanceSpec<'_>,
        seal: crate::instance::StoreSeal,
    ) -> Result<busbar_ports::store::StoreHandle, crate::instance::OpenError> {
        let needs = Arc::new(crate::chains::DeniedNeeds);
        let refs: Arc<dyn busbar_ports::binder::RefSource> = Arc::new(crate::chains::DeniedRefs);
        self.registry.open_store(spec, &needs, &refs, seal).await
    }
}

/// Pass-through binder for plugins with no secret/trust/dest positions; refuses any declared custody path.
pub(crate) struct PlainBinder;

impl busbar_ports::binder::ConfigBinder for PlainBinder {
    fn freeze_network(
        &self,
        _instance: u64,
        endpoints: &[busbar_ports::binder::NetworkEndpoint],
    ) -> Result<(), busbar_ports::binder::BindError> {
        if endpoints.is_empty() {
            Ok(())
        } else {
            Err(busbar_ports::binder::BindError::BadNetwork)
        }
    }
    fn bind(
        &self,
        _instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        _ref_paths: &[&str],
    ) -> Result<busbar_contract::secure::SecureVec, busbar_ports::binder::BindError> {
        if let Some(pointer) = secret_paths
            .iter()
            .chain(trust_paths)
            .chain(dest_paths)
            .next()
        {
            return Err(busbar_ports::binder::BindError::NotAReference {
                pointer: (*pointer).into(),
            });
        }
        Ok(busbar_contract::secure::SecureVec::from(config))
    }
    fn resolve_refs<'a>(
        &'a self,
        _instance: u64,
        _slot: u32,
        bound: busbar_contract::secure::SecureVec,
        _source: &'a dyn busbar_ports::binder::RefSource,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_contract::secure::SecureVec, busbar_ports::binder::BindError>,
    > {
        Box::pin(async move { Ok(bound) })
    }
    fn unbind(&self, _instance: u64) {}
    fn bind_any(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<busbar_contract::secure::SecureVec, busbar_ports::binder::BindError> {
        self.bind(
            instance,
            config,
            secret_paths,
            trust_paths,
            dest_paths,
            ref_paths,
        )
    }
    fn unbind_refs(
        &self,
        _instance: u64,
        bound: &[u8],
    ) -> Result<busbar_contract::secure::SecureVec, busbar_ports::binder::BindError> {
        Ok(busbar_contract::secure::SecureVec::from(bound))
    }
    fn secret(
        &self,
        _instance: u64,
        _handle: u32,
    ) -> Option<busbar_contract::secret_ref::SecretRef> {
        None
    }
    fn trust(
        &self,
        _instance: u64,
        _handle: u32,
    ) -> Option<Arc<busbar_ports::binder::TrustAnchor>> {
        None
    }
    fn dest(&self, _instance: u64, _handle: u32) -> Option<Arc<busbar_ports::binder::DestDef>> {
        None
    }
}

impl NativeStores {
    pub fn plain(admitted: crate::admit::Admitted) -> Result<Self, crate::refusal::Refusal> {
        Self::new(admitted, Arc::new(PlainBinder))
    }
}

/// Single-image transport registry for tests outside a full composition root.
pub struct NativeTransports {
    registry: crate::instance::Registry,
    identity: String,
}

impl NativeTransports {
    pub fn plain(admitted: crate::admit::Admitted) -> Result<Self, crate::refusal::Refusal> {
        let process = shared_process().map_err(|error| {
            crate::refusal::Refusal::new(
                crate::refusal::RefusalCode::Integrity,
                "process",
                error.clone(),
                "process resources",
            )
        })?;
        let identity = admitted.identity().to_owned();
        let mut images = crate::instance::ImagesBuilder::new(
            &crate::host_fns::HOST,
            Arc::clone(process.slots()),
            crate::instance::Ceilings::DEFAULT,
        );
        images.admit(admitted)?;
        Ok(Self {
            registry: crate::instance::Registry::new(
                images.finish(),
                Arc::new(PlainBinder),
                Arc::clone(process.ids()),
            ),
            identity,
        })
    }

    pub async fn open(
        &self,
        name: &str,
    ) -> Result<Arc<dyn busbar_ports::transport::TransportPort>, crate::instance::OpenError> {
        let spec = crate::instance::InstanceSpec {
            purpose: crate::instance::OpenPurpose::Canonical,
            store_migration: None,
            identity: &self.identity,
            name,
            config_json: b"{}",
            limits: busbar_plugin_sdk::host_side::caller::InstanceLimits::default(),
            public_url: None,
            caller_upstreams: &[],
            token_exchange_upstreams: &[],
            route_auth: None,
            expected_units: None,
            private_reach: &[],
        };
        let needs = Arc::new(crate::chains::DeniedNeeds);
        let refs: Arc<dyn busbar_ports::binder::RefSource> = Arc::new(crate::chains::DeniedRefs);
        self.registry.open_transport(&spec, &needs, &refs).await
    }
}
