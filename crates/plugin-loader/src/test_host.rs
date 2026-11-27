// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SAFE TEST HOST: tests admit MIN-3 images through the loader's own `admit_linked` and `admit` (the
//! dropped-in image staged and opened exactly as in production), signed by a fixed test key that only
//! [`test_trust`] trusts, with no `unsafe`.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

/// What a test prints, on stdout, when it ends early in [`needs_dropped_in_plugins`].
const DROPPED_IN_PLUGINS_SKIP: &str = "skipped: this platform does not load dropped-in plugins \
     (busbar_plugin_loader::admit::LOADS_DROPPED_IN_PLUGINS is false)";

/// The one exit a test that ends early leaves through, handed in by the composition root
/// (`root::exit::exit`, which hands an unpublished first start over). The loader has no exit of its own.
static EXIT: std::sync::OnceLock<fn(i32) -> !> = std::sync::OnceLock::new();

/// Hand the loader's test host the process's one exit; the first hand-in stands.
pub fn hand_in_exit(exit: fn(i32) -> !) {
    let _ = EXIT.set(exit);
}

/// Print `line` straight to the stream, past libtest's capture, so a parent reading this child's stdout
/// sees it, then leave through the handed-in `exit` with code 0. With none handed in the process cannot end
/// early, so this panics with the same line and the test fails.
pub(crate) fn end_early(line: &str, exit: Option<fn(i32) -> !>) -> ! {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
    drop(out);
    match exit {
        Some(exit) => exit(0),
        None => panic!("{line}; no exit was handed in (test_host::hand_in_exit), so this test cannot end early"),
    }
}

/// The first step of a test that needs the dropped-in plugin library `needs` names (a `busbar-ci-checks test-libs`
/// variable or a built example). Where the platform loads dropped-in plugins
/// ([`crate::admit::LOADS_DROPPED_IN_PLUGINS`]) it does nothing, so an unset variable still fails the test naming
/// it. Elsewhere the test ends here and passes: it prints one line naming the capability and `needs`, and its
/// process exits 0 through the exit root handed in ([`hand_in_exit`]). That is only sound when the process runs this one test, as cargo-nextest and a parent test
/// that re-runs itself in a child start it (`--exact`); a process running several tests cannot end one of them
/// early, so there the test fails with the same line.
///
/// # Panics
/// Off a platform that loads dropped-in plugins, when this process was not started for one exact test.
pub fn needs_dropped_in_plugins(needs: &str) {
    if crate::admit::LOADS_DROPPED_IN_PLUGINS {
        return;
    }
    let line = format!("{DROPPED_IN_PLUGINS_SKIP}: this test needs {needs}");
    assert!(
        std::env::args_os().any(|arg| arg.as_os_str() == "--exact"),
        "{line}; run it alone (cargo nextest, or `-- --exact <test>`) to skip it"
    );
    end_early(&line, EXIT.get().copied())
}

/// Whether a child test process whose stdout is `output` ended early in [`needs_dropped_in_plugins`]: a parent
/// that re-runs a test in a child then passes without the child's witness, printing why. Never where the
/// platform loads dropped-in plugins.
#[must_use]
pub fn dropped_in_plugins_skipped(output: &str) -> bool {
    let skipped =
        !crate::admit::LOADS_DROPPED_IN_PLUGINS && output.contains(DROPPED_IN_PLUGINS_SKIP);
    if skipped {
        println!("{DROPPED_IN_PLUGINS_SKIP}: the child test ended early");
    }
    skipped
}

/// The bytes of the cdylib example `lib_name` (a MIN-3 image for [`admit_bytes`]), found where
/// a test looks: the variable named for it, `BUSBAR_PLUGIN_CDYLIB`, or the build profile directory.
///
/// # Panics
/// When no such library exists (the panic names where it looked) or it cannot be read.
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

/// The test signer and dropped-in admission, moved to [`crate::test_native`]; named here until this file goes.
#[cfg(any(unix, windows))]
pub use crate::test_native::admit_bytes;
pub use crate::test_native::{test_key, test_manifest, test_sign, test_trust, TEST_PUBLISHER};

/// A compiled-in MIN-3 image, through the loader's `admit_linked` (steps 3 to 7 on the static).
///
/// # Errors
/// The loader's refusal.
pub fn admit_linked(
    plugin: &'static busbar_plugin_sdk::ffi::LinkedPlugin,
) -> Result<crate::admit::Admitted, crate::refusal::Refusal> {
    crate::admit::admit_linked(plugin)
}

/// Native stores for tests outside a booted root (the dist fixtures): one registry over one admitted store image,
/// opening each instance with no Needs and no reference sources. Enough for a store whose `open` makes no NEED and
/// binds no reference (a local file store: it calls only host services). The registry
/// outlives every handle it opened.
pub struct NativeStores {
    registry: crate::instance::Registry,
}

/// The test binary's one set of process plugin resources (a process installs its plugin sinks once).
///
/// # Errors
/// The resources could not start.
pub fn shared_process() -> Result<&'static crate::process::ProcessResources, &'static String> {
    static PROCESS: std::sync::OnceLock<Result<crate::process::ProcessResources, String>> =
        std::sync::OnceLock::new();
    PROCESS
        .get_or_init(crate::process::ProcessResources::new)
        .as_ref()
}

impl NativeStores {
    /// One registry over `admitted`, binding through `binder` (the kernel's `plugin_config::Binder`).
    ///
    /// # Errors
    /// The process resources or the image's admission refusal.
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

    /// `Registry::open_store` for `spec` under `seal`, with every NEED denied and no reference source.
    ///
    /// # Errors
    /// The open's refusal.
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

/// A binder for a store that binds nothing: its config passes through unchanged and no secret, trust, dest or
/// reference position is bound (a local file store's `db_path`, the bench's in-memory store). A declared position
/// that holds a value is refused, so a store that needs custody is never opened over it.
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
    ) -> Result<Vec<u8>, busbar_ports::binder::BindError> {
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
        Ok(config.to_vec())
    }
    fn resolve_refs<'a>(
        &'a self,
        _instance: u64,
        _slot: u32,
        bound: Vec<u8>,
        _source: &'a dyn busbar_ports::binder::RefSource,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_contract::secure::SecureVec, busbar_ports::binder::BindError>,
    > {
        Box::pin(async move { Ok(busbar_contract::secure::SecureVec::from(bound)) })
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
    ) -> Result<Vec<u8>, busbar_ports::binder::BindError> {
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
    /// [`NativeStores::new`] with a binder that binds nothing ([`PlainBinder`]): for a store whose config holds no
    /// secret, trust or dest position (plugin-bench's native store workload).
    ///
    /// # Errors
    /// As [`NativeStores::new`].
    pub fn plain(admitted: crate::admit::Admitted) -> Result<Self, crate::refusal::Refusal> {
        Self::new(admitted, Arc::new(PlainBinder))
    }
}

/// Native transports for tests outside a booted root: one registry over one admitted transport image, opening each
/// instance of it with `{}` as its config, no Needs, no reference source and a binder that binds nothing
/// ([`PlainBinder`]). Enough for a transport whose `open` makes no NEED (a linked fixture framer: what a scripted
/// test transport takes its real `TransportSession`s from). The registry outlives every port it opened.
pub struct NativeTransports {
    registry: crate::instance::Registry,
    identity: String,
}

impl NativeTransports {
    /// One registry over `admitted`, on the test binary's one set of process plugin resources.
    ///
    /// # Errors
    /// The process resources or the image's admission refusal.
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

    /// `Registry::open_transport` of instance `name` of the image, with every NEED denied and no reference source.
    ///
    /// # Errors
    /// The open's refusal.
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
        };
        let needs = Arc::new(crate::chains::DeniedNeeds);
        let refs: Arc<dyn busbar_ports::binder::RefSource> = Arc::new(crate::chains::DeniedRefs);
        self.registry.open_transport(&spec, &needs, &refs).await
    }
}
