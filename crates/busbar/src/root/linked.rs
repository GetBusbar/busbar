// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use busbar_kernel::plane_driver::EngineHost;
use busbar_kernel::preflight::RootInstall;

pub type Compose = Box<dyn FnOnce(&dyn busbar_contract::secret::SecretResolve) + Send>;

/// The build's linked table (`$OUT_DIR/linked.rs`, written by `linked_gen.rs`). Every plugin is a
/// MIN-3 image ([`LinkedImage`]); the other axes are the linked crates' Rust entries.
pub struct Linked {
    /// Compiled MIN-3 headers, admitted through the same checked loader path on every platform.
    pub images: &'static [LinkedImage],

    pub protocol_seams: &'static [fn()],

    pub on_host: &'static [fn(&Arc<dyn EngineHost>)],

    pub compose: &'static [fn(&busbar_kernel::config::RootCfg) -> Option<Compose>],

    pub claims: &'static [LinkedClaims],
}

/// The generated root calls the loader with the plugin's unforgeable static header. Keeping the
/// admission function here avoids exposing the FFI header representation in the composition root.
pub struct LinkedImage {
    pub alias: &'static str,
    pub admit: fn() -> Result<
        busbar_plugin_loader::admit::Admitted,
        busbar_plugin_loader::refusal::Refusal,
    >,
}

/// One linked plane's contribution to the boot seal: the pure plane registered under its own key,
/// and the claims that plane declares.
#[derive(Clone, Copy)]
pub struct LinkedClaims {
    /// The pure plane, as the seal's registry holds it.
    pub plane: fn() -> Arc<dyn busbar_contract::plugin::Plugin>,
    /// The bytes it claims.
    pub claims: &'static [busbar_contract::grammar::Claim],
}

pub struct RootUnit {
    pub seal: Option<fn() -> Result<(), String>>,

    pub on_config: Option<fn(&busbar_kernel::config::limits::LimitsResolved)>,

    #[cfg(test)]
    pub opens_book: bool,

    #[cfg(any(test, distribution_root))]
    pub on_book: Option<fn(&BookCtx<'_>)>,
}

#[cfg(any(test, distribution_root))]
pub struct BookCtx<'a> {
    pub book: &'a crate::root::durability::NodeBook,
    /// The app the book was opened for: what the mounted owner tests' steps read.
    #[cfg(test)]
    #[allow(dead_code)]
    // TODO(lint-debt): test-only item with no remaining reader; delete with its writers.
    pub app: &'a busbar_kernel::state::App,
}

pub fn register_protocols(linked: &Linked) {
    for install in linked.protocol_seams {
        install();
    }
}

/// The root's install record: the seams the kernel reads of the composition root. A seam the old
/// plugin interface served (the door auth axis, the auth chain module, the dispatcher latch) has no
/// root half any more and is stated absent.
pub fn register_stores() {
    busbar_kernel::preflight::install_linked_rows(RootInstall {
        linked_images: linked_images(),
        registry_build: Some(crate::root::boot::registry_rows),
        endpoint_locate: Some(crate::root::boot::locate_provider_destination),
        plugins_fetch: Some(crate::root::boot::plugins_fetch),
        // WP3 hook step: native hooks open only in the serving walk; the kernel opens none.
        // WP3 step 2: the native secret images, through custody; their set is the images prepare's.
        secret_axis: Some(&crate::root::native_secrets::NATIVE),

        rate_apply: Some(&crate::root::kernel::PriceTableRepricer),
        rate_epoch: Some(&crate::root::kernel::PriceTableRepricer),
        export_axis: Some(&crate::root::exports::EXPORTS),
        admission: Some(&crate::root::admission::ADMISSION),
        durable: Some(&crate::root::admission::DURABLE),
        hook_facts: Some(&crate::root::off_path::hooks::NATIVE),

        in_process_auth: None,
        native_auth: Some(crate::root::native_operator::answers_auth),
        native_issued: Some(crate::root::native_operator::issued_shapes),
        native_slots: Some(crate::root::native_slots::slots),
        config_projection: Some(crate::root::door_steps::door_config),
        admitted_grammar: Some(crate::root::boot::admitted_grammar),
    });
}

static DISK: std::sync::OnceLock<std::sync::Arc<busbar_kernel::host_disk::DiskLane>> =
    std::sync::OnceLock::new();

pub(crate) fn disk_lane() -> std::sync::Arc<busbar_kernel::host_disk::DiskLane> {
    DISK.get_or_init(std::sync::Arc::default).clone()
}

/// Hold the start scan's registry of `plugins.dir` for the readers that answer from it (the export
/// axis's secret and reference fields).
pub(crate) fn register_dropped(dropped: Option<&'static crate::root::loader::PluginRegistry>) {
    if let Some(registry) = dropped {
        let _ = DROPPED.set(registry);
    }
}

pub(crate) fn dropped() -> Option<&'static crate::root::loader::PluginRegistry> {
    DROPPED.get().copied()
}

static DROPPED: std::sync::OnceLock<&'static crate::root::loader::PluginRegistry> =
    std::sync::OnceLock::new();

/// The diagnostics catalogue: the host's own codes. A plugin's codes are numbers it declares and core
/// renders as `BUSBAR-<plugin>-NNNN` from the name it loaded the plugin under (`PluginCode`); they never
/// join this `BUSBAR-NNNN` catalogue, so no plugin declaration can refuse the boot.
pub fn register_diagnostics() -> busbar_kernel::diagnostics::Catalogue {
    busbar_kernel::diagnostics::Catalogue::lent(&[])
}

pub fn seal(units: &[&RootUnit]) {
    for seal in units.iter().filter_map(|u| u.seal) {
        if let Err(refusal) = seal() {
            eprintln!("busbar: {refusal}");
            crate::root::exit::exit(2);
        }
    }
}

#[cfg(test)]
#[path = "tests/linked_store_double.rs"]
mod linked_store_double;

/// The build's compiled-in MIN-3 images (`LINKED.images`), each admitted (the loader's `admit_linked`, a read of
/// the static header) for its verified identity and kind: the kernel's `RootInstall::linked_images` rows. An image
/// that does not admit has no row; the boot's own admission of the same rows refuses it.
fn linked_images() -> &'static [busbar_kernel::preflight::LinkedImage] {
    static ROWS: std::sync::OnceLock<Vec<busbar_kernel::preflight::LinkedImage>> =
        std::sync::OnceLock::new();
    ROWS.get_or_init(|| {
        crate::LINKED
            .images
            .iter()
            .filter_map(|row| {
                let admitted = (row.admit)().ok()?;
                Some(busbar_kernel::preflight::LinkedImage {
                    identity: admitted.identity().to_owned(),
                    alias: row.alias.to_owned(),
                    kind: crate::root::loader::admit::kind_word(admitted.kind()),
                    former_names: admitted
                        .plugin()
                        .former_names()
                        .split(',')
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned)
                        .collect(),
                })
            })
            .collect()
    })
}

#[cfg(test)]
#[path = "tests/retired_in_this_distribution.rs"]
mod retired_in_this_distribution;
