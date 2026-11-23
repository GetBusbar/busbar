// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DECLARED SETTINGS PATHS OF NATIVE (MIN-3) IMAGES: the kernel's `RootInstall::native_slots`.
//!
//! Config validation polices every secret reference in a module's settings by the paths its image declares
//! (`config_validate::undeclared_secret_refs`). A dropped-in image's registry row answers them by its archive
//! digest; a linked image has no archive and no registry row, so without these a reference at the field it
//! declares secret (the header auth plugin's `credential`) was refused as undeclared (BUSBAR-9007). The start
//! stage's image prepare publishes each admitted image's D_SECRET_PATH and D_REF_PATH positions under every
//! name it answers to, beside its operator claims.

use std::sync::Arc;

use arc_swap::ArcSwapOption;
use busbar_kernel::preflight::DeclaredSlots;
use busbar_plugin_abi::records::tag;

/// One admitted image: every name configuration may use for it (identity, alias, former names) and its paths.
struct Declared {
    names: Vec<String>,
    slots: DeclaredSlots,
}

/// The published declared paths of the admitted images: one per process.
static NATIVE: ArcSwapOption<Vec<Declared>> = ArcSwapOption::const_empty();

/// Publish the declared paths of the images the start stage admitted (`aliases`: identity and alias, as
/// admission paired them).
pub(crate) fn publish(
    images: &busbar_plugin_loader::instance::Images,
    aliases: &[(String, String)],
) {
    let declared = aliases
        .iter()
        .map(|(identity, alias)| {
            let mut names: Vec<String> = images
                .names(identity)
                .into_iter()
                .map(str::to_owned)
                .collect();
            if !alias.is_empty() && !names.contains(alias) {
                names.push(alias.clone());
            }
            Declared {
                names,
                slots: DeclaredSlots {
                    secret_paths: images.declared_paths(identity, tag::D_SECRET_PATH),
                    reference_paths: images.declared_paths(identity, tag::D_REF_PATH),
                },
            }
        })
        .collect();
    NATIVE.store(Some(Arc::new(declared)));
}

/// The kernel's `RootInstall::native_slots`: the paths the admitted image answering `module` declares; `None`
/// when no admitted image answers it (or before the start stage publishes them).
pub(crate) fn slots(module: &str) -> Option<DeclaredSlots> {
    NATIVE.load_full().and_then(|declared| {
        declared
            .iter()
            .find(|image| image.names.iter().any(|name| name == module))
            .map(|image| image.slots.clone())
    })
}
