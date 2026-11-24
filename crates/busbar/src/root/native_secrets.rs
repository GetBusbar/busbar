// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel's one secret seam ([`SecretAxis`]) over native (MIN-3) secret images (WP3 step 2).
//!
//! Two facts feed it, each published where it is decided:
//! - the native secret grammar of the admitted images (their names, aliases, shorthand and reference schemas, and
//!   which are linked), published by `boot::images::prepare`, the one source of truth for secret words;
//! - the custody prefix of the opened secret instances, published by `BootSecrets::resolver`.
//!
//! A reference resolves through custody: the plugin sees the reference's settings only (I2). Nothing here opens
//! an instance; the boot walk opens every configured and shorthand instance. What runs off the request path
//! (publishing the images' grammar, the [`busbar_contract::secret::SecretAxis`] impl the kernel's resolver
//! asks) is in `off_path::native_secrets`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use busbar_contract::secret_ref::Sugars;
use busbar_kernel::config::grammar::SecretSource;

use crate::root::secret_custody::BootSecrets;

/// The admitted native secret images, as their grammar states them.
pub(crate) struct Admitted {
    pub(crate) sugars: Sugars,
    /// Every name and alias of an admitted secret image, with its identity and reference schema.
    pub(crate) sources: BTreeMap<String, SecretSource>,
    /// The current document's configured and implicit instance bindings, once typed.
    pub(crate) instances: Option<BTreeMap<String, SecretSource>>,
    /// The identities of the linked (compiled-in) secret images.
    pub(crate) linked: BTreeSet<String>,
    /// The identities of the secret images that declare module-level settings (a describe
    /// D_SCHEMA for their `secrets.<module>` block), linked and dropped-in alike.
    pub(crate) declaring_schema: BTreeSet<String>,
    /// The identities of the linked images whose describe states D_RESOLVES_OFFLINE (a dropped-in image stating
    /// it never reaches here: the loader refuses it at admission).
    pub(crate) offline: BTreeSet<String>,
}

/// The opened secret instances and the executor their synchronous readers dispatch onto.
pub(crate) struct Opened {
    pub(crate) prefix: Arc<BootSecrets>,
    pub(crate) runtime: tokio::runtime::Handle,
}

/// The native secret axis: one per process ([`NATIVE`]).
pub(crate) struct NativeSecrets {
    pub(crate) admitted: ArcSwapOption<Admitted>,
    pub(crate) opened: ArcSwapOption<Opened>,
}

/// The process's native secret axis, installed as `RootInstall.secret_axis`.
pub(crate) static NATIVE: NativeSecrets = NativeSecrets {
    admitted: ArcSwapOption::const_empty(),
    opened: ArcSwapOption::const_empty(),
};

impl NativeSecrets {
    /// Publish the custody prefix of the opened secret instances, with the executor resolution runs on.
    pub(crate) fn publish_opened(
        &self,
        prefix: &Arc<BootSecrets>,
        runtime: tokio::runtime::Handle,
    ) {
        self.opened.store(Some(Arc::new(Opened {
            prefix: Arc::clone(prefix),
            runtime,
        })));
    }

    /// Forget the opened prefix when it is `prefix` (its instances are closing): a later resolution answers
    /// "no secret instance is open" instead of reaching a closed instance. A prefix published since is kept.
    pub(crate) fn withdraw_opened(&self, prefix: &Arc<BootSecrets>) {
        self.opened.rcu(|opened| match opened {
            Some(opened) if Arc::ptr_eq(&opened.prefix, prefix) => None,
            other => other.clone(),
        });
    }

    /// The shorthand the admitted native secret images declare.
    pub(crate) fn sugars(&self) -> Sugars {
        self.admitted
            .load()
            .as_ref()
            .map(|admitted| admitted.sugars.clone())
            .unwrap_or_default()
    }

    /// Every admitted native secret source by name and alias, as the start stage published them (empty before).
    /// A shorthand resolves through its source (01149013b8), so every grammar that carries [`Self::sugars`]
    /// carries these too.
    pub(crate) fn sources(&self) -> BTreeMap<String, SecretSource> {
        self.admitted
            .load()
            .as_ref()
            .map(|admitted| admitted.sources.clone())
            .unwrap_or_default()
    }

    pub(crate) fn source(&self, module: &str) -> Option<SecretSource> {
        self.admitted.load().as_ref().and_then(|admitted| {
            admitted
                .instances
                .as_ref()
                .unwrap_or(&admitted.sources)
                .get(module)
                .cloned()
        })
    }
}

/// The native secret axis over this build's linked images alone, published once: what a test reads its references
/// through (the shorthand the linked secret images declare).
#[cfg(test)]
pub(crate) fn linked_for_tests() -> &'static NativeSecrets {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let process = crate::root::boot::images::process().expect("the process plugin resources");
        let images = crate::root::boot::images::fixture(
            &process,
            &busbar_kernel::config::PluginsCfg {
                enabled: false,
                ..Default::default()
            },
        )
        .expect("the linked images describe");
        images.publish_secrets();
    });
    &NATIVE
}

#[cfg(test)]
#[path = "tests/native_secrets.rs"]
mod tests;
