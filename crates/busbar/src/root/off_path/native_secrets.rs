// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The native secret axis's off-path code. [`NativeSecrets::publish_images`] runs once per image
//! preparation (`boot::images::prepare`). The [`SecretAxis`] impl and its per-module [`Calls`] are
//! asked only by the kernel's secret resolver and config admission (`busbar_kernel::config::secret`,
//! `config_validate`, both outside the request-path tree), at config build, never per request: a
//! resolution blocks its reader on the custody executor.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::plugin_settings::Settings;
use busbar_contract::redacted::Secret;
use busbar_contract::secret::{SecretAxis, SecretBytes, SecretCalls, SecretRefused};
use busbar_contract::secret_ref::{SecretRef, SourceReference, Sugars};

use crate::root::native_secrets::{Admitted, NativeSecrets, Opened};

impl NativeSecrets {
    /// References name the document's instances, including implicit shorthand instances,
    /// while admission describes images. Keep each instance's schema and provenance together.
    pub(crate) fn publish_instances(&self, grammar: &busbar_kernel::config::Grammar) {
        let admitted = self.admitted.load();
        let Some(admitted) = admitted.as_ref() else {
            return;
        };
        self.admitted.store(Some(Arc::new(Admitted {
            sugars: grammar.sugars.clone(),
            sources: admitted.sources.clone(),
            instances: Some(grammar.secret_instances.clone()),
            linked: admitted.linked.clone(),
            declaring_schema: admitted.declaring_schema.clone(),
            offline: admitted.offline.clone(),
        })));
    }

    /// Publish the native secret grammar the images prepare judged. `linked` names the identities of the linked
    /// images; every name a grammar source carries for one of them is linked. `settings` names the identities
    /// whose image declares module-level settings (its D_SCHEMA), whatever its arrival.
    pub(crate) fn publish_images<'a, 's, 'o>(
        &self,
        grammar: &busbar_kernel::config::Grammar,
        linked: impl Iterator<Item = &'a str>,
        settings: impl Iterator<Item = &'s str>,
        offline: impl Iterator<Item = &'o str>,
    ) {
        self.admitted.store(Some(Arc::new(Admitted {
            sugars: grammar.sugars.clone(),
            sources: grammar.secret_sources.clone(),
            instances: None,
            linked: linked.map(str::to_owned).collect(),
            declaring_schema: settings.map(str::to_owned).collect(),
            offline: offline.map(str::to_owned).collect(),
        })));
    }
}

impl SecretAxis for NativeSecrets {
    fn sugars(&self) -> Sugars {
        NativeSecrets::sugars(self)
    }

    fn answers(&self, module: &str) -> bool {
        self.source(module).is_some()
    }

    fn linked(&self, module: &str) -> bool {
        let Some(source) = self.source(module) else {
            return false;
        };
        self.admitted
            .load()
            .as_ref()
            .is_some_and(|admitted| admitted.linked.contains(&source.identity))
    }

    /// Whether a reference to `module` resolves at config time with no instance settings and no network: the
    /// image is compiled in AND its describe states D_RESOLVES_OFFLINE (the loader refuses a dropped-in image
    /// that states it, so the set holds only linked images).
    fn resolves_offline(&self, module: &str) -> bool {
        let Some(source) = self.source(module) else {
            return false;
        };
        self.admitted.load().as_ref().is_some_and(|admitted| {
            admitted.linked.contains(&source.identity)
                && admitted.offline.contains(&source.identity)
        })
    }

    /// The admitted image's own describe answers (its D_SCHEMA), the same lookup for a linked and a
    /// dropped-in image (R18).
    fn declares_module_settings(&self, module: &str) -> bool {
        let Some(source) = self.source(module) else {
            return false;
        };
        self.admitted
            .load()
            .as_ref()
            .is_some_and(|admitted| admitted.declaring_schema.contains(&source.identity))
    }

    /// A reference's settings against the image's reference schema (D_REF_SCHEMA), before anything resolves.
    fn check(&self, module: &str, settings: &Settings) -> Result<(), Vec<String>> {
        let Some(source) = self.source(module) else {
            return Ok(());
        };
        let check = busbar_contract::json::SchemaCheck::new(source.ref_schema.as_bytes()).map_err(
            |_| {
                vec![format!(
                    "secret module '{module}' has an invalid reference schema"
                )]
            },
        )?;
        let encoded = settings
            .encode()
            .map_err(|_| vec!["the reference settings could not be encoded".to_owned()])?;
        let seal = busbar_kernel::seal::lend();
        if check.is_valid(encoded.expose(&seal)) {
            Ok(())
        } else {
            Err(vec![format!(
                "the settings do not match secret module '{module}''s reference schema"
            )])
        }
    }

    fn shared(&self, module: &str) -> Result<Arc<dyn SecretCalls>, String> {
        if self.source(module).is_none() {
            return Err(format!(
                "secret module '{module}' is not an admitted native secret image"
            ));
        }
        let opened = self.opened.load_full().ok_or_else(|| {
            format!("secret module '{module}' is admitted but no secret instance is open yet")
        })?;
        Ok(Arc::new(Calls {
            module: module.to_owned(),
            sugars: self.sugars(),
            opened,
        }))
    }

    /// A native secret image is configured under `secrets:` and opened by the boot walk, never per reference:
    /// with no module-level settings this is the module's open instance.
    fn open(
        &self,
        module: &str,
        settings: Option<&Settings>,
        _resolve: &dyn Fn(&SecretRef) -> Result<SecretBytes, String>,
    ) -> Result<Arc<dyn SecretCalls>, String> {
        if settings.is_some_and(|settings| !settings.is_empty()) {
            return Err(format!(
                "secret module '{module}' is a native secret image: configure it under `secrets:`, which the \
                 boot opens; it is not opened per reference"
            ));
        }
        self.shared(module)
    }
}

/// One module's resolution through custody.
struct Calls {
    module: String,
    /// The admitted shorthand, to name a refused reference as the operator wrote it (`env:VAR`).
    sugars: Sugars,
    opened: Arc<Opened>,
}

impl SecretCalls for Calls {
    fn resolve(&self, settings_bytes: &[u8]) -> Result<Secret<Vec<u8>>, SecretRefused> {
        let settings: Settings =
            busbar_contract::json::parse(settings_bytes).map_err(|_| SecretRefused {
                error_kind: busbar_contract::secret::codes::ERROR_KIND_INVALID,
                text: "the reference settings are not a JSON object".to_owned(),
            })?;
        let reference = SecretRef::Source(SourceReference {
            module: self.module.clone(),
            settings,
        });
        self.opened
            .prefix
            .resolve_blocking(&self.opened.runtime, reference)
            .map_err(|refused| SecretRefused {
                error_kind: refused.error_kind,
                text: format!(
                    "{} cannot resolve: {}",
                    self.authored(settings_bytes),
                    SecretRefused::class_text(refused.error_kind)
                ),
            })
    }
}

impl Calls {
    /// Custody's refusal names no source (§12.2 step 4); the operator's diagnostic names the reference as
    /// authored, as 1.5.5 did (`secret env:VAR cannot resolve`): `secret word:value` when the settings are exactly
    /// one declared shorthand's single setting for this module (by name or alias), else the module alone. A
    /// shorthand's value is the locator the operator wrote, never resolved material.
    fn authored(&self, settings: &[u8]) -> String {
        busbar_contract::json::parse::<BTreeMap<String, String>>(settings)
            .ok()
            .filter(|only| only.len() == 1)
            .and_then(|only| only.into_iter().next())
            .and_then(|(key, value)| {
                self.sugars
                    .iter()
                    .find(|sugar| sugar.answers(&self.module) && sugar.setting == key)
                    .map(|sugar| format!("secret {}:{value}", sugar.word))
            })
            .unwrap_or_else(|| format!("secret module '{}'", self.module))
    }
}
