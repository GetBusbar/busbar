// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Guarded source resolution through admitted secret owners.
//! Source settings remain opaque until the owning plugin receives the kind boundary encoding.

pub use busbar_contract::secret_ref::SecretRef;

/// The marker every blank-secret refusal carries, so a caller can keep its own operator text.
pub(crate) const BLANK_MARKER: &str = "(BLANK)";

/// A value with no content: empty, or valid UTF-8 that is only (Unicode) whitespace. Bytes that
/// are not UTF-8 (a raw binary key) are never blank.
fn is_blank(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|s| s.trim().is_empty())
}

/// Cheap to clone: a clone shares the one plugin resolver (and the instances it opened), so a
/// re-lend poll re-resolves through exactly what the build resolved through.
#[derive(Clone)]
pub struct SecretResolver {
    plugin: Option<std::sync::Arc<ScopedPluginResolve>>,
    /// The secret shorthand of the generation this resolver serves (SECRET-SHORTHAND-BOOT §3.4):
    /// what settings, fills and references written in that generation are read under. Empty for a
    /// resolver bound to no generation (canonical references only).
    sources: std::sync::Arc<busbar_contract::secret_ref::Sugars>,
}

pub type Held = busbar_contract::redacted::Secret<Vec<u8>>;

pub type HeldText = busbar_contract::redacted::Secret<String>;

pub type ScopedPluginResolve = dyn Fn(
        &str,
        &busbar_contract::plugin_settings::Settings,
        Option<&busbar_contract::config_time::ConfigScope>,
    ) -> Result<Held, SecretRefused>
    + Send
    + Sync;

pub type ScopedPluginResolveFn = Box<ScopedPluginResolve>;

pub use busbar_contract::secret::SecretRefused;

fn refusal(error_kind: u32, text: String) -> SecretRefused {
    SecretRefused { error_kind, text }
}

impl SecretResolver {
    pub fn builtins_only() -> Self {
        Self {
            plugin: None,
            sources: std::sync::Arc::default(),
        }
    }

    /// This resolver, serving the generation whose grammar declares `sources`.
    #[must_use]
    pub fn with_sources(mut self, sources: busbar_contract::secret_ref::Sugars) -> Self {
        self.sources = std::sync::Arc::new(sources);
        self
    }

    /// The secret shorthand of the generation this resolver serves.
    #[must_use]
    pub fn sugars(&self) -> &busbar_contract::secret_ref::Sugars {
        &self.sources
    }

    pub fn with_scoped_plugin(plugin: ScopedPluginResolveFn) -> Self {
        Self {
            plugin: Some(std::sync::Arc::from(plugin)),
            sources: std::sync::Arc::default(),
        }
    }

    pub(crate) fn resolve(&self, secret: &SecretRef) -> Result<Held, String> {
        self.resolve_with(secret, None).map_err(|r| r.text)
    }

    pub(crate) fn resolve_at_config(
        &self,
        secret: &SecretRef,
        scope: &busbar_contract::config_time::ConfigScope,
    ) -> Result<Held, String> {
        self.resolve_with(secret, Some(scope)).map_err(|r| r.text)
    }

    pub(crate) fn resolve_string_at_config(
        &self,
        secret: &SecretRef,
        scope: &busbar_contract::config_time::ConfigScope,
    ) -> Result<HeldText, String> {
        Self::text_of(secret, self.resolve_at_config(secret, scope)?)
    }

    pub(crate) fn resolve_with(
        &self,
        secret: &SecretRef,
        scope: Option<&busbar_contract::config_time::ConfigScope>,
    ) -> Result<Held, SecretRefused> {
        use busbar_contract::secret::codes::{ERROR_KIND_INTERNAL, ERROR_KIND_INVALID};
        if secret.is_none() {
            return Err(refusal(ERROR_KIND_INVALID, NONE_HAS_NO_VALUE.to_string()));
        }
        if matches!(secret, SecretRef::Template(_)) {
            use busbar_contract::secret_ref::TemplateRefused;
            return secret
                .resolve_template_typed(&|reference| {
                    let bytes = self.resolve_with(reference, scope)?;
                    Self::text_of(reference, bytes)
                        .map_err(|text| refusal(ERROR_KIND_INVALID, text))
                })
                .map(|text| text.into_bytes())
                .map_err(|error| match error {
                    TemplateRefused::Source(error) => error,
                    TemplateRefused::TooLarge => {
                        refusal(ERROR_KIND_INVALID, "resolved template is too large".into())
                    }
                });
        }
        let source = secret.source().expect("non-template, non-keyless source");
        let module = source.module.as_str();
        let blank = || {
            refusal(
                ERROR_KIND_INVALID,
                format!(
                    "{} resolved to an EMPTY or whitespace-only {BLANK_MARKER} value; a secret \
                     must have content (fail-closed)",
                    secret.describe()
                ),
            )
        };
        // WP3 step 2: a resolver's own native source (the root's custody) answers first; the axis serves a
        // resolver bound to no source of its own.
        if let Some(axis) = axis().filter(|a| self.plugin.is_none() && a.answers(module)) {
            let settings = source.settings.encode().map_err(|_| {
                refusal(
                    ERROR_KIND_INVALID,
                    "source settings could not be encoded".into(),
                )
            })?;
            let seal = crate::seal::lend();
            let settings = settings.expose(&seal);
            let shared = axis
                .shared(module)
                .map_err(|text| refusal(ERROR_KIND_INTERNAL, text))?;
            let material = match scope {
                Some(scope) => shared.resolve_at_config(settings, scope),
                None => shared.resolve(settings),
            }?;

            if is_blank(material.expose(&crate::seal::lend())) {
                return Err(blank());
            }
            return Ok(material);
        }
        let Some(f) = &self.plugin else {
            return Err(refusal(
                ERROR_KIND_INVALID,
                format!(
                    "secret module '{module}' is not admitted and no plugin resolver is enabled, \
                 so no source can resolve {}; a secret that \
                 cannot resolve is a hard error (fail-closed)",
                    secret.describe()
                ),
            ));
        };
        // The plugin's free refusal text is dropped here: it is plugin-authored and a plugin that
        // echoes the value would print it into the boot/apply error. Only its class survives, so
        // core names the reference itself, as the operator wrote it (`secret env:VAR`).
        let bytes = f(module, &source.settings, scope).map_err(|r| {
            refusal(
                r.error_kind,
                format!(
                    "secret module '{module}' (a kind: secret plugin) failed to resolve {}: {}",
                    self.authored(secret),
                    SecretRefused::class_text(r.error_kind)
                ),
            )
        })?;
        if is_blank(bytes.expose(&crate::seal::lend())) {
            return Err(blank());
        }
        Ok(bytes)
    }

    /// A refused reference named as the operator wrote it, by core (SA-14 drops the source's own text, which
    /// is what named it before): `secret word:value` when its settings are exactly one setting of a shorthand
    /// this generation declares for its module, else [`SecretRef::describe`]. The native axis
    /// (`root/off_path/native_secrets.rs` `Calls::authored`) and the admin projection apply the same rule. A
    /// shorthand's value is the locator the operator wrote (the variable name, the path), never resolved
    /// material.
    fn authored(&self, secret: &SecretRef) -> String {
        let named = secret.source().and_then(|source| {
            let encoded = source.settings.encode().ok()?;
            let seal = crate::seal::lend();
            let only = busbar_contract::json::parse::<std::collections::BTreeMap<String, String>>(
                encoded.expose(&seal),
            )
            .ok()?;
            let mut entries = only.into_iter();
            let (Some((key, value)), None) = (entries.next(), entries.next()) else {
                return None;
            };
            self.sources
                .iter()
                .find(|sugar| sugar.answers(&source.module) && sugar.setting == key)
                .map(|sugar| format!("secret {}:{value}", sugar.word))
        });
        named.unwrap_or_else(|| secret.describe())
    }

    pub(crate) fn resolve_string(&self, secret: &SecretRef) -> Result<HeldText, String> {
        Self::text_of(secret, self.resolve(secret)?)
    }

    fn text_of(secret: &SecretRef, bytes: Held) -> Result<HeldText, String> {
        bytes.into_text().map_err(|e| match e {
            busbar_contract::redacted::NotText::NotUtf8 => format!(
                "secret {} resolved to non-UTF-8 bytes where a text secret is required",
                secret.describe()
            ),
            busbar_contract::redacted::NotText::Empty => format!(
                "secret {} resolved to an empty value after trimming trailing newlines \
                 (fail-closed)",
                secret.describe()
            ),
        })
    }
}

pub use busbar_contract::plugin_settings::ResolvedSettings;

pub(crate) fn resolve_settings(
    settings: &busbar_contract::plugin_settings::Settings,
    declared: &[String],
    reference: &[String],
    plugin: &str,
    resolver: &dyn busbar_contract::secret::SecretResolve,
    scope: &busbar_contract::config_time::ConfigScope,
) -> Result<ResolvedSettings, String> {
    // The shorthand of the generation the resolver serves (SECRET-SHORTHAND-BOOT §3.4).
    let none = busbar_contract::secret_ref::Sugars::default();
    settings.resolve(
        &busbar_contract::plugin_settings::Resolution {
            owner: plugin,
            secrets: declared,
            references: reference,
            sources: resolver.sources().unwrap_or(&none),
        },
        resolver,
        scope,
    )
}

pub(crate) fn resolve_export_settings(
    settings: &busbar_contract::plugin_settings::Settings,
    declared: &[String],
    reference: &[String],
    plugin: &str,
    resolver: &dyn busbar_contract::secret::SecretResolve,
    scope: &busbar_contract::config_time::ConfigScope,
) -> Result<ResolvedSettings, String> {
    let none = busbar_contract::secret_ref::Sugars::default();
    busbar_contract::export_calls::ExportOpening::new(settings.clone()).resolve(
        &busbar_contract::plugin_settings::Resolution {
            owner: plugin,
            secrets: declared,
            references: reference,
            sources: resolver.sources().unwrap_or(&none),
        },
        resolver,
        scope,
    )
}

#[cfg(test)]
pub(crate) fn wipe_strings(v: &mut serde_json::Value) {
    use zeroize::Zeroize as _;
    match v {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => items.iter_mut().for_each(wipe_strings),
        serde_json::Value::Object(map) => map.values_mut().for_each(wipe_strings),
        _ => {}
    }
}

impl busbar_contract::secret::SecretResolve for SecretResolver {
    fn sources(&self) -> Option<&busbar_contract::secret_ref::Sugars> {
        Some(&self.sources)
    }

    fn resolve(&self, secret: &SecretRef) -> Result<Held, String> {
        SecretResolver::resolve(self, secret)
    }

    fn resolve_string(&self, secret: &SecretRef) -> Result<HeldText, String> {
        SecretResolver::resolve_string(self, secret)
    }

    fn resolve_at_config(
        &self,
        secret: &SecretRef,
        scope: &busbar_contract::config_time::ConfigScope,
    ) -> Result<Held, String> {
        SecretResolver::resolve_at_config(self, secret, scope)
    }

    fn resolve_string_at_config(
        &self,
        secret: &SecretRef,
        scope: &busbar_contract::config_time::ConfigScope,
    ) -> Result<HeldText, String> {
        SecretResolver::resolve_string_at_config(self, secret, scope)
    }

    fn resolve_refusing(
        &self,
        secret: &SecretRef,
        scope: Option<&busbar_contract::config_time::ConfigScope>,
    ) -> Result<Held, SecretRefused> {
        self.resolve_with(secret, scope)
    }
}

const NONE_HAS_NO_VALUE: &str = "the `none` secret reference declares that there is NO credential, \
     so it has no value to resolve; it is accepted only where an absent credential is meaningful (a \
     provider `api_key` for a keyless upstream)";

pub(crate) fn axis() -> Option<&'static dyn busbar_contract::secret::SecretAxis> {
    crate::preflight::root_rows().secret_axis
}

/// The live secret axis, for a check that judges references against what admission published
/// (a build): [`crate::config_validate::Check::secret_axis`].
#[must_use]
pub fn live_axis() -> Option<&'static dyn busbar_contract::secret::SecretAxis> {
    axis()
}

/// The shorthand the LIVE secret axis declares: the set the last admission published. Only for the
/// process-lifetime plane and export machinery past admission that holds no generation of its own
/// (plane-bound fills, door section references, export sinks): the grammar pin makes the axis
/// equal the generation's grammar on every word the generation uses, except during a build
/// (SECRET-SHORTHAND-BOOT §3.11, OQ3: no per-generation axis). Every other reader takes the grammar
/// of its read or generation explicitly; the architecture check lists the files allowed here.
pub(crate) fn admitted_sugars() -> busbar_contract::secret_ref::Sugars {
    axis().map(|a| a.sugars()).unwrap_or_default()
}

/// Whether a reference to `module` resolves at config time: the admitted image fact the axis states
/// ([`SecretAxis::resolves_offline`](busbar_contract::secret::SecretAxis::resolves_offline), D_RESOLVES_OFFLINE, which
/// the loader accepts only from a signer allowed to state it), the same question for every arrival.
pub(crate) fn resolves_offline(module: &str) -> bool {
    axis().is_some_and(|a| a.resolves_offline(module))
}

pub fn resolve_linked_string_at_config(
    secret: &SecretRef,
    scope: &busbar_contract::config_time::ConfigScope,
) -> Result<HeldText, String> {
    SecretResolver::builtins_only().resolve_string_at_config(secret, scope)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/secret_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/resolver_tests.rs"]
mod resolver_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/settings_resolution_tests.rs"]
mod settings_resolution_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/linked_secret_hardening_tests.rs"]
mod linked_secret_hardening_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/loader_declared_settings.rs"]
mod loader_declared_settings;

#[cfg(test)]
#[cfg(busbar_unit_tests = "fixtures")] // shards c and d (config, config_validate, auth_bindings tests) install it
pub(crate) fn install_normal_root_metadata() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let source = include_str!("../../../../dist/default/Cargo.toml");
        let table = |name: &str| -> Vec<(&'static str, &'static str)> {
            let heading = format!("[package.metadata.busbar.{name}]");
            let mut inside = false;
            source
                .lines()
                .filter_map(|line| {
                    let line = line.trim();
                    if line.starts_with('[') {
                        inside = line == heading;
                        return None;
                    }
                    if !inside || line.is_empty() || line.starts_with('#') {
                        return None;
                    }
                    let (key, value) = line.split_once('=').expect("normal metadata assignment");
                    let key = key.trim().trim_matches('"').to_string();
                    let value: String = serde_json::from_str(value.trim())
                        .expect("normal metadata is a quoted string");
                    Some((
                        &*Box::leak(key.into_boxed_str()),
                        &*Box::leak(value.into_boxed_str()),
                    ))
                })
                .collect()
        };
        let operator = table("operator-auth");
        let row = operator
            .iter()
            .find(|(key, _)| *key == "row")
            .expect("normal root operator row")
            .1;
        let names = table("linked-name");
        let provider = names
            .iter()
            .find(|(key, _)| *key == row)
            .expect("normal root operator provider name")
            .1;
        // The normal root's operator row, as process start judges it from the admitted rows
        // (OPERATOR-FROM-ADMITTED-AUTH §3.3): its key answers, and its principal stays the
        // metadata's (none).
        busbar_kernel_identity::operator::install_operator(
            busbar_kernel_identity::operator::OperatorBinding::Bound(
                busbar_kernel_identity::operator::Judged {
                    words: Ok(Some(busbar_contract::auth_calls::OperatorClaim {
                        provider: provider.to_owned(),
                        canonical: provider.to_owned(),
                        principal: busbar_kernel_identity::operator::words()
                            .principal_id
                            .to_owned(),
                        first_party: true,
                        version: String::new(),
                        signer: String::new(),
                    })),
                    inert: Vec::new(),
                },
            ),
        );
    });
}

#[cfg(test)]
pub(crate) fn test_settings(
    map: &serde_json::Map<String, serde_json::Value>,
) -> busbar_contract::plugin_settings::Settings {
    map.clone().into()
}
#[cfg(test)]
pub(crate) fn test_settings_value(
    value: &serde_json::Value,
) -> busbar_contract::plugin_settings::Settings {
    serde_json::from_value(value.clone()).expect("fixture settings are an object")
}
#[cfg(test)]
pub(crate) fn test_resolved_value(settings: &ResolvedSettings) -> serde_json::Value {
    let encoded = settings.encode().expect("fixture settings encode");
    serde_json::from_slice(encoded.expose(&crate::seal::lend())).expect("fixture settings decode")
}

#[cfg(test)]
pub(crate) fn fixed_reference(label: &str) -> SecretRef {
    SecretRef::Source(busbar_contract::secret_ref::SourceReference {
        module: label.to_owned(),
        settings: Default::default(),
    })
}

/// Fixed guarded answers for kernel custody tests; no backend semantics or settings inspection.
#[cfg(test)]
pub(crate) fn fixed_resolver(
    bindings: Vec<(SecretRef, Result<Held, SecretRefused>)>,
) -> SecretResolver {
    SecretResolver::with_scoped_plugin(Box::new(move |module, settings, _scope| {
        bindings
            .iter()
            .find(|(reference, _)| {
                reference
                    .source()
                    .is_some_and(|source| source.module == module && &source.settings == settings)
            })
            .map(|(_, answer)| answer.clone())
            .unwrap_or_else(|| {
                Err(SecretRefused {
                    error_kind: busbar_contract::secret::codes::ERROR_KIND_NOT_FOUND,
                    text: "fixed source has no bound answer (fail-closed)".into(),
                })
            })
    }))
}

#[cfg(test)]
pub(crate) fn fixed_value(label: &str, value: &[u8]) -> SecretResolver {
    fixed_resolver(vec![(
        fixed_reference(label),
        Ok(Held::new(value.to_vec())),
    )])
}

#[cfg(test)]
pub(crate) fn descriptor_reference(value: &str) -> SecretRef {
    SecretRef::Source(busbar_contract::secret_ref::SourceReference {
        module: "fixture-source".into(),
        settings: [("slot".to_owned(), serde_json::Value::from(value))]
            .into_iter()
            .collect::<serde_json::Map<_, _>>()
            .into(),
    })
}

#[cfg(test)]
pub(crate) fn fixture_sources() -> busbar_contract::secret_ref::Sugars {
    use busbar_contract::plugin_settings::sugar_words::{
        REWRITE_SUGAR, REWRITE_SUGAR_ROLE, SUGAR_ROLE_FILL, SUGAR_ROLE_PATH,
    };
    let mut sources = busbar_contract::secret_ref::Sugars::default();
    for (word, owner, role) in [
        ("lookup", "first-source", SUGAR_ROLE_FILL),
        ("artifact", "second-source", SUGAR_ROLE_PATH),
    ] {
        sources
            .declare(
                owner,
                &[
                    (REWRITE_SUGAR, word.into(), "slot".into()),
                    (REWRITE_SUGAR_ROLE, word.into(), role.into()),
                ],
            )
            .unwrap();
    }
    sources
}
#[cfg(test)]
pub(crate) fn fixture_authored(yaml: &str) -> Result<SecretRef, busbar_contract::yaml::Error> {
    let sources = fixture_sources();
    busbar_contract::yaml::with_deserializer(yaml, |d| {
        busbar_contract::secret_ref::context::deserialize(d, &sources)
    })
}
