// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export axis's off-path code: the export pumps' lifecycle (open, start, stop), never per
//! request; and the export axis the kernel asks while admitting a configuration.

use std::sync::Arc;

use busbar_contract::export_calls::{ExportAxis, Probed};

use crate::root::exports::ports::Exports;
use crate::root::exports::RootExports;

/// The export pumps' lifecycle, off the request path: [`Exports::new`] once per start (`min3_boot`),
/// [`Exports::calls`] once when `main` opens the export registry, [`Exports::start`] once, and
/// [`Exports::stop_until`] once at shutdown. The per-event append stays in `exports::ports`.
impl Exports {
    pub(crate) fn new(
        doors: Vec<(String, Arc<busbar_plugin_loader::export_pump::PortDoor>)>,
    ) -> Result<Self, String> {
        let mut owned = std::collections::BTreeMap::new();
        for (name, door) in doors {
            if owned.insert(name.clone(), door).is_some() {
                return Err(format!("duplicate opened export instance `{name}`"));
            }
        }
        Ok(Self { doors: owned })
    }

    pub(crate) fn calls(
        &self,
    ) -> std::collections::BTreeMap<String, Arc<dyn busbar_contract::export_calls::ExportCalls>>
    {
        self.doors
            .iter()
            .map(|(name, door)| {
                (
                    name.clone(),
                    Arc::clone(door) as Arc<dyn busbar_contract::export_calls::ExportCalls>,
                )
            })
            .collect()
    }

    pub(crate) fn start(&self) -> Result<(), String> {
        for door in self.doors.values() {
            door.start()?;
        }
        Ok(())
    }

    pub(crate) fn stop_until(
        self,
        deadline: std::time::Instant,
    ) -> Vec<(String, busbar_plugin_loader::export_pump::StopReport)> {
        for door in self.doors.values() {
            door.begin_drain(deadline);
        }
        self.doors
            .into_iter()
            .map(|(name, door)| (name, door.stop_until(deadline)))
            .collect()
    }
}

// The export axis (`RootExports`'s `ExportAxis`), off the request path: the kernel asks it only
// while admitting a configuration (`busbar_kernel::off_path::export`, `preflight`), never per request.

/// The generation's images and the identity `module` names in them (DES-NATIVE-FIRST-PARTY r3 §3.1).
/// `None`: the read carries no images, or they do not resolve the word.
fn native<'r>(
    module: &str,
    read: Option<&'r (dyn std::any::Any + Send + Sync)>,
) -> Option<(&'r busbar_plugin_loader::instance::Images, String)> {
    let images = &read?
        .downcast_ref::<crate::root::boot::images::FileImages>()?
        .images;
    let identity = images.identity_of(module)?;
    Some((images, identity))
}

/// The generation's admitted export image `module` names, linked or dropped in alike (one lookup,
/// the owner's ruling): its identity and describe. `None` when no admitted image answers to the word
/// or the image is of another kind.
fn export_image(
    module: &str,
    read: Option<&(dyn std::any::Any + Send + Sync)>,
) -> Option<busbar_plugin_loader::instance::Described> {
    let (images, identity) = native(module, read)?;
    images
        .described(&identity)
        .filter(|described| described.kind == busbar_plugin_abi::types::KindCode::Export)
}

/// What an export image's describe states, as the kernel's config admission asks it (§8.5): its
/// D_STREAMS ids (the stream bytes of [`Probed`]; absent = none) and its D_RECORDER needs. Settings are
/// the instance's own and are judged by its open, as for every other kind.
fn probed(instance: &str, described: &busbar_plugin_loader::instance::Described) -> Probed {
    use busbar_plugin_abi::kinds::export::export::{tag, RecorderRec};
    let mut problems = Vec::new();
    let streams = described
        .items
        .iter()
        .find(|(t, _)| *t == tag::D_STREAMS)
        .map(|(_, body)| body.clone())
        .unwrap_or_default();
    let recorder = described
        .items
        .iter()
        .find(|(t, _)| *t == tag::D_RECORDER)
        .and_then(|(t, body)| {
            let rec = busbar_plugin_abi::records::Rec { tag: *t, body };
            let needs = match rec.pod::<RecorderRec>() {
                Ok(needs) => needs,
                Err(e) => {
                    problems.push(format!("export.{instance}: the exporter's recorder declaration: {e:?}"));
                    return None;
                }
            };
            match usize::try_from(needs.key_gauge_limit) {
                Ok(key_gauge_limit) => Some(busbar_contract::export_calls::RecorderRequirements {
                    retention_seconds: needs.retention_s,
                    key_gauge_limit,
                }),
                Err(_) => {
                    problems.push(format!(
                        "export.{instance}: the exporter's recorder key_gauge_limit {} does not fit this host",
                        needs.key_gauge_limit
                    ));
                    None
                }
            }
        });
    (Some(streams), problems, recorder)
}

impl ExportAxis for RootExports {
    fn probe(
        &self,
        module: &str,
        instance: &str,
        _settings: &busbar_contract::plugin_settings::ResolvedSettings,
        read: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Option<Probed> {
        export_image(module, read).map(|described| probed(instance, &described))
    }

    fn check(
        &self,
        _module: &str,
        _phase: u32,
        _instances: &[(String, &busbar_contract::plugin_settings::ResolvedSettings)],
    ) -> Option<Vec<String>> {
        None
    }

    fn linked(&self, module: &str, read: Option<&(dyn std::any::Any + Send + Sync)>) -> bool {
        native(module, read).is_some_and(|(images, identity)| images.linked(&identity))
    }

    fn first_party(&self, module: &str, read: Option<&(dyn std::any::Any + Send + Sync)>) -> bool {
        native(module, read).is_some_and(|(images, identity)| images.first_party(&identity))
    }

    /// The refusal words the admitted export image states at D_ONE_INSTANCE, read as `probe` reads its images.
    fn one_instance(
        &self,
        module: &str,
        read: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Option<String> {
        export_image(module, read)?
            .paths(busbar_plugin_abi::kinds::export::export::tag::D_ONE_INSTANCE)
            .next()
            .map(str::to_owned)
    }

    fn linked_modules(&self, read: Option<&(dyn std::any::Any + Send + Sync)>) -> Vec<String> {
        let Some(images) = read
            .and_then(|read| read.downcast_ref::<crate::root::boot::images::FileImages>())
            .map(|files| &files.images)
        else {
            return Vec::new();
        };
        images
            .identities()
            .filter(|identity| {
                images.described(identity).is_some_and(|described| {
                    described.kind == busbar_plugin_abi::types::KindCode::Export
                })
            })
            .flat_map(|identity| images.names(identity))
            .map(str::to_owned)
            .collect()
    }

    fn routes(&self, _module: &str) -> Vec<busbar_contract::route::Route> {
        Vec::new()
    }

    fn public_routes(&self, _module: &str) -> Vec<String> {
        Vec::new()
    }

    fn persistent_routes(&self, _module: &str) -> Vec<String> {
        Vec::new()
    }

    fn secret_refs(&self, module: &str) -> Vec<String> {
        use busbar_contract::plugin_rows::PluginRows;
        crate::root::linked::dropped()
            .map(|registry| registry.secret_slots(module))
            .unwrap_or_default()
    }

    fn reference_fields(&self, module: &str) -> Vec<String> {
        use busbar_contract::plugin_rows::PluginRows;
        crate::root::linked::dropped()
            .map(|registry| registry.reference_slots(module))
            .unwrap_or_default()
    }

    /// Read from the admitted image's own settings schema (its D_SCHEMA), linked or dropped in alike.
    fn recorder_settings(
        &self,
        module: &str,
        read: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Result<Vec<(String, String)>, String> {
        let Some(schema) = export_image(module, read).and_then(|described| described.schema) else {
            return Ok(Vec::new());
        };
        let schema = busbar_contract::json::parse_value(schema.as_bytes())
            .map_err(|e| format!("its settings schema is not valid JSON: {e}"))?;
        busbar_contract::export_calls::recorder_marks(&schema)
    }
}
