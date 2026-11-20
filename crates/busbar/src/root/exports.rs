// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::export_calls::{ExportAxis, Probed};

#[path = "export_ports.rs"]
pub(crate) mod ports;

/// The root's export axis. Every export sink is a MIN-3 image: a module word is answered from the
/// read's admitted images (their signer and linkage), and the export instance itself is opened by the
/// boot walk (`min3_boot`) and pumped through `busbar_plugin_loader::export_pump`.
#[derive(Debug)]
pub struct RootExports;

pub static EXPORTS: RootExports = RootExports;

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
    let streams = described
        .items
        .iter()
        .find(|(t, _)| *t == tag::D_STREAMS)
        .map(|(_, body)| body.clone())
        .unwrap_or_default();
    let declared = described
        .items
        .iter()
        .find(|(t, _)| *t == tag::D_RECORDER)
        .map(|(t, body)| -> Result<busbar_contract::export_calls::RecorderRequirements, String> {
            let rec = busbar_plugin_abi::records::Rec { tag: *t, body };
            let needs = rec.pod::<RecorderRec>().map_err(|e| {
                format!("export.{instance}: the exporter's recorder declaration: {e:?}")
            })?;
            match usize::try_from(needs.key_gauge_limit) {
                Ok(key_gauge_limit) => Ok(busbar_contract::export_calls::RecorderRequirements {
                    retention_seconds: needs.retention_s,
                    key_gauge_limit,
                }),
                Err(_) => Err(format!(
                    "export.{instance}: the exporter's recorder key_gauge_limit {} does not fit this host",
                    needs.key_gauge_limit
                )),
            }
        });
    let (recorder, problems) = match declared {
        None => (None, Vec::new()),
        Some(Ok(requirements)) => (Some(requirements), Vec::new()),
        Some(Err(problem)) => (None, vec![problem]),
    };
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

    fn one_instance(&self, _module: &str) -> bool {
        false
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
