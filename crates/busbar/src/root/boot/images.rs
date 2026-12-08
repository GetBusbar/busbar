// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! S2 admission owns the same image leases through parsing and instance construction.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_kernel::config::grammar::PhaseOneIn;
use busbar_kernel::config::{Grammar, GrammarRefusal};
use busbar_plugin_loader::host_fns::HOST;
use busbar_plugin_loader::instance::{Ceilings, Images, ImagesBuilder};
use busbar_plugin_loader::process::ProcessResources;

#[derive(Clone)]
pub(crate) struct FileImages {
    pub(crate) images: Images,
    pub(crate) aliases: Vec<(String, String)>,
    pub(crate) grammar: Grammar,
    proofs: BTreeMap<String, ImageProof>,
}

pub(crate) fn prepare(
    process: &ProcessResources,
    input: &PhaseOneIn<'_>,
) -> Result<FileImages, GrammarRefusal> {
    prepare_with_registry(process, input).map(|(images, _)| images)
}

fn prepare_with_registry(
    process: &ProcessResources,
    input: &PhaseOneIn<'_>,
) -> Result<(FileImages, super::PluginRegistry), GrammarRefusal> {
    let mut plugins = input.plugins.clone();
    plugins.dir = input.dir.to_string_lossy().into_owned();
    for (name, version) in input.pins {
        plugins.min_versions.insert(name.clone(), version.clone());
        plugins
            .first_party_floors
            .insert(name.clone(), version.clone());
    }
    // The read owns one capture: executable admission and grammar consume its exact bytes.
    let metadata = super::scanned_registry(&plugins).map_err(GrammarRefusal)?;
    // Admission maps these bytes through the native load guard, which serves only an allocation it
    // holds the verified archive of: record this capture's images (each archive is re-validated by
    // the guard), or every dropped-in image is refused and stays off the MIN-3 path.
    super::remember_native_images(&metadata, &plugins);
    let admitted =
        crate::root::min3_boot::admit_images(&plugins, &metadata).map_err(GrammarRefusal)?;
    audit_untrusted(&admitted);
    let proofs: BTreeMap<String, ImageProof> = admitted
        .iter()
        .map(|(image, _)| {
            (
                image.identity().to_owned(),
                ImageProof {
                    kind: image.kind(),
                    digest: image.sha256().copied(),
                },
            )
        })
        .collect();
    let aliases: Vec<(String, String)> = admitted
        .iter()
        .map(|(image, alias)| (image.identity().to_owned(), alias.clone()))
        .collect();
    let mut builder = ImagesBuilder::new(&HOST, Arc::clone(process.slots()), Ceilings::DEFAULT);
    for (image, _) in admitted {
        let signer = image.signer().clone();
        if let Err(refusal) = builder.admit(image) {
            // A claim conflict names both claimants' archives (or `linked`).
            let file_of = |identity: &str| {
                metadata
                    .loadable()
                    .iter()
                    .find(|row| row.manifest.name == identity)
                    .map(|row| row.file.clone())
            };
            return Err(GrammarRefusal(busbar_plugin_loader::boot::claim_conflict(
                &refusal, &signer, &builder, &file_of,
            )));
        }
    }
    let images = builder.finish();
    // The build's carrier assignment, against these images' described facts (nothing is opened here).
    crate::root::min3_framers::validate(&images).map_err(GrammarRefusal)?;
    crate::root::settings_public::install_native(&images).map_err(GrammarRefusal)?;
    let grammar = crate::root::secret_grammar::of_images(
        &images,
        super::owners_of(&metadata),
        super::classify(&metadata, Some(&plugins)),
        super::skip_lines(metadata.skipped()),
    )
    .map_err(GrammarRefusal)?;
    let grammar =
        with_http_instances(grammar, &aliases, &proofs, &images).map_err(GrammarRefusal)?;
    Ok((
        FileImages {
            images,
            aliases,
            grammar,
            proofs,
        },
        metadata,
    ))
}

/// The part of a D_SCHEMA that decides whether it admits any module-level setting.
#[derive(serde::Deserialize)]
struct SettingsShape {
    #[serde(rename = "maxProperties")]
    max_properties: Option<u64>,
    #[serde(rename = "additionalProperties")]
    additional: Option<Additional>,
    properties: Option<BTreeMap<String, serde::de::IgnoredAny>>,
    #[serde(rename = "patternProperties")]
    patterns: Option<BTreeMap<String, serde::de::IgnoredAny>>,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Additional {
    Allowed(bool),
    Schema(serde::de::IgnoredAny),
}

/// Whether a secret image's D_SCHEMA admits any module-level setting. Stating a schema is not
/// declaring settings: the linked `env` and `file` images state `maxProperties: 0` (an empty object
/// only), so their `secrets:` block is refused. An unreadable schema declares none (fail closed).
fn schema_takes_settings(schema: &str) -> bool {
    let Ok(shape) = busbar_contract::json::parse_str::<SettingsShape>(schema) else {
        return false;
    };
    let closed = matches!(shape.additional, Some(Additional::Allowed(false)));
    let names_none = |names: Option<&BTreeMap<String, serde::de::IgnoredAny>>| {
        names.is_none_or(BTreeMap::is_empty)
    };
    shape.max_properties != Some(0)
        && !(closed && names_none(shape.properties.as_ref()) && names_none(shape.patterns.as_ref()))
}

#[derive(Clone, PartialEq, Eq)]
struct ImageProof {
    kind: busbar_plugin_sdk::types::KindCode,
    // A linked image cannot be replaced within the running process.
    digest: Option<[u8; 32]>,
}

/// Immutable archive identities that already participate in the bootstrap or its grammar.
pub(crate) struct BootImages {
    proofs: BTreeMap<String, ImageProof>,
}

impl FileImages {
    /// Publish these images' secret grammar as the process's native secret axis (WP3 step 2): the one source of the
    /// secret words `--validate`, `--list-plugins`, the start grammar and every later read use. Called by the boot
    /// for the images it serves, never by a per-read phase one (which mutates nothing).
    pub(crate) fn publish_secrets(&self) {
        crate::root::native_secrets::NATIVE.publish_images(
            &self.grammar,
            self.proofs
                .iter()
                .filter(|(_, proof)| proof.digest.is_none())
                .map(|(identity, _)| identity.as_str()),
            self.proofs
                .keys()
                .filter(|identity| {
                    self.images.described(identity).is_some_and(|described| {
                        described.kind == busbar_plugin_sdk::types::KindCode::Secret
                            && described
                                .schema
                                .as_deref()
                                .is_some_and(schema_takes_settings)
                    })
                })
                .map(String::as_str),
            self.proofs
                .iter()
                .filter(|(identity, proof)| {
                    proof.digest.is_none()
                        && self
                            .images
                            .described(identity)
                            .is_some_and(|described| described.resolves_offline())
                })
                .map(|(identity, _)| identity.as_str()),
        );
    }

    /// Publish these images' hook facts (WP3 hook step): the one source config validation reads hook names,
    /// linkage and ordering words from. Called by the stage that prepares the images it serves or validates, never
    /// by a per-read phase one (which mutates nothing).
    pub(crate) fn publish_hooks(&self) {
        crate::root::off_path::hooks::publish_images(
            &self.images,
            &self.aliases,
            self.proofs
                .iter()
                .filter(|(_, proof)| proof.digest.is_none())
                .map(|(identity, _)| identity.as_str()),
        );
    }

    /// Declare the scope kinds these plane images' routes state (each route's walk kind, and the
    /// resource kinds of a route that selects) and the kinds they check grants under that no route
    /// states (`D_CHECKED_KIND`), read from their describes before configuration is
    /// judged: `role_bindings.*.allowed_<root term>` is judged against them
    /// (`governance::plane_declares_kind`), as a key's grant is once the planes mount. Called by the
    /// stage that prepares the images it serves or validates, beside [`Self::publish_hooks`].
    /// Publishes too each plane's described data-listener routes under the instance it is admitted
    /// as: the plane claims the configuration check judges beside the plugin routes
    /// (`plugin_routes::build_route_table_beside_described`), as the boot does with the seats.
    pub(crate) fn publish_scope_kinds(&self) {
        use busbar_kernel::auth::route_record::wire::AdmissionItem;
        // Owned rows: each describe is an owned value dropped at the end of its iteration, so no
        // claim may borrow its routes past it.
        let mut plane_routes: Vec<(&str, Box<str>, u32)> = Vec::new();
        for (identity, alias) in &self.aliases {
            let Some(describe) = self
                .images
                .described(identity)
                .and_then(|described| described.plane_describe())
            else {
                continue;
            };
            let instance = if alias.is_empty() {
                identity.as_str()
            } else {
                alias.as_str()
            };
            plane_routes.extend(
                busbar_kernel::plugin_routes::described_plane_routes(instance, &describe.routes)
                    .into_iter()
                    // `instance` borrows the aliases, not the describe (a claim's `instance` is
                    // bounded by the describe's lifetime).
                    .map(|claim| (instance, Box::from(claim.pattern), claim.methods)),
            );
            let admissions: Vec<AdmissionItem<'_>> = describe
                .route_admissions
                .iter()
                .map(|admission| AdmissionItem {
                    route: admission.route,
                    scope: admission.scope,
                    money: admission.money,
                    callers: admission.callers,
                    walk_kind: &admission.walk_kind,
                })
                .collect();
            busbar_kernel::plane_driver::port_routes::declare_described_kinds(
                describe.root_term.as_deref(),
                &describe.routes,
                &admissions,
                &describe.checked_kinds,
            );
        }
        let claims: Vec<busbar_kernel::plugin_routes::PlaneRoute<'_>> = plane_routes
            .iter()
            .map(
                |(instance, pattern, methods)| busbar_kernel::plugin_routes::PlaneRoute {
                    instance,
                    pattern,
                    methods: *methods,
                },
            )
            .collect();
        busbar_kernel::plugin_routes::publish_described_plane_routes(&claims);
    }

    /// The unit family every declared ledger thing counts in (SDK rc.2): a generic LEDGER row is an opaque
    /// count of its thing (no byte, duration or character unit crosses the interface), so every thing is the
    /// contract's `count` family. A total over things is the image's own `D_LEDGER_SUM`, never a family.
    const THING_FAMILY: &'static str = "count";

    /// Publish these images' plane rows as the process plane list (R19): each admitted plane
    /// image's describe (its instance name, the section its block is read under, its route walk
    /// kinds and `D_CHECKED_KIND` kinds, its usage classes and whether it declares
    /// `D_LEGACY_CLASS`) becomes its row in `plane_decls()`, linked and dropped in alike. Called by
    /// the start stage beside [`Self::publish_scope_kinds`]. `Err`: two images declare the 1.5.5
    /// count columns, or an image declares a protocol word (`D_PROVIDER_PROTOCOL`) that an image admitted
    /// before it declares (`ProtocolWords`: a provider's `protocol` names exactly one plane), or two
    /// different images declare one scope kind (`route_record::contested_kind`: a kind belongs to
    /// the one image that declares it; one image under two aliases contests nothing).
    pub(crate) fn publish_planes(&self) -> Result<(), String> {
        use busbar_kernel::auth::route_record::{contested_kind, KindClaim};
        use busbar_kernel::plane_driver::registry::{
            described_plane, install_described_planes, DescribedPlane, ProtocolWords,
        };
        let mut decls = Vec::new();
        // Each image's scope kinds, keyed by its identity (never its alias), for the one-owner rule.
        let mut kind_owners: Vec<(&str, Vec<Box<str>>)> = Vec::new();
        let mut legacy_names = Vec::new();
        // The sums each image declares over its own usage classes (`D_UNIT_SUM`), by its instance.
        let mut sums = Vec::new();
        let mut words = ProtocolWords::default();
        for (identity, alias) in &self.aliases {
            let Some(described) = self.images.described(identity) else {
                continue;
            };
            let Some(describe) = described.plane_describe() else {
                continue;
            };
            let instance = if alias.is_empty() {
                identity.as_str()
            } else {
                alias.as_str()
            };
            let section = busbar_kernel::config::recognizer::section_key(
                describe.root_term.as_deref(),
                instance,
            );
            let mut kinds: Vec<&str> = Vec::new();
            for kind in (describe.route_admissions.iter())
                .map(|admission| &*admission.walk_kind)
                .chain(describe.checked_kinds.iter().map(|kind| &**kind))
            {
                if !kind.is_empty() && !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
            kind_owners.push((
                identity.as_str(),
                kinds.iter().map(|kind| Box::from(*kind)).collect(),
            ));
            let classes: Vec<(&str, &str)> = (describe.usage_classes.iter())
                .map(|class| (&*class.class, Self::THING_FAMILY))
                .collect();
            let required: Vec<&str> = describe.required_sections.iter().map(|s| &**s).collect();
            // The facts its records carry: each fact key it declared for core to fill.
            let record_attributes: Vec<(&str, busbar_contract::plane::AttributeSource)> =
                (describe.fact_keys.iter())
                    .filter_map(|(_, flags, name)| {
                        use busbar_contract::plane::AttributeSource;
                        use busbar_plugin_sdk::plane::{FK_CORE_NAMED, FK_CORE_SERVED};
                        let source = if flags & FK_CORE_SERVED != 0 {
                            AttributeSource::Served
                        } else if flags & FK_CORE_NAMED != 0 {
                            AttributeSource::Named
                        } else {
                            return None;
                        };
                        Some((&**name, source))
                    })
                    .collect();
            let protocols: Vec<&str> = describe.protocols.iter().map(|word| &**word).collect();
            // The metric words it states on core's series, as the loader kept them (D287).
            let metric_labels: Vec<(&str, &str)> = (describe.metric_labels.iter())
                .map(|(slot, word)| (&**slot, &**word))
                .collect();
            // Where its members and member sets sit, and what a request may need of a member.
            let member_paths: Vec<&str> = described.all_member_paths().collect();
            let set_paths: Vec<&str> = described.set_paths().collect();
            let want_keys: Vec<&str> = describe.want_keys.iter().map(|key| &**key).collect();
            // The classes it declared price-optional (INTERFACE-MOVE row 10), judged once at config apply.
            let price_optional: Vec<&str> = describe
                .price_optional
                .iter()
                .map(|class| &**class)
                .collect();
            let plane = DescribedPlane {
                instance,
                section,
                kinds: &kinds,
                classes: &classes,
                price_optional: &price_optional,
                legacy: !describe.legacy_classes.is_empty(),
                required_sections: &required,
                record_attributes: &record_attributes,
                protocols: &protocols,
                metric_labels: &metric_labels,
                member_paths: &member_paths,
                set_paths: &set_paths,
                want_keys: &want_keys,
            };
            // The earlier names of its classes (`D_LEGACY_CLASS`), as the kernel's readers resolve them.
            legacy_names.extend(describe.legacy_classes.iter().map(|(word, class)| {
                busbar_kernel::governance::units::LegacyName {
                    word: word.clone(),
                    class: class.clone(),
                }
            }));
            for sum in &describe.unit_sums {
                sums.push(busbar_kernel::governance::units::UnitSum {
                    name: sum.name.clone(),
                    plane: instance.into(),
                    fallback: !describe.legacy_classes.is_empty(),
                    classes: sum.classes.iter().cloned().collect(),
                });
            }
            words.admit(&plane)?;
            decls.push(described_plane(&plane));
        }
        let claims: Vec<KindClaim<'_>> = (kind_owners.iter())
            .map(|(image, kinds)| KindClaim {
                image,
                kinds: kinds.as_slice(),
            })
            .collect();
        if let Some((kind, first, second)) = contested_kind(&claims) {
            return Err(format!(
                "CONFIG: plane images `{first}` and `{second}` both declare the scope kind `{kind}`; \
                 a scope kind belongs to exactly one plane image, so a grant or limit under it \
                 cannot reach another image's members: remove one of the images"
            ));
        }
        install_described_planes(decls)?;
        busbar_kernel::governance::units::install_unit_sums(sums).map_err(|fault| {
            format!("a plane image declares a unit sum core refuses ({fault:?})")
        })?;
        // The first installation stands, as for the plane list: a later publication in one process
        // (a second start stage) that states a name for another class changes nothing.
        if let Err(word) = busbar_kernel::governance::units::install_legacy_names(legacy_names) {
            tracing::warn!(
                %word,
                "an earlier class name is already installed for another class; the first stands"
            );
        }
        Ok(())
    }

    /// Publish the operator claims of these images' auth images (D-OPERATOR): the start judgement, `--validate`
    /// and the restart check read them beside the door rows' claims. Called by the start stage only.
    pub(crate) fn publish_operator(&self) {
        crate::root::native_operator::NATIVE.publish(crate::root::native_operator::claims_of(
            &self.images,
            &self.aliases,
        ));
        crate::root::native_operator::NATIVE.publish_auth_names(
            crate::root::native_operator::auth_names_of(&self.images, &self.aliases),
        );
        // The shapes core mints issued credentials with (IF §12.8): each admitted auth image's D_ISSUED_KIND and the
        // D_ISSUED_SHAPE the loader decoded and checked at `add`, never a statement mark.
        crate::root::native_operator::NATIVE.publish_issued(
            busbar_kernel::issued::IssuedShapes::new(self.images.issued_shapes()),
        );
        // The settings paths each admitted image declares: what config validation polices a reference in a
        // linked image's settings by (it has no registry row).
        crate::root::native_slots::publish(&self.images, &self.aliases);
    }

    /// Install these images' auth images as the kernel's native auth images (R16): what a principal
    /// transition's requirements enumerate beside the plugin rows, so a marked native image demands
    /// its receipt. A dropped-in image carries its archive digest; a linked one none (it is bound to
    /// the running executable). Called once by the start stage, before any requirement is read.
    pub(crate) fn publish_native_auth(&self) -> Result<(), String> {
        use busbar_kernel::governance::principal_transition::{
            install_native_auth_images, NativeAuthImage,
        };
        let images = self
            .aliases
            .iter()
            .filter_map(|(identity, alias)| {
                let described = self.images.described(identity)?;
                (described.kind == busbar_plugin_sdk::types::KindCode::Auth).then(|| {
                    NativeAuthImage {
                        identity: identity.clone(),
                        alias: alias.clone(),
                        settings_schema: described.schema.as_deref().map(str::to_owned),
                        archive_sha256: self
                            .proofs
                            .get(identity)
                            .and_then(|proof| proof.digest)
                            .map(hex::encode),
                    }
                })
            })
            .collect();
        install_native_auth_images(images)
    }

    pub(crate) fn transport_images(&self) -> BTreeMap<String, Option<[u8; 32]>> {
        self.proofs
            .iter()
            .filter(|(_, proof)| proof.kind == busbar_plugin_sdk::types::KindCode::Transport)
            .map(|(name, proof)| (name.clone(), proof.digest))
            .collect()
    }

    /// CALLER-KEY rule 2: the D_CARRIER items of the admitted auth image a `module:` word names, as its adapter
    /// decodes them (`Described::auth_stated`), off this same admission.
    fn auth_carriers(&self) -> busbar_kernel::config::grammar::AuthCarriers {
        let files = self.clone();
        Arc::new(move |module: &str| {
            let identity = files.images.identity_of(module)?;
            let stated = files.images.described(&identity)?.auth_stated()?;
            Some(stated.carriers)
        })
    }

    /// Preserve the admitted executable owners alongside the metadata from this same read.
    pub(crate) fn prepared_read(
        &self,
        input: &PhaseOneIn<'_>,
    ) -> Result<busbar_kernel::config::grammar::PreparedConfigRead, GrammarRefusal> {
        let planes = crate::root::min3_provider_plan::descriptors(self).map_err(GrammarRefusal)?;
        // A plane with no provider schema (a registration plane) still declares its words.
        let mut declared: Vec<String> = Vec::new();
        for (identity, _) in &self.aliases {
            let Some(described) = self
                .images
                .described(identity)
                .filter(|d| d.kind == busbar_plugin_sdk::types::KindCode::Plane)
            else {
                continue;
            };
            for word in described.paths(busbar_plugin_sdk::plane::tag::D_PROVIDER_PROTOCOL) {
                if !declared.iter().any(|w| w == word) {
                    declared.push(word.to_owned());
                }
            }
        }
        Ok(
            busbar_kernel::config::grammar::PreparedConfigRead::new(self.grammar.clone())
                .with_provider_planes(planes)
                .with_declared_protocols(declared)
                .with_auth_carriers(self.auth_carriers())
                .with_context(Arc::new(self.clone()))
                .for_input(input),
        )
    }

    /// Metadata comes from the same admitted image whose lease this read retains.
    pub(crate) fn plane_identity(
        &self,
        canonical: &str,
    ) -> Result<Arc<busbar_kernel::plane_driver::image_identity::PlaneImageIdentity>, String> {
        let proof = self
            .proofs
            .get(canonical)
            .filter(|proof| proof.kind == busbar_plugin_sdk::types::KindCode::Plane)
            .ok_or_else(|| format!("plane `{canonical}` has no retained admitted image proof"))?;
        busbar_kernel::plane_driver::image_identity::PlaneImageIdentity::new(
            canonical.into(),
            proof.digest,
        )
        .map(Arc::new)
        .map_err(str::to_owned)
    }

    /// Resolve the Store against this read's admitted images before bootstrap or offline validation.
    /// No Store is opened by this check.
    pub(crate) fn store_identity(
        &self,
        cfg: &busbar_kernel::config::RootCfg,
    ) -> Result<Option<&str>, String> {
        // A blank module names no image: skipped here as `min3_boot` skips it, so the config
        // validator's collecting pass refuses it (BUSBAR-3120) beside every other fault.
        let Some(store) = cfg.store.as_ref().filter(|s| !s.module.trim().is_empty()) else {
            return Ok(None);
        };
        self.images
            .identities()
            .find(|identity| self.images.names(identity).contains(&store.module.as_str()))
            .map(Some)
            .ok_or_else(|| {
                let why = format!(
                    "store.module has no admitted bootstrap image for module `{}`",
                    store.module
                );
                // The start scan's own line for the archive it refused, when one answers.
                match super::not_admitted_line("store", store.module.trim()) {
                    Some(line) => format!("{why}:\n  - {line}"),
                    None => why,
                }
            })
    }

    pub(crate) fn protect(
        &self,
        cfg: &busbar_kernel::config::RootCfg,
    ) -> Result<BootImages, String> {
        use busbar_plugin_sdk::types::KindCode;
        // UD-09: a config that names no store protects no store image (none is admitted for it).
        let Some(identity) = self.store_identity(cfg)? else {
            let proofs = self
                .proofs
                .iter()
                .filter(|(_, proof)| matches!(proof.kind, KindCode::Secret | KindCode::Transport))
                .map(|(name, proof)| (name.clone(), proof.clone()))
                .collect();
            return Ok(BootImages { proofs });
        };
        let proofs = self
            .proofs
            .iter()
            .filter(|(name, proof)| {
                name.as_str() == identity
                    || matches!(proof.kind, KindCode::Secret | KindCode::Transport)
            })
            .map(|(name, proof)| (name.clone(), proof.clone()))
            .collect();
        Ok(BootImages { proofs })
    }
}

impl BootImages {
    pub(crate) fn check(&self, candidate: &FileImages) -> Result<(), GrammarRefusal> {
        self.check_proofs(&candidate.proofs).map_err(GrammarRefusal)
    }

    fn check_proofs(&self, candidate: &BTreeMap<String, ImageProof>) -> Result<(), String> {
        for (name, proof) in &self.proofs {
            if candidate.get(name) != Some(proof) {
                return Err(format!(
                    "protected boot image {name} changed or was removed; restart required"
                ));
            }
        }
        for (name, proof) in candidate {
            if proof.kind == busbar_plugin_sdk::types::KindCode::Secret
                && !self.proofs.contains_key(name)
            {
                return Err(format!("overlay-only image {name} contributes secret reference grammar; restart required"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;
    use busbar_plugin_sdk::types::KindCode;

    #[test]
    fn unchanged_grammar_does_not_authorize_replacing_its_image() {
        let old = ImageProof {
            kind: KindCode::Secret,
            digest: Some([1; 32]),
        };
        let held = BootImages {
            proofs: [("source".into(), old.clone())].into(),
        };
        assert!(held.check_proofs(&held.proofs).is_ok());
        let new = ImageProof {
            digest: Some([2; 32]),
            ..old
        };
        assert!(held.check_proofs(&[("source".into(), new)].into()).is_err());
        assert!(held.check_proofs(&BTreeMap::new()).is_err());
    }

    #[test]
    fn non_boot_plane_change_is_allowed_but_new_secret_grammar_is_not() {
        let held = BootImages {
            proofs: BTreeMap::new(),
        };
        let plane = ImageProof {
            kind: KindCode::Plane,
            digest: Some([2; 32]),
        };
        assert!(held.check_proofs(&[("plane".into(), plane)].into()).is_ok());
        let secret = ImageProof {
            kind: KindCode::Secret,
            digest: Some([3; 32]),
        };
        assert!(held
            .check_proofs(&[("source".into(), secret)].into())
            .is_err());
    }
}

#[cfg(test)]
mod start_reuse_tests {
    use super::*;
    use busbar_kernel::config::grammar::Fetch;
    use busbar_kernel::config::PluginsCfg;

    #[test]
    fn only_a_read_of_no_directory_can_reuse_the_start_stage_images() {
        let off = PluginsCfg {
            enabled: false,
            ..Default::default()
        };
        assert!(scans_no_directory(&PhaseOneIn::of(&off)));
        let on = PluginsCfg {
            enabled: true,
            ..off.clone()
        };
        assert!(!scans_no_directory(&PhaseOneIn::of(&on)));
        let pins: BTreeMap<String, String> = [("busbar-x".into(), "1.0.0".into())].into();
        let pinned = PhaseOneIn {
            pins: &pins,
            ..PhaseOneIn::of(&off)
        };
        assert!(!scans_no_directory(&pinned));
        let reload = PhaseOneIn {
            fetch: Fetch::Reload,
            ..PhaseOneIn::of(&off)
        };
        assert!(!scans_no_directory(&reload));
        let elsewhere = PhaseOneIn {
            dir: std::path::Path::new("/elsewhere"),
            ..PhaseOneIn::of(&off)
        };
        assert!(!scans_no_directory(&elsewhere));
    }

    #[test]
    fn the_boot_takes_the_start_stage_images_once() {
        let process = process().expect("the process's plugin resources");
        let off = PluginsCfg {
            enabled: false,
            ..Default::default()
        };
        let start = fixture(&process, &off).expect("the linked images admit");
        let aliases = start.aliases.clone();
        *START_PREPARED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((off.clone(), start));
        let boot = prepare_boot(&process, &PhaseOneIn::of(&off))
            .unwrap_or_else(|refusal| panic!("{}", refusal.0));
        assert_eq!(boot.aliases, aliases);
        assert!(
            START_PREPARED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_none(),
            "the start stage's images answer one read only"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/read_inventory.rs"]
mod read_inventory_tests;

/// Admit a fixture's own archive scan, without borrowing another fixture's process-global registry.
#[cfg(test)]
pub(crate) fn fixture(
    process: &ProcessResources,
    plugins: &busbar_kernel::config::PluginsCfg,
) -> Result<FileImages, String> {
    let metadata = super::scanned_registry(plugins)?;
    // Every platform with the staged-image loader admits dropped-in images (`admit::LOADS_DROPPED_IN_PLUGINS`), as
    // the boot does (`min3_boot::admit_dropped_images`); so does this fixture.
    #[cfg(any(unix, windows))]
    let policy = super::trust_policy(plugins, busbar_contract::release::RELEASE)?;
    let mut admitted = Vec::new();
    for row in crate::LINKED.images {
        admitted.push((
            (row.admit)().map_err(|error| error.to_string())?,
            row.alias.to_owned(),
        ));
    }
    // Every loadable row is a dropped-in archive: the registry holds no linked rows.
    #[cfg(any(unix, windows))]
    for row in metadata.loadable() {
        if let Ok(image) =
            busbar_plugin_loader::admit::admit_bytes(&row.lib_bytes, &row.manifest, &policy)
        {
            admitted.push((image, row.manifest.alias.clone()));
        }
    }
    let proofs: BTreeMap<String, ImageProof> = admitted
        .iter()
        .map(|(image, _)| {
            (
                image.identity().to_owned(),
                ImageProof {
                    kind: image.kind(),
                    digest: image.sha256().copied(),
                },
            )
        })
        .collect();
    let aliases: Vec<(String, String)> = admitted
        .iter()
        .map(|(image, alias)| (image.identity().to_owned(), alias.clone()))
        .collect();
    let mut builder = ImagesBuilder::new(&HOST, Arc::clone(process.slots()), Ceilings::DEFAULT);
    for (image, _) in admitted {
        builder.admit(image).map_err(|error| error.to_string())?;
    }
    let images = builder.finish();
    crate::root::settings_public::install_native(&images)?;
    let grammar = crate::root::secret_grammar::of_images(
        &images,
        super::owners_of(&metadata),
        super::classify(&metadata, Some(plugins)),
        super::skip_lines(metadata.skipped()),
    )?;
    let grammar = with_http_instances(grammar, &aliases, &proofs, &images)?;
    Ok(FileImages {
        images,
        aliases,
        grammar,
        proofs,
    })
}

/// The process's one set of plugin resources (a process installs its plugin sinks once): made by the start stage,
/// before the start grammar, and reused by the boot.
pub(crate) fn process() -> Result<Arc<ProcessResources>, String> {
    static PROCESS: std::sync::OnceLock<Result<Arc<ProcessResources>, String>> =
        std::sync::OnceLock::new();
    PROCESS
        .get_or_init(|| {
            // Before any instance exists, so every breaker transition is audited.
            busbar_plugin_loader::instance::set_health_sink(plugin_health_row);
            // OWNER (settings > validate > load or fail): every plugin that declines to load is logged and audited.
            busbar_plugin_loader::instance::set_decline_sink(plugin_declined_row);
            // PLUGIN-FAULT-POLICY v3: the admin door's no-verdict 503 states an open auth provider's
            // remaining cooldown as its Retry-After.
            busbar_kernel::auth::set_open_auth_cooldown(|| {
                busbar_plugin_loader::instance::open_cooldown_remaining(
                    busbar_plugin_sdk::types::KindCode::Auth,
                )
            });
            // Designer 2A-sec-B K2: a stopped auth provider's no-verdict 503 states no Retry-After.
            busbar_kernel::auth::set_stopped_auth(|| {
                busbar_plugin_loader::instance::kind_stopped(
                    busbar_plugin_sdk::types::KindCode::Auth,
                )
            });
            // PLUGIN-FAULT-POLICY v3 N7: an open plane instance's 503 states its remaining cooldown as Retry-After.
            busbar_kernel::refusal::set_open_plane_cooldown(|| {
                busbar_plugin_loader::instance::open_cooldown_remaining(
                    busbar_plugin_sdk::types::KindCode::Plane,
                )
            });
            // PLUGIN-FAULT-POLICY v3 N8: each instance's breaker on /metrics.
            busbar_kernel::breaker_readout::set_plugin_breakers(plugin_breaker_readings);
            ProcessResources::new().map(Arc::new)
        })
        .clone()
}

/// PLUGIN-FAULT-POLICY v3 N8: the plugin instance breakers as `/metrics` reads them at a scrape and `/stats` shows them.
fn plugin_breaker_readings() -> Vec<busbar_kernel::breaker_readout::PluginBreakerReading> {
    busbar_plugin_loader::instance::breaker_views()
        .into_iter()
        .map(
            |view| busbar_kernel::breaker_readout::PluginBreakerReading {
                kind: view.kind,
                instance: view.instance.to_string(),
                state: view.gauge(),
                trips: view.trips,
                since: view.since,
                cooldown_until: view.cooldown_until,
                ok: view.ok,
                err: view.err,
                last_reason: view.last_reason,
            },
        )
        .collect()
}

/// ADMIN-API-1.6 section 17: a live plugin instance's breaker changed state (PLUGIN-FAULT-POLICY v3);
/// one `plugin.health` row per transition with the state and cause words, never coalesced (two
/// transitions in one second are two rows).
fn plugin_health_row(
    kind: &'static str,
    instance: &str,
    state: busbar_plugin_loader::instance::HealthState,
    cause: busbar_plugin_loader::instance::HealthCause,
) {
    // S6: a cache hit admits without calling the instance, so an auth instance stopped on integrity evidence
    // has every verdict it gave dropped; an open one (a transient fault) keeps its cache.
    if state == busbar_plugin_loader::instance::HealthState::Stopped
        && kind == busbar_contract::kinds::codes::KindCode::Auth.word()
    {
        busbar_kernel::auth::verdicts::flush_stopped(instance);
    }
    busbar_kernel::audit::events::engine_transition(busbar_kernel::audit::events::plugin_health(
        kind,
        instance,
        state.word(),
        cause.word(),
    ));
}

/// OWNER (the one generic load step: settings > validate > load or fail): a plugin declined to load an instance with
/// its FAIL `code` and its own `reason` (scrubbed and cut by the loader): one warning line and one `plugin.declined`
/// engine row, both `plugin declined to load: <reason>`. The instance is not loaded; what that means at boot, reload
/// and admin install is each path's own existing rule.
fn plugin_declined_row(kind: &'static str, instance: &str, code: u32, reason: &str) {
    tracing::warn!(
        kind,
        instance,
        code,
        "{}",
        busbar_plugin_loader::instance::declined_message(reason)
    );
    busbar_kernel::audit::events::engine_transition(busbar_kernel::audit::events::plugin_declined(
        kind, instance, code, reason,
    ));
}

/// The start stage's native image prepare (WP3 step 2): the configured `plugins:` block's images verified,
/// read and described (no instance opens), and their secret grammar published as the native secret axis, before
/// the start scan and the start grammar. So `--validate`, `--list-plugins` and the start grammar read the native
/// secret words, from the one source every later read uses. With no readable `plugins:` block the linked images
/// alone are prepared.
/// The grammar the start stage's image prepare judged (its native plane sections, secret words and classified items): the
/// grammar the boot's own reads use (`ConfigRules`). The conversion's re-read of the upgraded document reads under it.
static START_IMAGES_GRAMMAR: std::sync::OnceLock<Grammar> = std::sync::OnceLock::new();

/// [`START_IMAGES_GRAMMAR`], once the start stage has prepared its images.
pub(crate) fn start_images_grammar() -> Option<&'static Grammar> {
    START_IMAGES_GRAMMAR.get()
}

/// The start stage's prepare of a read that scans no directory, and that read's `plugins:` block
/// (SPEED-BOOT). Such a read admits the linked images alone, which cannot change within the process
/// (a linked image has no archive to replace), so the boot's read of the same block would verify,
/// describe and judge the same bytes a second time: [`prepare_boot`] hands it this result instead.
static START_PREPARED: std::sync::Mutex<Option<(busbar_kernel::config::PluginsCfg, FileImages)>> =
    std::sync::Mutex::new(None);

/// Whether `input` reads no plugin directory: `plugins.enabled: false`, its own directory, no pins
/// and no fetch. Its admitted images are then exactly the linked ones.
fn scans_no_directory(input: &PhaseOneIn<'_>) -> bool {
    !input.plugins.enabled
        && input.pins.is_empty()
        && matches!(input.fetch, busbar_kernel::config::grammar::Fetch::None)
        && input.dir == std::path::Path::new(&input.plugins.dir)
}

/// The boot's prepare of its configuration read: the start stage's result when both reads have the
/// same `plugins:` block and scan no directory (the same linked images, already verified and
/// described in this process), else [`prepare`] itself. The start stage's result is taken by the
/// first call, so no later read (a reload) is ever answered from it.
pub(crate) fn prepare_boot(
    process: &ProcessResources,
    input: &PhaseOneIn<'_>,
) -> Result<FileImages, GrammarRefusal> {
    let start = START_PREPARED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some((plugins, prepared)) = start {
        if scans_no_directory(input) && &plugins == input.plugins {
            return Ok(prepared);
        }
    }
    prepare(process, input)
}

pub(crate) fn publish_start(
    configured: Option<&busbar_kernel::config::PluginsCfg>,
) -> Result<super::PluginRegistry, String> {
    let process = process()?;
    let plugins = configured
        .cloned()
        .unwrap_or_else(|| busbar_kernel::config::PluginsCfg {
            enabled: false,
            ..Default::default()
        });
    let (prepared, registry) =
        prepare_with_registry(&process, &PhaseOneIn::of(&plugins)).map_err(|refusal| refusal.0)?;
    prepared.publish_secrets();
    prepared.publish_hooks();
    prepared.publish_scope_kinds();
    prepared.publish_planes()?;
    // The startup upgrade reads the planes' declarations from these same admitted images.
    crate::root::migrate::remember_admitted(crate::root::migrate::declared_of(&prepared));
    prepared.publish_operator();
    prepared.publish_native_auth()?;
    let _ = START_IMAGES_GRAMMAR.set(prepared.grammar.clone());
    if scans_no_directory(&PhaseOneIn::of(&plugins)) {
        *START_PREPARED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((plugins, prepared));
    }
    Ok(registry)
}

/// The recognizer's plane instance names and their section keys (each admitted plane's described
/// root term, DESIGN-REFINE G2), and which instances serve HTTP routes on the data listener:
/// the issuer of core credentials names exactly those planes' audiences (WP1-GAP r3, section 2.3).
fn with_http_instances(
    grammar: Grammar,
    aliases: &[(String, String)],
    proofs: &BTreeMap<String, ImageProof>,
    images: &Images,
) -> Result<Grammar, String> {
    let planes: Vec<(&str, &str, Option<Box<str>>)> = aliases
        .iter()
        .filter(|(identity, _)| {
            proofs
                .get(identity)
                .is_some_and(|proof| proof.kind == busbar_plugin_sdk::types::KindCode::Plane)
        })
        .map(|(identity, alias)| {
            let root_term = images
                .described(identity)
                .and_then(|described| described.plane_describe())
                .and_then(|describe| describe.root_term);
            (identity.as_str(), alias.as_str(), root_term)
        })
        .collect();
    let sections = busbar_plugin_loader::instance::plane_sections::plane_sections(
        planes
            .iter()
            .map(|(identity, alias, root_term)| (*identity, *alias, root_term.as_deref())),
        busbar_kernel::config::recognizer::is_core_key,
        busbar_kernel::config::recognizer::section_key,
    )
    .map_err(|refusal| refusal.to_string())?;
    let keys: Vec<(String, String)> = sections
        .section_keys()
        .map(|(key, name)| (key.to_owned(), name.to_owned()))
        .collect();
    let serving = sections
        .names()
        .filter(|name| {
            sections
                .identity_of_section(name)
                .is_some_and(|identity| images.serves_http(identity))
        })
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let by_identity: BTreeMap<String, String> = sections
        .names()
        .filter_map(|name| {
            sections
                .identity_of_section(name)
                .map(|identity| (identity.to_owned(), name.to_owned()))
        })
        .collect();
    // Where each instance's registrations sit in its block (its describe's D_UPSTREAM_PATH, for a
    // plane that states no caller wording): the read takes core's words off them there.
    let registrations: Vec<(String, Vec<String>)> = sections
        .names()
        .filter_map(|name| {
            let described = images.described(sections.identity_of_section(name)?)?;
            let paths: Vec<String> = described.registration_paths().map(str::to_owned).collect();
            (!paths.is_empty()).then(|| (name.to_owned(), paths))
        })
        .collect();
    // The top-level sections each instance requires a document to carry (its describe's
    // D_REQUIRES_SECTION): the read refuses a document omitting one.
    let required: Vec<(String, Vec<String>)> = sections
        .names()
        .filter_map(|name| {
            let describe = images
                .described(sections.identity_of_section(name)?)?
                .plane_describe()?;
            let required: Vec<String> = (describe.required_sections.iter())
                .map(|section| section.to_string())
                .collect();
            (!required.is_empty()).then(|| (name.to_owned(), required))
        })
        .collect();
    let grammar = name_sections(grammar, &by_identity, |identity| {
        proofs.get(identity).and_then(|proof| proof.digest)
    });
    Ok(grammar
        .with_http_instances(serving)
        .with_section_keys(keys)
        .with_registration_paths(registrations)
        .with_required_sections(required))
}

/// The recognizer's strict-parse Section items are the planes' instance names. A plane the
/// running registry recorded keeps the instance name it was bound under, even when its archive is
/// gone; an admitted plane is renamed to the loader's instance name, and listed when the start
/// judgement did not list it (a read before start registered its planes).
pub(crate) fn name_sections(
    mut grammar: Grammar,
    by_identity: &BTreeMap<String, String>,
    digest_of: impl Fn(&str) -> Option<[u8; 32]>,
) -> Grammar {
    use busbar_kernel::config::grammar::{Item, ItemKind, Standing};
    for item in &mut grammar.items {
        if item.kind == ItemKind::Section {
            if let Some(name) = by_identity.get(&item.module) {
                item.name.clone_from(name);
            }
        }
    }
    for (identity, name) in by_identity {
        if grammar
            .items
            .iter()
            .any(|item| item.kind == ItemKind::Section && &item.name == name)
        {
            continue;
        }
        let image = digest_of(identity).map_or_else(
            || "linked".to_owned(),
            |digest| digest.iter().map(|byte| format!("{byte:02x}")).collect(),
        );
        grammar.items.push(Item {
            kind: ItemKind::Section,
            name: name.clone(),
            module: identity.clone(),
            image,
            standing: Standing::Counts,
        });
    }
    grammar
}

/// DES-NATIVE-FIRST-PARTY r3 §2.7: the audit rows for this admission pass's `allow_untrusted` native admissions
/// (the OWNER ruling: every untrusted admission is visible in audit), one per image.
pub(crate) fn untrusted_rows(
    admitted: &[(busbar_plugin_loader::admit::Admitted, String)],
) -> Vec<busbar_kernel::audit::auditlog::AuditRowInput> {
    use busbar_plugin_loader::admit::Signer;
    use busbar_plugin_loader::sign::Verdict;
    admitted
        .iter()
        .filter_map(|(image, _)| match image.signer() {
            Signer::Dropped {
                verdict: Verdict::Allowed { reason, allow },
                ..
            } => Some(busbar_kernel::audit::auditlog::AuditRowInput {
                action: "plugin.admitted.untrusted".into(),
                resource: format!("plugin:{}", image.identity()),
                outcome: "applied".into(),
                principal: "busbar".into(),
                kind: Some("plugin".into()),
                severity: "warning".into(),
                message: format!(
                    "setting={} sha256={} publisher: {reason}",
                    allow.setting(),
                    image.sha256().map(hex::encode).unwrap_or_default()
                ),
                ..Default::default()
            }),
            _ => None,
        })
        .collect()
}

fn audit_untrusted(admitted: &[(busbar_plugin_loader::admit::Admitted, String)]) {
    for row in untrusted_rows(admitted) {
        busbar_kernel::audit_ring::AUDIT.record_row(row);
    }
}

#[cfg(test)]
#[path = "../tests/untrusted_admission_audit.rs"]
mod untrusted_admission_audit_tests;

#[cfg(test)]
#[path = "../tests/linked_dialect_rows.rs"]
mod linked_dialect_rows;
