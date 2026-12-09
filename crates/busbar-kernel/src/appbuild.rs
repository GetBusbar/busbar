// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::HashMap;
use std::sync::Arc;

use crate::auth::AuthMiddleware;
use crate::diagnostics::{
    diag_error, diag_warn, DURABLE_KEYS_INERT, GOVERNANCE_STORE_EPHEMERAL, OPEN_RELAY_NO_AUTH,
    PLUGINS_FETCH_RELOAD_MISS, PROVIDER_API_KEY_UNRESOLVABLE, STATEFUL_PLANE_EPHEMERAL_STORE,
    STORE_SECRET_REF_UNRESOLVED,
};
use crate::plane_driver::provider_catalog::{ProviderCatalogs, ResolvedMember, RouteKind};
use crate::preflight::{resolve_signing_key, resolve_signing_keys};
use crate::router::project_auth_scope_caps;
use crate::state::App;
use crate::store::{HealthState, LaneData};
use crate::{admin, config, config_validate, governance, ratelimit, state, telemetry};
use busbar_kernel::plane_driver::route_input::{
    LaneInput, MemberSetInput, OnExhaustedInput, SetMemberInput,
};

pub const ENV_CONFIG: &str = "BUSBAR_CONFIG";

pub const DEFAULT_CONFIG_PATH: &str = "/etc/busbar/config.yaml";

/// The banner for the explicit open relay (BUSBAR-8014): a data chain of the built-in `anonymous` member
/// alone (`auth: { chain: [anonymous] }`). An empty chain is refused at load (`EMPTY_CHAIN_REFUSED`), and a
/// configuration with no `auth:` block is refused by validation (#358, `OPEN_RELAY_REMEDY`); neither boots.
pub fn open_relay_banner(open: bool) -> Option<&'static str> {
    open.then_some(
        "auth.chain admits every caller unauthenticated (`auth: { chain: [anonymous] }`) — busbar is running as an OPEN RELAY; do not run this in production",
    )
}

/// CALLER-KEY rule 3: the open relay's callers (`role_bindings.anonymous`) hold the caller-credential grant
/// (`allow_caller_credential`): anyone who can reach the listener may send its own upstream key through a
/// passthrough member set. Said at every boot (BUSBAR-8014), never a refusal (the 1.5.5 recipe).
#[must_use]
pub fn open_caller_credential_banner(
    bindings: &crate::config::RoleBindings,
) -> Option<&'static str> {
    bindings
        .get(crate::auth::native_chain::ANONYMOUS)
        .is_some_and(|table| {
            table
                .values()
                .any(|binding| !binding.caller_credential_sets.is_empty())
        })
        .then_some(
            "the open relay (`role_bindings.anonymous`) holds `allow_caller_credential`: any caller that \
             can reach the listener may send its own upstream key through a passthrough member set, \
             unidentified; name the callers in a chain (`keys` or an identity provider) to attribute it",
        )
}

pub fn inert_durable_keys_banner(
    store_is_durable: bool,
    key_count: usize,
    keys_in_chain: bool,
) -> Option<String> {
    if store_is_durable && key_count > 0 && !keys_in_chain {
        Some(format!(
            "durable governance store contains {key_count} key(s) but auth.chain does not name the \
             `keys` verifier — those keys are INERT and NOT enforced (per-key budget / rate limits / \
             member-set allowlists are bypassed; no data-plane request resolves them). Add `keys` to \
             auth.chain to enforce them."
        ))
    } else {
        None
    }
}

/// BUSBAR-8015: warns (never fails) when the governance store's settings hold a secret reference
/// that does not resolve on this boot; whether it warned.
pub(crate) fn warn_unresolved_store_settings(
    settings: &busbar_contract::plugin_settings::Settings,
    declared: &[String],
    reference: &[String],
    module: &str,
    resolver: &dyn busbar_contract::secret::SecretResolve,
) -> bool {
    match config::secret::resolve_settings(
        settings,
        declared,
        reference,
        module,
        resolver,
        &busbar_contract::config_time::ConfigScope::config_time(),
    ) {
        Ok(_) => false,
        Err(e) => {
            diag_warn!(
                STORE_SECRET_REF_UNRESOLVED,
                store = %module,
                error = %e,
                "store settings hold a secret reference that does not resolve here; the store is \
                 restart-to-apply, so THIS WILL FAIL THE NEXT RESTART unless the secret exists then"
            );
            true
        }
    }
}

/// BUSBAR-8017: announces inert durable keys on stderr and at ERROR; whether it announced.
pub(crate) fn announce_inert_durable_keys(
    store_is_durable: bool,
    key_count: usize,
    keys_in_chain: bool,
) -> bool {
    match inert_durable_keys_banner(store_is_durable, key_count, keys_in_chain) {
        Some(banner) => {
            eprintln!("[error] {banner}");
            diag_error!(DURABLE_KEYS_INERT, "{banner}");
            true
        }
        None => false,
    }
}

pub fn stateful_plane_ephemeral_store_warn(
    store_is_memory: bool,
    stateful: bool,
) -> Option<&'static str> {
    if store_is_memory && stateful {
        Some(
            "Stateful plane task state will NOT survive a restart — in-flight tasks will break on the next \
             request. Configure a durable store plugin.",
        )
    } else {
        None
    }
}

fn on_exhausted_input_of(o: &config::OnExhausted) -> OnExhaustedInput {
    match o {
        config::OnExhausted::Status503 => OnExhaustedInput::Status503,
        config::OnExhausted::FallbackMemberSet(name) => {
            OnExhaustedInput::FallbackMemberSet(name.clone())
        }
        config::OnExhausted::LeastBad => OnExhaustedInput::LeastBad,
        config::OnExhausted::Queue { max_ms } => OnExhaustedInput::Queue { max_ms: *max_ms },
    }
}

/// One lane per member across every plane's provider catalog (ROOT-TERM-CUT: each plane
/// configures its own members in its own block), in member order. A member two planes configure
/// with a different provider or different limits cannot share one lane, so it is refused rather
/// than either plane's facts silently winning.
fn catalog_lanes(
    catalogs: &ProviderCatalogs,
) -> Result<std::collections::BTreeMap<&str, &ResolvedMember>, String> {
    use std::collections::btree_map::Entry;
    let mut lanes = std::collections::BTreeMap::<&str, (&str, &ResolvedMember)>::new();
    for (instance, plan) in catalogs {
        for member in plan.targets().values() {
            match lanes.entry(member.member.as_str()) {
                Entry::Vacant(slot) => {
                    slot.insert((instance.as_str(), member));
                }
                Entry::Occupied(held) => {
                    let (other, first) = *held.get();
                    if first.provider != member.provider
                        || first.max_concurrent != member.max_concurrent
                        || first.max_requests != member.max_requests
                    {
                        return Err(format!(
                            "member '{}' is configured by planes '{other}' and '{instance}' with a different provider or limits; a member maps to one lane and must state one provider, max_concurrent and max_requests",
                            member.member
                        ));
                    }
                }
            }
        }
    }
    Ok(lanes
        .into_iter()
        .map(|(name, (_, member))| (name, member))
        .collect())
}

/// Every named member set of every plane's provider catalog, by its configured name, in name order. The
/// lane tables (and every reader of them: the money path's unpriced-member refusal, group budget
/// references, `/stats`, `/metrics`) know a member set by that name alone, so two planes configuring one
/// name are refused rather than merged.
fn catalog_member_sets(
    catalogs: &ProviderCatalogs,
) -> Result<Vec<(&str, &config::member_sets::MemberSetCfg)>, String> {
    let mut sets =
        std::collections::BTreeMap::<&str, (&str, &config::member_sets::MemberSetCfg)>::new();
    for (instance, plan) in catalogs {
        for set in plan.member_sets().values() {
            let RouteKind::NamedMemberSet(name) = &set.kind else {
                continue;
            };
            if let Some((other, _)) = sets.insert(name.as_str(), (instance.as_str(), &set.config)) {
                return Err(format!(
                    "member set '{name}' is configured by planes '{other}' and '{instance}'; a member set name must be unique across planes"
                ));
            }
        }
    }
    Ok(sets
        .into_iter()
        .map(|(name, (_, set))| (name, set))
        .collect())
}

/// The all-member sets upstream-credential default the lane tables report (`App::upstream_creds`: the
/// keys-versus-passthrough boot warning and the admin auth view). It is each plane's block default,
/// which that plane's direct-member walks carry (a direct member has no member set of its own to override
/// it). Planes stating different defaults report the one that forwards or binds caller
/// credentials, so neither reader hides it: passthrough if any plane states it, else connection if
/// any does, else own.
fn catalog_upstream_credentials(
    catalogs: &ProviderCatalogs,
) -> busbar_contract::config::UpstreamCreds {
    use busbar_contract::config::UpstreamCreds;
    let defaults: Vec<UpstreamCreds> = catalogs
        .values()
        .flat_map(|plan| {
            plan.targets()
                .iter()
                .filter(|((walk, _), _)| {
                    plan.member_sets()
                        .get(walk)
                        .is_some_and(|set| matches!(set.kind, RouteKind::DirectMember(_)))
                })
                .map(|(_, member)| member.credential_mode)
        })
        .collect();
    if defaults.contains(&UpstreamCreds::Passthrough) {
        UpstreamCreds::Passthrough
    } else if defaults.contains(&UpstreamCreds::Connection) {
        UpstreamCreds::Connection
    } else {
        UpstreamCreds::Own
    }
}

const SESSION_STORE_CAPACITY: usize = 65_536;

const SESSION_STORE_TTL_MS: u64 = 60 * 60 * 1_000;

pub struct LoadedConfig {
    pub deploy: config::DeployCfg,
    /// Names in the composed source before any typed overlay is applied.
    pub resource_ownership: config::ResourceOwnership,
    pub defs: HashMap<String, config::ProviderDef>,

    pub providers_path: std::path::PathBuf,

    pub overlay_path: Option<Arc<config::overlay::OverlayStore>>,

    pub config_locked: bool,

    pub config_read_only: bool,

    pub overlay_doc: Option<config::overlay::OverlayDoc>,

    pub unset_env_vars: Vec<String>,

    /// config.yaml's operator-backed definitions exactly as read from disk, before any
    /// `document_patch` is composed (OPERATOR-FROM-ADMITTED-AUTH §000.1): the file-policy reference.
    pub operator_reference: config::OperatorFileDefs,
}

impl LoadedConfig {
    /// A disk rebuild's candidate (`POST /config/reload`, `POST /plugins/reload`,
    /// `POST /plugins/rollback`): the overlay's root applied to config.yaml's deploy, then resolved.
    /// A disk rebuild re-reads config.yaml, so config.yaml's operator definitions, before any
    /// patch, become the file-policy reference (OPERATOR-FROM-ADMITTED-AUTH §3.6.1): editing them
    /// and reloading is how the operator credential rotates. Resource ownership was captured before
    /// typed overlays; callers carry those names and merge the resolved hook/group overlay.
    #[cold]
    #[inline(never)]
    pub fn disk_candidate(&mut self) -> Result<config::RootCfg, String> {
        if let Some(doc) = self.overlay_doc.as_ref() {
            self.resource_ownership.validate_named_maps(doc)?;
            config::overlay::apply_root_to_deploy(&mut self.deploy, doc)?;
        }
        let mut cfg = config::resolve(&self.deploy, &self.defs)
            .map_err(|errs| format!("config errors:\n  - {}", errs.join("\n  - ")))?;
        cfg.operator_file_defs = Some(Arc::new(std::mem::take(&mut self.operator_reference)));
        Ok(cfg)
    }
}

#[cold]
#[inline(never)]
pub fn load_config_from_disk(
    config_path: &std::path::Path,
    providers_override: Option<&std::path::Path>,
    ignore_overlay: bool,
    env_mode: config::EnvSubst,
) -> Result<LoadedConfig, String> {
    load_config_from_disk_judged(
        config_path,
        providers_override,
        ignore_overlay,
        env_mode,
        &AcceptAll,
    )
}

#[cold]
#[inline(never)]
pub fn load_config_from_disk_judged(
    config_path: &std::path::Path,
    providers_override: Option<&std::path::Path>,
    ignore_overlay: bool,
    env_mode: config::EnvSubst,
    rules: &dyn RootRules,
) -> Result<LoadedConfig, String> {
    load_config_from_disk_with_document_patch(
        config_path,
        providers_override,
        ignore_overlay,
        env_mode,
        rules,
        None,
    )
}

/// Compose the durable document layer before the same parser boot uses. The Store anchor is
/// selected from the base configuration before calling this for a persisted patch.
pub(crate) fn load_config_from_disk_with_document_patch(
    config_path: &std::path::Path,
    providers_override: Option<&std::path::Path>,
    ignore_overlay: bool,
    env_mode: config::EnvSubst,
    rules: &dyn RootRules,
    patch: Option<&config::document_patch::DocumentPatch>,
) -> Result<LoadedConfig, String> {
    load_config_from_disk_with_document_patches(
        config_path,
        providers_override,
        ignore_overlay,
        env_mode,
        rules,
        patch,
        None,
    )
}

/// Compose both operator documents with their durable edits before the shared boot readers.
pub fn load_config_from_disk_with_document_patches(
    config_path: &std::path::Path,
    providers_override: Option<&std::path::Path>,
    ignore_overlay: bool,
    env_mode: config::EnvSubst,
    rules: &dyn RootRules,
    patch: Option<&config::document_patch::DocumentPatch>,
    providers_patch: Option<&config::document_patch::DocumentPatch>,
) -> Result<LoadedConfig, String> {
    let mut patch = patch.cloned();
    let mut providers_patch = providers_patch.cloned();
    load_config_from_disk_compacting_document_patches(
        config_path,
        providers_override,
        ignore_overlay,
        env_mode,
        rules,
        DocumentPatchLoad {
            patch: patch.as_mut(),
            providers_patch: providers_patch.as_mut(),
            admission: None,
        },
    )
}

/// Set once by the binary when it was booted with `--config-only`.
pub static IGNORE_OVERLAY_FLAG: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether this process was booted with `--config-only`; a later reload/apply re-merges
/// the Store overlay.
pub fn booted_with_ignore_overlay() -> bool {
    IGNORE_OVERLAY_FLAG.load(std::sync::atomic::Ordering::Relaxed)
}

pub struct DocumentPatchLoad<'a> {
    pub patch: Option<&'a mut config::document_patch::DocumentPatch>,
    pub providers_patch: Option<&'a mut config::document_patch::DocumentPatch>,
    pub admission: Option<&'a mut config::document_patch::SourceAdmission>,
}

/// Reuse the exact file/env preprocessing while returning a compacted guarded Store carrier.
/// The admin caller persists these edits only after typed parsing and runtime validation succeed.
///
/// The read's grammar is its own (SECRET-SHORTHAND-BOOT §3.1): phase 1 over this read's effective
/// `plugins:` block (patch applied, in this read's env mode), never the live secret axis.
pub fn load_config_from_disk_compacting_document_patches(
    config_path: &std::path::Path,
    providers_override: Option<&std::path::Path>,
    ignore_overlay: bool,
    env_mode: config::EnvSubst,
    rules: &dyn RootRules,
    edits: DocumentPatchLoad<'_>,
) -> Result<LoadedConfig, String> {
    let raw = read_config_documents(
        config_path,
        providers_override,
        ignore_overlay,
        env_mode,
        rules,
        edits,
    )?;
    let read = Arc::new(raw.own_read()?);
    raw.typed_prepared(read)
}

/// The deployment document as one read sees it before its typed parse: read, normalized,
/// interpolated in the read's env mode, judged for legacy markers and unloaded plane sections, and
/// with the durable document patch applied. What the read's grammar is computed from
/// ([`RawDocuments::plugins_block`]) and then typed under ([`RawDocuments::typed`]).
pub struct RawDocuments<'a> {
    inputs: ReadInputs<'a>,
    /// The interpolated deployment text as the operator wrote it (no patch): what the source
    /// fingerprints bind.
    source_text: busbar_contract::secure::SecureString,
    /// The effective deployment text: interpolated, with the document patch applied.
    config_text: busbar_contract::secure::SecureString,
    /// Whether `config_text` carries a durable document patch (its parse refusal says so).
    patched: bool,
    /// The keys that patch itself names (DocumentPatch::submitted_keys): the only names its parse
    /// refusal may quote.
    patch_keys: Vec<busbar_contract::secure::SecureString>,
    /// Whether that patch edits `identity-providers`: then config.yaml's operator definitions
    /// (the file-policy reference) are read from `source_text`, not the patched document.
    operator_patched: bool,
    unset_env_vars: Vec<String>,
}

/// What one read was asked for, kept for its providers half.
struct ReadInputs<'a> {
    config_path: &'a std::path::Path,
    providers_override: Option<&'a std::path::Path>,
    ignore_overlay: bool,
    env_mode: config::EnvSubst,
    rules: &'a dyn RootRules,
    providers_patch: Option<&'a mut config::document_patch::DocumentPatch>,
    admission: Option<&'a mut config::document_patch::SourceAdmission>,
}

impl RawDocuments<'_> {
    /// The complete admission of this effective document, before parsing its typed fields.
    pub fn own_read(&self) -> Result<config::grammar::PreparedConfigRead, String> {
        self.read_with_pins(&Default::default())
    }

    fn read_with_pins(
        &self,
        pins: &std::collections::BTreeMap<String, String>,
    ) -> Result<config::grammar::PreparedConfigRead, String> {
        let plugins = self.plugins_block()?;
        config::grammar::prepare_read_for(
            &config::grammar::PhaseOneIn {
                plugins: &plugins,
                dir: std::path::Path::new(&plugins.dir),
                pins,
                fetch: config::grammar::Fetch::None,
            },
            self.inputs.rules,
        )
        .map_err(|refusal| format!("config.yaml: {refusal}"))
    }

    /// Parse and retain the exact image/descriptor owner. No admission is repeated here.
    pub fn typed_prepared(
        self,
        read: Arc<config::grammar::PreparedConfigRead>,
    ) -> Result<LoadedConfig, String> {
        self.typed_prepared_pinned(read, &std::collections::BTreeMap::new())
    }

    /// [`Self::typed_prepared`] where the read was admitted under the Store's version pins: the
    /// document's own `plugins:` block is held to the same pins before it is compared.
    fn typed_prepared_pinned(
        self,
        read: Arc<config::grammar::PreparedConfigRead>,
        pins: &std::collections::BTreeMap<String, String>,
    ) -> Result<LoadedConfig, String> {
        let mut block = self.plugins_block()?;
        config::overlay::apply_plugin_versions(&mut block, pins);
        read.check_plugins(&block)?;
        let mut loaded = self.typed(read.grammar())?;
        read.attach(&mut loaded.deploy)?;
        Ok(loaded)
    }

    /// The typed read a restart makes once the archives in `dir` are the ones installed in the
    /// block's own directory (an upload staged before it lands): phase 1 scans `dir` in that
    /// directory's place, under the document's own `plugins:` block, no pins, no fetch. The typed
    /// document keeps its own block, so its `plugins.dir` is still the directory it names.
    pub fn typed_in(self, dir: &std::path::Path) -> Result<LoadedConfig, String> {
        let plugins = self.plugins_block()?;
        let read = Arc::new(
            config::grammar::prepare_read_for(
                &config::grammar::PhaseOneIn {
                    plugins: &plugins,
                    dir,
                    pins: &std::collections::BTreeMap::new(),
                    fetch: config::grammar::Fetch::None,
                },
                self.inputs.rules,
            )
            .map_err(|refusal| format!("config.yaml: {refusal}"))?,
        );
        let mut loaded = self.typed(read.grammar())?;
        read.attach(&mut loaded.deploy)?;
        Ok(loaded)
    }

    /// The read's effective `plugins:` block, typed without a grammar: it holds no secret
    /// reference (G18). An absent block is the default (`enabled: false`). A document that does not
    /// read as YAML at all has no block here; the typed parse reports it.
    pub fn plugins_block(&self) -> Result<config::PluginsCfg, String> {
        use busbar_contract::yaml::ValueExt as _;
        let Ok(doc) = busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(
            self.config_text.as_ref(),
        ) else {
            return Ok(config::PluginsCfg::default());
        };
        match doc.get("plugins") {
            None => Ok(config::PluginsCfg::default()),
            Some(block) => busbar_contract::yaml::from_value::<config::PluginsCfg>(block.clone())
                .map_err(|e| format!("config.yaml: plugins: {e}")),
        }
    }

    /// Phase 1 over this read's own block alone: its own directory, no pins, no fetch.
    fn own_grammar(&self) -> Result<config::Grammar, String> {
        let plugins = self.plugins_block()?;
        config::grammar::grammar_for(
            &config::grammar::PhaseOneIn::of(&plugins),
            self.inputs.rules,
        )
        .map_err(|refusal| format!("config.yaml: {refusal}"))
    }

    /// The typed read under `grammar`: the deployment document, then the providers catalog it
    /// names. A refused word carries the grammar's report (one line per file not admitted).
    pub fn typed(self, grammar: &config::Grammar) -> Result<LoadedConfig, String> {
        let RawDocuments {
            inputs,
            source_text,
            config_text,
            patched,
            patch_keys,
            operator_patched,
            mut unset_env_vars,
        } = self;
        if let Some(refusal) = process_lifetime_refusal(config_text.as_ref(), grammar, false) {
            return Err(format!("config.yaml: {refusal}"));
        }
        let mut deploy =
            config::deploy_from_yaml_str(config_text.as_ref(), grammar).map_err(|e| {
                grammar.with_report(if patched {
                    patched_parse_refusal(&e.to_string(), &patch_keys)
                } else {
                    format!(
                        "config.yaml: invalid YAML: {}",
                        config::augment_config_error(e)
                    )
                })
            })?;
        // The operator credential's reference is config.yaml as read from disk, before any
        // document_patch (OPERATOR-FROM-ADMITTED-AUTH §000.1).
        let operator_reference = if operator_patched {
            let unpatched =
                config::deploy_from_yaml_str(source_text.as_ref(), grammar).map_err(|e| {
                    grammar.with_report(format!(
                        "config.yaml: invalid YAML: {} (the operator credential is read from \
                         config.yaml before any document_patch)",
                        config::augment_config_error(e)
                    ))
                })?;
            config::OperatorFileDefs::of(&unpatched.identity_providers)
        } else {
            config::OperatorFileDefs::of(&deploy.identity_providers)
        };
        let bound_grammar = deploy.grammar.get().map_err(String::from)?.clone();
        let (defs, providers_path) = typed_rest(
            inputs,
            &source_text,
            &mut deploy,
            &mut unset_env_vars,
            &bound_grammar,
        )?;
        let resolution = config::overlay::resolve_backend(&deploy.config);
        let resource_ownership = config::ResourceOwnership::capture(&deploy);
        Ok(LoadedConfig {
            deploy,
            resource_ownership,
            defs,
            providers_path,
            overlay_path: None,
            config_locked: resolution.locked,
            config_read_only: false,
            overlay_doc: None,
            unset_env_vars,
            operator_reference,
        })
    }
}

/// Read the deployment document up to (not including) its typed parse ([`RawDocuments`]).
pub fn read_config_documents<'a>(
    config_path: &'a std::path::Path,
    providers_override: Option<&'a std::path::Path>,
    ignore_overlay: bool,
    env_mode: config::EnvSubst,
    rules: &'a dyn RootRules,
    edits: DocumentPatchLoad<'a>,
) -> Result<RawDocuments<'a>, String> {
    let DocumentPatchLoad {
        patch,
        providers_patch,
        mut admission,
    } = edits;
    let mut unset_env_vars: Vec<String> = Vec::new();

    // A document the composition root holds (an unstamped boot's planned config.yaml) is read in
    // place of the file, which is then not opened (MIGRATE-ON-BOOT r42 §3 step 2).
    let raw_config = match rules.held_document(config_path) {
        Some(held) => held,
        None => busbar_contract::secure::SecureString::from(
            std::fs::read_to_string(config_path).map_err(|e| {
                format!(
                    "cannot read config file '{}': {e} (set {ENV_CONFIG})",
                    config_path.display()
                )
            })?,
        ),
    };
    let interpolated_config =
        config::interpolate_env_with(&raw_config, env_mode, &mut unset_env_vars)
            .map_err(|e| format!("config.yaml: {e}"))?;

    if let Some(admission) = admission.as_deref_mut() {
        admission.check_config(&interpolated_config)?;
    }

    if let Ok(doc) =
        busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(&interpolated_config)
    {
        use busbar_contract::yaml::{MappingExt as _, ValueExt as _};
        let keys: Vec<&str> = doc
            .as_mapping()
            .into_iter()
            .flat_map(|m| m.keys())
            .filter_map(busbar_contract::yaml::Value::as_str)
            .collect();
        if let Some(refusal) = rules.unloaded_plane_refusal(&keys) {
            return Err(format!("config.yaml: {refusal}"));
        }
    }

    // The operator credential's reference is config.yaml as read, before any patch (§000.1). Only a
    // patch that edits `identity-providers` can make the composed document's differ.
    let mut operator_patched = false;
    let mut patch_keys = Vec::new();
    let (config_text, patched) = match patch.filter(|_| !ignore_overlay) {
        Some(patch) => {
            *patch = patch.compacted_against_yaml(&interpolated_config)?;
            patch_keys = patch.submitted_keys();
            operator_patched = config::operator_file::touches_identity_providers(patch);
            let text = patch.patched_text(&interpolated_config, |keys| {
                rules.unloaded_plane_refusal(keys).map_or(Ok(()), Err)
            })?;
            (text, true)
        }
        None => (
            busbar_contract::secure::SecureString::from(interpolated_config.as_str()),
            false,
        ),
    };
    Ok(RawDocuments {
        inputs: ReadInputs {
            config_path,
            providers_override,
            ignore_overlay,
            env_mode,
            rules,
            providers_patch,
            admission,
        },
        source_text: busbar_contract::secure::SecureString::from(interpolated_config),
        config_text,
        patched,
        patch_keys,
        operator_patched,
        unset_env_vars,
    })
}

/// The refusal of a patched document's boot parse. Every boot-parse error stays redacted (b381eadf2e),
/// except one: an unknown field whose name is a key the caller's own patch names. That name is the
/// caller's input, not configuration it cannot see, so it is quoted; no value ever is (PM ruling
/// D-REDACT, 2026-11-17).
fn patched_parse_refusal(
    error: &str,
    patch_keys: &[busbar_contract::secure::SecureString],
) -> String {
    const REDACTED: &str = "patched configuration failed boot parsing";
    let Some(rest) = error.split_once("unknown field `").map(|(_, rest)| rest) else {
        return REDACTED.to_owned();
    };
    let Some((name, _)) = rest.split_once('`') else {
        return REDACTED.to_owned();
    };
    if patch_keys.iter().any(|key| key.as_str() == name) {
        format!("{REDACTED}: unknown field `{name}`")
    } else {
        REDACTED.to_owned()
    }
}

/// The providers half of a typed read: the catalog file `deploy` names (or the override), read,
/// normalized and interpolated as the deployment document was, and typed under `grammar`.
fn typed_rest(
    inputs: ReadInputs<'_>,
    source_text: &str,
    deploy: &mut config::DeployCfg,
    unset_env_vars: &mut Vec<String>,
    grammar: &config::Grammar,
) -> Result<(HashMap<String, config::ProviderDef>, std::path::PathBuf), String> {
    let ReadInputs {
        config_path,
        providers_override,
        ignore_overlay,
        env_mode,
        rules,
        providers_patch,
        admission,
    } = inputs;
    // A providers file the operator NAMED (--providers / env, or `providers_file:`) must exist. The
    // default one beside config.yaml is optional: absent means an empty catalog (an admin-only
    // deployment configures no provider). Custody learns of the absence itself, never a stand-in.
    let location = config::providers::CatalogLocation::select(
        config_path,
        providers_override,
        deploy.providers_file.as_deref(),
    );
    let providers_path = location.path.clone();
    // A held catalog (the planned `providers.busbar-1.6.yaml` step 5 creates) is read in place of
    // its file (MIGRATE-ON-BOOT r42 §3 step 2).
    let source = match rules.held_document(&providers_path) {
        Some(held) => config::providers::CatalogSource::Authored(String::from(&*held)),
        None => location.read()?,
    };
    if matches!(source, config::providers::CatalogSource::AbsentDefault) {
        tracing::info!(
            path = %providers_path.display(),
            "no providers file at the default location; running with an empty provider catalog"
        );
    }
    let interpolated_providers =
        config::interpolate_env_with(source.text(), env_mode, unset_env_vars)
            .map_err(|e| format!("providers.yaml: {e}"))?;
    if let Some(admission) = admission {
        admission.check_catalog(&interpolated_providers)?;
    }
    if let Some(refusal) = process_lifetime_refusal(&interpolated_providers, grammar, true) {
        return Err(format!("providers.yaml: {refusal}"));
    }
    deploy.document_source_fingerprints =
        Some(config::document_patch::SourceFingerprints::from_sources(
            source_text,
            &interpolated_providers,
        ));
    let (defs, mut used): (HashMap<String, config::ProviderDef>, config::grammar::Used) =
        if let Some(patch) = providers_patch.filter(|_| !ignore_overlay) {
            *patch = patch.compacted_against_yaml(&interpolated_providers)?;
            patch.parse_catalog_yaml_used(&interpolated_providers, grammar)?
        } else {
            config::providers::catalog_from_str_used(&interpolated_providers, grammar)
                .map_err(|e| grammar.with_report(format!("providers.yaml: invalid YAML: {e}")))?
        };
    // The read's use of its grammar covers both documents (§3.8): the catalog's words and styles,
    // and the deployment's own provider styles.
    used.styles.extend(
        deploy
            .providers
            .values()
            .filter_map(|provider| provider.auth.as_ref())
            .map(|style| style.as_str().to_owned()),
    );
    deploy.grammar.record(&used);
    Ok((defs, providers_path))
}

/// The refusal for a document that writes a process-lifetime item its read does not let count
/// (SECRET-SHORTHAND-BOOT §3.6): a top-level plane section, or a provider's `auth:` style, whose
/// module this process did not register at start, or registered but the read no longer admits.
/// Judged before the typed parse, so the refusal names the module and the cause instead of an
/// unknown field. `catalog`: `text` is a providers catalog (each top-level entry is a provider).
fn process_lifetime_refusal(
    text: &str,
    grammar: &config::Grammar,
    catalog: bool,
) -> Option<String> {
    use busbar_contract::yaml::{MappingExt as _, Value, ValueExt as _};
    if grammar.items.is_empty() {
        return None;
    }
    let doc = busbar_contract::yaml::from_str::<Value>(text).ok()?;
    let root = doc.as_mapping()?;
    let providers = if catalog {
        Some(root)
    } else {
        if let Some(refusal) = root
            .keys()
            .filter_map(Value::as_str)
            .find_map(|key| grammar.item_refusal(config::grammar::ItemKind::Section, key))
        {
            return Some(refusal);
        }
        doc.get("providers").and_then(Value::as_mapping)
    };
    // Bound to a local: the iterator borrows `doc`, which a tail expression's temporary would
    // outlive.
    let found = providers?.values().find_map(|entry| {
        entry
            .get("auth")
            .and_then(Value::as_str)
            .and_then(|style| grammar.item_refusal(config::grammar::ItemKind::Style, style))
    });
    found
}

pub async fn load_config_from_disk_with_store(
    config_path: &std::path::Path,
    providers_override: Option<&std::path::Path>,
    ignore_overlay: bool,
    env_mode: config::EnvSubst,
    rules: &dyn RootRules,
    overlay: Option<Arc<config::overlay::OverlayStore>>,
) -> Result<LoadedConfig, String> {
    let mut loaded = load_config_from_disk_judged(
        config_path,
        providers_override,
        ignore_overlay,
        env_mode,
        rules,
    )?;
    if !loaded.config_locked {
        let store = overlay.ok_or_else(|| {
            "running config has no Store overlay anchor; restart to bootstrap it".to_string()
        })?;
        if ignore_overlay {
            loaded.overlay_path = Some(store);
        } else {
            let (reopened, doc) = store.reopen_for_reload_async().await?;
            let mut patched_locked = false;
            if let Some(doc) = doc
                .as_ref()
                .filter(|doc| doc.document_patch.is_some() || doc.providers_patch.is_some())
            {
                loaded = load_config_from_disk_with_document_patches(
                    config_path,
                    providers_override,
                    false,
                    env_mode,
                    rules,
                    doc.document_patch.as_ref(),
                    doc.providers_patch.as_ref(),
                )?;
                // A stored patch from an earlier binary that moves the operator credential is
                // refused at every re-read, as at boot: never applied or dropped silently.
                if let Some(patch) = doc.document_patch.as_ref() {
                    config::operator_file::stored_document_patch(patch, &loaded)?;
                }
                patched_locked = loaded.config_locked;
            }
            loaded.overlay_path = (!patched_locked).then_some(reopened);
            loaded.overlay_doc = doc;
        }
    }
    Ok(loaded)
}

/// THE FIRST HALF OF A RELOAD-CLASS DISK READ (SECRET-SHORTHAND-BOOT §3.11-3.12): `config.yaml`
/// with the Store's durable document patch, and the Store's overlay, read up to (not including)
/// the read's grammar. [`DiskRead::candidate`] is what the authority pre-check judges and what
/// phase 1 fetches and scans for; [`DiskRead::typed`] then reads the documents under the grammar
/// phase 1 gave. Nothing here fetches, scans `plugins.dir` or computes a grammar.
pub struct DiskRead {
    pub candidate: config::security_policy::Candidate,
    /// The reopened Store overlay; `None` when `config.yaml` is locked (nothing to reopen).
    overlay: Option<Arc<config::overlay::OverlayStore>>,
    doc: Option<config::overlay::OverlayDoc>,
}

/// Read `config.yaml` and the Store overlay for a reload-class operation ([`DiskRead`]). `overlay`
/// is the Store to reopen, or why there is none (refused only when `config.yaml` is unlocked). The
/// candidate's grammar-bearing security fields are read under `running`, the serving generation's
/// grammar.
pub async fn read_disk_candidate(
    config_path: &std::path::Path,
    providers_override: Option<&std::path::Path>,
    env_mode: config::EnvSubst,
    rules: &dyn RootRules,
    overlay: Result<Arc<config::overlay::OverlayStore>, String>,
    running: &config::Grammar,
) -> Result<DiskRead, String> {
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("disk.read");
    let text = |patch: Option<&mut config::document_patch::DocumentPatch>| {
        read_config_documents(
            config_path,
            providers_override,
            false,
            env_mode,
            rules,
            DocumentPatchLoad {
                patch,
                providers_patch: None,
                admission: None,
            },
        )
        .map(|raw| raw.config_text)
    };
    // Off the runtime worker (M4): the documents' synchronous read and parse.
    let file = off_worker(|| {
        config::security_policy::Candidate::of_yaml(text(None)?.as_ref(), running, None)
    })?;
    if file.locked {
        return Ok(DiskRead {
            candidate: file,
            overlay: None,
            doc: None,
        });
    }
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("disk.reopen");
    let (reopened, doc) = overlay?.reopen_for_reload_async().await?;
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("disk.reparse");
    let mut patch = doc.as_ref().and_then(|doc| doc.document_patch.clone());
    let candidate = off_worker(|| {
        let effective = match patch.as_mut() {
            Some(patch) => text(Some(patch))?,
            None => text(None)?,
        };
        config::security_policy::Candidate::of_yaml(effective.as_ref(), running, doc.as_ref())
    })?;
    Ok(DiskRead {
        candidate,
        overlay: Some(reopened),
        doc,
    })
}

impl DiskRead {
    /// The Store's `plugin_versions` pins this read's candidate was judged with (folded into
    /// [`DiskRead::candidate`]'s `plugins`, absent from the typed read's own block): its phase 1
    /// admits under them, as boot's does. Empty when `config.yaml` is locked or the Store has none.
    pub fn pins(&self) -> &std::collections::BTreeMap<String, String> {
        static NO_PINS: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        self.doc
            .as_ref()
            .map_or(&NO_PINS, |doc| &doc.plugin_versions)
    }

    /// Carry the exact admission through the second document read. Changed plugin inputs refuse.
    pub fn typed_prepared(
        self,
        config_path: &std::path::Path,
        providers_override: Option<&std::path::Path>,
        env_mode: config::EnvSubst,
        rules: &dyn RootRules,
        read: Arc<config::grammar::PreparedConfigRead>,
    ) -> Result<LoadedConfig, String> {
        #[cfg(any(test, feature = "test-support"))]
        crate::test_hooks::diag_stall::mark("disk.typed");
        let grammar = read.grammar().clone();
        self.typed_inner(
            config_path,
            providers_override,
            env_mode,
            rules,
            &grammar,
            Some(read),
        )
    }

    /// The documents typed under `grammar` (the read's phase 1), with the Store's durable patches
    /// applied and its overlay attached, as [`load_config_from_disk_with_store`] reads them.
    pub fn typed(
        self,
        config_path: &std::path::Path,
        providers_override: Option<&std::path::Path>,
        env_mode: config::EnvSubst,
        rules: &dyn RootRules,
        grammar: &config::Grammar,
    ) -> Result<LoadedConfig, String> {
        self.typed_inner(
            config_path,
            providers_override,
            env_mode,
            rules,
            grammar,
            None,
        )
    }

    fn typed_inner(
        self,
        config_path: &std::path::Path,
        providers_override: Option<&std::path::Path>,
        env_mode: config::EnvSubst,
        rules: &dyn RootRules,
        grammar: &config::Grammar,
        read: Option<Arc<config::grammar::PreparedConfigRead>>,
    ) -> Result<LoadedConfig, String> {
        let DiskRead {
            overlay, mut doc, ..
        } = self;
        let mut patch = doc.as_ref().and_then(|doc| doc.document_patch.clone());
        let mut providers_patch = doc.as_ref().and_then(|doc| doc.providers_patch.clone());
        // Off the runtime worker (M4): the documents' synchronous re-read and typed parse.
        let mut loaded = off_worker(|| {
            let raw = read_config_documents(
                config_path,
                providers_override,
                false,
                env_mode,
                rules,
                DocumentPatchLoad {
                    patch: patch.as_mut(),
                    providers_patch: providers_patch.as_mut(),
                    admission: None,
                },
            )?;
            match read {
                Some(read) => {
                    let none = std::collections::BTreeMap::new();
                    let pins = doc.as_ref().map_or(&none, |doc| &doc.plugin_versions);
                    raw.typed_prepared_pinned(read, pins)
                }
                None => raw.typed(grammar),
            }
        })?;
        // A stored patch from an earlier binary that moves the operator credential is refused at
        // every re-read, as at boot: never applied or dropped silently.
        if let Some(patch) = doc.as_ref().and_then(|doc| doc.document_patch.as_ref()) {
            config::operator_file::stored_document_patch(patch, &loaded)?;
        }
        if let Some(reopened) = overlay {
            if !loaded.config_locked {
                loaded.overlay_path = Some(reopened);
            }
            loaded.overlay_doc = doc.take();
        }
        Ok(loaded)
    }
}

pub type GovCredentialRotation = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Installs the reloaded config's signing keys on `gs`, `None` (the config names no
/// `auth.signing_key`) included: the old keys and the audit cursor key derived from them are dropped.
/// Whether a key is held (its at-rest credentials are then re-wrapped).
pub(crate) fn install_gov_signing_keys(
    gs: &governance::GovState,
    signer: Option<governance::SigningKeys>,
) -> bool {
    let sealed = signer.is_some();
    gs.set_signing_keys(signer);
    sealed
}

/// The store's at-rest key marker, `None` for a node that names no store (nothing it seals
/// outlives the process). Opened once per apply or boot, off the request path.
fn at_rest_marker(
    gs_core: Arc<crate::persistence::facade::CoreStore>,
    storeless: bool,
) -> Result<Option<Arc<governance::at_rest::marker::AtRestMarker>>, String> {
    if storeless {
        return Ok(None);
    }
    governance::at_rest::marker::AtRestMarker::new(gs_core).map(|marker| Some(Arc::new(marker)))
}

/// Designer 2A 15:08: a config whose signing keys do not open the state its store has sealed is
/// refused here, once, from the marker row (BUSBAR-8040); the running keys are not touched. The
/// refusal row names who tried (binding 5): the principal of the admin apply or reload in flight,
/// else (a boot, a signal reload) busbar itself.
async fn admit_signing_keys(
    marker: Option<&governance::at_rest::marker::AtRestMarker>,
    keys: Option<&governance::SigningKeys>,
) -> Result<(), String> {
    let Some(marker) = marker else {
        return Ok(());
    };
    let principal = crate::auth::effect::current().and_then(|context| context.principal());
    marker
        .admit(keys, principal.as_deref().unwrap_or("busbar"))
        .await
}

/// BEFORE the signing keys whose at-rest ids are `kids` (`config_kids`) are installed for sealing
/// (Designer 2A-sec 22:02 P1): the marker names the new key and the previous one. A write that
/// fails is the refusal of the apply or the boot: nothing is installed, the running keys and the
/// generation are unchanged. Once per apply or boot, off the request path.
async fn name_before_sealing(
    marker: Option<&governance::at_rest::marker::AtRestMarker>,
    kids: &[String],
) -> Result<Option<governance::at_rest::marker::Named>, String> {
    let Some(marker) = marker else {
        return Ok(None);
    };
    marker.name_before_sealing(kids).await.map_err(|error| {
        format!(
            "auth.signing_key: the at-rest key marker could not name the signing key before it \
             is installed for sealing ({error}); refused, the key is not installed"
        )
    })
}

/// A boot that named its keys ([`name_before_sealing`]) and then failed before they were installed
/// for sealing restores what the marker named before (Designer 2A-sec 22:17 c1), so the unchanged
/// running config is not refused at its next boot. A restore that fails is logged: the boot is
/// refused either way.
async fn unname(
    marker: Option<&governance::at_rest::marker::AtRestMarker>,
    named: Option<governance::at_rest::marker::Named>,
) {
    let (Some(marker), Some(named)) = (marker, named) else {
        return;
    };
    if let Err(error) = marker.unname(named).await {
        tracing::warn!(
            error = %error,
            "auth.signing_key: the at-rest key marker could not be restored after the failed boot"
        );
    }
}

/// After the signing keys whose at-rest ids are `kids` (`config_kids`: the signing key's, then the
/// previous key's) were installed and the re-wrap pass ran: sealing runs under the first from now
/// on, so the marker records it (alone once the pass `completed`; with the previous key while the
/// pass is pending, Designer 2A-sec 21:45 F2).
async fn mark_sealing(
    marker: Option<&governance::at_rest::marker::AtRestMarker>,
    kids: &[String],
    completed: bool,
) {
    let (Some(marker), Some((kid, previous))) = (marker, kids.split_first()) else {
        return;
    };
    let previous = previous.first().map(String::as_str);
    match marker.keep(kid, previous, completed).await {
        // The line the rotation procedure waits for before it removes the previous key
        // (docs/configuration.md, Designer 2A-sec-A 16:17 B2): logged once, by the node whose pass
        // completed the re-seal.
        Ok(true) => tracing::info!("{}", governance::at_rest::marker::ROTATION_COMPLETE),
        Ok(false) => {}
        Err(error) => diag_warn!(
            crate::diagnostics::CREDENTIAL_AT_REST_REWRAP_PENDING,
            error = %error,
            "the at-rest key marker was not written; it is written at the next boot or reload"
        ),
    }
}

/// Re-seal under the installed at-rest key; whether the pass completed (every stale row re-sealed).
/// `boot`: the boot's pass, which also decides the plain refusal (SA-16).
async fn rewrap_at_rest(gs: &governance::GovState, boot: bool) -> bool {
    let now = busbar_kernel::store::now();
    let pass = if boot {
        gs.boot_rewrap_credentials_async(now).await
    } else {
        gs.rewrap_credentials_async(now).await
    };
    let completed = matches!(&pass, Ok(pass) if pass.pending == 0);
    if pass.is_err() {
        // Reconcile a lost native rewrap reply before the candidate's readiness
        // barrier. Refresh retries only identity-owned original attempts, then
        // reloads confirmed canonical rows; it never generates another envelope.
        if let Err(error) = gs.refresh_async().await {
            diag_warn!(
                crate::diagnostics::CREDENTIAL_AT_REST_REWRAP_PENDING,
                error = %error,
                "canonical identity refresh remains deferred after credential re-wrap"
            );
        }
    }
    match pass {
        Ok(pass) if pass.pending > 0 => diag_warn!(
            crate::diagnostics::CREDENTIAL_AT_REST_REWRAP_PENDING,
            resealed = pass.resealed,
            pending = pass.pending,
            "{} recoverable credential(s) are still stored in the clear (written by 1.5.5): \
             another node holds their re-wrap, or the store keeps no claims. \
             They still authenticate; a later boot \
             or reload re-seals them all",
            pass.pending
        ),
        Ok(pass) if pass.resealed > 0 => tracing::info!(
            resealed = pass.resealed,
            "recoverable credentials re-sealed under the key derived from auth.signing_key"
        ),
        Ok(_) => {}
        Err(e) => diag_warn!(
            crate::diagnostics::CREDENTIAL_AT_REST_REWRAP_PENDING,
            error = %e,
            "the credential re-wrap pass did not complete; canonical identity reconciliation \
             was attempted before readiness, and remaining work is retried at the next boot or reload"
        ),
    }
    completed
}

#[must_use = "an unkept InstalledLimits never publishes the generation's limits"]
pub struct InstalledLimits {
    limits: config::LimitsResolved,
    rates: config::rate_card::RateCardRates,

    configured_rate_card: config::rate_card::RateCardFields,

    destinations: config::Destinations,

    rules: std::sync::Arc<dyn RootRules>,
}

impl InstalledLimits {
    pub fn stage_boot(&self) {
        crate::rate_apply::rate_card_was_applied(&self.configured_rate_card);
    }

    pub async fn prepare_rates(self) -> Result<PreparedLimits, String> {
        let rates =
            crate::rate_apply::prepare(&self.configured_rate_card, &self.rates.raw()).await?;
        Ok(PreparedLimits {
            installed: self,
            rates,
        })
    }

    pub async fn prepare_rates_with_origin(self, origin: &str) -> Result<PreparedLimits, String> {
        let rates = crate::rate_apply::prepare_with_origin(
            &self.configured_rate_card,
            &self.rates.raw(),
            origin,
        )
        .await?;
        Ok(PreparedLimits {
            installed: self,
            rates,
        })
    }

    pub async fn prepare_rates_for_reload_with_origin(
        self,
        origin: &str,
    ) -> Result<PreparedLimits, String> {
        let rates = crate::rate_apply::prepare_recovery_with_origin(
            &self.configured_rate_card,
            &self.rates.raw(),
            origin,
        )
        .await?;
        Ok(PreparedLimits {
            installed: self,
            rates,
        })
    }

    pub async fn keep(self) -> Result<(), String> {
        self.prepare_rates()
            .await?
            .confirm_activation()
            .await?
            .keep()
            .notify();
        Ok(())
    }
}

#[must_use = "a prepared generation must be committed to activate its rates and limits"]
pub struct PreparedLimits {
    installed: InstalledLimits,
    rates: Box<dyn crate::rate_apply::PreparedRates>,
}

impl PreparedLimits {
    pub async fn confirm_activation(self) -> Result<ConfirmedLimits, String> {
        let Self { installed, rates } = self;
        Ok(ConfirmedLimits {
            installed,
            rates: rates.confirm_activation().await?,
        })
    }
}

#[must_use = "confirmed rates must be published with their App generation"]
pub struct ConfirmedLimits {
    installed: InstalledLimits,
    rates: Box<dyn crate::rate_apply::RateCommit>,
}

impl ConfirmedLimits {
    pub fn keep(self) -> CommittedLimits {
        let Self {
            installed,
            rates: commit,
        } = self;
        let InstalledLimits {
            limits,
            rates: _,
            configured_rate_card: _,
            destinations,
            rules,
        } = installed;
        commit.commit();
        busbar_kernel::config::limits::publish(&limits);
        CommittedLimits {
            destinations,
            rules,
        }
    }
}

pub struct CommittedLimits {
    destinations: config::Destinations,
    rules: std::sync::Arc<dyn RootRules>,
}

impl CommittedLimits {
    pub fn notify(self) {
        self.rules.destinations_applied(&self.destinations);
    }
}

pub type ConfigProjection = fn(&config::RootCfg) -> std::sync::Arc<dyn std::any::Any + Send + Sync>;

pub(crate) fn plane_is_open_for_build(
    fallback: bool,
    section: &str,
    written: &std::collections::BTreeSet<&'static str>,
    awaiting_restart: &[&str],
) -> bool {
    (fallback || written.contains(section)) && (fallback || !awaiting_restart.contains(&section))
}

/// The root's act that completes one candidate once the kernel has built its app.
pub type CandidateFinish = Box<
    dyn for<'a> FnOnce(
            &'a mut App,
        )
            -> busbar_plugin_sdk::host_side::caller::BoxFut<'a, Result<(), String>>
        + Send,
>;

/// D295: one boot line a configured plane narrated, shown where it says.
#[derive(Debug, PartialEq, Eq)]
pub enum BootLine {
    /// A line core writes to stderr.
    Stderr(Box<str>),
    /// An info event core logs.
    Info(Box<str>),
}

/// D295: the root's sessionless `narrate` over one candidate's configured planes. The build hands it the lanes
/// it holds (each member's name and its provider's base URL) and shows the answered lines at its summary point,
/// in answer order. The boot lines of the plane's member-set block are the plane's: core spells none of them.
pub trait BootNarrator: Send + Sync {
    fn narrate<'a>(
        &'a self,
        lanes: &'a [busbar_plugin_sdk::plugin::Lane<'a>],
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<'a, Result<Vec<BootLine>, String>>;
}

/// Root-owned early resolver and late completion of one unpublished candidate.
/// The containing transaction owns this object across awaits; response detachment does not abort it.
pub struct CandidatePreparation {
    secret_resolver: Arc<config::secret::SecretResolver>,
    finish: CandidateFinish,
    narrator: Option<Box<dyn BootNarrator>>,
}

impl CandidatePreparation {
    pub fn new(
        secret_resolver: Arc<config::secret::SecretResolver>,
        finish: CandidateFinish,
    ) -> Self {
        Self {
            secret_resolver,
            finish,
            narrator: None,
        }
    }

    /// D295: this candidate's planes narrate its boot lines.
    #[must_use]
    pub fn narrated_by(mut self, narrator: Box<dyn BootNarrator>) -> Self {
        self.narrator = Some(narrator);
        self
    }

    pub fn secret_resolver(&self) -> Arc<config::secret::SecretResolver> {
        Arc::clone(&self.secret_resolver)
    }

    pub fn narrator(&self) -> Option<&dyn BootNarrator> {
        self.narrator.as_deref()
    }

    pub fn finish<'a>(
        self,
        app: &'a mut App,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<'a, Result<(), String>> {
        (self.finish)(app)
    }
}

pub trait RootRules: Send + Sync {
    /// The reader for a question about the NEXT start (what a restart would load), not about this
    /// process: it does not hold the running boot images. `None`: this reader already is that.
    fn restart_reader(&self) -> Option<&dyn RootRules> {
        None
    }

    /// Retain the actual read's native admission. Metadata-only readers need no opaque context.
    fn prepare_read(
        &self,
        input: &config::grammar::PhaseOneIn<'_>,
    ) -> Result<config::grammar::PreparedConfigRead, config::grammar::GrammarRefusal> {
        self.grammar(input)
            .map(config::grammar::PreparedConfigRead::new)
    }

    /// Capture the candidate before its fields move and before any dependent secret resolution.
    /// Native reads must supply a real producer; an absent implementation cannot reuse old ports.
    fn prepare_candidate<'a>(
        &'a self,
        cfg: &'a config::RootCfg,
        _plugins: &'a config::PluginsCfg,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Option<CandidatePreparation>, String>,
    > {
        Box::pin(async move {
            if cfg
                .grammar
                .prepared()
                .is_some_and(|read| read.has_context() || !read.provider_planes().is_empty())
            {
                Err("the native read has no candidate preparation producer".into())
            } else {
                Ok(None)
            }
        })
    }
    /// Phase one uses this reader's owned process and image admission context.
    fn grammar(
        &self,
        input: &config::grammar::PhaseOneIn<'_>,
    ) -> Result<config::Grammar, config::grammar::GrammarRefusal> {
        if input.plugins.enabled {
            Err(config::grammar::GrammarRefusal(
                "no composition root supplied the config grammar".to_owned(),
            ))
        } else {
            Ok(config::Grammar::empty())
        }
    }
    /// Open the candidate secret plan using this roots complete bootstrap owners. The root
    /// refuses protected boot changes before opening any candidate instance.
    fn secret_resolver<'a>(
        &'a self,
        cfg: &'a config::RootCfg,
        _plugins: &'a config::PluginsCfg,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Arc<config::secret::SecretResolver>, String>,
    > {
        Box::pin(async move {
            let sugars = generation_sugars(cfg);
            if !cfg.secrets.is_empty() || sugars.iter().next().is_some() {
                return Err("no composition root supplied the candidate secret plan".to_owned());
            }
            Ok(Arc::new(
                config::secret::SecretResolver::builtins_only().with_sources(sugars),
            ))
        })
    }
    fn check(&self, cfg: &config::RootCfg) -> Result<(), String>;

    /// The document this read runs in place of the file at `path`, held in memory by the
    /// composition root (MIGRATE-ON-BOOT r42 §3 step 2): an unstamped boot runs the *planned*
    /// document, which step 5 writes only once every instance has opened. `Some` replaces the read
    /// of the file (it is not opened); the held text is then interpolated and typed exactly as the
    /// file's bytes would be. `None`, every other read, reads the file. The gateway reads only
    /// current bytes: conversion runs in the composition root's migrate seam, before the re-exec.
    fn held_document(
        &self,
        _path: &std::path::Path,
    ) -> Option<busbar_contract::secure::SecureString> {
        None
    }

    /// Complete the exclusively owned candidate's root projections before publication.
    /// Implementations may replace candidate fields; they must not alter shared prior state.
    fn check_built(&self, _app: &mut App) -> Result<(), String> {
        Ok(())
    }

    /// Judge a candidate at its publication, before anything is persisted: a refusal publishes
    /// nothing and answers the caller's coded error. A root whose every publication must carry
    /// freshly prepared owners refuses a copy of the serving App here.
    fn check_publication(&self, _app: &App) -> Result<(), String> {
        Ok(())
    }

    fn mounted_plugin_paths(&self, _app: &App) -> Option<std::collections::HashSet<String>> {
        None
    }

    fn planes_awaiting_restart(&self, _cfg: &config::RootCfg) -> Vec<&'static str> {
        Vec::new()
    }

    fn destinations_applied(&self, _destinations: &config::Destinations) {}

    /// Move host-owned, single-use admission custody before durable ticket redemption.
    fn claim_ticket_admission(
        &self,
        _identity: &crate::host_services::VerifiedTicketIdentity,
    ) -> crate::host_services::TicketClaimDisposition {
        crate::host_services::TicketClaimDisposition::Ordinary
    }

    fn unloaded_plane_refusal(&self, _keys: &[&str]) -> Option<String> {
        None
    }
}

/// The rules of a build with no composition root's rules to judge by (a utility, a test fixture): it
/// accepts every configuration.
#[derive(Debug, Default, Clone, Copy)]
pub struct AcceptAll;

impl RootRules for AcceptAll {
    fn check(&self, _cfg: &config::RootCfg) -> Result<(), String> {
        Ok(())
    }
}

pub async fn bootstrap_store_inputs(
    cfg: &config::RootCfg,
    plugins: &config::PluginsCfg,
    resolver: &config::secret::SecretResolver,
) -> Result<Arc<dyn busbar_contract::plugin_rows::PluginRows>, String> {
    // This is a Store-only bootstrap projection. Overlay definitions do not exist yet;
    // the composition root validates the complete effective configuration after recovery.
    config_validate::validate_bootstrap_security(cfg).map_err(|errors| errors.join("; "))?;
    if plugins.enabled && !plugins.fetch.is_empty() {
        fetch_config_plugins(plugins, cfg, true)?;
    }

    let registry = crate::preflight::plugins_preflight(
        cfg.store.as_ref(),
        None,
        &Default::default(),
        &HashMap::new(),
        plugins,
        &Default::default(),
    )?;
    let dependencies = bootstrap_dependency_names(cfg, registry.as_ref());
    validate_bootstrap_artifacts(registry.as_ref(), &dependencies, plugins)?;
    admitted_pin(cfg, registry.as_ref())?;
    let signer = resolve_signing_key(cfg.auth.as_ref(), resolver)?;
    let at_rest = signer
        .as_ref()
        .map(|s| crate::governance::at_rest::AtRestKeys::from_signing_secret(s.secret_bytes()));
    publish_bootstrap_at_rest(Ok(at_rest.is_some()));
    Ok(registry)
}

/// What core's records step (MIGRATE-ON-BOOT r42 §3 4a, §6 (2) and (4)) seals and verifies with: the
/// at-rest key and the token-signing key the latest store bootstrap resolved, with the secret instances
/// the store boot opened (2a), before the store opened. Taken once, by the step; dropped after it.
pub struct RecordsKeys {
    /// `credentials.at_rest`, `None` when the block is absent.
    pub at_rest: Option<crate::governance::at_rest::AtRestKeys>,
    /// `auth.signing_key`, `None` when it is absent.
    pub signer: Option<crate::governance::signing::TokenSigner>,
}

/// [`RecordsKeys`] from the raw secret bytes a MIN-3 boot's walk resolved (its core secrets), parsed exactly as the
/// store bootstrap parses them.
///
/// # Errors
/// A key that is not 32 bytes (raw or hex).
pub fn records_keys_from(signing_key: Option<&[u8]>) -> Result<RecordsKeys, String> {
    let signer = signing_key
        .map(|bytes| {
            crate::preflight::parse_signing_secret(bytes).map(|secret| {
                crate::governance::signing::TokenSigner::from_secret_bytes(
                    &secret,
                    crate::governance::signing::DEFAULT_KID,
                )
            })
        })
        .transpose()?;
    let at_rest = signer
        .as_ref()
        .map(|s| crate::governance::at_rest::AtRestKeys::from_signing_secret(s.secret_bytes()));
    Ok(RecordsKeys { at_rest, signer })
}

/// What the latest store bootstrap resolved of `credentials.at_rest`, before the store opened:
/// `Ok(true)` the key resolved, `Ok(false)` no `credentials.at_rest` block, `Err` the resolver's
/// own text. The migration seam's recoverable gate reads it while the store's data step runs
/// (MIGRATE-ON-BOOT §3 step 2 (a)); nothing else does. A MIN-3 boot's walk publishes it after its
/// secret instances opened (2a), before its store opens (2b).
static BOOTSTRAP_AT_REST: std::sync::Mutex<Option<Result<bool, String>>> =
    std::sync::Mutex::new(None);

/// Publishes the at-rest verdict the recoverable gate reads (see `BOOTSTRAP_AT_REST`).
pub fn publish_bootstrap_at_rest(verdict: Result<bool, String>) {
    *BOOTSTRAP_AT_REST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(verdict);
}

/// The latest store bootstrap's at-rest verdict (see `BOOTSTRAP_AT_REST`); `None` before any.
#[must_use]
pub fn bootstrap_at_rest() -> Option<Result<bool, String>> {
    BOOTSTRAP_AT_REST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The secret shorthand of the generation `cfg` was read under (SECRET-SHORTHAND-BOOT §3.4): what
/// its settings, hooks and references are resolved and judged under, carried by its resolver. A
/// configuration decoded without a grammar (a fixture; every read binds one) admits no word.
fn generation_sugars(cfg: &config::RootCfg) -> busbar_contract::secret_ref::Sugars {
    cfg.grammar()
        .map(|grammar| grammar.sugars.clone())
        .unwrap_or_default()
}

/// THE GRAMMAR PIN after admission (SECRET-SHORTHAND-BOOT §3.8, BUSBAR-3170): every item the
/// configuration used declares the same in the grammar it was read under and in the grammar of the
/// registry admission just put on the axis. It closes the window between the read's scan and
/// admission's: a module replaced in between with a different declaration refuses the build (the
/// old generation keeps serving; at boot the process exits and the next start reads again). A
/// configuration decoded without a grammar has no read to pin; reading it refuses elsewhere.
fn admitted_pin(
    cfg: &config::RootCfg,
    rows: &dyn busbar_contract::plugin_rows::PluginRows,
) -> Result<(), String> {
    let Some(admitted) = crate::preflight::root_rows().admitted_grammar else {
        return Ok(());
    };
    let (Ok(read), Ok(used)) = (cfg.grammar.get(), cfg.grammar.used()) else {
        return Ok(());
    };
    match admitted(rows).map_err(String::from)? {
        Some(now) => {
            let now = if now.secret_binding_required() {
                now.bind_secret_instances(&cfg.secrets)?
            } else {
                now
            };
            config::grammar::pin(read, &now, used, config::grammar::Pin::Admission)
        }
        None => Ok(()),
    }
}

/// THE WRITE-TIME CHECK for a plugin version pin (SECRET-SHORTHAND-BOOT §3.7): a pin written to the
/// Store is applied by every later read, but the next start's first read is `config.yaml`'s own
/// `plugins:` block alone. If the two would judge an item the configuration uses differently, the
/// next restart would refuse (BUSBAR-3170), so the write is refused now, before it is persisted.
/// `used` is what the serving generation's documents use. A document patch cannot move the plugin
/// admission set (the operator file policy refuses `/plugins` paths), so the pins are the only
/// difference to judge.
pub fn pin_write_refusal(
    config_path: &std::path::Path,
    pins: &std::collections::BTreeMap<String, String>,
    used: &config::grammar::Used,
    rules: &dyn RootRules,
) -> Result<(), String> {
    let raw = read_config_documents(
        config_path,
        None,
        false,
        config::EnvSubst::Strict,
        rules,
        DocumentPatchLoad {
            patch: None,
            providers_patch: None,
            admission: None,
        },
    )?;
    let plugins = raw.plugins_block()?;
    let next_start = raw.own_grammar()?;
    let pinned = config::grammar::grammar_for(
        &config::grammar::PhaseOneIn {
            plugins: &plugins,
            dir: std::path::Path::new(&plugins.dir),
            pins,
            fetch: config::grammar::Fetch::None,
        },
        rules,
    )
    .map_err(|refusal| format!("config.yaml: {refusal}"))?;
    config::grammar::pin(&next_start, &pinned, used, config::grammar::Pin::NextBoot)
}

pub fn bootstrap_dependency_names(
    cfg: &config::RootCfg,
    registry: &dyn busbar_contract::plugin_rows::PluginRows,
) -> std::collections::BTreeSet<String> {
    let fields: Vec<_> = cfg.store.as_ref().map_or_else(Vec::new, |store| {
        registry
            .secret_slots(&store.module)
            .into_iter()
            .chain(registry.reference_slots(&store.module))
            .collect()
    });
    bootstrap_dependency_names_from_metadata(cfg, &fields, |module| {
        registry
            .resolve(module)
            .map(|row| row.name)
            .or_else(|| registry.unresolved_reason(module).map(|row| row.name))
            .unwrap_or_else(|| module.to_string())
    })
}

/// The `module` each of core's own secret references names (IF §11.2 `boot_plan`: the admin credential, the signing
/// key), in that order, each once. This is what `Registry::boot_plan_with_core` is fed so the
/// secret instances core itself resolves from open in 2a, before the store.
pub fn core_secret_modules(cfg: &config::RootCfg) -> Vec<String> {
    let mut modules: Vec<String> = Vec::new();
    let mut add = |reference: &busbar_contract::secret_ref::SecretRef| {
        if let Some(module) = reference.source_module() {
            if !modules.iter().any(|seen| seen == module) {
                modules.push(module.to_owned());
            }
        }
    };
    if let Some(auth) = &cfg.auth {
        if let Some(reference) = auth.operator_token_ref() {
            add(reference);
        }
        if let Some(reference) = &auth.signing_key {
            add(reference);
        }
    }
    modules
}

pub fn bootstrap_dependency_names_from_metadata(
    cfg: &config::RootCfg,
    fields: &[String],
    mut canonical: impl FnMut(&str) -> String,
) -> std::collections::BTreeSet<String> {
    let mut modules = std::collections::BTreeSet::new();
    let mut add = |module: &str| {
        modules.insert(canonical(module));
    };
    if let Some(store) = &cfg.store {
        add(&store.module);
        // The store's settings are read under the grammar its document was read under, not the
        // live axis: bootstrap admission has not run yet (SECRET-SHORTHAND-BOOT F7).
        let references = cfg
            .grammar()
            .map_err(String::from)
            .and_then(|grammar| store.settings.reference_modules(fields, &grammar.sugars));
        if let Ok(references) = references {
            for module in references {
                add(&module);
            }
        }
    }
    for module in core_secret_modules(cfg) {
        add(&module);
    }
    modules
}

fn validate_bootstrap_artifacts(
    registry: &dyn busbar_contract::plugin_rows::PluginRows,
    dependencies: &std::collections::BTreeSet<String>,
    plugins: &config::PluginsCfg,
) -> Result<(), String> {
    // The archive pin is arrival verification: it judges the bytes of an archive that arrived in
    // the plugins directory, nothing after loading. The rows that arrived that way are the
    // directory's admitted rows; an image with no archive arrival has no archive bytes to pin, and
    // past arrival every image is judged alike.
    let arrived = registry.loadable();
    for name in dependencies {
        let Some(row) = registry.resolve(name) else {
            continue;
        };
        if !arrived
            .iter()
            .any(|archive| archive.name == row.name && archive.file == row.file)
        {
            continue;
        }
        let actual = registry.archive_sha256(&row.name);
        validate_bootstrap_archive(&row.name, &row.file, actual.as_deref(), plugins)?;
    }
    Ok(())
}

pub fn validate_bootstrap_archive(
    name: &str,
    file: &str,
    actual: Option<&str>,
    plugins: &config::PluginsCfg,
) -> Result<(), String> {
    let targets = plugins.fetch_targets()?;
    let mut pin: Option<String> = None;
    for target in targets.into_iter().filter(|target| target.filename == file) {
        let Some(hash) = target.sha256 else { continue };
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!(
                "plugins.fetch archive pin for '{file}' must be exactly 64 hexadecimal SHA-256 digits"
            ));
        }
        let hash = hash.to_ascii_lowercase();
        if pin.as_ref().is_some_and(|previous| previous != &hash) {
            return Err(format!(
                "plugins.fetch has conflicting archive pins for '{file}'"
            ));
        }
        pin = Some(hash);
    }
    if pin.is_none() || actual != pin.as_deref() {
        return Err(format!(
            "native Store bootstrap dependency '{name}' ({file}) requires its exact archive SHA-256 in the operator's base plugins.fetch entry before it can load; the pin is missing or does not match the retained admitted archive. Install the intended signed artifact and update its base config.yaml fetch pin together; an unread Store-owned pin cannot authorize opening its own bootstrap dependency",
        ));
    }
    Ok(())
}

/// The store's configured instance name: its config section key.
pub const STORE_INSTANCE: &str = "store";

/// The limits of an instance as the registry takes them: every number 0 (the kind's default; there is no `limits`
/// key, and the plugin's settled LIMITS answer is applied in memory at its open), `accept` from the instance's
/// `insecure_transport` (TRANSPORT-SECURITY-POLICY §4), empty (verified TLS only) when none is stated.
pub fn instance_limits(
    cfg: &config::RootCfg,
    section: &str,
    name: &str,
) -> busbar_plugin_sdk::host_side::caller::InstanceLimits {
    limits_of(&cfg.min3.insecure_transport, section, name)
}

/// [`instance_limits`] over the parsed acceptances alone (`RootCfg::min3.insecure_transport`). A plane
/// instance is keyed (`<instance>`, `<instance>`): its section word is its instance name.
pub fn limits_of(
    accepted: &config::min3::InsecureTransportMap,
    section: &str,
    name: &str,
) -> busbar_plugin_sdk::host_side::caller::InstanceLimits {
    let key: (Box<str>, Box<str>) = (Box::from(section), Box::from(name));
    let mut limits = busbar_plugin_sdk::host_side::caller::InstanceLimits::default();
    // TRANSPORT-SECURITY-POLICY §4: the instance's `insecure_transport`, absent = verified TLS only.
    if let Some(accepted) = accepted.get(&key) {
        limits.accept = accepted.accept;
    }
    limits
}

/// The instance's `private_reach` (H-OUTBOUND-AUTHZ §3.10) as the registry takes it (`InstanceSpec::private_reach`):
/// the parsed origins, empty (no lift) when the block writes none. Keyed as [`instance_limits`] is.
#[must_use]
pub fn instance_reach(
    cfg: &config::RootCfg,
    section: &str,
    name: &str,
) -> Box<[busbar_ports::binder::ReachOrigin]> {
    let key: (Box<str>, Box<str>) = (Box::from(section), Box::from(name));
    cfg.min3
        .private_reach
        .get(&key)
        .cloned()
        .unwrap_or_default()
}

/// The 1.5.5 `plugins.fetch` refusal: a header line, then one `  - ` bullet per failed target.
fn plugins_fetch_refusal<S: AsRef<str>>(errors: &[S]) -> String {
    let mut out = String::from("plugins.fetch failed:");
    for error in errors {
        out.push_str("\n  - ");
        out.push_str(error.as_ref());
    }
    out
}

fn warn_plugin_fetch_reload_miss(url: &str, error: &str) {
    diag_warn!(
        PLUGINS_FETCH_RELOAD_MISS,
        url,
        error,
        "plugins.fetch: miss on reload"
    );
}

fn fetch_config_plugins(
    plugins: &config::PluginsCfg,
    cfg: &config::RootCfg,
    boot: bool,
) -> Result<(), String> {
    fetch_plugins(plugins, &cfg.blocked_metadata_hosts, boot)
}

/// A reload-class read's phase 1 fetch (SECRET-SHORTHAND-BOOT §3.14): `plugins.fetch` downloaded
/// into `plugins.dir` before the read scans it, so a reload can use a newly fetched module's word.
/// A fetch miss is a warning, as in the build's own reload fetch. The caller runs
/// the authority pre-check first, and runs this outside the plugin scan gate.
pub fn fetch_for_read(
    plugins: &config::PluginsCfg,
    blocked_metadata_hosts: &[String],
) -> Result<(), String> {
    if !plugins.enabled || plugins.fetch.is_empty() {
        return Ok(());
    }
    fetch_plugins(plugins, blocked_metadata_hosts, false)
}

fn fetch_plugins(
    plugins: &config::PluginsCfg,
    blocked_metadata_hosts: &[String],
    boot: bool,
) -> Result<(), String> {
    let targets = plugins.fetch_targets()?;
    let dir = std::path::Path::new(&plugins.dir);
    crate::durable::create_dir_all(dir).map_err(|error| {
        format!(
            "plugins.fetch: cannot create plugins dir '{}': {error}",
            dir.display()
        )
    })?;
    let fetch = crate::preflight::root_rows().plugins_fetch.ok_or_else(|| {
        plugins_fetch_refusal(&["no composition root installed the plugins fetch"])
    })?;
    let outcomes = fetch(dir, &targets, boot, blocked_metadata_hosts)
        .map_err(|errors| plugins_fetch_refusal(&errors))?;
    for outcome in outcomes {
        match outcome {
            crate::preflight::Fetched::Cached { filename } => {
                tracing::info!(filename, "plugins.fetch: cached")
            }
            crate::preflight::Fetched::Fetched { filename } => {
                tracing::info!(filename, "plugins.fetch: downloaded + verified")
            }
            crate::preflight::Fetched::Warned { url, error } => {
                warn_plugin_fetch_reload_miss(&url, &error);
            }
        }
    }
    Ok(())
}

/// Every provider credential the configuration deploys resolves before anything serves, fail-closed
/// (docs/configuration.md `api_key`, BUSBAR-8020). The set is the one `--validate` judges (its secret
/// walk names each as `providers.<name>.api_key`): every deployed provider, whichever block uses it,
/// a root member or a plane block. Keyed on the providers, never on which block names them, so a
/// provider only a plane block uses is refused here exactly as `--validate` refuses it. Names are
/// visited in order, so the first refusal is the same on every run.
///
/// # Errors
/// The first provider whose `api_key` does not resolve, by name and reference, never its value.
pub fn provider_credentials_resolve(
    providers: &config::ResolvedProviders,
    secret_resolver: &config::secret::SecretResolver,
) -> Result<(), String> {
    let mut names: Vec<&String> = providers.keys().collect();
    names.sort();
    for name in names {
        let api_key = &providers[name].api_key;
        if api_key.is_none() {
            continue;
        }
        secret_resolver
            .resolve_string_at_config(
                api_key,
                &busbar_contract::config_time::ConfigScope::config_time(),
            )
            .map_err(|e| {
                diag_error!(
                    PROVIDER_API_KEY_UNRESOLVABLE,
                    provider = %name,
                    reference = %api_key.describe(),
                    "provider api_key did not resolve: {e}"
                );
                crate::diagnostics::coded(
                    &PROVIDER_API_KEY_UNRESOLVABLE,
                    format!(
                        "provider '{name}' api_key ({}) did not resolve: {e}. A provider \
                         credential that cannot resolve refuses boot; if this upstream takes \
                         NO credential (a local server), declare it: `api_key: none`",
                        api_key.describe()
                    ),
                )
            })?;
    }
    Ok(())
}

/// The issuer of core credentials for one generation, built on EVERY boot and reload (core issuer
/// design section 2: always present, no enable switch), with the accepted issuer settings block when
/// the operator wrote one and with none otherwise. The build never fails for a missing
/// precondition: the owner answers with a handle that serves nothing until public_url, a core store
/// and a protected resource are all there. What the owner refuses (a written block it cannot build,
/// a reload it cannot apply) refuses boot and the apply, naming the key. `None` only when this
/// build links no owner (the composition root always installs one); a block no owner accepted was
/// refused by `resolve`, and is refused here too, never ignored.
pub(crate) async fn build_issuer(
    block: Option<&config::CheckedIssuance>,
    resolve_secret: impl Fn(
        &busbar_contract::kinds::SecretRef,
    ) -> Result<busbar_contract::secure::SecureString, String>,
    public_url: Option<String>,
    admin_origin: Result<String, String>,
    resources: Vec<String>,
    prior: Option<crate::issuer::seam::IssuerHandle>,
    governance: Option<&governance::GovState>,
) -> Result<Option<crate::issuer::seam::IssuerHandle>, String> {
    let Some(seam) = crate::issuer::seam::seam() else {
        return match block {
            None => Ok(None),
            Some(_) => Err(format!(
                "{}: no issuer of core credentials accepted this block",
                crate::auth::native_chain::ISSUED
            )),
        };
    };
    let secrets = block
        .map_or(&[][..], |checked| checked.secret_refs.as_slice())
        .iter()
        .map(|(path, reference)| {
            resolve_secret(reference)
                .map(|value| (path.clone(), value))
                .map_err(|e| format!("{path}: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let store = governance
        .map(|gov| gov.core_store_handle())
        .transpose()
        .map_err(|error| format!("core issuer store: {error}"))?;
    let custody = governance.and_then(|gov| gov.at_rest_keys());
    Ok(Some(
        (seam.build)(crate::issuer::seam::IssuerBuild {
            block: block.map(|checked| checked.block.clone()),
            secrets,
            public_url,
            resources,
            prior,
            store,
            admin_origin,
            custody,
        })
        .await?,
    ))
}

#[cold]
#[inline(never)]
pub async fn build_app_from_config(
    cfg: config::RootCfg,
    plugins_cfg: config::PluginsCfg,
    overlay_path: Option<Arc<config::overlay::OverlayStore>>,
    base_hook_names: std::collections::HashSet<String>,
    base_group_names: std::collections::HashSet<String>,
    config_paths: (Option<std::path::PathBuf>, Option<std::path::PathBuf>),
    prior: Option<&state::App>,
    rules: &std::sync::Arc<dyn RootRules>,
) -> Result<(state::App, Option<GovCredentialRotation>, InstalledLimits), String> {
    Box::pin(build_app_from_config_with_store(
        cfg,
        plugins_cfg,
        overlay_path,
        base_hook_names,
        base_group_names,
        config_paths,
        prior,
        rules,
        None,
        false,
    ))
    .await
}

pub async fn build_app_from_config_with_store(
    mut cfg: config::RootCfg,
    plugins_cfg: config::PluginsCfg,
    overlay_path: Option<Arc<config::overlay::OverlayStore>>,
    base_hook_names: std::collections::HashSet<String>,
    base_group_names: std::collections::HashSet<String>,
    config_paths: (Option<std::path::PathBuf>, Option<std::path::PathBuf>),
    prior: Option<&state::App>,
    rules: &Arc<dyn RootRules>,
    boot_store: Option<Arc<crate::persistence::facade::CoreStore>>,
    recover_usage_before_hydration: bool,
) -> Result<(state::App, Option<GovCredentialRotation>, InstalledLimits), String> {
    // The live recorder's allocated budget belongs to the retained generation. A config
    // candidate can request another declaration, but changing that allocation needs restart.
    if let Some(limits) = prior.and_then(|app| app.limits.as_ref()) {
        cfg.limits.key_gauge_limit = limits.key_gauge_limit;
    }
    let limits = cfg.limits.clone();
    in_build_scope(
        limits,
        Box::pin(build_app_native(
            cfg,
            plugins_cfg,
            overlay_path,
            base_hook_names,
            base_group_names,
            config_paths,
            prior,
            rules,
            boot_store,
            recover_usage_before_hydration,
            None,
            None,
            None,
            None,
        )),
    )
    .await
}

/// The startup continuation's construction of the first application on the admitted boot Store.
/// `judged` is the semantic pass's one result when boot already judged this exact effective
/// configuration (the fresh-instance principal transition judges it before it writes its Store
/// baseline); construction consumes it instead of judging the configuration a second time.
pub struct BootBuild<'a> {
    pub cfg: config::RootCfg,
    pub judged: Option<config_validate::Judged>,
    pub plugins_cfg: config::PluginsCfg,
    pub overlay_path: Option<Arc<config::overlay::OverlayStore>>,
    pub base_hook_names: std::collections::HashSet<String>,
    pub base_group_names: std::collections::HashSet<String>,
    pub config_paths: (Option<std::path::PathBuf>, Option<std::path::PathBuf>),
    pub rules: &'a Arc<dyn RootRules>,
    pub boot_store: Arc<crate::persistence::facade::CoreStore>,
    /// The fully opened S5 secret view; application construction never reopens it.
    pub secret_resolver: Arc<config::secret::SecretResolver>,
    /// D295: the boot's planes narrate its boot lines (`None`: no plane narrates).
    pub narrator: Option<&'a dyn BootNarrator>,
    /// SDK rc.2: the receiving end of core's ledger channel, drained into the governor once it exists
    /// (`None`: no instance was given the channel).
    pub ledger: Option<busbar_ports::ledger::LedgerRx>,
}

pub async fn build_boot_app(
    boot: BootBuild<'_>,
) -> Result<(state::App, Option<GovCredentialRotation>, InstalledLimits), String> {
    let limits = boot.cfg.limits.clone();
    in_build_scope(
        limits,
        Box::pin(build_app_native(
            boot.cfg,
            boot.plugins_cfg,
            boot.overlay_path,
            boot.base_hook_names,
            boot.base_group_names,
            boot.config_paths,
            None,
            boot.rules,
            Some(boot.boot_store),
            true,
            boot.judged,
            Some(boot.secret_resolver),
            boot.narrator,
            boot.ledger,
        )),
    )
    .await
}

/// Run a configuration build's synchronous stretch (the semantic validation with its plugin
/// registry build and plugins fetch, or a document read and parse) without holding the runtime
/// worker that polls the build: on a multi-thread runtime `block_in_place` hands that worker's
/// queue to another thread while `work` runs here, so every other task keeps running (a one-worker
/// runtime included). `work` runs on this same thread, inside this same poll: the build's
/// [`config::limits::BuildScope`], its task-locals and the current tracing span stay in force,
/// and what it borrows is the very value the build goes on to apply (nothing is copied or re-read).
///
/// RUNTIME-TYPE GUARD: `block_in_place` panics on a current-thread runtime, so on one (or with no
/// runtime at all) `work` runs inline, as before: there is no other worker to keep free.
fn off_worker<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(work),
        _ => work(),
    }
}

async fn in_build_scope<T>(
    limits: config::LimitsResolved,
    future: impl std::future::Future<Output = T>,
) -> T {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(move |context| {
        let _scope = config::limits::BuildScope::enter(&limits);
        future.as_mut().poll(context)
    })
    .await
}

async fn build_app_native(
    cfg: config::RootCfg,
    plugins_cfg: config::PluginsCfg,
    overlay_path: Option<Arc<config::overlay::OverlayStore>>,
    base_hook_names: std::collections::HashSet<String>,
    base_group_names: std::collections::HashSet<String>,
    config_paths: (Option<std::path::PathBuf>, Option<std::path::PathBuf>),
    prior: Option<&state::App>,
    rules: &Arc<dyn RootRules>,
    boot_store: Option<Arc<crate::persistence::facade::CoreStore>>,
    recover_usage_before_hydration: bool,
    judged: Option<config_validate::Judged>,
    opened_secrets: Option<Arc<config::secret::SecretResolver>>,
    boot_narrator: Option<&dyn BootNarrator>,
    ledger: Option<busbar_ports::ledger::LedgerRx>,
) -> Result<(state::App, Option<GovCredentialRotation>, InstalledLimits), String> {
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.start");
    if let Some(read) = cfg.grammar.prepared() {
        read.check_plugins(&plugins_cfg)?;
    }
    config::security_policy::check_candidate(prior, &cfg, &plugins_cfg)?;
    // A rebuild that changes the operator credential is applied (owner's rule Q4-RELOAD-CRED): the
    // candidate's admin chain is installed over its own definitions, and each changed definition
    // is audited once, when the candidate goes live.
    let operator_change = prior
        .map(|running| {
            config::operator_file::operator_credential_changes(
                &cfg.identity_providers,
                &running.identity_providers,
            )
        })
        .unwrap_or_default();
    // Removing it is refused as a restart finding (j1), before any of the candidate opens.
    config::operator_file::operator_credential_not_removed(&operator_change)?;
    // The operator file-policy reference (§3.6.1): a disk read sets it on the candidate; every
    // other build carries the running generation's unchanged.
    let operator_file_defs = cfg
        .operator_file_defs
        .clone()
        .or_else(|| prior.map(|p| Arc::clone(&p.operator_file_defs)))
        .unwrap_or_default();
    let configured_rate_card = config::rate_card::RateCardFields::of_root(&cfg);
    let grammar = cfg.grammar.clone();
    let restart_candidate = config::restart::Root::capture(&cfg, &plugins_cfg);
    let configured_view = Arc::new(config::readback::ConfiguredView::from_root(
        &cfg,
        &plugins_cfg,
    ));

    let planes_awaiting_restart = rules.planes_awaiting_restart(&cfg);

    let config_projection = crate::preflight::root_rows()
        .config_projection
        .map(|project| project(&cfg));
    let destinations = cfg.destinations();

    let app_config_version = prior.map_or(0, |p| p.config_version.wrapping_add(1));

    let cfg_export = cfg.export.clone();
    let auth_cfg = cfg
        .auth
        .clone()
        .unwrap_or_else(config::AuthCfg::default_none);

    let fetch = || -> Result<(), String> {
        let targets = plugins_cfg.fetch_targets()?;
        let dir = std::path::Path::new(&plugins_cfg.dir).to_path_buf();

        if let Err(e) = crate::durable::create_dir_all(&dir) {
            return Err(format!(
                "plugins.fetch: cannot create plugins dir '{}': {e}",
                dir.display()
            ));
        }

        let fetch = crate::preflight::root_rows().plugins_fetch.ok_or_else(|| {
            plugins_fetch_refusal(&["no composition root installed the plugins fetch"])
        })?;
        let outcomes = fetch(&dir, &targets, prior.is_none(), &cfg.blocked_metadata_hosts)
            .map_err(|errs| plugins_fetch_refusal(&errs))?;
        for outcome in &outcomes {
            match outcome {
                crate::preflight::Fetched::Cached { filename } => {
                    tracing::info!(filename, "plugins.fetch: cached (pin match, no download)")
                }
                crate::preflight::Fetched::Fetched { filename } => {
                    tracing::info!(filename, "plugins.fetch: downloaded + verified")
                }
                crate::preflight::Fetched::Warned { url, error } => {
                    warn_plugin_fetch_reload_miss(url, error);
                }
            }
        }
        Ok(())
    };

    let root_rules = |c: &config::RootCfg| rules.check(c);
    let wants_fetch = plugins_cfg.enabled && !plugins_cfg.fetch.is_empty();
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.validate");
    // Off the runtime worker (M4): the full semantic pass, the plugin registry build (the
    // `plugins.dir` scan and verification) and any plugins fetch are synchronous work. The
    // validated `cfg` and `plugins_cfg` are this build's own, borrowed in place and applied below.
    let plugin_registry = off_worker(|| {
        config_validate::check_with(
            &cfg,
            judged,
            config_validate::Check {
                plugins: &plugins_cfg,
                unset_env_vars: &[],
                root: &root_rules,
                fetch: wants_fetch.then_some(&fetch as &dyn Fn() -> Result<(), String>),
                resolve_builtins: false,
                secret_axis: config::secret::live_axis(),
            },
        )
    })
    .map_err(|refused| match refused {
        config_validate::Refusal::Config(errors) => {
            format!("config validation failed:\n  - {}", errors.join("\n  - "))
        }
        config_validate::Refusal::Root(e)
        | config_validate::Refusal::Plugins(e)
        | config_validate::Refusal::Unresolved(e) => e,
    })?;

    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.validated");
    admitted_pin(&cfg, plugin_registry.as_ref())?;

    // The WRITTEN route audiences of the plane instances whose admitted images serve HTTP routes
    // (r3 section 2.3; `<term>.routes.<id>.audience`, D6). The issuer's protected resources also
    // hold the audiences the planes settle (CC-53), known only after they open: the native
    // completion settles the issuer with both (`issuer::seam::settle`). Taken here, while `cfg` is
    // whole.
    let protected_resources: Vec<String> =
        config::recognizer::plane_audiences(&cfg.min3.route_audiences, |instance| {
            cfg.grammar()
                .is_ok_and(|grammar| grammar.serves_http(instance))
        });

    let transition_requirements =
        governance::principal_transition::requirements(&cfg, plugin_registry.as_ref())?;

    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.reserve");
    let publication_generation = config::generation::reserve(prior).await?;
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.prepare_candidate");
    // Only build_boot_app supplies opened_secrets: its retained root preparation owns
    // the exact already-opened bootstrap prefix and ServingReady. Full initial native
    // completion remains after NodeBook confirms the boot generation. Every runtime
    // rebuild instead requires its real early/late candidate producer here.
    let preparation = if opened_secrets.is_some() {
        if prior.is_some() || boot_store.is_none() {
            return Err("initial secret ownership requires the admitted boot Store".into());
        }
        None
    } else {
        rules.prepare_candidate(&cfg, &plugins_cfg).await?
    };
    let prepared_resolver = preparation
        .as_ref()
        .map(|preparation| preparation.secret_resolver());
    let secret_resolver = match (prepared_resolver, opened_secrets) {
        (Some(resolver), opened) => {
            if opened.is_some_and(|opened| !Arc::ptr_eq(&opened, &resolver)) {
                return Err("the candidate resolver differs from its opened secret owner".into());
            }
            resolver
        }
        (None, Some(resolver)) => resolver,
        (None, None) => rules.secret_resolver(&cfg, &plugins_cfg).await?,
    };

    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.lanes");
    let mut lanes_data = Vec::new();

    let mut lane_provider_cfgs: Vec<&config::ResolvedProvider> = Vec::new();
    let mut by_member = HashMap::new();

    // Core charges no flat fee of its own (ROOT-TERM-CUT): a plane's per-request fee is that
    // plane's (`plane_fees`, applied below), so the root rate card's flat figure is the absent fee, 0.
    let cost = crate::cost::CostBasis::resolve_parts(cfg.rate_card.as_ref(), 0, &cfg.groups);
    let cost = Arc::new(cost.with_plane_fees(&cfg.plane_fees));

    let lanes = cfg
        .rate_card
        .iter()
        .flatten()
        .map(|(lane, e)| (lane.clone(), e.class_rates_on(lane)))
        .collect();
    let resolved_rates = config::rate_card::RateCardRates {
        lanes,
        units: Vec::new(),
        flat_minor: 0,
        present: cfg.rate_card.is_some(),
        plane_fees: cfg.plane_fees.clone(),
    };
    // #359 SEC-L1: a root listener served in the clear under its acceptance is bannered and audited.
    crate::config::listener_acceptance::announce(&cfg);
    // TRANSPORT-SECURITY-POLICY §4: every non-plane instance acceptance is logged (BUSBAR-3162) and audited; a
    // plane's is its seat's (`plane_seats::audit_acceptance`).
    crate::config::min3::announce_instances(&cfg);
    // H-OUTBOUND-AUTHZ §3.10: every instance `private_reach` is logged (BUSBAR-3165) and audited at every build.
    crate::config::min3::announce_private_reach(&cfg);
    let plaintext_listeners: Vec<&'static str> = crate::config::listener_acceptance::accepted(&cfg)
        .into_iter()
        .map(|(listener, _)| listener.setting)
        .collect();

    provider_credentials_resolve(&cfg.providers, &secret_resolver)?;

    // The lane tables are read from the provider catalogs this configuration resolved (each
    // plane's own members and member sets, ROOT-TERM-CUT G4), the same plan the seat egress walks.
    let catalogs = cfg.grammar.provider_catalogs().cloned().unwrap_or_default();
    for (name, member) in catalog_lanes(&catalogs)? {
        let Some(provider_cfg) = cfg.providers.get(&member.provider) else {
            return Err(format!(
                "member '{name}' names provider '{}', which the root `providers:` map does not hold",
                member.provider
            ));
        };

        let limited = member.max_requests >= 0;

        let max_concurrent = member
            .max_concurrent
            .unwrap_or(tokio::sync::Semaphore::MAX_PERMITS);
        by_member.insert(name.to_owned(), lanes_data.len());
        lane_provider_cfgs.push(provider_cfg);
        lanes_data.push(LaneData {
            member: name.to_owned(),
            route: member.provider.clone(),
            max: max_concurrent,
            sem: std::sync::Arc::new(tokio::sync::Semaphore::new(max_concurrent)),
            limited,
            budget: if limited { member.max_requests } else { -1 },
            cooldown_until: 0,
            streak: 0,
            dead: false,
            dead_reason: String::new(),
            ok: 0,
            err: 0,
            client_fault: 0,
        });
    }

    // A member's window across its sets is the owning plane's judgment of its own block, made
    // when the configuration was validated; the lane tables carry no window.
    let named_sets = catalog_member_sets(&catalogs)?;

    // Each lane's provider protocol was judged against the admitted planes when the
    // configuration was resolved (`config::resolve_with_provider_planes`).
    let mut lane_inputs: Vec<LaneInput> = Vec::new();
    for (idx, ld) in lanes_data.iter().enumerate() {
        let provider_cfg = lane_provider_cfgs[idx];

        let base_url = busbar_kernel_egress::trust::net::strip_userinfo(
            provider_cfg.base_url.trim_end_matches('/'),
        )
        .into_owned();
        lane_inputs.push(LaneInput {
            member: ld.member.clone(),
            provider: ld.route.clone(),
            base_url,
            max_concurrent: ld.max,
        });
    }

    let mut set_inputs: Vec<MemberSetInput> = Vec::with_capacity(named_sets.len());
    for &(name, set) in &named_sets {
        let mut members: Vec<SetMemberInput> = Vec::with_capacity(set.members.len());
        for m in set.members.iter() {
            let Some(&lane_idx) = by_member.get(&m.name) else {
                return Err(format!(
                    "member set '{name}' names member '{}', which no lane holds",
                    m.name
                ));
            };
            members.push(SetMemberInput {
                lane_idx,
                weight: m.weight,
            });
        }
        set_inputs.push(MemberSetInput {
            name: name.to_owned(),
            members,
            on_exhausted: set
                .on_exhausted
                .as_ref()
                .map(|o| on_exhausted_input_of(&o.to_runtime()))
                .unwrap_or_default(),
        });
    }

    // D295: the boot lines of the lanes and member sets are the planes' (their member-set block): each
    // configured plane narrates them over the lanes core holds, shown here in answer order.
    let narrator = preparation
        .as_ref()
        .and_then(CandidatePreparation::narrator)
        .or(boot_narrator);
    if let Some(narrator) = narrator {
        let held: Vec<busbar_plugin_sdk::plugin::Lane<'_>> = lane_inputs
            .iter()
            .map(|lane| busbar_plugin_sdk::plugin::Lane {
                name: &lane.member,
                base_url: &lane.base_url,
            })
            .collect();
        for line in narrator.narrate(&held).await? {
            match line {
                BootLine::Stderr(text) => eprintln!("{text}"),
                BootLine::Info(text) => tracing::info!("{text}"),
            }
        }
    }

    // The data chain is open when it holds nothing but the anonymous member (or nothing at all, where that
    // boots): the same judgement as its `is_open` (no `keys`, no auth image), read off the configured chain
    // before the chain is built.
    let open = auth_cfg
        .chain
        .iter()
        .all(|entry| entry.module == crate::auth::native_chain::ANONYMOUS);
    if let Some(banner) = open_relay_banner(open) {
        eprintln!("[error] {banner}");
        diag_error!(OPEN_RELAY_NO_AUTH, "{banner}");
    }
    if let Some(banner) = open_caller_credential_banner(&auth_cfg.role_bindings) {
        eprintln!("[warn] {banner}");
        diag_warn!(OPEN_RELAY_NO_AUTH, "{banner}");
    }

    let store: Arc<dyn busbar_kernel::store::LaneRuntime> = Arc::new(HealthState::new_with_limits(
        lanes_data.clone(),
        cfg.limits.hard_down_cooldown_secs,
        cfg.limits.max_honored_retry_after_secs,
    ));

    if let Some(store_cfg) = cfg.store.as_ref() {
        warn_unresolved_store_settings(
            &store_cfg.settings,
            &plugin_registry.secret_slots(&store_cfg.module),
            &plugin_registry.reference_slots(&store_cfg.module),
            &store_cfg.module,
            secret_resolver.as_ref(),
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.governance");
    let mut rotate_gov_credentials: Option<GovCredentialRotation> = None;
    // A reload whose keys change names them in the marker as the build's LAST fallible step
    // (Designer 2A-sec 22:17 c1): the marker and the at-rest ids to name.
    let mut name_last: Option<(
        Option<Arc<governance::at_rest::marker::AtRestMarker>>,
        Vec<String>,
    )> = None;

    let governance = if let Some(p) = prior {
        if let Some(gs) = p.governance.clone() {
            let transition_holds = governance::principal_transition::guard_native(
                gs.core_store_handle().map_err(|error| error.to_string())?,
                &{
                    let seal = crate::seal::acquire();
                    let fingerprint = governance::principal_transition::store_fingerprint(
                        &cfg.store.as_ref().map(|store| store.authoring(&seal)),
                    )?;
                    fingerprint
                },
                &transition_requirements,
            )
            .await?;
            // This is deny-only state from a completed receipt, never an authority grant.
            gs.install_transition_self_holds(transition_holds);
            let auth = cfg.auth.as_ref();
            // The keys come from THIS config every reload: `None` (no `auth.signing_key`) drops the
            // old signing key and the audit cursor key derived from it. A reload that neither holds
            // nor brings keys changes nothing, so it prepares no credential rotation.
            let signer = resolve_signing_keys(auth, &secret_resolver)?;
            // Removing or replacing the key the store's sealed state rests on, without a rotation,
            // is refused here, before anything is installed: the running keys stay. The marker is
            // read only when the candidate changes the keys the node holds (Designer 2A-sec-A 16:17
            // P4): an apply that keeps them does not depend on the store answering this read.
            let marker = at_rest_marker(
                gs.core_store_handle().map_err(|error| error.to_string())?,
                gs.is_storeless(),
            )?;
            let kids = governance::at_rest::marker::config_kids(signer.as_ref());
            if governance::at_rest::marker::changes_key(
                gs.at_rest_keys().as_deref(),
                signer.as_ref(),
            ) {
                admit_signing_keys(marker.as_deref(), signer.as_ref()).await?;
                // The new key (and the previous one) is named BEFORE the rotation below installs
                // it for sealing; a failed write refuses this apply (Designer 2A-sec 22:02 P1).
                // It is named as the build's LAST fallible step (at its end, below), so a build
                // that fails before it leaves the marker as the running config left it (Designer
                // 2A-sec 22:17 c1).
                name_last = Some((marker.clone(), kids.clone()));
            }
            if signer.is_some() || gs.signing_enabled() || gs.at_rest_enabled() {
                rotate_gov_credentials = Some(Box::pin(async move {
                    // F3 SECAUDIT U1: the store's plain refusal holds BEFORE these keys are
                    // installed, so they never open a planted plain row, even for a moment.
                    if signer.is_some() {
                        gs.adopt_plain_refusal_async(busbar_kernel::store::now())
                            .await;
                    }
                    if install_gov_signing_keys(&gs, signer) {
                        let completed = rewrap_at_rest(&gs, false).await;
                        mark_sealing(marker.as_deref(), &kids, completed).await;
                    }
                }));
            }
        }
        p.governance.clone()
    } else {
        // UD-09: a config that names no store runs core on its process table
        // (`persistence::unpersisted`); the boot said so once, and every feature that keeps records
        // was refused by name at validation (`config_validate::storeless_refusals`).
        let storeless = cfg.store.is_none();

        let stateful = cfg.plane_defs.values().any(|d| !d.def_names().is_empty());

        let core = boot_store.ok_or_else(|| {
            "normal app boot requires the admitted CoreStore from Startup".to_string()
        })?;
        let ephemeral =
            core.info().durability == busbar_contract::persistence::Durability::Ephemeral;
        if ephemeral && !storeless {
            diag_warn!(
                GOVERNANCE_STORE_EPHEMERAL,
                "store: in-memory (ephemeral) - keys, groups' usage, and ledgers reset on \
                     restart; configure a durable store plugin for persistence"
            );

            if let Some(msg) = stateful_plane_ephemeral_store_warn(true, stateful) {
                diag_warn!(STATEFUL_PLANE_EPHEMERAL_STORE, "{msg}");
            }
        }
        let transition_holds = governance::principal_transition::guard_startup_native(
            core.clone(),
            &{
                let seal = crate::seal::acquire();
                let fingerprint = governance::principal_transition::store_fingerprint(
                    &cfg.store.as_ref().map(|store| store.authoring(&seal)),
                )?;
                fingerprint
            },
            &transition_requirements,
        )
        .await?;

        let signer = resolve_signing_keys(cfg.auth.as_ref(), &secret_resolver)?;
        let sealed = signer.is_some();
        // The same rule at boot: a store whose sealed state the configured keys do not open refuses
        // to serve (one coded refusal), rather than starting and failing each request closed.
        let marker = at_rest_marker(core.clone(), storeless)?;
        admit_signing_keys(marker.as_deref(), signer.as_ref()).await?;
        let kids = governance::at_rest::marker::config_kids(signer.as_ref());
        // The key (and the previous one) is named BEFORE governance below installs it for sealing;
        // a failed write refuses the boot (Designer 2A-sec 22:02 P1). Nothing fallible runs between
        // it and the install but governance's own opening: when that fails the key was never
        // installed, and the failed boot restores what the marker named (Designer 2A-sec 22:17 c1).
        let named = name_before_sealing(marker.as_deref(), &kids).await?;

        // The operator credential is the operator row's own instance (OPERATOR-FROM-ADMITTED-AUTH
        // §3.8): core holds no operator token digest.
        match governance::GovState::new_with_signing_keys(core, signer).await {
            Ok(gs) => {
                let gs = if storeless { gs.names_no_store() } else { gs };
                // BUDGET-FLEET-CAP: a store that is not one process's own memory may be shared
                // by several nodes, so its hard caps are enforced across the fleet.
                if !ephemeral {
                    gs.enable_fleet_caps();
                }
                gs.install_transition_self_holds(transition_holds);
                let gs = Arc::new(gs);
                // SDK rc.2: core's side of the generic ledger (every row audited; rows with no request account posted to
                // the stating plugin's system identity). The channel's rows reach this governor from here on, the
                // ones stated before it existed first, in the order they were stated.
                if let Some(ledger) = ledger {
                    tokio::spawn(ledger.drain(
                        crate::plane_driver::ledger_post::KernelLedgerSink::new(Arc::downgrade(
                            &gs,
                        )),
                    ));
                }

                if sealed {
                    let completed = rewrap_at_rest(&gs, true).await;
                    mark_sealing(marker.as_deref(), &kids, completed).await;
                }

                // THE SWITCH: the boot build hydrates in root (`hydrate_node_budgets` with the node
                // it took). A build with no root boot takes no journal node and writes no money
                // rows, so it reads through THE ONE READER as a reader that owns no rows: every
                // stored row is others' (no node is ever allocated `u64::MAX`). It runs no cold tick.
                if !recover_usage_before_hydration {
                    let node = crate::persistence::boot_identity::live()
                        .map_or(u64::MAX, |live| live.node());
                    if let Err(e) = gs
                        .hydrate_node_budgets(&cost, node, busbar_kernel::store::now())
                        .await
                    {
                        return Err(format!(
                            "governance boot: budget hydration failed ({e}); refusing to start with an \
                             unenforced (reset) ledger. Fix the durable store and restart."
                        ));
                    }
                }

                let keys = gs.all_keys_async().await.map_err(|e| {
                    format!(
                        "governance boot: could not read stored keys to validate budget_group \
                         references ({e}); refusing to start unvalidated. Fix the durable store and \
                         restart."
                    )
                })?;
                for k in &keys {
                    if let Some(group) = k.group.as_deref() {
                        if cost.group_named(group).is_none() {
                            return Err(format!(
                                "virtual key '{}' names group '{group}', which does not exist in the top-level groups block.\n\
                                 Paste this under groups and set real limits:\n\n    {group}:\n      limits:\n        - {{ budget: 0, per: month }}\n",
                                k.id
                            ));
                        }
                    }
                }

                let key_count = gs.all_keys_async().await.map(|k| k.len()).unwrap_or(0);
                announce_inert_durable_keys(
                    !ephemeral,
                    key_count,
                    auth_cfg
                        .chain
                        .iter()
                        .any(|entry| entry.module == config::KEYS_MODULE),
                );
                Some(gs)
            }
            Err(e) => {
                unname(marker.as_deref(), named).await;
                return Err(format!("governance init failed: {e}"));
            }
        }
    };

    // A test makes the build fail here, after the governance step, as any later step may fail
    // (Designer 2A-sec 22:17 c1).
    #[cfg(any(test, feature = "test-support"))]
    if governance::at_rest::marker::fault::FAIL_BUILD_AFTER_GOVERNANCE
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        return Err(
            "the configuration build failed after its governance step (test fault)".to_owned(),
        );
    }
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.consumers");
    // Construct serving consumers only after the complete Store governance owner exists.
    let auth_mw = Arc::new(
        AuthMiddleware::build_on(&auth_cfg, plugin_registry.as_ref(), &secret_resolver)
            .map_err(|e| format!("auth chain construction failed: {e}"))?,
    );

    let admin_modules = crate::auth::AdminAuthChain::build_on(
        &auth_cfg,
        &cfg.identity_providers,
        plugin_registry.as_ref(),
        &secret_resolver,
    )
    .map_err(|e| format!("admin auth chain construction failed: {e}"))?;

    let login_methods = Arc::new(
        crate::auth::login::LoginMethods::build_on(
            &auth_cfg,
            plugin_registry.as_ref(),
            &secret_resolver,
        )
        .map_err(|e| format!("auth.methods (hosted login) construction failed: {e}"))?,
    );

    if prior.is_none() {
        accepted_operator(&auth_cfg, &admin_modules.operator);
    }
    let admin_modules = Arc::new(admin_modules);

    let mut route_decls =
        crate::export::route_projection(&cfg_export, prior.map(|app| app.exports.as_ref()));
    if let Some(prior) = prior {
        prior.plugin_routes.retain_persistent(&mut route_decls);
    }
    // The seats this generation serves are the prior generation's (a first build has none yet: its
    // seats are judged with its opened export routes, `export::plugin::assemble_routes`).
    let plugin_routes = std::sync::Arc::new(crate::plugin_routes::build_route_table_beside(
        route_decls,
        &crate::plugin_routes::plane_routes(prior.map_or(&[][..], |app| &*app.port_seats)),
    )?);

    let boot_route_paths = prior.map_or_else(
        || std::sync::Arc::new(plugin_routes.paths()),
        |p| p.boot_route_paths.clone(),
    );

    let plane_slots: std::collections::BTreeMap<
        &'static str,
        Arc<dyn std::any::Any + Send + Sync>,
    > = {
        crate::plane_driver::registry::plane_decls()
            .iter()
            .filter(|decl| {
                plane_is_open_for_build(
                    decl.fallback,
                    decl.config_section,
                    &cfg.plane_sections,
                    &planes_awaiting_restart,
                )
            })
            .filter_map(|decl| {
                let ctx = crate::plane_driver::registry::BuildCtx {
                    endpoint_slot: cfg.endpoint_resources.get(decl.config_section).cloned(),

                    plane_defs: &cfg.plane_defs,
                    public_url: cfg.public_url.as_deref(),

                    prior: prior.map(|p| p as &dyn busbar_kernel::plane_driver::slots::PlaneSlots),

                    providers: Some(&cfg.providers),
                };
                (decl.build)(decl, &ctx).map(|obj| (decl.key, obj))
            })
            .collect()
    };

    let ts_sets: Vec<(&str, Vec<usize>)> = set_inputs
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                p.members.iter().map(|m| m.lane_idx).collect(),
            )
        })
        .collect();
    let ts_by_member: Vec<(&str, usize)> = by_member
        .iter()
        .map(|(member, &idx)| (member.as_str(), idx))
        .collect();
    let mut tslots = telemetry::AppSlots::build(
        &ts_sets,
        &ts_by_member,
        |idx| lane_inputs.get(idx).map(|lane| lane.member.as_str()),
        crate::plane_driver::dispatch::fallback_key(),
    );
    tslots.attach_lane_durations(
        |idx| lane_inputs.get(idx).map(|lane| lane.member.as_str()),
        |idx| lane_inputs.get(idx).map(|lane| lane.provider.as_str()),
        crate::telemetry::max_lane_series(),
    );
    let tslots = Arc::new(tslots);

    let config_tables = Arc::new(busbar_kernel::plane_driver::route_tables::ConfigTables::of(
        &lane_inputs,
        &set_inputs,
        &by_member,
        catalog_upstream_credentials(&catalogs),
    ));

    let fallback = crate::plane_driver::dispatch::fallback_decl();
    let fallback_runtime_key = crate::state::runtime_slot_key(fallback.map_or("", |d| d.key));

    // The issuer of core credentials, built on every boot and reload, block or none.
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.issuer");
    let issuer = build_issuer(
        cfg.issuer.as_ref(),
        |reference| {
            secret_resolver
                .resolve_string_at_config(
                    reference,
                    &busbar_contract::config_time::ConfigScope::config_time(),
                )
                .map(|value| {
                    busbar_contract::secure::SecureString::from(
                        value.expose(&crate::seal::lend()).as_str(),
                    )
                })
        },
        cfg.public_url.clone(),
        crate::issuer::seam::admin_origin(&cfg.admin_listen, cfg.admin_tls.is_some()),
        protected_resources,
        prior.and_then(state::App::issuer).cloned(),
        governance.as_deref(),
    )
    .await?;

    let limits_resolved = cfg.limits.clone();

    let amendments = match (prior, governance.as_ref()) {
        (Some(p), _) => Arc::clone(&p.amendments),
        (None, Some(g)) => Arc::clone(g.amendments()),
        (None, None) => Arc::new(crate::audit::amend::NodeAmendments::new()),
    };

    let limits = Some(limits_resolved.clone());

    let root_rules = std::sync::Arc::clone(rules);
    let plane_sections = Some(cfg.plane_sections.clone());

    let session_store = prior.map_or_else(
        || {
            Arc::new(crate::session::SessionStore::new(
                SESSION_STORE_CAPACITY,
                Some(SESSION_STORE_TTL_MS),
            ))
        },
        |p| Arc::clone(&p.session_store),
    );

    let incremental_scan =
        std::env::var_os("BUSBAR_INCREMENTAL_SCAN").is_some_and(|v| !v.is_empty() && v != "0");

    let auth = auth_mw.clone();

    let plugin_registry = plugin_registry.clone();
    let hook_registry = cfg.hooks.clone();
    let export_projections = cfg.export.projection_union();
    let global_hooks = cfg.global_hooks.clone();
    let groups_registry = cfg.groups.clone();

    let identity_providers = cfg.identity_providers.clone();
    let export_defs = cfg.export_defs.clone();

    let admin = prior.map_or_else(
        || Arc::new(admin::seam::AdminSlot::default()),
        |p| p.admin.clone(),
    );
    let mutation_limiter = prior.map_or_else(
        || Arc::new(ratelimit::MutationLimiter::new()),
        |p| p.mutation_limiter.clone(),
    );
    let login_guard = prior.map_or_else(crate::auth::login_limits::LoginGuard::kept, |p| {
        p.login_guard.clone()
    });
    login_guard.configure(cfg.login_limits.clone());
    let admin_chain = cfg.admin_auth.clone();
    let public_url = cfg.public_url.clone();

    let planes = Arc::new({
        let ref_slots: std::collections::BTreeMap<&'static str, &dyn std::any::Any> = plane_slots
            .iter()
            .map(|(k, v)| (*k, v.as_ref() as &dyn std::any::Any))
            .collect();
        crate::plane_driver::registry::build_dispatch(
            crate::plane_driver::registry::plane_decls(),
            &ref_slots,
            auth_mw.keys_in_chain,
        )?
    });

    let demotion_record = prior.map_or_else(
        || Arc::new(crate::trust::demotion::DemotionRecord::new()),
        |p| p.demotion_record.clone(),
    );
    let auth_scope_caps = cfg
        .auth
        .as_ref()
        .map(project_auth_scope_caps)
        .unwrap_or_default();
    let role_bindings = cfg
        .auth
        .as_ref()
        .map(|a| a.role_bindings.clone())
        .unwrap_or_default();
    let config_path = config_paths.0;
    let providers_path = config_paths.1;
    let config_version = app_config_version;
    let max_keys_per_principal = cfg.limits.max_keys_per_principal;
    let max_auto_provisioned_groups = cfg.limits.max_auto_provisioned_groups;
    let plugins_dir = std::path::PathBuf::from(&plugins_cfg.dir);
    let plugin_admission = crate::preflight::root_rows().admission;

    let self_key_ttl_secs = cfg
        .auth
        .as_ref()
        .and_then(|a| a.key_ttl.as_deref())
        .map(|s| {
            config::parse::parse_duration_secs(s)
                .unwrap_or(governance::mint_policy::DEFAULT_KEY_TTL_SECS)
        })
        .unwrap_or(governance::mint_policy::DEFAULT_KEY_TTL_SECS);

    let mint_policy = std::sync::Arc::new(governance::mint_policy::MintPolicy::from_auth(
        cfg.auth.as_ref(),
    ));

    let request_id_counter = prior.map_or_else(
        || {
            Arc::new(std::sync::atomic::AtomicU64::new(
                state::seed_request_id_counter(),
            ))
        },
        |p| p.request_id_counter.clone(),
    );
    let mut planes_awaiting_restart: Vec<String> = planes_awaiting_restart
        .iter()
        .map(|section| (*section).to_string())
        .collect();
    // A used plane section or auth style whose file was replaced in place keeps serving under the
    // running image; the new image takes effect at the next restart (SECRET-SHORTHAND-BOOT §3.6).
    if let (Ok(grammar), Ok(used)) = (cfg.grammar.get(), cfg.grammar.used()) {
        for item in grammar.replaced() {
            let entry = match item.kind {
                config::grammar::ItemKind::Section if used.sections.contains(&item.name) => {
                    item.name.clone()
                }
                config::grammar::ItemKind::Style if used.styles.contains(&item.name) => {
                    format!("auth style {}", item.name)
                }
                _ => continue,
            };
            if !planes_awaiting_restart.contains(&entry) {
                planes_awaiting_restart.push(entry);
            }
        }
        planes_awaiting_restart.sort();
    }
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.assemble");
    let mut app = App::assemble(
        crate::state::AppParts {
            limits,
            port_seats: prior.map(|app| app.port_seats.clone()).unwrap_or_default(),
            exports: prior
                .map(|app| Arc::clone(&app.exports))
                .unwrap_or_default(),
            root_rules,
            config_projection,
            plane_sections,
            fallback_runtime_key,
            config_tables,
            store,
            session_store,
            incremental_scan,
            auth,
            plugin_registry,
            hook_registry,
            global_hooks,
            groups_registry,
            base_group_names,
            identity_providers,
            export_defs,
            admin,
            base_hook_names,
            admin_chain,
            admin_modules,
            public_url,
            planes,
            plane_slots,
            issuer,
            demotion_record,
            amendments,
            auth_scope_caps,
            role_bindings,
            config_path,
            providers_path,
            overlay_path,
            config_version,
            max_keys_per_principal,
            max_auto_provisioned_groups,
            governance,
            secret_resolver,
            cost,
            plugins_dir,
            plugins_cfg,
            plugin_admission,
            self_key_ttl_secs,
            mint_policy,
            request_id_counter,
            plugin_routes,
            boot_route_paths,
            planes_awaiting_restart,
        },
        tslots,
        export_projections,
        mutation_limiter,
        login_methods,
        login_guard,
    );
    if let Some(prior) = prior {
        app.config_generation = Arc::clone(&prior.config_generation);
        // The served path's breakers are the seats': carried with them.
        app.breaker_readout.clone_from(&prior.breaker_readout);
    }
    app.publication_generation = publication_generation;
    app.configured_view = Some(configured_view);
    app.operator_file_defs = operator_file_defs;
    app.grammar = grammar;
    app.plaintext_listeners = plaintext_listeners;
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.finish");
    if let Some(preparation) = preparation {
        preparation.finish(&mut app).await?;
    }
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.check_built");
    rules.check_built(&mut app)?;
    if let Some(paths) = rules.mounted_plugin_paths(&app) {
        app.boot_route_paths = Arc::new(paths);
    }

    for decl in crate::plane_driver::registry::plane_decls() {
        if let Some(retain) = decl.retain_verify_gates {
            retain(&app);
        }
    }

    // Existing direct builders pass an explicit providers path. The executable replaces this
    // initial default with its actual CLI/env provenance; subsequent generations inherit it.
    if let Some(prior) = prior {
        app.providers_override.clone_from(&prior.providers_override);
        app.retired_launch_env.clone_from(&prior.retired_launch_env);
    }
    app.config_pending_restart = prior
        .map(|app| app.config_pending_restart.clone())
        .unwrap_or_default();
    // Export membership is restart-only: recompute its markers against the retained boot
    // instances, so a reverted or withdrawn candidate cannot leave a stale requirement.
    app.config_pending_restart
        .retain(|path| !path.starts_with("export."));
    app.boot_restart_root = prior.and_then(|app| app.boot_restart_root.clone());
    app.boot_restart_source = prior.and_then(|app| app.boot_restart_source.clone());
    if let Some(boot) = &app.boot_restart_root {
        restart_candidate.update_pending(boot, &mut app.config_pending_restart);
    } else {
        app.boot_restart_root = Some(Arc::new(restart_candidate));
    }
    if let Some(prior) = prior {
        app.config_pending_restart
            .extend(crate::plugin_routes::paths_awaiting_restart(
                &app.plugin_routes,
                &prior.plugin_routes,
                &app.boot_route_paths,
            ));
        let exports: std::collections::BTreeSet<_> = app
            .export_defs
            .keys()
            .chain(app.exports.sinks.iter().map(|sink| &sink.name))
            .cloned()
            .collect();
        for name in exports {
            if crate::export::plugin::requires_restart(
                &app.exports,
                &name,
                app.export_defs.get(&name),
                app.grammar.read_context().as_deref(),
            ) {
                app.config_pending_restart.push(format!("export.{name}"));
            }
        }
    }
    app.config_pending_restart.sort();
    app.config_pending_restart.dedup();
    app.require_if_match = cfg
        .auth
        .as_ref()
        .and_then(|a| a.require_if_match)
        .unwrap_or(false);
    #[cfg(any(test, feature = "test-support"))]
    crate::test_hooks::diag_stall::mark("build.end");
    // The build's LAST fallible step (Designer 2A-sec 22:17 c1): a reload whose keys change names
    // them in the marker only now, once every other step of the build succeeded, and BEFORE the
    // published rotation installs them for sealing (Designer 2A-sec 22:02 P1). A failed write
    // refuses the apply; a build that failed earlier never named them. What it named is carried
    // with the built candidate (its transaction reservation): should the candidate not be
    // published, the transaction's one exit that drops it restores the marker (Designer 2A-sec
    // 22:34 g2).
    if let Some((marker, kids)) = name_last {
        let named = name_before_sealing(marker.as_deref(), &kids).await?;
        if let (Some(marker), Some(named), Some(held)) =
            (marker, named, app.publication_generation.as_ref())
        {
            held.carry_named(marker, named);
        }
    }
    // The reload's operator rows (Q4-RELOAD-CRED): one per changed definition, naming it and what
    // changed, never its settings. Carried with the built candidate and written when it goes live
    // (`AppHandle`'s publication), so a build or publication refused after this point writes none.
    app.operator_reload_rows = Arc::new(std::sync::Mutex::new(operator_change));
    Ok((
        app,
        rotate_gov_credentials,
        InstalledLimits {
            limits: limits_resolved,
            rates: resolved_rates,
            configured_rate_card,
            destinations,
            rules: std::sync::Arc::clone(rules),
        },
    ))
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/root_rules_hearing_tests.rs"]
mod root_rules_hearing_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/config_store_recovery_tests.rs"]
mod config_store_recovery_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/session_store_limit_tests.rs"]
mod session_store_limit_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/at_rest_marker_warn_tests.rs"]
mod at_rest_marker_warn_tests;
#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/plugins_fetch_refusal_tests.rs"]
mod plugins_fetch_refusal_tests;

/// The boot's `auth.operator.accepted` rows (OPERATOR-FROM-ADMITTED-AUTH §3.10): one per
/// operator-backed admin provider whose instance opened, naming the operator row that backs it.
fn accepted_operator(auth: &config::AuthCfg, operator: &crate::auth::Operator) {
    let Ok(Ok(Some(claim))) = busbar_kernel_identity::operator::judged().map(|j| j.words.as_ref())
    else {
        return;
    };
    for entry in auth
        .admin_auth
        .iter()
        .filter(|e| operator.instance(&e.name).is_some())
    {
        crate::audit::auditlog::record_operator(
            crate::audit::auditlog::OperatorAudit::Accepted,
            &entry.name,
            &format!(
                "{} {} {} {}",
                claim.canonical, claim.version, claim.signer, claim.principal
            ),
        );
    }
}
