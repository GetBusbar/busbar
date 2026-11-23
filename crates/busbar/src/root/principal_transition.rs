// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Explicit principal maintenance over the already opened bootstrap Store.

use std::io::Read;
use std::path::{Path, PathBuf};

use busbar_kernel::config::{self, overlay::OverlayDoc};
use busbar_kernel::governance::principal_transition as transition;
use busbar_kernel::persistence::facade::CoreStore;
use serde::de::DeserializeOwned;
use std::sync::Arc;

pub(crate) const INPUT_FLAG: &str = "--principal-transition";
pub(crate) const ACTION_FLAG: &str = "--transition-action";
pub(crate) const ATTESTATION_FLAG: &str = "--transition-attestation";
pub(crate) const RECORD_BOOTSTRAP_FLAG: &str = "--fresh-record-bootstrap";
/// The command line's `Argv::transition` slots, in order.
pub(crate) const FLAGS: [&str; 4] = [
    INPUT_FLAG,
    ACTION_FLAG,
    ATTESTATION_FLAG,
    RECORD_BOOTSTRAP_FLAG,
];
const MAX_INPUT_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Inspect,
    Prepare,
    Check,
    Apply,
    Verify,
    InitializeFresh,
    InitializeFreshAndServe,
    Reauthorize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Command {
    input: PathBuf,
    action: Action,
    attestation: Option<PathBuf>,
    record_bootstrap: Option<String>,
}

impl Command {
    /// Only this action consumes a fresh ephemeral-instance receipt and resumes ordinary boot.
    pub(crate) fn continues_serving(&self) -> bool {
        self.action == Action::InitializeFreshAndServe
    }

    pub(crate) fn validate_record_bootstrap_input(
        &self,
        cold_receipt_present: bool,
    ) -> Result<(), &'static str> {
        if self.record_bootstrap.is_some() && cold_receipt_present {
            return Err("fresh record bootstrap and a cold receipt file are mutually exclusive");
        }
        Ok(())
    }

    pub(crate) fn validate_overlay_mode(
        &self,
        locked: bool,
        retained_overlay: bool,
    ) -> Result<(), &'static str> {
        if locked
            && (retained_overlay
                || !matches!(
                    self.action,
                    Action::Inspect
                        | Action::InitializeFresh
                        | Action::InitializeFreshAndServe
                        | Action::Reauthorize
                ))
        {
            return Err(
                "principal transition requires normal boot to recover its exact Store overlay; reconcile locked configuration before preparing a plan",
            );
        }
        Ok(())
    }
}

/// Read maintenance off the command line, refusing accidental combinations with serving flags.
pub(crate) fn command(argv: &super::cli::Argv) -> Result<Option<Command>, &'static str> {
    if let Some(refusal) = argv.refusal {
        return Err(refusal);
    }
    if argv.transition.iter().all(Option::is_none) {
        return Ok(None);
    }
    let [input, action, attestation, record_bootstrap] = argv.transition.clone();
    if argv.ignore_overlay || argv.stdio || !argv.words.is_empty() {
        return Err(
            "principal transition accepts only --config and --providers alongside its flags",
        );
    }
    let input = input.ok_or("--transition-action requires --principal-transition")?;
    let action = match action.as_deref() {
        Some("inspect") => Action::Inspect,
        Some("prepare") => Action::Prepare,
        Some("check") => Action::Check,
        Some("apply") => Action::Apply,
        Some("verify") => Action::Verify,
        Some("initialize-fresh") => Action::InitializeFresh,
        Some("initialize-fresh-and-serve") => Action::InitializeFreshAndServe,
        Some("reauthorize") => Action::Reauthorize,
        _ => {
            return Err(
                "--transition-action must be inspect, prepare, check, apply, verify, initialize-fresh, initialize-fresh-and-serve or reauthorize",
            );
        }
    };
    if action == Action::Inspect && input != "-" {
        return Err("inspect requires --principal-transition - (no input document)");
    }
    if (action == Action::Apply) != attestation.is_some() {
        return Err("--transition-attestation is required only for apply");
    }
    if record_bootstrap.is_some() && action != Action::InitializeFreshAndServe {
        return Err("--fresh-record-bootstrap requires initialize-fresh-and-serve");
    }
    Ok(Some(Command {
        input: input.into(),
        action,
        attestation: attestation.map(PathBuf::from),
        record_bootstrap,
    }))
}

fn bounded_bytes(path: &Path) -> Result<Vec<u8>, String> {
    // Refuse ordinary device/FIFO inputs before opening them can block. Recheck the opened
    // descriptor below, and cap the actual read even if a regular file grows concurrently.
    let metadata = std::fs::metadata(path).map_err(|_| "cannot inspect transition/config input")?;
    if !metadata.is_file() {
        return Err("transition/config input must be a regular file".into());
    }
    if metadata.len() > MAX_INPUT_BYTES {
        return Err("transition/config input exceeds 8 MiB".into());
    }
    let file = std::fs::File::open(path).map_err(|_| "cannot open transition/config input")?;
    if !file
        .metadata()
        .map_err(|_| "cannot inspect transition/config input")?
        .is_file()
    {
        return Err("transition/config input must be a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read transition/config input")?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err("transition/config input exceeds 8 MiB".into());
    }
    Ok(bytes)
}

fn input<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    serde_json::from_slice(&bounded_bytes(path)?)
        .map_err(|_| "invalid principal transition JSON input".into())
}

/// Hash exactly the interpolated sources consumed by the loader, rather than reinterpreting
/// RootCfg's non-serializable fields or recording secret-bearing configuration in the plan.
pub(crate) fn source_fingerprint(
    config_path: &Path,
    providers_path: &Path,
    expected: Option<config::document_patch::SourceFingerprints>,
) -> Result<String, String> {
    let interpolated = |path: &Path| -> Result<String, String> {
        let text = String::from_utf8(bounded_bytes(path)?)
            .map_err(|_| "configuration input is not UTF-8")?;
        config::interpolate_env(&text).map_err(|_| "configuration interpolation failed".into())
    };
    let config = interpolated(config_path)?;
    let providers = interpolated(providers_path)?;
    if expected
        != Some(config::document_patch::SourceFingerprints::from_sources(
            &config, &providers,
        ))
    {
        return Err("configuration sources changed after loading".into());
    }
    transition::digest(&("principal-transition-config-sources-v1", config, providers))
}

fn effective_fingerprint(source: &str, overlay: Option<&OverlayDoc>) -> Result<String, String> {
    let mut settings = overlay.cloned().unwrap_or_default();
    // Exact group and tombstone preimages are bound separately by the plan. Normalizing the
    // schema version also makes creation of the migration's first overlay resume-stable.
    settings.groups.clear();
    settings.deleted_groups.clear();
    settings.version = config::overlay::OVERLAY_VERSION;
    let digest = transition::digest(&(
        "principal-transition-effective-v1",
        source,
        settings.authoring(&busbar_kernel::seal::acquire()),
    ));
    digest
}

fn check_references(bindings: &[transition::Binding], cfg: &config::RootCfg) -> Result<(), String> {
    let names: std::collections::BTreeSet<_> = bindings
        .iter()
        .flat_map(|binding| {
            [&binding.old_principal, &binding.new_principal].map(|principal| {
                format!(
                    "{}{principal}",
                    busbar_kernel::governance::SELF_KEY_GROUP_PREFIX
                )
            })
        })
        .collect();
    let role_reference = cfg.auth.as_ref().is_some_and(|auth| {
        auth.role_bindings
            .values()
            .flat_map(|roles| roles.values())
            .any(|role| {
                role.group
                    .as_ref()
                    .is_some_and(|group| names.contains(group))
            })
    });
    let hook_reference = cfg
        .hooks
        .values()
        .any(|hook| hook.groups.iter().any(|group| names.contains(group)));
    if role_reference || hook_reference {
        return Err("personal group has static role or hook references requiring explicit policy disposition".into());
    }
    Ok(())
}

fn check_roles(
    spec: &transition::Specification,
    cfg: &config::RootCfg,
    allow_after: bool,
) -> Result<(), String> {
    let empty = config::RoleBindings::default();
    let actual = cfg
        .auth
        .as_ref()
        .map(|auth| &auth.role_bindings)
        .unwrap_or(&empty);
    let after = transition::role_bindings_after(spec)?;
    if actual != &spec.role_bindings_before && !(allow_after && actual == &after) {
        return Err("effective role policy differs from the exact transition inventory".into());
    }
    Ok(())
}

fn plan_effective_fingerprint(
    source: &str,
    overlay: Option<&OverlayDoc>,
    plan: &transition::Plan,
) -> Result<String, String> {
    let authoring_seal = busbar_kernel::seal::acquire();
    let actual = transition::digest(&overlay.map(|value| value.authoring(&authoring_seal)))?;
    if actual
        != transition::digest(
            &plan
                .overlay_before
                .as_ref()
                .map(|value| value.authoring(&authoring_seal)),
        )?
        && actual
            != transition::digest(&Some(
                transition::after_overlay(plan)?.authoring(&authoring_seal),
            ))?
    {
        return Err("effective overlay differs from exact transition preimage/postimage".into());
    }
    // The transition itself changes the document role policy. Bind the original source and
    // original overlay only after checking the current overlay is its exact pre/postimage.
    effective_fingerprint(source, plan.overlay_before.as_ref())
}

fn check_groups(plan: &transition::Plan, cfg: &config::RootCfg) -> Result<(), String> {
    if cfg.groups == plan.groups_before {
        return Ok(());
    }
    let mut after = plan.groups_before.clone();
    for binding in &plan.specification.bindings {
        if let Some(group) = plan.groups_before.get(&format!(
            "{}{}",
            busbar_kernel::governance::SELF_KEY_GROUP_PREFIX,
            binding.old_principal
        )) {
            after.insert(
                format!(
                    "{}{}",
                    busbar_kernel::governance::SELF_KEY_GROUP_PREFIX,
                    binding.new_principal
                ),
                group.clone(),
            );
        }
    }
    if cfg.groups != after {
        return Err("effective group configuration changed".into());
    }
    Ok(())
}

/// All context is from the real boot reconstruction. No Store is reopened or selected by a plan.
pub(crate) struct Execution {
    pub report: serde_json::Value,
    pub record_bootstrap: Option<busbar_kernel::host_record_bootstrap::ColdRecordReceipt>,
}

impl From<serde_json::Value> for Execution {
    fn from(report: serde_json::Value) -> Self {
        Self {
            report,
            record_bootstrap: None,
        }
    }
}

pub(crate) async fn execute(
    command: &Command,
    cfg: &config::RootCfg,
    plugins: &config::PluginsCfg,
    anchor: &Arc<CoreStore>,
    anchor_settings: &serde_json::Value,
    source_sha256: &str,
    overlay: Option<&OverlayDoc>,
) -> Result<Execution, String> {
    let authoring_seal = busbar_kernel::seal::acquire();
    let effective_store = serde_json::to_value(
        cfg.store
            .as_ref()
            .map(|store| store.authoring(&authoring_seal)),
    )
    .map_err(|_| "cannot fingerprint effective Store configuration")?;
    if &effective_store != anchor_settings {
        return Err(
            "principal transition refuses an effective Store different from the bootstrap anchor"
                .into(),
        );
    }
    let store_sha256 = transition::store_fingerprint(
        &cfg.store
            .as_ref()
            .map(|store| store.authoring(&authoring_seal)),
    )?;
    let effective_sha256 = effective_fingerprint(source_sha256, overlay)?;
    // An admission judgement, not the serving App's build: it leaves `plugins: disabled` to that build.
    let registry = busbar_kernel::preflight::without_off_note(|| {
        busbar_kernel::preflight::plugins_preflight(
            cfg.store.as_ref(),
            cfg.auth.as_ref(),
            &cfg.identity_providers,
            &cfg.hooks,
            plugins,
            &cfg.export,
        )
    })
    .map_err(|_| "principal transition plugin admission failed")?;
    let required = transition::requirements(cfg, registry.as_ref())
        .map_err(|_| "cannot bind admitted principal formats")?;
    let core = anchor.clone();
    let effective_ephemeral = Some(matches!(
        core.info().durability,
        busbar_contract::persistence::Durability::Ephemeral
    ));
    if command.action == Action::Inspect {
        let binding = transition::receipt_binding(core.clone()).await?;
        let mut keys = core
            .identity()
            .list_keys()
            .await
            .map_err(|_| "cannot inspect retained key preimages")?;
        keys.sort_by(|left, right| left.id.cmp(&right.id));
        let group_preimages = cfg
            .groups
            .iter()
            .map(|(name, group)| {
                let principal = name.strip_prefix(busbar_kernel::governance::SELF_KEY_GROUP_PREFIX);
                let retained: Vec<_> = keys
                    .iter()
                    .filter(|key| {
                        principal.is_some_and(|principal| {
                            key.group.as_deref() == Some(name.as_str())
                                || key.idp_subject.as_deref() == Some(principal)
                        })
                    })
                    .collect();
                let provider = retained
                    .first()
                    .and_then(|key| key.idp_provider.as_deref())
                    .filter(|provider| {
                        retained
                            .iter()
                            .all(|key| key.idp_provider.as_deref() == Some(*provider))
                    });
                let requirement =
                    provider.and_then(|provider| required.iter().find(|r| r.provider == provider));
                Ok(serde_json::json!({
                    "group": name, "sha256": transition::digest(&Some(group))?,
                    "keys_sha256": transition::digest(&retained)?,
                    "provider": provider,
                    "requirement_sha256": requirement.map(transition::digest).transpose()?,
                }))
            })
            .collect::<Result<Vec<serde_json::Value>, String>>()?;
        let key_preimages = keys
            .iter()
            .map(|key| Ok(serde_json::json!({"key_id":key.id,"sha256":transition::digest(key)?})))
            .collect::<Result<Vec<serde_json::Value>, String>>()?;
        return Ok(serde_json::json!({
            "retained_key_preimages": key_preimages,
            "role_bindings_before": cfg.auth.as_ref().map(|auth| &auth.role_bindings).cloned().unwrap_or_default(),
            "retained_group_preimages": group_preimages,
            "absent_group_sha256": transition::digest(&Option::<config::GroupCfg>::None)?,
            "principal_receipt_head_sha256": transition::receipt_head_digest(core.clone()).await?,
            "principal_receipt_baseline_sha256": binding.as_ref().map(|(baseline,_)| baseline),
            "principal_receipt_requirements_sha256": binding.as_ref().map(|(_,requirements)| requirements),
            "principal_format_required": required.iter().any(|requirement| !requirement.format.is_empty()),
            "principal_format_ready": transition::guard_native(core.clone(), &store_sha256, &required).await.is_ok(),
            "store_config_sha256": store_sha256,
            "store_ephemeral": effective_ephemeral,
            "effective_config_sha256": effective_sha256,
            "requirements": required,
            "groups_sha256": transition::digest(&cfg.groups)?,
            "overlay_sha256": transition::digest(&overlay.map(|value| value.authoring(&authoring_seal)))?,
        }).into());
    }
    if matches!(
        command.action,
        Action::InitializeFresh | Action::InitializeFreshAndServe
    ) {
        let receipt: transition::FreshNamespace = input(&command.input)?;
        let action = if command.continues_serving() {
            let ephemeral = effective_ephemeral
                .ok_or("principal initialization requires admitted Store durability metadata")?;
            if let Some(instance) = &command.record_bootstrap {
                let record_bootstrap = transition::initialize_ephemeral_with_record_bootstrap(
                    &receipt,
                    core.clone(),
                    &store_sha256,
                    &required,
                    ephemeral,
                    instance,
                    &busbar_kernel::host_record_bootstrap::store_fingerprint(&effective_store)
                        .map_err(|error| {
                            format!("cannot fingerprint effective Store configuration: {error}")
                        })?,
                )
                .await?;
                return Ok(Execution {
                    report: serde_json::json!({"ok": true, "action": "initialize-fresh-and-serve"}),
                    record_bootstrap: Some(record_bootstrap),
                });
            }
            transition::initialize_ephemeral_fresh(
                &receipt,
                core.clone(),
                &store_sha256,
                &required,
                ephemeral,
            )
            .await?;
            "initialize-fresh-and-serve"
        } else {
            transition::initialize_fresh(&receipt, core.clone(), &store_sha256, &required).await?;
            "initialize-fresh"
        };
        return Ok(serde_json::json!({"ok": true, "action": action}).into());
    }
    let overlay_store = config::overlay::OverlayStore::from_core(core.clone())
        .map_err(|_| "principal transition requires a durable Store overlay")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system time precedes the Unix epoch")?
        .as_secs();

    if command.action == Action::Reauthorize {
        let receipt: transition::Reauthorization = input(&command.input)?;
        transition::reauthorize(&receipt, core.clone(), &store_sha256, &required).await?;
        return Ok(serde_json::json!({"ok": true, "action": "reauthorize"}).into());
    }
    let check_binding = |spec: &transition::Specification, effective: &str| -> Result<(), String> {
        if spec.store_config_sha256 != store_sha256 || spec.requirements != required {
            return Err(
                "transition Store or admitted auth artifact/settings binding changed".into(),
            );
        }
        if spec.effective_config_sha256 != effective {
            return Err("effective configuration changed".into());
        }
        Ok(())
    };
    if command.action == Action::Prepare {
        let spec: transition::Specification = input(&command.input)?;
        check_binding(&spec, &effective_sha256)?;
        check_roles(&spec, cfg, false)?;
        check_references(&spec.bindings, cfg)?;
        let plan =
            transition::prepare(spec, core.clone(), cfg.groups.clone(), overlay.cloned()).await?;
        return serde_json::to_value(plan.authoring(&authoring_seal))
            .map(Execution::from)
            .map_err(|_| "cannot encode principal transition plan".into());
    }
    let plan: transition::Plan = input(&command.input)?;
    let effective_sha256 = plan_effective_fingerprint(source_sha256, overlay, &plan)?;
    check_binding(&plan.specification, &effective_sha256)?;
    check_roles(&plan.specification, cfg, true)?;
    check_references(&plan.specification.bindings, cfg)?;
    check_groups(&plan, cfg)?;
    let action = match command.action {
        Action::Check => {
            transition::check(&plan, core.clone(), &overlay_store, now, &effective_sha256).await?;
            "check"
        }
        Action::Apply => {
            let attestation = input(
                command
                    .attestation
                    .as_deref()
                    .ok_or("missing cold attestation")?,
            )?;
            transition::apply(
                &plan,
                &attestation,
                core.clone(),
                &overlay_store,
                now,
                &effective_sha256,
            )
            .await?;
            "apply"
        }
        Action::Verify => {
            transition::verify(&plan, core.clone(), &overlay_store, now).await?;
            "verify"
        }
        Action::Inspect
        | Action::Prepare
        | Action::InitializeFresh
        | Action::InitializeFreshAndServe
        | Action::Reauthorize => {
            unreachable!("handled above")
        }
    };
    Ok(serde_json::json!({"ok": true, "action": action, "plan_sha256": transition::digest(&plan.authoring(&authoring_seal))?}).into())
}

#[cfg(test)]
#[path = "tests/principal_transition.rs"]
mod tests;
