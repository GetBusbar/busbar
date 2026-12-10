// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::v1::contract::ObservationUsageView;
use busbar_contract::confined_path::{ConfinedPathError, ConfinedRoot};
use busbar_kernel::admission::{Judged, PluginAdmission, Refusal, Stated};

pub(crate) fn admission(app: &App) -> Result<&'static dyn PluginAdmission, String> {
    resolve_admission(&app.plugins_cfg, app.plugin_admission)
}

pub(super) fn resolve_admission(
    cfg: &busbar_kernel::config::PluginsCfg,
    installed: Option<&'static dyn PluginAdmission>,
) -> Result<&'static dyn PluginAdmission, String> {
    cfg.warn_invalid_floors();
    installed
        .ok_or_else(|| "no plugin trust policy is installed (the composition root's)".to_string())
}

/// An upload's admission refusal. An archive that does not unpack, or states no complete manifest,
/// is the declared `not_loadable`; an archive the trust policy refuses is the declared
/// `untrusted_upload`; a name or alias that collides with a different installed file is the
/// declared `name_collision`; any other refusal keeps its own reason.
fn upload_refused(refusal: Refusal) -> AdminError {
    match refusal {
        Refusal::Validation(m) => AdminError::Validation(m).declared(Cond::NotLoadable),
        Refusal::Untrusted(m) => AdminError::Conflict(m).declared(Cond::UntrustedUpload),
        Refusal::Collision(m) => AdminError::Conflict(m).declared(Cond::NameCollision),
        other => refused(other),
    }
}

/// A rollback target's admission refusal. A target the trust policy refuses even with the floor
/// lowered to its own version is the declared `not_loadable` conflict; any other refusal keeps its
/// own reason.
fn rollback_refused(refusal: Refusal) -> AdminError {
    match refusal {
        Refusal::Untrusted(m) => AdminError::Conflict(m).declared(Cond::NotLoadable),
        other => refused(other),
    }
}

pub(crate) fn refused(refusal: Refusal) -> AdminError {
    match refusal {
        Refusal::Validation(m) => AdminError::Validation(m),
        Refusal::Conflict(m) | Refusal::Untrusted(m) => AdminError::Conflict(m),
        Refusal::Collision(m) => AdminError::Conflict(m),
        Refusal::Unavailable {
            text,
            retry_after_s,
        } => AdminError::RetryLater {
            text,
            retry_after_s,
        },
    }
}

/// Record one `plugin.inspect` audit row for an operator inspection (DES-443 r3 §5): the actor, the plugin, the
/// image's sha256, the verdict, how it ended and why. An inspection that reports no load is `manifest` (shown from
/// its manifest alone) or `refused`.
fn audited_inspection(
    inspection: busbar_kernel::admission::Inspection,
    tarball: &[u8],
    actor: &str,
) -> Result<(Stated, Judged, busbar_contract::plugin_rows::Verification), Refusal> {
    let (answer, load) = inspection;
    let (outcome, sha256, opened, reason) = match (&answer, load) {
        (_, Some(load)) => (load.outcome, load.sha256, load.opened, load.reason),
        (Ok(_), None) => ("manifest", String::new(), false, None),
        (Err(refusal), None) => ("refused", String::new(), false, Some(refusal_text(refusal))),
    };
    let (plugin, verdict) = match &answer {
        Ok((stated, judged, _)) => (
            stated.name.clone(),
            match judged {
                Judged::Trusted { .. } => "trusted",
                Judged::Allowed => "allowed",
                Judged::Rejected { .. } => "rejected",
            },
        ),
        Err(_) => (String::new(), "unknown"),
    };
    let archive = busbar_contract::redacted::sha256_hex(tarball);
    let mut message = format!("verdict={verdict} opened={opened} archive_sha256={archive}");
    if !sha256.is_empty() {
        message.push_str(" sha256=");
        message.push_str(&sha256);
    }
    if let Some(reason) = reason {
        message.push_str(" reason=");
        message.push_str(&reason);
    }
    busbar_kernel::audit_ring::AUDIT.record_row(busbar_kernel::audit::auditlog::AuditRowInput {
        action: "plugin.inspect".into(),
        resource: format!("plugin:{plugin}"),
        outcome: outcome.into(),
        principal: actor.into(),
        kind: Some("plugin".into()),
        message,
        ..Default::default()
    });
    answer
}

fn refusal_text(refusal: &Refusal) -> String {
    match refusal {
        Refusal::Validation(text) | Refusal::Conflict(text) => text.clone(),
        Refusal::Untrusted(text) | Refusal::Collision(text) => text.clone(),
        Refusal::Unavailable { text, .. } => text.clone(),
    }
}

/// The `library` member of the effective config: each entry of the generation's connection library,
/// by name, projected without any credential reference (PV-12, D25).
pub(crate) fn library_entry_views(
    library: &busbar_kernel::config::library_view::LibraryView,
) -> Vec<crate::v1::contract::LibraryEntryView> {
    use crate::v1::contract::{
        InsecureTransportView, LibraryCredentialView, LibraryEntryView, LibraryReferencesView,
    };
    use busbar_kernel::config::library_view::Credential;
    library
        .entries
        .iter()
        .map(|(name, entry)| LibraryEntryView {
            name: name.clone(),
            protocol: entry.protocol.clone(),
            deployed: entry.deployed,
            credential: match &entry.credential {
                Credential::None => LibraryCredentialView::None,
                Credential::Inline => LibraryCredentialView::Inline,
                Credential::Instance(instance) => LibraryCredentialView::Instance {
                    instance: instance.to_string(),
                },
            },
            allow_private: entry.allow_private,
            insecure_transport: entry.insecure_transport.as_ref().map(|accepted| {
                InsecureTransportView {
                    accept: accepted.accept_words(),
                    reason: accepted.reason.to_string(),
                }
            }),
            host: entry.host.clone(),
            references: LibraryReferencesView {
                count: entry.references.len(),
                paths: entry.references.clone(),
            },
        })
        .collect()
}

fn plugin_io_failed(operation: &'static str, error: std::io::Error) -> AdminError {
    diag_error!(
        ADMIN_STORE_OPERATION_FAILED,
        operation,
        error = ?error.kind(),
        os_error = ?error.raw_os_error(),
        "admin plugin persistence failed; the filesystem mutation may already have taken effect"
    );
    AdminError::Internal
}

/// The plugins directory as a restart scans it once an upload lands: a directory of its own
/// inside the plugins directory holding a hard link to each archive installed there, except the
/// one the upload replaces, and the uploaded bytes under its file name. The scan of the plugins
/// directory reads only archive files, never this directory; it is removed when dropped.
struct InstalledAfter {
    dir: PathBuf,
}

impl InstalledAfter {
    fn stage(plugins_dir: &Path, file: &str, bytes: &[u8]) -> std::io::Result<Self> {
        let after = Self {
            dir: plugins_dir.join(format!(
                ".install-{:x}-{}",
                busbar_kernel::door::node(),
                busbar_kernel::door::op_id().counter()
            )),
        };
        busbar_kernel::durable::create_dir_all(&after.dir)?;
        for entry in std::fs::read_dir(plugins_dir)? {
            let path = entry?.path();
            let Some(name) = path.file_name() else {
                continue;
            };
            let archive = name.as_encoded_bytes();
            if name == std::ffi::OsStr::new(file)
                || !(archive.ends_with(b".tar.gz") || archive.ends_with(b".tgz"))
                || !path.is_file()
            {
                continue;
            }
            std::fs::hard_link(&path, after.dir.join(name))?;
        }
        std::fs::write(after.dir.join(file), bytes)?;
        Ok(after)
    }
}

impl Drop for InstalledAfter {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.dir) {
            tracing::warn!(
                dir = %self.dir.display(),
                error = %error,
                "the staged plugins directory of an upload was not removed"
            );
        }
    }
}

impl AdminService {
    pub(crate) fn new(app: Arc<App>) -> Self {
        Self {
            app,
            rate_history: None,
        }
    }

    /// `GET /info`. `not_ready` is the handle's readiness judged on this service's generation.
    pub(crate) async fn info(
        &self,
        not_ready: &[busbar_kernel::endpoints::NotReady],
    ) -> Result<InfoView, AdminError> {
        // The boot read, or a wait on it off the executor while it is still hashing (awaited
        // first, so nothing below is held across it).
        let executable_sha256 = match super::EXECUTABLE_SHA256.get() {
            Some(digest) => digest.clone(),
            None => tokio::task::spawn_blocking(super::executable_sha256)
                .await
                .ok()
                .flatten(),
        };
        let live = busbar_kernel::persistence::boot_identity::live();
        let started_at_ms = super::started_at_ms();
        let mut warnings = Vec::new();
        if busbar_kernel::appbuild::booted_with_ignore_overlay() {
            warnings.push(InfoWarning {
                code: "overlay_ignored",
                message: "booted with --config-only: the persisted config overlay was not \
                          merged; a later reload or apply re-merges it"
                    .to_owned(),
                since_ms: started_at_ms.unwrap_or(0),
            });
        }
        let registry = &self.app.plugin_registry;
        let mut fips_warned: Vec<_> = registry
            .loadable()
            .into_iter()
            .filter_map(|row| {
                let fips = registry.fips_status(&row.name)?;
                (!fips.status.is_compliant()).then_some((row, fips))
            })
            .collect();
        fips_warned.sort_by(|a, b| {
            a.0.file
                .cmp(&b.0.file)
                .then_with(|| a.0.name.cmp(&b.0.name))
        });
        for (row, fips) in fips_warned {
            let reason = fips
                .reason
                .as_deref()
                .unwrap_or("not verified as FIPS-compliant");
            warnings.push(InfoWarning {
                code: "non_fips_plugin_loaded",
                message: format!(
                    "Engine is running in FIPS mode; plugin '{}' ({}) is {}: {reason}",
                    row.name,
                    row.version,
                    fips.status.as_str()
                ),
                since_ms: started_at_ms.unwrap_or(0),
            });
        }
        for row in registry.linked() {
            let Some(fips) = built_in_fips_view(&row.name, self.app.plugin_admission) else {
                continue;
            };
            if !fips.compliant {
                let reason = fips
                    .notice
                    .as_deref()
                    .unwrap_or("not verified as FIPS-compliant");
                warnings.push(InfoWarning {
                    code: "non_fips_plugin_loaded",
                    message: format!(
                        "Engine is running in FIPS mode; plugin '{}' ({}) is {}: {reason}",
                        row.name, row.version, fips.status
                    ),
                    since_ms: started_at_ms.unwrap_or(0),
                });
            }
        }
        let deployment_id = live.map(|l| l.deployment_id().to_string());
        let node_id = live.map(|l| l.node_id());
        let incarnation =
            busbar_kernel::snapshot::process_generation().map(|(nonce, _)| nonce.to_string());
        let engine_identity = match (self.app.governance.as_deref(), incarnation.as_deref()) {
            (Some(gov), Some(incarnation)) => {
                let observed_at_ms = busbar_kernel::store::now_ms();
                let statement = crate::v1::contract::engine_identity_statement(
                    deployment_id.as_deref(),
                    node_id.as_deref(),
                    incarnation,
                    observed_at_ms,
                );
                gov.sign_engine_identity(statement.as_bytes())
                    .map(
                        |(public_key, signature)| crate::v1::contract::EngineIdentityProof {
                            identity: hex::encode(busbar_contract::digest::sha256(&public_key)),
                            public_key: hex::encode(public_key),
                            observed_at_ms,
                            signature: hex::encode(signature),
                        },
                    )
            }
            _ => None,
        };
        let registry = &self.app.plugin_registry;
        let mut plugins_loaded: Vec<LoadedPlugin> = registry
            .loadable()
            .into_iter()
            .map(|row| LoadedPlugin {
                archive_sha256: registry.archive_sha256(&row.name),
                file: row.file,
                name: row.name,
                kind: row.kind,
                version: row.version,
            })
            .collect();
        plugins_loaded.sort_by(|a, b| a.file.cmp(&b.file));
        Ok(InfoView {
            version: busbar_contract::release::RELEASE,
            api_revision: crate::v1::contract::ADMIN_API_REVISION,
            build: BuildInfo {
                auth_modules: auth_modules_compiled_in(),
                hook_plugins: self
                    .app
                    .plugin_registry
                    .linked()
                    .into_iter()
                    .filter(|row| row.kind == "hook")
                    .map(|row| row.name)
                    .collect(),
                weighted_floor: true,
                executable_sha256,
                arch: std::env::consts::ARCH,
                plugins_loaded,
            },
            deployment_id,
            node_id,
            incarnation,
            started_at_ms,
            config_generation: self
                .app
                .config_generation
                .load(std::sync::atomic::Ordering::Acquire),
            config_digest: busbar_kernel::config::readback::config_digest(&self.app),
            warnings,
            readiness: InfoReadiness {
                ready: not_ready.is_empty(),
                reasons: not_ready
                    .iter()
                    .map(|reason| InfoReadinessReason {
                        code: reason.diagnostic.banner().to_string(),
                        since_ms: reason.since_ms,
                    })
                    .collect(),
            },
            crypto: InfoCrypto {
                validated_mode: busbar_contract::crypto::VALIDATED_MODE,
                validation: busbar_contract::crypto::VALIDATION,
            },
            engine_identity,
        })
    }

    /// `name`'s members as the breaker serving records into holds each one's cell of `name`
    /// (`served`, read at `now`; D228 LANE-HEALTH-FROM-SERVING); a lane no seat walks keeps the
    /// lane store's reading. Traffic counts and trips are the served breaker's and free slots the
    /// served path's (`app.breaker_readout`) where a seat walks the lane, and so is latency (its head
    /// times) once one of its routes has answered.
    fn routing_detail(
        &self,
        name: &str,
        members: &[(usize, u32)],
        served: &busbar_kernel::served_lanes::ServedLanes<'_>,
        now: u64,
    ) -> MemberSetDetailView {
        let view = self.app.engine_tables_view();
        let members = members
            .iter()
            .map(|&(idx, weight)| {
                let snap = self.app.store.snapshot(idx, now);
                let lane = view.lane_view(idx);
                let cell = lane
                    .as_ref()
                    .and_then(|l| served.cell(name, l.member, l.route));
                let (usable, cooldown_remaining_seconds, dead) = match cell {
                    Some(cell) => (cell.usable, cell.cooldown_remaining_s, cell.dead()),
                    None => (
                        self.app.store.ready_in(name, idx, now),
                        self.app.store.cooldown_remaining_in(name, idx, now),
                        snap.dead,
                    ),
                };
                // The served path counts and trips into the walk's breaker and takes the sealed
                // catalog's slots, not the lane store's: read through the handle the root
                // registered with the seats (D5008), by the lane's member, as `/stats` does.
                let reading = lane.as_ref().and_then(|l| {
                    self.app
                        .breaker_readout
                        .as_ref()
                        .and_then(|readout| readout.lane(l.member))
                });
                let (ok, err, trip_count, last_trip_at) = match reading {
                    Some(reading) => (reading.ok, reading.err, reading.trips, reading.last_trip_at),
                    None => (
                        snap.ok,
                        snap.err,
                        snap.trips,
                        (snap.last_trip_at > 0).then_some(snap.last_trip_at),
                    ),
                };
                let (available_concurrency, inflight) = match reading
                    .and_then(|reading| reading.free_slots)
                {
                    Some(free) => (
                        free,
                        i64::try_from(snap.max_concurrent.saturating_sub(free)).unwrap_or(i64::MAX),
                    ),
                    None => (self.app.store.available_permits(idx), snap.inflight),
                };
                MemberStatusView {
                    member: lane
                        .as_ref()
                        .map(|l| l.member.to_string())
                        .unwrap_or_default(),
                    provider: lane
                        .as_ref()
                        .map(|l| l.route.to_string())
                        .unwrap_or_default(),
                    weight,

                    usable,
                    cooldown_remaining_seconds,
                    available_concurrency,
                    inflight,
                    // The served path's head times where a seat walks the lane and one has
                    // answered; the lane store's reading otherwise.
                    latency_ms: reading
                        .and_then(|reading| reading.latency_ms)
                        .or_else(|| self.app.store.lane_latency_ms(idx)),
                    ok,
                    err,
                    dead,
                    trip_count,
                    last_trip_at,
                }
            })
            .collect();
        MemberSetDetailView {
            name: name.to_string(),
            members,
        }
    }

    pub(crate) async fn list_routing_detailed(
        &self,
    ) -> Result<Page<MemberSetDetailView>, AdminError> {
        let view = self.app.engine_tables_view();
        let now = busbar_kernel::store::now();
        // The breaker serving records into, folded once per listing by member-set cell.
        let served = busbar_kernel::served_lanes::ServedLanes::by_cell(&self.app, now);
        let mut details: Vec<MemberSetDetailView> = view
            .member_sets()
            .iter()
            .map(|(name, _)| {
                self.routing_detail(name, &view.member_set_members(name), &served, now)
            })
            .collect();
        details.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Page::single(details))
    }

    pub(crate) async fn list_providers(&self) -> Result<Page<ProviderView>, AdminError> {
        let view = self.app.engine_tables_view();
        let mut counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for i in 0..view.lane_count() {
            if let Some(l) = view.lane_view(i) {
                *counts.entry(l.route.to_string()).or_insert(0) += 1;
            }
        }
        let providers = counts
            .into_iter()
            .map(|(provider, lane_count)| ProviderView {
                upstream: provider.to_string(),
                member_count: lane_count,
            })
            .collect();
        Ok(Page::single(providers))
    }

    pub(crate) async fn list_hooks(&self) -> Result<Page<HookView>, AdminError> {
        let mut hooks: Vec<HookView> = self
            .app
            .hook_registry
            .iter()
            .map(|(name, cfg)| self.hook_view(name, cfg))
            .collect();
        hooks.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Page::single(hooks))
    }

    pub(crate) async fn get_hook(&self, name: &str) -> Result<HookView, AdminError> {
        self.app
            .hook_registry
            .get(name)
            .map(|cfg| self.hook_view(name, cfg))
            .ok_or_else(|| AdminError::not_found(format!("hook `{name}`")))
    }

    pub(crate) fn list_named_defs(
        &self,
        section: NamedMapSection,
        pending: &std::collections::BTreeMap<
            String,
            busbar_kernel::config::overlay::UnparseableNamedDef,
        >,
    ) -> Result<Page<NamedDefView>, AdminError> {
        let mut defs: Vec<NamedDefView> = match section {
            NamedMapSection::IdentityProviders => self
                .app
                .identity_providers
                .iter()
                .map(|(name, cfg)| identity_provider_view(name, cfg))
                .collect(),
            NamedMapSection::Export => self
                .app
                .export_defs
                .iter()
                .map(|(name, cfg)| export_def_view(name, cfg))
                .collect(),

            NamedMapSection::Plane(_) => plane_named_def_list(section, &self.app),
        };

        for (name, entry) in pending {
            if !defs.iter().any(|d| &d.name == name) {
                defs.push(unparseable_def_view(name, entry));
            }
        }
        defs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Page::single(defs))
    }

    pub(crate) fn get_named_def(
        &self,
        section: NamedMapSection,
        name: &str,
        pending: &std::collections::BTreeMap<
            String,
            busbar_kernel::config::overlay::UnparseableNamedDef,
        >,
    ) -> Result<NamedDefView, AdminError> {
        let view = match section {
            NamedMapSection::IdentityProviders => self
                .app
                .identity_providers
                .get(name)
                .map(|cfg| identity_provider_view(name, cfg)),
            NamedMapSection::Export => self
                .app
                .export_defs
                .get(name)
                .map(|cfg| export_def_view(name, cfg)),

            NamedMapSection::Plane(_) => plane_named_def_get(section, &self.app, name),
        };
        if let Some(view) = view {
            return Ok(view);
        }

        pending
            .get(name)
            .map(|entry| unparseable_def_view(name, entry))
            .ok_or_else(|| AdminError::not_found(format!("{} `{name}`", section.singular())))
    }

    /// Every group, name-sorted; the handler cuts the keyset page.
    pub(crate) async fn list_groups(&self) -> Result<Page<GroupView>, AdminError> {
        let mut items: Vec<GroupView> = self
            .app
            .groups_registry
            .iter()
            .map(|(name, cfg)| GroupView::from_cfg(name, cfg))
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Page::single(items))
    }

    pub(crate) async fn get_group(&self, name: &str) -> Result<GroupView, AdminError> {
        self.app
            .groups_registry
            .get(name)
            .map(|cfg| GroupView::from_cfg(name, cfg))
            .ok_or_else(|| AdminError::not_found(format!("group `{name}`")))
    }

    pub(crate) async fn get_group_usage(
        &self,
        name: &str,
    ) -> Result<crate::v1::contract::GroupUsageView, AdminError> {
        use crate::v1::contract::{GroupBucketUsageView, GroupUsageView};
        let Some(rt) = self.app.cost.group_named(name) else {
            return Err(AdminError::not_found(format!("group `{name}`")));
        };
        let now = busbar_kernel::store::now();

        let reads = match self.app.governance.clone() {
            Some(gov) => {
                let cost = self.app.cost.clone();
                let wanted: Vec<(String, String)> = rt
                    .buckets
                    .iter()
                    .map(|b| (b.bucket_id.to_string(), b.window.to_string()))
                    .collect();
                let mut reads = Vec::with_capacity(wanted.len());
                for (id, window) in &wanted {
                    reads.push(
                        gov.derived_bucket_usage_priced_async(&cost, id, window, true, now)
                            .await,
                    );
                }
                reads
            }
            None => Vec::new(),
        };
        let mut reads = reads.into_iter();
        let mut buckets = Vec::with_capacity(rt.buckets.len());
        for b in &rt.buckets {
            let usage = match reads.next() {
                Some(read) => read
                    .map_err(|e| {
                        busbar_kernel::diagnostics::diag_error!(
                            busbar_kernel::diagnostics::GROUP_USAGE_READ_FAILED,
                            group = name, bucket = %b.bucket_id, err = %e,
                            "group usage read failed"
                        );
                        AdminError::Internal
                    })?
                    .map_err(|e| usage_refusal("group_usage", &e))?,
                None => Default::default(),
            };
            buckets.push(GroupBucketUsageView {
                window: b.window,
                member_set: b.scope.as_ref().map(|s| s.value.clone()),
                requests: usage.requests,
                units: crate::v1::contract::UnitCountView::list(&usage.units),
                spend_cents: usage.spend_cents,
                requests_cap: b.requests_cap,
                unit_caps: b
                    .unit_caps
                    .iter()
                    .map(|&(unit, cap)| crate::v1::contract::UnitCapView {
                        unit: unit.to_owned(),
                        cap,
                    })
                    .collect(),
                budget_cap: b.budget_cap,

                budget_remaining_cents: b
                    .budget_cap
                    .map(|cap| busbar_kernel::cost::budget_remaining(cap, usage.spend_cents)),
            });
        }
        Ok(GroupUsageView {
            group: name.to_string(),
            enabled: rt.enabled,
            buckets,
            as_of: now,
        })
    }

    /// The catalog read (DES-359 r3 L9): on this pinned generation, under the shared scan gate
    /// (which install and remove also take), off the reactor, and never under the effect lock.
    pub(crate) async fn list_plugins_current_async(
        &self,
        ptype: &str,
    ) -> Result<Page<PluginView>, AdminError> {
        plugin_query(ptype)?;
        let gate = match tokio::time::timeout(CATALOG_SCAN_GATE_WAIT, CATALOG_SCAN_GATE.lock())
            .await
        {
            Ok(guard) => guard,
            Err(_elapsed) => {
                diag_warn!(
                    PLUGIN_CATALOG_SCAN_GATE_TIMEOUT,
                    operation = "plugins.list",
                    wait = ?CATALOG_SCAN_GATE_WAIT,
                    "plugin catalog scan could not acquire the shared scan gate within its bound"
                );
                return Err(AdminError::Unavailable(
                    "the plugin directory scan is taking too long; try again shortly".into(),
                ));
            }
        };
        let service = Self::new(self.app.clone());
        let ptype = ptype.to_string();
        match tokio::task::spawn_blocking(move || {
            // Dropping the waiting future cannot release the gate while its
            // native filesystem worker is still scanning.
            let _gate = gate;
            service.list_plugins_current(&ptype)
        })
        .await
        {
            Ok(result) => result,
            Err(join_err) => {
                diag_error!(
                    ADMIN_STORE_TASK_JOIN_FAILED,
                    operation = "plugins.list",
                    error = %join_err,
                    "admin plugin catalog worker failed"
                );
                Err(AdminError::Internal)
            }
        }
    }

    /// Called under the shared scan gate: inventory and archive hashes are one directory state,
    /// proven by the fingerprint read before and after the scan.
    pub(crate) fn list_plugins_current(&self, ptype: &str) -> Result<Page<PluginView>, AdminError> {
        plugin_query(ptype)?;
        let catalog = self.store_plugin_catalog()?;
        self.list_plugins_from_catalog(ptype, catalog)
    }

    fn list_plugins_from_catalog(
        &self,
        ptype: &str,
        catalog: Vec<PluginView>,
    ) -> Result<Page<PluginView>, AdminError> {
        let mut plugins: Vec<PluginView> = Vec::new();
        match plugin_query(ptype)? {
            PluginQuery::Auth => {
                let chain = self.app.auth.chain_names();
                for name in auth_modules_compiled_in() {
                    // The operator row is found through the admitted words; it is an installed
                    // plugin row (linked or dropped), never a compiled-in built-in (§3.9).
                    let operator = !busbar_kernel::config::operator_provider().is_empty()
                        && busbar_kernel::config::names_operator(name);
                    let active = if name == busbar_kernel::config::KEYS_MODULE {
                        self.app.auth.keys_in_chain
                    } else if operator {
                        let op = &self.app.admin_modules.operator;
                        self.app.admin_chain.iter().any(|m| op.is(m))
                    } else {
                        chain.iter().any(|c| c == name)
                    };
                    plugins.push(PluginView::basic(
                        name.to_string(),
                        "auth",
                        if operator { "installed" } else { "compiled-in" },
                        Some(active),
                        None,
                    ));
                }

                let compiled = auth_modules_compiled_in();
                for name in &chain {
                    if !compiled.contains(&name.as_str()) {
                        plugins.push(PluginView::basic(
                            name.to_string(),
                            "auth",
                            "plugin",
                            Some(true),
                            None,
                        ));
                    }
                }

                let mut dynamic_auth: Vec<PluginView> =
                    catalog.into_iter().filter(|p| p.r#type == "auth").collect();
                plugins.append(&mut dynamic_auth);
            }
            PluginQuery::Hooks => {
                // 1.6.0: hooks are native images and nothing links one in, so no hook is listed
                // `compiled-in`. `weighted` is a reserved on_error/on_empty terminal and the
                // default member ordering strategy, not a hook plugin; it has no catalog row.
                let mut externals: Vec<PluginView> = self
                    .app
                    .hook_registry
                    .iter()
                    .map(|(name, cfg)| {
                        let target = Some(cfg.plugin.clone());
                        PluginView::basic(name.clone(), "hooks", "external", Some(true), target)
                    })
                    .collect();
                externals.sort_by(|a, b| a.name.cmp(&b.name));
                plugins.append(&mut externals);
                plugins.extend(catalog_rows_of_kind(catalog, "hook"));
            }

            PluginQuery::Store => {
                plugins.extend(catalog_rows_of_kind(catalog, "store"));
            }

            PluginQuery::Secret => {
                plugins.extend(
                    self.app
                        .plugin_registry
                        .linked()
                        .into_iter()
                        .filter(|row| row.kind == "secret")
                        .map(|row| linked_plugin_view(row, "secret")),
                );
                plugins.extend(catalog_rows_of_kind(catalog, "secret"));
            }
            PluginQuery::Catalog(kind) => {
                plugins.extend(
                    self.app
                        .plugin_registry
                        .linked()
                        .into_iter()
                        .filter(|row| row.kind == kind)
                        .map(|row| linked_plugin_view(row, kind)),
                );
                plugins.extend(catalog_rows_of_kind(catalog, kind));
            }
        }
        for view in &mut plugins {
            if let Some(row) = self.app.plugin_registry.resolve(&view.name) {
                let verdict = match row.trust {
                    busbar_contract::plugin_rows::Trust::Trusted { .. } => "trusted",
                    busbar_contract::plugin_rows::Trust::Allowed { .. } => "unverified",
                };
                view.trust = Some(crate::v1::contract::PluginTrustView::from_verification(
                    self.app.plugin_registry.signature_present(&row.name),
                    verdict,
                    &self
                        .app
                        .plugin_registry
                        .verification(&row.name)
                        .unwrap_or_default(),
                ));
            }
            if view.fips.is_none() {
                view.fips = self
                    .app
                    .plugin_registry
                    .fips_status(&view.name)
                    .or_else(|| {
                        (view.loader == "external")
                            .then(|| {
                                view.target
                                    .as_deref()
                                    .and_then(|target| self.app.plugin_registry.fips_status(target))
                            })
                            .flatten()
                    })
                    .as_ref()
                    .map(plugin_fips_view)
                    .or_else(|| built_in_fips_view(&view.name, self.app.plugin_admission));
            }
            if view.configuration.is_none() {
                let row = self.app.plugin_registry.resolve(&view.name);
                let declaration = admission(&self.app).ok().and_then(|admission| {
                    admission.loaded_configuration(self.app.plugin_registry.as_ref(), &view.name)
                });
                view.configuration = Some(crate::v1::plugin_configuration::configuration(
                    row.as_ref().map_or(view.r#type, |row| row.kind.as_str()),
                    declaration.as_ref(),
                    row.as_ref()
                        .map_or(busbar_contract::plugin_rows::Provenance::Directory, |row| {
                            row.provenance
                        })
                        .configuration_source(),
                    row.is_some() && self.app.plugin_admission.is_some(),
                ));
            }
        }
        Ok(Page::single(plugins))
    }

    pub(super) fn store_plugin_catalog(&self) -> Result<Vec<PluginView>, AdminError> {
        let mut out = linked_store_rows();
        let Ok(admission) = admission(&self.app) else {
            return Ok(out);
        };
        if admission.policy_resolves(&self.app.plugins_cfg).is_err() {
            return Ok(out);
        }

        let now = busbar_kernel::store::now();

        // A cached entry is proven at the clock reading that keyed it (`inserted_at`), so an
        // unchanged directory fingerprints the same way on every read of that entry (see
        // `archive_stat_key`); a miss scans and keys its entry at this read's `now`.
        let proving = {
            let mut cache = catalog_cache().lock().unwrap();
            prune_catalog_cache(&mut cache, now);
            cache
                .get(&self.app.plugins_dir)
                .map(|entry| entry.inserted_at)
        };
        let fingerprint_at = |reference: u64| {
            plugins_dir_fingerprint_at(
                &self.app.plugins_dir,
                &|file| admission.is_tarball(file),
                admission.max_tarball_bytes(),
                reference,
            )
        };
        let key_of = |fingerprint: u64| {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            fingerprint.hash(&mut hasher);
            (admission as *const dyn PluginAdmission as *const ()).hash(&mut hasher);
            format!("{:?}", self.app.plugins_cfg).hash(&mut hasher);
            hasher.finish()
        };

        static FINGERPRINT_WARNED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        let before = match fingerprint_at(proving.unwrap_or(now)) {
            Ok(fp) => {
                FINGERPRINT_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
                Some(fp)
            }
            Err(e) => {
                if !FINGERPRINT_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    diag_warn!(
                        PLUGINS_DIR_FINGERPRINT_FAILED,
                        dir = %self.app.plugins_dir.display(),
                        error = %e,
                        "cannot fingerprint plugins dir; bypassing the catalog cache for this read"
                    );
                } else {
                    diag_debug!(
                        PLUGINS_DIR_FINGERPRINT_FAILED,
                        dir = %self.app.plugins_dir.display(),
                        error = %e,
                        "cannot fingerprint plugins dir; still bypassing the catalog cache for this \
                         read (dir not yet readable)"
                    );
                }
                None
            }
        };

        if let (Some(before), Some(at)) = (before, proving) {
            let key = key_of(before);
            if let Some(entry) = catalog_cache().lock().unwrap().get(&self.app.plugins_dir) {
                if entry.inserted_at == at && entry.key == key {
                    out.extend(entry.rows.iter().cloned());
                    fill_registry_fips(&mut out, self.app.plugin_registry.as_ref());
                    return Ok(out);
                }
            }
        }
        // A miss whose proof was judged at an older reading reads the directory again at `now`,
        // the reading its scan is proven and keyed at.
        let before = match (before, proving) {
            (Some(_), Some(at)) if at != now => fingerprint_at(now).ok(),
            (before, _) => before,
        };

        if let Some(before) = before {
            let key = key_of(before);
            let (rows, settled) = consistent_scan(
                before,
                || fingerprint_at(now),
                || {
                    Self::scan_store_plugin_rows(
                        &self.app.plugins_dir,
                        admission,
                        &self.app.plugins_cfg,
                    )
                },
            )?;
            let rows = rows?;
            if settled == Some(before) {
                let mut cache = catalog_cache().lock().unwrap();
                let misses = cache
                    .get(&self.app.plugins_dir)
                    .map(|e| e.misses)
                    .unwrap_or(0)
                    + 1;
                cache.insert(
                    self.app.plugins_dir.clone(),
                    CatalogCacheEntry {
                        key,
                        rows: rows.clone(),
                        misses,
                        inserted_at: now,
                    },
                );
            }

            out.extend(rows);
            fill_registry_fips(&mut out, self.app.plugin_registry.as_ref());
            Ok(out)
        } else {
            out.extend(Self::scan_store_plugin_rows(
                &self.app.plugins_dir,
                admission,
                &self.app.plugins_cfg,
            )?);
            fill_registry_fips(&mut out, self.app.plugin_registry.as_ref());
            Ok(out)
        }
    }

    fn scan_store_plugin_rows(
        dir: &Path,
        admission: &dyn PluginAdmission,
        cfg: &busbar_kernel::config::PluginsCfg,
    ) -> Result<Vec<PluginView>, AdminError> {
        let mut rows = Vec::new();
        let inventory = admission.inventory(dir, cfg).map_err(|error| {
            tracing::warn!(dir = %dir.display(), %error, "could not read installed plugin inventory");
            AdminError::Internal
        })?;
        for row in inventory {
            let bytes = read_archive_bounded(dir, &row.file, admission.max_tarball_bytes()).ok();
            let archive_sha256 = bytes
                .as_ref()
                .map(|bytes| busbar_contract::redacted::sha256_hex(bytes));
            let mut view = plugin_inventory_view(row);
            if let Some(fips) = bytes
                .as_deref()
                .and_then(|bytes| admission.fips_classification(bytes, cfg))
            {
                view.fips = Some(plugin_fips_view(&fips));
            }
            view.configuration = Some(
                match bytes.as_ref().and_then(|bytes| {
                    admission
                        .inspect_installed_with_verification(bytes, cfg)
                        .ok()
                }) {
                    Some((manifest, judged, verification))
                        if manifest.name == view.name
                            && manifest.kind == view.r#type
                            && Some(&manifest.version) == view.version.as_ref() =>
                    {
                        view.trust = Some(image_trust(&manifest, &judged, &verification));
                        crate::v1::plugin_configuration::configuration(
                            &manifest.kind,
                            manifest.configuration.as_ref(),
                            "installed_archive",
                            view.valid == Some(true) && !matches!(judged, Judged::Rejected { .. }),
                        )
                    }
                    _ => crate::v1::plugin_configuration::configuration(
                        view.r#type,
                        None,
                        "unavailable",
                        false,
                    ),
                },
            );
            if view.has_schema {
                if let Some(digest) = archive_sha256.as_deref() {
                    let file = archive_path_segment(
                        view.file.as_deref().expect("inventory row has a file"),
                    );
                    view.schema_url = Some(format!("{}/plugins/{file}/schema?source=installed_archive&expected_archive_sha256={digest}", crate::v1::contract::ADMIN_PREFIX));
                } else {
                    view.schema_url = None;
                    view.has_schema = false;
                    view.schema_error = Some("installed archive schema is unavailable: archive could not be read within the admission cap".into());
                }
            }
            view.archive_sha256 = archive_sha256;
            rows.push(view);
        }
        Ok(rows)
    }

    /// `POST /api/v1/admin/plugins` — INSTALL a plugin: the caller uploads a SIGNED plugin tarball
    /// (`{cdylib + manifest.json}` as one `.tar.gz`); the engine RE-VERIFIES it server-side against
    /// the running `plugins.*` posture (the client is NEVER trusted — the upload may originate
    /// remotely) and atomically writes the tarball into `plugins.dir`. Full scope, audited. The
    /// change takes effect on the next plugin (re)load (restart / config apply), not as a hot swap.
    ///
    /// Verification order (fail-closed, MANIFEST-ONLY — the uploaded code is NEVER `dlopen`ed by
    /// this endpoint, so pushing a plugin over the API cannot execute it and cannot bypass the
    /// trust scheme; loading only ever happens through the boot pipeline's same three phases):
    /// 1. Filename sanity — a bare `.tar.gz` filename (no path traversal). Storage only; identity
    ///    comes from the signed manifest.
    /// 2. STRUCTURAL — the tarball unpacks in memory; the manifest parses, is complete and
    ///    well-formed, the sha256 binds the library bytes, the abi_version is supported. `400`.
    /// 3. TRUST — signature vs the embedded first-party key / allowlisted publishers, opt-in flags,
    ///    anti-downgrade floors. An untrusted upload is a `409 conflict` (nothing is written).
    /// 4. CONFLICT — the manifest's name/alias must not collide with a DIFFERENT already-installed
    ///    loadable plugin. `409` naming both.
    /// 5. Atomic publish — write to a temp name in the same directory, then rename into place.
    pub(crate) fn install_store_plugin(
        &self,
        file: &str,
        tarball: &[u8],
    ) -> Result<crate::v1::contract::PluginInstallView, AdminError> {
        let file = validate_plugin_filename(&self.app, file)?;

        let admission = admission(&self.app).map_err(AdminError::Validation)?;
        let admitted = admission
            .admit_upload(&self.app.plugins_dir, &file, tarball, &self.app.plugins_cfg)
            .map_err(upload_refused)?;
        let manifest = &admitted.stated;
        let (verdict, publisher) = match &admitted.judged {
            Judged::Trusted { publisher } => ("trusted", Some(publisher.clone())),
            Judged::Allowed => ("unverified", Some(manifest.publisher.clone())),
            Judged::Rejected { reason } => {
                let reason = format!("plugin rejected by the trust policy: {reason}");
                return Err(upload_refused(Refusal::Untrusted(reason)));
            }
        };
        let trust = crate::v1::contract::PluginTrustView::from_verification(
            manifest.signature_present,
            verdict,
            &admitted.verification,
        );
        let view = |note| crate::v1::contract::PluginInstallView {
            file: file.clone(),
            name: manifest.name.clone(),
            interface_version: manifest.abi_version,
            trust,
            version: Some(manifest.version.clone()),
            publisher,
            note,
        };
        if admitted.already_served {
            return Ok(view(
                "this build links the plugin at this version and the linked build \
                 serves it: nothing was written",
            ));
        }
        self.validate_bootstrap_candidate("install", &file, manifest, tarball, admission)?;

        let dir = &self.app.plugins_dir;
        busbar_kernel::durable::create_dir_all(dir)
            .map_err(|e| plugin_io_failed("plugins.install.create_dir", e))?;
        let final_path = confined_plugin_path(dir, &file)?;
        busbar_kernel::durable::write(&final_path, tarball)
            .map_err(|e| plugin_io_failed("plugins.install.publish", e))?;

        Ok(view(
            "installed durably in the plugins directory; the change takes effect on the next \
             plugin (re)load (restart or config apply), not as a hot swap",
        ))
    }

    /// `POST /api/v1/admin/plugins/inspect` — a STATELESS, `read-only`-scope PREVIEW of a
    /// candidate plugin tarball: verify its signature, parse its manifest, and return the SAME
    /// response shape `GET /plugins/{name}/schema` already carries
    /// (`schema`/`schema_error`/`trust`/`source`, plus
    /// `kind`/`restart_required_default` — see [`Self::install_store_plugin`]'s sibling handler for
    /// the shape those two carry), PLUS `name`/`version` so a caller can identify the candidate
    /// before ever committing to `POST /plugins`. Touches NOTHING: no write to `plugins.dir`, no
    /// conflict check against the installed set — an inspect has no interaction with what is
    /// currently loaded (unlike [`Self::install_store_plugin`], steps 4/5 of that pipeline do not
    /// exist here at all). An untrusted/unverified/rejected candidate is reported, not refused — the
    /// whole point is letting an operator see what a not-yet-trusted plugin WOULD need without ever
    /// executing it ("untrusted-render hardening").
    ///
    /// HARDENING (this body is an attacker-controlled,
    /// base64-encoded, COMPRESSED ARCHIVE, reachable by the WEAKEST admin credential in the system,
    /// and the archive must be decompressed and its manifest parsed BEFORE the signature can even be
    /// checked, so the trust check happens strictly after the dangerous part):
    ///   1. a hard cap on the DECODED tarball size, the admission's `max_tarball_bytes`
    ///      — the same ceiling `POST /plugins` (install) and the on-disk catalog scan both already
    ///      enforce, checked here BEFORE anything else, the unpack included;
    ///   2. the admission's unpack itself feeds each archive member through a
    ///      cap enforced DURING decompression (`read_entry_bounded`'s `.take(cap + 1)`) — a
    ///      decompression bomb fails fast, never after allocating the bomb — and rejects any
    ///      non-regular-file or path-traversal entry name outright, and errors immediately on a
    ///      second manifest/library member (an entry-count flood cannot accumulate past two real
    ///      entries before the archive is refused);
    ///   3. the embedded `settings_schema` string — the ONE place an attacker-controlled JSON
    ///      document can nest arbitrarily deep on a tiny byte count (every OTHER `Manifest` field is
    ///      a flat scalar, so `unpack`'s own `MAX_MANIFEST_BYTES` size cap is sufficient for the
    ///      manifest itself) — is depth- AND size-bounded via [`schema_json_within_bounds`] BEFORE
    ///      it is ever handed to `serde_json::from_str`, a distinct attack from a pathological
    ///      tarball;
    ///   4. its own dedicated rate bucket (`ratelimit::MutationClass::PluginInspect`), not the
    ///      shared 60/min CRUD bucket and not the unmetered-read bucket — wired in `auth::mod.rs`/
    ///      `ratelimit::classify_mutation` via `contract::PATH_PLUGINS_INSPECT`, exactly like
    ///      `/config/validate`'s existing carve-out.
    pub(crate) fn inspect_plugin(
        &self,
        tarball: &[u8],
        actor: &str,
    ) -> Result<serde_json::Value, AdminError> {
        let admission = admission(&self.app).map_err(AdminError::Validation)?;
        let cap = admission.max_tarball_bytes();
        check_inspect_tarball_size(tarball.len(), cap)?;

        let (manifest, judged, verification) = audited_inspection(
            admission.inspect_audited(tarball, &self.app.plugins_cfg, false, actor),
            tarball,
            actor,
        )
        .map_err(refused)?;
        let trust = image_trust(&manifest, &judged, &verification);
        let mut view =
            inspect_plugin_view(manifest, judged, |kind| admission.restart_default(kind));
        view["trust"] = serde_json::to_value(trust).expect("trust evidence serializes");
        Ok(view)
    }

    /// Static inspection of the exact installed artifact named by a catalog URL. Caller holds
    /// the shared scan gate throughout; the digest compared is of the bytes actually read, so a
    /// swap or removal under the read answers 409 when the URL names its archive.
    pub(crate) fn installed_plugin_schema(
        &self,
        file: &str,
        expected: Option<&str>,
        actor: &str,
    ) -> Result<serde_json::Value, AdminError> {
        let file = validate_plugin_filename(&self.app, file)?;
        let admission = admission(&self.app).map_err(AdminError::Validation)?;
        let bytes = read_guarded_archive(
            &self.app.plugins_dir,
            &file,
            expected,
            admission.max_tarball_bytes(),
        )?;
        check_archive_preimage(expected, &bytes)?;
        let digest = busbar_contract::redacted::sha256_hex(&bytes);
        let (manifest, judged, verification) = audited_inspection(
            admission.inspect_audited(&bytes, &self.app.plugins_cfg, true, actor),
            &bytes,
            actor,
        )
        .map_err(refused)?;
        let configuration = crate::v1::plugin_configuration::configuration(
            &manifest.kind,
            manifest.configuration.as_ref(),
            "installed_archive",
            !matches!(&judged, Judged::Rejected { .. }),
        );
        let trust = image_trust(&manifest, &judged, &verification);
        let mut view =
            inspect_plugin_view(manifest, judged, |kind| admission.restart_default(kind));
        view["trust"] = serde_json::to_value(trust).expect("trust evidence serializes");
        view["configuration"] =
            serde_json::to_value(configuration).expect("configuration metadata serializes");
        view["source"] = serde_json::json!("installed_archive");
        view["file"] = serde_json::json!(file);
        view["archive_sha256"] = serde_json::json!(digest);
        view["schema_state"] = serde_json::json!(if !view["schema_error"].is_null() {
            "invalid"
        } else if view["schema"].is_null() {
            "absent"
        } else {
            "present"
        });
        Ok(view)
    }

    pub(crate) fn remove_store_plugin_if_archive(
        &self,
        file: &str,
        expected: Option<&str>,
    ) -> Result<crate::v1::contract::PluginRemoveView, AdminError> {
        let file = validate_plugin_filename(&self.app, file)?;
        if expected.is_some() {
            let bytes = read_guarded_archive(
                &self.app.plugins_dir,
                &file,
                expected,
                admission(&self.app)
                    .map_err(AdminError::Validation)?
                    .max_tarball_bytes(),
            )?;
            check_archive_preimage(expected, &bytes)?;
        }
        // Confined: never a link, so `is_file` below and the unlink act on the plugins dir entry.
        let lib_path = confined_plugin_path(&self.app.plugins_dir, &file)?;
        if expected.is_none() && !lib_path.is_file() {
            return Err(AdminError::not_found(format!("plugin `{file}`")));
        }
        busbar_kernel::durable::remove(&lib_path)
            .map_err(|e| plugin_io_failed("plugins.remove", e))?;
        Ok(crate::v1::contract::PluginRemoveView {
            file,
            removed: true,
        })
    }

    pub(crate) fn reload_store_plugins(
        &self,
    ) -> Result<crate::v1::contract::PluginReloadView, AdminError> {
        let plugins: Vec<PluginView> = self
            .store_plugin_catalog()?
            .into_iter()
            .filter(|p| p.loader == "dynamic-library")
            .collect();
        Ok(crate::v1::contract::PluginReloadView {
            plugins,
            note:
                "hot-reloaded the plugin layer LIVE: a new plugin registry and new kind:hook \
                   transports are serving with no restart, and the prior shared libraries unmap once \
                   in-flight requests drain. A `store` MODULE change still lands on a dedicated store \
                   swap (the token ledger cannot be re-hydrated under load), not this reload.",
            operation_key: None,
        })
    }

    pub(crate) fn resolve_plugin_rollback_if_archive(
        &self,
        file: &str,
        prior_pins: &std::collections::BTreeMap<String, String>,
        expected: Option<&str>,
    ) -> Result<(Stated, std::collections::BTreeMap<String, String>), AdminError> {
        let file = validate_plugin_filename(&self.app, file)?;
        let bytes = read_guarded_archive(
            &self.app.plugins_dir,
            &file,
            expected,
            admission(&self.app)
                .map_err(AdminError::Validation)?
                .max_tarball_bytes(),
        )?;
        check_archive_preimage(expected, &bytes)?;

        let admission = admission(&self.app).map_err(AdminError::Validation)?;
        let manifest = admission
            .rollback_target(&file, &bytes, &self.app.plugins_cfg)
            .map_err(rollback_refused)?;
        self.validate_bootstrap_candidate("rollback", &file, &manifest, &bytes, admission)?;

        let mut pins = prior_pins.clone();
        pins.insert(manifest.name.clone(), manifest.version.clone());
        Ok((manifest, pins))
    }

    fn validate_bootstrap_candidate(
        &self,
        operation: &str,
        file: &str,
        manifest: &Stated,
        bytes: &[u8],
        admission: &dyn PluginAdmission,
    ) -> Result<(), AdminError> {
        let Some(config_path) = self.app.config_path.as_deref() else {
            return Ok(());
        };
        // A restart judges the base policy afresh: the running boot images do not bind it.
        let rules = self
            .app
            .root_rules
            .restart_reader()
            .unwrap_or(&*self.app.root_rules);
        let policy_refused = |error: String| {
            AdminError::Validation(format!(
                "cannot validate the operator's Store overlay bootstrap policy: {error}"
            ))
        };
        let raw = busbar_kernel::appbuild::read_config_documents(
            config_path,
            self.app.providers_override.as_deref(),
            false,
            busbar_kernel::config::EnvSubst::Strict,
            rules,
            busbar_kernel::appbuild::DocumentPatchLoad {
                patch: None,
                providers_patch: None,
                admission: None,
            },
        )
        .map_err(policy_refused)?;
        // An install is judged in the directory a restart scans once it lands there: the archive
        // it replaces is gone and the uploaded bytes hold its file. A rollback's archive is
        // already installed.
        let lands_in_base = operation == "install"
            && raw
                .plugins_block()
                .is_ok_and(|block| Path::new(&block.dir) == self.app.plugins_dir);
        let staged = if lands_in_base {
            Some(
                InstalledAfter::stage(&self.app.plugins_dir, file, bytes)
                    .map_err(|error| plugin_io_failed("plugins.install.stage", error))?,
            )
        } else {
            None
        };
        let loaded = match &staged {
            Some(after) => raw.typed_in(&after.dir),
            None => raw
                .own_read()
                .and_then(|read| raw.typed_prepared(std::sync::Arc::new(read))),
        }
        .map_err(policy_refused)?;
        let scanned = staged.as_ref().map(|after| {
            let mut plugins = loaded.deploy.plugins.clone();
            plugins.dir = after.dir.to_string_lossy().into_owned();
            plugins
        });
        let cfg =
            busbar_kernel::config::resolve(&loaded.deploy, &loaded.defs).map_err(|errors| {
                AdminError::Validation(format!(
                    "cannot validate the operator's Store overlay bootstrap policy: {}",
                    errors.join("; ")
                ))
            })?;
        let build = busbar_kernel::preflight::root_rows()
            .registry_build
            .ok_or_else(|| {
                AdminError::Validation(
                    "no root installed the Store overlay bootstrap registry".into(),
                )
            })?;
        let rows = build(
            busbar_kernel::preflight::RegistryIn {
                plugins: Some(scanned.as_ref().unwrap_or(&loaded.deploy.plugins)),
                inventory_only: true,
            },
            &mut |_| {},
        )
        .map_err(|error| {
            AdminError::Validation(format!(
                "cannot validate the operator's Store overlay bootstrap registry: {error}"
            ))
        })?;
        let dependencies = busbar_kernel::appbuild::bootstrap_dependency_names(&cfg, rows.as_ref());
        let selected_early_plugin = matches!(manifest.kind.as_str(), "transport" | "plane")
            && admission
                .bootstrap_probe_selected(bytes, config_path)
                .map_err(refused)?;
        if dependencies.contains(&manifest.name)
            || dependencies.contains(&manifest.alias)
            || selected_early_plugin
        {
            let archive_hash = busbar_contract::redacted::sha256_hex(bytes);
            busbar_kernel::appbuild::validate_bootstrap_archive(
                &manifest.name,
                file,
                Some(&archive_hash),
                &loaded.deploy.plugins,
            )
            .map_err(AdminError::Conflict)?;
            let (_, verdict) = admission
                .inspect(bytes, &loaded.deploy.plugins)
                .map_err(refused)?;
            let refused_reason = match verdict {
                Judged::Rejected { reason } => Some(reason),

                _ if operation == "rollback" => rows
                    .skipped()
                    .into_iter()
                    .find(|row| row.file == file && row.name == manifest.name)
                    .map(|row| row.reason),
                _ => None,
            };
            if let Some(reason) = refused_reason {
                return Err(AdminError::Conflict(format!("plugin {operation} would make Store overlay bootstrap dependency '{}' unavailable under the operator's base trust policy: {reason}. Keep an admitted bootstrap version, or deliberately change the base config.yaml Store/trust/floor configuration and reload or restart before this change; an unread Store-owned version pin cannot authorize opening that same Store", manifest.name)));
            }
        }
        Ok(())
    }

    pub(crate) async fn get_config(&self) -> Result<EffectiveConfigView, AdminError> {
        Ok(EffectiveConfigView {
            version: self.app.config_version,
            config_generation: self
                .app
                .config_generation
                .load(std::sync::atomic::Ordering::Acquire),
            config_digest: busbar_kernel::config::readback::config_digest(&self.app),
            auth: self.get_auth().await?,
            planes: crate::v1::json::kinds::plane_configs(&self.app)?,
            providers: self.list_providers().await?.items,
            library: self
                .app
                .configured_view
                .as_deref()
                .map(|view| library_entry_views(view.library()))
                .unwrap_or_default(),
            hooks: self.list_hooks().await?.items,
            global_hooks: self.app.global_hooks.clone(),
            reload_to_apply: self.app.planes_awaiting_restart.clone(),
        })
    }

    /// `POST config/validate` (SECRET-SHORTHAND-BOOT §3.12): the body read exactly as apply reads
    /// it, without changing anything. The authority pre-check runs first, with the caller's
    /// authority: where apply would answer forbidden, validate answers `needs full operator` with
    /// the field classes and scans nothing. Then, as ONE unit behind the plugin scan gate on a
    /// blocking worker: the body's phase 1 over the SERVER's `plugins.dir` with the Store's version
    /// pins (no fetch), the typed parse under that grammar, and the checks. `Ok(Err(_))` is the
    /// operator-file-policy refusal apply answers too.
    pub(crate) async fn validate_config(
        &self,
        config: serde_json::Value,
        providers: std::collections::HashMap<String, busbar_kernel::config::ProviderDef>,
        parse: crate::v1::json::BodyParser,
    ) -> Result<Result<ConfigValidateView, AdminError>, AdminError> {
        let overlay = match self.app.overlay_path.as_deref() {
            Some(store) => store
                .read_required_async()
                .await
                .map_err(AdminError::Validation)?,
            None => None,
        };
        let mut candidate = busbar_kernel::config::security_policy::Candidate::of_json(
            &config,
            &super::running_grammar(&self.app),
            overlay.as_ref(),
        )
        .map_err(AdminError::Validation)?;
        let authority = match busbar_kernel::auth::effect::current() {
            Some(context) => Some(context.revalidate(&self.app).await.unwrap_or(
                busbar_kernel::auth::effect::Authority {
                    full_operator: false,
                },
            )),
            None => None,
        };
        if let Some(classes) = busbar_kernel::config::security_policy::needs_full_operator(
            &self.app, &candidate, authority,
        ) {
            return Ok(Ok(ConfigValidateView {
                ok: false,
                errors: vec![format!(
                    "needs full operator: this configuration changes {}; config/apply refuses \
                     it without full-operator authority, so nothing was read from plugins.dir",
                    classes.join(", ")
                )],
            }));
        }
        candidate.plugins.dir = self.app.plugins_dir.to_string_lossy().into_owned();
        let gate = super::scan_gate("config.validate").await?;
        let rules = std::sync::Arc::clone(&self.app.root_rules);
        let reference = std::sync::Arc::clone(&self.app.operator_file_defs);
        match tokio::task::spawn_blocking(move || {
            let _gate = gate;
            validate_config_blocking(
                config,
                providers,
                parse,
                candidate.plugins,
                &rules,
                reference,
            )
        })
        .await
        {
            Ok(view) => view,
            Err(join_err) => {
                diag_error!(
                    ADMIN_STORE_TASK_JOIN_FAILED,
                    operation = "config.validate",
                    error = %join_err,
                    "admin blocking task failed"
                );
                Err(AdminError::Internal)
            }
        }
    }

    pub(crate) async fn get_admin_auth(&self) -> Result<AdminAuthView, AdminError> {
        let modules = self.app.admin_chain.clone();
        let default = modules == busbar_kernel::config::auth::default_admin_auth_names();
        Ok(AdminAuthView {
            configured: !modules.is_empty(),
            modules,
            default,
        })
    }

    pub(crate) async fn get_usage(
        &self,
        window: Option<u64>,
        as_of: Option<busbar_kernel::cost::EntryKey>,
    ) -> Result<UsageView, AdminError> {
        let now = busbar_kernel::store::now();
        let current = busbar_kernel::governance::metering_bucket(now);
        let bucket = match window {
            None => current,
            Some(w) => {
                if !w.is_multiple_of(busbar_kernel::governance::METERING_BUCKET_SECS) {
                    return Err(AdminError::Validation(format!(
                        "window must be a UTC-day bucket start (a multiple of {}); got {w}",
                        busbar_kernel::governance::METERING_BUCKET_SECS
                    )));
                }
                if w > current {
                    return Err(AdminError::Validation("window is in the future".into()));
                }
                w
            }
        };
        let window = UsageWindow {
            start: bucket,
            end: bucket + busbar_kernel::governance::METERING_BUCKET_SECS,
        };

        let history = self.rate_history.clone().or_else(dated_rate_history);

        let snapshot = match as_of {
            None => None,
            Some(key) => Some(validated_snapshot(history.as_deref(), key)?),
        };
        let empty = || UsageView {
            window,
            as_of: now,
            currency: (),

            rate_card_version: None,
            total: UsageBreakdown::default(),
            by_member: Vec::new(),
            by_key: Vec::new(),
            by_key_truncated: false,
            others: None,
            observations: Vec::new(),
        };
        let Some(gov) = self.app.governance.clone() else {
            return Ok(empty());
        };
        let fetched = fetch_usage_day(&gov, bucket).await;
        let cost = self.app.cost.clone();
        let ((rows, names, adjustments), observations) = fetched.map_err(|(operation, error)| {
            diag_error!(ADMIN_STORE_OPERATION_FAILED, operation, error = %error, "admin store operation failed");
            AdminError::Internal
        })?;

        project_usage_rows_with_observations(
            cost,
            history,
            snapshot,
            window,
            now,
            (rows, names, adjustments),
            observations,
        )
    }

    /// `GET /usage` in range mode: every UTC day `spec.from..=spec.to`, priced and grouped. The
    /// caller has already bounded the range. Reads only: nothing is written.
    pub(crate) async fn get_usage_series(
        &self,
        spec: &SeriesSpec,
    ) -> Result<crate::v1::contract::UsageSeries, AdminError> {
        let now = busbar_kernel::store::now();
        let history = self.rate_history.clone().or_else(dated_rate_history);
        let snapshot = match spec.as_of {
            None => None,
            Some(key) => Some(validated_snapshot(history.as_deref(), key)?),
        };
        let mut days = Vec::new();
        if let Some(gov) = self.app.governance.clone() {
            let mut bucket = spec.from;
            while bucket <= spec.to {
                let fetched = fetch_usage_day(&gov, bucket).await.map_err(|(operation, error)| {
                    diag_error!(ADMIN_STORE_OPERATION_FAILED, operation, error = %error, "admin store operation failed");
                    AdminError::Internal
                })?;
                days.push((bucket, fetched));
                bucket += METERING_DAY;
            }
        }
        project_usage_series(self.app.cost.clone(), history, snapshot, now, days, spec)
    }

    pub(crate) async fn get_auth(&self) -> Result<AuthView, AdminError> {
        let chain = self.app.auth.effective_chain_names();
        Ok(AuthView {
            open: self.app.auth.is_open(),
            chain,
            upstream_credentials: match self.app.upstream_creds() {
                busbar_kernel::auth::UpstreamCreds::Own => "own",
                busbar_kernel::auth::UpstreamCreds::Passthrough => "passthrough",
                busbar_kernel::auth::UpstreamCreds::Connection => "connection",
            },
        })
    }

    pub(crate) async fn hook_health(&self, name: &str) -> Result<HookHealthView, AdminError> {
        let cfg = self.app.hook_registry.get(name);
        let loadable = cfg.and_then(|cfg| self.app.plugin_registry.resolve(&cfg.plugin));
        let skipped = if loadable.is_none() {
            cfg.and_then(|cfg| self.app.plugin_registry.unresolved_reason(&cfg.plugin))
        } else {
            None
        };
        hook_health_projection(
            name,
            cfg,
            &self.app.global_hooks,
            loadable.as_ref().map(|row| row.kind.as_str()),
            skipped.as_ref().map(|row| row.reason.as_str()),
        )
    }

    fn hook_view(&self, name: &str, cfg: &HookCfg) -> HookView {
        let mut view = project_hook_view(name, cfg, &self.app.global_hooks);
        view.attachments = crate::v1::json::attachments_of(&self.app, name);
        view
    }
}

type ObservationRecord = busbar_kernel::persistence::observations::DatedRecord;

type FetchedUsage<T = i128> = (
    Vec<busbar_kernel::governance::MeteringRow>,
    std::collections::HashMap<String, String>,
    Vec<busbar_kernel::governance::UsageAdjustment<T>>,
);

type UsageFetchError = (&'static str, busbar_kernel::governance::RecordStoreError);

/// Everything one UTC-day bucket contributes to a usage read: metering rows, key names,
/// adjustments, and dated observation records.
async fn fetch_usage_day(
    gov: &busbar_kernel::governance::GovState,
    bucket: u64,
) -> Result<(FetchedUsage<Count>, Vec<ObservationRecord>), UsageFetchError> {
    let rows = gov
        .metering_for_async(bucket)
        .await
        .map_err(|e| ("usage.metering", e))?;
    let names = gov
        .all_keys_async()
        .await
        .map_err(|e| ("usage.keys", e))?
        .into_iter()
        .map(|k| (k.id, k.name))
        .collect();
    let adjustments = gov
        .usage_adjustments_exact_async(bucket)
        .await
        .map_err(|e| ("usage.adjustments", e))?;
    let core = gov
        .core_store_handle()
        .map_err(|e| ("usage.observations", e))?;
    let observations =
        if busbar_kernel::persistence::observations::ObservationStore::supports(&core) {
            let store = busbar_kernel::persistence::observations::ObservationStore::open(core)
                .map_err(|e| {
                    (
                        "usage.observations",
                        busbar_kernel::governance::RecordStoreError::from(e.to_string()),
                    )
                })?;
            store.dated_records_for_day(bucket).await.map_err(|e| {
                (
                    "usage.observations",
                    busbar_kernel::governance::RecordStoreError::from(e.to_string()),
                )
            })?
        } else {
            Vec::new()
        };
    Ok(((rows, names, adjustments), observations))
}

#[cfg(test)]
pub(super) fn project_usage_rows(
    cost: Arc<busbar_kernel::cost::CostBasis>,
    history: Option<Arc<busbar_kernel::cost::History>>,
    snapshot: Option<busbar_kernel::cost::EntryKey>,
    window: UsageWindow,
    now: u64,
    data: FetchedUsage,
) -> Result<UsageView, AdminError> {
    let (mut rows, names, adjustments) = data;
    fold_adjustments(&mut rows, &adjustments).map_err(|_| AdminError::Internal)?;
    project_usage_rows_exact(
        cost,
        history,
        snapshot,
        window,
        now,
        (rows, names, Vec::new()),
    )
}

#[cfg(test)]
pub(super) fn project_usage_rows_exact(
    cost: Arc<busbar_kernel::cost::CostBasis>,
    history: Option<Arc<busbar_kernel::cost::History>>,
    snapshot: Option<busbar_kernel::cost::EntryKey>,
    window: UsageWindow,
    now: u64,
    data: FetchedUsage<Count>,
) -> Result<UsageView, AdminError> {
    project_usage_rows_with_observations(cost, history, snapshot, window, now, data, Vec::new())
}

pub(super) fn project_usage_rows_with_observations(
    cost: Arc<busbar_kernel::cost::CostBasis>,
    history: Option<Arc<busbar_kernel::cost::History>>,
    snapshot: Option<busbar_kernel::cost::EntryKey>,
    window: UsageWindow,
    now: u64,
    data: FetchedUsage<Count>,
    records: Vec<ObservationRecord>,
) -> Result<UsageView, AdminError> {
    let (mut rows, names, adjustments) = data;
    let view = history.as_deref().map(|h| match snapshot {
        Some(at) => h.snapshot(at),
        None => h.current(),
    });

    let mut priced_by: Option<busbar_kernel::cost::EntryKey> = None;

    if let Err(why) = super::fold_adjustments_exact(&mut rows, &adjustments) {
        diag_error!(
            ADMIN_STORE_OPERATION_FAILED,
            operation = "usage.adjustments",
            error = %why,
            "admin store operation failed"
        );
        return Err(AdminError::Internal);
    }

    let mut total = UsageRollup::default();
    let mut by_member: std::collections::BTreeMap<(String, String, &'static str), UsageRollup> =
        std::collections::BTreeMap::new();
    let mut by_key: std::collections::BTreeMap<String, UsageRollup> =
        std::collections::BTreeMap::new();
    for r in &rows {
        let Some(priced_row) = price_metering_row(&cost, view.as_ref(), window.start, r, false)?
        else {
            continue;
        };
        priced_by = priced_by.max(priced_row.rate_card);
        let row = priced_row.rollup;
        for aggregate in [
            &mut total,
            by_member
                .entry((
                    row_member(ledgered_lane(r)).into_owned(),
                    r.provider.clone(),
                    lane_plane(ledgered_lane(r)),
                ))
                .or_default(),
            by_key.entry(r.key_id.clone()).or_default(),
        ] {
            aggregate.add(&row)?;
        }
    }
    let mut observations = Vec::new();
    for record in records
        .into_iter()
        .filter(|r| window.start <= r.rate_time && r.rate_time < window.end)
    {
        let (row, raw) = observation_rollup(&record)?;
        let rated_subject = observation_subject(&record.rated_subject);
        for aggregate in [
            &mut total,
            by_member
                .entry((
                    rated_subject.to_string(),
                    record.destination.clone(),
                    lane_plane(&record.rated_subject),
                ))
                .or_default(),
            by_key.entry(record.principal.clone()).or_default(),
        ] {
            aggregate.add(&row)?;
        }
        observations.push(ObservationUsageView {
            key_id: record.principal,
            group: record.group,
            instance: record.instance,
            destination: record.destination,
            serving_subject: observation_subject(&record.serving_subject).to_string(),
            rated_subject: rated_subject.to_string(),
            accounting_time: record.rate_time.to_string(),
            counts: raw
                .into_iter()
                .map(|(class, n)| (class, n.to_decimal_string()))
                .collect(),
            spend_micros: if record.spent_nanos.is_multiple_of(1_000) {
                (record.spent_nanos / 1_000).to_string()
            } else {
                format!(
                    "{}.{:03}",
                    record.spent_nanos / 1_000,
                    record.spent_nanos % 1_000
                )
                .trim_end_matches('0')
                .to_string()
            },
        });
    }
    let by_member = by_member
        .into_iter()
        .map(|((member, provider, plane), usage)| {
            Ok(MemberUsageView {
                attributes: served_facts(plane, &member),
                member,
                upstream: provider,
                usage: usage.project()?,
            })
        })
        .collect::<Result<Vec<_>, AdminError>>()?;
    let mut by_key: Vec<_> = by_key.into_iter().collect();
    const BY_KEY_CAP: usize = 1000;
    by_key.sort_by(|(a_id, a), (b_id, b)| {
        busbar_kernel::cost::Money::of_exact(b.exact)
            .micros()
            .cmp(&busbar_kernel::cost::Money::of_exact(a.exact).micros())
            .then_with(|| a_id.cmp(b_id))
    });
    let by_key_truncated = by_key.len() > BY_KEY_CAP;
    let others = if by_key_truncated {
        let mut others = UsageRollup::default();
        for (_, row) in &by_key[BY_KEY_CAP..] {
            others.add(row)?;
        }
        Some(others.project()?)
    } else {
        None
    };
    by_key.truncate(BY_KEY_CAP);
    let by_key = by_key
        .into_iter()
        .map(|(id, usage)| {
            Ok(KeyUsageView {
                name: names.get(&id).cloned(),
                id,
                usage: usage.project()?,
            })
        })
        .collect::<Result<Vec<_>, AdminError>>()?;
    Ok(UsageView {
        window,
        as_of: now,
        currency: (),
        rate_card_version: priced_by.map(|key| key.hex()),
        total: total.project()?,
        by_member,
        by_key,
        by_key_truncated,
        others,
        observations,
    })
}

/// A `/usage` series dimension. Declaration order is the sort and output order of a row's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UsageDim {
    Bucket,
    Key,
    Group,
    Member,
    Provider,
    Kind,
    Instance,
}

impl UsageDim {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "bucket" => Self::Bucket,
            "key" => Self::Key,
            "group" => Self::Group,
            "member" => Self::Member,
            "provider" => Self::Provider,
            "kind" => Self::Kind,
            "instance" => Self::Instance,
            _ => return None,
        })
    }
}

/// One range read: UTC-day bucket starts `from..=to`, the dimensions to group by (sorted, unique),
/// the row filters, and an optional rate-card snapshot.
pub(crate) struct SeriesSpec {
    pub(crate) from: u64,
    pub(crate) to: u64,
    pub(crate) group_by: Vec<UsageDim>,
    pub(crate) filters: Vec<(UsageDim, String)>,
    pub(crate) as_of: Option<busbar_kernel::cost::EntryKey>,
}

/// The engine kind of every instance a metering row can name: a plane.
const SERIES_INSTANCE_KIND: &str = "plane";

/// The instance a metering row belongs to, derived at read from its plane-qualified `provider`
/// by the rule `metering_lane` prices with: a non-fallback plane key names its own plane, and
/// every other row belongs to the fallback plane. The accrual key is not touched.
/// The plane of a metering row whose ledgered lane is a whole plane lane (`plane SEP member`: a
/// plane lane served by a named provider, whose provider column is that provider).
fn row_plane(lane: &str) -> Option<&str> {
    lane.split_once(busbar_kernel::cost::PLANE_LANE_SEP)
        .map(|(plane, _)| plane)
}

/// The member a metering row was ledgered under: its ledgered lane, less the plane of a whole
/// plane lane. A plugin's measurement lane is filed under its subject, `<kind>/<instance>` (the
/// `pricing` grammar), never its encoded lane text.
fn row_member(lane: &str) -> std::borrow::Cow<'_, str> {
    if let Some((kind, instance)) = busbar_kernel::cost::split_measurement_lane(lane) {
        return std::borrow::Cow::Owned(format!("{kind}/{instance}"));
    }
    std::borrow::Cow::Borrowed(
        lane.split_once(busbar_kernel::cost::PLANE_LANE_SEP)
            .map_or(lane, |(_, member)| member),
    )
}

/// The lane a metering row was ledgered under. The stored record keeps the frozen 1.5.5 field name
/// (the record field is wire, read only here).
fn ledgered_lane(r: &busbar_kernel::governance::MeteringRow) -> &str {
    &r.lane
}

/// The registry key of the plane a ledgered lane (`<plane><sep><member>`) belongs to; an
/// unqualified lane belongs to the fallback plane. Empty when no installed plane owns it, and for a
/// plugin's measurement lane (it is no plane member).
fn lane_plane(lane: &str) -> &'static str {
    use busbar_kernel::plane_driver::registry::{plane_decl_for, plane_decls};
    if busbar_kernel::cost::split_measurement_lane(lane).is_some() {
        return "";
    }
    lane.split_once(busbar_kernel::cost::PLANE_LANE_SEP)
        .and_then(|(plane, _)| plane_decl_for(plane))
        .or_else(|| plane_decls().iter().copied().find(|decl| decl.fallback))
        .map_or("", |decl| decl.key)
}

/// THE FACTS OF A MEMBER ROW (D394): each fact `plane` declared its records carry that core fills
/// from the member that served the unit (`AttributeSource::Served`), under the plane's name,
/// holding the row's member. Only those are constant over the units one row sums; a fact filled
/// from what the request named varies per unit and stays on `/records`.
fn served_facts(plane: &str, member: &str) -> std::collections::BTreeMap<String, String> {
    use busbar_contract::plane::AttributeSource;
    let Some(decl) = busbar_kernel::plane_driver::registry::plane_decl_for(plane) else {
        return std::collections::BTreeMap::new();
    };
    if member.is_empty() {
        return std::collections::BTreeMap::new();
    }
    (decl.record_attributes.iter())
        .filter(|attribute| attribute.source == AttributeSource::Served)
        .map(|attribute| (attribute.name.to_owned(), member.to_owned()))
        .collect()
}

fn row_instance(provider: &str) -> String {
    use busbar_kernel::plane_driver::registry::{plane_decl_for, plane_decls};
    match plane_decl_for(provider) {
        Some(decl) if !decl.fallback => decl.key.to_string(),
        _ => plane_decls()
            .iter()
            .find(|decl| decl.fallback)
            .map_or(String::new(), |decl| decl.key.to_string()),
    }
}

#[derive(Clone)]
struct DimValues {
    key: String,
    group: String,
    member: String,
    provider: String,
    instance: String,
}

impl DimValues {
    fn of(key: &str, group: &str, member: &str, provider: &str, instance: String) -> Self {
        Self {
            key: key.to_string(),
            group: group.to_string(),
            member: member.to_string(),
            provider: provider.to_string(),
            instance,
        }
    }

    fn admitted(&self, filters: &[(UsageDim, String)]) -> bool {
        filters.iter().all(|(dim, want)| match dim {
            UsageDim::Bucket => true,
            UsageDim::Key => &self.key == want,
            UsageDim::Group => &self.group == want,
            UsageDim::Member => &self.member == want,
            UsageDim::Provider => &self.provider == want,
            UsageDim::Kind => want == SERIES_INSTANCE_KIND,
            UsageDim::Instance => &self.instance == want,
        })
    }
}

struct SeriesCell {
    bucket: u64,
    dims: DimValues,
    rollup: UsageRollup,
    priced: bool,
}

fn fold_series(
    cells: &mut std::collections::BTreeMap<String, SeriesCell>,
    spec: &SeriesSpec,
    bucket: u64,
    dims: &DimValues,
    row: &UsageRollup,
    priced: bool,
) -> Result<(), AdminError> {
    let sort = spec
        .group_by
        .iter()
        .map(|dim| match dim {
            UsageDim::Bucket => format!("{bucket:020}"),
            UsageDim::Key => dims.key.clone(),
            UsageDim::Group => dims.group.clone(),
            UsageDim::Member => dims.member.clone(),
            UsageDim::Provider => dims.provider.clone(),
            UsageDim::Kind => SERIES_INSTANCE_KIND.to_string(),
            UsageDim::Instance => dims.instance.clone(),
        })
        .collect::<Vec<_>>()
        .join("\u{1f}");
    let cell = cells.entry(sort).or_insert_with(|| SeriesCell {
        bucket,
        dims: dims.clone(),
        rollup: UsageRollup::default(),
        priced: true,
    });
    cell.rollup.add(row)?;
    cell.priced &= priced;
    Ok(())
}

/// One day of usage: its start, its fetched counts and its observations.
type UsageDay = (u64, (FetchedUsage<Count>, Vec<ObservationRecord>));

/// The whole range, priced row by row exactly as the single-day read prices, then summed per
/// requested dimension tuple. An unpriced lane or class makes its cell `priced: false` with a null
/// spend; it never refuses the read.
pub(super) fn project_usage_series(
    cost: Arc<busbar_kernel::cost::CostBasis>,
    history: Option<Arc<busbar_kernel::cost::History>>,
    snapshot: Option<busbar_kernel::cost::EntryKey>,
    now: u64,
    days: Vec<UsageDay>,
    spec: &SeriesSpec,
) -> Result<crate::v1::contract::UsageSeries, AdminError> {
    use crate::v1::contract::{SeriesUsage, UsageSeries, UsageSeriesRow};
    let view = history.as_deref().map(|h| match snapshot {
        Some(at) => h.snapshot(at),
        None => h.current(),
    });
    let mut priced_by = None;
    let mut cells = std::collections::BTreeMap::new();
    for (bucket, ((mut rows, _names, adjustments), records)) in days {
        if let Err(why) = super::fold_adjustments_exact(&mut rows, &adjustments) {
            diag_error!(
                ADMIN_STORE_OPERATION_FAILED,
                operation = "usage.adjustments",
                error = %why,
                "admin store operation failed"
            );
            return Err(AdminError::Internal);
        }
        for r in &rows {
            let dims = DimValues::of(
                &r.key_id,
                &r.key_group_at_use,
                &row_member(ledgered_lane(r)),
                &r.provider,
                row_instance(row_plane(ledgered_lane(r)).unwrap_or(&r.provider)),
            );
            if !dims.admitted(&spec.filters) {
                continue;
            }
            let Some(priced) = price_metering_row(&cost, view.as_ref(), bucket, r, true)? else {
                continue;
            };
            priced_by = priced_by.max(priced.rate_card);
            fold_series(
                &mut cells,
                spec,
                bucket,
                &dims,
                &priced.rollup,
                priced.priced,
            )?;
        }
        for record in records
            .into_iter()
            .filter(|r| bucket <= r.rate_time && r.rate_time < bucket + METERING_DAY)
        {
            let (row, _raw) = observation_rollup(&record)?;
            let dims = DimValues::of(
                &record.principal,
                &record.group,
                observation_subject(&record.rated_subject),
                &record.destination,
                record.instance.clone(),
            );
            if dims.admitted(&spec.filters) {
                fold_series(&mut cells, spec, bucket, &dims, &row, true)?;
            }
        }
    }
    let has = |dim| spec.group_by.contains(&dim);
    let items = cells
        .into_iter()
        .map(|(sort, cell)| {
            Ok(UsageSeriesRow {
                bucket_start: has(UsageDim::Bucket).then_some(cell.bucket),
                key: has(UsageDim::Key).then(|| cell.dims.key.clone()),
                group: has(UsageDim::Group).then(|| cell.dims.group.clone()),
                member: has(UsageDim::Member).then(|| cell.dims.member.clone()),
                provider: has(UsageDim::Provider).then(|| cell.dims.provider.clone()),
                kind: has(UsageDim::Kind).then(|| SERIES_INSTANCE_KIND.to_string()),
                instance: has(UsageDim::Instance).then(|| cell.dims.instance.clone()),
                usage: SeriesUsage::of(cell.rollup.project()?, cell.priced),
                sort,
            })
        })
        .collect::<Result<Vec<_>, AdminError>>()?;
    Ok(UsageSeries {
        currency: (),
        as_of: now,
        rate_card_version: priced_by.map(|key: busbar_kernel::cost::EntryKey| key.hex()),
        items,
        next_cursor: None,
    })
}

/// `YYYY-MM-DD` (UTC) to the epoch second of that day's start. Strict: four-digit year, two-digit
/// month and day, a real calendar day.
pub(crate) fn parse_utc_day(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |s: &str| {
        s.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| s.parse::<i64>().ok())
            .flatten()
    };
    let (y, m, d) = (num(&text[0..4])?, num(&text[5..7])?, num(&text[8..10])?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let month_days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if d < 1 || d > month_days {
        return None;
    }
    // Days from civil (Hinnant): the proleptic Gregorian day number relative to 1970-01-01.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days).ok()?.checked_mul(METERING_DAY)
}

const METERING_DAY: u64 = busbar_kernel::governance::METERING_BUCKET_SECS;

/// One metering row, priced: its rollup, the history entry that priced it, and whether every class
/// priced. `lenient` (range reads, V9) turns an unpriced lane or class into `priced == false` with
/// zero spend instead of a refusal.
struct PricedRow {
    rollup: UsageRollup,
    rate_card: Option<busbar_kernel::cost::EntryKey>,
    priced: bool,
}

/// `None`: a plane's fee-lane row whose every class is a fee unit its era prices at zero
/// (R12-ZEROFEE): no fee, so no row of the view.
fn price_metering_row(
    cost: &busbar_kernel::cost::CostBasis,
    view: Option<&busbar_kernel::cost::HistoryView<'_>>,
    window_start: u64,
    r: &busbar_kernel::governance::MeteringRow,
    lenient: bool,
) -> Result<Option<PricedRow>, AdminError> {
    if let Some(pricing) = &r.pricing {
        return price_selected_metering_row(view, window_start, r, pricing, lenient).map(Some);
    }
    let lane = row_lane(ledgered_lane(r), &r.provider);
    let mut row = UsageRollup {
        usage: UsageBreakdown {
            requests: r.requests,
            ..Default::default()
        },
        ..Default::default()
    };
    let at = row_priced_at_ms(window_start, r.priced_from_ms);
    let resolved = view
        .map(|v| row_rate_card(v, r, at))
        .transpose()
        .map_err(|e| usage_refusal("usage.price", &e))?;
    let mut priced = true;
    // R12-ZEROFEE (reviewer 1 09:18, CHANGE c2): a fee unit the row's own era prices at zero is
    // no fee. On a plane's fee lane (`"<plane>\u{1f}"`), every kept fee unit is filed; the read
    // omits the classes the rate card that prices this row (its era's, else the current one)
    // prices at zero, so an Amend that later prices one brings it back.
    let fee_rates = lane
        .split_once(busbar_kernel::cost::PLANE_LANE_SEP)
        .filter(|(_, subject)| subject.is_empty())
        .map(|(plane, _)| {
            resolved
                .map_or(cost.rate_card(), |(_, rate_card)| rate_card)
                .plane_fee_rate_card(plane)
        });
    let classes: std::collections::BTreeMap<String, Count> = r
        .usage_units
        .iter()
        .filter(|(class, _)| fee_rates.is_none_or(|rates| rates.fee_of(class) != Some(0)))
        .map(|(class, n)| (class.clone(), Count::from_micros(*n)))
        .collect();
    // A fee row whose every class was such a unit is no row.
    if classes.is_empty() && !r.usage_units.is_empty() && r.requests == 0 {
        return Ok(None);
    }
    let mut price = |usage: &UsageBreakdown,
                     classes: &std::collections::BTreeMap<String, Count>| {
        let metered = metered_row(cost, &lane, usage, classes);
        match match resolved {
            Some((seq, rate_card)) => metered.exact_at_rate_card_seq(seq, rate_card),
            None => metered.exact_at_rate_card(cost.rate_card()),
        } {
            Ok(exact) => Ok(exact),
            Err(
                busbar_kernel::cost::MoneyError::ClassUnpriced { .. }
                | busbar_kernel::cost::MoneyError::LaneUnpriced { .. },
            ) if lenient => {
                priced = false;
                Ok(0)
            }
            Err(e) => Err(usage_refusal("usage.price", &e)),
        }
    };
    row.exact = price(&row.usage, &classes)?;
    // Every raw class is served with its own cost, priced alone through the class map: the row
    // carries every count by class, none in a fixed column.
    for (class, count) in &classes {
        let one = std::collections::BTreeMap::from([(class.clone(), *count)]);
        row.class_exact
            .insert(class.clone(), price(&UsageBreakdown::default(), &one)?);
        row.usage.classes.insert(
            class.clone(),
            ClassUsage {
                count: *count,
                cost: 0,
            },
        );
    }
    Ok(Some(PricedRow {
        rollup: row,
        rate_card: resolved.map(|(seq, _)| seq),
        priced,
    }))
}

fn price_selected_metering_row(
    view: Option<&busbar_kernel::cost::HistoryView<'_>>,
    window_start: u64,
    r: &busbar_kernel::governance::MeteringRow,
    pricing: &busbar_contract::records::MeteringPricingV1,
    lenient: bool,
) -> Result<PricedRow, AdminError> {
    use busbar_contract::records::MeteringPricingV1 as Pricing;
    use busbar_kernel::cost::{EntryId, MoneyError, Tally, STANDARD_TIER_BP};
    let lane = row_lane(ledgered_lane(r), &r.provider);
    let classes: std::collections::BTreeMap<String, Count> = r
        .usage_units
        .iter()
        .map(|(class, n)| (class.clone(), Count::from_micros(*n)))
        .collect();
    let has_units = classes.values().any(|count| !count.is_zero());
    pricing
        .validate_counts(r.requests, r.billable_requests, has_units)
        .map_err(|_| AdminError::Internal)?;
    if classes.values().any(|n| n.is_negative()) {
        return Err(AdminError::Internal);
    }
    let mut rollup = UsageRollup::default();
    rollup.usage.requests = r.requests;
    for (class, count) in &classes {
        rollup.usage.classes.insert(
            class.clone(),
            ClassUsage {
                count: *count,
                cost: 0,
            },
        );
    }
    // Request counters carry no fee; a resolved refund carries no monetary term.
    if matches!(
        pricing,
        Pricing::SelectedRequest
            | Pricing::SelectedFee {
                charged: 0,
                unknown: 0,
                ..
            }
    ) {
        return Ok(PricedRow {
            rollup,
            rate_card: None,
            priced: true,
        });
    }
    let at = row_priced_at_ms(window_start, r.priced_from_ms);
    let resolved = if matches!(pricing, Pricing::SelectedFee { unknown, .. } if *unknown != 0) {
        None
    } else {
        // Selected rows require the original exact identity: no fallback to
        // a timestamp or the current rate card.
        EntryId::parse_metering_version(&r.pricing_version)
            .flatten()
            .and_then(|id| {
                view.and_then(|v| busbar_kernel::cost::price_era(v, Some(id), r.priced_from_ms, at))
            })
    };
    let Some((key, rate_card)) = resolved else {
        return if lenient {
            Ok(PricedRow {
                rollup,
                rate_card: None,
                priced: false,
            })
        } else {
            Err(usage_refusal(
                "usage.price",
                &MoneyError::NoRateCardInForce { at },
            ))
        };
    };
    let mut tally = Tally::at_rate_card_seq(key, rate_card);
    let result = match pricing {
        Pricing::SelectedUsage => tally.row(
            &lane,
            0,
            STANDARD_TIER_BP,
            classes.iter().map(|(class, n)| (class.as_str(), *n)),
            Count::ZERO,
        ),
        Pricing::SelectedFee { lane, charged, .. } => match lane {
            Some(lane) => tally.lane_fee(lane, 0, STANDARD_TIER_BP, Count::from(*charged)),
            None => tally.fee(0, STANDARD_TIER_BP, Count::from(*charged)),
        },
        Pricing::SelectedRequest => Ok(()),
    }
    .and_then(|()| tally.exact());
    match result {
        Ok(exact) => rollup.exact = exact,
        Err(MoneyError::ClassUnpriced { .. } | MoneyError::LaneUnpriced { .. }) if lenient => {
            return Ok(PricedRow {
                rollup,
                rate_card: Some(key),
                priced: false,
            });
        }
        Err(error) => return Err(usage_refusal("usage.price", &error)),
    }
    if matches!(pricing, Pricing::SelectedUsage) {
        for (class, count) in &classes {
            let mut term = Tally::at_rate_card_seq(key, rate_card);
            term.row(
                &lane,
                0,
                STANDARD_TIER_BP,
                [(class.as_str(), *count)],
                Count::ZERO,
            )
            .map_err(|e| usage_refusal("usage.price", &e))?;
            rollup.class_exact.insert(
                class.clone(),
                term.exact().map_err(|e| usage_refusal("usage.price", &e))?,
            );
        }
    }
    Ok(PricedRow {
        rollup,
        rate_card: Some(key),
        priced: true,
    })
}

#[cfg(test)]
mod selected_meter_pricing_tests {
    use super::*;
    use busbar_contract::records::{MeteringPricingV1 as Pricing, MeteringRow};
    use busbar_kernel::cost::{Author, History, PriceEntryDraft, RateCard};

    fn row(pricing: Pricing, version: String) -> MeteringRow {
        MeteringRow {
            pricing: Some(pricing),
            scale: busbar_contract::count::SCALE_MICRO_UNITS,
            key_id: "principal".into(),
            lane: "p\u{1f}display-only".into(),
            provider: "provider".into(),
            requests: 0,
            billable_requests: 0,
            key_group_at_use: "group".into(),
            pricing_version: version,
            priced_from_ms: 0,
            usage_units: Default::default(),
        }
    }

    #[test]
    fn selected_request_count_never_uses_current_card_as_fee() {
        let mut r = row(Pricing::SelectedRequest, String::new());
        r.requests = 9;
        r.billable_requests = 9;
        r.usage_units.insert("input".into(), 0);
        r.normalize_scale6().unwrap();
        let priced =
            price_selected_metering_row(None, 0, &r, r.pricing.as_ref().unwrap(), false).unwrap();
        assert!(priced.priced);
        assert_eq!(priced.rollup.usage.requests, 9);
        assert_eq!(priced.rollup.usage.classes["input"].count, Count::ZERO);
        assert_eq!(priced.rollup.exact, 0);
    }

    #[test]
    fn request_and_fee_rows_reject_nonzero_named_units() {
        for pricing in [
            Pricing::SelectedRequest,
            Pricing::SelectedFee {
                lane: None,
                charged: 0,
                refunded: 1,
                unknown: 0,
            },
        ] {
            let mut r = row(pricing, String::new());
            for units in [-1, 1] {
                r.usage_units.insert("input".into(), units);
                assert!(r.normalize_scale6().is_err());
                assert!(matches!(
                    price_selected_metering_row(None, 0, &r, r.pricing.as_ref().unwrap(), true),
                    Err(AdminError::Internal)
                ));
            }
        }
    }

    #[test]
    fn unknown_fee_withholds_total_after_checkpoint_retirement() {
        let r = row(
            Pricing::SelectedFee {
                lane: None,
                charged: 1,
                refunded: 0,
                unknown: 1,
            },
            String::new(),
        );
        let answer =
            price_selected_metering_row(None, 0, &r, r.pricing.as_ref().unwrap(), true).unwrap();
        assert!(!answer.priced);
        assert!(
            price_selected_metering_row(None, 0, &r, r.pricing.as_ref().unwrap(), false).is_err()
        );
    }

    #[test]
    fn selected_fee_prices_flat_origin_not_display_target() {
        let mut history = History::new();
        history.append(PriceEntryDraft {
            effective_from: 0,
            effective_until: None,
            rate_card: RateCard::absent(7),
            appended_at: 0,
            author: Author::Config { policy_epoch: 0 },
        });
        let key = history.entries()[0].key();
        let mut r = row(
            Pricing::SelectedFee {
                lane: None,
                charged: 1,
                refunded: 4,
                unknown: 0,
            },
            key.id().metering_version(),
        );
        r.usage_units.insert("input".into(), 0);
        r.normalize_scale6().unwrap();
        let answer = price_selected_metering_row(
            Some(&history.current()),
            0,
            &r,
            r.pricing.as_ref().unwrap(),
            false,
        )
        .unwrap();
        assert!(answer.priced);
        assert!(
            answer.rollup.exact > 0,
            "flat fee must not resolve through the absent display plane"
        );
        assert_eq!(answer.rollup.usage.requests, 0);
        let mut missing = r.clone();
        missing.pricing_version.clear();
        assert!(price_selected_metering_row(
            Some(&history.current()),
            0,
            &missing,
            missing.pricing.as_ref().unwrap(),
            false
        )
        .is_err());
    }
}

fn observation_subject(lane: &str) -> &str {
    lane.split_once(busbar_kernel::governance::PLANE_LANE_SEP)
        .map_or(lane, |(_, subject)| subject)
}

fn observation_rollup(
    record: &ObservationRecord,
) -> Result<(UsageRollup, std::collections::BTreeMap<String, Count>), AdminError> {
    let mut raw = std::collections::BTreeMap::new();
    let mut row = UsageRollup {
        // The durable settlement is authoritative. Never reprice with a current rate card or
        // reapply its journal to ordinary metering; both would change a committed charge.
        exact: i128::try_from(record.spent_nanos)
            .ok()
            .and_then(|n| n.checked_mul(1_000_000))
            .ok_or_else(|| rollup_refused("the observation spend left the range"))?,
        ..Default::default()
    };
    for (index, count) in &record.counts {
        let class = record
            .classes
            .get(index)
            .ok_or_else(|| rollup_refused("unknown observation class"))?;
        let rate = record
            .rates_nanos
            .get(index)
            .ok_or_else(|| rollup_refused("unpriced observation class"))?;
        if count.is_negative() || raw.insert(class.clone(), *count).is_some() {
            return Err(rollup_refused("invalid observation class counts"));
        }
        let exact = count
            .micros()
            .checked_mul(i128::from(*rate))
            .ok_or_else(|| rollup_refused("the observation class price left the range"))?;
        row.class_exact.insert(class.clone(), exact);
        row.usage.classes.insert(
            class.clone(),
            ClassUsage {
                count: *count,
                cost: 0,
            },
        );
    }
    Ok((row, raw))
}

/// Read-time totals retain scale-15 prices until each complete wire view is projected.
#[derive(Default)]
struct UsageRollup {
    usage: UsageBreakdown,
    exact: i128,
    class_exact: std::collections::BTreeMap<String, i128>,
}

impl UsageRollup {
    fn add(&mut self, row: &Self) -> Result<(), AdminError> {
        self.usage.requests = self
            .usage
            .requests
            .checked_add(row.usage.requests)
            .ok_or_else(|| rollup_refused("the request rollup left the range"))?;
        self.exact = self
            .exact
            .checked_add(row.exact)
            .ok_or_else(|| rollup_refused("the exact spend rollup left the range"))?;
        for (class, usage) in &row.usage.classes {
            let into = self.usage.classes.entry(class.clone()).or_default();
            into.count = into
                .count
                .checked_add(usage.count)
                .map_err(|_| rollup_refused("the class count rollup left the range"))?;
        }
        for (class, exact) in &row.class_exact {
            let into = self.class_exact.entry(class.clone()).or_default();
            *into = into
                .checked_add(*exact)
                .ok_or_else(|| rollup_refused("the exact class cost rollup left the range"))?;
        }
        Ok(())
    }

    fn project(mut self) -> Result<UsageBreakdown, AdminError> {
        self.usage.spend_micros = busbar_kernel::cost::Money::of_exact(self.exact)
            .micros_i64()
            .map_err(|e| usage_refusal("usage.price", &e))?;
        for (class, exact) in self.class_exact {
            self.usage.classes.entry(class).or_default().cost =
                busbar_kernel::cost::Money::of_exact(exact)
                    .micros_i64()
                    .map_err(|e| usage_refusal("usage.price", &e))?;
        }
        Ok(self.usage)
    }
}

fn plugin_fips_view(
    fips: &busbar_contract::plugin_rows::FipsClassification,
) -> crate::v1::contract::PluginFipsView {
    crate::v1::contract::PluginFipsView {
        status: fips.status.as_str(),
        compliant: fips.status.is_compliant(),
        notice: fips.reason.clone(),
    }
}

fn fill_registry_fips(
    rows: &mut [PluginView],
    registry: &dyn busbar_contract::plugin_rows::PluginRows,
) {
    for view in rows {
        if view.fips.is_some() {
            continue;
        }
        if let Some(fips) = registry.fips_status(&view.name) {
            view.fips = Some(plugin_fips_view(&fips));
        }
    }
}

fn built_in_fips_view(
    name: &str,
    admission: Option<&dyn PluginAdmission>,
) -> Option<crate::v1::contract::PluginFipsView> {
    if let Some(fips) = admission.and_then(|a| a.built_in_fips_classification(name)) {
        return Some(plugin_fips_view(&fips));
    }
    if busbar_contract::plugin_rows::is_fips_backend() {
        return Some(crate::v1::contract::PluginFipsView {
            status: busbar_contract::plugin_rows::FipsStatus::FipsVerified.as_str(),
            compliant: true,
            notice: None,
        });
    }
    None
}

/// The store catalog's compiled-in rows: the root's admitted compiled-in MIN-3 images of kind store.
fn linked_store_rows() -> Vec<PluginView> {
    busbar_kernel::preflight::root_rows()
        .linked_images
        .iter()
        .filter(|image| image.kind == "store")
        .map(|image| PluginView::basic(image.identity.clone(), "store", "compiled-in", None, None))
        .collect()
}

pub(super) fn linked_plugin_view(
    row: busbar_contract::plugin_rows::Row,
    kind: &'static str,
) -> PluginView {
    let (schema_url, schema_error) =
        manifest_schema_url_and_error(&row.name, row.settings_schema.as_deref());
    let mut view = PluginView::basic(row.name, kind, "compiled-in", None, None);
    view.has_schema = schema_url.is_some();
    view.schema_url = schema_url;
    view.schema_error = schema_error;
    view.version = Some(row.version);
    view.interface_version = Some(row.abi_version);
    view.valid = Some(true);
    match row.trust {
        busbar_contract::plugin_rows::Trust::Trusted { publisher, .. } => {
            view.trust = Some(crate::v1::contract::PluginTrustView::from_verification(
                false,
                "trusted",
                &Default::default(),
            ));
            view.publisher = Some(publisher);
        }
        busbar_contract::plugin_rows::Trust::Allowed { .. } => {
            view.trust = Some(crate::v1::contract::PluginTrustView::from_verification(
                false,
                "unverified",
                &Default::default(),
            ))
        }
    }
    view
}

fn rollup_refused(error: &'static str) -> AdminError {
    diag_error!(
        ADMIN_STORE_OPERATION_FAILED,
        operation = "usage.price",
        error = error,
        "admin store operation failed"
    );
    AdminError::Internal
}

/// The validate unit, behind the plugin scan gate: phase 1 over `plugins` (the body's policy with
/// the server's directory and the Store's pins), the body typed under that grammar, then the same
/// operator-file-policy pre-check and configuration checks apply runs. `Ok(Err(_))` is the
/// operator-file-policy refusal.
fn validate_config_blocking(
    config: serde_json::Value,
    defs: std::collections::HashMap<String, busbar_kernel::config::ProviderDef>,
    parse: crate::v1::json::BodyParser,
    plugins: busbar_kernel::config::PluginsCfg,
    rules: &std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>,
    reference: std::sync::Arc<busbar_kernel::config::OperatorFileDefs>,
) -> Result<Result<ConfigValidateView, AdminError>, AdminError> {
    let grammar = super::phase_one(
        &plugins,
        &std::collections::BTreeMap::new(),
        busbar_kernel::config::grammar::Fetch::None,
        "config.validate",
        rules.as_ref(),
    )?;
    let mut deploy = crate::v1::json::typed_body(config, grammar.grammar(), parse)?;
    grammar
        .attach(&mut deploy)
        .map_err(AdminError::Validation)?;
    // A dry run never says yes to what apply refuses: the same pre-check, status and text.
    if let Some(refusal) =
        crate::v1::json::config_body_refusal(&deploy, &reference, "config.validate")
    {
        return Ok(Err(refusal));
    }
    let mut root = match busbar_kernel::config::resolve(&deploy, &defs) {
        Ok(root) => root,
        Err(errors) => return Ok(Ok(ConfigValidateView { ok: false, errors })),
    };
    // A body is held to the running generation's disk reference (OPERATOR-FROM-ADMITTED-AUTH §3.6.1).
    root.operator_file_defs = Some(reference);

    let root_rules = |c: &busbar_kernel::config::RootCfg| rules.check(c);
    let checked = busbar_kernel::config_validate::check(
        &root,
        busbar_kernel::config_validate::Check {
            plugins: &plugins,
            unset_env_vars: &[],
            root: &root_rules,
            fetch: None,
            resolve_builtins: false,
            secret_axis: busbar_kernel::config::secret::live_axis(),
        },
    );
    let ok = checked.is_ok();
    let errors = match checked {
        Ok(_) => Vec::new(),
        Err(busbar_kernel::config_validate::Refusal::Config(errors)) => errors,
        Err(
            busbar_kernel::config_validate::Refusal::Root(e)
            | busbar_kernel::config_validate::Refusal::Plugins(e)
            | busbar_kernel::config_validate::Refusal::Unresolved(e),
        ) => vec![e],
    };
    Ok(Ok(ConfigValidateView { ok, errors }))
}

fn read_guarded_archive(
    dir: &Path,
    file: &str,
    expected: Option<&str>,
    cap: u64,
) -> Result<Vec<u8>, AdminError> {
    let missing = || {
        if expected.is_some() {
            AdminError::Conflict("plugin archive preimage changed or is missing".into())
                .declared(Cond::ArchiveChanged)
        } else {
            AdminError::not_found(format!("plugin `{file}`"))
        }
    };
    // `file` is admin-API input (a validated bare name); it opens only as a regular file inside
    // the operator-configured plugins dir, never through a link.
    let archive = match ConfinedRoot::new(dir).and_then(|root| root.open(file)) {
        Ok(archive) => archive,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(missing()),
        Err(error) => return Err(plugin_path_refused(file, error)),
    };
    if !archive.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(missing());
    }
    read_bounded(archive, cap)
        .map_err(|error| AdminError::Validation(format!("cannot read plugin `{file}`: {error}")))
}

/// `file` (admin-API input, already a validated bare name) confined to the operator-configured
/// plugins dir: refused when it resolves through or to a link.
fn confined_plugin_path(dir: &Path, file: &str) -> Result<PathBuf, AdminError> {
    ConfinedRoot::new(dir)
        .and_then(|root| root.resolve(file))
        .map_err(|error| plugin_path_refused(file, error))
}

fn plugin_path_refused(file: &str, error: ConfinedPathError) -> AdminError {
    if error.kind() == std::io::ErrorKind::NotFound {
        return AdminError::not_found(format!("plugin `{file}`"));
    }
    AdminError::Validation(format!(
        "plugin `{file}` must be a regular file inside the plugins directory: {error}"
    ))
}

fn check_archive_preimage(expected: Option<&str>, bytes: &[u8]) -> Result<(), AdminError> {
    if expected.is_some_and(|expected| expected != busbar_contract::redacted::sha256_hex(bytes)) {
        return Err(
            AdminError::Conflict("plugin archive preimage changed or is missing".into())
                .declared(Cond::ArchiveChanged),
        );
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Plugin archive reads on this thread (WASTE-CORE-LIFECYCLE W7 count tests).
    pub(super) static ARCHIVE_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Read `file` from `dir` (an archive name the admission inventory listed there), confined to
/// `dir` and bounded by `cap`.
pub(super) fn read_archive_bounded(dir: &Path, file: &str, cap: u64) -> std::io::Result<Vec<u8>> {
    read_bounded(ConfinedRoot::new(dir)?.open(file)?, cap)
}

/// Read an already-opened (confined) archive handle, bounded by `cap`.
pub(super) fn read_bounded(archive: std::fs::File, cap: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    #[cfg(test)]
    ARCHIVE_READS.with(|reads| reads.set(reads.get() + 1));
    let mut bytes = Vec::new();
    archive
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "plugin archive exceeds the admission size cap",
        ));
    }
    Ok(bytes)
}

fn archive_path_segment(file: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for byte in file.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            write!(&mut encoded, "%{byte:02X}").expect("writing to String cannot fail");
        }
    }
    encoded
}

#[cfg(test)]
mod exact_usage_rollup_tests {
    use super::*;

    #[test]
    fn class_cost_and_overflow_are_projected_only_after_aggregation() {
        let row = UsageRollup {
            usage: UsageBreakdown {
                classes: std::collections::BTreeMap::from([(
                    "seconds".into(),
                    ClassUsage {
                        count: Count::parse("0.5").unwrap(),
                        cost: 0,
                    },
                )]),
                ..Default::default()
            },
            exact: 500_000_000,
            class_exact: std::collections::BTreeMap::from([("seconds".into(), 500_000_000)]),
        };
        let mut total = UsageRollup::default();
        total.add(&row).unwrap();
        total.add(&row).unwrap();
        let view = total.project().unwrap();
        assert_eq!(view.spend_micros, 1);
        assert_eq!(view.classes["seconds"].cost, 1);
        assert_eq!(view.classes["seconds"].count, Count::ONE);
        assert!(UsageRollup {
            exact: i128::MAX,
            ..Default::default()
        }
        .project()
        .is_err());
        let mut overflow = UsageRollup {
            exact: i128::MAX,
            ..Default::default()
        };
        assert!(overflow.add(&row).is_err());
    }
}

fn image_trust(
    manifest: &Stated,
    judged: &Judged,
    proof: &busbar_contract::plugin_rows::Verification,
) -> crate::v1::contract::PluginTrustView {
    let verdict = match judged {
        Judged::Trusted { .. } => "trusted",
        Judged::Allowed => "unverified",
        Judged::Rejected { .. } => "rejected",
    };
    crate::v1::contract::PluginTrustView::from_verification(
        manifest.signature_present,
        verdict,
        proof,
    )
}

#[cfg(test)]
mod linked_store_rows_tests {
    use super::*;

    /// A compiled-in native store (a `LINKED.images` row of kind store) is a compiled-in row of the store
    /// catalog under its identity; images of other kinds are not.
    #[test]
    fn a_compiled_in_native_store_is_listed_under_its_identity() {
        static IMAGES: std::sync::LazyLock<Vec<busbar_kernel::preflight::LinkedImage>> =
            std::sync::LazyLock::new(|| {
                vec![
                    busbar_kernel::preflight::LinkedImage {
                        identity: "busbar-store-memory".into(),
                        alias: "memory".into(),
                        kind: "store",
                        former_names: Vec::new(),
                    },
                    busbar_kernel::preflight::LinkedImage {
                        identity: "busbar-plane-models".into(),
                        alias: "models".into(),
                        kind: "plane",
                        former_names: Vec::new(),
                    },
                ]
            });
        busbar_kernel::preflight::publish_root_rows(busbar_kernel::preflight::RootInstall {
            linked_images: IMAGES.as_slice(),
            ..Default::default()
        });
        let rows = linked_store_rows();
        let named: Vec<(&str, &str, &str)> = rows
            .iter()
            .map(|row| (row.name.as_str(), row.r#type, row.loader))
            .collect();
        assert_eq!(named, [("busbar-store-memory", "store", "compiled-in")]);
    }
}

#[cfg(test)]
#[path = "tests/admission_refusal_reasons.rs"]
mod admission_refusal_reasons;
