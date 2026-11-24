// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub use super::overlay_native::{migration_rows, MigrationRows};
pub use super::overlay_store::OverlayStore;
use super::{ConfigMgmtCfg, DeployCfg, GroupCfg, HookCfg, RateEntryCfg, RootCfg, StoreCfg, TlsCfg};
use crate::diagnostics::{diag_error, CONFIG_OVERLAY_PATCH_UNPARSABLE};
use busbar_contract::plugin::Kind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const NO_WRITABLE_OVERLAY_MSG: &str = "config mutation refused: this busbar has no writable Store-backed config overlay (the config is locked, or it names no `store:`); edit config.yaml and reload";

/// A restart-only admin edit is admitted only when the restart that applies it can still read it.
/// On a Store whose durability is `Ephemeral` the restart that would apply `restart` is the same
/// event that erases it, so a non-empty `restart` is refused there. Pure and synchronous: no Store
/// I/O and no build. On a durable Store, or with nothing restart-only, it is `Ok`.
pub fn admit_restart_scoped(store: &OverlayStore, restart: &[String]) -> Result<(), String> {
    if restart.is_empty() || !store.is_ephemeral() {
        return Ok(());
    }
    Err(format!(
        "config mutation refused: {} take effect only on a process restart, and this busbar's configured \
         Store is in-memory (BUSBAR-8016), so the restart that applies them would also discard them. \
         Nothing was changed. Set them in config.yaml and restart, or configure a durable store first. \
         Settings that apply live may be sent without these paths.",
        restart.join(", ")
    ))
}

#[derive(Debug, Clone)]
pub struct OverlayResolution {
    pub locked: bool,
    pub enabled: bool,
}
pub fn resolve_backend(cfg: &ConfigMgmtCfg) -> OverlayResolution {
    OverlayResolution {
        locked: cfg.locked,
        enabled: !cfg.locked,
    }
}

pub const OVERLAY_VERSION: u32 = 2;
fn default_overlay_version() -> u32 {
    1
}
fn backend(value: Option<&OverlayStore>) -> Result<&OverlayStore, String> {
    value.ok_or_else(|| NO_WRITABLE_OVERLAY_MSG.to_string())
}
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct RootSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsCfg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_tls: Option<TlsCfg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_require_mtls: Option<bool>,
    /// A STORED overlay's 1.5.5 root rate card (rate history of the root key): read so every stored
    /// overlay still decodes, and applied to the rate card of the plane declaring the 1.5.5 classes
    /// (RootSettings' apply-to-deploy step). A new admin write refuses it (ROOT-TERM-CUT: the
    /// rate card is that plane's `rate_card`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_card: Option<BTreeMap<String, RateEntryCfg>>,
    /// A STORED overlay's 1.5.5 root per-request fee: applied to the fees of the plane declaring
    /// the 1.5.5 classes, at the figure stored. A new admin write refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_request_fee: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<StoreCfg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<crate::config::patch::SecurityPatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<crate::config::patch::LimitsPatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advanced: Option<crate::config::patch::AdvancedPatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<crate::config::patch::HealthPatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<crate::config::patch::RoutingPatch>,
    /// The admin chain `PUT /api/v1/admin/admin-auth` set (provider names, in order): it wins over
    /// `config.yaml`'s `auth.admin_auth` on every read of the configuration (boot, reload, and the
    /// rebuild every admin change makes), so no later change can silently restore a chain the
    /// operator replaced. Written only by `PUT /admin-auth` (its lock-out guard and module check);
    /// `PUT /config/settings` refuses it. `DELETE /overlay/root` returns to `config.yaml`'s chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_auth: Option<Vec<String>>,
}
/// Root settings read through serde, by any caller (the admin `config/settings` body, the stored
/// overlay), decode with no grammar (SECRET-SHORTHAND-BOOT §3.7): they hold no secret reference
/// position, only settings bags, whose shorthand is read when the root is applied under the
/// grammar of the read it joins ([`apply_root_to_deploy`]). So the Store overlay decodes the same
/// whatever the live secret axis holds.
impl<'de> Deserialize<'de> for RootSettings {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        Self::deserialize_under(de, &busbar_contract::secret_ref::Sugars::default())
    }
}
impl RootSettings {
    /// Decode root settings reading the secret positions (`tls`, `admin_tls`) against `sugars`: the
    /// shorthand the running generation admits. An admin write is judged against its own
    /// generation, so `{file: …}` is accepted exactly when a secret module declares `file`.
    pub fn deserialize_under<'de, D: serde::Deserializer<'de>>(
        de: D,
        sugars: &busbar_contract::secret_ref::Sugars,
    ) -> Result<Self, D::Error> {
        struct Written(RootSettings);
        impl<'de> Deserialize<'de> for Written {
            fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                RootSettings::deserialize(de).map(Written)
            }
        }
        busbar_contract::secret_ref::context::deserialize::<Written, _>(de, sugars)
            .map(|written| written.0)
    }
}
impl RootSettings {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize, F1: Serialize, F2: Serialize> {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            listen: &'a Option<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            tls: Option<F0>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            admin_listen: &'a Option<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            admin_tls: Option<F1>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            admin_require_mtls: &'a Option<bool>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            rate_card: &'a Option<BTreeMap<String, RateEntryCfg>>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            per_request_fee: &'a Option<i64>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            store: Option<F2>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            security: &'a Option<crate::config::patch::SecurityPatch>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            limits: &'a Option<crate::config::patch::LimitsPatch>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            advanced: &'a Option<crate::config::patch::AdvancedPatch>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            health: &'a Option<crate::config::patch::HealthPatch>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            routing: &'a Option<crate::config::patch::RoutingPatch>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            admin_auth: &'a Option<Vec<String>>,
        }
        View {
            listen: &self.listen,
            tls: self.tls.as_ref().map(|value| value.authoring(seal)),
            admin_listen: &self.admin_listen,
            admin_tls: self.admin_tls.as_ref().map(|value| value.authoring(seal)),
            admin_require_mtls: &self.admin_require_mtls,
            rate_card: &self.rate_card,
            per_request_fee: &self.per_request_fee,
            store: self.store.as_ref().map(|value| value.authoring(seal)),
            security: &self.security,
            limits: &self.limits,
            advanced: &self.advanced,
            health: &self.health,
            routing: &self.routing,
            admin_auth: &self.admin_auth,
        }
    }
}

impl RootSettings {
    /// The plane a stored root rate card and fee belong to: the one plane declaring the 1.5.5 classes
    /// (`D_LEGACY_CLASS`, the registry's fallback plane), `None` when this root stores neither.
    /// A stored fee below 0, or a rate card or fee with no such plane, is refused naming the setting.
    fn legacy_rate_card_plane(&self) -> Result<Option<&'static str>, String> {
        if self.rate_card.is_none() && self.per_request_fee.is_none() {
            return Ok(None);
        }
        if let Some(fee) = self.per_request_fee.filter(|fee| *fee < 0) {
            return Err(format!(
                "the stored overlay's per_request_fee must be >= 0 (got {fee}); a negative fee \
                 would credit every request"
            ));
        }
        crate::plane_driver::registry::plane_decls()
            .iter()
            .find(|d| d.fallback)
            .map(|d| Some(d.key))
            .ok_or_else(|| {
                "the stored overlay carries a 1.5.5 root rate_card or per_request_fee, and no \
                 admitted plane declares the 1.5.5 usage classes to carry them; install that \
                 plane, or clear the overlay's root settings"
                    .to_owned()
            })
    }
}

/// A stored root rate card in the rate card's 1.6.0 form: each 1.5.5 lane's four `*_utok` tiers as `units`
/// at the exact nano-unit rate the rate card holds them by (a lane already pricing its token classes by
/// `units` is kept). A rate the rate card cannot hold is refused naming its lane and tier, never
/// rounded.
fn units_rate_card(
    rate_card: &BTreeMap<String, RateEntryCfg>,
) -> Result<BTreeMap<String, RateEntryCfg>, String> {
    rate_card
        .iter()
        .map(|(lane, entry)| {
            if entry.prices_tokens_by_units() {
                return Ok((lane.clone(), entry.clone()));
            }
            let mut units = entry.units.clone();
            for (class, nanos) in entry.raw_tier_rates().units() {
                let nanos = nanos.ok_or_else(|| {
                    format!(
                        "the stored overlay's rate_card['{lane}'].{class}_utok is a rate \
                         the rate card cannot hold (a non-zero rate is a whole number of \
                         nano-units; it is never rounded)"
                    )
                })?;
                units.insert(
                    class.to_owned(),
                    busbar_kernel_ledger::cost::UnitRate::from_nanos(nanos),
                );
            }
            Ok((
                lane.clone(),
                RateEntryCfg {
                    units,
                    ..RateEntryCfg::default()
                },
            ))
        })
        .collect()
}

impl RootSettings {
    pub fn is_empty(&self) -> bool {
        let RootSettings {
            listen,
            tls,
            admin_listen,
            admin_tls,
            admin_require_mtls,
            rate_card,
            per_request_fee,
            store,
            security,
            limits,
            advanced,
            health,
            routing,
            admin_auth,
        } = self;
        listen.is_none()
            && tls.is_none()
            && admin_listen.is_none()
            && admin_tls.is_none()
            && admin_require_mtls.is_none()
            && rate_card.is_none()
            && per_request_fee.is_none()
            && store.is_none()
            && security.is_none()
            && limits.is_none()
            && advanced.is_none()
            && health.is_none()
            && routing.is_none()
            && admin_auth.is_none()
    }

    pub fn apply_to_deploy(&self, deploy: &mut DeployCfg) {
        let RootSettings {
            listen,
            tls,
            admin_listen,
            admin_tls,
            admin_require_mtls,
            rate_card,
            per_request_fee,
            store,
            security,
            limits,
            advanced,
            health,
            routing,
            admin_auth,
        } = self;
        // The stored chain replaces the file's. `PUT /admin-auth` stores one only over an `auth:`
        // block; a file that has since dropped its block keeps the boot default chain.
        if let (Some(chain), Some(auth)) = (admin_auth, deploy.auth.as_mut()) {
            auth.admin_auth.clone_from(chain);
        }
        if let Some(v) = listen {
            deploy.listen.clone_from(v);
            deploy.listen_explicit = true;
        }
        if tls.is_some() {
            deploy.tls.clone_from(tls);
            // #359 SEC-L1: an overlay TLS wins; the file's plaintext acceptance is inert (warned, not refused).
            crate::config::listener_acceptance::supersede(
                deploy,
                &crate::config::listener_acceptance::DATA,
            );
        }
        if let Some(v) = admin_listen {
            deploy.admin_listen.clone_from(v);
        }
        if admin_tls.is_some() {
            deploy.admin_tls.clone_from(admin_tls);
            // #359 SEC-L1: an overlay TLS wins; the file's plaintext acceptance is inert (warned, not refused).
            crate::config::listener_acceptance::supersede(
                deploy,
                &crate::config::listener_acceptance::ADMIN,
            );
        }
        if let Some(v) = admin_require_mtls {
            deploy.admin_require_mtls = *v;
        }
        // The stored 1.5.5 rate card and fee land on the plane declaring the 1.5.5 classes; with no such
        // plane they stay unapplied here and [`apply_root_to_deploy`] refuses them.
        if let Ok(Some(plane)) = self.legacy_rate_card_plane() {
            if let Some(stored) = rate_card {
                if let Ok(sheet) = units_rate_card(stored) {
                    deploy.plane_rate_cards.insert(plane.to_owned(), sheet);
                }
            }
            if let Some(fee) = per_request_fee {
                deploy
                    .plane_fees
                    .entry(plane.to_owned())
                    .or_default()
                    .per_request = *fee;
            }
        }
        if store.is_some() {
            deploy.store.clone_from(store);
        }

        if let Some(v) = security {
            v.apply(deploy.security.get_or_insert_with(Default::default));
        }
        if let Some(v) = limits {
            v.apply(&mut deploy.limits);
        }
        if let Some(v) = advanced {
            v.apply(&mut deploy.advanced);
            // A stored or submitted patch may still name a moved key: carry it to its home.
            deploy.carry_moved();
        }

        if let Some(v) = health {
            v.apply(&mut deploy.health);
        }
        if let Some(v) = routing {
            v.apply(&mut deploy.routing);
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlaySection {
    Hooks,
    Groups,
    /// The single-value config sections (`RootSettings`) — the 1.5.0 full-config coverage slice.
    Root,
    /// The per-plugin ROLLBACK version pins (1.5.0). Clearing it drops every explicit rollback pin,
    /// restoring the base-config `plugins.min_versions` floors — the plugins then upgrade back to their
    /// current artifacts on the next (re)load.
    PluginVersions,
    /// ONE named-DEFINITION map (`identity-providers:` / `export:`, and whatever
    /// [`NamedMapSection`](crate::config::named_map::NamedMapSection) gains next). Clearing it
    /// discards every API-applied definition in THAT map and reverts it to `config.yaml` truth,
    /// leaving the other maps alone — the same granularity the CRUD that writes them is served at.
    ///
    /// This variant did not exist until 1.5.4, and its absence was a shipped functional gap: the
    /// `named_maps` overlay section was durable and API-writable with no way to revert it, so
    /// `DELETE /api/v1/admin/overlay/identity-providers` answered `400 unknown overlay section`
    /// while the docs listed the section set as COMPLETE.
    NamedMap(crate::config::named_map::NamedMapSection),
}

impl OverlaySection {
    pub fn all() -> Vec<OverlaySection> {
        let mut out = vec![
            OverlaySection::Groups,
            OverlaySection::Hooks,
            OverlaySection::Root,
            OverlaySection::PluginVersions,
        ];
        out.extend(
            crate::config::named_map::NamedMapSection::sections()
                .into_iter()
                .map(OverlaySection::NamedMap),
        );
        out
    }

    pub fn parse(s: &str) -> Option<Self> {
        OverlaySection::all().into_iter().find(|v| v.as_str() == s)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            OverlaySection::Hooks => Kind::Hook.root(),
            OverlaySection::Groups => "groups",
            OverlaySection::Root => "root",
            OverlaySection::PluginVersions => "plugin_versions",
            OverlaySection::NamedMap(s) => s.key(),
        }
    }

    pub fn valid_names() -> String {
        OverlaySection::all()
            .iter()
            .map(|s| format!("`{}`", s.as_str()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The persisted overlay document: the API-applied hook registry + global-hook wiring, plus TOMBSTONES
/// (`deleted`) — hooks removed via the API that must be subtracted from base config at boot. Tombstones
/// are what let the additive `base + overlay` scheme express a DELETION (an additive merge alone cannot
/// remove a base-defined hook).
#[derive(Debug, Clone, Deserialize)]
pub struct OverlayDoc {
    /// Overlay schema version (see `OVERLAY_VERSION`). Absent in a pre-versioning overlay -> `1`.
    #[serde(default = "default_overlay_version")]
    pub version: u32,
    /// Lowest-precedence document edits, composed with the operator file before the boot parser.
    /// Existing typed overlays continue to win. Version 2 refuses replay by an older reader rather
    /// than allowing it to silently ignore persisted document edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_patch: Option<super::document_patch::DocumentPatch>,
    /// Catalog edits use the same guarded carrier and the providers.yaml boot grammar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub providers_patch: Option<super::document_patch::DocumentPatch>,
    #[serde(default)]
    pub hooks: HashMap<String, HookCfg>,
    #[serde(default)]
    pub global_hooks: Vec<String>,
    #[serde(default)]
    pub deleted: Vec<String>,
    /// API-applied `groups:` entries (the second section on the spine). An overlay group with a base
    /// group's name WINS at merge (last-applied definition), matching hook semantics.
    #[serde(default)]
    pub groups: BTreeMap<String, GroupCfg>,
    /// Group tombstones — groups deleted via the API, subtracted from base config at boot.
    #[serde(default)]
    pub deleted_groups: Vec<String>,
    /// The `root` section (1.5.0 full-config coverage): API-set single-value config overrides
    /// (`listen`/`tls`/`store`/`security`/`limits`/…). `None` = no root override (base
    /// `config.yaml` stands). Applied at the `DeployCfg` level BEFORE `resolve` — see
    /// `RootSettings::apply_to_deploy`. No tombstones: a single-value field is present-or-absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<RootSettings>,
    /// The `plugin_versions` section (1.5.0 rollback-friendly versioning): per-plugin VERSION PINS an
    /// operator set via an EXPLICIT, authenticated, audited rollback (`POST
    /// /api/v1/admin/plugins/rollback`). Maps a plugin's manifest `name` -> the version the operator
    /// deliberately pinned it to. This is DISTINCT from `plugins.min_versions` (the base-config
    /// anti-downgrade FLOOR): a pin LOWERS the effective floor for THAT plugin to the pinned version so
    /// the prior artifact re-loads, and it does so ONLY because a human took an explicit, audited
    /// action — an automatic/silent replay of an old artifact never consults this map and still faces
    /// the full floor. See `PluginsCfg::to_policy_with_pins`. Empty (`{}`, the default) = no pins, the
    /// base floors stand unchanged. No tombstones: a pin is present-or-absent.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub plugin_versions: BTreeMap<String, String>,
    /// The `named_maps` section (1.5.3 universal named-DEFINITION pattern): API-applied entries of
    /// EVERY named map the generic admin CRUD serves, keyed `section key → entry name → the raw
    /// definition document` (`identity-providers`, `export`, and each plane's named-definition map
    /// under its root term).
    ///
    /// The definition is stored RAW (`serde_json::Value`) ON PURPOSE. It is re-parsed into its typed,
    /// `deny_unknown_fields` config struct on every apply
    /// ([`crate::config::named_map::NamedMapSection::insert`]), which means (a) a new section needs no
    /// new overlay field and no `Serialize` derive on a config struct that is otherwise
    /// deserialize-only, and (b) the bytes a restart replays are byte-identical to the definition the
    /// operator PUT — the overlay cannot silently normalize a definition into a different one.
    ///
    /// NO TOMBSTONES, deliberately: the API refuses to write over a BASE-config-defined entry at all
    /// (409 `conflict`, edit config.yaml), so overlay names and base names are disjoint and a
    /// deletion is expressible as a plain removal from this map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub named_maps: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
}
impl OverlayDoc {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize, F1: Serialize> {
            version: &'a u32,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            document_patch: &'a Option<super::document_patch::DocumentPatch>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            providers_patch: &'a Option<super::document_patch::DocumentPatch>,
            hooks: F0,
            global_hooks: &'a Vec<String>,
            deleted: &'a Vec<String>,
            groups: &'a BTreeMap<String, GroupCfg>,
            deleted_groups: &'a Vec<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            root: Option<F1>,
            #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
            plugin_versions: &'a BTreeMap<String, String>,
            #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
            named_maps: &'a BTreeMap<String, BTreeMap<String, serde_json::Value>>,
        }
        View {
            version: &self.version,
            document_patch: &self.document_patch,
            providers_patch: &self.providers_patch,
            hooks: self
                .hooks
                .iter()
                .map(|(name, value)| (name, value.authoring(seal)))
                .collect::<HashMap<_, _>>(),
            global_hooks: &self.global_hooks,
            deleted: &self.deleted,
            groups: &self.groups,
            deleted_groups: &self.deleted_groups,
            root: self.root.as_ref().map(|value| value.authoring(seal)),
            plugin_versions: &self.plugin_versions,
            named_maps: &self.named_maps,
        }
    }
}

impl Default for OverlayDoc {
    fn default() -> Self {
        Self {
            version: default_overlay_version(),
            document_patch: None,
            providers_patch: None,
            hooks: HashMap::new(),
            global_hooks: Vec::new(),
            deleted: Vec::new(),
            groups: BTreeMap::new(),
            deleted_groups: Vec::new(),
            root: None,
            plugin_versions: BTreeMap::new(),
            named_maps: BTreeMap::new(),
        }
    }
}

impl OverlayDoc {
    pub fn clear_section(&mut self, section: OverlaySection) {
        let OverlayDoc {
            hooks,
            global_hooks,
            deleted,
            groups,
            deleted_groups,
            root,
            plugin_versions,
            named_maps,

            version: _,
            document_patch: _,
            providers_patch: _,
        } = self;
        match section {
            OverlaySection::Hooks => {
                hooks.clear();
                global_hooks.clear();
                deleted.clear();
            }
            OverlaySection::Groups => {
                groups.clear();
                deleted_groups.clear();
            }
            OverlaySection::Root => {
                *root = None;
            }
            OverlaySection::PluginVersions => {
                plugin_versions.clear();
            }

            OverlaySection::NamedMap(s) => {
                named_maps.remove(s.key());
            }
        }
    }

    pub fn section_is_empty(&self, section: OverlaySection) -> bool {
        match section {
            OverlaySection::Hooks => {
                self.hooks.is_empty() && self.global_hooks.is_empty() && self.deleted.is_empty()
            }
            OverlaySection::Groups => self.groups.is_empty() && self.deleted_groups.is_empty(),
            OverlaySection::Root => self.root.as_ref().is_none_or(RootSettings::is_empty),
            OverlaySection::PluginVersions => self.plugin_versions.is_empty(),

            OverlaySection::NamedMap(s) => self
                .named_maps
                .get(s.key())
                .is_none_or(std::collections::BTreeMap::is_empty),
        }
    }
}

pub enum OverlayReadState {
    Absent,
    Loaded(Box<OverlayDoc>),
    Unreadable,
    VersionTooNew(u32),
}
/// Classify a current Store overlay without applying historical conversion.
pub fn classify_bytes(bytes: Option<Vec<u8>>) -> OverlayReadState {
    let Some(bytes) = bytes else {
        return OverlayReadState::Absent;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return OverlayReadState::Unreadable;
    };
    if let Some(version) = value.get("version").and_then(serde_json::Value::as_u64) {
        if version > u64::from(OVERLAY_VERSION) {
            return OverlayReadState::VersionTooNew(u32::try_from(version).unwrap_or(u32::MAX));
        }
    }
    match serde_json::from_value(value) {
        Ok(doc) => OverlayReadState::Loaded(Box::new(doc)),
        Err(_) => OverlayReadState::Unreadable,
    }
}
#[cfg(test)]
pub fn from_state(hooks: &HashMap<String, HookCfg>, global_hooks: &[String]) -> OverlayDoc {
    OverlayDoc {
        hooks: hooks.clone(),
        global_hooks: global_hooks.to_vec(),
        deleted: Vec::new(),
        ..Default::default()
    }
}

/// The overlay's root settings and pre-resolve sections, applied to `deploy` under the grammar it
/// was read under (SECRET-SHORTHAND-BOOT §3.7, §3.11). A stored definition whose parse fails
/// because of that grammar (a shorthand no module the read admits declares) refuses the read.
pub fn apply_root_to_deploy(deploy: &mut DeployCfg, doc: &OverlayDoc) -> Result<(), String> {
    if let Some(root) = &doc.root {
        // A stored root rate card or fee that no plane can carry, or a rate card rate it cannot hold, is
        // refused, never dropped (migrate never refuses what it can carry; this it cannot).
        root.legacy_rate_card_plane()?;
        if let Some(rate_card) = &root.rate_card {
            units_rate_card(rate_card)?;
        }
        root.apply_to_deploy(deploy);
        // The stored root's settings bags are read under this read's grammar: record their words.
        if let Some(store) = root.store.as_ref() {
            record_bag(deploy, &store.settings);
        }
    }
    apply_pre_resolve_sections(deploy, doc)
}

/// Record the words a stored settings bag may hold into the read `deploy` carries (§3.8).
fn record_bag(deploy: &mut DeployCfg, settings: &busbar_contract::plugin_settings::Settings) {
    let words = busbar_contract::secret_ref::context::UsedWords::default();
    settings.record_words(&words);
    let mut used = super::grammar::Used::default();
    used.absorb(words);
    deploy.grammar.record(&used);
}

pub fn apply_plugin_versions_to_deploy(deploy: &mut DeployCfg, doc: &OverlayDoc) {
    apply_plugin_versions(&mut deploy.plugins, &doc.plugin_versions);
}

/// Hold a `plugins:` block to the Store's version pins (the floors a rollback moved).
pub fn apply_plugin_versions(plugins: &mut super::PluginsCfg, pins: &BTreeMap<String, String>) {
    for (name, pinned) in pins {
        plugins.min_versions.insert(name.clone(), pinned.clone());
        plugins
            .first_party_floors
            .insert(name.clone(), pinned.clone());
    }
}

pub fn apply_named_maps_to_deploy(deploy: &mut DeployCfg, doc: &OverlayDoc) -> Result<(), String> {
    use crate::config::named_map::NamedMapSection;
    for section in NamedMapSection::sections() {
        let Some(entries) = doc.named_maps.get(section.key()) else {
            continue;
        };
        for (name, def) in entries {
            if let Err(e) = section.insert(deploy, name, def) {
                // A definition that no longer parses because its read does not admit the module
                // that declares its shorthand is refused, never skipped: applying the rest would
                // run without it, silently (§3.11). Every other parse failure keeps the skip.
                if e.contains(busbar_contract::secret_ref::context::UNDECLARED_MARKER) {
                    return Err(format!(
                        "the config overlay's `{}.{name}` definition cannot be read under this \
                         configuration's plugins: block: {e}. Restore the module that declares the \
                         word, or edit or remove the definition (a boot recovers with \
                         --config-only)",
                        section.key()
                    ));
                }
                diag_error!(
                    CONFIG_OVERLAY_PATCH_UNPARSABLE,
                    section = section.key(), entry = %name, error = %e,
                    "config overlay holds a `{}` definition this binary cannot parse; it is NOT \
                     applied (edit or remove it, then reload)",
                    section.key()
                );
                continue;
            }
            // Provenance for the operator file policy (OPERATOR-FROM-ADMITTED-AUTH §3.5): an
            // operator-backed definition the overlay holds is refused by `config_validate`.
            if matches!(section, NamedMapSection::IdentityProviders)
                && deploy
                    .identity_providers
                    .get(name)
                    .is_some_and(crate::config::operator_file::operator_backed)
                && !deploy.operator_overlay_names.contains(name)
            {
                deploy.operator_overlay_names.push(name.clone());
            }
        }
    }
    Ok(())
}

/// One overlay named-map definition this binary cannot parse: the parse ERROR plus the RAW stored
/// document, so the admin read can project the operator's own `module`/`settings` keys back at them
/// instead of showing an anonymous hole.
#[derive(Debug, Clone)]
pub struct UnparseableNamedDef {
    pub error: String,
    pub raw: serde_json::Value,
}

pub fn apply_pre_resolve_sections(deploy: &mut DeployCfg, doc: &OverlayDoc) -> Result<(), String> {
    // Plane/config references must see overlay-owned hooks during resolution, just as they
    // already see overlay-owned named definitions. The full HookCfg (including runtime-only
    // global/default fields) is installed by merge_into after resolution.
    for name in &doc.deleted {
        deploy.hooks.shift_remove(name);
    }
    for (name, hook) in &doc.hooks {
        if doc.deleted.contains(name) {
            continue;
        }
        record_bag(deploy, &hook.settings);
        deploy.hooks.insert(
            name.clone(),
            super::HookDefCfg {
                module: hook.plugin.clone(),
                settings: hook.settings.clone(),
                groups: hook.groups.clone(),
                phase: hook.phase.clone(),
                kind: Some(hook.kind),
                timeout_ms: Some(hook.timeout_ms),
                output_window_bytes: hook.output_window_bytes,
                on_error: hook.on_error.as_ref().map(|name| {
                    if super::hooks::on_error_terminal(name).is_some() {
                        super::OnErrorCfg::Terminal(name.clone())
                    } else {
                        super::OnErrorCfg::Hook(name.clone())
                    }
                }),
                on_empty: hook.on_empty.clone(),
                prompt: Some(hook.prompt),
                signals: hook.signals.clone(),
                user: Some(hook.user),
                priority: Some(hook.priority),
                insecure_transport: None,
                child_dispatch: hook.child_dispatch.clone(),
                expose_message: hook.expose_message,
            },
        );
    }
    apply_plugin_versions_to_deploy(deploy, doc);
    apply_named_maps_to_deploy(deploy, doc)
}
pub fn merge_into(cfg: &mut RootCfg, doc: OverlayDoc) {
    for (name, hook) in doc.hooks {
        cfg.hooks.insert(name, hook);
    }
    for g in doc.global_hooks {
        if !cfg.global_hooks.contains(&g) {
            cfg.global_hooks.push(g);
        }
    }

    for (name, group) in doc.groups {
        cfg.groups.insert(name, group);
    }

    for name in &doc.deleted {
        cfg.hooks.remove(name);
        cfg.global_hooks.retain(|g| g != name);
    }
    for name in &doc.deleted_groups {
        cfg.groups.remove(name);
    }
}

#[cfg(test)]
#[path = "tests/config_consolidation_tests.rs"]
mod config_consolidation_tests;

#[cfg(test)]
#[path = "tests/overlay_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/overlay_read_only_tests.rs"]
mod overlay_read_only_tests;

pub async fn persist_async(
    store: Option<&OverlayStore>,
    hooks: &HashMap<String, HookCfg>,
    global_hooks: &[String],
    deleted_add: Option<&str>,
    deleted_remove: Option<&str>,
    base_hook_names: &HashSet<String>,
) -> Result<(), String> {
    backend(store)?
        .update_async(|doc| {
            if let Some(name) = deleted_add {
                if !doc.deleted.iter().any(|n| n == name) {
                    doc.deleted.push(name.into());
                }
            }
            if let Some(name) = deleted_remove {
                doc.deleted.retain(|n| n != name);
            }
            // The installed registry includes base definitions. Preserve old durable overlaps
            // from this transaction's document, but never promote new base entries into it.
            doc.hooks
                .retain(|name, _| base_hook_names.contains(name) && hooks.contains_key(name));
            doc.hooks.extend(
                hooks
                    .iter()
                    .filter(|(name, _)| !base_hook_names.contains(*name))
                    .map(|(name, hook)| (name.clone(), hook.clone())),
            );
            doc.global_hooks = persisted_global_hooks(
                &doc.global_hooks,
                global_hooks,
                &doc.hooks,
                base_hook_names,
            );
            doc.deleted
                .retain(|name| !hooks.contains_key(name) && base_hook_names.contains(name));
        })
        .await
}

/// Store the admin chain `PUT /admin-auth` set in the overlay's root section, beside the root
/// settings already stored there, so every later read of the configuration builds it.
pub async fn persist_admin_auth_async(
    store: Option<&OverlayStore>,
    chain: &[String],
) -> Result<(), String> {
    backend(store)?
        .update_async(|doc| {
            doc.root.get_or_insert_with(Default::default).admin_auth = Some(chain.to_vec());
        })
        .await
}

pub async fn persist_groups_async(
    store: Option<&OverlayStore>,
    groups: &BTreeMap<String, GroupCfg>,
    deleted_add: Option<&str>,
    deleted_remove: Option<&str>,
    base_group_names: &HashSet<String>,
) -> Result<(), String> {
    backend(store)?
        .update_async(|doc| {
            if let Some(name) = deleted_add {
                if !doc.deleted_groups.iter().any(|n| n == name) {
                    doc.deleted_groups.push(name.into());
                }
            }
            if let Some(name) = deleted_remove {
                doc.deleted_groups.retain(|n| n != name);
            }
            doc.groups
                .retain(|name, _| base_group_names.contains(name) && groups.contains_key(name));
            doc.groups.extend(
                groups
                    .iter()
                    .filter(|(name, _)| !base_group_names.contains(*name))
                    .map(|(name, group)| (name.clone(), group.clone())),
            );
            doc.deleted_groups
                .retain(|name| !groups.contains_key(name) && base_group_names.contains(name));
        })
        .await
}

/// Keep durable base membership in its old slots, fill surviving API slots in current API order,
/// then append additional API entries. Current file wiring never supplies membership or order.
fn persisted_global_hooks(
    old: &[String],
    current: &[String],
    hooks: &HashMap<String, HookCfg>,
    base: &HashSet<String>,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let api: Vec<_> = current
        .iter()
        .filter(|name| {
            !base.contains(*name) && hooks.contains_key(*name) && seen.insert(name.as_str())
        })
        .collect();
    let members: HashSet<_> = api.iter().map(|name| name.as_str()).collect();
    let mut next_api = api.iter();
    let mut old_seen = HashSet::new();
    let mut result = Vec::new();
    for name in old {
        if !old_seen.insert(name.as_str()) {
            continue;
        }
        if base.contains(name) && hooks.contains_key(name) {
            result.push(name.clone());
        } else if members.contains(name.as_str()) {
            if let Some(next) = next_api.next() {
                result.push((*next).clone());
            }
        }
    }
    result.extend(next_api.map(|name| (*name).clone()));
    result
}

pub async fn persist_root_async(
    store: Option<&OverlayStore>,
    settings: &RootSettings,
) -> Result<(), String> {
    backend(store)?
        .update_async(|doc| {
            doc.root = if settings.is_empty() {
                None
            } else {
                Some(settings.clone())
            }
        })
        .await
}

pub async fn try_persist_plugin_versions_async(
    store: Option<&OverlayStore>,
    pins: &BTreeMap<String, String>,
) -> Result<(), String> {
    backend(store)?
        .update_async(|doc| doc.plugin_versions = pins.clone())
        .await
}

pub async fn clear_section_async(
    store: Option<&OverlayStore>,
    section: OverlaySection,
) -> Result<(), String> {
    backend(store)?
        .update_async(|doc| doc.clear_section(section))
        .await
}

pub async fn write_async(store: &OverlayStore, doc: &OverlayDoc) -> Result<(), String> {
    store.update_async(|current| *current = doc.clone()).await
}

pub async fn persist_named_map_async(
    store: Option<&OverlayStore>,
    section: crate::config::named_map::NamedMapSection,
    name: &str,
    def: Option<&serde_json::Value>,
) -> Result<(), String> {
    backend(store)?
        .update_async(|doc| match def {
            Some(value) => {
                doc.named_maps
                    .entry(section.key().into())
                    .or_default()
                    .insert(name.into(), value.clone());
            }
            None => {
                if let Some(entries) = doc.named_maps.get_mut(section.key()) {
                    entries.remove(name);
                    if entries.is_empty() {
                        doc.named_maps.remove(section.key());
                    }
                }
            }
        })
        .await
}

/// [`persist_named_map_async`] for callers on the JSON facade (#162): `def` is JSON text, parsed here, where the
/// overlay document's own value type lives, so a caller never names that type. Test support only.
#[cfg(any(test, feature = "test-support"))]
pub async fn persist_named_map_text_async(
    store: Option<&OverlayStore>,
    section: crate::config::named_map::NamedMapSection,
    name: &str,
    def: Option<&str>,
) -> Result<(), String> {
    let def = def
        .map(serde_json::from_str::<serde_json::Value>)
        .transpose()
        .map_err(|error| format!("the named-map definition is not JSON: {error}"))?;
    persist_named_map_async(store, section, name, def.as_ref()).await
}

pub async fn read_async(store: &OverlayStore) -> Option<OverlayDoc> {
    store.read_required_async().await.ok().flatten()
}

pub async fn read_state_async(store: &OverlayStore) -> OverlayReadState {
    read_state_with_revision_async(store).await.1
}

/// A revision of the exact desired bytes read from Store, independent of the installed App version.
/// The Store reader has already verified these bytes against its committed generation head.
pub async fn read_state_with_revision_async(
    store: &OverlayStore,
) -> (Option<String>, OverlayReadState) {
    match store.read_bytes_async().await {
        Ok(bytes) => {
            let revision = bytes
                .as_ref()
                .map(|bytes| hex::encode(crate::hashing::Sha256::digest(bytes)));
            (revision, classify_bytes(bytes))
        }
        Err(error) => {
            tracing::error!(%error, "config overlay Store read failed");
            (None, OverlayReadState::Unreadable)
        }
    }
}

pub async fn unparseable_named_map_entries_async(
    store: Option<&OverlayStore>,
    section: crate::config::named_map::NamedMapSection,
    grammar: &crate::config::Grammar,
) -> Result<BTreeMap<String, UnparseableNamedDef>, String> {
    let mut out = BTreeMap::new();
    let Some(doc) = (match store {
        Some(store) => store.read_required_async().await?,
        None => None,
    }) else {
        return Ok(out);
    };
    let Some(entries) = doc.named_maps.get(section.key()) else {
        return Ok(out);
    };
    for (name, def) in entries {
        if let Err(error) = section.validate_def(name, def, grammar) {
            out.insert(
                name.clone(),
                UnparseableNamedDef {
                    error,
                    raw: def.clone(),
                },
            );
        }
    }
    Ok(out)
}
