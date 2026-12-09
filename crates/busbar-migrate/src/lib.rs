// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The boot's one-time config migration (MIGRATE-ON-BOOT r42 §3).
//!
//! A config.yaml carries `config_version: N` as its first key. [`CONFIG_FORMAT`] is the format this
//! busbar reads; a file without the key is 1.5.x. The gateway's seam (`root/migrate.rs`) reads that
//! one field on every boot (`busbar_contract::upgrade::config_version`) and decides step 1 itself,
//! so a stamped boot enters no function of this crate. Only an unstamped file reaches its work:
//! [`plan`] reads and converts it in memory, through the 1.5.5 -> 1 step, and writes
//! nothing; the gateway then opens its instances, and [`write`] rewrites config.yaml in place,
//! once, with `config.yaml.1.5.5` kept byte-identical beside it. The gateway then re-executes
//! itself and boots stamped.
//!
//! Cold code: every entry point is `#[cold] #[inline(never)]` (the `migrate-size` job's anchor is
//! [`plan`]), and a stamped boot enters none of it.
//!
//! Separation (§7): YAML only through `busbar_contract::yaml`, digests only through
//! `busbar_contract::crypto`; no plugin loader, no store driver.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

mod absent_store;
mod operator_token;
pub use operator_token::{Operator, VALIDATE_DIGEST};
mod attempt;
mod body_cap;
mod catalog;
mod change;
pub use change::{Action, Change, Owner};
#[cfg(any(test, feature = "counted"))]
pub mod counted;
mod files;
mod former_builtins;
pub mod key_moves;
mod legacy_credentials;
pub mod value_moves;
pub use legacy_credentials::{Mark, MIGRATED};
mod legacy_markers;
mod listen;
mod lock;
mod migrate_1_6;
mod moves;
pub use moves::{
    Adopted, ExporterRoles, GroupPaths, InstalledExporter, KeysCarriers, LegacyPlane, LegacyReach,
    Moves,
};
mod operator_url_ports;
pub use operator_url_ports::{FetchPaths, SchemePort};
mod outbound_1_6;
mod private_reach;
pub use private_reach::{carried_instance_audit, Resolver};
mod provider_userinfo;
pub use outbound_1_6::{carried_provider_audit, CARRIED_PROVIDER_REASON};
mod overlay;
mod overlay_hooks;
pub mod patch;
pub mod records;
mod renamed_groups;
mod secret_instances;
mod settle;
mod steps;
mod templates;
pub use change::Grammar;

pub use attempt::{attempt_file, write_with_attempt, write_with_records, ATTEMPT_SUFFIX};
pub use files::check_recovery_key;
pub use overlay::{Selected, SelectedBy};
pub use settle::{
    apply_settled, section as core_cfg_section, write_secrets, write_secrets_with_key, Applied,
    BagPlacement, CoreCfg, SecretFile, Settled,
};

/// Count one entry of `$field` in a test build (§9 C1 (sz2)); nothing in a shipped one.
macro_rules! entered {
    ($field:ident) => {
        #[cfg(any(test, feature = "counted"))]
        crate::counted::enter(|entries| entries.$field += 1);
    };
}

pub use busbar_contract::upgrade::{CONFIG_FORMAT, MIGRATED_ENV, STAMP_KEY, UPGRADE_FIRST};

/// The backup beside config.yaml of an unstamped (1.5.5) start: its bytes, byte-identical, for a
/// rollback. A stamped start is kept as `.v<N>` ([`Plan::backup_path`]).
pub const BACKUP_SUFFIX: &str = ".1.5.5";
/// The most config.yaml bytes the migration reads.
pub const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
/// Default filename for a migrated providers catalog beside config.yaml. The upgrade
/// chooses another destination if the legacy source already uses this filename.
pub const CATALOG_FILE: &str = catalog::FILE;

/// The unstamped `--providers` refusal (§A3 1): 1.5.5 had no such flag, and the upgrade reads the
/// catalog 1.5.5 read.
pub const PROVIDERS_TEXT: &str = "this config predates 1.6.0; the one-time upgrade migrates the \
     providers catalog 1.5.5 read (BUSBAR_PROVIDERS, else `providers_file`, else providers.yaml \
     beside config.yaml); 1.5.5 had no --providers flag: boot once without it";

/// The upgrade report's one line on logging: 1.6.0 does not read `RUST_LOG`; the console filter
/// is `log:` in config.yaml (reloadable) or `--log <filter>` for one run.
pub const LOG_SURFACE_LINE: &str =
    "log filter: RUST_LOG is no longer read; set `log: <filter>` in \
     config.yaml (reloadable, default info) or pass `--log <filter>` for one run";

/// Why the migration refused. Every text starts with its word and identifies a completed replacement when its directory sync failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// config.yaml carries a `config_version` above [`CONFIG_FORMAT`].
    Newer { found: u64 },
    /// The re-executed image found no stamp (no loop).
    Verify,
    /// The patch writer could not keep the operator's text at a path (a proof failed); VERIFY.
    Authored(String),
    /// A shape no release this busbar upgrades from wrote: one older than 1.5.5 inside format 0
    /// ([`UPGRADE_FIRST`]), or a format below the window's floor
    /// (`busbar_contract::upgrade::OLDEST_FORMAT`), with the route `upgrade::window` computes.
    Unsupported(String),
    /// The config, its directory or the environment must change first.
    Config(String),
    /// Something else wrote config.yaml (or holds its directory) during the upgrade.
    LiveWriter(String),
    /// The 1.5.5 overlay carries a schema `version` above 1 (1.5.5 refused it too).
    NewerOverlay { path: String, found: u64 },
}

impl Refusal {
    /// The precise word the text starts with.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Newer { .. } | Self::NewerOverlay { .. } => "NEWER",
            Self::Verify | Self::Authored(_) => "VERIFY",
            Self::Unsupported(_) => "UNSUPPORTED",
            Self::Config(_) => "CONFIG",
            Self::LiveWriter(_) => "LIVE_WRITER",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Newer { found } => write!(
                f,
                "NEWER: config.yaml has `{STAMP_KEY}: {found}`, written by a newer busbar; this \
                 busbar reads `{STAMP_KEY}: {CONFIG_FORMAT}`. Boot the newer busbar, or restore the \
                 config.yaml this one wrote, which the newer busbar kept beside it as \
                 config.yaml{}",
                busbar_contract::upgrade::backup_suffix(CONFIG_FORMAT)
            ),
            Self::Verify => write!(
                f,
                "VERIFY: busbar re-executed itself after upgrading config.yaml, but the file it \
                 now reads has no `{STAMP_KEY}: {CONFIG_FORMAT}`; nothing more was written. Find \
                 what rewrote config.yaml during the upgrade, then boot again"
            ),
            Self::Authored(text) => write!(f, "VERIFY: {text}"),
            Self::Unsupported(text) => write!(f, "UNSUPPORTED: {text}"),
            Self::Config(text) => write!(f, "CONFIG: {text}"),
            Self::LiveWriter(text) => write!(f, "LIVE_WRITER: {text}"),
            Self::NewerOverlay { path, found } => write!(
                f,
                "NEWER: the 1.5.5 overlay {path} has `version: {found}`, written by a newer \
                 busbar (1.5.5 refused it too); boot the busbar that wrote it, or move the file \
                 aside to drop it; nothing was written"
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// The one field (`busbar_contract::upgrade::config_version`) as this crate's refusal.
pub(crate) fn read_version(text: &str) -> Result<u64, Refusal> {
    busbar_contract::upgrade::config_version(text).map_err(Refusal::Config)
}

/// Read config.yaml, bounded by [`MAX_CONFIG_BYTES`], as UTF-8.
///
/// # Errors
/// CONFIG naming the file when it cannot be read, is too large or is not UTF-8.
pub fn read_config(path: &Path) -> Result<String, Refusal> {
    entered!(other);
    files::read_bounded(path)
}

/// The external 32-byte recovery key used by RC1 and the standalone migrator.
pub use busbar_kernel::governance::at_rest::lifted::KEY_ENV as RECOVERY_KEY_FILE;

/// Restore the authenticated, original 1.5.5 configuration under the migration lock.
///
/// # Errors
/// Refuses missing, malformed, unauthenticated or newer-format backups, and a key inside a
/// directory that holds the configuration, before replacement.
pub fn restore_original(config: &Path, key: &Path) -> Result<(), Refusal> {
    let _held = lock::Held::take(config)?;
    files::check_recovery_key(config, key)?;
    let backup = backup_path(config);
    let original = files::original(&backup, key)?;
    let text = original.as_str();
    if !matches!(
        busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(text),
        Ok(busbar_contract::yaml::Value::Map(_) | busbar_contract::yaml::Value::Null)
    ) || read_version(text)? != 0
    {
        return Err(Refusal::Config(
            "rollback copy is not a 1.5.5 configuration".into(),
        ));
    }
    let overlay = overlay::recovery_plan(config, text, key)?;
    let fresh = files::create_like_at(&backup, config, text.as_bytes())?;
    if let Some(overlay) = overlay {
        if let Err(error) = overlay.publish() {
            let _ = std::fs::remove_file(&fresh);
            return Err(error);
        }
    }
    files::replace(&fresh, config)
}

/// The backup path beside `config` for an unstamped start: `config.yaml.1.5.5`.
#[must_use]
pub fn backup_path(config: &Path) -> PathBuf {
    entered!(other);
    files::sibling(config, BACKUP_SUFFIX)
}

/// The copy of `config` an upgrade from format `start` keeps, named for its start
/// (`busbar_contract::upgrade::backup_suffix`): `.1.5.5` unstamped, `.v<N>` stamped.
fn backup_of(config: &Path, start: u64) -> PathBuf {
    files::sibling(config, &busbar_contract::upgrade::backup_suffix(start))
}

/// The digest [`write_back`] compares: SHA-256 of config.yaml's bytes as step 1 read them.
#[must_use]
pub fn digest(text: &str) -> [u8; 32] {
    entered!(other);
    busbar_contract::crypto::sha256(text.as_bytes())
}

/// 1f (§A3 1f): the listener probe over the plan's resolved `listen` and `admin_listen`. Each
/// address is bound once and released; one another process holds (`EADDRINUSE`, retried every
/// second for 10 s) refuses LIVE_WRITER. Nothing is written.
///
/// # Errors
/// LIVE_WRITER naming the address in use.
#[cold]
#[inline(never)]
pub fn probe_listeners(addresses: &[&str]) -> Result<(), Refusal> {
    entered!(probe);
    listen::probe_within(addresses, listen::BOUND, listen::EVERY)
}

/// The boot's own strict parse of a planned document and the providers catalog it reads, both
/// interpolated as the boot interpolates them: `catalog` is the planned new catalog, `None` when
/// the catalog 1.5.5 read is kept as it is. `Err(text)` is the parse's refusal.
pub type Check<'a> = &'a dyn Fn(&str, Option<&str>) -> Result<(), String>;

/// The environment as the boot reads it: a variable's value, `None` when it is unset (or not
/// UTF-8).
pub type Env = fn(&str) -> Option<String>;

/// What the boot knows that config.yaml does not say (§3 1): built once by the seam from the
/// gateway's own installed state (no plugin or plane is named here), and kept in the plan so the
/// re-run at the write plans from the same facts.
#[derive(Clone)]
pub struct Facts {
    /// External custody for the authenticated rollback copy.
    pub recovery_key_file: Option<PathBuf>,
    /// The fallback plane's billable classes that it does not bill as a fee, without the reserved
    /// units: what a 1.5.5 `rate_card` lane, which billed them at nothing, must price (1d).
    pub open_units: Vec<String>,
    /// Every key the 1.6.0 providers catalog reads: the catalog grammar's and the installed planes'
    /// declared keys (1k).
    pub catalog_keys: Vec<String>,
    /// The environment (1t's interpolation, 1k's providers launch variable).
    pub env: Env,
    /// The name of the 1.5.5 launch variable that selected the providers catalog (1k). The busbar root
    /// owns the retired launch names; this crate spells none.
    pub providers_env: &'static str,
    /// The working directory a relative providers launch variable is read from, as 1.5.5 read it (1k).
    pub cwd: PathBuf,
    /// The linked store images declaring `store::FB_EPHEMERAL` (`Registry::ephemeral_stores`), the MIN-3 absent-store
    /// fact (IF §12.10 item 1): `Some` and the document names no store module, exactly one is named, zero or several
    /// refuse CONFIG. `None` on today's ABI, where the 1.5.5-shape constant stands (1d).
    pub ephemeral_stores: Option<Vec<String>>,
    /// What the installed plugins declare about the 1.5.5 shapes they take over (ARCH-PLAN E16): the
    /// boundary moves ([`Moves`]). [`Moves::default`] moves nothing.
    pub moves: Moves,
    /// The operator credential: which `identity-providers` definitions are the admitted operator
    /// row's, and core's resolution of a 1.5.5 `token:` to its digest.
    pub operator: Operator,
    /// The exporters a 1.x marker names, by their telemetry role ([`ExporterRoles::default`] names
    /// none): the distribution states them, this crate spells none.
    pub exporter_roles: ExporterRoles,
    /// The name service a provider's or an instance's host is judged by (private reach): each name asked once
    /// per boot, so the re-run at the write decides as the plan did.
    pub resolver: Resolver,
}

impl Facts {
    /// The facts with this process's environment and working directory.
    #[must_use]
    pub fn of_process(
        open_units: Vec<String>,
        catalog_keys: Vec<String>,
        providers_env: &'static str,
    ) -> Self {
        fn env(name: &str) -> Option<String> {
            std::env::var(name).ok()
        }
        Self {
            open_units,
            catalog_keys,
            env,
            recovery_key_file: std::env::var_os(RECOVERY_KEY_FILE).map(PathBuf::from),
            providers_env,
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            ephemeral_stores: None,
            moves: Moves::default(),
            operator: Operator::of_process(),
            exporter_roles: ExporterRoles::default(),
            resolver: Resolver::system(),
        }
    }
}

impl fmt::Debug for Facts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Facts")
            .field("open_units", &self.open_units)
            .field("catalog_keys", &self.catalog_keys)
            .field("cwd", &self.cwd)
            .field("ephemeral_stores", &self.ephemeral_stores)
            .field("moves", &self.moves)
            .field("exporter_roles", &self.exporter_roles)
            .finish_non_exhaustive()
    }
}

/// The process environment as 1.5.5 read it: a variable's value, `None` when unset.
pub type OsEnv<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// v1.5.5's interpolation of config.yaml's text (the kernel's strict `interpolate_env`), for the
/// values 1.5.5 decided on resolved text (1b's `config:` block). `Err` is its refusal text.
pub type Interpolate<'a> = &'a dyn Fn(&str) -> Result<String, String>;

/// What [`plan`] reads.
pub struct Inputs<'a> {
    /// config.yaml.
    pub path: &'a Path,
    /// What the boot knows that config.yaml does not say.
    pub facts: &'a Facts,
    /// The boot's own strict parse, run on the planned document and catalog.
    pub check: Check<'a>,
    /// The environment (`BUSBAR_CONFIG_OVERLAY`, read only for an unstamped config).
    pub env: OsEnv<'a>,
    /// v1.5.5's interpolation of config.yaml.
    pub interpolate: Interpolate<'a>,
    /// `--config-only` (1.5.5's `--safe-mode`): a pending 1.5.5 overlay then refuses.
    pub ignore_overlay: bool,
}

impl<'a> Inputs<'a> {
    /// `path`, `facts` and `check`, with an empty overlay environment, the text taken as already
    /// resolved, and `--config-only` unset.
    #[must_use]
    pub fn new(path: &'a Path, facts: &'a Facts, check: Check<'a>) -> Self {
        Self {
            path,
            facts,
            check,
            env: &no_env,
            interpolate: &verbatim,
            ignore_overlay: false,
        }
    }
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

fn verbatim(text: &str) -> Result<String, String> {
    Ok(text.to_owned())
}

/// An upgrade planned in memory. Nothing has been written.
#[derive(Debug, Clone)]
pub struct Plan {
    path: PathBuf,
    from: u64,
    facts: Facts,
    planned: String,
    /// The document the boot reads while it converts: `planned` with each operator `token:` in the
    /// settings shape the write gives it, unresolved ([`Plan::hold_judged_operator_tokens`]).
    /// `planned` stays the text the write re-plans and compares against.
    judged: Option<String>,
    catalog: Option<catalog::Planned>,
    digest: [u8; 32],
    report: Vec<String>,
    warnings: Vec<String>,
    /// The 1.5.5 overlay path 1b selected (`None`: locked, or not a 1.5.5 source).
    overlay: Option<overlay::Selected>,
    ignore_overlay: bool,
    /// The 1.5.5 credential slots core marks at the migrating bind (LEGACY-KEYFILE-MARKER r2 §3).
    marks: Vec<Mark>,
    /// Every change the chain made, typed (M2.8).
    changes: Vec<Change>,
}

impl Plan {
    /// Every change the chain made, typed, in the order the steps made them (never a value).
    #[must_use]
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// The copy of config.yaml [`write`] keeps beside it, named for the start: `config.yaml.1.5.5`
    /// for an unstamped start, `config.yaml.v<N>` for a stamped one.
    #[must_use]
    pub fn backup_path(&self) -> PathBuf {
        backup_of(&self.path, self.from)
    }

    /// The 1.5.5 credential slots core marks at the migrating bind: `(instance path, pointer)`,
    /// never a value (LEGACY-KEYFILE-MARKER r2 §3). The written text never carries the marker.
    #[must_use]
    pub fn legacy_marks(&self) -> &[Mark] {
        &self.marks
    }

    /// The lines the boot logs at WARN (an overlay that is not folded, each dropped plugin pin). A root
    /// listener acceptance the upgrade wrote is a BUSBAR-3172 line of [`Plan::report`] (UD-22).
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The 1.5.5 overlay path 1b selected, if any.
    #[must_use]
    pub fn overlay(&self) -> Option<&Selected> {
        self.overlay.as_ref()
    }

    /// For a plan that `--validate` judges in memory and never writes: the 1.5.5 operator token
    /// reference becomes the settings shape boot's write gives it, without resolving the reference
    /// (no secret instance is open). Boot's own write resolves it and refuses one that does not.
    ///
    /// # Errors
    /// CONFIG when an operator definition carries both `token:` and `settings:`.
    #[cold]
    #[inline(never)]
    pub fn judge_operator_tokens(&mut self) -> Result<(), Refusal> {
        entered!(other);
        self.planned = operator_token::judge_operator_tokens(&self.planned, &self.facts)?;
        Ok(())
    }

    /// For the converting boot: what [`Plan::held`] answers for config.yaml carries each 1.5.5
    /// admin credential reference in the settings shape the write gives it, without resolving it (the
    /// converting boot judges the document before the write can resolve the reference), so the
    /// strict read takes the operator definition. [`Plan::planned`] and the write are unchanged:
    /// the write resolves the reference once the instances opened and writes its digest.
    ///
    /// # Errors
    /// CONFIG when an operator definition carries both `token:` and `settings:`.
    #[cold]
    #[inline(never)]
    pub fn hold_judged_operator_tokens(&mut self) -> Result<(), Refusal> {
        entered!(other);
        let judged = operator_token::judge_operator_tokens(&self.planned, &self.facts)?;
        self.judged = (judged != self.planned).then_some(judged);
        Ok(())
    }

    /// The stamped document [`write`] puts in place of config.yaml.
    #[must_use]
    pub fn planned(&self) -> &str {
        &self.planned
    }

    /// The new providers catalog [`write`] puts beside config.yaml, and its bytes; `None` when the
    /// catalog 1.5.5 read is kept as it is (§3 1k).
    #[must_use]
    pub fn catalog(&self) -> Option<(&Path, &str)> {
        self.catalog
            .as_ref()
            .map(|planned| (planned.path.as_path(), planned.text.as_str()))
    }

    /// One line per change the chain made, for the boot's log (never a secret value).
    #[must_use]
    pub fn report(&self) -> &[String] {
        &self.report
    }

    /// SHA-256 over the source bytes the plan was made from and the 1.5.5 overlay bytes it folds
    /// (or "none"), not over where the overlay sat; [`write`] refuses if either changed.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The planned config.yaml with step 5's operator token digest applied: each
    /// operator definition's 1.5.5 `token:` resolved through [`Operator::digest`] and replaced by
    /// `settings: {sha256}`, exactly as [`write_settled`] writes it. `None` when the plan carries no
    /// such definition. The converting boot and `busbar --validate` judge this document before
    /// opening auth instances; call it once the secret instances are open. Nothing is written
    /// and the digest is never reported.
    ///
    /// # Errors
    /// As step 5: CONFIG naming the definition, never a value, when the reference does not resolve;
    /// VERIFY when the writer cannot keep the operator's text.
    #[cold]
    #[inline(never)]
    pub fn planned_with_operator_digest(&self) -> Result<Option<String>, Refusal> {
        let digested = operator_token::digest_operator_tokens(&self.planned, &self.facts)?;
        Ok((digested != self.planned).then_some(digested))
    }

    /// The text the boot reads in place of the file at `path` (§3 step 2): the planned config.yaml
    /// for config.yaml's own path, the planned providers catalog for its target path,
    /// and `None` for every other file.
    #[must_use]
    pub fn held(&self, path: &Path) -> Option<&str> {
        if path == self.path.as_path() {
            return Some(self.judged.as_deref().unwrap_or(self.planned.as_str()));
        }
        self.catalog
            .as_ref()
            .filter(|planned| path == planned.path.as_path())
            .map(|planned| planned.text.as_str())
    }
}

/// Step 1 for an unstamped config (§3, §A3 1): the writable and same-mount probes, then
/// the 1.5.5 -> 1 step in memory, the stamp, and the boot's own strict parse of the result.
/// Nothing is written; no plugin is loaded and no store opened.
///
/// # Errors
/// CONFIG when config.yaml or its directory cannot be rewritten in place, when a step refuses, or
/// when the strict parse refuses the planned document (its text, then [`UPGRADE_FIRST`]);
/// UNSUPPORTED for a shape older than 1.5.5; NEWER for a stamped file; VERIFY when the operator's
/// text cannot be kept.
#[cold]
#[inline(never)]
pub fn plan(inputs: &Inputs<'_>) -> Result<Plan, Refusal> {
    entered!(plan);
    let source = files::read_bounded(inputs.path)?;
    let from = read_version(&source)?;
    match busbar_contract::upgrade::window(from) {
        busbar_contract::upgrade::Window::Newer => return Err(Refusal::Newer { found: from }),
        busbar_contract::upgrade::Window::Unsupported(text) => {
            return Err(Refusal::Unsupported(text))
        }
        busbar_contract::upgrade::Window::Current | busbar_contract::upgrade::Window::Upgrade => {}
    }
    if from == CONFIG_FORMAT {
        return Err(Refusal::Config(format!(
            "{} already carries `{STAMP_KEY}: {CONFIG_FORMAT}`; there is nothing to upgrade",
            inputs.path.display()
        )));
    }
    files::probe_in_place(inputs.path)?;
    if let Some(key) = &inputs.facts.recovery_key_file {
        files::check_recovery_key(inputs.path, key)?;
    }
    let mut report = Vec::new();
    let mut warnings = Vec::new();
    // 1b: only a 1.5.5 source had an overlay file.
    let selected = if from == 0 {
        overlay::select(inputs.path, &source, inputs.env, inputs.interpolate)?
    } else {
        None
    };
    let read = match &selected {
        Some(selected) => Some(overlay::read(
            selected,
            inputs.ignore_overlay,
            inputs.facts.recovery_key_file.as_deref(),
        )?),
        None => None,
    };
    // Refuse existing conflicts before boot opens or converts the store. Step 5 repeats
    // these checks under its lock because another writer can change the files meanwhile.
    files::backup_absent_or_equal(
        &backup_of(inputs.path, from),
        source.as_bytes(),
        inputs.facts.recovery_key_file.as_deref(),
    )?;
    if let Some(read) = &read {
        overlay::backup_absent_or_equal(
            inputs.path,
            source.as_bytes(),
            read,
            inputs.facts.recovery_key_file.as_deref(),
        )?;
    }
    match &read {
        Some(read) => {
            report.push(read.line());
            warnings.extend(read.warnings());
        }
        None if from == 0 => report.push(overlay::LOCKED_LINE.to_owned()),
        None => {}
    }
    // Nothing in a 1.5.5 file names a log filter, so nothing is rewritten; the upgrade says once
    // where the filter now lives.
    if from == 0 {
        report.push(LOG_SURFACE_LINE.to_owned());
    }
    let mut chained = chain(
        inputs.path,
        &source,
        from,
        inputs.facts,
        read.as_ref(),
        &mut report,
    )?;
    // A 1.5.5 root nothing reads any more is kept and named with its remedy, here and in the strict
    // parse's refusal of it (a refusal discards the report).
    let unadopted = if from == 0 {
        unadopted_roots(&chained.text, inputs.facts)
    } else {
        Vec::new()
    };
    let named: Vec<String> = unadopted.iter().map(Change::line).collect();
    judge(&chained, inputs.facts, inputs.check).map_err(|refusal| match refusal {
        Refusal::Config(text) if !named.is_empty() => {
            Refusal::Config(format!("{text}\n{}", named.join("\n")))
        }
        other => other,
    })?;
    warnings.extend(named);
    chained.changes.extend(unadopted);
    // The outbound conversion (one logic for every install): what the 1.6.0 standard asks of this
    // deployment that a settings file cannot give, read from the planned document. Only an
    // upgrade from 1.5.5 is told: a 1.6.0 file was written to the standard.
    if from == 0 {
        warnings.extend(outbound_lines(&chained.text, inputs.facts));
    }
    if let Some(catalog) = &chained.catalog {
        catalog::check_destination(catalog)?;
    }
    Ok(Plan {
        path: inputs.path.to_path_buf(),
        from,
        facts: inputs.facts.clone(),
        planned: chained.text,
        judged: None,
        catalog: chained.catalog,
        digest: plan_digest(&source, read.as_ref()),
        report,
        warnings,
        overlay: selected,
        ignore_overlay: inputs.ignore_overlay,
        marks: chained.marks,
        changes: chained.changes,
    })
}

/// The roots of a document upgraded from 1.5.5 that this busbar's core does not read and that no
/// installed plugin takes (none declares it as its root term; one that adopts it has moved it):
/// a 1.5.5 section whose owner is now a plugin that is not installed. Each is kept as written,
/// never dropped, and named with its remedy. Core holds no table of which plugin that is. Nothing
/// is named when the boot cannot list its plugins ([`Moves::modules`] is `None`), as
/// `former_builtins` does.
fn unadopted_roots(planned: &str, facts: &Facts) -> Vec<Change> {
    use busbar_contract::yaml::{Value, ValueExt as _};
    if facts.moves.modules.is_none() {
        return Vec::new();
    }
    let Ok(document) = busbar_contract::yaml::from_str::<Value>(planned) else {
        return Vec::new();
    };
    let Some(roots) = document.as_mapping() else {
        return Vec::new();
    };
    let core = busbar_kernel::config::document_keys();
    roots
        .iter()
        .filter_map(|(key, _)| key.as_str())
        .filter(|key| {
            !core.contains(key) && !facts.moves.terms.iter().any(|term| term.as_str() == *key)
        })
        .map(|key| {
            let shown = migrate_1_6::escape_control(key);
            Change {
                step: Grammar::Format(0),
                path: vec![key.to_owned()],
                action: Action::Report,
                to: None,
                owner: Owner::Core,
                note: format!(
                    "a 1.5.5 section this busbar's core does not read, and no installed plugin \
                     takes it (none declares it as its root term or adopts it). It is kept as \
                     written, never dropped: install the plugin that adopts `{shown}`, then boot \
                     again; until then the boot refuses the section as unknown"
                ),
            }
        })
        .collect()
}

/// [`Plan::digest`]: the source's length and bytes, then the folded overlay's bytes or none.
fn plan_digest(source: &str, overlay: Option<&overlay::Read>) -> [u8; 32] {
    let length = u64::try_from(source.len())
        .unwrap_or(u64::MAX)
        .to_le_bytes();
    match overlay.and_then(overlay::Read::bytes) {
        Some(folded) => busbar_contract::crypto::sha256_parts(&[
            length.as_slice(),
            source.as_bytes(),
            b"\x01".as_slice(),
            folded,
        ]),
        None => busbar_contract::crypto::sha256_parts(&[
            length.as_slice(),
            source.as_bytes(),
            b"\x00".as_slice(),
        ]),
    }
}

/// How [`write`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// This process replaced config.yaml with the stamped document.
    Stamped,
    /// Another busbar stamped it while this one waited on the directory lock; nothing written.
    StampedByPeer,
}

/// Step 5 (§3, §A3 5L-5d): under the directory lock, re-run the plan from disk (same digest, same
/// result, the strict parse again), check the read-only preconditions, then write the planned
/// providers catalog (5a2) and the stamped document beside config.yaml with their sources' mode
/// and owner, keep the original as `config.yaml.1.5.5` (a byte copy with its own inode), and rename
/// the new file over config.yaml. Every step is fsynced. A crash at any point leaves either the
/// original config.yaml (the next boot plans again and converges) or the stamped one.
///
/// # Errors
/// LIVE_WRITER when config.yaml changed since [`plan`]; CONFIG when the lock is not held in time,
/// a backup or catalog with other bytes is present, a new file cannot take its source's mode, or
/// the strict parse now refuses; any I/O failure as CONFIG naming the file, with a completed replacement identified if its
/// directory sync failed.
#[cold]
#[inline(never)]
pub fn write(plan: &Plan, check: Check<'_>) -> Result<Written, Refusal> {
    write_settled(plan, &[], check)
}

/// [`write`] with what each instance's `open` settled (IF §7.2): after the re-run, the answers are
/// applied to the re-run document (the bags, CORE_CFG filed, LIFT pointers lifted: [`apply_settled`]),
/// the boot's strict parse judges that document, and the lifted secret files (5a) are written before
/// the catalog and the stamped document. No settled answer, no change: this is [`write`].
///
/// # Errors
/// As [`write`]; CONFIG naming the instance index for a settled answer core cannot file.
#[cold]
#[inline(never)]
fn write_settled(plan: &Plan, settled: &[Settled], check: Check<'_>) -> Result<Written, Refusal> {
    let _held = lock::Held::take(&plan.path)?;
    write_attempted(plan, settled, check, None, |_| Ok(()))
}

/// What step 5 re-runs from disk, under the directory lock, before it writes anything.
enum Rerun {
    /// A peer already stamped config.yaml: there is nothing to write or check.
    StampedByPeer,
    Ready(Box<Ready>),
}

struct Ready {
    now: String,
    read: Option<overlay::Read>,
    again: Chained,
    applied: Applied,
}

/// 5R: re-run 1b from disk, re-plan the same document, file the settled answers into it, and judge
/// the result with `check`. Read-only: it is the whole of step 5's refusals, so the converting boot
/// can run it before the store is touched (#328).
fn rerun(plan: &Plan, settled: &[Settled], check: Check<'_>) -> Result<Rerun, Refusal> {
    let now = files::read_bounded(&plan.path)?;
    let found = read_version(&now)?;
    if found > CONFIG_FORMAT {
        return Err(Refusal::Newer { found });
    }
    if found == CONFIG_FORMAT {
        return Ok(Rerun::StampedByPeer);
    }
    // 5R re-runs 1b from disk too: an interrupted 5c reads back to the same bytes.
    let read = match &plan.overlay {
        Some(selected) => Some(overlay::read(
            selected,
            plan.ignore_overlay,
            plan.facts.recovery_key_file.as_deref(),
        )?),
        None => None,
    };
    if plan_digest(&now, read.as_ref()) != plan.digest {
        return Err(Refusal::LiveWriter(format!(
            "{} or the 1.5.5 overlay changed between the plan and the write: stop every 1.5.5 \
             instance and every other writer of these files, then boot again; nothing was \
             written",
            plan.path.display()
        )));
    }
    let mut again = chain(
        &plan.path,
        &now,
        plan.from,
        &plan.facts,
        read.as_ref(),
        &mut Vec::new(),
    )?;
    if again.text != plan.planned || again.catalog != plan.catalog || again.marks != plan.marks {
        return Err(Refusal::Config(format!(
            "the upgrade of {} did not plan the same document twice from the same bytes ({}); \
             nothing was written",
            plan.path.display(),
            where_plans_differ(
                &plan.planned,
                &again.text,
                plan.catalog.is_some(),
                again.catalog.is_some()
            )
        )));
    }
    // Resolve the operator credential before filing the instances' settled settings:
    // the operator instance opened with this digest, and its settled bag must not
    // appear beside the retired token reference as two authored credentials.
    again.text = operator_token::digest_operator_tokens(&again.text, &plan.facts)?;
    let applied = apply_settled(&again.text, &plan.path, settled, false, plan.facts.env)?;
    applied.text().clone_into(&mut again.text);
    judge(&again, &plan.facts, check)?;
    Ok(Rerun::Ready(Box::new(Ready {
        now,
        read,
        again,
        applied,
    })))
}

/// Step 5's refusals without its writes: the settled document is re-planned and judged exactly as
/// [`write_attempted`] will judge it, under the same lock, and nothing is written. The converting
/// boot calls this before it converts the store, so a refusal changes nothing (#328). It answers the
/// groups the planes' answers renamed ([`Applied::renamed`]; none when a peer stamped the file
/// first), so the store's key grants are rewritten as the document's role bindings are.
///
/// # Errors
/// As [`write_settled`], for everything before its first write.
#[cold]
#[inline(never)]
pub fn check_settled(
    plan: &Plan,
    settled: &[Settled],
    check: Check<'_>,
) -> Result<Vec<(String, String)>, Refusal> {
    let _held = lock::Held::take(&plan.path)?;
    Ok(match rerun(plan, settled, check)? {
        Rerun::StampedByPeer => Vec::new(),
        Rerun::Ready(ready) => ready.applied.renamed().to_vec(),
    })
}

/// [`write_settled`] with the store side of step 5: `attempted` begins (5S) after the re-run and the
/// read-only preconditions and before 5a, and marks (5d) before the rename. `None` writes no attempt.
///
/// # Errors
/// As [`write_settled`], and the attempt's refusal.
#[cold]
#[inline(never)]
pub(crate) fn write_attempted(
    plan: &Plan,
    settled: &[Settled],
    check: Check<'_>,
    mut attempted: Option<&mut attempt::Attempt<'_>>,
    convert: impl FnOnce(&[(String, String)]) -> Result<(), Refusal>,
) -> Result<Written, Refusal> {
    entered!(write);
    if let Some(selected) = &plan.overlay {
        overlay::sweep(selected);
    }
    let Ready {
        now,
        read,
        again,
        applied,
    } = match rerun(plan, settled, check)? {
        Rerun::StampedByPeer => return Ok(Written::StampedByPeer),
        Rerun::Ready(ready) => *ready,
    };
    let backup = plan.backup_path();
    let key = plan.facts.recovery_key_file.as_deref().ok_or_else(|| {
        Refusal::Config(format!(
            "set {RECOVERY_KEY_FILE} to an external 32-byte recovery key before upgrading"
        ))
    })?;
    files::check_recovery_key(&plan.path, key)?;
    files::backup_absent_or_equal(&backup, now.as_bytes(), Some(key))?;
    if let Some(read) = &read {
        overlay::backup_absent_or_equal(&plan.path, now.as_bytes(), read, Some(key))?;
    }
    if let Some(planned) = &again.catalog {
        catalog::check_destination(planned)?;
    }
    settle::check_secrets(&again.secrets, applied.secrets(), key)?;
    convert(applied.renamed())?;
    if files::read_bounded(&plan.path)? != now {
        return Err(Refusal::LiveWriter(
            "the config changed during record conversion".into(),
        ));
    }
    if let Some(attempted) = attempted.as_deref_mut() {
        attempted.begin(
            plan.digest,
            busbar_contract::crypto::sha256_parts(&[again.text.as_bytes()]),
        )?;
    }
    write_secrets_with_key(&again.secrets, Some(key))?;
    write_secrets_with_key(applied.secrets(), Some(key))?;
    if let Some(planned) = &again.catalog {
        catalog::write(planned, &plan.path)?;
    }
    let fresh = files::create_like(&plan.path, again.text.as_bytes())?;
    if let Err(error) = files::keep_encrypted_backup(&plan.path, &backup, now.as_bytes(), key) {
        let _ = std::fs::remove_file(&fresh);
        return Err(error);
    }
    if let Some(read) = &read {
        // 5c: before the stamp, so a 1.5.5 still writing the overlay is caught, never lost.
        if let Err(refusal) = overlay::guard(&plan.path, now.as_bytes(), read, key) {
            let _ = std::fs::remove_file(&fresh);
            return Err(refusal);
        }
    }
    if let Some(attempted) = attempted.as_deref() {
        if let Err(refusal) = attempted.before_rename() {
            let _ = std::fs::remove_file(&fresh);
            return Err(refusal);
        }
    }
    files::replace(&fresh, &plan.path)?;
    Ok(Written::Stamped)
}

/// How [`write_back`] ended. Every outcome but [`WroteBack::Written`] left config.yaml as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WroteBack {
    /// config.yaml now holds the edited bytes.
    Written,
    /// The edit changed nothing; equal bytes are not written.
    Unchanged,
    /// config.yaml's bytes differ from the ones step 1 read (an operator edit, a peer's
    /// write-back): nothing was written, and the next load converts again.
    Changed,
}

/// 5W (§3, r42), the settled write-back on a stamped boot, also the reload path's: under a lock on
/// config.yaml itself (never a file beside it), re-read config.yaml; when its bytes are no longer
/// the ones `seen` digests ([`digest`]), write nothing; else apply `edit` (the patch writer's
/// edits of the settled bags and CORE_CFG) and, when the bytes changed, replace config.yaml by a
/// new file with its mode and owner, fsynced and renamed over it, the directory fsynced. No backup
/// is kept and the stamp does not change.
///
/// # Errors
/// CONFIG when the lock is not held in time, `edit` refuses, the edited document is not stamped
/// [`CONFIG_FORMAT`], or an I/O step fails. A directory sync failure after rename reports that the
/// replacement is visible and its durability is unconfirmed. The caller logs and audits the refusal and boots on.
#[cold]
#[inline(never)]
pub fn write_back(
    config: &Path,
    seen: &[u8; 32],
    edit: &dyn Fn(&str) -> Result<String, Refusal>,
) -> Result<WroteBack, Refusal> {
    entered!(write_back);
    let held = lock::Held::take_config(config)?;
    let now = held.read_config(config)?;
    if busbar_contract::crypto::sha256(now.as_bytes()) != *seen {
        return Ok(WroteBack::Changed);
    }
    let edited = edit(&now)?;
    if edited == now {
        return Ok(WroteBack::Unchanged);
    }
    if read_version(&edited)? != CONFIG_FORMAT {
        return Err(Refusal::Config(format!(
            "the settled write-back of {} would not keep `{STAMP_KEY}: {CONFIG_FORMAT}`; \
             nothing was written",
            config.display()
        )));
    }
    let fresh = files::create_like(config, edited.as_bytes())?;
    files::replace(&fresh, config)?;
    Ok(WroteBack::Written)
}

/// What the chain planned: the stamped template text and the new catalog, if any.
struct Chained {
    text: String,
    catalog: Option<catalog::Planned>,
    marks: Vec<Mark>,
    changes: Vec<Change>,
    /// The secret files the steps lift, written with the settled answers' (5a).
    secrets: Vec<SecretFile>,
}

/// The 1.5.5 -> 1 step over the source text in memory, then one stamp of [`CONFIG_FORMAT`].
/// Only a format-0 (1.5.5) source reaches it: [`plan`] admits no other.
///
/// # Errors
/// The step's refusal; UNSUPPORTED in the 1.x shape's words for a config older than 1.5.5; VERIFY
/// when the operator's text cannot be kept.
fn chain(
    path: &Path,
    source: &str,
    from: u64,
    facts: &Facts,
    overlay: Option<&overlay::Read>,
    report: &mut Vec<String>,
) -> Result<Chained, Refusal> {
    if from != 0 {
        return Err(Refusal::Authored(format!(
            "this busbar holds no upgrade step from format {from}; nothing was written"
        )));
    }
    let mut work = steps::Work {
        path,
        facts,
        overlay,
        report,
        catalog: None,
        marks: Vec::new(),
        secrets: Vec::new(),
        changes: Vec::new(),
    };
    let text = steps::convert(source, &mut work)?;
    Ok(Chained {
        text: patch::stamp(&text, CONFIG_FORMAT)?,
        catalog: work.catalog,
        marks: work.marks,
        changes: work.changes,
        secrets: work.secrets,
    })
}

/// Where two plans of the same bytes part, for the refusal: the first differing line and the lengths
/// (never the text, which may hold a literal secret).
fn where_plans_differ(
    first: &str,
    second: &str,
    first_catalog: bool,
    second_catalog: bool,
) -> String {
    if first == second {
        return format!("the catalog differs: planned {first_catalog}, then {second_catalog}");
    }
    let line = first
        .lines()
        .zip(second.lines())
        .position(|(a, b)| a != b)
        .unwrap_or(first.lines().count().min(second.lines().count()))
        + 1;
    format!(
        "the document differs at line {line}: {} bytes, then {} bytes",
        first.len(),
        second.len()
    )
}

/// The outbound settings conversion's lines for an install upgraded from 1.5.5
/// ([`outbound_1_6::TABLE`]): the name look-up behind a proxy (each provider reached in plaintext is
/// carried, or reported, by the 1.5.5 step itself). Read from the planned document as written;
/// writes nothing.
fn outbound_lines(planned: &str, facts: &Facts) -> Vec<String> {
    let Ok(doc) = busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(planned) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    outbound_1_6::run(&doc, facts, &mut lines);
    lines
}

/// The reason the upgrade writes in each listener acceptance it carries from 1.5.5 (UD-22): one printable
/// line, well under the acceptance's 256 characters, that says who wrote it and why. Short enough that the
/// writer emits it as one plain line under `reason:`.
pub const CARRIED_LISTENER_REASON: &str =
    "served without TLS by 1.5.5, carried by the 1.6.0 upgrade";

/// The audit action of a listener acceptance the upgrade wrote, shaped as the other insecure-transport
/// actions (`config.insecure_transport_accepted`, `egress.insecure_transport_refused`); its resource is the
/// boot's own row's, `listener:<setting>:accept=plaintext`.
pub const LISTENER_ACCEPTED_ACTION: &str = "migrate.insecure_transport_accepted";

/// The report line of a carried acceptance starts `BUSBAR-3172: <key>` followed by this.
const CARRIED_LISTENER_MARK: &str = " was written by the migration";

/// UD-22 (owner, 19 Nov 17:09), 1d: 1.5.5 served a root listener without TLS in plaintext, silently. 1.6.0
/// refuses a listener that is not bound only to loopback without TLS or an acceptance (BUSBAR-3172), so for
/// each listener 1.5.5 served to the network in the clear the 1.5.5 -> 1 step WRITES its acceptance, with
/// [`CARRIED_LISTENER_REASON`], and reports one BUSBAR-3172 warning naming it; the boot that completes the
/// write records one [`LISTENER_ACCEPTED_ACTION`] row per listener ([`carried_listener_audit`]). Judged on the
/// resolved, post-fold document, so a 1.5.5 overlay `tls` the upgrade folded counts. Nothing is written for a
/// listener with TLS, one whose acceptance the operator wrote, one bound only to loopback (it boots with its
/// warning), or an address 1.5.5 could not have bound (no `host:port`: the boot's own bind reports it).
pub(crate) fn carry_plaintext_listeners(
    root: &mut busbar_contract::yaml::Pairs,
    resolved: &busbar_contract::yaml::Value,
    report: &mut Vec<String>,
) {
    use busbar_contract::yaml::{Value, ValueExt as _};
    use busbar_kernel::config::listener_acceptance::{binds_loopback_only, ROOT_LISTENERS};
    let written = |key: &str| resolved.get(key).is_some_and(|value| !value.is_null());
    for listener in ROOT_LISTENERS {
        if written(listener.tls) || written(listener.acceptance) {
            continue;
        }
        let address = match resolved.get(listener.setting) {
            None => listener.default_address(),
            Some(value) => match value.as_str() {
                Some(address) => address,
                // Not an address 1.5.5 bound; the strict parse refuses it in its own words.
                None => continue,
            },
        };
        if binds_loopback_only(address) || !bindable(address) {
            continue;
        }
        patch::schema_insert(
            root,
            listener.acceptance,
            Value::Map(vec![
                (
                    Value::from("accept"),
                    Value::Array(vec![Value::from("plaintext")]),
                ),
                (Value::from("reason"), Value::from(CARRIED_LISTENER_REASON)),
            ]),
        );
        report.push(
            busbar_kernel::diagnostics::coded::config_plaintext_listener(format!(
                "{key}{CARRIED_LISTENER_MARK}: `{setting}` {address} has no TLS and 1.5.5 served it in \
                 plaintext to the network, which 1.6.0 refuses without an acceptance, so the upgrade wrote \
                 `{key}: {{ accept: [plaintext], reason: \"{CARRIED_LISTENER_REASON}\" }}` to keep it \
                 serving. Anything sent to it, credentials included, can be read and altered on the network \
                 path: add `{tls}:` (cert and key) and remove `{key}`, or bind it to a loopback address",
                key = listener.acceptance,
                setting = listener.setting,
                tls = listener.tls,
            ))
            .into(),
        );
    }
}

/// Whether 1.5.5 could have bound `address`: a literal socket address, or `host:port` with a port.
fn bindable(address: &str) -> bool {
    address.parse::<std::net::SocketAddr>().is_ok()
        || address.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty() && !host.contains(':') && port.parse::<u16>().is_ok()
        })
}

/// The audit row a completed write owes for one report line of [`carry_plaintext_listeners`]: the action
/// [`LISTENER_ACCEPTED_ACTION`] and the listener's resource; `None` for any other line. The row names the
/// listener, never the address or the reason.
#[must_use]
pub fn carried_listener_audit(line: &str) -> Option<(&'static str, String)> {
    let (key, _) = line
        .strip_prefix("BUSBAR-3172: ")?
        .split_once(CARRIED_LISTENER_MARK)?;
    busbar_kernel::config::listener_acceptance::ROOT_LISTENERS
        .iter()
        .find(|listener| listener.acceptance == key)
        .map(|listener| {
            (
                LISTENER_ACCEPTED_ACTION,
                busbar_kernel::config::listener_acceptance::audit_resource(listener),
            )
        })
}

/// Proof three (§A7 "Authored text"): the planned document and catalog, interpolated as every later
/// boot interpolates them, pass the boot's own strict parse. The interpolated texts are wiped.
fn judge(chained: &Chained, facts: &Facts, check: Check<'_>) -> Result<(), Refusal> {
    let config = templates::Resolved::of(&chained.text, facts.env, "config.yaml")?;
    let catalog = chained
        .catalog
        .as_ref()
        .map(|planned| {
            templates::Resolved::of(
                &planned.text,
                facts.env,
                &planned.path.display().to_string(),
            )
        })
        .transpose()?;
    check(
        config.text(),
        catalog.as_ref().map(templates::Resolved::text),
    )
    .map_err(|text| Refusal::Config(format!("{text}\n{UPGRADE_FIRST}")))
}

#[cfg(test)]
#[path = "tests/scratch.rs"]
mod scratch;

#[cfg(test)]
#[path = "tests/lib_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/former_builtins_tests.rs"]
mod former_builtins_tests;

#[cfg(test)]
#[path = "tests/chain_tests.rs"]
mod chain_tests;

#[cfg(test)]
#[path = "tests/export_load_tests.rs"]
mod export_load_tests;

/// Serialize recovery of pending legacy records with publication of an upgrade attempt.
///
/// # Errors
/// Returns the upgrade directory's lock refusal.
pub fn with_recovery_lock<T>(config: &Path, recover: impl FnOnce() -> T) -> Result<T, Refusal> {
    let _held = lock::Held::take(config)?;
    Ok(recover())
}
