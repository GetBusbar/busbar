// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The migrate-on-boot seam (MIGRATE-ON-BOOT r42 §3): the gateway's only caller of
//! `busbar_migrate`.
//!
//! [`run`] is step 1, from `main` after logging and before the runtime: it reads config.yaml's one
//! field. A stamped config (`config_version: 1`) boots with nothing else read. A newer one is
//! refused NEWER; an unstamped one in the image this seam re-executed is refused VERIFY, so the
//! upgrade never loops. Any other unstamped config is planned in memory (nothing written), its
//! listeners are probed (1f), and the plan is held.
//!
//! Step 2 binds the plan (§3 step 2): while it is held, the boot reads the planned document in
//! place of config.yaml ([`held`], through the composition root's `RootRules::held_document`), so
//! every instance opens on exactly what step 5 writes, never on the 1.5.5 bytes still on disk.
//!
//! [`convert_and_finish_checked`] is step 5 (called by the converting MIN-3 boot): once every
//! instance has opened and settled, before anything serves, the plan is written in place with
//! what they settled; then the seam hands an armed first start over (its store still open), closes
//! every instance the boot opened (an instance's descriptors, a plugin's included, must not reach
//! the new image), marks every descriptor >= 3 close-on-exec behind that (a plugin may have left
//! one inheritable), and re-executes itself with the same argv and `BUSBAR_MIGRATED=1` onto the
//! stamped file.

use std::cell::RefCell;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use busbar_contract::secure::SecureString;
use busbar_contract::upgrade::{config_version, CONFIG_FORMAT, MIGRATED_ENV};
use busbar_migrate::{Inputs, Plan, Refusal, Written};

/// The plan step 1 made for an unstamped config: held for the boot's reads, written by
/// [`convert_and_finish_checked`].
static PENDING: OnceLock<Plan> = OnceLock::new();

/// The absolute directory of config.yaml, which TEXT_ADD_KEY names. Set by [`run`].
static CONFIG_DIR: OnceLock<PathBuf> = OnceLock::new();

/// config.yaml as the boot resolved it: step 4 reads its attempt marker there. Set by [`run`].
static CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

/// What step 1 reads from outside the process: the environment and config.yaml (`None`: absent).
/// The boot passes the real ones; a test counts what a stamped boot touches.
pub(crate) struct Probe<'a> {
    pub(crate) env: &'a dyn Fn(&str) -> Option<OsString>,
    pub(crate) read: &'a dyn Fn(&Path) -> Result<Option<String>, String>,
}

/// The boot's strict parse of a planned document (already interpolated by the migration, as the
/// boot's read interpolates it): its resolved listener addresses (`listen`, `admin_listen`) when
/// it accepts the document, else its refusal text.
pub(crate) type Parse<'a> = &'a dyn Fn(&str) -> Result<Vec<String>, String>;

/// The admitted images' pure candidate check, run again inside the guarded writer.
type CandidateCheck = std::sync::Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// Step 1. `Ok` when the boot may go on: stamped, absent (the config reader reports that in its own
/// words), or planned and held for the boot's reads and [`convert_and_finish_checked`]. It first
/// records the config's directory, which the recoverable gate ([`admit_for_host`]) answers from: a stamped config can
/// still meet a 1.5.5 store restored beside it.
///
/// # Errors
/// The migration's refusal text (NEWER, VERIFY, CONFIG, UNSUPPORTED, LIVE_WRITER), nothing written.
#[cold]
#[inline(never)]
pub(crate) fn run(config: &Path, providers_flag: bool, ignore_overlay: bool) -> Result<(), String> {
    let _ = CONFIG_DIR.set(config_dir(config));
    let _ = CONFIG_PATH.set(config.to_path_buf());
    let env = |name: &str| std::env::var_os(name);
    run_in(
        config,
        providers_flag,
        ignore_overlay,
        &Probe {
            env: &env,
            read: &read_config,
        },
    )
}

/// [`run`] over `probe`. A stamped config costs one read of config.yaml and the re-exec marker:
/// no other file and no other variable (257c); the unstamped path hands the environment to the
/// migration, which reads the 1.5.5 overlay's selector there.
pub(crate) fn run_in(
    config: &Path,
    providers_flag: bool,
    ignore_overlay: bool,
    probe: &Probe<'_>,
) -> Result<(), String> {
    let Some(text) = (probe.read)(config)? else {
        return Ok(());
    };
    let migrated = (probe.env)(MIGRATED_ENV).is_some();
    let Some(mut plan) = plan_text(
        config,
        &text,
        migrated,
        providers_flag,
        ignore_overlay,
        probe.env,
        &parse_planned,
    )?
    else {
        refuse_stale_words(&text)?;
        return Ok(());
    };
    // The converting boot judges the planned document before the write can resolve a 1.5.5 admin
    // token reference, so it reads it in the settings shape the write gives it; the write itself
    // resolves the reference and writes the digest.
    plan.hold_judged_operator_tokens().map_err(text_of)?;
    for line in plan.report() {
        if warns(line) {
            tracing::warn!(target: "busbar::migrate", "{line}");
        } else {
            tracing::info!(target: "busbar::migrate", "{line}");
        }
    }
    for line in plan.warnings() {
        tracing::warn!(target: "busbar::migrate", "{line}");
    }
    tracing::info!(
        target: "busbar::migrate",
        "{} predates 1.6.0: upgraded in memory, and this boot runs the upgraded document; it is \
         rewritten in place once every instance has opened (the original is kept as {})",
        config.display(),
        busbar_migrate::backup_path(config).display()
    );
    let _ = PENDING.set(plan);
    Ok(())
}

/// Step 1 over the boot's strict parse, with this process's environment and no `--config-only`:
/// `None` for a stamped or absent config (nothing of `busbar_migrate` is entered), the plan for an
/// unstamped one.
#[cfg(test)]
pub(crate) fn step1(
    config: &Path,
    migrated: bool,
    providers_flag: bool,
    parse: Parse<'_>,
) -> Result<Option<Plan>, String> {
    let Some(text) = read_config(config)? else {
        return Ok(None);
    };
    let env = |name: &str| std::env::var_os(name);
    plan_text(config, &text, migrated, providers_flag, false, &env, parse)
}

/// Step 1 on config.yaml's `text`: the stamp decides; an unstamped config is planned (its check is
/// `parse` plus the planned catalog's strict parse), then the listener probe (§A3 1f) runs on the
/// planned document's resolved `listen` and `admin_listen` (after the overlay fold, so an overlay
/// override counts), still before any plugin loads or any write.
fn plan_text(
    config: &Path,
    text: &str,
    migrated: bool,
    providers_flag: bool,
    ignore_overlay: bool,
    env: &dyn Fn(&str) -> Option<OsString>,
    parse: Parse<'_>,
) -> Result<Option<Plan>, String> {
    plan_text_as(
        config,
        text,
        (migrated, providers_flag, ignore_overlay),
        env,
        parse,
        &busbar_kernel::config::interpolate_env,
        true,
    )
}

/// The pre-boot commands' step 1 (`--validate`, `--list-plugins`; docs/configuration.md and RULES
/// "old settings are migrated, never refused"): the same plan boot makes for an unstamped
/// config.yaml, held for the command's reads exactly as boot holds it, and its report lines returned
/// for the summary, the last saying how the document was `judged` ("validated", "inventoried"). It
/// writes nothing, binds no listener (the probe is boot's: these commands bind no port) and reads
/// `${VAR}` leniently, as they do everywhere. A stamped (or absent) config answers no line.
///
/// # Errors
/// The migration's refusal text, as boot would print it.
pub(crate) fn plan_for_validate(
    config: &Path,
    providers_flag: bool,
    ignore_overlay: bool,
    judged: &str,
) -> Result<Vec<String>, String> {
    let _ = CONFIG_DIR.set(config_dir(config));
    let _ = CONFIG_PATH.set(config.to_path_buf());
    let Some(text) = read_config(config)? else {
        return Ok(Vec::new());
    };
    let _ = VALIDATE_REFERENCED.set(interpolated_names(&text));
    let env = |name: &str| std::env::var_os(name);
    let lenient = |text: &str| {
        busbar_kernel::config::interpolate_env_with(
            text,
            busbar_kernel::config::EnvSubst::Lenient,
            &mut Vec::new(),
        )
    };
    let migrated = env(MIGRATED_ENV).is_some();
    let Some(mut plan) = plan_text_as(
        config,
        &text,
        (migrated, providers_flag, ignore_overlay),
        &env,
        &parse_planned,
        &lenient,
        false,
    )?
    else {
        refuse_stale_words(&text)?;
        return Ok(Vec::new());
    };
    // The 1.5.5 operator token reference becomes boot's `settings: {sha256}` shape without being
    // resolved (no secret instance is open here), so the planned document is one the strict read
    // takes, as boot's write makes it.
    plan.judge_operator_tokens().map_err(text_of)?;
    let mut lines: Vec<String> = plan
        .report()
        .iter()
        .chain(plan.warnings())
        .cloned()
        .collect();
    lines.push(format!(
        "{} predates 1.6.0: {judged} as boot upgrades it in memory; boot rewrites it in place and \
         keeps the original as {} (this command writes nothing)",
        config.display(),
        busbar_migrate::backup_path(config).display()
    ));
    let _ = PENDING.set(plan);
    Ok(lines)
}

/// A config stamped 1.6.0 that still holds a 1.5.5 value (a hook signal, export stream or field, or
/// outbound style word named under its old spelling) was not migrated: it is refused at boot and at
/// `--validate`, naming the new word, never read with the value ignored. The old and new words are
/// the migrator's value-move data ([`busbar_migrate::value_moves`]); the kernel cannot depend on
/// the migrator, so this composition root, which holds both, is where the check lives.
///
/// # Errors
/// The refusal text, one line per stale value.
pub(crate) fn refuse_stale_words(text: &str) -> Result<(), String> {
    if busbar_contract::upgrade::config_version(text) != Ok(busbar_migrate::CONFIG_FORMAT) {
        return Ok(());
    }
    let Ok(document) = busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(text) else {
        return Ok(());
    };
    let Some(root) = busbar_contract::yaml::ValueExt::as_mapping(&document) else {
        return Ok(());
    };
    let rows = busbar_migrate::value_moves::shipped().map_err(|e| e.clone())?;
    let hits = busbar_migrate::value_moves::stale_words(root, rows);
    if hits.is_empty() {
        return Ok(());
    }
    Err(format!(
        "config.yaml is stamped for 1.6.0 but still uses 1.5.5 words, which 1.6.0 does not read:\n  - {}",
        hits.join("\n  - ")
    ))
}

/// The `${NAME}` interpolations config.yaml writes, as `--validate` read them before planning.
static VALIDATE_REFERENCED: OnceLock<Vec<String>> = OnceLock::new();

/// The environment as `--validate` reads it: a variable config.yaml interpolates (`${NAME}`) and that
/// is unset reads as its own name (`EnvSubst::Lenient`), so validation never fails on a value only the
/// runtime holds; every other variable (the launch selectors, proxies) reads exactly as boot reads it.
fn lenient_env(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) => Some(value),
        Err(_)
            if VALIDATE_REFERENCED
                .get()
                .is_some_and(|names| names.iter().any(|n| n == name)) =>
        {
            Some(name.to_owned())
        }
        Err(_) => None,
    }
}

/// The names `text` interpolates as `${NAME}` (a default after `:` is not part of the name).
fn interpolated_names(text: &str) -> Vec<String> {
    text.split("${")
        .skip(1)
        .filter_map(|rest| rest.split('}').next())
        .map(|inner| inner.split(':').next().unwrap_or(inner).trim().to_owned())
        .filter(|name| !name.is_empty())
        .collect()
}

/// [`plan_text`] with the read's interpolation and whether boot's listener probe runs.
fn plan_text_as(
    config: &Path,
    text: &str,
    (migrated, providers_flag, ignore_overlay): (bool, bool, bool),
    env: &dyn Fn(&str) -> Option<OsString>,
    parse: Parse<'_>,
    interpolate: busbar_migrate::Interpolate<'_>,
    probe: bool,
) -> Result<Option<Plan>, String> {
    let version = config_version(text).map_err(|text| format!("CONFIG: {text}"))?;
    match admit(version, migrated, providers_flag).map_err(text_of)? {
        Stamp::Current => Ok(None),
        Stamp::Older(_) => {
            // A refused plugins directory is process start's refusal, said as start says it (boot's
            // code and message, at boot and `--validate`), never as the plan's CONFIG refusal of
            // the start grammar it could not read the document under.
            crate::root::boot::start_refusal().map_or(Ok(()), Err)?;
            busbar_contract::upgrade::mark_unstamped();
            let mut facts = facts()?;
            if !probe {
                // `--validate` reads `${VAR}` leniently (docs/operations.md "Validating configuration"):
                // an unset variable stands as its own name, as the kernel's lenient read does.
                facts.env = lenient_env;
            }
            let listeners = RefCell::new(Vec::new());
            let check = |text: &str, catalog: Option<&str>| -> Result<(), String> {
                *listeners.borrow_mut() = parse(text)?;
                strict_catalog(catalog)
            };
            let plan = busbar_migrate::plan(&Inputs {
                path: config,
                facts: &facts,
                check: &check,
                env,
                interpolate,
                ignore_overlay,
            })
            .map_err(text_of)?;
            if probe {
                let listeners = listeners.into_inner();
                let addresses: Vec<&str> = listeners.iter().map(String::as_str).collect();
                busbar_migrate::probe_listeners(&addresses).map_err(text_of)?;
            }
            Ok(Some(plan))
        }
    }
}

/// The catalog path this start's reads take as the override: `--providers` always; a 1.5.5
/// launcher's `BUSBAR_PROVIDERS` only on a stamped start. An upgrade boot's plan already carries it
/// (`providers_file:`, or the planned catalog it holds); naming the raw 1.5.5 file again would read
/// that file in place of the held catalog.
pub(crate) fn catalog_override(argv: &super::cli::Argv) -> Option<std::path::PathBuf> {
    if !argv.providers_flag_given() && PENDING.get().is_some() {
        return None;
    }
    argv.providers.as_deref().map(std::path::PathBuf::from)
}

/// Step 2's binding (§3 step 2): the text the boot reads in place of the file at `path` while a
/// plan is held. `None` on a stamped boot and for every file the plan does not hold.
pub(crate) fn held(path: &Path) -> Option<SecureString> {
    if let Some(digested) = DIGESTED.get() {
        if CONFIG_PATH.get().is_some_and(|config| config == path) {
            return Some(SecureString::from(digested.as_str()));
        }
    }
    held_in(PENDING.get(), path)
}

/// The held config.yaml with step 5's admin credential digest applied ([`digest_held`]), once the
/// secret instances are open: what step 5 writes, and so what the converting boot and
/// `--validate` judge and open. Step 5 itself digests the plan again as it writes.
static DIGESTED: OnceLock<String> = OnceLock::new();

/// Step 5's digest (the operator-credential migration design), once the secret instances are open (the converting
/// boot's 2a, `--validate`'s offline opens): a held plan whose operator definition carries a
/// 1.5.5 `token:` is read as step 5 writes it, with `settings: {sha256}` in the token's place, so
/// the operator credential is judged exactly as the stamped boot judges it rather than refused for
/// the 1.5 `token:` step 5 itself replaces. From then on [`held`] answers that document for
/// config.yaml. `Ok(true)` when the held document changed (the caller reads it again); `Ok(false)`
/// with no plan or no such definition. Nothing is written and the digest is never printed.
///
/// # Errors
/// Step 5's refusal text, as boot would print it (an unresolvable token reference among them).
pub(crate) fn digest_held() -> Result<bool, String> {
    if DIGESTED.get().is_some() {
        return Ok(false);
    }
    let Some(plan) = PENDING.get() else {
        return Ok(false);
    };
    match plan.planned_with_operator_digest().map_err(text_of)? {
        Some(digested) => Ok(DIGESTED.set(digested).is_ok()),
        None => Ok(false),
    }
}

pub(crate) fn held_in(plan: Option<&Plan>, path: &Path) -> Option<SecureString> {
    plan.and_then(|plan| plan.held(path))
        .map(SecureString::from)
}

/// LEGACY-KEYFILE-MARKER r2 §3: the held plan's side-table marks, by auth instance name: the pointers
/// whose slot carries its 1.5.5 value on this one converting open. Never a value. A stamped boot has none.
///
/// # Errors
/// CONFIG when a mark names an instance path other than `auth.<name>`.
pub(crate) fn legacy_marks() -> Result<Vec<(String, Vec<String>)>, String> {
    let Some(plan) = PENDING.get() else {
        return Ok(Vec::new());
    };
    let mut by_name: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for mark in plan.legacy_marks() {
        let [kind, name] = mark.instance.as_slice() else {
            return Err("CONFIG: a 1.5.5 credential mark names no instance".to_owned());
        };
        if kind != "auth" {
            return Err(format!(
                "CONFIG: a 1.5.5 credential mark names `{kind}`, which has no marked settlement"
            ));
        }
        by_name
            .entry(name.clone())
            .or_default()
            .push(mark.pointer.clone());
    }
    Ok(by_name.into_iter().collect())
}

/// Whether this boot runs a stamped config.yaml (or none): no plan is held. Step 4's final records
/// commit then carries MIGRATION_COMPLETED, else RECORDS_MIGRATED (§3 4b).
pub(crate) fn stamped() -> bool {
    PENDING.get().is_none()
}

/// Step 4 using the secrets already resolved by the pre-publication boot stages.
pub(crate) async fn records_with_keys(
    core: std::sync::Arc<busbar_kernel::persistence::facade::CoreStore>,
    keys: crate::root::migrate_records::Keys,
) -> Result<(), String> {
    let config = CONFIG_PATH
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from(crate::root::cli::resolve_config_path(None)));
    crate::root::migrate_records::step4_with_keys(core, keys, config, stamped()).await
}

/// Steps 4 and 5 together for a converting boot: step 5's refusals are judged before the store is
/// converted (#328), then the records are converted and config.yaml is written.
///
/// # Errors
/// The records step's refusal, or CONFIG text for a refused document.
pub(crate) async fn convert_and_finish_checked(
    core: std::sync::Arc<busbar_kernel::persistence::facade::CoreStore>,
    keys: crate::root::migrate_records::Keys,
    settled: Vec<busbar_migrate::Settled>,
    candidate: CandidateCheck,
) -> Result<Option<Written>, String> {
    let Some(plan) = PENDING.get() else {
        return Ok(None);
    };
    let runtime = tokio::runtime::Handle::current();
    let config = CONFIG_PATH.get().cloned().unwrap_or_default();
    tokio::task::spawn_blocking(move || {
        let check = |text: &str, catalog: Option<&str>| {
            strict_parse(text, catalog)?;
            candidate(text)
        };
        let store = crate::root::migrate_records::Store::new(core, runtime);
        crate::root::migrate_records::convert_and_write(
            &store, &keys, plan, &settled, &check, &config, false,
        )
        .map(Some)
    })
    .await
    .map_err(|error| format!("the config.yaml upgrade did not finish its write: {error}"))?
}

/// 5W (MIGRATE-ON-BOOT r42 §3): on a stamped boot and on a reload, write what the instances settled back into
/// config.yaml through the patch writer, under the directory lock. `seen` is the text the boot read; when
/// config.yaml is no longer those bytes (an operator edit, a peer's write-back) nothing is written and the
/// next load converts again; equal bytes are not written. The caller logs and audits an `Err` and boots on,
/// the instance serving.
///
/// # Errors
/// The write-back's refusal text (lock not held, a fragment on a current config, an I/O failure).
#[cfg(test)]
#[cold]
#[inline(never)]
pub(crate) fn write_back_settled(
    config: &Path,
    seen: &str,
    settled: &[busbar_migrate::Settled],
) -> Result<busbar_migrate::WroteBack, String> {
    fn env(name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
    busbar_migrate::write_back(config, &busbar_migrate::digest(seen), &|now| {
        let applied = busbar_migrate::apply_settled(now, config, settled, true, env)?;
        busbar_migrate::write_secrets(applied.secrets())?;
        Ok(applied.text().to_owned())
    })
    .map_err(text_of)
}

/// After step 5 wrote (or found a peer's stamp, (q)): hand an armed first start over while its
/// store is still open, close every instance the boot opened, then re-execute (once). Returns only
/// the re-exec's failure.
pub(crate) fn restart<T>(
    written: Written,
    owned: T,
    close: impl FnOnce(T),
    exec: impl FnOnce() -> String,
) -> String {
    match written {
        Written::Stamped => {
            tracing::info!(target: "busbar::migrate", "config.yaml upgraded and stamped")
        }
        Written::StampedByPeer => tracing::info!(
            target: "busbar::migrate",
            "config.yaml was upgraded by another busbar while this one waited"
        ),
    }
    crate::root::exit::hand_over_before_exec();
    close(owned);
    exec()
}

/// The native Store-open operation's exact core-owned refusal, using its retained resolution verdict.
pub(crate) fn native_admission_refusal(n: u64, verdict: Result<bool, String>) -> String {
    let dir = CONFIG_DIR
        .get()
        .cloned()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")));
    admit_answer(n, Some(verdict), &dir)
        .err()
        .unwrap_or_else(|| {
            "CONFIG: Store recovery admission refused; nothing was written".to_owned()
        })
}

/// The gate's verdict for `n` rows, from the bootstrap's at-rest verdict `keys` (`None` = no
/// bootstrap resolved one) and the config directory `dir`.
pub(crate) fn admit_answer(
    n: u64,
    keys: Option<Result<bool, String>>,
    dir: &Path,
) -> Result<(), String> {
    if n == 0 {
        return Ok(());
    }
    match keys {
        Some(Ok(true)) => Ok(()),
        Some(Ok(false)) => Err(text_add_key(n, dir)),
        Some(Err(text)) => Err(format!("CONFIG: {text}")),
        None => Err(format!(
            "CONFIG: this 1.5.5 store holds `{n}` recoverable credentials stored in the clear, \
             and this boot resolved no `auth.signing_key` before the store opened, so it \
             cannot seal them; nothing was written"
        )),
    }
}

/// TEXT_ADD_KEY (§3): core's text when a store holds `n` recoverable rows and no signing key is
/// configured, naming the absolute config directory `dir`.
pub(crate) fn text_add_key(n: u64, dir: &Path) -> String {
    let key = dir.join("signing.key");
    let key = key.display();
    format!(
        "CONFIG: this 1.5.5 store holds `{n}` recoverable credentials (request-signing secret keys) stored \
         in the clear, and 1.6.0 stores them only sealed, under a key derived from \
         `auth.signing_key`. Nothing was written. Set `auth.signing_key`, then boot 1.6.0 \
         again:\n  (1) `openssl rand -hex 32 > {key} && chmod 600 {key}`. Use this same file \
         on every node that shares this store.\n  (2) add to config.yaml: \
         `auth: {{signing_key: {{file: {key}}}}}`."
    )
}

/// The absolute directory holding `config`.
pub(crate) fn config_dir(config: &Path) -> PathBuf {
    let absolute = std::path::absolute(config).unwrap_or_else(|_| config.to_path_buf());
    absolute
        .parent()
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf)
}

/// What the migration needs from the gateway's installed state (§3 1, kind-level only; no plane
/// or plugin is named): the open classes (neither a fee unit nor a class it declares a 1.5.5 name
/// for) of the plane an unqualified 1.5.5 lane belongs to, as its admitted image DECLARED them at
/// describe (the units a 1.5.5 `rate_card` lane priced at nothing), and every key the 1.6.0
/// providers catalog reads (the catalog grammar's and the installed planes' declared keys).
///
/// The images are the ones the start stage admitted ([`admitted`]): the plane that served the 1.5.5
/// lanes may be linked or dropped into `plugins/`, and its unqualified lanes belong to whichever
/// admitted plane declares legacy names. The same images state the boundary moves ([`moves_of`]);
/// the price table is required to have that plane (`Moves::legacy_required`), so a 1.5.5 rate card
/// no admitted plane declares names for refuses rather than staying at the root. `Err`: the images
/// could not be read, or their moves contradict each other, and nothing is planned (an open unit is
/// never dropped by default).
fn facts() -> Result<busbar_migrate::Facts, String> {
    let (units, moves) = admitted()?;
    // A class the plane declares a 1.5.5 name for was priced by that 1.5.5 field (converted by
    // the price-table move); every other class it bills was one 1.5.5 priced at nothing.
    let named = |class: &str| {
        moves
            .legacy
            .as_ref()
            .is_some_and(|plane| plane.classes.iter().any(|(_, named)| named == class))
    };
    let mut open_units: Vec<String> = Vec::new();
    for plane in units.iter().filter(|plane| plane.legacy) {
        for class in plane.priced_classes().filter(|class| !named(class)) {
            if !open_units.iter().any(|unit| unit == class) {
                open_units.push(class.to_owned());
            }
        }
    }
    let planes = busbar_kernel::plane_driver::registry::plane_decls();
    let mut catalog_keys: Vec<String> = busbar_kernel::config::providers::catalog_written_keys()
        .map(str::to_owned)
        .collect();
    if let Some(declared) = busbar_kernel::plane_driver::door::provider_keys(planes) {
        catalog_keys.extend(declared.catalog.keys.iter().map(|key| key.name.clone()));
    }
    let providers_env = super::retired_env::providers_env_name().ok_or_else(|| {
        "the retired launch variable table names no providers variable".to_owned()
    })?;
    let mut facts = busbar_migrate::Facts::of_process(open_units, catalog_keys, providers_env);
    facts.moves = moves;
    facts.moves.legacy_required = true;
    facts.moves.installed_exporters = installed_exporters(crate::INSTALLED_EXPORTERS);
    facts.exporter_roles = exporter_roles(crate::INSTALLED_EXPORTER_ROLES);
    facts.moves.scheme_ports = scheme_ports(crate::SCHEME_PORTS);
    Ok(facts)
}

/// `table` (`[package.metadata.busbar.scheme-ports]`, generated into `SCHEME_PORTS` by `src/linked_gen.rs`: the
/// default port each plugin's distribution entry states for its URL schemes) as the upgrade reads it
/// ([`busbar_migrate::Moves::scheme_ports`]), its one source of a scheme's port (DEFAULT-PORTS, 2A-move 22:38).
/// The root names no scheme: packaging states it.
fn scheme_ports(table: &[(&str, u16)]) -> Vec<busbar_migrate::SchemePort> {
    table
        .iter()
        .map(|(scheme, port)| busbar_migrate::SchemePort {
            scheme: (*scheme).to_owned(),
            port: *port,
        })
        .collect()
}

/// `table` (`[package.metadata.busbar.installed-exporter-roles]`, generated into `INSTALLED_EXPORTER_ROLES` by
/// `src/linked_gen.rs`: each 1.5.5 telemetry role and the `module:` word of the exporter that served it) as the
/// upgrade reads it ([`busbar_migrate::Facts::exporter_roles`]). A role the table does not state names no
/// exporter. The root names no plugin: packaging states it.
fn exporter_roles(table: &[(&str, &str)]) -> busbar_migrate::ExporterRoles {
    let word = |role: &str| {
        table
            .iter()
            .find(|(stated, _)| *stated == role)
            .map_or_else(String::new, |(_, spelled)| (*spelled).to_owned())
    };
    busbar_migrate::ExporterRoles {
        metrics: word("metrics"),
        traces: word("traces"),
    }
}

/// What the startup upgrade reads of the admitted plane images: each one's declared billable
/// classes ([`plane_units`]) and the boundary moves they declare ([`moves_of`], the legacy names
/// (`D_LEGACY_CLASS`) among them).
pub(crate) type Declared = (
    Vec<busbar_kernel::config_validate::PlaneUnits>,
    busbar_migrate::Moves,
);

/// [`Declared`] of `files`.
///
/// # Errors
/// [`moves_of`]'s refusal.
pub(crate) fn declared_of(
    files: &crate::root::boot::images::FileImages,
) -> Result<Declared, String> {
    Ok((plane_units(files), moves_of(files)?))
}

/// The declarations of the images the start stage admitted and published (every linked image and
/// each image the configured `plugins:` block admits; `boot::images::publish_start`, beside
/// `publish_planes`), recorded by [`remember_admitted`].
#[cfg(not(test))]
static ADMITTED: std::sync::Mutex<Option<Result<Declared, String>>> = std::sync::Mutex::new(None);

// A test binary runs its cases on threads of one process: there the record is the recording
// thread's own, so one case's admitted images never reach another case.
#[cfg(test)]
thread_local! {
    static ADMITTED: std::cell::RefCell<Option<Result<Declared, String>>> =
        const { std::cell::RefCell::new(None) };
}

/// Record the start stage's admitted declarations, replacing any recorded before.
pub(crate) fn remember_admitted(declared: Result<Declared, String>) {
    #[cfg(not(test))]
    {
        *ADMITTED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(declared);
    }
    #[cfg(test)]
    ADMITTED.with(|recorded| *recorded.borrow_mut() = Some(declared));
}

/// What the startup upgrade reads of the planes: the declarations the start stage recorded for the
/// images it admitted ([`remember_admitted`]), linked and dropped in alike. A process whose start
/// stage recorded nothing (a step called on its own) reads the linked images, prepared as the start
/// stage prepares them with no readable `plugins:` block.
///
/// # Errors
/// The recorded refusal ([`moves_of`]'s), or the linked images' prepare refusal.
fn admitted() -> Result<Declared, String> {
    #[cfg(not(test))]
    let recorded = ADMITTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    #[cfg(test)]
    let recorded = ADMITTED.with(|recorded| recorded.borrow().clone());
    match recorded {
        Some(declared) => declared,
        None => declared_of(&linked_files()?),
    }
}

/// One row of the distribution's installed exporter table (`[package.metadata.busbar.installed-exporters]`,
/// generated into `INSTALLED_EXPORTERS` by `src/linked_gen.rs`): an exporter 1.5.5 linked in that this
/// distribution ships as a separately installed plugin. The root names no plugin: packaging states it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InstalledExporter {
    /// The plugin's identity (its manifest name), the one to install.
    pub(crate) identity: &'static str,
    /// The `module:` words a 1.5.5 config named it by.
    pub(crate) words: &'static [&'static str],
}

/// `table` as the upgrade reads it ([`busbar_migrate::Moves::installed_exporters`]).
fn installed_exporters(table: &[InstalledExporter]) -> Vec<busbar_migrate::InstalledExporter> {
    table
        .iter()
        .map(|row| busbar_migrate::InstalledExporter {
            identity: row.identity.to_owned(),
            words: row.words.iter().map(|word| (*word).to_owned()).collect(),
        })
        .collect()
}

/// The boundary moves the plane images of `files` declare (ARCH-PLAN E16, ROOT-TERM-CUT G3), read
/// from the admitted images and never from a table: every root term (`D_ROOT_TERM`); every legacy
/// root a plane adopts (`D_ADOPTS_ROOT`, its dotted paths split into keys); the one plane that
/// declares legacy names, with its map (`D_LEGACY_CLASS`, as [`legacy_map`] reads it); and where each
/// plane keeps its member groups and registrations in its block (`D_GROUP_PATH`, `D_UPSTREAM_PATH`).
///
/// # Errors
/// [`legacy_map`]'s refusals, and CONFIG for a plane that adopts a legacy root and declares no root
/// term to move it under (the value would have nowhere to go, and is never dropped).
pub(crate) fn moves_of(
    files: &crate::root::boot::images::FileImages,
) -> Result<busbar_migrate::Moves, String> {
    fn split(dotted: &str) -> Vec<String> {
        dotted.split('.').map(str::to_owned).collect()
    }
    let owner = legacy_map(files)?;
    let mut moves = busbar_migrate::Moves {
        reach: owner.as_ref().map(|map| busbar_migrate::LegacyReach {
            term: map.term.clone(),
            kind: map.kind.clone(),
            routed: map.routed.iter().map(|from| split(from)).collect(),
        }),
        legacy: owner.map(|map| busbar_migrate::LegacyPlane {
            term: map.term,
            classes: map.columns,
        }),
        ..busbar_migrate::Moves::default()
    };
    for (identity, _) in &files.aliases {
        let Some(described) = files.images.described(identity) else {
            continue;
        };
        let Some(describe) = described.plane_describe() else {
            continue;
        };
        let Some(term) = describe.root_term.as_deref() else {
            if let Some((from, _)) = describe.adopts_roots.first() {
                return Err(format!(
                    "CONFIG: the plane `{identity}` adopts the 1.5.5 root `{from}` and declares no \
                     root term to move it under"
                ));
            }
            continue;
        };
        if !moves.terms.iter().any(|known| known == term) {
            moves.terms.push(term.to_owned());
        }
        moves
            .adopted
            .extend(
                describe
                    .adopts_roots
                    .iter()
                    .map(|(from, into)| busbar_migrate::Adopted {
                        from: split(from),
                        term: term.to_owned(),
                        into: split(into),
                    }),
            );
        let groups: Vec<String> = describe
            .group_paths
            .iter()
            .map(|path| path.to_string())
            .collect();
        // The key a 1.5.5 member of its groups named its entry by: the plane's declared member noun
        // (`D_METRIC_LABEL` `noun.member`). A plane that states no noun had no 1.5.5 spelling, and no
        // member key of its groups is renamed (the boot then refuses a member naming no entry, 3105).
        let legacy_member_key = describe
            .metric_labels
            .iter()
            .find(|(slot, _)| &**slot == busbar_contract::plane::metric_labels::NOUN_MEMBER)
            .map(|(_, word)| word.to_string());
        moves.groups.push(busbar_migrate::GroupPaths {
            term: term.to_owned(),
            groups,
            upstreams: described
                .paths(busbar_plugin_sdk::plane::tag::D_UPSTREAM_PATH)
                .map(str::to_owned)
                .collect(),
            legacy_member_key,
        });
    }
    // BND-OPERATOR-HOSTS (b): every admitted image's `fetch` endpoint positions (`D_ENDPOINT_PATH`), under
    // every word it answers to: where the upgrade writes a portless non-web URL's port.
    for identity in files.images.identities() {
        let Some(described) = files.images.described(identity) else {
            continue;
        };
        let pointers: Vec<String> = described
            .endpoint_paths()
            .iter()
            .filter(|path| path.purpose == busbar_ports::codec::endpoint_paths::Purpose::Fetch)
            .map(|path| path.pointer.to_string())
            .collect();
        if pointers.is_empty() {
            continue;
        }
        moves.fetch_paths.push(busbar_migrate::FetchPaths {
            words: files
                .images
                .names(identity)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            pointers,
        });
    }
    Ok(moves)
}

/// The linked images, prepared as the start stage prepares them with no readable `plugins:` block
/// (verified, read and described; no instance opens).
fn linked_files() -> Result<crate::root::boot::images::FileImages, String> {
    let process = crate::root::boot::images::process()?;
    let plugins = busbar_kernel::config::PluginsCfg {
        enabled: false,
        ..Default::default()
    };
    crate::root::boot::images::prepare(
        &process,
        &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
    )
    .map_err(|refusal| refusal.0)
}

/// The billable classes each plane image of `files` declared at describe (`D_USAGE_CLASS`), under
/// the instance name it is admitted as, and whether it declared legacy names (`D_LEGACY_CLASS`):
/// the plane an unqualified rate-card lane belongs to. Read from the admitted images, never a table.
pub(crate) fn plane_units(
    files: &crate::root::boot::images::FileImages,
) -> Vec<busbar_kernel::config_validate::PlaneUnits> {
    files
        .aliases
        .iter()
        .filter_map(|(identity, alias)| {
            let describe = files.images.described(identity)?.plane_describe()?;
            let instance = if alias.is_empty() { identity } else { alias };
            Some(busbar_kernel::config_validate::PlaneUnits {
                section: busbar_kernel::config::recognizer::section_key(
                    describe.root_term.as_deref(),
                    instance,
                )
                .to_owned(),
                instance: instance.clone(),
                classes: describe
                    .usage_classes
                    .iter()
                    .map(|class| class.class.to_string())
                    .collect(),
                price_optional: (describe.price_optional.iter())
                    .map(|class| class.to_string())
                    .collect(),
                legacy: !describe.legacy_classes.is_empty(),
            })
        })
        .collect()
}

/// [`plane_units`] of the linked images, prepared as the start stage prepares them with no
/// readable `plugins:` block (verified, read and described; no instance opens).
fn linked_plane_units() -> Result<Vec<busbar_kernel::config_validate::PlaneUnits>, String> {
    Ok(plane_units(&linked_files()?))
}

/// The one admitted plane's map from the 1.5.5 count columns it owned to its declared classes
/// (`D_LEGACY_CLASS`), with its root term (the qualifier of its 1.5.5 lanes): what the records
/// step converts legacy usage rows and the fixed count columns by.
pub(crate) struct LegacyMap {
    /// The plane's root term.
    pub(crate) term: String,
    /// The scope kind a 1.5.5 grant is carried under (its routes' walk kind, else `D_CHECKED_KIND`).
    pub(crate) kind: String,
    /// The 1.5.5 root paths it adopts (`D_ADOPTS_ROOT` `AR_FROM`, dotted): its 1.5.5 routed entries.
    pub(crate) routed: Vec<String>,
    /// `(1.5.5 column, declared class)`.
    pub(crate) columns: Vec<(String, String)>,
}

impl LegacyMap {
    /// The map as the records step takes it.
    pub(crate) fn columns(&self) -> Vec<(&str, &str)> {
        self.columns
            .iter()
            .map(|(from, class)| (from.as_str(), class.as_str()))
            .collect()
    }
}

/// [`LegacyMap`] of the admitted images. Two planes declaring one is refused (an unqualified 1.5.5
/// lane belongs to exactly one plane), and so is a declaring plane with no root term.
fn legacy_map(files: &crate::root::boot::images::FileImages) -> Result<Option<LegacyMap>, String> {
    let mut found: Option<LegacyMap> = None;
    for (identity, _) in &files.aliases {
        let Some(describe) = files
            .images
            .described(identity)
            .and_then(|described| described.plane_describe())
        else {
            continue;
        };
        if describe.legacy_classes.is_empty() {
            continue;
        }
        if found.is_some() {
            return Err(format!(
                "CONFIG: two admitted planes declare the 1.5.5 count columns (the second is \
                 `{identity}`); the 1.5.5 ledger can belong to only one"
            ));
        }
        let term = describe.root_term.as_deref().ok_or_else(|| {
            format!(
                "CONFIG: the plane `{identity}` declares the 1.5.5 count columns and no root \
                 term to qualify its 1.5.5 lanes by"
            )
        })?;
        // The scope kind a 1.5.5 grant is carried under: the first kind the plane declares a grant
        // is checked under, its routes' kinds first (each route's walk kind, then the kinds a route
        // selects), then `D_CHECKED_KIND`, the order the kernel declares them in.
        let kind = describe
            .route_admissions
            .iter()
            .map(|admission| &*admission.walk_kind)
            .chain(
                describe
                    .routes
                    .iter()
                    .flat_map(|route| route.resource_kinds.iter().map(|stated| &**stated)),
            )
            .chain(describe.checked_kinds.iter().map(|stated| &**stated))
            .find(|stated| !stated.is_empty())
            .ok_or_else(|| {
                format!(
                    "CONFIG: the plane `{identity}` declares the 1.5.5 count columns and no scope \
                     kind to carry a 1.5.5 grant under"
                )
            })?;
        found = Some(LegacyMap {
            term: term.to_owned(),
            kind: kind.to_owned(),
            routed: describe
                .adopts_roots
                .iter()
                .map(|(from, _)| from.to_string())
                .collect(),
            columns: describe
                .legacy_classes
                .iter()
                .map(|(from, class)| (from.to_string(), class.to_string()))
                .collect(),
        });
    }
    Ok(found)
}

/// [`legacy_map`] of the images the start stage admitted ([`admitted`]), linked and dropped in
/// alike: the map the records step converts the 1.5.5 count columns by. `None` when no admitted
/// plane declares one; the records step then refuses a stored count rather than pick a class.
pub(crate) fn admitted_legacy_map() -> Result<Option<LegacyMap>, String> {
    let (_, moves) = admitted()?;
    let Some(plane) = moves.legacy else {
        return Ok(None);
    };
    // The same declaring plane's reach ([`moves_of`] fills both from one [`legacy_map`]).
    let reach = moves.reach.ok_or_else(|| {
        format!(
            "CONFIG: the plane declaring the 1.5.5 count columns (root term `{}`) states no scope \
             kind to carry a 1.5.5 grant under",
            plane.term
        )
    })?;
    Ok(Some(LegacyMap {
        term: plane.term,
        kind: reach.kind,
        routed: reach.routed.iter().map(|from| from.join(".")).collect(),
        columns: plane.classes,
    }))
}

/// The composition root's [`busbar_kernel::config_validate::DeclaredUnits`]: the units the plane
/// images of the read's own admission declared (its root context), else those of the linked images.
pub(crate) fn declared_units(
    context: Option<&(dyn std::any::Any + Send + Sync)>,
) -> Result<Vec<busbar_kernel::config_validate::PlaneUnits>, String> {
    match context
        .and_then(|context| context.downcast_ref::<crate::root::boot::images::FileImages>())
    {
        Some(files) => Ok(plane_units(files)),
        None => linked_plane_units(),
    }
}

/// The boot's own strict parse of a planned document (CHECK, §A3 1), under the start grammar. The
/// migration hands it the document interpolated with the boot's Strict interpolation (an unset
/// variable already refused, as 1.5.5 would not have booted); the listener addresses it resolves
/// feed 1f.
fn parse_planned(text: &str) -> Result<Vec<String>, String> {
    // The boot reads under the image prepare's grammar (native plane sections such as a linked plane's settled block);
    // the upgraded document is read under the same, else the start scan's.
    let grammar = match crate::root::boot::images::start_images_grammar() {
        Some(grammar) => grammar,
        None => crate::root::boot::start_grammar()?,
    };
    // A refused section or word names the start scan's skipped secret, plane and auth files, as the
    // stamped read's refusal does (`appbuild`'s `typed`): a skipped plane's section is otherwise
    // only an unknown field.
    let deploy = busbar_kernel::config::deploy_from_yaml_str(text, grammar)
        .map_err(|error| grammar.with_report(format!("config.yaml: {error}")))?;
    Ok(vec![deploy.listen, deploy.admin_listen])
}

/// The strict parse of the planned providers catalog (§3 1k), when the upgrade plans one.
fn strict_catalog(catalog: Option<&str>) -> Result<(), String> {
    match catalog {
        Some(catalog) => {
            let grammar = match crate::root::boot::images::start_images_grammar() {
                Some(grammar) => grammar,
                None => crate::root::boot::start_grammar()?,
            };
            busbar_kernel::config::providers::catalog_from_str(catalog, grammar)
                .map(drop)
                .map_err(|error| format!("planned providers catalog: {error}"))
        }
        None => Ok(()),
    }
}

/// The write's check (step 5's re-run): the planned document and catalog, strictly parsed.
fn strict_parse(text: &str, catalog: Option<&str>) -> Result<(), String> {
    parse_planned(text)?;
    strict_catalog(catalog)
}

/// Step 1's verdict on the stamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stamp {
    /// `config_version` is `CONFIG_FORMAT`: strict parse, nothing else is read (257c).
    Current,
    /// An older format (0 = 1.5.x): plan, then write at step 5.
    Older(u64),
}

/// Step 1 (§3): from the one field, the re-exec marker and whether `--providers` was given.
pub(crate) fn admit(version: u64, migrated: bool, providers_flag: bool) -> Result<Stamp, Refusal> {
    if version > CONFIG_FORMAT {
        return Err(Refusal::Newer { found: version });
    }
    if version == CONFIG_FORMAT {
        return Ok(Stamp::Current);
    }
    if migrated {
        return Err(Refusal::Verify);
    }
    if providers_flag {
        return Err(Refusal::Config(busbar_migrate::PROVIDERS_TEXT.to_owned()));
    }
    Ok(Stamp::Older(version))
}

/// config.yaml, bounded as the migration bounds it, as UTF-8; `None` when it does not exist.
fn read_config(config: &Path) -> Result<Option<String>, String> {
    use std::io::Read;
    let file = match std::fs::File::open(config) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("CONFIG: cannot read {}: {error}", config.display())),
    };
    let mut bytes = Vec::new();
    file.take(busbar_migrate::MAX_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("CONFIG: cannot read {}: {error}", config.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > busbar_migrate::MAX_CONFIG_BYTES {
        return Err(format!(
            "CONFIG: {} is larger than {} bytes",
            config.display(),
            busbar_migrate::MAX_CONFIG_BYTES
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| format!("CONFIG: {} is not UTF-8 text", config.display()))
}

fn text_of(refusal: Refusal) -> String {
    refusal.to_string()
}

/// After step 5 wrote config.yaml: one audit record per security-relevant change the plan reported
/// under a BUSBAR code (the retired cloud-metadata carve-outs, BUSBAR-3411; the ungoverned binding,
/// BUSBAR-3408). The record names paths and never a value; it is written only for a write this
/// process made, never for a peer's stamp (#293, via the #291 settled write path).
pub(crate) fn record_completed_changes(written: &Written) {
    if !matches!(written, Written::Stamped) {
        return;
    }
    let Some(plan) = PENDING.get() else {
        return;
    };
    for (action, subject) in audit_rows(plan.report()) {
        busbar_kernel::audit_ring::AUDIT.record_by(
            action,
            &subject,
            busbar_kernel::audit_ring::OUTCOME_APPLIED,
            "system",
        );
    }
}

/// A report line that carries a BUSBAR code is one the operator must act on or know about (the
/// retired cloud-metadata carve-outs, BUSBAR-3411; the binding written to keep 1.5.5's ungoverned
/// access, BUSBAR-3408): it is logged as a warning, not information.
fn warns(line: &str) -> bool {
    line.starts_with("BUSBAR-")
}

/// The audit rows a completed step-5 write owes: one `(action, subject)` per security-relevant
/// change the plan reported under a BUSBAR code. A subject names configuration paths, never a
/// value (#293).
fn audit_rows(report: &[String]) -> Vec<(&'static str, String)> {
    report
        .iter()
        .filter_map(|line| {
            let removed = line
                .strip_prefix("BUSBAR-3411: removed the retired cloud-metadata carve-out key(s) ")
                .and_then(|rest| rest.split_once(';'))
                .map(|(paths, _)| ("migrate.metadata_carve_out_removed", paths));
            // The binding written to keep 1.5.5's ungoverned access: a grant of every member group with
            // no budget, audited by its path.
            let granted = || {
                line.strip_prefix("BUSBAR-3408: ")
                    .and_then(|rest| rest.split_once(" was written by the migration"))
                    .map(|(path, _)| ("migrate.ungoverned_binding_added", path))
            };
            // An acceptance the migration wrote: a listener 1.5.5 served in plaintext (UD-22), a
            // provider 1.5.5 sent to in plaintext (UD-60), audited by listener or by plane and provider; a
            // private reach it carried, by provider or instance.
            removed
                .or_else(granted)
                .map(|(action, subject)| (action, subject.to_owned()))
                .or_else(|| busbar_migrate::carried_listener_audit(line))
                .or_else(|| busbar_migrate::carried_provider_audit(line))
                .or_else(|| busbar_migrate::carried_instance_audit(line))
        })
        .collect()
}

/// Replace this process with a fresh image of itself: the same executable and argv, with
/// `BUSBAR_MIGRATED=1`. Returns only the failure.
pub(crate) fn reexec() -> String {
    let executable: PathBuf = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            return format!(
                "config.yaml was upgraded, but busbar cannot find its own executable to restart \
                 onto it ({error}); start busbar again"
            )
        }
    };
    close_on_exec_from_3();
    let error = crate::root::exit::exec(
        std::process::Command::new(&executable)
            .args(std::env::args_os().skip(1))
            .env(busbar_migrate::MIGRATED_ENV, "1"),
    );
    format!(
        "config.yaml was upgraded, but busbar could not restart onto it ({}: {error}); start \
         busbar again",
        executable.display()
    )
}

/// Defence in depth behind the primary rule [`restart`] keeps: every instance the boot opened (a
/// plugin's descriptors included) is closed before the exec. A descriptor a plugin opened without
/// close-on-exec and never closed would still reach the new image, so every descriptor >= 3 is
/// marked close-on-exec here, just before it (0-2 stay the operator's stdio).
///
/// Linux >= 5.11 marks the whole range with one `close_range(CLOSE_RANGE_CLOEXEC)`. Elsewhere
/// (macOS, an older kernel, a seccomp profile that denies `close_range`) it is an `fcntl` loop up
/// to `min(max(sysconf(_SC_OPEN_MAX), 1024), 65536)`: there, a descriptor numbered 65536 or above
/// is NOT covered. `allow_filesystem(false)` keeps close_fds 0.3.2 off its `/dev/fd` and
/// `/proc/self/fd` walk, which is unsound (see its cargo-vet exemption).
fn close_on_exec_from_3() {
    #[cfg(unix)]
    close_fds::CloseFdsBuilder::new()
        .allow_filesystem(false)
        .cloexecfrom(3);
}

#[cfg(test)]
#[path = "tests/migrate_seam.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/migrate_moves.rs"]
pub(crate) mod migrate_moves;

/// The config file as it stands on disk now, for a refusal that reports a position in it (G:18); `None` when the
/// start recorded no config path or the file cannot be read.
pub(crate) fn config_text() -> Option<String> {
    CONFIG_PATH
        .get()
        .and_then(|path| busbar_migrate::read_config(path).ok())
}
#[cfg(test)]
#[path = "tests/migrate_plane_carry.rs"]
mod migrate_plane_carry;

#[cfg(test)]
#[path = "tests/migrate_admitted.rs"]
mod migrate_admitted;

#[cfg(test)]
#[path = "tests/migrate_open_window.rs"]
mod migrate_open_window;

/// Read before canonical instances open, so normalization never overwrites a later operator edit.
pub(crate) fn normalization_source() -> Result<Option<(PathBuf, SecureString)>, String> {
    if !stamped() {
        return Ok(None);
    }
    CONFIG_PATH
        .get()
        .map(|path| {
            busbar_migrate::read_config(path)
                .map(|text| (path.clone(), SecureString::from(text)))
                .map_err(text_of)
        })
        .transpose()
}

/// Validate the complete candidate before treating guarded write failure as an optional normalization.
pub(crate) async fn normalize_settled(
    source: Option<(PathBuf, SecureString)>,
    settled: Vec<busbar_migrate::Settled>,
    candidate: CandidateCheck,
) -> Result<(), String> {
    let Some((path, seen)) = source else {
        return Ok(());
    };
    tokio::task::spawn_blocking(move || {
        normalize_in(&path, &seen, &settled, &|text| {
            strict_parse(text, None)?;
            candidate(text)
        })
    })
    .await
    .map_err(|_| "the normalization writer did not finish".to_owned())?
}

/// [`normalize_settled`] once the document was read: apply the settled answers to `seen`, check
/// the result with `check`, then write it back over `path` when it is still `seen`.
fn normalize_in(
    path: &Path,
    seen: &SecureString,
    settled: &[busbar_migrate::Settled],
    check: &dyn Fn(&str) -> Result<(), String>,
) -> Result<(), String> {
    let external = std::env::var_os(busbar_migrate::RECOVERY_KEY_FILE).map(PathBuf::from);
    normalize_with_key(path, seen, settled, check, external.as_deref())
}

fn normalize_with_key(
    path: &Path,
    seen: &SecureString,
    settled: &[busbar_migrate::Settled],
    check: &dyn Fn(&str) -> Result<(), String>,
    key: Option<&Path>,
) -> Result<(), String> {
    let applied = busbar_migrate::apply_settled(seen.as_str(), path, settled, true, |name| {
        std::env::var(name).ok()
    })
    .map_err(text_of)?;
    check(applied.text())?;
    // Nothing settled differs from the document read and no secret file is planned: there is
    // nothing to write, so the directory lock (5L) is not taken and its file is not created. A
    // boot that changes nothing adds nothing beside config.yaml.
    if applied.text() == seen.as_str() && applied.secrets().is_empty() {
        return Ok(());
    }
    // The operator's file is about to be rewritten: say which of its top-level sections the settled
    // answers changed (names only, never a value) and how many secret files are planned beside it.
    tracing::info!(
        sections = %changed_sections(seen.as_str(), applied.text()),
        secret_files = applied.secrets().len(),
        "config.yaml: the opened instances' settled settings are written back"
    );
    let wanted = SecureString::from(applied.text());
    // The secret files are written first, under the same lock and only when config.yaml is still
    // the document read: config.yaml never names a `.secret` file that was not written.
    match busbar_migrate::write_back(path, &busbar_migrate::digest(seen.as_str()), &|_| {
        if let (Some(key), false) = (key, applied.secrets().is_empty()) {
            busbar_migrate::check_recovery_key(path, key)?;
        }
        busbar_migrate::write_secrets_with_key(applied.secrets(), key)?;
        Ok(wanted.as_str().to_owned())
    }) {
        Ok(_) => {}
        Err(refusal) if !applied.secrets().is_empty() => return Err(text_of(refusal)),
        Err(refusal) => tracing::warn!(
            reason = %text_of(refusal),
            "the validated normalization could not be written; the authored file is kept"
        ),
    }
    Ok(())
}

/// What a converting boot's judgement takes out of an operator entry: its 1.5.5 reference and the
/// settings it held, put back as they were.
#[cfg(test)]
type Held = (
    Option<busbar_contract::secret_ref::SecretRef>,
    busbar_contract::plugin_settings::Settings,
);

/// The planned document, as the converting boot judges it: each operator definition's 1.5.5
/// `token:` stands as the `settings: {sha256}` step 5 writes in its place, so the document is
/// judged as the stamped boot judges it rather than refused for the `token:` the write replaces.
/// Judgement retains the authored settings and defaults a missing digest to
/// [`busbar_migrate::VALIDATE_DIGEST`]. It restores the reference for step 5 to resolve through
/// the opened secret instances.
#[cfg(test)]
pub(crate) fn judged_with_operator_digest<R>(
    cfg: &mut busbar_kernel::config::RootCfg,
    judge: impl FnOnce(&busbar_kernel::config::RootCfg) -> R,
) -> R {
    fn swap(
        module: &str,
        token: &mut Option<busbar_contract::secret_ref::SecretRef>,
        settings: &mut busbar_contract::plugin_settings::Settings,
    ) -> Option<Held> {
        if token.is_none() || !busbar_kernel::config::names_operator(module.trim()) {
            return None;
        }
        let defaults =
            busbar_contract::json::from_value::<busbar_contract::plugin_settings::Settings>(
                &busbar_contract::json::json!({"sha256": busbar_migrate::VALIDATE_DIGEST}),
            )
            .expect("a one-key settings bag reads");
        let judged = defaults
            .edit(settings, &[])
            .expect("an edit with no removals cannot conflict");
        Some((token.take(), std::mem::replace(settings, judged)))
    }
    let mut defs = Vec::new();
    for (index, def) in cfg.identity_providers.values_mut().enumerate() {
        if let Some(held) = swap(&def.module, &mut def.token, &mut def.settings) {
            defs.push((index, held));
        }
    }
    let mut entries = Vec::new();
    if let Some(auth) = cfg.auth.as_mut() {
        for (index, entry) in auth
            .chain
            .iter_mut()
            .chain(auth.admin_auth.iter_mut())
            .enumerate()
        {
            if let Some(held) = swap(&entry.module, &mut entry.token, &mut entry.settings) {
                entries.push((index, held));
            }
        }
    }
    let verdict = judge(cfg);
    for (index, (token, settings)) in defs {
        if let Some(def) = cfg.identity_providers.values_mut().nth(index) {
            def.token = token;
            def.settings = settings;
        }
    }
    if let Some(auth) = cfg.auth.as_mut() {
        for (index, (token, settings)) in entries {
            if let Some(entry) = auth
                .chain
                .iter_mut()
                .chain(auth.admin_auth.iter_mut())
                .nth(index)
            {
                entry.token = token;
                entry.settings = settings;
            }
        }
    }
    verdict
}

/// The top-level keys whose value differs between `before` and `after` (added, removed or
/// changed), comma-separated, in `after`'s order then the removed ones; `?` when either does not
/// read as a mapping. Names only: a value may hold a secret.
fn changed_sections(before: &str, after: &str) -> String {
    use busbar_contract::yaml::{self, Value};
    let read = |text: &str| match yaml::from_str::<Value>(text) {
        Ok(Value::Map(pairs)) => Some(pairs),
        _ => None,
    };
    let (Some(before), Some(after)) = (read(before), read(after)) else {
        return "?".to_owned();
    };
    let name = |key: &Value| key.as_text().unwrap_or("?").to_owned();
    let find = |pairs: &[(Value, Value)], key: &Value| {
        pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };
    let mut changed: Vec<String> = after
        .iter()
        .filter(|(key, value)| find(&before, key).is_none_or(|old| !yaml::same_tree(&old, value)))
        .map(|(key, _)| name(key))
        .collect();
    changed.extend(
        before
            .iter()
            .filter(|(key, _)| find(&after, key).is_none())
            .map(|(key, _)| format!("-{}", name(key))),
    );
    changed.join(",")
}

#[cfg(test)]
#[path = "tests/migrate_stale_words.rs"]
mod stale_words_tests;
