// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `config::file_core_cfg` and the settled write-back (IF §7.2, §12.10; MIGRATE-ON-BOOT r42 §4): what
//! an instance's `open` settled, its canonical settings bag and the core config its older bag held
//! (CORE_CFG), is written back by core without interpretation, keyed by core's own instance path and
//! index (never the plugin's identity). On an unstamped boot this is step 5; on a stamped boot or a
//! reload it is the seam's patch-writer edit of the same answer.
//!
//! UPSTREAM fragments are retired by UPSTREAMS-DECLARED r3. LIMITS (empty name, once) is validated and filed nowhere (the plugin's answer is applied in
//! memory at its open); TRUST_APPROVAL (a plane instance's only) is filed at core's `trust.<instance>.<name>`;
//! ROUTE_MEDIA is filed nowhere (no key in the grammar). LIFT (empty name, one JSON pointer, once per
//! pointer) moves a literal secret out of the settings bag into a planned 0600 secret file under the
//! config directory and leaves a `{file: <path>}` reference; the value never enters a report. Any
//! other section refuses CONFIG naming the instance index. On a stamped boot (a current config moves
//! nothing) every fragment refuses too, but one: a plane's TRUST_APPROVAL beside the conversion of its
//! own older section (a stamped document whose section still holds the operator's root inline, RULES
//! "old settings are migrated, never refused"); one handed back for a section it did not convert
//! refuses. Each fragment's own schema is the boot's strict parse of the
//! result (`Check`), which runs on the planned document before anything is written.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use busbar_contract::secure::{SecureString, SecureVec, SecureYaml};
use busbar_contract::yaml::{self, MappingExt, Pairs, Value};
use busbar_kernel::governance::at_rest::lifted;

use crate::patch::{rewrite, schema_insert};
use crate::templates::{is_template, Template};
use crate::{Env, Refusal};

/// `abi::core_cfg::*` (IF §8.8): the sections a plugin's `open` may hand back. 1, 5 and 6 are retired
/// and never reused.
pub mod section {
    // Section 1 (host-global upstream) is retired by UPSTREAMS-DECLARED r3. The numbers are the sdk's own.
    pub use busbar_contract::section::core_cfg::{LIFT, LIMITS, ROUTE_MEDIA, TRUST_APPROVAL};
}

/// One CORE_CFG fragment: the section, its name and its value in that section's grammar.
#[derive(Debug, Clone)]
pub struct CoreCfg {
    pub section: u32,
    pub name: String,
    pub value: SecureYaml,
}

/// What instance `index`'s `open` settled. `path` is core's path of the instance's block in the
/// document (`["store"]`, `["auth", "<name>"]`); `settings` is the text of the value that replaces its `settings` bag (`None`: the
/// bag as written; guarded text, never a readable tree), secret references already restored to the operator's form.
#[derive(Debug, Clone)]
pub struct Settled {
    pub index: u32,
    pub path: Vec<String>,
    pub settings: Option<SecureString>,
    pub core_cfg: Vec<CoreCfg>,
    /// Exact pointers authorized by core from admitted describe paths and typed core leaves.
    /// Never infer this set from CONFIG strings or from requested LIFT fragments.
    pub allowed_lifts: std::collections::BTreeSet<String>,
    /// The 1.5.5 literal secrets the plugin was handed at its declared secret positions, as they stood
    /// before its `open`. The settled document may hold none of them in plaintext (#441).
    pub known_secrets: Vec<SecureString>,
    /// A plane's declared registration pointers (`D_UPSTREAM_PATH`, RFC 6901, last token `*`):
    /// where the read lifted each registration's own `hooks:` from, so the write-back keeps them.
    pub registrations: Vec<String>,
    pub placement: BagPlacement,
}

/// Core's authored location of the config bag, never chosen by the plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BagPlacement {
    Settings,
    Block,
    /// An auth binding's `config:` object `{style, credential, settings}` (LEGACY-KEYFILE-MARKER r2 §6).
    Config,
    /// The settled `credential` of core's implicit binding for one provider, filed as that provider's
    /// `api_key` (`path` = `["providers", "<p>"]`): the documented 1.6 shape
    /// `providers.<p>: {auth: <style>, api_key: <reference>}` (docs/migration-1.6.md, docs/providers.md).
    /// Only a secret reference is filed, never a value; nothing else of the binding is written.
    ProviderCredential,
}

/// A planned 0600 secret file: a lifted literal. The bytes are wiped on drop and never printed.
pub struct SecretFile {
    path: PathBuf,
    bytes: SecureVec,
}

impl SecretFile {
    /// The file a step lifts `bytes` to: the slot `pointer` of `instance`, beside `config` (the
    /// directory [`apply_settled`] lifts into, named as it names a lift).
    ///
    /// # Errors
    /// CONFIG when that path is not UTF-8. On error the caller retains the guarded bytes.
    pub(crate) fn lifted(
        config: &Path,
        instance: &[String],
        pointer: &str,
        bytes: &mut SecureVec,
    ) -> Result<Self, Refusal> {
        let dir = lift_dir(config);
        let path = secret_path(&dir, instance, pointer)?;
        Ok(Self {
            path,
            bytes: std::mem::take(bytes),
        })
    }

    /// Where the file is written.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The slot's exact UTF-8 bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for SecretFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretFile")
            .field("path", &self.path)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// The settled answers applied to a document: its new text, one report line per change, and the
/// secret files to write first.
#[derive(Debug)]
pub struct Applied {
    text: String,
    report: Vec<String>,
    secrets: Vec<SecretFile>,
    renamed: Vec<crate::renamed_groups::Renamed>,
}

impl Applied {
    /// The groups a plane's answer renamed, `(1.5.5 name, written name)` (MIG-RENAME-GRANTS): the
    /// role bindings of [`Applied::text`] already grant the written names, and the records step
    /// rewrites each stored key's grant the same way.
    #[must_use]
    pub fn renamed(&self) -> &[(String, String)] {
        &self.renamed
    }

    /// The document after the settled answers.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// One line per change (never a secret value).
    #[must_use]
    pub fn report(&self) -> &[String] {
        &self.report
    }

    /// The secret files a lift planned.
    #[must_use]
    pub fn secrets(&self) -> &[SecretFile] {
        &self.secrets
    }
}

fn refuse(index: u32, text: &str) -> Refusal {
    Refusal::Config(format!("instance {index}: {text}"))
}

/// The instance's block: the mapping at `path` of the document.
fn block_mut<'v>(root: &'v mut Pairs, path: &[String]) -> Option<&'v mut Pairs> {
    let (first, rest) = path.split_first()?;
    let Some(Value::Map(head)) = root.get_key_mut(first.as_str()) else {
        return None;
    };
    let mut at: &mut Pairs = head;
    for key in rest {
        let Some(Value::Map(inner)) = at.get_key_mut(key.as_str()) else {
            return None;
        };
        at = inner;
    }
    Some(at)
}

/// RFC 6901 over a settings bag.
fn pointer_mut<'v>(root: &'v mut Value, pointer: &str) -> Option<&'v mut Value> {
    if pointer.is_empty() {
        return Some(root);
    }
    let mut at = root;
    for raw in pointer.strip_prefix('/')?.split('/') {
        let mut step = String::new();
        let mut chars = raw.chars();
        while let Some(ch) = chars.next() {
            step.push(match ch {
                '~' => match chars.next()? {
                    '0' => '~',
                    '1' => '/',
                    _ => return None,
                },
                other => other,
            });
        }
        at = match at {
            Value::Map(entries) => {
                let found = entries
                    .iter()
                    .position(|(key, _)| key.as_text() == Some(step.as_str()))?;
                &mut entries[found].1
            }
            Value::Array(items) => {
                if step.is_empty()
                    || !step.bytes().all(|b| b.is_ascii_digit())
                    || (step.len() > 1 && step.starts_with('0'))
                {
                    return None;
                }
                items.get_mut(step.parse::<usize>().ok()?)?
            }
            _ => return None,
        };
    }
    Some(at)
}

/// Each registration's own `hooks:` list is core's (DESIGN-REVIEW M4): the read lifts it off at
/// the plane's declared registration pointers, so the plane never reads it and its settled bag
/// never states it. The settled bag keeps the operator's list at every member it holds; a bag
/// stating one is a plane writing core's configuration: refused, nothing written.
fn keep_registration_hooks(
    answer: &Settled,
    block: &Pairs,
    settled: Pairs,
) -> Result<Pairs, Refusal> {
    use busbar_contract::section::REGISTRATION_HOOKS_KEY as HOOKS;
    let mut written = Value::Map(block.clone());
    let mut settled = Value::Map(settled);
    for pointer in &answer.registrations {
        let parent = pointer.strip_suffix("/*").ok_or_else(|| {
            refuse(
                answer.index,
                "a registration path is not a pointer ending in `/*`",
            )
        })?;
        let held = match pointer_mut(&mut written, parent) {
            Some(Value::Map(held)) => Some(&*held),
            _ => None,
        };
        let Some(Value::Map(members)) = pointer_mut(&mut settled, parent) else {
            continue;
        };
        for (member, entry) in members.iter_mut() {
            let Value::Map(entry) = entry else {
                continue;
            };
            if entry.contains_key(HOOKS) {
                return Err(refuse(
                    answer.index,
                    &format!(
                        "the settled settings state a registration's `{HOOKS}`, which is core's \
                         in a plane section; a plane never writes it"
                    ),
                ));
            }
            let kept = member
                .as_text()
                .and_then(|name| held?.get_key(name))
                .and_then(|written| written.as_map()?.get_key(HOOKS));
            if let Some(list) = kept {
                entry.insert_key(HOOKS, list.clone());
            }
        }
    }
    match settled {
        Value::Map(settled) => Ok(settled),
        _ => Err(refuse(
            answer.index,
            "a whole-block CONFIG must be an object",
        )),
    }
}

/// The directory beside `config` (config.yaml) that lifted secrets are written in, absolute.
fn lift_dir(config: &Path) -> PathBuf {
    match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            std::path::absolute(parent).unwrap_or_else(|_| parent.to_path_buf())
        }
        _ => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    }
}

/// The file, in `dir`, a lifted secret is written to.
fn secret_path(dir: &Path, instance: &[String], pointer: &str) -> Result<PathBuf, Refusal> {
    let digest = busbar_contract::crypto::sha256(pointer.as_bytes());
    let tag: String = digest[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let slug: String = instance
        .join("-")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let file = dir.join(format!("{slug}.{tag}.{}", lifted::EXTENSION));
    if file.to_str().is_none() {
        return Err(Refusal::Config(format!(
            "{} is not UTF-8, so a lifted secret cannot be referenced there; nothing was written",
            file.display()
        )));
    }
    Ok(file)
}

/// What one instance's settled answer changes inside its own block: its bag, its `limits`, its lifts.
fn settle_block(
    block: &mut Pairs,
    answer: &Settled,
    resolved: Option<&Value>,
    dir: &Path,
    report: &mut Vec<String>,
    secrets: &mut Vec<SecretFile>,
) -> Result<(), Refusal> {
    if answer.placement == BagPlacement::Block {
        let mut wrapped = vec![(Value::from("settings"), Value::Map(block.clone()))];
        let mut nested = answer.clone();
        nested.placement = BagPlacement::Settings;
        settle_block(&mut wrapped, &nested, resolved, dir, report, secrets)?;
        let Some(Value::Map(bag)) = wrapped.get_key("settings") else {
            return Err(refuse(
                answer.index,
                "a whole-block CONFIG must be an object",
            ));
        };
        // Core's own words in a plane section (its rate lanes, fees, transport acceptance and routes)
        // are lifted off the section before the plane reads it, so the plane's bag never carries
        // them: they stay as the operator wrote them. A bag that states one otherwise is a plane
        // writing core's configuration: refused, nothing written. The one exception is a route
        // audience the plane's migrate adds ([`settle_routes`]). The reserved section keys core
        // consumes (the all-section `hooks:` attach list, `upstream_credentials`,
        // `usage_observations`) are core's the same way: a plane's bag that leaves one out never
        // drops the operator's (an every-group gate would otherwise vanish on the upgrade).
        let mut settled = bag.clone();
        for key in busbar_kernel::config::prepass::PLANE_CORE_KEYS
            .into_iter()
            .chain(
                busbar_contract::section::RESERVED_SECTION_KEYS
                    .iter()
                    .copied(),
            )
        {
            let written = block.get_key(key);
            if key == busbar_kernel::config::prepass::PLANE_ROUTES_KEY {
                if let Some(routes) =
                    settle_routes(answer.index, written, settled.get_key(key), report)?
                {
                    settled.insert_key(key, routes);
                }
                continue;
            }
            if settled
                .get_key(key)
                .is_some_and(|stated| Some(stated) != written)
            {
                return Err(refuse(
                    answer.index,
                    &format!(
                        "the settled settings state `{key}`, which is core's in a plane section; \
                         a plane never writes it"
                    ),
                ));
            }
            if let Some(written) = written {
                settled.insert_key(key, written.clone());
            }
        }
        block.clone_from(&keep_registration_hooks(answer, block, settled)?);
        if let Some(limits) = wrapped.get_key("limits") {
            block.insert_key("limits", limits.clone());
        }
        return Ok(());
    }
    let index = answer.index;
    let shown = answer.path.join(".");
    if answer.placement == BagPlacement::ProviderCredential {
        return settle_provider_credential(block, answer, &shown, report);
    }
    // Core authors the bag's key: a binding's `config:` object, else the instance's `settings:`.
    let bag_key = if answer.placement == BagPlacement::Config {
        "config"
    } else {
        "settings"
    };
    if let Some(settings) = &answer.settings {
        let mut bag: Value = yaml::from_str(settings.as_str()).map_err(|_| {
            refuse(
                index,
                "the settled settings are not a YAML value; nothing was written",
            )
        })?;
        // The plugin read its bag interpolated: a value it settled that equals the resolved
        // reading of a `${VAR}` slot keeps the slot, so no environment value is written (1t).
        if let (Some(template), Some(resolved)) = (block.get_key(bag_key), resolved) {
            crate::templates::keep_slots(&mut bag, template, resolved);
        }
        block.insert_key(bag_key, bag);
    }
    let mut limits_seen = false;
    let mut lifted: Vec<&str> = Vec::new();
    for frag in &answer.core_cfg {
        match frag.section {
            section::LIMITS => {
                if !frag.name.is_empty() || limits_seen {
                    return Err(refuse(
                        index,
                        "`limits` carries an empty name and appears once",
                    ));
                }
                limits_seen = true;
                if !matches!(&*frag.value, Value::Map(_)) {
                    return Err(refuse(index, "`limits` is not a mapping"));
                }
                report.push(format!(
                    "{shown}: instance {index}'s old limits are not filed: the instance runs at its \
                     kind's defaults, with the plugin's own answer applied in-process at its open"
                ));
            }
            section::LIFT => {
                let (Some(pointer), true) = (frag.value.as_text(), frag.name.is_empty()) else {
                    return Err(refuse(
                        index,
                        "a lift carries an empty name and one JSON pointer string",
                    ));
                };
                if !answer.allowed_lifts.contains(pointer) {
                    return Err(refuse(
                        index,
                        "a lift names a slot not authorized by its admitted secret grammar",
                    ));
                }
                if lifted.contains(&pointer) {
                    return Err(refuse(
                        index,
                        &format!("the lift of `{pointer}` appears more than once"),
                    ));
                }
                lifted.push(pointer);
                let bag = block.get_key_mut(bag_key).ok_or_else(|| {
                    refuse(
                        index,
                        "a lift names a slot, but the instance has no settings",
                    )
                })?;
                let slot = pointer_mut(bag, pointer)
                    .filter(|slot| slot.as_text().is_some())
                    .ok_or_else(|| {
                        refuse(
                            index,
                            &format!("the lift of `{pointer}` names no string in its settings"),
                        )
                    })?;
                // A `${VAR}` slot is already a reference (to the environment), never a literal to
                // lift: it stays as written.
                if is_template(slot) {
                    report.push(format!(
                        "{shown}: `{pointer}` uses `${{VAR}}`, so it stays an environment reference"
                    ));
                    continue;
                }
                let file = secret_path(dir, &answer.path, pointer)?;
                let reference = Value::Map(vec![(
                    Value::from("file"),
                    Value::from(file.to_str().unwrap_or_default()),
                )]);
                let Value::Text(literal) = std::mem::replace(slot, reference) else {
                    return Err(refuse(index, "a lifted slot was not text"));
                };
                report.push(format!(
                    "{shown}: the literal secret at `{pointer}` moved to the 0600 file {}",
                    file.display()
                ));
                secrets.push(SecretFile {
                    path: file,
                    bytes: SecureVec::from(literal.into_bytes()),
                });
            }
            _ => {}
        }
    }
    // #441: a literal the plugin left at a declared secret position without asking for its LIFT is
    // lifted by core, so the write-back never persists a declared secret as plaintext. An empty
    // value is not a secret and stays.
    for pointer in &answer.allowed_lifts {
        if lifted.contains(&pointer.as_str()) {
            continue;
        }
        let Some(bag) = block.get_key_mut("settings") else {
            break;
        };
        let Some(slot) = pointer_mut(bag, pointer) else {
            continue;
        };
        // A `${VAR}` slot is an environment reference, not a literal: it stays as written.
        if !slot.as_text().is_some_and(|text| !text.is_empty()) || is_template(slot) {
            continue;
        }
        let file = secret_path(dir, &answer.path, pointer)?;
        let reference = Value::Map(vec![(
            Value::from("file"),
            Value::from(file.to_str().unwrap_or_default()),
        )]);
        let Value::Text(literal) = std::mem::replace(slot, reference) else {
            continue;
        };
        report.push(format!(
            "{shown}: the literal secret at `{pointer}` was not lifted by its instance; core moved it \
             to the 0600 file {}",
            file.display()
        ));
        secrets.push(SecretFile {
            path: file,
            bytes: SecureVec::from(literal.into_bytes()),
        });
    }
    // #441: a known 1.5.5 secret value may not remain in plaintext anywhere else in the bag (the
    // instance moved it to a position it does not declare secret).
    if !answer.known_secrets.is_empty() {
        if let Some(bag) = block.get_key("settings") {
            let mut found = None;
            find_known(bag, "", &answer.known_secrets, &mut found);
            if let Some(pointer) = found {
                return Err(refuse(
                    index,
                    &format!(
                        "a 1.5.5 secret value stays in plaintext at `{pointer}`, a position the image \
                         does not declare secret; keep it at its declared secret position or in a \
                         secret reference. Nothing was written"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// A route id as either YAML form writes it (`2` or `"2"`): a route number.
fn route_number(key: &Value) -> Option<u32> {
    match key {
        Value::Text(text)
            if !text.is_empty()
                && text.bytes().all(|b| b.is_ascii_digit())
                && (text.len() == 1 || !text.starts_with('0')) =>
        {
            text.parse().ok()
        }
        Value::Integer(number) => u32::try_from(i128::from(*number)).ok(),
        _ => None,
    }
}

/// A plane block's `routes` after its settled answer (DESIGN-REFINE §17, D6). `written` is the
/// operator's, `stated` the plane's. A plane's migrate may add an audience to a route the operator
/// bound none on (stricter: the route then admits only tokens for that resource), as an absolute
/// http(s) URI without a fragment (RFC 8707 §2); an equal one is a restatement. It never changes or
/// removes an audience (a route it omits keeps what the operator wrote) and never writes any other
/// route key (`auth_instances` above all: which credentials a route admits is the operator's).
/// `None`: no `routes` key in the block.
fn settle_routes(
    index: u32,
    written: Option<&Value>,
    stated: Option<&Value>,
    report: &mut Vec<String>,
) -> Result<Option<Value>, Refusal> {
    use busbar_kernel::config::prepass::{is_resource_indicator, PLANE_ROUTE_AUDIENCE_KEY};
    let Some(stated) = stated else {
        return Ok(written.cloned());
    };
    if Some(stated) == written {
        return Ok(written.cloned());
    }
    let Value::Map(stated) = stated else {
        return Err(refuse(
            index,
            "the settled settings state `routes` that is not a mapping; a plane states only a route's audience",
        ));
    };
    let mut routes = match written {
        None => Vec::new(),
        Some(Value::Map(routes)) => routes.clone(),
        Some(_) => {
            return Err(refuse(
                index,
                "`routes` as written is not a mapping, so no audience can be added to it",
            ))
        }
    };
    for (key, entry) in stated {
        let Some(id) = route_number(key) else {
            return Err(refuse(
                index,
                "the settled settings state a route that is not a route number",
            ));
        };
        let Value::Map(entry) = entry else {
            return Err(refuse(
                index,
                &format!("the settled settings state `routes.{id}` that is not a mapping"),
            ));
        };
        let at = routes
            .iter()
            .position(|(written, _)| route_number(written) == Some(id));
        for (member, value) in entry {
            let member = member.as_text().unwrap_or_default();
            let held = at.and_then(|at| match &routes[at].1 {
                Value::Map(route) => route.get_key(member),
                _ => None,
            });
            if member != PLANE_ROUTE_AUDIENCE_KEY {
                if held == Some(value) {
                    continue;
                }
                return Err(refuse(
                    index,
                    &format!(
                        "the settled settings state `routes.{id}.{member}`, which is core's; a plane \
                         never writes it"
                    ),
                ));
            }
            let Some(audience) = value.as_text().filter(|uri| is_resource_indicator(uri)) else {
                return Err(refuse(
                    index,
                    &format!(
                        "the settled settings state `routes.{id}.{member}` that is not an absolute \
                         http(s) URI naming a host with no fragment (RFC 8707 section 2)"
                    ),
                ));
            };
            match held {
                Some(held) if held == value => {}
                Some(_) => {
                    return Err(refuse(
                        index,
                        &format!(
                        "the settled settings change `routes.{id}.{member}`, which the operator \
                             wrote; a plane never changes or removes an audience"
                    ),
                    ))
                }
                None => {
                    let route = match at {
                        Some(at) => &mut routes[at].1,
                        None => {
                            routes.push((key.clone(), Value::Map(Vec::new())));
                            let last = routes.len() - 1;
                            &mut routes[last].1
                        }
                    };
                    let Value::Map(route) = route else {
                        return Err(refuse(
                            index,
                            &format!("`routes.{id}` as written is not a mapping"),
                        ));
                    };
                    route.insert_key(member, Value::from(audience));
                    report.push(format!(
                        "instance {index}: route {id} is bound to the audience its older settings named \
                         (`routes.{id}.{member}`)"
                    ));
                }
            }
        }
    }
    Ok(Some(Value::Map(routes)))
}

/// [`BagPlacement::ProviderCredential`]: the provider's `api_key` becomes the settled binding's
/// `credential`, a secret reference (a mapping), never a literal. The binding answers no core config.
fn settle_provider_credential(
    block: &mut Pairs,
    answer: &Settled,
    shown: &str,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let index = answer.index;
    if !answer.core_cfg.is_empty() {
        return Err(refuse(
            index,
            "a provider's credential binding answered core config, which has no place in the \
             provider; nothing was written",
        ));
    }
    let Some(settings) = &answer.settings else {
        return Ok(());
    };
    let bag: Value = yaml::from_str(settings.as_str()).map_err(|_| {
        refuse(
            index,
            "the settled settings are not a YAML value; nothing was written",
        )
    })?;
    let credential = match &bag {
        Value::Map(pairs) => pairs.get_key("credential").cloned(),
        _ => None,
    };
    let Some(credential @ Value::Map(_)) = credential else {
        return Err(refuse(
            index,
            &format!(
                "`{shown}.api_key`: the settled credential is not a secret reference; nothing was \
                 written"
            ),
        ));
    };
    if block.get_key("api_key") != Some(&credential) {
        block.insert_key("api_key", credential);
        report.push(format!(
            "{shown}.api_key: its 1.5.5 credential is now an explicit secret reference"
        ));
    }
    Ok(())
}

/// Whether a known secret is distinctive enough to refuse on: at least 8 bytes and not a bare
/// boolean or number. A short or generic value (`true`, `admin`, `1234`) legitimately recurs as an
/// ordinary setting, so matching it would refuse correct migrations (#441).
fn distinctive(secret: &str) -> bool {
    secret.len() >= 8 && !matches!(secret, "true" | "false") && secret.parse::<f64>().is_err()
}

/// The first pointer under `at` whose text equals one of the `known` secrets.
fn find_known(value: &Value, at: &str, known: &[SecureString], found: &mut Option<String>) {
    if found.is_some() {
        return;
    }
    match value {
        Value::Text(text) => {
            if known
                .iter()
                .any(|secret| distinctive(secret.as_str()) && secret.as_str() == text.as_str())
            {
                *found = Some(at.to_owned());
            }
        }
        Value::Map(entries) => {
            for (key, child) in entries {
                let step = key
                    .as_text()
                    .unwrap_or("")
                    .replace('~', "~0")
                    .replace('/', "~1");
                find_known(child, &format!("{at}/{step}"), known, found);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                find_known(child, &format!("{at}/{index}"), known, found);
            }
        }
        _ => {}
    }
}

/// Apply `settled` to `text` (config.yaml, after the chain): each instance's bag replaced, its
/// CORE_CFG filed, its LIFT pointers lifted. `stamped` is a stamped boot or a reload: no fragment is
/// then accepted but a plane's TRUST_APPROVAL handed back with the conversion of its own older
/// section (the block the answer settles changes). Nothing is written; the secret files are the
/// caller's to write ([`write_secrets`]).
///
/// # Errors
/// CONFIG naming the instance index for any rule above, or when the patch writer cannot keep the
/// operator's text (VERIFY).
#[cold]
#[inline(never)]
pub fn apply_settled(
    text: &str,
    config: &Path,
    settled: &[Settled],
    stamped: bool,
    env: Env,
) -> Result<Applied, Refusal> {
    let mut report = Vec::new();
    let mut secrets = Vec::new();
    let mut renamed: Vec<crate::renamed_groups::Renamed> = Vec::new();
    // The section each rename was made in, in step with `renamed`.
    let mut renamed_in: Vec<String> = Vec::new();
    if settled.is_empty() {
        return Ok(Applied {
            text: text.to_owned(),
            report,
            secrets,
            renamed,
        });
    }
    let template = Template::read(text, env, "config.yaml")?;
    let mut after = template.tree().clone();
    let dir = lift_dir(config);
    let Value::Map(root) = &mut after else {
        return Ok(Applied {
            text: text.to_owned(),
            report,
            secrets,
            renamed,
        });
    };
    for answer in settled {
        let index = answer.index;
        if stamped
            && answer
                .core_cfg
                .iter()
                .any(|frag| frag.section != section::TRUST_APPROVAL)
        {
            return Err(refuse(
                index,
                "answered core config for a current config, which moves nothing; the instance \
                 must not hand back CORE_CFG when its settings are already canonical",
            ));
        }
        let shown = answer.path.join(".");
        let inserted = answer.placement == BagPlacement::Block
            && answer.path.len() == 1
            && root.get_key(answer.path[0].as_str()).is_none();
        if inserted {
            schema_insert(root, &answer.path[0], Value::Map(Vec::new()));
        }
        let block = block_mut(root, &answer.path).ok_or_else(|| {
            refuse(
                index,
                &format!("`{shown}` is not an instance block of this document"),
            )
        })?;
        let before = (stamped && !answer.core_cfg.is_empty()).then(|| block.clone());
        let handed = (answer.placement == BagPlacement::Block).then(|| block.clone());
        // The resolved reading (I) of what sits where the settled bag goes, for keeping its slots.
        let resolved_block = answer
            .path
            .iter()
            .try_fold(template.resolved(), |at, key| match at {
                Value::Map(pairs) => pairs.get_key(key.as_str()),
                _ => None,
            });
        let resolved = match answer.placement {
            BagPlacement::Block => resolved_block,
            BagPlacement::Settings => resolved_block.and_then(|at| match at {
                Value::Map(pairs) => pairs.get_key("settings"),
                _ => None,
            }),
            BagPlacement::Config => resolved_block.and_then(|at| match at {
                Value::Map(pairs) => pairs.get_key("config"),
                _ => None,
            }),
            BagPlacement::ProviderCredential => None,
        };
        settle_block(block, answer, resolved, &dir, &mut report, &mut secrets)?;
        // A block this answer opened and left empty settles nothing: it is not written, so a document
        // the answers do not change is written back as it was read.
        let emptied = inserted && block.is_empty();
        if let Some(handed) = handed {
            let found = crate::renamed_groups::renamed(&handed, block);
            // The section the groups were renamed in: the plane's block, whose root term names its
            // grant field.
            let section = answer.path.first().cloned().unwrap_or_default();
            renamed_in.extend(found.iter().map(|_| section.clone()));
            renamed.extend(found);
        }
        if let Some(before) = before {
            // On a stamped document an approval stands only beside the conversion it came from:
            // the instance's own section, written in an older shape that held the operator's root
            // inline, is converted in the same answer. A section already canonical moves nothing.
            if yaml::same_tree(&Value::Map(before), &Value::Map(block.clone())) {
                return Err(refuse(
                    index,
                    "answered a trust approval for a current config whose section it did not \
                     convert, which moves nothing; an approval is handed back only with the \
                     conversion of the older section that held it",
                ));
            }
        }
        if emptied {
            root.retain(|(key, _)| key.as_text() != Some(answer.path[0].as_str()));
        }
        for frag in &answer.core_cfg {
            match frag.section {
                section::LIMITS | section::LIFT => {}
                section::TRUST_APPROVAL => {
                    file_trust_approval(root, answer, frag, &mut report)?;
                }
                section::ROUTE_MEDIA => {
                    report.push(format!(
                        "{shown}: instance {index}'s core config section {} is not filed: \
                         the grammar has no key for it",
                        frag.section
                    ));
                }
                other => {
                    return Err(refuse(
                        index,
                        &format!("core config section {other} is not one this release reads"),
                    ));
                }
            }
        }
    }
    // A 1.5.5 name two answers renamed differently is no certain rename for either.
    let twice: Vec<String> = renamed
        .iter()
        .filter(|(old, _)| renamed.iter().filter(|(other, _)| other == old).count() > 1)
        .map(|(old, _)| old.clone())
        .collect();
    let mut kept: Vec<crate::renamed_groups::Renamed> = Vec::new();
    let mut kept_in: Vec<String> = Vec::new();
    for (rename, section) in renamed.into_iter().zip(renamed_in) {
        if !twice.contains(&rename.0) {
            kept.push(rename);
            kept_in.push(section);
        }
    }
    renamed = kept;
    // Each plane's bindings follow its own renames, under its grant field (`allowed_<root term>`,
    // the generic grant rule); core spells no grant.
    let mut sections: Vec<&str> = Vec::new();
    for section in &kept_in {
        if !section.is_empty() && !sections.contains(&section.as_str()) {
            sections.push(section);
        }
    }
    for section in sections {
        let of: Vec<crate::renamed_groups::Renamed> = renamed
            .iter()
            .zip(&kept_in)
            .filter(|(_, within)| within.as_str() == section)
            .map(|(rename, _)| rename.clone())
            .collect();
        crate::renamed_groups::rewrite_bindings(
            root,
            &format!("allowed_{section}"),
            &of,
            &mut report,
        );
    }
    let patched = rewrite(text, template.tree(), &after, "config.yaml")?;
    if patched != text {
        template.parity(&patched, &after, env, "config.yaml")?;
    }
    Ok(Applied {
        text: patched,
        report,
        secrets,
        renamed,
    })
}

/// TRUST_APPROVAL (IF §12.10, §12.14): file one approval of a plane instance at `trust.<instance>.<name>`,
/// core's top-level `trust` key (`name` = the instance's configured upstream). Only a plane instance has
/// counterparties, so any other instance's answer refuses. The value is filed verbatim; its grammar, and
/// whether `name` is an upstream the instance has, are the boot's strict parse of the planned document
/// (`Check`), which runs before anything is written. An approval already held there with another value is
/// the operator's and is never overwritten. The report names the place, never the value.
fn file_trust_approval(
    root: &mut Pairs,
    answer: &Settled,
    frag: &CoreCfg,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    const KEY: &str = "trust";
    let index = answer.index;
    let (BagPlacement::Block, [instance]) = (answer.placement, answer.path.as_slice()) else {
        return Err(refuse(
            index,
            "answered a trust approval (core config section 2), which only a plane instance has: \
             no other kind has counterparties",
        ));
    };
    let name = frag.name.as_str();
    if name.trim().is_empty() {
        return Err(refuse(
            index,
            "answered a trust approval that names no upstream",
        ));
    }
    if root.get_key(KEY).is_none() {
        schema_insert(root, KEY, Value::Map(Vec::new()));
    }
    let Some(Value::Map(trust)) = root.get_key_mut(KEY) else {
        return Err(refuse(index, "`trust` is not a mapping of this document"));
    };
    if trust.get_key(instance.as_str()).is_none() {
        trust.push((Value::from(instance.as_str()), Value::Map(Vec::new())));
    }
    let Some(Value::Map(approvals)) = trust.get_key_mut(instance.as_str()) else {
        return Err(refuse(
            index,
            &format!("`trust.{instance}` is not a mapping of this document"),
        ));
    };
    match approvals.get_key(name) {
        Some(held) if yaml::same_tree(held, &frag.value) => {}
        Some(_) => {
            return Err(refuse(
                index,
                &format!(
                    "`trust.{instance}.{name}` already holds another approval; the operator's \
                     approval is never overwritten"
                ),
            ));
        }
        None => {
            approvals.push((Value::from(name), (*frag.value).clone()));
            report.push(format!(
                "{instance}: instance {index}'s trust approval for upstream `{name}` is filed at \
                 `trust.{instance}.{name}`"
            ));
        }
    }
    Ok(())
}

fn conflict(secret: &SecretFile) -> Refusal {
    Refusal::Config(format!(
        "{} exists and does not authenticate as the expected lifted credential",
        secret.path.display()
    ))
}

fn secret_exists(secret: &SecretFile, key: &Path) -> Result<bool, Refusal> {
    use std::io::{ErrorKind, Read};
    let path = secret.path();
    let metadata = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        other => other.map_err(|_| conflict(secret))?,
    };
    let limit = lifted::MAX_FILE_BYTES as u64;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(conflict(secret));
    }
    let file = std::fs::File::open(path).map_err(|_| conflict(secret))?;
    let mut raw = Vec::new();
    let result = file.take(limit + 1).read_to_end(&mut raw);
    let raw = SecureVec::from(raw);
    result.map_err(|_| conflict(secret))?;
    if raw.len() as u64 > limit {
        return Err(conflict(secret));
    }
    let value = lifted::open(path, &raw, key).map_err(|_| conflict(secret))?;
    if value.as_bytes() != secret.bytes() {
        return Err(conflict(secret));
    }
    Ok(true)
}

/// Check existing destinations and collisions between the two sources of lifted secrets.
pub(crate) fn check_secrets(
    first: &[SecretFile],
    second: &[SecretFile],
    key: &Path,
) -> Result<(), Refusal> {
    let mut seen = std::collections::BTreeMap::new();
    for secret in first.iter().chain(second) {
        if seen
            .insert(&secret.path, secret.bytes())
            .is_some_and(|previous| previous != secret.bytes())
        {
            return Err(Refusal::Config(format!(
                "conflicting lifted secrets name {}",
                secret.path.display()
            )));
        }
        secret_exists(secret, key)?;
    }
    Ok(())
}

/// 5a: seal each planned value before opening its private, exclusive temporary
/// beside its destination. Publish the synced temporary without overwriting a competitor, then the directory is
/// fsynced. A crash leaves the file absent or whole, never partial; a failure removes the
/// temporary. A file already there with the same bytes (an interrupted upgrade's) is kept; one
/// with other bytes is refused, nothing overwritten.
///
/// # Errors
/// CONFIG naming the file.
#[cold]
#[inline(never)]
pub fn write_secrets(secrets: &[SecretFile]) -> Result<(), Refusal> {
    let key = std::env::var_os(lifted::KEY_ENV).map(PathBuf::from);
    write_secrets_with_key(secrets, key.as_deref())
}

/// Publish authenticated lifted values with the externally held deployment key.
/// Existing external references produce no planned files and require no key here.
pub fn write_secrets_with_key(secrets: &[SecretFile], key: Option<&Path>) -> Result<(), Refusal> {
    for secret in secrets {
        let key = key.ok_or_else(|| {
            Refusal::Config(format!(
                "set {} to the migration recovery key",
                lifted::KEY_ENV
            ))
        })?;
        if secret_exists(secret, key)? {
            continue;
        }
        let shown = secret.path.display();
        let ciphertext = lifted::seal(secret.path(), secret.bytes(), key).map_err(|_| {
            Refusal::Config(format!("cannot seal the lifted credential for {shown}"))
        })?;
        let temp =
            crate::files::sibling(&secret.path, &format!(".busbar-new.{}", std::process::id()));
        let _ = std::fs::remove_file(&temp);
        // 0600 on Unix from creation. On Windows the file takes the inheritable ACEs of
        // config.yaml's directory: readable by no one who could not already read config.yaml,
        // which held the literal.
        let written = crate::files::new_private(&temp).and_then(|mut file| {
            file.write_all(ciphertext.as_bytes())?;
            file.sync_all()
        });
        #[cfg(test)]
        let written = written.and_then(|()| {
            if FAIL_BEFORE_RENAME.with(std::cell::Cell::take) {
                return Err(std::io::Error::other("test seam: failed before the rename"));
            }
            Ok(())
        });
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temp);
            return Err(Refusal::Config(format!(
                "cannot write {shown}: {error}; nothing was renamed"
            )));
        }
        // Publish without replacing a file created concurrently. An identical authenticated
        // winner is a successful retry; an unrelated file stays intact.
        let publish = std::fs::hard_link(&temp, &secret.path);
        let cleanup = std::fs::remove_file(&temp);
        match publish {
            Ok(()) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists && secret_exists(secret, key)? => {
            }
            Err(e) => return Err(Refusal::Config(format!("cannot publish {shown}: {e}"))),
        }
        cleanup
            .map_err(|e| Refusal::Config(format!("cannot remove temporary for {shown}: {e}")))?;
        crate::files::sync_directory(secret.path.parent().unwrap_or(Path::new(".")))
            .map_err(|e| Refusal::Config(format!("cannot sync the directory for {shown}: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Test seam: the next secret write on this thread fails after its bytes are written and
    /// fsynced and before they are put in place (a crash or an error between the two).
    pub(crate) static FAIL_BEFORE_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
#[path = "tests/settle_tests.rs"]
mod tests;
