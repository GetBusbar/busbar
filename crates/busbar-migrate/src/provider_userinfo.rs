// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `provider-userinfo` (UD-74, D117): a 1.5.5 provider whose `base_url` carries a userinfo
//! (`https://user:password@host/...`). 1.5.5 dialed providers through reqwest, which sent that userinfo
//! as `authorization: Basic base64(user:password)` unless the request already carried its own
//! `authorization` (the provider's `api_key`, or an `Authorization` header it set), which won. 1.6.0
//! refuses a userinfo in a provider URL, so the upgrade strips it from the URL and:
//!
//! - with no `api_key` and no `Authorization` header: binds the provider to an explicit auth-header
//!   instance `identity-providers.<p>-basic` of style `basic` (RFC 7617), its `settings.user` the URL's
//!   user and its credential the URL's password, lifted to a 0600 secret file beside config.yaml and
//!   referenced as `{file: <path>}`;
//! - with either set: drops the userinfo (1.5.5 never sent it) and reports that.
//!
//! The password is never printed: report lines name the provider, the instance and the file only.

use std::path::Path;

use busbar_contract::secure::SecureVec;
use busbar_contract::yaml::{MappingExt as _, Pairs, Value, ValueExt};

use crate::settle::SecretFile;
use crate::{patch, Refusal};

/// The section an explicit auth instance is written in.
const SECTION: &str = "identity-providers";

/// The admitted auth module that serves the `basic` outbound style.
const MODULE: &str = "auth-header";

/// The outbound style that presents `authorization: Basic base64(user:password)`.
const STYLE: &str = "basic";

/// The `api_key` word of a provider that sends no credential of its own (docs/providers.md).
const NO_KEY: &str = "none";

/// The pointer, inside the instance's block, of the lifted password.
const CREDENTIAL_AT: &str = "/settings/credential";

/// The pieces of a provider URL with a userinfo: the URL without it, and the decoded user and
/// password (empty when the userinfo holds no `:`). The password bytes are wiped on drop.
struct Split {
    stripped: String,
    user: Vec<u8>,
    password: SecureVec,
}

impl Split {
    fn basic_user(&self) -> Result<&str, &'static str> {
        let user = std::str::from_utf8(&self.user)
            .map_err(|_| "1.5.5 could not decode the Basic username as UTF-8")?;
        if user.trim().is_empty() || user.contains(':') {
            return Err("the current basic style requires a nonblank username without a colon");
        }
        let password = std::str::from_utf8(&self.password).map_err(|_| {
            "1.5.5 treated the non-UTF-8 password as absent and sent Basic with an empty password; \
             the current credential must be nonblank"
        })?;
        if password.is_empty() {
            return Err(
                "1.5.5 sent Basic with an empty password; the current credential must be nonblank",
            );
        }
        if password.trim().is_empty() {
            return Err("1.5.5 sent the whitespace-only password as written; the current credential must be nonblank");
        }
        Ok(user)
    }
}

/// `url` without its userinfo, and that userinfo decoded; `None` when it carries none.
fn split(url: &str) -> Option<Split> {
    busbar_contract::net::with_url_authority(url, |parts| {
        let userinfo = parts.userinfo?;
        let stripped = match parts.scheme {
            Some(scheme) => format!("{scheme}://{}{}", parts.host_port, parts.tail),
            None => format!("{}{}", parts.host_port, parts.tail),
        };
        let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        Some(Split {
            stripped,
            user: busbar_contract::net::percent_decoded_bytes(user),
            password: SecureVec::from(busbar_contract::net::percent_decoded_bytes(password)),
        })
    })
}

/// Whether `entry` (a provider's deployment entry or its catalog row) sends its own credential:
/// an `api_key` other than `none`, or an `Authorization` header key.
fn sends_credential(entry: &Value) -> bool {
    let Some(pairs) = entry.as_mapping() else {
        return false;
    };
    pairs.iter().any(|(key, value)| {
        key.as_str().is_some_and(|key| {
            (key == "api_key" && !value.is_null() && value.as_str() != Some("none"))
                || key.eq_ignore_ascii_case("authorization")
        })
    })
}

/// The written `providers.<name>` mapping, when it is one.
fn entry_mut<'r>(root: &'r mut Pairs, name: &str) -> Option<&'r mut Pairs> {
    match root.get_key_mut("providers")?.get_mut(name)? {
        Value::Map(entry) => Some(entry),
        _ => None,
    }
}

/// Strip every deployed provider's `base_url` userinfo as the module documentation states. `resolved`
/// is the 1.5.5 document as interpolated, `catalog` the providers catalog 1.5.5 read, `config` the path
/// of config.yaml (the lifted secret is written beside it); each planned secret file is pushed to
/// `secrets`.
///
/// # Errors
/// CONFIG when the instance name the upgrade gives a provider's binding is already taken.
pub(crate) fn lift(
    root: &mut Pairs,
    resolved: &Value,
    catalog: &Value,
    config: &Path,
    report: &mut Vec<String>,
    secrets: &mut Vec<SecretFile>,
) -> Result<(), Refusal> {
    let Some(providers) = resolved.at("providers").as_mapping() else {
        return Ok(());
    };
    for (key, entry) in providers {
        let Some(name) = key.as_str() else { continue };
        let listed = catalog.at(name);
        let Some(url) = entry
            .at("base_url")
            .as_str()
            .or_else(|| listed.at("base_url").as_str())
        else {
            continue;
        };
        let Some(mut parts) = split(url) else {
            continue;
        };
        let Some(written) = entry_mut(root, name) else {
            continue;
        };
        written.insert_key("base_url", Value::from(parts.stripped.as_str()));
        if sends_credential(entry) || sends_credential(listed) {
            report.push(format!(
                "providers.{name}.base_url: its userinfo was removed. 1.5.5 sent the provider's own \
                 authorization (its api_key or Authorization header), which won over the URL's, so the \
                 userinfo was never sent; 1.6.0 refuses a credential in a provider URL"
            ));
            continue;
        }
        let user = match parts.basic_user() {
            Ok(user) => user.to_owned(),
            Err(reason) => {
                report.push(format!(
                    "providers.{name}.base_url: its userinfo was removed and not carried: {reason}. \
                     Bind the provider's credential with `providers.{name}.api_key` and the `auth:` \
                     style its backend takes; the 1.5.5 URL is in config.yaml.1.5.5"
                ));
                continue;
            }
        };
        let instance = format!("{name}-{STYLE}");
        if resolved.at(SECTION).get(instance.as_str()).is_some()
            || root
                .get_key(SECTION)
                .and_then(|section| section.get(instance.as_str()))
                .is_some()
        {
            return Err(Refusal::Config(format!(
                "{SECTION}.{instance}: the name the upgrade gives provider `{name}`'s basic binding \
                 (its 1.5.5 base_url userinfo) is already taken; rename that instance, then boot again"
            )));
        }
        let at = vec![SECTION.to_owned(), instance.clone()];
        let file = SecretFile::lifted(config, &at, CREDENTIAL_AT, &mut parts.password)?;
        let shown = file.path().display().to_string();
        let block = Value::Map(vec![
            (Value::from("module"), Value::from(MODULE)),
            (
                Value::from("settings"),
                Value::Map(vec![
                    (Value::from("style"), Value::from(STYLE)),
                    (
                        Value::from("credential"),
                        Value::Map(vec![(Value::from("file"), Value::from(shown.as_str()))]),
                    ),
                    (
                        Value::from("settings"),
                        Value::Map(vec![(Value::from("user"), Value::from(user.as_str()))]),
                    ),
                ]),
            ),
        ]);
        match root.get_key_mut(SECTION) {
            Some(Value::Map(section)) => {
                section.insert_key(instance.as_str(), block);
            }
            Some(section) if section.is_null() => {
                *section = Value::Map(vec![(Value::from(instance.as_str()), block)]);
            }
            Some(_) => {
                return Err(Refusal::Config(format!(
                    "{SECTION} is not a mapping, so the upgrade cannot bind provider `{name}`'s 1.5.5 \
                     base_url userinfo as {SECTION}.{instance}; make it a mapping, then boot again"
                )));
            }
            None => patch::schema_insert(
                root,
                SECTION,
                Value::Map(vec![(Value::from(instance.as_str()), block)]),
            ),
        }
        if let Some(written) = entry_mut(root, name) {
            written.insert_key("auth", Value::from(instance.as_str()));
            // 1.6.0 requires the key (docs/providers.md): the provider sends no credential of its
            // own (1.5.5 read an absent or null `api_key` as none), the instance presents the URL's.
            if written.get_key("api_key").is_none_or(Value::is_null) {
                written.insert_key("api_key", Value::from(NO_KEY));
            }
        }
        secrets.push(file);
        report.push(format!(
            "providers.{name}.base_url: its userinfo moved to {SECTION}.{instance} (style `{STYLE}`, \
             module `{MODULE}`), which presents it as 1.5.5 did (authorization: Basic); the password is \
             in {shown} (0600), the provider's `auth` names the instance and its own `api_key` is \
             `none`"
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/provider_userinfo_tests.rs"]
mod tests;
