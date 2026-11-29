// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core-issued credentials: the ISSUED_WANTED lookup, the issued shapes core mints (IF §12.8) and the request
//! fields core's own API-key check reads ([`KeyCarriers`], from the `keys` instance's settings).

use std::collections::BTreeMap;

use busbar_plugin_sdk::host_side::caller::BoxFut;

/// Field-for-field today's busbar-contract `IssuedShape`; it lives in plugin-loader (IF §12.8).
pub use busbar_ports::auth::IssuedShape;

/// Core-issued credentials (the host-held credential custody, by kind), looked up for auth ISSUED_WANTED.
/// Only for an auth instance the operator config grants `kind`; otherwise behaves as unknown. Unknown ids
/// return an empty value through the same code path and timing class (the plugin does the constant-time
/// compare against a dummy key).
pub trait IssuedCredentials: Send + Sync + 'static {
    // W0-ABI: the IF's value type is `zeroize::Zeroizing<Vec<u8>>`, which core bans (LR-094); the stub uses its
    // replacement `busbar_contract::secure::SecureVec`.
    fn lookup<'a>(
        &'a self,
        auth_instance: u64,
        kind: &'a str,
        id: &'a str,
    ) -> BoxFut<'a, busbar_contract::secure::SecureVec>;
    /// Whether the operator grants auth instance `auth_instance` the issued kind `kind`
    /// (an identity source's `issued_kinds`) and custody is installed: an identity such an
    /// instance verifies names a credential core issued under that kind (its subject is the
    /// credential's public id), so it is admitted as the credential's owning key. `false` unless
    /// an owner states the grant.
    fn granted(&self, _auth_instance: u64, _kind: &str) -> bool {
        false
    }
}

/// Issued lookup over the generation's existing credential custody and its operator grants.
/// The grants use reserved runtime instance IDs; plugin describe alone grants no access.
pub struct CredentialIssued {
    reader: std::sync::Arc<dyn busbar_contract::services::CredentialRead>,
    grants: BTreeMap<u64, std::collections::BTreeSet<Box<str>>>,
}

impl CredentialIssued {
    pub fn new(
        reader: std::sync::Arc<dyn busbar_contract::services::CredentialRead>,
        grants: BTreeMap<u64, std::collections::BTreeSet<Box<str>>>,
    ) -> Self {
        Self { reader, grants }
    }
}

impl IssuedCredentials for CredentialIssued {
    fn lookup<'a>(
        &'a self,
        auth_instance: u64,
        kind: &'a str,
        id: &'a str,
    ) -> BoxFut<'a, busbar_contract::secure::SecureVec> {
        Box::pin(async move {
            // Always use the current custody read, including unknown and ungranted requests.
            // Its live result includes expiry and revocation; never cache plaintext here.
            let (secret, live) = self.reader.read(kind, id);
            let granted = self
                .grants
                .get(&auth_instance)
                .is_some_and(|kinds| kinds.contains(kind));
            if live && granted && self.reader.installed() {
                busbar_contract::secure::SecureVec::from(
                    secret.expose(&crate::seal::lend()).as_bytes(),
                )
            } else {
                busbar_contract::secure::SecureVec::new()
            }
        })
    }
    fn granted(&self, auth_instance: u64, kind: &str) -> bool {
        self.reader.installed()
            && self
                .grants
                .get(&auth_instance)
                .is_some_and(|kinds| kinds.contains(kind))
    }
}

/// Built once by K6 from `Registry::issued_shapes()` after every `add`, before core-admin starts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IssuedShapes {
    by_kind: BTreeMap<Box<str>, IssuedShape>,
}

impl IssuedShapes {
    /// The registry already refuses a second, different shape for one kind (`NameConflict` at `add`), so a
    /// repeated kind here carries the same shape; the first is kept.
    pub fn new(shapes: Vec<(&str, IssuedShape)>) -> Self {
        let mut by_kind = BTreeMap::new();
        for (kind, shape) in shapes {
            by_kind.entry(Box::from(kind)).or_insert(shape);
        }
        Self { by_kind }
    }

    pub fn get(&self, kind: &str) -> Option<&IssuedShape> {
        self.by_kind.get(kind)
    }

    /// Every issued kind an admitted auth plugin declares, in name order.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.by_kind.keys().map(|kind| &**kind)
    }

    /// The shape to mint for `kind`, or core's refusal text when no admitted auth plugin declares it.
    pub fn for_issuing(&self, kind: &str) -> Result<&IssuedShape, String> {
        self.get(kind).ok_or_else(|| unissued_text(kind))
    }
}

/// Core's text when issuing a credential of a kind no admitted auth plugin declares (IF §12.8).
pub(crate) fn unissued_text(kind: &str) -> String {
    format!("no admitted auth plugin uses issued credentials of kind `{kind}`")
}

/// The field core's `keys` reader reads when the operator names no carrier: `authorization`, as
/// `Bearer <key>`.
pub(crate) const DEFAULT_KEY_CARRIER: &str = "authorization";

/// The most carriers one `keys` instance reads (an auth instance's carrier bound, `D_CARRIER`).
pub const MAX_KEY_CARRIERS: usize = 16;

/// The longest carrier field name (an auth carrier's field bound, `DC_FIELD`).
const MAX_CARRIER_FIELD: usize = 128;

/// The request fields core's `keys` reader takes a core-issued key from, in order: the `keys` chain
/// entry's `carriers` setting (operator config), [`DEFAULT_KEY_CARRIER`] alone when it names none.
/// `authorization` is read as `Bearer <key>`; any other field carries the key verbatim. Core strips
/// every carrier it reads before forwarding. Which fields a deployment's clients use is operator
/// config, never a list core keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyCarriers(Box<[Box<str>]>);

impl Default for KeyCarriers {
    fn default() -> Self {
        Self(Box::new([Box::from(DEFAULT_KEY_CARRIER)]))
    }
}

impl KeyCarriers {
    /// The carriers an operator configured, in the order given. Refused: an empty list, more than
    /// [`MAX_KEY_CARRIERS`], a name that is not a lowercase field name (`[a-z0-9-_]`, 1 to 128
    /// bytes), or a name given twice.
    pub fn configured<S: AsRef<str>>(names: &[S]) -> Result<Self, String> {
        if names.is_empty() {
            return Err("`carriers` names no field".to_owned());
        }
        if names.len() > MAX_KEY_CARRIERS {
            return Err(format!(
                "`carriers` names {} fields; at most {MAX_KEY_CARRIERS}",
                names.len()
            ));
        }
        let mut kept: Vec<Box<str>> = Vec::with_capacity(names.len());
        for name in names {
            let name = name.as_ref();
            if name.is_empty()
                || name.len() > MAX_CARRIER_FIELD
                || !name.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-'
                        || byte == b'_'
                })
            {
                return Err(format!(
                    "`carriers`: `{name}` is not a lowercase field name ([a-z0-9-_], 1 to {MAX_CARRIER_FIELD} bytes)"
                ));
            }
            if kept.iter().any(|known| &**known == name) {
                return Err(format!("`carriers` names `{name}` twice"));
            }
            kept.push(Box::from(name));
        }
        Ok(Self(kept.into_boxed_slice()))
    }

    /// The carrier field names, lowercase, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> + Clone {
        self.0.iter().map(|name| &**name)
    }

    /// Whether `name` (any case) is one of these carriers.
    #[must_use]
    pub fn reads(&self, name: &str) -> bool {
        self.0.iter().any(|known| known.eq_ignore_ascii_case(name))
    }

    /// The first carrier, in order, that carries a key: its index and the key. `header` answers a
    /// request field's value by lowercase name. `authorization` counts only as `Bearer <key>`
    /// (scheme matched case-insensitively); an empty key carries nothing.
    pub fn carried_key<'h>(
        &self,
        header: impl Fn(&str) -> Option<&'h str>,
    ) -> Option<(usize, &'h str)> {
        self.0.iter().enumerate().find_map(|(i, name)| {
            let value = header(name)?.trim();
            let key = if &**name == DEFAULT_KEY_CARRIER {
                let (scheme, rest) = value.split_once(' ')?;
                if !scheme.eq_ignore_ascii_case("bearer") {
                    return None;
                }
                rest.trim()
            } else {
                value
            };
            (!key.is_empty()).then_some((i, key))
        })
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests;
