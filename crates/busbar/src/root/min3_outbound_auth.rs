// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Complete native outbound bindings from the candidate's canonical plan and retained AuthSet.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::dest::DestinationId;
use busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource;
use busbar_kernel::auth_bindings::native::{
    NativeBinding, NativeBindingSpec, NativeRouteBindings, SelectedCredential, SelectedRouteKey,
};
use busbar_kernel::auth_bindings::{AttemptKey, CredentialFrom, ProviderBindings};
use busbar_kernel::custody::CredCache;
use busbar_kernel::plane_driver::AuthBinding;

use super::min3_auth::AuthSet;

/// Explicit no-auth and required canonical selections cannot be confused with failed lookup.
pub(crate) enum Selection {
    None,
    /// A catalog route: the auth instance its attempt key's provider binding resolved to.
    Required(AttemptKey),
    /// A plane registration: the auth instance its `auth:` binding names (an operator instance, or
    /// the implicit one core opened for its form, `upstreams::Declared::resolve_bindings`).
    Instance(Box<str>),
}

pub(crate) struct SelectedRow {
    pub(crate) key: SelectedRouteKey,
    pub(crate) destination: DestinationId,
    pub(crate) upstream: Box<str>,
    pub(crate) selection: Selection,
    pub(crate) source: UpstreamCredentialSource,
    pub(crate) cache_max_s: Option<u32>,
}

/// Admitted selected style for an opened binding, keyed by its configured auth name.
pub(crate) struct AdmittedStyle {
    pub(crate) flags: u64,
}

pub(crate) struct Prepared {
    rows: BTreeMap<SelectedRouteKey, (DestinationId, SelectedCredential)>,
}

impl Prepared {
    /// Validate the actual selected association before attaching its destination's retained table.
    pub(crate) fn for_route(
        &self,
        key: &SelectedRouteKey,
        destination: DestinationId,
    ) -> Result<AuthBinding, String> {
        let (selected_destination, _) = self
            .rows
            .get(key)
            .ok_or("native outbound selected route is absent")?;
        if *selected_destination != destination {
            return Err("native outbound selected route has another destination".into());
        }
        self.for_destination(&key.plane, destination)
    }

    /// Attach this value to the MemberRoute's sole auth slot before candidate publication.
    pub(crate) fn for_destination(
        &self,
        plane: &str,
        destination: DestinationId,
    ) -> Result<AuthBinding, String> {
        let rows: Vec<_> = self
            .rows
            .iter()
            .filter(|(key, (dest, _))| key.plane.as_ref() == plane && *dest == destination)
            .map(|(key, (dest, credential))| {
                (
                    key.member_set.clone(),
                    key.member.clone(),
                    *dest,
                    credential.clone(),
                )
            })
            .collect();
        if rows.is_empty() {
            return Err("native outbound destination has no selected rows".into());
        }
        NativeRouteBindings::new(rows)
            .map(AuthBinding::Native)
            .map_err(|_| "native outbound selection is inconsistent".into())
    }
}

/// Called once for ALL participating planes using this generation's credential cache. The root
/// supplies that cache with its actual retry/audit owners; no fallback owners are manufactured here.
pub(crate) fn prepare(
    bindings: &ProviderBindings,
    rows: Vec<SelectedRow>,
    auth: &AuthSet,
    styles: &BTreeMap<Box<str>, AdmittedStyle>,
    cache: Arc<CredCache>,
) -> Result<Prepared, String> {
    let mut selected = BTreeMap::new();
    for row in rows {
        if selected.insert(row.key.clone(), row).is_some() {
            return Err("duplicate native outbound group/member selection".into());
        }
    }
    let mut completed = BTreeMap::new();
    let mut namespace = 0_u64;
    for (key, row) in selected {
        // A connection source requires the separately adopted grant and verified-field producers, including
        // for an otherwise unauthenticated row. Candidate construction must not bypass that hold. A Caller
        // source (BYOK-MODEL) is admitted bound only to an instance that HOLDS NO CREDENTIAL (B2): one core opened
        // for a Caller-source attempt (`bindings.by_caller`), configured with none (`CredentialFrom::None`); the
        // binding itself refuses a style that could cache or hold the credential (`NativeBinding::new`).
        let holds_no_credential = match &row.selection {
            Selection::Instance(name) => {
                bindings.by_caller.values().any(|keyless| keyless == name)
                    && bindings
                        .implicit
                        .iter()
                        .any(|one| one.name == *name && one.credential == CredentialFrom::None)
            }
            Selection::None | Selection::Required(_) => false,
        };
        if row.source == UpstreamCredentialSource::Connection
            || (matches!(row.source, UpstreamCredentialSource::Caller(_)) && !holds_no_credential)
        {
            return Err(
                "native caller credentials require the grant and verified-field producers".into(),
            );
        }
        namespace = namespace
            .checked_add(1)
            .ok_or("native credential namespace exhausted")?;
        let named = match &row.selection {
            Selection::None => None,
            Selection::Required(attempt) => {
                if attempt.0 != key.plane {
                    return Err("native outbound attempt belongs to another plane".into());
                }
                Some(
                    bindings
                        .by_attempt
                        .get(attempt)
                        .ok_or("required native outbound binding is absent")?,
                )
            }
            Selection::Instance(name) => Some(name),
        };
        let credential = match named {
            None => SelectedCredential::None,
            Some(name) => {
                let opened = &auth
                    .get(name)
                    .ok_or("required native outbound instance is not open")?
                    .opened;
                if opened.methods & busbar_plugin_abi::auth::M_OUTBOUND == 0 {
                    return Err("native outbound instance does not declare outbound".into());
                }
                let style = styles
                    .get(name)
                    .ok_or("native outbound selected style is not admitted")?;
                let binding = NativeBinding::new(
                    NativeBindingSpec {
                        key: key.clone(),
                        destination: row.destination,
                        upstream: row.upstream,
                        auth_instance: opened.who.instance,
                        credential_namespace: namespace,
                        style_flags: style.flags,
                        source: row.source,
                        cache_max_s: row.cache_max_s,
                    },
                    Arc::clone(&opened.port),
                    Arc::clone(&cache),
                )
                .map_err(|_| "native outbound binding is not admissible")?;
                SelectedCredential::Required(Arc::new(binding))
            }
        };
        completed.insert(key, (row.destination, credential));
    }
    Ok(Prepared { rows: completed })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembly_requires_the_exact_selected_route_and_destination() {
        let key = SelectedRouteKey {
            plane: "plane".into(),
            member_set: "pool-a".into(),
            member: "plane/model".into(),
        };
        let destination = DestinationId::new(7);
        let prepared = Prepared {
            rows: BTreeMap::from([(key.clone(), (destination, SelectedCredential::None))]),
        };
        assert!(prepared.for_route(&key, destination).is_ok());
        assert!(prepared.for_route(&key, DestinationId::new(8)).is_err());
        let wrong_pool = SelectedRouteKey {
            member_set: "pool-b".into(),
            ..key.clone()
        };
        assert!(prepared.for_route(&wrong_pool, destination).is_err());
        let wrong_member = SelectedRouteKey {
            member: "model".into(),
            ..key.clone()
        };
        assert!(prepared.for_route(&wrong_member, destination).is_err());
        let wrong_plane = SelectedRouteKey {
            plane: "other".into(),
            ..key
        };
        assert!(prepared.for_route(&wrong_plane, destination).is_err());
    }
}
