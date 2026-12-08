// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::port_egress`' off-path code: a plane instance's walked member set, composed once per seat
//! composition from its configured upstreams, its probe rows, and how a configured upstream reads as the
//! plane's `Target`. A session only walks what was composed here.

use std::sync::Arc;

use busbar_contract::conn::NeedId;
use busbar_kernel_egress::ports::DestinationId;

use crate::plane_driver::port_egress::{
    MemberTarget, ProbeTarget, SeatMember, SeatMemberSet, TargetDefinition, Targets,
};
use crate::plane_driver::{MemberRoute, ResponseKeep};

impl SeatMemberSet {
    /// The member set `instance` walks over `upstreams`, each upstream's `tls.client_identity` resolved through the
    /// process's secret custody (by reference, under the core secret deadline, exactly as every core secret
    /// resolves). A reference is resolved as written (the generation's grammar already read it when the
    /// registration was typed), so no grammar is read here, least of all the live secret axis.
    ///
    /// # Errors
    /// As [`Self::presenting`].
    pub fn of(
        instance: &str,
        upstreams: &crate::upstreams::ConfiguredUpstreams,
    ) -> Result<Self, String> {
        let custody = crate::config::secret::SecretResolver::builtins_only();
        Self::presenting(instance, upstreams, &custody)
    }

    /// The member set `instance` walks over `upstreams`, each upstream's `tls.client_identity` (a secret reference to
    /// one PEM text: the certificate chain, leaf first, and its private key) resolved through `custody` into its
    /// route's anchors, so the connector presents it when the far end asks for a client certificate.
    ///
    /// # Errors
    /// An upstream states a TLS check this path cannot enforce (more than one `pin_spki`), or a `client_identity`
    /// that does not resolve, is not a certificate chain and its key, or holds a key that is not its leaf
    /// certificate's: the seat does not compose (an identity is never silently dropped). The refusal names the
    /// upstream's key, never the reference's source nor any byte of what it holds.
    pub fn presenting(
        instance: &str,
        upstreams: &crate::upstreams::ConfiguredUpstreams,
        custody: &dyn busbar_contract::secret::SecretResolve,
    ) -> Result<Self, String> {
        use crate::upstreams::Upstreams;
        use busbar_contract::conn::codes::KEEP_ALL_EXCEPT_DENIED;
        let mut members = Vec::new();
        let mut walked = Vec::new();
        let mut routes = foldhash::HashMap::default();
        for name in upstreams.names() {
            let Some(def) = upstreams.get(name) else {
                continue;
            };
            let Some(url) = def.url.as_deref() else {
                continue;
            };
            let anchors = Self::anchors(&format!("upstreams.{name}"), instance, &def, custody)?;
            let index =
                u32::try_from(members.len()).map_err(|_| "too many upstreams".to_owned())?;
            let destination = DestinationId::new(u64::from(index));
            let lane = format!("{instance}{}{name}", crate::governance::PLANE_LANE_SEP);
            walked.push(busbar_kernel_egress::Member::new(destination, lane, 1));
            routes.insert(
                destination,
                MemberRoute {
                    // A per-caller binding (its style is STYLE_CALLER, `upstream_credentials:
                    // connection`) presents the verified caller's own grant and nothing shared: with
                    // none presented the attempt refuses `credential_unavailable`, never sends bare.
                    connection_required: def.auth.as_ref().is_some_and(|auth| auth.caller),
                    need: NeedId(index),
                    base_url: url.to_owned(),
                    // The registration's shared binding is attached by the root once its auth
                    // instance is open (`plane_seats::compose`): never its credential, only the
                    // binding that asks the instance for it per attempt.
                    auth: None,
                    provider: busbar_contract::kept::Text::from(std::sync::Arc::<str>::from(name)),
                    keep: ResponseKeep {
                        mode: KEEP_ALL_EXCEPT_DENIED,
                        kept: Vec::new(),
                        denied: Vec::new(),
                    },
                    rides: std::collections::BTreeMap::new(),
                    anchors,
                    ride_anchors: std::collections::BTreeMap::new(),
                    spelled: std::collections::BTreeMap::new(),
                    framed_ride: None,
                    // The registration's own acceptance judges every dial to it; one stating none is judged by
                    // its plane section's (the unit's).
                    accept: def.insecure_transport.as_ref().map(|own| own.accept),
                },
            );
            members.push(SeatMember {
                destination,
                upstream: name.into(),
                need: NeedId(index),
                url: url.into(),
            });
        }
        // Each member's framed-transport spelling rides a need of its own, numbered after every member's own
        // need so no two needs of the seat are the same.
        let mut next = u32::try_from(members.len()).map_err(|_| "too many upstreams".to_owned())?;
        for member in &members {
            if let Some(route) = routes.get_mut(&member.destination) {
                if route.ride_messages(NeedId(next)) {
                    next = next
                        .checked_add(1)
                        .ok_or_else(|| "too many upstream needs".to_owned())?;
                }
            }
        }
        // The member set is keyed by its own name: one shared text for both.
        let mut sets = foldhash::HashMap::default();
        let mut set = busbar_kernel_egress::MemberSet::new(instance, walked);
        set.once = true;
        sets.insert(set.name.clone(), set);
        Ok(Self {
            member_set: instance.to_owned(),
            member_sets: sets,
            routes,
            members,
            described: Default::default(),
        })
    }

    /// THE ONE READER of the trust a route to `def` dials under, for a plane registration and a providers-library
    /// entry alike (ARCH-PLAN D2): its `tls.trust` anchors, its `tls.pin_spki` key, its `tls.client_identity`
    /// resolved through `custody`, and its private reach. `at` is the entry's key path (`upstreams.<name>`,
    /// `providers.<name>`), named in a refusal.
    ///
    /// # Errors
    /// More than one `pin_spki` (this path holds one pinned key), or a `client_identity` that does not resolve, is
    /// not a certificate chain and its key, or holds a key that is not its leaf certificate's. The refusal names the
    /// key path, never the reference's source nor any byte of what it holds.
    pub fn anchors(
        at: &str,
        instance: &str,
        def: &crate::upstreams::UpstreamDef,
        custody: &dyn busbar_contract::secret::SecretResolve,
    ) -> Result<busbar_contract::transport::trust::Anchors, String> {
        let client_identity = def
            .tls
            .client_identity
            .as_ref()
            .map(|reference| {
                client_identity(custody, reference).map_err(|why| {
                    format!("`{at}.tls.client_identity` of plane `{instance}` {why}")
                })
            })
            .transpose()?;
        let key_pin = match def.tls.pin_spki.as_slice() {
            [] => None,
            [one] => Some(busbar_contract::digest::tagged(one)),
            _ => {
                return Err(format!(
                    "`{at}.tls.pin_spki` names more than one key, and plane `{instance}` can hold \
                     an upstream to one pinned key only: keep the key the server presents now"
                ));
            }
        };
        Ok(busbar_contract::transport::trust::Anchors {
            extra_anchors: def
                .tls
                .trust
                .as_ref()
                .map(|anchor| anchor.der.clone())
                .unwrap_or_default(),
            key_pin,
            client_identity,
            private_reach: def.allow_private,
        })
    }

    /// Every need the seat's members open on: each member's own and each it rides. A need allocated
    /// beside this seat must be none of these.
    pub fn needs(&self) -> impl Iterator<Item = NeedId> + '_ {
        self.members.iter().map(|member| member.need).chain(
            self.routes
                .values()
                .flat_map(|route| route.rides.keys().copied()),
        )
    }

    /// The probe service's members: each walked member's destination and configured upstream name.
    #[must_use]
    pub fn probe_members(&self) -> Vec<ProbeTarget> {
        self.members
            .iter()
            .map(|member| ProbeTarget {
                destination: member.destination,
                member_set: self.member_set.clone(),
                qualified_member: format!(
                    "{}{}{}",
                    self.member_set,
                    crate::governance::PLANE_LANE_SEP,
                    member.upstream
                ),
            })
            .collect()
    }
}

/// THE ONE READER of an upstream's client identity: `reference` resolved through `custody` to one PEM text holding
/// the certificate chain (leaf first) and its private key, read through rustls-pki-types' PEM reader, the key
/// checked through the crypto facade to be the leaf's own (`crypto::tls::identity_keys_match`). Err = core
/// text saying what is wrong, never the reference's source, custody's own text, or any byte of the material.
fn client_identity(
    custody: &dyn busbar_contract::secret::SecretResolve,
    reference: &busbar_contract::secret_ref::SecretRef,
) -> Result<busbar_contract::transport::trust::ClientIdentity, &'static str> {
    use rustls_pki_types::pem::PemObject as _;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    const NOT_AN_IDENTITY: &str =
        "is not one PEM text holding a certificate chain, leaf first, and its private key";
    const NOT_ITS_KEY: &str = "holds a private key that is not the key of its leaf certificate";
    let held = custody
        .resolve(reference)
        .map_err(|_| "could not be resolved through the secret kind")?;
    let seal = crate::seal::lend();
    let pem = held.expose(&seal).as_slice();
    let mut cert_chain = Vec::new();
    for cert in CertificateDer::pem_slice_iter(pem) {
        cert_chain.push(cert.map_err(|_| NOT_AN_IDENTITY)?.as_ref().to_vec());
    }
    let Some(leaf) = cert_chain.first() else {
        return Err(NOT_AN_IDENTITY);
    };
    let (kind, der) = private_key_der(pem).ok_or(NOT_AN_IDENTITY)?;
    {
        // A borrowed view of the held buffer: the match reads it in place, no copy of ours.
        use rustls_pki_types::pem::SectionKind;
        let der = der.expose(&seal).as_slice();
        let key = match kind {
            SectionKind::RsaPrivateKey => PrivateKeyDer::Pkcs1(der.into()),
            SectionKind::EcPrivateKey => PrivateKeyDer::Sec1(der.into()),
            _ => PrivateKeyDer::Pkcs8(der.into()),
        };
        busbar_contract::crypto::tls::identity_keys_match(
            &CertificateDer::from(leaf.as_slice()),
            &key,
        )
        .map_err(|_| NOT_ITS_KEY)?;
    }
    Ok(busbar_contract::transport::trust::ClientIdentity {
        cert_chain,
        private_key: der,
    })
}

/// The first private key section of `pem` (PKCS#8, PKCS#1 or SEC1): its kind and its decoded DER, MOVED into
/// wiping storage (the decoded buffer itself, never a copy). Every other section decoded on the way is wiped as it
/// drops, and so is the key on every refusal after this.
fn private_key_der(
    pem: &[u8],
) -> Option<(
    rustls_pki_types::pem::SectionKind,
    busbar_contract::Secret<Vec<u8>>,
)> {
    use rustls_pki_types::pem::{PemObject as _, SectionKind};
    type Section = (SectionKind, Vec<u8>);
    for section in <Section>::pem_slice_iter(pem) {
        let Ok((kind, der)) = section else {
            return None;
        };
        let der = busbar_contract::Secret::new(der);
        if matches!(
            kind,
            SectionKind::PrivateKey | SectionKind::RsaPrivateKey | SectionKind::EcPrivateKey
        ) {
            return Some((kind, der));
        }
    }
    None
}

/// How a configured upstream reads as the plane's `Target` (§6.1): an upstream the instance's table names is a
/// bare target (no plane-owned provider keys, base path or parameters: an upstream carries none, IF §12.1); any
/// other name is not this instance's and the walk passes it over.
#[must_use]
pub fn upstream_targets(
    instance: &str,
    upstreams: Arc<dyn crate::upstreams::Upstreams>,
) -> Targets {
    let own = instance.to_owned();
    let prefix = format!("{instance}{}", crate::governance::PLANE_LANE_SEP);
    Arc::new(move |selected, member| {
        if selected != own {
            return None;
        }
        let name = member.strip_prefix(&prefix)?;
        let (upstream, protocol) = upstreams.registration(name)?;
        let mut target = MemberTarget::bare();
        if let Some(word) = protocol {
            target.identity =
                crate::plane_driver::port_upstream::TargetIdentity::RegistrationProtocol(
                    word.into(),
                );
        }
        target.registered_upstream = Some(name.into());
        target.resource.clone_from(&upstream.resource);
        target.definition = Some(TargetDefinition::new(upstream));
        Some(target)
    })
}

/// The members a hook's child may be bound to, with the walk each is then reached on: the one the provider catalog gives
/// a member alone (the walk a request naming it takes), and the seat's own registrations. A name two of them claim is
/// none of them: it is ambiguous, so a grant naming it refuses the boot. A member reached with the caller's own
/// credential is none of them: a child carries no credential.
pub(crate) fn bound_members(
    egress: &crate::plane_driver::Egress,
    own: &str,
) -> foldhash::HashMap<Box<str>, crate::plane_driver::Bound> {
    let operator = |lane: &str| -> Box<str> {
        lane.split_once(crate::governance::PLANE_LANE_SEP)
            .map_or(lane, |(_, name)| name)
            .into()
    };
    let alone = egress.member_sets.values().filter(|set| {
        let key = super::plane_provider_catalog::walk_key_name(&set.name);
        matches!(set.members(), [only] if *operator(&only.name) == *key)
    });
    let caller = egress.caller_fields.as_deref();
    alone
        .chain(egress.member_sets.get(own))
        .filter(|set| caller.is_none_or(|routes| routes.fields(&set.name).is_none()))
        .flat_map(|set| set.members().iter().map(move |member| (set, member)))
        .fold(
            foldhash::HashMap::<Box<str>, Option<crate::plane_driver::Bound>>::default(),
            |mut bound, (set, member)| {
                let walk = crate::plane_driver::Bound {
                    member_set: set.name.clone(),
                    member: Some(member.name.clone()),
                };
                bound
                    .entry(operator(&member.name))
                    .and_modify(|seen| {
                        if seen.as_ref() != Some(&walk) {
                            *seen = None;
                        }
                    })
                    .or_insert(Some(walk));
                bound
            },
        )
        .into_iter()
        .filter_map(|(name, walk)| Some((name, walk?)))
        .collect()
}

/// The operator egress's far end: off the request path, an admin route's FORWARD walked for an
/// operator's admin action (`PortUpstream::operator_walk`), never a customer's request.
impl crate::plane_driver::port_egress::PortEgress {
    /// Whether `named` (an operator name) is a member of this instance's member set an operator may
    /// reach: one whose credential source is not the caller's (read off its selected native row, off the
    /// request path). An operator egress has no caller, and busbar never substitutes its own credential for
    /// one; a Caller-source member reached anyway holds no admitted head and presents nothing.
    pub(crate) fn operator_reachable(&self, named: &str) -> bool {
        use crate::auth_bindings::native::SelectedCredential;
        let set = self.member_set.as_str();
        let callers = |member: &busbar_kernel_egress::Member| {
            matches!(
                self.egress
                    .routes
                    .get(&member.destination)
                    .and_then(|route| route.auth.as_ref()),
                Some(crate::plane_driver::AuthBinding::Native(rows))
                    if matches!(
                        rows.select(set, member.name.as_str(), member.destination),
                        Ok(SelectedCredential::Required(native))
                            if native.owner() == busbar_kernel_breaker::classify::CredentialOwner::Caller
                    )
            )
        };
        self.egress.member_sets.get(set).is_some_and(|walked| {
            walked.members().iter().any(|member| {
                crate::plane_driver::port_egress::operator_name(member.name.as_bytes())
                    == named.as_bytes()
                    && !callers(member)
            })
        })
    }

    /// The far end of an operator egress: this instance's member set narrowed to the one member `named`
    /// when an operator may reach it ([`Self::operator_reachable`]), else to no member. It routes
    /// under no unit, with no caller credential and no delegated authorization; the member's own
    /// configured credential is presented and the dial is judged exactly as any other dial is.
    pub(crate) fn operator_far_end(
        &self,
        named: &str,
        wants: &crate::plane_driver::port_upstream::Wants,
    ) -> crate::plane_driver::EgressFarEnd<'_> {
        let reachable = !named.is_empty() && self.operator_reachable(named);
        let mut route = crate::plane_driver::port_egress::route_of(
            self.egress.member_set_name(&self.member_set),
            busbar_contract::UnitKey::new(0),
            self.accept,
            wants,
        );
        route.affinity = None;
        route.allowed_member = Some(named.to_owned());
        // A present map denies every member set absent from it, on fallback and retry too: the walk
        // reaches the named member of this instance's own member set, or nothing.
        route.member_grants = Some(if reachable {
            std::collections::BTreeMap::from([(self.member_set.clone(), vec![named.to_owned()])])
        } else {
            std::collections::BTreeMap::new()
        });
        self.egress.unit(route)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod tests;
