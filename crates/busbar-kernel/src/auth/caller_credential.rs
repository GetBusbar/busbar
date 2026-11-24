// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{HeaderMap, HeaderName};

/// What the auth gate holds of one request's credentials (request extension): the header names the
/// configured gate reads a credential from, and the credential it extracted, as a ref. Inserted by the gate on every request it judged;
/// absent on a route that bypassed it (a `RouteAuth::None` route consumed nothing, so a plane there
/// reads its own headers whole).
#[derive(Clone, Debug, Default)]
pub struct ConsumedCredentials {
    names: Vec<HeaderName>,
    /// The caller's credential the gate extracted, as a ref (`None`: the caller presented none).
    pub caller: Option<CallerCredential>,
    /// The record of the TICKET the gate spent admitting the caller (row 132); `None` when a key
    /// (or nothing) admitted it. Handed to the unit once, for `ticket.take`.
    pub ticket: Option<Vec<u8>>,
    /// Host custody is shared across context clones and removable exactly once.
    pub host_ticket_admission: Option<crate::host_services::HostTicketAdmission>,
}

impl ConsumedCredentials {
    pub(crate) fn carrying(carriers: &[HeaderName]) -> Self {
        let mut set = Self::default();
        set.carry(carriers);
        set
    }

    pub(crate) fn carry(&mut self, carriers: &[HeaderName]) {
        self.names.extend_from_slice(carriers);
    }

    pub(crate) fn carry_iter(&mut self, carriers: impl IntoIterator<Item = HeaderName>) {
        self.names.extend(carriers);
    }

    pub fn strip(&self, headers: &mut HeaderMap) {
        for name in &self.names {
            headers.remove(name);
        }
    }

    pub(crate) fn strip_from(consumed: Option<&Self>, headers: &mut HeaderMap) {
        if let Some(consumed) = consumed {
            consumed.strip(headers);
        }
    }
}

/// The caller's verified credential, retained in host request context. Its `Debug` prints
/// presence only; at egress the host lends the one buffer to the selected auth-kind binding.
///
/// ONE BUFFER, SHARED (SINGLE-PATH SP-AU6): `CallerCredential::verified` is the one copy from
/// transport custody into kernel custody. Every later holder (the data door, the unit's record,
/// the far end's route, the plugin lend at egress) clones a handle on that buffer, never its bytes:
/// [`CallerCredential::lend`] hands out a handle too.
///
/// ZEROISED AT EXIT (THE DESIGN §6: the kernel "holds it on the unit, zeroised at exit, for the
/// caller-credential style"; "auth material is zeroised"): the bytes live in ONE [`Secret`], shared,
/// so the plaintext is wiped once, when the last holder drops, never left behind in a copy.
///
/// BUSBAR'S OWN, NEVER RELAYED (SEC-01): the credential carries whether the gate accepted it as
/// Busbar's own (a virtual key, a ticket, a delegated token, an admin token or session). That fact
/// travels with the one buffer to every holder, so the far end that would relay it by passthrough
/// reads it where it lends ([`Self::is_busbar_own`]): passthrough relays only a credential Busbar did
/// not verify as its own.
///
/// [`Secret`]: busbar_contract::Secret
#[derive(Clone)]
pub struct CallerCredential(busbar_contract::SharedSecret, Provenance);

/// Whether the gate accepted the caller's credential as Busbar's own ([`CallerCredential`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Provenance {
    /// No Busbar verifier accepted it as Busbar's: the caller's own (a provider key, BYOK).
    Foreign,
    /// A Busbar verifier accepted it as Busbar's own: it never leaves by passthrough.
    BusbarOwn,
}

impl CallerCredential {
    /// Private to this module (LINT-RULES R23 derive-once): only [`verified_caller_credential`]
    /// builds the caller credential, once per request.
    fn verified(token: &str) -> Self {
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::SecretCopy);
        let bytes = busbar_contract::secure::SecureVec::from(token.as_bytes()).into_vec();
        Self(
            busbar_contract::Secret::new(bytes).share(),
            Provenance::Foreign,
        )
    }

    /// Bytes already in [`Secret`] custody, MOVED into the one shared buffer (no copy). There is
    /// no constructor from plain bytes.
    ///
    /// [`Secret`]: busbar_contract::Secret
    #[must_use]
    pub fn adopted(secret: busbar_contract::Secret<Vec<u8>>) -> Self {
        Self(secret.share(), Provenance::Foreign)
    }

    /// The same credential, marked accepted as Busbar's own (SEC-01): the one buffer, shared, never a
    /// copy. A mark is never removed: no holder can make a Busbar credential relayable again.
    #[must_use]
    pub fn accepted_as_own(self) -> Self {
        Self(self.0, Provenance::BusbarOwn)
    }

    /// The gate accepted this credential as Busbar's own: passthrough never relays it.
    #[must_use]
    pub fn is_busbar_own(&self) -> bool {
        self.1 == Provenance::BusbarOwn
    }

    /// The handle an egress input holds (an outbound auth call's caller credential): the one
    /// buffer, shared, never a copy of it.
    #[must_use]
    pub fn lend(&self) -> busbar_contract::SharedSecret {
        self.0.clone()
    }
}

/// The request's caller credential, built once from the token the unit carried (or the plain
/// request's client token): the one owner of [`CallerCredential::verified`].
pub(super) fn verified_caller_credential(
    inbound: Option<Option<&busbar_contract::redacted::Secret<String>>>,
    client_token: Option<&str>,
) -> Option<CallerCredential> {
    let token = match inbound {
        Some(credential) => {
            credential.map(|credential| credential.expose(&crate::seal::lend()).as_str())
        }
        None => client_token,
    };
    token.map(CallerCredential::verified)
}

/// SEC-01 LOCK 2: whether the gate accepted the request's credential as Busbar's own: a Busbar
/// verifier identified the caller by it (the `keys` verifier, or an engine arm that verified a
/// Busbar-minted credential and so resolved a virtual key: a virtual key, a delegated token), or the
/// gate spent a Busbar ticket admitting it. A credential no Busbar verifier accepted (an open
/// door's provider key, a third party's identity token) is the caller's own: passthrough may relay
/// it. The admin door's credential is Busbar's own wherever it is judged (the gate marks it there).
pub(super) fn accepted_as_busbar_own(verdict: &super::ChainVerdict, ticket_spent: bool) -> bool {
    ticket_spent
        || matches!(
            verdict,
            super::ChainVerdict::Identified {
                module,
                resolved,
                signed_authority,
                ..
            } if resolved.is_some()
                || signed_authority.is_some()
                || *module == crate::config::KEYS_MODULE
        )
}

impl std::fmt::Debug for CallerCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CallerCredential(<present>)")
    }
}

#[cfg(test)]
#[path = "tests/caller_credential_tests.rs"]
mod caller_credential_tests;

#[cfg(test)]
#[path = "tests/caller_credential_own_tests.rs"]
mod caller_credential_own_tests;
