// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The common inbound listener grammar, interpreted only at declared kind boundaries.

use crate::conn::codes::DIRECTION_INBOUND;
use crate::rendering::ReadNeed;
use crate::{caps::KernelSeal, plugin_settings::Settings, secret_ref::SecretRef};
use serde::{Deserialize, Serialize};

/// Native inbound TLS configuration for the client↔Busbar hop. Absent (`Config.tls == None`) ⇒
/// Busbar serves plain HTTP exactly as before. Present ⇒ Busbar terminates TLS itself; if
/// `client_ca` is also set, it additionally requires and verifies a client certificate (mTLS), or with
/// `client_auth: optional` only verifies one that is offered.
/// All three values are SECRET REFERENCES (`{ file: … }` / `{ env: … }` / a secret module)
/// resolving to PEM bytes; they are resolved once at startup and any resolve/parse error is fatal
/// (`die`). Key bytes are never logged.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsCfg {
    /// PEM certificate chain, leaf first (e.g. fullchain.pem), as a secret reference.
    pub cert: SecretRef,
    /// PEM private key matching the leaf cert (PKCS#8, PKCS#1, or SEC1), as a secret reference.
    pub key: SecretRef,
    /// PEM CA bundle to verify client certs against. `Some` ⇒ client certificates are checked
    /// against it, and (unless `client_auth` is `optional`) required: a client must present a cert
    /// chaining to this CA to complete the handshake at all. `None` ⇒ server-only TLS.
    #[serde(default)]
    pub client_ca: Option<SecretRef>,
    /// Whether a client certificate is required (`required`, the default) or merely verified when
    /// offered (`optional`: a client with none completes the handshake, one with a bad cert is still
    /// refused). Meaningful only with `client_ca`; `optional` without it is refused by [`TlsCfg::check`].
    #[serde(default)]
    pub client_auth: ClientAuth,
}

/// How an inbound TLS listener treats the client certificate when a `client_ca` is configured.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuth {
    /// A client must present a certificate chaining to `client_ca` (mTLS). The default.
    #[default]
    Required,
    /// A client may omit the certificate; one that is presented must still chain to `client_ca`.
    Optional,
}

impl TlsCfg {
    /// `true` only when a client MUST present a certificate: a `client_ca` with `client_auth: required`.
    /// Every "is this mTLS?" judgement (the admin-plane guard, readback, logs) goes through this, never
    /// through `client_ca.is_some()`, which an `optional` listener also satisfies.
    pub fn requires_client_cert(&self) -> bool {
        self.client_ca.is_some() && self.client_auth == ClientAuth::Required
    }

    /// Refuse a combination that cannot mean what it says: `client_auth: optional` with no `client_ca`
    /// has nothing to verify a presented certificate against.
    pub fn check(&self) -> Result<(), String> {
        if self.client_auth == ClientAuth::Optional && self.client_ca.is_none() {
            return Err(
                "client_auth: optional needs client_ca: with no CA there is no client certificate to verify; set client_ca or remove client_auth"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(&'a self, seal: &'a KernelSeal) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a> {
            cert: crate::secret_ref::Authoring<'a>,
            key: crate::secret_ref::Authoring<'a>,
            client_ca: Option<crate::secret_ref::Authoring<'a>>,
            #[serde(skip_serializing_if = "is_required")]
            client_auth: ClientAuth,
        }
        fn is_required(mode: &ClientAuth) -> bool {
            *mode == ClientAuth::Required
        }
        View {
            cert: self.cert.authoring(seal),
            key: self.key.authoring(seal),
            client_ca: self.client_ca.as_ref().map(|value| value.authoring(seal)),
            client_auth: self.client_auth,
        }
    }
}

/// A declared inbound need, with an absent block distinguished from malformed configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct ListenerClaim {
    /// Original index in the admitted declaration, including non-inbound needs.
    pub need: u32,
    /// The declaration's settings path, used for operator diagnostics.
    pub path: String,
    /// None means the declared block was omitted. The host determines whether inheritance is legal.
    pub binding: Option<ListenerBinding>,
}

/// Typed host-owned listener facts; no plugin settings subtree leaves admission.
#[derive(Debug, Clone, PartialEq)]
pub struct ListenerBinding {
    /// Physical bind address.
    pub listen: std::net::SocketAddr,
    /// Secret references for host TLS termination; never resolved key bytes.
    pub tls: Option<TlsCfg>,
    /// Distinguishes omitted TLS from explicitly requested cleartext.
    pub tls_explicit: bool,
    /// The maximum accepted connections. `u64::MAX` when the settings name none (as the root's
    /// own binds state it): the host derives the cap from its open-files limit, as no fixed number
    /// would hold what 1.5.5 held (it capped no connections).
    pub max_conns: u64,
    /// Distinguishes an omitted bound from an explicitly requested bound.
    pub max_conns_explicit: bool,
}

/// Interpret only inbound blocks named by the admitted need declarations.
/// Root authority is required; generic grants cannot request settings interpretation.
///
/// ```compile_fail,E0308
/// use busbar_contract::{conn::inbound, plugin_settings::Settings, plugin::KernelSeal};
/// fn inspect(grant: &dyn KernelSeal, settings: &Settings) {
///     let _ = inbound::admit(grant, settings, &[]);
/// }
/// ```
pub fn admit(
    _: &KernelSeal,
    settings: &Settings,
    needs: &[ReadNeed],
) -> Result<Vec<ListenerClaim>, String> {
    interpret(settings, needs)
}

fn interpret(settings: &Settings, needs: &[ReadNeed]) -> Result<Vec<ListenerClaim>, String> {
    let mut claims = Vec::new();
    for (index, need) in needs.iter().enumerate() {
        if need.direction != DIRECTION_INBOUND {
            continue;
        }
        if need.target_from.is_empty() {
            return Err(format!(
                "inbound need {index} over `{}` names no settings block to listen from",
                need.transport
            ));
        }
        let path = &need.target_from;
        let block = path
            .split('.')
            .try_fold(&settings.0 .0, |value, key| value.get(key));
        let binding = block.map(|block| {
            let listen = block.get("listen").and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("{path}.listen: not set"))?
                .parse().map_err(|_| format!("{path}.listen: not an ip:port address"))?;
            let max_conns = match block.get("max_conns") {
                None => u64::MAX,
                Some(value) => value.as_u64().filter(|n| *n > 0)
                    .ok_or_else(|| format!("{path}.max_conns: not a positive whole number"))?,
            };
            let tls = block.get("tls").filter(|value| !value.is_null())
                .map(TlsCfg::deserialize).transpose()
                .map_err(|_| format!("{path}.tls: invalid TLS configuration; expected cert, key and optional client_ca and client_auth"))?;
            if let Some(tls) = &tls {
                tls.check().map_err(|e| format!("{path}.tls: {e}"))?;
            }
            Ok::<_,String>(ListenerBinding {
                listen, tls, max_conns,
                tls_explicit: block.get("tls").is_some(),
                max_conns_explicit: block.get("max_conns").is_some(),
            })
        }).transpose()?;
        claims.push(ListenerClaim {
            need: index
                .try_into()
                .map_err(|_| "inbound need index does not fit u32")?,
            path: path.clone(),
            binding,
        });
    }
    Ok(claims)
}

#[cfg(test)]
#[path = "../tests/inbound_tests.rs"]
mod tests;
