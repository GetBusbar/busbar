// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A line session's admission (BA-F-9): its one credential, judged once when the session opens,
//! by the deployment's data chain exactly as a plane's principal route judges a request
//! ([`super::native_data::judge_head`]): no second Authenticate implementation.

use std::sync::Arc;

use super::native_chain::NativeChain;
use super::native_data::DataRefused;
use crate::limits::process_admission::RequestLease;
use crate::plane_driver::port::{AdmittedLineCaller, LineCaller};

/// A line session's admission. The session's credential is moved in, in its wiping holder, and
/// is wiped when the admission task ends: the head it is presented on is charged to `request` and
/// wiped with it; nothing else copies it.
///
/// The credential is presented as the data chain reads one: `authorization: Bearer <credential>`,
/// or, where the chain's `keys` member reads core-issued keys from configured carriers that do not
/// include `authorization`, verbatim on the first of them. `audience`: the resource the session
/// is bound to (`None`: no credential is presented, so nothing is bound). The identity earns its
/// key through the role bindings as on any route, and its replay claim is won last. A deployment
/// with no data chain ([`crate::state::App::native_data`]) admits no session.
pub async fn admit_session(
    app: Arc<crate::state::App>,
    request: RequestLease,
    token: Option<busbar_contract::secure::SecureString>,
    audience: Option<String>,
) -> Result<(super::AuthPrincipal, crate::governance::PlaneRequestCtx), super::IdentityRefusal> {
    admit_caller(app, request, token, audience)
        .await
        .map(|(principal, from)| {
            (
                principal,
                crate::governance::PlaneRequestCtx {
                    key: from.caller.admitted,
                },
            )
        })
}

/// Admit a stdio caller with the credential class required to serve its lines.
pub async fn admit_line_session(
    app: Arc<crate::state::App>,
    request: RequestLease,
    token: Option<busbar_contract::secure::SecureString>,
    audience: Option<String>,
) -> Result<AdmittedLineCaller, super::IdentityRefusal> {
    admit_caller(app, request, token, audience)
        .await
        .map(|(_, from)| from)
}

async fn admit_caller(
    app: Arc<crate::state::App>,
    request: RequestLease,
    token: Option<busbar_contract::secure::SecureString>,
    audience: Option<String>,
) -> Result<(super::AuthPrincipal, AdmittedLineCaller), super::IdentityRefusal> {
    tokio::spawn(async move {
        let chain = app
            .native_data
            .clone()
            .ok_or(super::IdentityRefusal::Denied)?;
        session(&app, &chain, &request, token, audience.as_deref())
            .await
            .map_err(refusal)
    })
    .await
    .unwrap_or(Err(super::IdentityRefusal::Denied))
}

async fn session(
    app: &crate::state::App,
    chain: &Arc<NativeChain>,
    request: &RequestLease,
    token: Option<busbar_contract::secure::SecureString>,
    audience: Option<&str>,
) -> Result<(super::AuthPrincipal, AdmittedLineCaller), DataRefused> {
    use crate::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
    // The operation's one wall reading and one monotonic reading.
    let now = crate::store::now();
    let mono_ns = crate::store::monotonic_ns();
    let cx = busbar_ports::CallCx {
        deadline: busbar_contract::mono_instant::instant_at(mono_ns) + super::AUTH_ADMISSION_WAIT,
        // The session's own admission precedes its first line (request 1).
        request_id: 0,
        stack: Default::default(),
        mono_ns,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    let carrier = match chain.key_carriers().next() {
        Some(first) if !chain.reads_key_carrier("authorization") => first,
        _ => "authorization",
    };
    let field = token.map(|token| {
        if carrier == "authorization" {
            let mut field =
                busbar_contract::secure::SecureString::with_capacity("Bearer ".len() + token.len());
            field.push_str("Bearer ");
            field.push_str(&token);
            field
        } else {
            token
        }
    });
    let headers: Option<(&str, &[u8])> = field.as_ref().map(|field| (carrier, field.as_bytes()));
    let snapshot = ChargedRequestSnapshot::capture(
        SnapshotInput {
            method: "",
            path: "",
            query: "",
            query_present: false,
            authority: "",
            headers: headers.into_iter(),
            peer: "",
            tls_peer_cert: &[],
            body: &[],
            now_s: now,
        },
        request,
    )
    .map_err(|_| DataRefused::Capacity)?;
    drop(field);
    let prepared = super::native_data::judge_head(app, chain, snapshot, audience, None, cx).await?;
    prepared.fresh(now).map_err(|_| DataRefused::Policy)?;
    let key = super::native_data::governed_key(app, &prepared, chain, now)?;
    match prepared.claim_classified().await {
        super::native_admin::NativeReplayClaim::Claimed => {}
        super::native_admin::NativeReplayClaim::Duplicate => return Err(DataRefused::Replay),
        super::native_admin::NativeReplayClaim::Unknown(_) => return Err(DataRefused::Unavailable),
        super::native_admin::NativeReplayClaim::Inconsistent => return Err(DataRefused::Binding),
    }
    let principal = if prepared.core_key().is_some() {
        super::principal_from_vkey(&key)
    } else {
        let identity = prepared.identity();
        super::principal_of_identity(identity)
    };
    Ok((
        super::AuthPrincipal(Some(principal)),
        AdmittedLineCaller {
            caller: LineCaller {
                principal: Arc::from(key.id.as_str()),
                authenticated: true,
                admitted: Some(key),
            },
            delegated: prepared.delegate().is_some(),
        },
    ))
}

/// What a refused session is told: its identity was verified and earned no key (the HTTP
/// request's `insufficient_scope`), or it was not verified at all.
fn refusal(refused: DataRefused) -> super::IdentityRefusal {
    match refused {
        DataRefused::Policy | DataRefused::Disabled | DataRefused::Scope => {
            super::IdentityRefusal::NoGrant
        }
        _ => super::IdentityRefusal::Denied,
    }
}
