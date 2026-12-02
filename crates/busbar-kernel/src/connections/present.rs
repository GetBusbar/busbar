// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A caller-mode registration's presentation (IF §12.12, CONNECT-EMIT): the walk of a customer's exchange to a
//! member whose `auth:` style declared STYLE_CALLER (`upstream_credentials: connection`) presents the VERIFIED
//! caller's own grant and nothing shared. [`SeatGrants`] is that presentation over one plane seat's
//! [`StoreConnections`] (the one caller-grant store, the CONNECT-EMIT design pick (a)):
//!
//! - the grant stored for (plane instance, verified subject, upstream) is passed to the upstream's auth instance
//!   `outbound` as O_CALLER_GRANT, with no credential cache (the grant is per subject);
//! - a GRANT_UPDATE in the answer is stored before the credential is used, and a store that cannot keep it
//!   refuses the attempt ([`settle_outbound`]); an `outbound` R_CONNECT_REQUIRED deletes the grant passed;
//! - none held (or just revoked) = [`CallerPresented::ConnectRequired`] with the `RF_CONNECT_URL` minted for that
//!   subject ([`StoreConnections::connect_url`]); the anonymous subject and a request with no principal get no
//!   URL and never a grant.

use std::sync::Arc;

use busbar_plugin_sdk::fail::refused::R_CONNECT_REQUIRED;
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_ports::auth::{OutboundAnswer, UpstreamIn};
use busbar_ports::{CallCx, PortError};

use super::{settle_outbound, StoreConnections};
use crate::auth::native_chain::ANONYMOUS;
use crate::plane_driver::port_intents::Namespace;
use crate::plugin_records::PluginRecords;

/// What a caller-mode presentation answers for one attempt.
pub enum CallerPresented {
    /// The upstream's auth instance answered for the subject's grant: the credential to present. Its
    /// GRANT_UPDATE is already stored and taken off.
    Credential(OutboundAnswer),
    /// The subject holds no connection to the upstream (or the server just revoked it): the exchange fails
    /// R_CONNECT_REQUIRED, followed by this `RF_CONNECT_URL`. `None` = no address can be minted for it (the
    /// anonymous subject, no principal, no `public_url`, or the store would not keep the row).
    ConnectRequired(Option<Box<str>>),
    /// IF §12.12 C1: the binding's style connects after the member's challenge (STYLE_CHALLENGE) and the
    /// subject holds no grant: the attempt goes to the member uncredentialed, once, with nothing presented. The
    /// member's challenge then sends the caller to connect ([`SeatGrants::challenged`]); a member that answers
    /// without one serves the caller anonymously.
    Uncredentialed,
    /// Anything else (the store could not answer or keep the grant, the auth instance failed): the attempt is
    /// refused and nothing is sent.
    Failed,
}

/// A seat's caller-mode presentation over plane instance `who`'s caller connections: the walk asks it
/// once per attempt to a caller-mode member ([`Self::present`]).
pub struct SeatGrants<R> {
    connections: Arc<StoreConnections<R>>,
    who: Namespace,
}

impl<R> SeatGrants<R> {
    #[must_use]
    pub fn new(connections: Arc<StoreConnections<R>>, who: Namespace) -> Self {
        Self { connections, who }
    }
}

/// A subject a connection can belong to: verified and not the one every open-chain caller shares.
fn named(subject: &str) -> bool {
    !subject.is_empty() && subject != ANONYMOUS
}

impl<R: PluginRecords> SeatGrants<R> {
    /// Subscribe before reading/presenting a grant, so a same-node revoke during the
    /// open cannot leave the resulting stream alive. Lag fails closed; other subjects
    /// and plane namespaces do not end this caller's stream.
    pub fn revoked(&self, subject: &str, upstream: &str) -> BoxFut<'static, ()> {
        let mut events = self.connections.revoked.subscribe();
        let key = super::grant_binding(&self.who.plugin, &self.who.name, subject, upstream)
            .map(|binding| busbar_contract::crypto::sha256(&binding));
        Box::pin(async move {
            let Some(key) = key else {
                return;
            };
            loop {
                match events.recv().await {
                    Ok(revoked) if revoked != key => continue,
                    _ => return,
                }
            }
        })
    }

    /// The connect-required answer for `subject`, with the address minted for it when one can be.
    async fn required(&self, plane: &Caller<'_>, subject: &str, upstream: &str) -> CallerPresented {
        CallerPresented::ConnectRequired(
            self.connections
                .connect_url(plane, subject, upstream)
                .await
                .ok(),
        )
    }

    /// The credential `subject` (the request's verified ID_SUBJECT; `None` = no principal) presents to
    /// `upstream` for `request` (its O_CALLER_GRANT is set here, never by the caller).
    pub async fn present(
        &self,
        cx: CallCx,
        subject: Option<&str>,
        upstream: &str,
        request: &UpstreamIn<'_>,
    ) -> CallerPresented {
        let Some(subject) = subject.filter(|subject| named(subject)) else {
            return CallerPresented::ConnectRequired(None);
        };
        let plane = self.who.caller_until(cx.deadline);
        // Only a caller-mode binding whose instance logs callers in is presented here.
        let Some((auth, port)) = self.connections.binding(upstream) else {
            return CallerPresented::Failed;
        };
        if !auth.caller {
            return CallerPresented::Failed;
        }
        let grant = match self.connections.read_grant(&plane, subject, upstream).await {
            Ok(Some(grant)) => grant,
            // C1: a STYLE_CHALLENGE binding dials first and connects after the member's challenge.
            Ok(None) if auth.challenge => return CallerPresented::Uncredentialed,
            Ok(None) => return self.required(&plane, subject, upstream).await,
            Err(_) => return CallerPresented::Failed,
        };
        let input = UpstreamIn {
            method: request.method,
            url: request.url,
            headers: request.headers,
            body_sha256: request.body_sha256,
            caller_cred: &[],
            scope: request.scope.filter(|_| auth.scoped),
            caller_grant: Some(grant.as_slice()),
            min_valid_s: request.min_valid_s,
            framed: false,
        };
        let answer = port.outbound(cx, &input).await;
        // The grant the answer replaces (or the server revoked) is settled before anything is presented.
        if settle_outbound(&self.connections, &plane, subject, upstream, true, &answer)
            .await
            .is_err()
        {
            return CallerPresented::Failed;
        }
        match answer {
            Ok(mut answer) => {
                answer.grant_update = None;
                CallerPresented::Credential(answer)
            }
            Err(PortError::Refused { code, .. }) if code == R_CONNECT_REQUIRED => {
                self.required(&plane, subject, upstream).await
            }
            Err(_) => CallerPresented::Failed,
        }
    }
}

impl<R: PluginRecords> SeatGrants<R> {
    /// IF §12.12 C1-C6: what the member's `challenge` (F_MEMBER_REFUSAL with FC_AUTH) settles for `subject`'s
    /// caller-mode binding to `upstream` ([`StoreConnections::challenged`]), on an attempt that `presented` the
    /// subject's grant (`false` = the C1 uncredentialed first contact). The anonymous subject and a request with no
    /// principal hold no connection: nothing is settled.
    pub async fn challenged(
        &self,
        cx: CallCx,
        subject: Option<&str>,
        upstream: &str,
        challenge: &str,
        presented: bool,
    ) -> super::challenge::Challenged {
        let Some(subject) = subject.filter(|subject| named(subject)) else {
            return super::challenge::Challenged::Ignored;
        };
        let plane = self.who.caller_until(cx.deadline);
        self.connections
            .challenged(cx, &plane, subject, upstream, challenge, presented)
            .await
    }
}
