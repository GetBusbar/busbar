// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A caller-mode registration's presentation (IF §12.12, CONNECT-EMIT): the walk of a customer's exchange to a
//! member whose `auth:` style declared STYLE_CALLER (`upstream_credentials: connection`) presents the VERIFIED
//! caller's own grant and nothing shared. [`SeatGrants`] is that presentation over one plane seat's
//! [`StoreConnections`] (the one caller-grant store, DECISIONS-LOG CONNECT-EMIT design pick (a)):
//!
//! - the grant stored for (plane instance, verified subject, upstream) is passed to the upstream's auth instance
//!   `outbound` as O_CALLER_GRANT, with no credential cache (the grant is per subject);
//! - a GRANT_UPDATE in the answer is stored before the credential is used, and a store that cannot keep it
//!   refuses the attempt ([`settle_outbound`]); an `outbound` R_CONNECT_REQUIRED deletes the grant passed;
//! - none held (or just revoked) = [`CallerPresented::ConnectRequired`] with the `RF_CONNECT_URL` minted for that
//!   subject ([`StoreConnections::connect_url`]); the anonymous subject and a request with no principal get no
//!   URL and never a grant.

use std::sync::Arc;

use busbar_plugin_abi::fail::refused::R_CONNECT_REQUIRED;
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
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
    /// Anything else (the store could not answer or keep the grant, the auth instance failed): the attempt is
    /// refused and nothing is sent.
    Failed,
}

/// A seat's caller-mode presentation: the walk asks it once per attempt to a caller-mode member.
pub trait CallerGrants: Send + Sync {
    /// The credential `subject` (the request's verified ID_SUBJECT; `None` = no principal) presents to
    /// `upstream` for `request` (its O_CALLER_GRANT is set here, never by the caller).
    fn present<'a>(
        &'a self,
        cx: CallCx,
        subject: Option<&'a str>,
        upstream: &'a str,
        request: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, CallerPresented>;
}

/// [`CallerGrants`] over plane instance `who`'s caller connections.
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
    /// The connect-required answer for `subject`, with the address minted for it when one can be.
    async fn required(&self, plane: &Caller<'_>, subject: &str, upstream: &str) -> CallerPresented {
        CallerPresented::ConnectRequired(
            self.connections
                .connect_url(plane, subject, upstream)
                .await
                .ok(),
        )
    }
}

impl<R: PluginRecords> CallerGrants for SeatGrants<R> {
    fn present<'a>(
        &'a self,
        cx: CallCx,
        subject: Option<&'a str>,
        upstream: &'a str,
        request: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, CallerPresented> {
        Box::pin(async move {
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
        })
    }
}
