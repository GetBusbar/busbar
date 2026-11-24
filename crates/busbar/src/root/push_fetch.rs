// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PRODUCTION [`PlaneFetch`] (via [`ConnectorPlaneFetch::plane_fetch`]): core's guarded, bounded fetch for its plane maintenance services (a queued plane
//! PUSH, IF §12.9), over the process's one connector, as the client-metadata fetch rides it
//! (the metadata-document fetch helper: declare once, open, read the pieces).
//!
//! - One Need, declared once under the root's owner: outbound `https`, egress class `EGRESS_OPEN_WEB`, so the
//!   destination guard's open-web rules judge every connection (private, loopback and metadata hosts refused) and
//!   the outbound trust store's selection for the judged host secures it (the public roots by default).
//! - No redirect is followed: a `3xx` is answered as its status, for the caller to read as a refusal.
//! - The deadline is the caller's own (`Caller::deadline`); the response body is bounded by the request's
//!   `max_body`. The Need keeps no response header, so the reply carries none but the far end's `Retry-After`,
//!   which the connector reads off the head.
//! - A destination the guard refuses, or a certificate the trust store does not accept, is `Refused` (never retried);
//!   a connect, exchange or deadline failure is a transient `Failed`.
//! - A push pinned to an operator CA (`pinned_roots`) trusts that CA alone: it rides a Need of its own, declared once
//!   per CA with [`DeclaredConns::declare_pinned`] (no platform root, no trust-store selection). A CA the connector
//!   cannot pin is refused, never delivered against the public roots.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use busbar_contract::conn::codes::{
    CAUSE_SECURITY, DIRECTION_OUTBOUND, EGRESS_OPEN_WEB, KEEP_NAMED,
};
use busbar_contract::conn::{
    Bytes, ConnError, ConnId, Conns, DeclaredConns, InstanceId, NeedId, NeedRefusal, OpenDesc,
    PieceKind, PollConns,
};
use busbar_contract::rendering::{ReadBlob, ReadNeed};
use busbar_contract::secure::SecureVec;
use busbar_core_connector::Connector;
use busbar_kernel::plane_driver::port_fetch::{PlaneFetch, PlaneFetchReply, PlaneFetchRequest};
use busbar_kernel::retry::PortError;
use busbar_plugin_abi::fail::failed::{F_PROTOCOL, F_TIMEOUT, F_UNAVAILABLE};
use busbar_plugin_abi::fail::refused::{R_DENIED, R_INVALID};
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::need::egress;
use busbar_plugin_abi::records::tag;
use busbar_ports::binder::TrustAnchor;

/// The Need a maintenance fetch rides under the root's owner (the metadata-document fetcher holds 0, the plugin download 1).
pub(crate) const PUSH_NEED: NeedId = NeedId(2);

/// The first Need a pinned CA rides; each distinct CA (by its digest) takes the next.
const FIRST_PINNED_NEED: u32 = PUSH_NEED.0 + 1;

/// The bytes one read takes from the connection.
const READ_CHUNK: usize = 16 * 1024;

/// The Need every fetch rides: outbound `https`, open web.
fn push_need() -> ReadNeed {
    ReadNeed {
        direction: DIRECTION_OUTBOUND,
        egress_class: EGRESS_OPEN_WEB,
        transport: "https".to_string(),
        auth: String::new(),
        target_from: String::new(),
        trust_from: String::new(),
        details: ReadBlob {
            fmt: 0,
            flags: 0,
            bytes: Vec::new(),
        },
        // Each open states its own bound: the caller's deadline.
        timeout_ms: 0,
        keep_mode: KEEP_NAMED,
        keep_response_headers: Vec::new(),
        deny_response_headers: Vec::new(),
    }
}

/// The connector the fetches ride, and the owner their Need is declared under.
pub(crate) struct ConnectorPlaneFetch {
    owner: InstanceId,
    connector: Arc<Connector>,
    /// The Need each pinned CA rides, by the CA's digest: declared once, on its first delivery.
    pinned: Mutex<HashMap<[u8; 32], NeedId>>,
}

impl ConnectorPlaneFetch {
    /// Over the process's one connector, under the root's owner.
    pub(crate) fn root() -> Arc<Self> {
        static ROOT: OnceLock<Arc<ConnectorPlaneFetch>> = OnceLock::new();
        Arc::clone(ROOT.get_or_init(|| {
            Arc::new(Self {
                owner: crate::root::connector::ROOT_OWNER,
                connector: Arc::clone(crate::root::connector::the()),
                pinned: Mutex::new(HashMap::new()),
            })
        }))
    }

    /// The Need `anchor` (a pinned operator CA) rides, declared with it as its only roots on first use.
    fn pinned_need(&self, anchor: &TrustAnchor) -> Result<NeedId, PortError> {
        let mut pinned = self.pinned.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(need) = pinned.get(&anchor.sha256) {
            return Ok(*need);
        }
        let need = u32::try_from(pinned.len())
            .ok()
            .and_then(|held| FIRST_PINNED_NEED.checked_add(held))
            .map(NeedId)
            .ok_or_else(|| refused(R_DENIED, "no Need is left for another pinned CA"))?;
        self.connector
            .declare_pinned(self.owner, need, &push_need(), &anchor.der)
            .map_err(|_| {
                refused(
                    R_DENIED,
                    "the pinned CA is not a usable trust anchor for the delivery",
                )
            })?;
        pinned.insert(anchor.sha256, need);
        Ok(need)
    }

    /// The Need a fetch rides: its pinned CA's own, else the public one (declared on first use).
    fn need_for(&self, pinned: Option<&TrustAnchor>) -> Result<NeedId, PortError> {
        if let Some(anchor) = pinned {
            return self.pinned_need(anchor);
        }
        if self.connector.declared(self.owner, PUSH_NEED) != Some(Ok(())) {
            DeclaredConns::declare(
                &*self.connector,
                self.owner,
                PUSH_NEED,
                &push_need(),
                None,
                None,
            )
            .map_err(|_| refused(R_DENIED, "the fetch's need was refused"))?;
        }
        Ok(PUSH_NEED)
    }
}

fn refused(code: u32, text: &str) -> PortError {
    PortError::Refused {
        code,
        text: text.into(),
        error: None,
    }
}

fn failed(code: u32, text: &str) -> PortError {
    PortError::Failed {
        code,
        text: text.into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

/// What a refusal before any connection existed means for a retry: the host's own policy is final; a path that
/// could not be reached may be reached on the next attempt.
fn before_a_line(refusal: Option<NeedRefusal>) -> PortError {
    match refusal {
        Some(NeedRefusal::Policy(_) | NeedRefusal::ProxyPolicy(_)) => {
            refused(R_DENIED, "the destination guard refused the callback")
        }
        Some(NeedRefusal::Unreached(_) | NeedRefusal::ProxyUnreached(_)) => {
            failed(F_UNAVAILABLE, "the callback could not be reached")
        }
        None => refused(R_DENIED, "the connection to the callback was refused"),
    }
}

/// Closes the connection when the fetch ends, however it ends.
struct Held<'a> {
    fetch: &'a ConnectorPlaneFetch,
    conn: ConnId,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let _ = self.fetch.connector.close(self.fetch.owner, self.conn);
    }
}

impl ConnectorPlaneFetch {
    /// This connector as core's one [`PlaneFetch`].
    pub(crate) fn plane_fetch(self: Arc<Self>) -> PlaneFetch {
        PlaneFetch::new(move |who, request| {
            let me = Arc::clone(&self);
            Box::pin(async move { me.fetch(who, request).await })
        })
    }

    fn fetch<'a>(
        &'a self,
        who: &'a Caller<'_>,
        request: PlaneFetchRequest<'a>,
    ) -> BoxFut<'a, Result<PlaneFetchReply, PortError>> {
        Box::pin(async move {
            if request.egress != egress::OPEN_WEB {
                return Err(refused(R_DENIED, "core's fetch rides the open web only"));
            }
            let parsed = busbar_contract::net::parse_url(request.url)
                .map_err(|_| refused(R_INVALID, "the callback is not a URL"))?;
            if parsed.scheme != "https" || parsed.userinfo {
                return Err(refused(R_INVALID, "the callback is not an https URL"));
            }
            let started = Instant::now();
            let left = who.deadline.saturating_duration_since(started);
            if left.is_zero() {
                return Err(failed(F_TIMEOUT, "the fetch had no time left"));
            }
            let deadline = tokio::time::Instant::from_std(who.deadline);
            let need = self.need_for(request.pinned_roots)?;
            let mut fields: Vec<(&str, &[u8])> = Vec::new();
            for rec in request.headers {
                let rec = rec.map_err(|_| refused(R_INVALID, "malformed request headers"))?;
                if rec.tag != tag::PAIR {
                    return Err(refused(R_INVALID, "malformed request headers"));
                }
                fields.push(
                    rec.pair()
                        .map_err(|_| refused(R_INVALID, "malformed request header"))?,
                );
            }
            let timeout_ms = u64::try_from(left.as_millis()).unwrap_or(u64::MAX).max(1);
            let conn = self
                .connector
                .open(
                    self.owner,
                    need,
                    &OpenDesc {
                        target: request.url,
                        fields: &fields,
                        body: Bytes::copy_from_slice(request.body),
                        timeout_ms,
                        method: request.method.as_bytes(),
                        head_target: parsed.path.as_bytes(),
                        ..OpenDesc::default()
                    },
                )
                .map_err(|error| match error {
                    ConnError::Timeout => failed(F_TIMEOUT, "the callback did not answer in time"),
                    ConnError::Fault => failed(F_UNAVAILABLE, "the host failed the fetch"),
                    _ => before_a_line(self.connector.refusal(self.owner, need)),
                })?;
            let held = Held { fetch: self, conn };
            self.answer(&held, request.max_body, deadline).await
        })
    }
}

impl ConnectorPlaneFetch {
    /// Read the far end's answer: its status, its `Retry-After`, its body up to `max_body`.
    async fn answer(
        &self,
        held: &Held<'_>,
        max_body: u64,
        deadline: tokio::time::Instant,
    ) -> Result<PlaneFetchReply, PortError> {
        let conn = held.conn;
        let mut buf = vec![0u8; READ_CHUNK];
        let mut status: Option<u16> = None;
        let mut retry_after: Option<u64> = None;
        let mut body = SecureVec::new();
        let max_body = usize::try_from(max_body).unwrap_or(usize::MAX);
        loop {
            let piece = tokio::time::timeout_at(
                deadline,
                std::future::poll_fn(|cx| self.connector.poll_read(self.owner, conn, cx, &mut buf)),
            )
            .await
            .map_err(|_| failed(F_TIMEOUT, "the callback did not answer in time"))?
            .map_err(|error| self.lost(conn, error))?;
            match piece.kind {
                PieceKind::Completion => break,
                PieceKind::Fields | PieceKind::HookReply => {
                    if status.is_none() {
                        if let Some(code) = piece.status_code {
                            status = Some(u16::try_from(code).map_err(|_| {
                                failed(F_PROTOCOL, "the callback answered no HTTP status")
                            })?);
                            retry_after = piece.retry_after_secs;
                        }
                    }
                }
                PieceKind::Body => {
                    if status.is_none() {
                        return Err(failed(
                            F_PROTOCOL,
                            "the callback answered a body before its status",
                        ));
                    }
                    if body.len().saturating_add(piece.len) > max_body {
                        return Err(refused(
                            R_DENIED,
                            "the callback's answer is over the fetch's body bound",
                        ));
                    }
                    body.extend_from_slice(&buf[..piece.len]);
                }
            }
        }
        let status =
            status.ok_or_else(|| failed(F_PROTOCOL, "the callback answered no HTTP status"))?;
        let headers = retry_after
            .map(|secs| {
                (
                    Box::<str>::from("retry-after"),
                    SecureVec::from(secs.to_string().into_bytes()),
                )
            })
            .into_iter()
            .collect();
        Ok(PlaneFetchReply {
            status,
            headers,
            body,
        })
    }

    /// What a connection that failed mid-fetch means for a retry.
    fn lost(&self, conn: ConnId, error: ConnError) -> PortError {
        if let Some(refusal) = self.connector.conn_refusal(self.owner, conn) {
            return before_a_line(Some(refusal));
        }
        match self.connector.cause(self.owner, conn) {
            Some(cause) if cause.stage == CAUSE_SECURITY => refused(
                R_DENIED,
                "the callback's certificate is not trusted for its host",
            ),
            _ if error == ConnError::Timeout => {
                failed(F_TIMEOUT, "the callback did not answer in time")
            }
            _ if error == ConnError::Refused => {
                failed(F_UNAVAILABLE, "the callback refused the connection")
            }
            _ => failed(F_UNAVAILABLE, "the connection to the callback failed"),
        }
    }
}

#[cfg(test)]
#[test]
fn generations_share_the_connectors_pinned_needs() {
    assert!(Arc::ptr_eq(
        &ConnectorPlaneFetch::root(),
        &ConnectorPlaneFetch::root()
    ));
}

#[cfg(test)]
#[path = "tests/push_fetch.rs"]
mod tests;
