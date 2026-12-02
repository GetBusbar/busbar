// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The actual registration receipt, execution owner and final publication stay joined.

use std::future::Future;
use std::sync::Arc;
use std::task::Poll;

use busbar_contract::caps::{OriginKind, Outcome, ReasonCode, StepName};
use busbar_contract::kept::Text;
use busbar_contract::response_delivery::{DeliverySnapshot, ResponseKey, ResponseStop};
use busbar_core_connector::framed_stream::session::{Feed, Payload, Piece, RegisterResponse};
use busbar_core_connector::hold::{Hold, Piece as HoldPiece};
use busbar_core_connector::response_delivery::{DeliveryInput, DeliveryWatch, ResponseHandles};
use busbar_kernel::auth::native_data::NativeDataPending;
use busbar_kernel::inbound::native::{
    PhysicalAdminExecution, PhysicalPublicExecution, PhysicalRefusal, RequestBinding, StreamOwner,
};
use busbar_kernel::plane_driver::request_admission::AdmittedRequest;
use busbar_kernel_audit::{
    AuditInputs, Controls, FinishClass, HookApplied, OpClassId, OutcomeFacts, Subject, Usage, What,
};
use busbar_plugin_sdk::transport::{E_BODY, E_END, E_HEAD, E_TRAILERS, SH_END_STREAM};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::response::ResponsePieces;
use super::InputError;
use crate::root::durability::response_intent::{
    ResponseConnection, ResponseDisposition, ResponseFinalizer, ResponsePlan, ResponseRecord,
};
use crate::root::plane_node::{policy_in_force, rate_card_in_force, Node};

/// Root chooses the explicit response class; a missing DATA execution can never become None-unit.
pub(super) enum ResponseAuthority {
    Data(Arc<NativeDataPending>),
    Admin(Arc<PhysicalAdminExecution>),
    Public(Arc<PhysicalPublicExecution>),
    /// A plane route answered with no unit: verified and not billed, or admitted with nobody to
    /// verify (`busbar_kernel::inbound::native::PhysicalUnbilledExecution`).
    Unbilled(Arc<busbar_kernel::inbound::native::PhysicalUnbilledExecution>),
    /// A verified request on a plane route with no unit, refused by one of the route's hooks: the
    /// records of the hooks that ran, the refusing one's head `veto`, for the refusal's audit line.
    UnbilledHookRefused {
        owner: Arc<busbar_kernel::inbound::native::PhysicalUnbilledExecution>,
        hooks: Vec<HookApplied>,
    },
    /// A plane route answered with no unit, refused by the plane itself: the outcome core read
    /// from the plane's decision (`data::refused_outcome`), for a verified caller's audit line.
    UnbilledRefused {
        owner: Arc<busbar_kernel::inbound::native::PhysicalUnbilledExecution>,
        outcome: Outcome,
    },
    /// A core route that requires a key, served to the caller the data chain verified.
    CoreKey(Arc<busbar_kernel::inbound::native::PhysicalKeyExecution>),
    /// A core keyed route refused: the one unverified answer, or the verifier's 503.
    CoreKeyRefused(busbar_kernel::inbound::native::PhysicalKeyRefusal),
    /// Refused at the gate (the gateway is full or draining): step 0, nothing judged.
    Gate(busbar_kernel::inbound::native::PhysicalGateRefusal),
    Refused(PhysicalRefusal),
}
impl ResponseAuthority {
    fn binding(&self) -> &Arc<RequestBinding> {
        match self {
            Self::Data(owner) => owner.binding(),
            Self::Admin(owner) => owner.binding(),
            Self::Public(owner) => owner.binding(),
            Self::Unbilled(owner)
            | Self::UnbilledHookRefused { owner, .. }
            | Self::UnbilledRefused { owner, .. } => owner.binding(),
            Self::CoreKey(owner) => owner.binding(),
            Self::CoreKeyRefused(owner) => owner.binding(),
            Self::Gate(owner) => owner.binding(),
            Self::Refused(owner) => owner.binding(),
        }
    }
    /// WHAT THIS RESPONSE RECORDS (design 2, A5, A7): a health check or public answer nothing; an
    /// administrative answer nothing here (its admin unit records it); a refusal with no unit one
    /// count on its core; a verified answer with no unit its one line, staged with no wait; a
    /// metered answer nothing on its path, its unit's line following after delivery, unless
    /// `advanced.wait_for_commit` makes it hand a line over and wait for it.
    fn record(
        &self,
        node: &Node,
        admission: Option<&AdmittedRequest>,
    ) -> Result<ResponseRecord, InputError> {
        Ok(match (self, admission) {
            (Self::Refused(owner), _) => match owner.counted() {
                Some((step, reason)) => ResponseRecord::Counted {
                    listener: owner.binding().slot().into(),
                    step,
                    reason,
                },
                None => ResponseRecord::Nothing,
            },
            // A hook's refusal with no unit: the one place its decision is recorded. The line
            // is committed before the refusal is released, so no caller is refused unrecorded.
            (Self::UnbilledHookRefused { owner, hooks }, _) => {
                let key = owner
                    .authorization()
                    .ok_or(InputError::Delivery(ResponseStop::Integrity))?
                    .key();
                ResponseRecord::Committed(Box::new(
                    unbilled_line(
                        node,
                        key.id.as_str(),
                        Outcome::Refused(StepName::Approve, ReasonCode::HookVeto),
                        hooks.clone(),
                    )
                    .map_err(|_| InputError::Capacity)?,
                ))
            }
            // A verified request served on a route that opens no unit: no plane ledgers it, and
            // it still writes exactly one audit line (owner Q7, RULE LEDGER-PLANE-DECIDES), with
            // no usage and no fee. It goes to the core's outbox; the release does not wait.
            // Refused by the plane itself, it seals the outcome core read from that decision.
            (Self::Unbilled(owner), _) | (Self::UnbilledRefused { owner, .. }, _)
                if owner.authorization().is_some() =>
            {
                let outcome = match self {
                    Self::UnbilledRefused { outcome, .. } => *outcome,
                    _ => Outcome::Completed,
                };
                let key = owner
                    .authorization()
                    .ok_or(InputError::Delivery(ResponseStop::Integrity))?
                    .key();
                ResponseRecord::Staged(Box::new(
                    unbilled_line(node, key.id.as_str(), outcome, Vec::new())
                        .map_err(|_| InputError::Capacity)?,
                ))
            }
            // The flag is a field of the generation this request was admitted under.
            (Self::Data(owner), Some(admission)) if owner.binding().app().wait_for_commit() => {
                ResponseRecord::Committed(Box::new(
                    node.response_line(admission)
                        .map_err(|_| InputError::Capacity)?,
                ))
            }
            _ => ResponseRecord::Nothing,
        })
    }

    fn admission(&self) -> Result<Option<AdmittedRequest>, InputError> {
        match self {
            Self::Data(owner) => owner
                .execution()
                .map(|execution| Some(execution.money().clone()))
                .ok_or(InputError::Delivery(ResponseStop::Integrity)),
            Self::Admin(_)
            | Self::Public(_)
            | Self::Unbilled(_)
            | Self::UnbilledHookRefused { .. }
            | Self::UnbilledRefused { .. }
            | Self::CoreKey(_)
            | Self::CoreKeyRefused(_)
            | Self::Gate(_)
            | Self::Refused(_) => Ok(None),
        }
    }
}

/// The audit line of a verified request on a route that opens no unit, the sibling of
/// [`Node::response_line`] for a request that has no admission: its verified principal, a key of
/// its own (no unit was opened), the time its response was registered (this node's one reading
/// for it), how it ended (served, refused by a hook's veto or by the plane), every hook that ran,
/// no usage, and, filled at release, the status the caller was answered.
fn unbilled_line(
    node: &Node,
    principal: &str,
    unit_end: Outcome,
    hooks: Vec<HookApplied>,
) -> Result<AuditInputs, &'static str> {
    let (step, finish) = match unit_end {
        Outcome::Completed => (None, FinishClass::Complete),
        ended => (ended.step(), FinishClass::Error),
    };
    let registered = node.checked_arrived()?;
    let rate_card = crate::root::kernel::ROOT_RATE_CARD.pin();
    let (kernel, _) = node.kernel_and_keys();
    Ok(AuditInputs {
        subject: Subject::PrincipalId(Text::from(Arc::<str>::from(principal))),
        what: What {
            unit_key: node.mint(),
            incarnation: 0,
            op_class: OpClassId::new("data"),
            destination: None,
            parent: None,
            pre_hook_head: None,
            post_hook_head: None,
        },
        wall: registered.secs(),
        mono: registered.mono(),
        origin: kernel.origin(OriginKind::Client),
        outcome: OutcomeFacts {
            unit_end,
            step,
            finish,
            hook_failed: false,
            emission_delta: 0,
            stale_policy: false,
        },
        usage: Usage {
            lines: Vec::new(),
            tier_bp: 10_000,
            fee_count: 0,
            rate_card_version: rate_card_in_force(rate_card.as_ref(), registered.ms()),
            bucket_chain_ref: String::new(),
        },
        controls: Controls {
            policy_epoch: policy_in_force(rate_card.as_ref(), registered.ms()),
            hooks_applied: hooks,
            ..Controls::default()
        },
        correlation_label: None,
        unit: busbar_kernel_audit::UnitFacts {
            boot_nonce: busbar_kernel::snapshot::boot_nonce(),
            ..busbar_kernel_audit::UnitFacts::at(registered.ms())
        },
    })
}

/// A single loan source for terminal billing. Construction is private to the actual response ACK
/// path below; callers cannot combine an expected numeric key with an unrelated reader/admission.
pub(crate) struct RegisteredDelivery {
    key: ResponseKey,
    watch: DeliveryWatch,
    admission: Option<AdmittedRequest>,
}
impl RegisteredDelivery {
    pub(crate) fn key(&self) -> ResponseKey {
        self.key
    }
    pub(crate) fn reader(&self) -> &DeliveryWatch {
        &self.watch
    }
    pub(crate) fn admission(&self) -> Option<&AdmittedRequest> {
        self.admission.as_ref()
    }
}

pub(super) struct RegisteredResponse {
    delivery: RegisteredDelivery,
    plan: ResponsePlan,
    finalizer: Arc<ResponseFinalizer>,
    authority: ResponseAuthority,
    owner: Arc<StreamOwner>,
    deadline: Instant,
    retirement: RetireInput,
    /// THE ONE DECISION "this answer waits for its record", made once at registration: the answer
    /// records a line whose commit its release awaits ([`ResponseRecord::Committed`], which only
    /// `advanced.wait_for_commit` on a metered answer produces). The finalizer waits for that
    /// commit and the hold withholds the answer's last piece until it returns; both follow this
    /// one fact, so neither can wait while the other does not.
    waits_for_record: bool,
}

struct RegistrationAck {
    receiver: oneshot::Receiver<Result<ResponseHandles, ResponseStop>>,
}
impl Drop for RegistrationAck {
    fn drop(&mut self) {
        // Close before draining: a concurrent successful send can no longer race between a
        // failed try_recv and receiver drop, abandoning a live response without its handles.
        self.receiver.close();
        if let Ok(Ok(handles)) = self.receiver.try_recv() {
            handles.cancel.cancel(ResponseStop::Cancelled);
            handles.input.retired();
        }
    }
}
struct RetireInput(DeliveryInput);
impl Drop for RetireInput {
    fn drop(&mut self) {
        self.0.retired();
    }
}

/// ONE WRITE PER ANSWER: where an answer's pieces go on their way to the session. Until the answer
/// first has to wait for anything, the pieces it has ready are gathered here and handed over with
/// its feed, every one already queued in it, so the session's first turn on the feed takes them
/// all and a small answer leaves in one socket write. From the first wait on, each piece goes to
/// the session as it is made; the feed's channel holds the pieces that were ready (at least one),
/// and a full channel makes the producer wait, as the session's backpressure requires.
struct Outlet<'a> {
    feeds: &'a mpsc::Sender<Feed>,
    stream: u64,
    /// The pieces ready before the first wait, in order.
    ready: Vec<Piece>,
    /// The feed's sender, once the session has the feed.
    fed: Option<mpsc::Sender<Piece>>,
}

impl Outlet<'_> {
    /// The answer's next piece: a ready one is taken at once; before waiting for one that is not,
    /// the session is fed, so no ready piece waits behind one that is still being made.
    async fn next(&mut self, response: &mut ResponsePieces) -> Result<Option<Piece>, InputError> {
        let mut next = std::pin::pin!(response.next());
        if let Poll::Ready(piece) =
            std::future::poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx))).await
        {
            return piece;
        }
        self.fed().await?;
        next.await
    }

    /// Give the session `piece`. At most one body piece is gathered: an answer with a second is a
    /// longer one, and it is passed on piece by piece instead of being held whole ahead of the session.
    async fn send(&mut self, piece: Piece) -> Result<(), InputError> {
        if self.fed.is_none()
            && (piece.piece != E_BODY || !self.ready.iter().any(|held| held.piece == E_BODY))
        {
            self.ready.push(piece);
            return Ok(());
        }
        self.fed()
            .await?
            .send(piece)
            .await
            .map_err(|_| InputError::Delivery(ResponseStop::CarrierRetired))
    }

    /// The feed's sender, feeding the session first if it is not fed yet: its channel is made
    /// with room for every gathered piece, and they are queued before the session is given it.
    async fn fed(&mut self) -> Result<&mpsc::Sender<Piece>, InputError> {
        let send = match self.fed.take() {
            Some(send) => send,
            None => {
                // A channel holds at least one piece.
                let (send, pieces) = mpsc::channel(self.ready.len().max(1));
                for piece in self.ready.drain(..) {
                    send.try_send(piece)
                        .map_err(|_| InputError::Delivery(ResponseStop::Integrity))?;
                }
                self.feeds
                    .send(Feed {
                        stream: self.stream,
                        pieces,
                        opened: None,
                    })
                    .await
                    .map_err(|_| InputError::Delivery(ResponseStop::CarrierRetired))?;
                send
            }
        };
        Ok(self.fed.insert(send))
    }
}

/// Returned even for stopped output: settlement still needs the original admission and physical
/// owners. The connection retires its matching input slot only after consuming this completion.
pub(super) struct CompletedResponse {
    pub(super) delivery: RegisteredDelivery,
    pub(super) snapshot: DeliverySnapshot,
    pub(super) owner: Arc<StreamOwner>,
    pub(super) result: Result<(), InputError>,
    _authority: ResponseAuthority,
    _finalizer: Arc<ResponseFinalizer>,
    _retirement: RetireInput,
}

impl RegisteredResponse {
    /// Called in original host-head order, before exposing any response piece or finalizer.
    pub(super) async fn register(
        connection: &ResponseConnection,
        registrations: &mpsc::Sender<RegisterResponse>,
        authority: ResponseAuthority,
        owner: Arc<StreamOwner>,
        deadline: Instant,
        node: &Node,
    ) -> Result<Self, InputError> {
        let binding = authority.binding();
        if !binding.owns_stream(&owner) {
            return Err(InputError::Delivery(ResponseStop::Integrity));
        }
        let admission = authority.admission()?;
        let record = authority.record(node, admission.as_ref())?;
        let waits_for_record = matches!(record, ResponseRecord::Committed(_));
        let unit = match &authority {
            ResponseAuthority::Refused(owner) => owner.unit(),
            _ => admission.as_ref().map(AdmittedRequest::unit),
        };
        let key = connection
            .key(binding.stream(), unit)
            .map_err(InputError::FinalIntent)?;
        let (ack, admitted) = oneshot::channel();
        let mut admitted = RegistrationAck { receiver: admitted };
        tokio::time::timeout_at(
            deadline,
            registrations.send(RegisterResponse { key, admitted: ack }),
        )
        .await
        .map_err(|_| InputError::Delivery(ResponseStop::Deadline))?
        .map_err(|_| InputError::Delivery(ResponseStop::CarrierRetired))?;
        let handles = tokio::time::timeout_at(deadline, &mut admitted.receiver)
            .await
            .map_err(|_| InputError::Delivery(ResponseStop::Deadline))?
            .map_err(|_| InputError::Delivery(ResponseStop::CarrierRetired))?
            .map_err(InputError::Delivery)?;
        // ResponseConnection verifies original journal node/incarnation/generation and the ACK's
        // complete private-cell key. No independent expected-key parameter is exposed to billing.
        let (plan, finalizer) = connection
            .admit(key, handles, deadline, record)
            .map_err(InputError::FinalIntent)?;
        // The finalizer's admitted scope must be the very key this request registered.
        if finalizer.key() != key {
            return Err(InputError::Delivery(ResponseStop::Integrity));
        }
        let watch = finalizer.watch();
        let retirement = RetireInput(finalizer.input());
        Ok(Self {
            delivery: RegisteredDelivery {
                key,
                watch,
                admission,
            },
            plan,
            finalizer,
            authority,
            owner,
            deadline,
            retirement,
            waits_for_record,
        })
    }

    /// Own this future in the connection's supervisor. Dropping a request waiter must not detach
    /// the response's journal operation, body producer or physical execution owner.
    pub(super) async fn send_http(
        self,
        response: axum::response::Response,
        feeds: &mpsc::Sender<Feed>,
    ) -> CompletedResponse {
        let Self {
            delivery,
            plan,
            finalizer,
            authority,
            owner,
            deadline,
            retirement,
            waits_for_record,
        } = self;
        let binding = authority.binding().clone();
        let input = finalizer.input();
        let source = binding.request().storage();
        let mut outlet = Outlet {
            feeds,
            stream: delivery.key.stream,
            ready: Vec::new(),
            fed: None,
        };
        // The body length the answer's head states exactly, if it states one: a caller knows such an answer
        // is complete at its last byte, so that byte is what a held answer withholds.
        let stated_len = response
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        // A4 design 3: the request's stamp (what the data chain's responders said) is written onto every
        // answer's head before it is composed: a plane's answer, core's refusal or the responded answer.
        let mut response = response;
        let session_limit = response
            .extensions()
            .get::<Arc<super::handover::MessageKinds>>()
            .map(|kinds| Arc::clone(kinds.limit()));
        if let Some(stamp) = binding.stamp() {
            super::answer::stamp_head(&mut response, stamp);
        }
        // `telemetry.response_headers`' security headers, on every answer's head likewise: HSTS
        // only over TLS, and never in place of a header the answer already carries.
        let status = response.status();
        busbar_kernel::router::stamp_security_headers(
            status,
            response.headers_mut(),
            binding.connection().tls(),
        );
        let run = async {
            let mut response = ResponsePieces::new(response, source.clone())?;
            if let Some(admin) = response.take_admin() {
                if !Arc::ptr_eq(admin.binding(), &binding) {
                    return Err(InputError::Delivery(ResponseStop::Integrity));
                }
                // This must be the same final execution already retained by registration.
                if !matches!(&authority, ResponseAuthority::Admin(original) if Arc::ptr_eq(original, &admin))
                {
                    return Err(InputError::Delivery(ResponseStop::Integrity));
                }
            }
            let mut plan = plan;
            // THE HOLD IS THE ENGINE'S. When an answer must wait for its record (`advanced.wait_for_commit`
            // on a metered answer: the decision registration made, `waits_for_record`), the piece that
            // completes it is not given to the transport until the record is in: the end; the trailers
            // with it; the body piece that reaches a length the head stated; a head that is the whole
            // answer. An answer that records no line has nothing to wait for and withholds nothing,
            // whatever the setting; with the setting off the path is exactly the unheld one. Nothing is
            // parked in the connection's byte pipe, so other answers on it keep flowing.
            let mut hold = Hold::new(waits_for_record);
            let mut withheld: Vec<Piece> = Vec::new();
            while let Some(piece) = outlet.next(&mut response).await? {
                let completes = match piece.piece {
                    E_HEAD => {
                        plan.record_head(Some(response.status()))
                            .map_err(InputError::FinalIntent)?;
                        hold.withholds(HoldPiece::Head {
                            ends: piece.arg & SH_END_STREAM != 0,
                            stated_len,
                        })
                    }
                    E_BODY => {
                        plan.record_body().map_err(InputError::FinalIntent)?;
                        hold.withholds(HoldPiece::Body(piece.bytes.as_slice().len() as u64))
                    }
                    E_TRAILERS => {
                        plan.record_trailers().map_err(InputError::FinalIntent)?;
                        hold.withholds(HoldPiece::Trailers)
                    }
                    _ => return Err(InputError::Delivery(ResponseStop::Integrity)),
                };
                if completes {
                    withheld.push(piece);
                    continue;
                }
                outlet.send(piece).await?;
            }
            if session_limit.as_ref().is_some_and(|limit| limit.reached()) {
                return Err(InputError::Delivery(ResponseStop::Deadline));
            }
            if !response.eof() {
                return Err(InputError::Delivery(ResponseStop::Integrity));
            }
            input.reader_eof();
            let intent = plan
                .freeze(ResponseDisposition::End {
                    status: Some(response.status()),
                })
                .map_err(InputError::FinalIntent)?;
            // Release waits for a commit only under `advanced.wait_for_commit`; then the completing
            // piece is withheld until it has. Neither path bypasses prior body pieces, and both stay
            // owned by this supervisor until they finish.
            let waits = hold.withholds(HoldPiece::End);
            if waits {
                // Only the completing piece waits for the record: the session has the rest now.
                outlet.fed().await?;
            }
            let confirm = async {
                let result = finalizer
                    .finalize(intent)
                    .await
                    .map(|_| ())
                    .map_err(InputError::FinalIntent);
                if result.is_err() {
                    finalizer.cancel().cancel(ResponseStop::Cancelled);
                }
                result
            };
            let end = async {
                // What was withheld goes first, in the order it was withheld, then the end.
                for piece in withheld {
                    if let Err(stop) = outlet.send(piece).await {
                        finalizer.cancel().cancel(ResponseStop::Cancelled);
                        return Err(stop);
                    }
                }
                let bytes = Payload::copy(&source, &[]).map_err(|_| InputError::Capacity)?;
                // UNIT-COMPLETED-SEAL: the answer has ended; its END goes to the transport next.
                // Marked before the END is handed on, so no caller can read the last byte and
                // close its connection first: that close then leaves the request running, and
                // its unit finishes and seals what it served. A committed upgrade is not marked:
                // its caller's connection is its session.
                if session_limit.is_none() {
                    owner.answer_ended();
                }
                let mut result = outlet
                    .send(Piece {
                        piece: E_END,
                        arg: 0,
                        bytes,
                    })
                    .await;
                // An answer that was ready whole is fed here, every piece of it queued.
                if result.is_ok() {
                    result = outlet.fed().await.map(|_| ());
                }
                if result.is_ok() {
                    input.producer_ended();
                } else {
                    finalizer.cancel().cancel(ResponseStop::Cancelled);
                }
                result
            };
            if waits {
                // The record first; only then does the transport get the piece that completes the answer.
                // A record that is refused ends the answer without its end: the caller sees it cut.
                confirm.await?;
                hold.committed();
                end.await
            } else {
                // Nothing waits: the end goes at once and the record is confirmed beside it.
                let (confirmed, ended) = tokio::join!(confirm, end);
                confirmed?;
                ended
            }
        };
        // The request's deadline (`limits.request_timeout`) bounds the WHOLE answer, an upgraded
        // one included: an upgraded session is closed when it passes. The owner decided an
        // upgraded session is bounded by its plane's ceiling, not by this; it stays until the
        // request's effect gate (`NativeDataEffectGate`, `Phase::Executing`) follows the same
        // bound, else a session would be relayed past the time its usage can be stated
        // (ENGINE-OPEN-3).
        let mut result = tokio::select! {
            result = run => result,
            _ = binding.cancelled() => Err(InputError::Delivery(ResponseStop::Cancelled)),
            _ = tokio::time::sleep_until(deadline) => Err(InputError::Delivery(ResponseStop::Deadline)),
        };
        let deadline_cut = matches!(
            result,
            Err(InputError::Delivery(ResponseStop::Deadline)) | Err(InputError::Body(_))
        ) && session_limit.as_ref().is_some_and(|limit| limit.reached());
        if deadline_cut {
            // Publish all remaining pieces, then close this feed. The adopted driver sees
            // its EOF only after flushing those pieces and closes CR_TIMEOUT there.
            if let Err(error) = outlet.fed().await {
                result = Err(error);
            }
        }
        // The selected branch has dropped/joined this sole reader and piece producer; no Drop is
        // reported as successful EOF. A stopped producer uses the separate retired observation.
        drop(outlet);
        if result.is_err() && !deadline_cut {
            finalizer.cancel().cancel(ResponseStop::Cancelled);
            input.retired();
        }
        let snapshot = delivery.watch.terminal().await;
        if deadline_cut {
            // Only the retired writer may release the request's owners after the last
            // messages. Cancelling earlier could reset a feed with queued pieces.
            finalizer.cancel().cancel(ResponseStop::Deadline);
            input.retired();
        }
        CompletedResponse {
            delivery,
            snapshot,
            owner,
            result,
            _authority: authority,
            _finalizer: finalizer,
            _retirement: retirement,
        }
    }
}

#[cfg(test)]
#[path = "tests/listener_native_delivery.rs"]
mod tests;
