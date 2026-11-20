// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code for the request-path `host_services` tree: what a services instance needs once
//! as it is built, as an instance is admitted, as an operator decides trust, as a carrier line
//! opens, or on the flusher's tick, the recovery scheduler's poll and the shutdown drain. None of
//! it runs per request. The trust decisions here are an operator's (the admin route, or a plane
//! relaying one under a core-issued grant), the kernel's trust events are trust-state changes, and
//! a caller binding or a record bootstrap is bound once per principal or first start.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_contract::services::{Caller, Later, Ran, Stored};
use busbar_contract::Secret;

use crate::host_services::{
    demotion_key, failed, submit_async, trust_decision_answer, trust_key, Decided, DecisionAttempt,
    Demotions, InstanceFacts, KernelServices, Offload, TrustRefused, TrustSightOwed, CALLERS,
    DECISION_UNKEPT, NOT_ADMITTED, NO_POOL, NO_TRUST_DECISION_GRANT,
};
use crate::host_work::{RecoveryBinding, Reference, Work};
use crate::persistence::scoped::{Outcome, Request};
use crate::trust::book::{DecidedBy, Effect, KeyRow, Reviewed, Ruling};

/// The monotonic origin a services instance measures `mono_ns` from, read once as it is built.
pub(crate) fn boot_instant() -> Instant {
    Instant::now()
}

/// A served plane's ticket prefix, read once as its routes are built.
pub(crate) fn ticket_prefix(facts: &InstanceFacts) -> Option<String> {
    facts.ticket_prefix.clone()
}

/// The demotion rows an operator's approving trust decision clears: the instance's prefixed row,
/// and for the default instance its unprefixed one too.
pub(crate) fn decision_clears(instance: &str, counterparty: &str, default: bool) -> Vec<String> {
    let mut clear = Vec::new();
    clear.push(crate::host_services::demotion_key(instance, counterparty));
    if default {
        clear.push(counterparty.to_owned());
    }
    clear
}

/// The shutdown drain of the write-behind queue: flush until idle, every 2 ms until the deadline.
pub(crate) fn drain_until(
    deadline: Duration,
    mut idle: impl FnMut() -> bool,
    mut flush: impl FnMut(),
) -> bool {
    let until = Instant::now() + deadline;
    loop {
        if idle() {
            return true;
        }
        let now = Instant::now();
        if now >= until {
            return false;
        }
        flush();
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// One bounded batch of recoverable work from the recovery scheduler's scan page: each live,
/// recovery-bound row with a poll target that `claim` takes ownership of, made by `make`. The
/// unconsumed part of the page stays in `pending`, so slow polls cannot starve later records.
pub(crate) fn recovery_batch<W>(
    instance: &Arc<str>,
    pending: &mut VecDeque<(Vec<u8>, Secret<Vec<u8>>)>,
    batch: usize,
    mut claim: impl FnMut(Reference) -> bool,
    mut make: impl FnMut(Reference, RecoveryBinding, String) -> W,
) -> Vec<W> {
    let mut ready = Vec::new();
    while ready.len() < batch {
        let Some((reference, bytes)) = pending.pop_front() else {
            break;
        };
        let Ok(reference) = Reference::try_from(reference.as_slice()) else {
            continue;
        };
        let Some(work) = Work::read(instance, reference, bytes.expose(&crate::seal::lend())) else {
            continue;
        };
        if !work.live {
            continue;
        }
        let Some(binding) = work.recovery else {
            continue;
        };
        let Some(target) = busbar_contract::abi::sdk::recovery::poll_target(&work.record)
            .ok()
            .flatten()
        else {
            continue;
        };
        if claim(reference) {
            ready.push(make(reference, binding, target.into()));
        }
    }
    ready
}

// --- operator trust decisions and the kernel's own trust events ---

impl KernelServices {
    /// THE ADMIN DECISION (`POST /trust/approve|revoke`, r3 §4.1–§4.2). `reviewed` is what the
    /// operator reviewed; there is no key-only path. Exactly one typed audit row is written for
    /// every call (r3 §5.2), and [`Decided::audited`] says so.
    pub async fn trust_rule_by(
        &self,
        key: &str,
        ruling: Ruling,
        reviewed: Reviewed<'_>,
        actor: &str,
        operation: Option<&str>,
    ) -> Decided {
        // The decision's one reading of the host clock: its stamp and its audit row's.
        let at_ms = (self.wall_ms)();
        let resource = match ruling {
            Ruling::Approve => "/api/v1/admin/trust/approve",
            Ruling::Revoke => "/api/v1/admin/trust/revoke",
        };
        let mut attempt = DecisionAttempt {
            instance: String::new(),
            counterparty: String::new(),
            item: None,
            ruling,
            reviewed: Some(match reviewed {
                Reviewed::Seen(digest) => Some(digest.to_string()),
                Reviewed::Unsighted => None,
            }),
            actor: DecidedBy::Principal {
                id: actor.to_string(),
            },
            operation: operation.map(str::to_string),
            request_id: crate::admin::gate::request_id_in_scope(),
            resource: resource.to_string(),
        };
        // Step 1 before any book access: custody is process-global, so a refusal here says nothing
        // about any key.
        let Some(record) = self.trust_decision_record() else {
            return audit_decision(&attempt, key, Err(TrustRefused::Unavailable), at_ms);
        };
        // Step 2: a flattened key must name exactly one row; the first of two matches would let an
        // upstream choose the row by naming a tool.
        let mut matching = self.trust.rows().into_iter().filter(|r| r.key() == key);
        let Some(found) = matching.next() else {
            return audit_decision(&attempt, key, Err(TrustRefused::NoSuchKey), at_ms);
        };
        if matching.next().is_some() {
            return audit_decision(&attempt, key, Err(TrustRefused::Ambiguous), at_ms);
        }
        attempt.instance = found.instance;
        attempt.counterparty = found.counterparty;
        attempt.item = found.item;
        let result = match self.prepare_decision(&attempt, Some(reviewed), record, at_ms) {
            Ok(decision) => decision.finish().await,
            Err(why) => Err(why),
        };
        audit_decision(&attempt, key, result, at_ms)
    }

    /// `trust.decide`: the operator's decision (`approve`, at `expected` when stated) about a key.
    pub fn trust_decide(
        &self,
        caller: &Caller,
        ticket: busbar_contract::abi::mechanism::ticket::Ticket,
        key: busbar_contract::services::TrustKeyRef<'_>,
        expected: Option<&str>,
        approve: bool,
        later: Later,
    ) -> Ran {
        if self.facts(caller).is_none() {
            return Ran::Now(Stored::refused(NOT_ADMITTED));
        }
        // The decision's one reading of the host clock: its stamp and its audit row's.
        let at_ms = (self.wall_ms)();
        let ruling = if approve {
            Ruling::Approve
        } else {
            Ruling::Revoke
        };
        // The grant carries the admin authority it was lent under (condition B-C1): no grant, a
        // grant for another counterparty, or one whose verbs do not admit this ruling decides
        // nothing.
        let granted = self
            .trust_decisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(caller.incarnation().clone(), ticket))
            .filter(|granted| granted.name() == key.counterparty)
            .map(|granted| (granted.authority.clone(), granted.request_id.clone()));
        let Some((authority, request_id)) = granted.filter(|(a, _)| a.admits(ruling)) else {
            return Ran::Now(Stored::refused(NO_TRUST_DECISION_GRANT));
        };
        let key_text = trust_key(caller.namespace(), key.counterparty, key.item).to_string();
        let attempt = DecisionAttempt {
            instance: caller.namespace().to_string(),
            counterparty: key.counterparty.to_string(),
            item: key.item.map(str::to_string),
            ruling,
            reviewed: expected.map(|d| Some(d.to_string())),
            actor: DecidedBy::Instance {
                instance: caller.namespace().to_string(),
                principal: authority.principal,
            },
            operation: None,
            request_id,
            resource: format!("plane:{}", caller.namespace()),
        };
        // No key-only approve through the plugin interface either (r3 §4.2c). A revoke without a
        // reviewed digest stays unconditional: it can never trust anything.
        let reviewed = match (ruling, expected) {
            (Ruling::Approve, None) => {
                let decided = audit_decision(&attempt, &key_text, Err(TrustRefused::Stale), at_ms);
                return Ran::Now(trust_decision_answer(decided.result));
            }
            (_, Some(digest)) => Some(Reviewed::Seen(digest)),
            (Ruling::Revoke, None) => None,
        };
        let Some(record) = self.trust_decision_record() else {
            let decided =
                audit_decision(&attempt, &key_text, Err(TrustRefused::Unavailable), at_ms);
            return Ran::Now(trust_decision_answer(decided.result));
        };
        let work = match self.prepare_decision(&attempt, reviewed, record, at_ms) {
            Ok(work) => work,
            Err(why) => {
                let decided = audit_decision(&attempt, &key_text, Err(why), at_ms);
                return Ran::Now(trust_decision_answer(decided.result));
            }
        };
        let Some(pool) = self.pool() else {
            return Ran::Now(Stored::refused(NO_POOL));
        };
        submit_async(pool, later, async move {
            let result = work.finish().await;
            trust_decision_answer(audit_decision(&attempt, &key_text, result, at_ms).result)
        })
    }

    /// Only the selected initial caller may initialize records during READY. Native
    /// ownership, not an empty scan or a principal grant, supplies this finite authority.
    pub async fn bind_native_record_bootstrap(&self, caller: &Caller) -> Result<(), &'static str> {
        let Some(proof) = self.native_first_start() else {
            return Ok(());
        };
        if proof.published().await {
            return Ok(());
        }
        let Some(grant) = crate::host_record_bootstrap::Bootstrap::native(&proof, caller).await?
        else {
            return Ok(());
        };
        let mut grants = self
            .native_record_bootstrap
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if grants.contains_key(caller.namespace().as_ref()) {
            return Err("native record bootstrap caller already bound");
        }
        grants.insert(Arc::clone(caller.namespace()), grant);
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_demotions(
        mut self,
        demotions: Arc<crate::trust::demotion::DemotionRecord>,
        default_instance: &str,
    ) -> Self {
        self.demotions = Some(Demotions {
            record: demotions,
            default_instance: Some(Arc::from(default_instance)),
        });
        self
    }

    /// The durable caller reference for `principal`: the bound one when a row exists, else
    /// `proposed`, bound now. The answer reuses `proposed`'s buffer either way.
    pub(crate) async fn resolve_caller_reference(
        &self,
        caller: &Caller,
        principal: &str,
        mut proposed: String,
    ) -> Result<String, &'static str> {
        if principal.is_empty() || !valid_reference(&proposed) || self.facts(caller).is_none() {
            return Err("invalid caller binding");
        }
        let Some(store) = self.persistence.as_ref() else {
            return Ok(proposed);
        };
        let rows = self.caller_rows(store, caller)?;
        let mut binding: Option<Request> = None;
        for _ in 0..3 {
            if let Some(saved) = rows
                .get(CALLERS, principal.as_bytes())
                .await
                .map_err(|_| "caller binding read failed")?
            {
                let seal = crate::seal::lend();
                let bound = read_reference(saved.expose(&seal)).ok_or("corrupt caller binding")?;
                if bound != proposed {
                    proposed.clear();
                    proposed.push_str(bound);
                }
                return Ok(proposed);
            }
            let op: crate::persistence::scoped::Op = store
                .record_op()
                .await
                .map_err(|_| "caller binding id unavailable")?
                .into();
            let request = match &mut binding {
                Some(request) => {
                    request.op = op;
                    request
                }
                None => {
                    let first = caller_binding_request(op, CALLERS, principal, &proposed);
                    binding.insert(first)
                }
            };
            match rows
                .conditional_native(request)
                .await
                .map_err(|_| "caller binding write failed")?
            {
                Outcome::Applied => return Ok(proposed),
                Outcome::ConditionConflict => continue,
                // Unconfirmed custody cannot authorize the plugin to create an index.
                _ => return Err("caller binding not durably confirmed"),
            }
        }
        Err("caller binding contention")
    }
}

/// A sighting that changes a counterparty's trust state (a drift demotion, or the automatic clear
/// that restores it): its durable settlement on the pool and the kernel's audit row. It runs once per
/// trust-state change, never for a sighting that leaves the state as it was.
pub(crate) fn settle_sighting(
    (d, pool): (&Demotions, &dyn Offload),
    caller: &Caller,
    counterparty: &str,
    effect: Effect,
    owed: TrustSightOwed,
    answer: Stored,
    at_ms: u64,
) -> Ran {
    let record = Arc::clone(&d.record);
    let key = demotion_key(caller.namespace(), counterparty);
    // The settle job outlives this call, and the counterparty's name is the plugin's for the
    // call only: the job keeps one copy of it, for its audit row and (the default instance)
    // its unprefixed row. The instance's name is its caller's shared one.
    let (audit_instance, audit_counterparty) =
        (Arc::clone(caller.namespace()), counterparty.to_string());

    let unprefixed = d.default_instance.as_ref() == Some(caller.namespace());
    pool.run_async(Box::pin(async move {
        let settled = if effect == Effect::Demote {
            crate::trust::demotion::settle(&record, &key, crate::trust::TrustState::Quarantined)
                .await
        } else {
            let result =
                crate::trust::demotion::settle(&record, &key, crate::trust::TrustState::Approved)
                    .await;
            match (result, unprefixed) {
                (Ok(()), true) => {
                    crate::trust::demotion::settle(
                        &record,
                        &audit_counterparty,
                        crate::trust::TrustState::Approved,
                    )
                    .await
                }
                (result, _) => result,
            }
        };
        // The kernel's own trust events are audited like an operator's (conditions B-N3,
        // B-C3): the quarantine, and the automatic clear that restores the counterparty.
        let action = if effect == Effect::Demote {
            "trust_quarantine"
        } else {
            "trust_unquarantine"
        };
        let at = (&*audit_instance, audit_counterparty.as_str(), None);
        if let Err(error) = settled {
            tracing::error!(%error,"the durable trust demotion could not be settled");
            kernel_trust_row(
                action,
                at,
                crate::audit_ring::OUTCOME_DEGRADED,
                "not_kept",
                at_ms,
            );
            owed.answer(failed(DECISION_UNKEPT));
        } else {
            kernel_trust_row(action, at, crate::audit_ring::OUTCOME_APPLIED, "", at_ms);
            owed.answer(answer);
        }
    }));
    Ran::Later
}

/// Step 7: the one typed trust row for this attempt, whatever it came to (r3 §5.2).
pub(crate) fn audit_decision(
    attempt: &DecisionAttempt,
    key: &str,
    result: Result<KeyRow, TrustRefused>,
    at_ms: u64,
) -> Decided {
    let (outcome, reason) = decision_outcome(&result);
    let action = match attempt.ruling {
        Ruling::Approve => "trust_approve",
        Ruling::Revoke => "trust_revoke",
    };
    let (decided_at, op_id) = match &result {
        Err(TrustRefused::Unknown { op_id, decided_at }) => {
            (Some(*decided_at), Some(hex::encode(op_id)))
        }
        _ => (None, None),
    };
    let data = busbar_contract::json::json!({
        "key": key,
        "instance": attempt.instance,
        "counterparty": attempt.counterparty,
        "item": attempt.item,
        "ruling": action,
        "reviewed": attempt.reviewed,
        "approved": result.as_ref().ok().and_then(|row| row.approved.clone()),
        "decided_by": attempt.actor,
        "decided_at": decided_at,
        "attempt": op_id,
        "reason": reason,
    });
    crate::audit_ring::AUDIT.record_row_at(
        trust_audit_row(
            action,
            &attempt.resource,
            outcome,
            &attempt.actor,
            attempt.request_id.clone(),
            attempt.operation.clone(),
            &data,
        ),
        at_ms,
    );
    Decided {
        result,
        audited: true,
    }
}

/// The audit `outcome` and `reason` of one attempt's result.
fn decision_outcome(result: &Result<KeyRow, TrustRefused>) -> (&'static str, &'static str) {
    use crate::audit_ring::{OUTCOME_APPLIED, OUTCOME_DEGRADED, OUTCOME_REJECTED};
    match result {
        Ok(_) => (OUTCOME_APPLIED, ""),
        Err(TrustRefused::Unknown { .. }) => (OUTCOME_DEGRADED, "outcome_unknown"),
        Err(why) => (OUTCOME_REJECTED, why.reason()),
    }
}

/// The typed trust audit row (r3 §5.2): fixed members only, never pin material.
fn trust_audit_row(
    action: &str,
    resource: &str,
    outcome: &str,
    actor: &DecidedBy,
    request_id: Option<String>,
    operation: Option<String>,
    data: &busbar_contract::json::Value,
) -> crate::audit::auditlog::AuditRowInput {
    crate::audit::auditlog::AuditRowInput {
        action: action.to_string(),
        resource: resource.to_string(),
        outcome: outcome.to_string(),
        principal: actor.principal().to_string(),
        request_id,
        idempotency_key: operation,
        kind: Some("core".to_string()),
        instance: Some("trust".to_string()),
        data: busbar_contract::json::to_string(data)
            .ok()
            .and_then(|text| crate::audit_ring::AuditData::from_json(&text).ok())
            .unwrap_or_default(),
        ..Default::default()
    }
}

/// Emit the kernel's own trust event (a drift demotion, a quarantine or its clear) as a typed row
/// with `principal = kernel` (r3 §5.2, condition B-C3). Request context is `None`: kernel events
/// carry none (condition B-C2).
pub(crate) fn kernel_trust_row(
    action: &str,
    (instance, counterparty, item): (&str, &str, Option<&str>),
    outcome: &'static str,
    reason: &str,
    at_ms: u64,
) {
    let data = busbar_contract::json::json!({
        "key": trust_key(instance, counterparty, item),
        "instance": instance,
        "counterparty": counterparty,
        "item": item,
        "decided_by": DecidedBy::Kernel,
        "reason": reason,
    });
    crate::audit_ring::AUDIT.record_row_at(
        trust_audit_row(
            action,
            "kernel:trust",
            outcome,
            &DecidedBy::Kernel,
            None,
            None,
            &data,
        ),
        at_ms,
    );
}

// --- caller bindings ---

/// The one-time durable binding row of a principal seen for the first time: absent, then put.
fn caller_binding_request(
    op: crate::persistence::scoped::Op,
    schema: &str,
    principal: &str,
    proposed: &str,
) -> Request {
    use crate::persistence::scoped::{Expected, Mutation, Predicate};
    Request {
        op,
        predicates: vec![Predicate {
            schema: schema.to_owned(),
            key: principal.as_bytes().to_vec(),
            expected: Expected::Absent,
        }],
        mutations: vec![Mutation::Put {
            schema: schema.to_owned(),
            key: principal.as_bytes().to_vec(),
            value: Secret::new(proposed.as_bytes().to_vec()),
        }],
    }
}

/// Decodes a stored caller binding row: exactly one valid caller reference, the same pseudonymous
/// value lent to plugins as `caller_ref`. Anything else is a corrupt row and yields nothing.
fn read_reference(row: &[u8]) -> Option<&str> {
    let reference = std::str::from_utf8(row).ok()?;
    valid_reference(reference).then_some(reference)
}

fn valid_reference(reference: &str) -> bool {
    reference.len() == 64
        && reference
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(any(test, feature = "test-support"))]
impl crate::host_services::TrustDecisionAuthority {
    /// An authority admitting both rulings, as the admin gate builds one for a full grant.
    #[must_use]
    pub fn for_test() -> Self {
        Self {
            principal: "op".to_string(),
            approve: true,
            revoke: true,
        }
    }
}
