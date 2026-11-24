// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Invocation-bound usage observation exchange. The root supplies policy and money
//! custody; the plugin supplies only opaque scope IDs and declared raw counts.
use super::*;
use crate::plane_driver::{ObservationPolicy, PlaneMoney};
use busbar_contract::abi::mechanism::{extensions, KindCode};
use busbar_contract::abi::sdk::plane::observation::{self as wire, Observation, ScopeRequest};
use busbar_contract::services::codes::Ticket;
use busbar_contract::UnitKey;

const REFUSED: &str = "usage observation refused";
const MAX_UNITS: usize = 4096;
const MAX_TICKETS: usize = 256;
type Done = Box<dyn FnOnce(Result<Vec<u8>, &'static str>) + Send>;
#[derive(Default)]
pub(super) struct ObservationRuntime {
    registered: Arc<std::sync::atomic::AtomicUsize>,
}

/// Registrations live on the exact unit entry. Its completion or replacement releases
/// all registration slots, while an in-flight completion still owns its own context.
pub(crate) struct UnitObservations {
    registered: Arc<std::sync::atomic::AtomicUsize>,
    by_caller: HashMap<busbar_contract::services::Incarnation, Arc<Context>>,
}
impl Drop for UnitObservations {
    fn drop(&mut self) {
        self.registered
            .fetch_sub(self.by_caller.len(), std::sync::atomic::Ordering::Relaxed);
    }
}
struct Context {
    money: Arc<PlaneMoney>,
    policy: ObservationPolicy,
    unit: UnitKey,
    exchanges: Mutex<HashMap<Ticket, Exchange>>,
}
struct Exchange {
    intent: Vec<u8>,
    retired: bool,
    result: Option<Result<Vec<u8>, &'static str>>,
}
struct Completion {
    context: Arc<Context>,
    ticket: Ticket,
    done: Option<Done>,
}
fn unresolved(result: &Result<Vec<u8>, &'static str>) -> bool {
    result.as_ref().is_ok_and(|bytes| {
        matches!(
            wire::result(bytes),
            Ok(Some(wire::ObservationResult::PendingReconciliation))
        )
    })
}
fn failed_result(
    error: &crate::plane_driver::ObservationRuntimeError,
) -> Result<Vec<u8>, &'static str> {
    match error {
        crate::plane_driver::ObservationRuntimeError::Store(
            crate::persistence::observations::Error::Pending { .. },
        )
        | crate::plane_driver::ObservationRuntimeError::RecoveringScope => Ok(extensions::encode(
            &[(wire::RESULT, br#"{"error":"pending"}"#)],
        )),
        _ => Err(REFUSED),
    }
}

/// A scope request's answer. Fields in key order: the bytes match the sorted JSON map it replaced.
#[derive(serde::Serialize)]
struct ScopeAnswer {
    closed: bool,
    scope: wire::ScopeId,
}

/// The one `RESULT` extension entry carrying `value` as JSON: what
/// `extensions::encode(&[(wire::RESULT, &serde_json::to_vec(value)?)])` writes, serialized straight
/// into the answer's own buffer instead of through an intermediate copy.
fn json_result<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, &'static str> {
    let key = wire::RESULT.as_bytes();
    let key_len = u16::try_from(key.len()).map_err(|_| REFUSED)?;
    let key_len_bytes = key_len.to_le_bytes();
    let mut out = [&key_len_bytes[..], key, &[0; 4]].concat();
    out.reserve(128);
    let at = out.len() - 4;
    serde_json::to_writer(&mut out, value).map_err(|_| REFUSED)?;
    let Ok(len) = u32::try_from(out.len() - at - 4) else {
        // `extensions::encode` drops an entry whose value overflows its u32 length.
        out.clear();
        return Ok(out);
    };
    out[at..at + 4].copy_from_slice(&len.to_le_bytes());
    Ok(out)
}

impl Completion {
    fn finish(mut self, result: Result<Vec<u8>, &'static str>) {
        {
            let mut exchanges = self
                .context
                .exchanges
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(exchange) = exchanges.get_mut(&self.ticket) {
                if exchange.retired && !unresolved(&result) {
                    exchanges.remove(&self.ticket);
                } else {
                    exchange.result = Some(result.clone());
                }
            }
        }
        if let Some(done) = self.done.take() {
            done(result);
        }
    }
}
impl Drop for Completion {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            {
                let mut exchanges = self
                    .context
                    .exchanges
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(exchange) = exchanges.get_mut(&self.ticket) {
                    if exchange.retired {
                        exchanges.remove(&self.ticket);
                    } else {
                        exchange.result = Some(Err(REFUSED));
                    }
                }
            }
            done(Err(REFUSED));
        }
    }
}

impl KernelServices {
    /// Root-only activation after ordinary admission and verified destination selection.
    /// No capability is advertised merely because a durable backend exists.
    pub fn register_observation_unit(
        &self,
        caller: &Caller,
        unit: UnitKey,
        money: Arc<PlaneMoney>,
        policy: ObservationPolicy,
    ) -> Result<(), &'static str> {
        if caller.kind() != KindCode::Plane
            || policy.instance != caller.namespace().as_ref()
            || !money.observations_supported()
            || money.serving(unit, |_| ()).is_none()
        {
            return Err(REFUSED);
        }
        self.units
            .with_observations(unit.get(), |slot| {
                let contexts = slot.get_or_insert_with(|| {
                    Box::new(UnitObservations {
                        registered: self.observations.registered.clone(),
                        by_caller: HashMap::default(),
                    })
                });
                if let Some(current) = contexts.by_caller.get(caller.incarnation()) {
                    return if current.policy == policy && Arc::ptr_eq(&current.money, &money) {
                        Ok(())
                    } else {
                        Err(REFUSED)
                    };
                }
                use std::sync::atomic::Ordering;
                contexts
                    .registered
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        (n < MAX_UNITS).then_some(n + 1)
                    })
                    .map_err(|_| REFUSED)?;
                contexts.by_caller.insert(
                    caller.incarnation().clone(),
                    Arc::new(Context {
                        money,
                        policy,
                        unit,
                        exchanges: Mutex::default(),
                    }),
                );
                Ok(())
            })
            .ok_or(REFUSED)?
    }

    fn observation_context(&self, caller: &Caller, unit: Option<u64>) -> Option<Arc<Context>> {
        if caller.kind() != KindCode::Plane {
            return None;
        }
        self.units.with_observations(unit?, |slot| {
            slot.as_ref()?.by_caller.get(caller.incarnation()).cloned()
        })?
    }

    /// Release a host ticket's cached observation answer once its invocation has ended.
    /// An outstanding accounting reconciliation stays with its existing owner until resolved.
    pub fn retire_observation_ticket(&self, caller: &Caller, unit: u64, ticket: Ticket) {
        let Some(context) = self.observation_context(caller, Some(unit)) else {
            return;
        };
        let mut exchanges = context.exchanges.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(exchange) = exchanges.get_mut(&ticket) {
            if exchange
                .result
                .as_ref()
                .is_some_and(|result| !unresolved(result))
            {
                exchanges.remove(&ticket);
            } else {
                exchange.retired = true;
            }
        }
    }

    pub(super) fn observation_input(
        &self,
        caller: &Caller,
        ticket: Ticket,
        unit: Option<u64>,
    ) -> Option<Vec<u8>> {
        if ticket.is_none() {
            return None;
        }
        self.workers.as_ref()?;
        let context = self.observation_context(caller, unit)?;
        let mut result = extensions::encode(&[(wire::CAPABILITY, b"1")]);
        if let Some(scope) = context.money.observation_scope(context.unit) {
            result.extend(extensions::encode(&[(wire::SCOPE, &scope)]));
        }
        if let Some(exchange) = context
            .exchanges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ticket)
        {
            if let Some(answer) = &exchange.result {
                match answer {
                    Ok(bytes) => result.extend_from_slice(bytes),
                    Err(_) => result.extend(extensions::encode(&[(
                        wire::RESULT,
                        br#"{"error":"refused"}"#,
                    )])),
                }
            }
        }
        Some(result)
    }

    fn begin_observation(
        &self,
        caller: &Caller,
        ticket: Ticket,
        unit: Option<u64>,
        intent: Vec<u8>,
        done: Done,
    ) -> Result<Option<Completion>, &'static str> {
        if ticket.is_none() {
            return Err(REFUSED);
        }
        let context = self.observation_context(caller, unit).ok_or(REFUSED)?;
        let mut exchanges = context.exchanges.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = exchanges.get(&ticket) {
            if previous.intent == intent && !previous.result.as_ref().is_some_and(unresolved) {
                let result = previous.result.clone();
                drop(exchanges);
                // A pending retry has the original callback; completed replay wakes immediately.
                if let Some(result) = result {
                    done(result);
                }
                return Ok(None);
            }
            if previous.result.is_none()
                || (previous.intent != intent && previous.result.as_ref().is_some_and(unresolved))
            {
                return Err(REFUSED);
            }
        } else if exchanges.len() >= MAX_TICKETS {
            return Err(REFUSED);
        }
        let retired = exchanges
            .get(&ticket)
            .is_some_and(|previous| previous.retired);
        exchanges.insert(
            ticket,
            Exchange {
                intent,
                retired,
                result: None,
            },
        );
        drop(exchanges);
        Ok(Some(Completion {
            context,
            ticket,
            done: Some(done),
        }))
    }

    pub(super) fn observation_submit(
        &self,
        caller: &Caller,
        ticket: Ticket,
        unit: Option<u64>,
        observation: Observation<'static>,
        done: Done,
    ) -> Result<(), &'static str> {
        let offload = self.workers.as_ref().ok_or(REFUSED)?;
        let intent = observation.extension().map_err(|_| REFUSED)?;
        let Some(completion) = self.begin_observation(caller, ticket, unit, intent, done)? else {
            return Ok(());
        };
        let context = completion.context.clone();
        let observed_at = (self.wall_ms)() / 1000;
        offload.run_async(Box::pin(async move {
            let answer = match context
                .money
                .submit_observation(context.unit, &observation, observed_at)
                .await
            {
                Ok(receipt) => json_result(&receipt),
                Err(error) => failed_result(&error),
            };
            completion.finish(answer);
        }));
        Ok(())
    }

    pub(super) fn observation_scope_request(
        &self,
        caller: &Caller,
        ticket: Ticket,
        unit: Option<u64>,
        request: ScopeRequest,
        done: Done,
    ) -> Result<(), &'static str> {
        let offload = self.workers.as_ref().ok_or(REFUSED)?;
        let intent = request.extension().map_err(|_| REFUSED)?;
        let Some(completion) = self.begin_observation(caller, ticket, unit, intent, done)? else {
            return Ok(());
        };
        let context = completion.context.clone();
        offload.run_async(Box::pin(async move {
            let result = async {
                let scope = match request.scope {
                    Some(scope) => {
                        match context.money.observation_scope(context.unit) {
                            Some(current) if current == scope => {}
                            Some(_) => {
                                return Err(
                                    crate::plane_driver::ObservationRuntimeError::AlreadyBound,
                                )
                            }
                            None => {
                                context
                                    .money
                                    .attach_observation_scope(context.unit, &context.policy, scope)
                                    .await?
                            }
                        }
                        scope
                    }
                    None => {
                        // Refuse missing policy classes before reserving any money. An
                        // already bound scope is checked against its original tariff below.
                        if context.money.observation_scope(context.unit).is_none()
                            && request
                                .required_classes
                                .iter()
                                .any(|class| !context.policy.classes.contains(class))
                        {
                            return Err(crate::plane_driver::ObservationRuntimeError::Unpriced);
                        }
                        context
                            .money
                            .issue_observation_scope(context.unit, &context.policy)
                            .await?
                    }
                };
                context
                    .money
                    .require_observation_classes(context.unit, &request.required_classes)
                    .await?;
                if request.close {
                    context.money.close_observation_scope(context.unit).await?;
                }
                Ok::<_, crate::plane_driver::ObservationRuntimeError>(scope)
            }
            .await;
            let answer = match result {
                Ok(scope) => json_result(&ScopeAnswer {
                    closed: request.close,
                    scope,
                }),
                Err(error) => failed_result(&error),
            };
            completion.finish(answer);
        }));
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/host_observations_tests.rs"]
mod tests;
