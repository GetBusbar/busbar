// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeMap;
use std::sync::Arc;
use std::{future::Future, pin::Pin};

use super::AdminAnswer;
use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};
use busbar_core_admin::governance::GovernanceError;
use busbar_kernel::governance::AdjustRefused;

/// One correction, as the verb's body states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Correction {
    /// The key whose counts are corrected.
    pub key: String,
    /// The lane (member) the counts were earned on.
    pub lane: String,
    /// The immutable key of the rate card entry the counts were priced with.
    pub entry: busbar_kernel::cost::EntryKey,
    /// THE RATE CARD EPOCH: the corrected unit's arrival instant in milliseconds. The correction
    /// lands in the window, rate card entry and metering day holding it.
    pub rate_card_epoch_ms: u64,
    /// The member group the unit was dispatched through.
    pub member_group: String,
    /// The declared scope kind the request named [`Self::member_group`] under: the field the reply
    /// names it back under. Read off an admitted plane's declaration, never spelled by core.
    pub set_kind: &'static str,
    /// The signed delta per class.
    pub delta: BTreeMap<String, busbar_contract::Count>,
    /// Public durable action identity, also retained by conditional correction recovery.
    pub action_id: Option<String>,
}

/// Why the ledger would not take a correction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The history holds no entry with that key.
    UnknownEntry,
    /// The ledger refused it; nothing was applied.
    Ledger(AdjustRefused),
}

/// The admin wire field carrying [`Correction::rate_card_epoch_ms`] in the request and the reply: a
/// frozen admin API field name (see the committed OpenAPI document), stated once.
const RATE_CARD_EPOCH_FIELD: &str = "rate_card_epoch_ms";

pub(crate) type AdjustmentFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Result<(), Refused>, String>> + Send + 'a>>;

pub(crate) type UsageAdjuster =
    Arc<dyn for<'a> Fn(&'a Correction) -> AdjustmentFuture<'a> + Send + Sync>;

#[must_use]
pub(crate) fn no_ledger() -> UsageAdjuster {
    Arc::new(|_| Box::pin(async { Err("no ledger is bound on this node".to_string()) }))
}

#[must_use]
pub(crate) fn live_adjuster(app: Arc<busbar_kernel::state::AppHandle>) -> UsageAdjuster {
    Arc::new(move |c: &Correction| {
        let app = app.clone();
        Box::pin(async move {
            let snapshot = app.load();
            let Some(gov) = snapshot.governance.clone() else {
                return Err("this node has no governance store".to_string());
            };
            let history = busbar_kernel::rate_apply::dated_history();
            let era = match history.as_deref() {
                Some(history) => match history.entry(&c.entry) {
                    Some(entry) => entry.effective_from(),
                    None => return Ok(Err(Refused::UnknownEntry)),
                },

                None => return Ok(Err(Refused::UnknownEntry)),
            };
            let adjustment = busbar_kernel::governance::Adjustment {
                key_id: &c.key,
                set: &c.member_group,
                lane: &c.lane,
                entry_era: era,
                entry_id: Some(c.entry.id()),
                rate_card_epoch_ms: c.rate_card_epoch_ms,
                delta: &c.delta,
                now: busbar_kernel::store::now(),
            };
            gov.adjust_usage_exact_action_async(&snapshot.cost, &adjustment, c.action_id.as_deref())
                .await
                .map(|applied| applied.map_err(Refused::Ledger))
                .map_err(|e| e.to_string())
        })
    })
}

pub(crate) async fn adjust_effect(
    body: &[u8],
    scope: busbar_contract::authz::Scope,
    member_group_known: &(dyn Fn(&str) -> bool + Sync),
    adjuster: &UsageAdjuster,
) -> Result<AdminAnswer, GovernanceError> {
    adjust_effect_by(body, scope, member_group_known, adjuster, &set_kinds()).await
}

/// [`adjust_effect`] over `kinds`, the scope kinds a correction may name its member set under.
async fn adjust_effect_by(
    body: &[u8],
    scope: busbar_contract::authz::Scope,
    member_group_known: &(dyn Fn(&str) -> bool + Sync),
    adjuster: &UsageAdjuster,
    kinds: &[&'static str],
) -> Result<AdminAnswer, GovernanceError> {
    if scope != busbar_contract::authz::Scope::Full {
        return Err(GovernanceError::Validation);
    }
    let doc: json::Value = json::parse_value(body).map_err(|_| GovernanceError::Validation)?;
    let named = match doc.as_object() {
        Some(obj) => named_set(obj, kinds),
        None => Err(set_required(kinds)),
    };
    let (kind, member_group) = match named {
        Ok(named) => named,
        Err(message) => {
            return Ok(super::error_answer_with_message(
                400,
                "invalid_request",
                &message,
            ));
        }
    };
    if !member_group_known(member_group) {
        return Ok(super::error_answer_with_message(
            400,
            "invalid_request",
            &format!("`{kind}` names `{member_group}`, which is not a configured {kind}"),
        ));
    }
    let correction = parse_correction_by(body, member_group_known, false, kinds)?;
    apply_correction(correction, adjuster).await
}

/// The scope kinds a correction may name its member set under: every kind an admitted plane
/// declares, once each, in plane order then each plane's declared order.
fn set_kinds() -> Vec<&'static str> {
    let mut kinds: Vec<&'static str> = Vec::new();
    for kind in busbar_kernel::plane_driver::registry::declared_scope_kinds() {
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    kinds
}

/// The member set a correction names and the declared scope kind it names it under: exactly one
/// declared kind is the body's scope key (the rule a group limit's scope key follows), its value a
/// non-blank name. `Err` is the refusal, naming the declared kinds the registry holds.
fn named_set<'b>(
    obj: &'b json::Map,
    kinds: &[&'static str],
) -> Result<(&'static str, &'b str), String> {
    let named: Vec<&'static str> = kinds
        .iter()
        .copied()
        .filter(|kind| obj.get(kind).is_some())
        .collect();
    match named.as_slice() {
        [] => Err(set_required(kinds)),
        [kind] => obj
            .get(kind)
            .and_then(json::Value::as_str)
            .filter(|set| !set.trim().is_empty())
            .map(|set| (*kind, set))
            .ok_or_else(|| set_required(kinds)),
        several => Err(format!(
            "{} each name a member set: name the one the corrected unit was dispatched through \
             under exactly one of the declared scope kinds {}",
            quoted(several),
            quoted(kinds)
        )),
    }
}

/// `kinds`, each in backticks, comma-separated.
fn quoted(kinds: &[&str]) -> String {
    kinds
        .iter()
        .map(|kind| format!("`{kind}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The refusal of a correction that names no member set under a declared scope kind. With one
/// declared kind it reads as that kind's own requirement.
fn set_required(kinds: &[&str]) -> String {
    match kinds {
        [] => "no admitted plane declares a scope kind to name the member set the corrected unit \
               was dispatched through"
            .to_owned(),
        [kind] => format!(
            "`{kind}` is required: name the {kind} the corrected unit was dispatched through"
        ),
        several => format!(
            "a scope kind is required: name the member set the corrected unit was dispatched \
             through under exactly one of the declared scope kinds {}",
            quoted(several)
        ),
    }
}

fn parse_correction(
    body: &[u8],
    member_group_known: &(dyn Fn(&str) -> bool + Sync),
    exact: bool,
) -> Result<Correction, GovernanceError> {
    parse_correction_by(body, member_group_known, exact, &set_kinds())
}

/// [`parse_correction`] over `kinds`, the scope kinds a correction may name its member set under.
fn parse_correction_by(
    body: &[u8],
    member_group_known: &(dyn Fn(&str) -> bool + Sync),
    exact: bool,
    kinds: &[&'static str],
) -> Result<Correction, GovernanceError> {
    let doc: json::Value = json::parse_value(body).map_err(|_| GovernanceError::Validation)?;
    let obj = doc.as_object().ok_or(GovernanceError::Validation)?;
    let text = |key: &str| {
        obj.get(&key)
            .and_then(json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(GovernanceError::Validation)
    };
    let key = text("key")?;
    let lane = text("lane")?;
    let reason = text("reason")?;
    if reason.len() > 4096 {
        return Err(GovernanceError::Validation);
    }
    let entry = busbar_kernel::cost::EntryKey::parse_hex(text("entry")?)
        .ok_or(GovernanceError::Validation)?;
    let rate_card_epoch_ms = obj
        .get(&RATE_CARD_EPOCH_FIELD)
        .and_then(json::Value::as_u64)
        .ok_or(GovernanceError::Validation)?;
    let (set_kind, member_group) =
        named_set(obj, kinds).map_err(|_| GovernanceError::Validation)?;
    if !member_group_known(member_group) {
        return Err(GovernanceError::Validation);
    }
    let mut delta = BTreeMap::new();
    for (class, n) in obj
        .get(&"delta")
        .and_then(json::Value::as_object)
        .filter(|m| !m.is_empty())
        .ok_or(GovernanceError::Validation)?
    {
        let n = if exact {
            let decimal = match (n.as_str(), n.is_number()) {
                (Some(value), _) => value.to_string(),
                (None, true) => json::number_text(n).ok_or(GovernanceError::Validation)?,
                _ => return Err(GovernanceError::Validation),
            };
            busbar_contract::Count::parse(&decimal).map_err(|_| GovernanceError::Validation)?
        } else {
            busbar_contract::Count::from_integer(i128::from(
                n.as_i64().ok_or(GovernanceError::Validation)?,
            ))
            .map_err(|_| GovernanceError::Validation)?
        };
        delta.insert(class.to_string(), n);
    }
    Ok(Correction {
        key: key.to_string(),
        lane: lane.to_string(),
        entry,
        rate_card_epoch_ms,
        member_group: member_group.to_string(),
        set_kind,
        delta,
        action_id: None,
    })
}

async fn apply_correction(
    correction: Correction,
    adjuster: &UsageAdjuster,
) -> Result<AdminAnswer, GovernanceError> {
    let entry = correction.entry;
    let set_kind: &'static str = correction.set_kind;
    match adjuster(&correction).await {
        Err(why) => {
            tracing::error!(why = %why, "an adjustment could not reach the ledger");
            Err(GovernanceError::Store)
        }
        Ok(Err(Refused::Ledger(AdjustRefused::Preparation { reason }))) => {
            tracing::error!(why = %reason, "an adjustment failed before any ledger effect");
            Ok(super::error_answer_with_message(
                503,
                "unavailable",
                "The engine could not prepare this correction; no adjustment was applied",
            ))
        }
        Ok(Err(Refused::Ledger(AdjustRefused::UnknownKey))) => Err(GovernanceError::NotFound),
        Ok(Err(Refused::UnknownEntry)) => Ok(refused(&format!(
            "`entry` names {entry}, which is not a known rate-card history key"
        ))),
        Ok(Err(Refused::Ledger(why))) => Ok(refused(&why.to_string())),
        Ok(Ok(())) => json::to_vec(&json::json!({
            "applied": true,
            "retry": "nonretryable_without_idempotency_key",
            "key": correction.key,
            "lane": correction.lane,
            "entry": correction.entry.hex(),
            (RATE_CARD_EPOCH_FIELD): correction.rate_card_epoch_ms,
            (set_kind): correction.member_group,
            "delta": correction.delta,
        }))
        .map(super::json_answer)
        .map_err(|_| GovernanceError::Store),
    }
}

#[path = "adjust_action.rs"]
mod action;
pub(crate) use action::adjust_request;

fn refused(message: &str) -> AdminAnswer {
    AdminAnswer {
        status: 400,
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        body: busbar_core_admin::admin_codec::refusal::envelope_of("invalid_request", message)
            .into_bytes(),
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;
    use std::sync::Mutex;

    /// A fixture plane's declared scope kind: the tests name no plane's word and read no process
    /// plane list.
    const KIND: &str = "convoy";

    #[tokio::test]
    async fn an_adjustment_keeps_the_exact_entry_key_in_the_request_and_response() {
        let entry = busbar_kernel::cost::EntryKey::new(300, [7; 8], 1);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let received = seen.clone();
        let adjuster: UsageAdjuster = Arc::new(move |correction| {
            let received = received.clone();
            Box::pin(async move {
                received.lock().unwrap().push(correction.entry);
                Ok(Ok(()))
            })
        });
        let body = json::to_vec(&json::json!({
            "key": "key", "lane": "lane", "entry": entry.hex(), "rate_card_epoch_ms": 350,
            (KIND): "lead", "delta": {"input": 1}, "reason": "correct a count"
        }))
        .unwrap();
        let answer = adjust_effect_by(
            &body,
            busbar_contract::authz::Scope::Full,
            &|set| set == "lead",
            &adjuster,
            &[KIND],
        )
        .await
        .unwrap();
        assert_eq!(answer.status, 200);
        assert_eq!(*seen.lock().unwrap(), vec![entry]);
        let reply: json::Value = json::parse_value(&answer.body).unwrap();
        assert_eq!(reply["entry"], entry.hex());
        assert_eq!(reply[KIND], "lead");
    }

    #[tokio::test]
    async fn an_adjustment_refuses_ordinal_and_malformed_tokens_before_the_ledger() {
        let adjuster: UsageAdjuster = Arc::new(|_| panic!("invalid entry reached the ledger"));
        for entry in [
            json::json!(1),
            json::json!("1"),
            json::json!("not-a-key"),
            json::json!("g".repeat(40)),
        ] {
            let body = json::to_vec(&json::json!({
                "key": "key", "lane": "lane", "entry": entry, "rate_card_epoch_ms": 350,
                (KIND): "lead", "delta": {"input": 1}, "reason": "correct a count"
            }))
            .unwrap();
            assert!(matches!(
                adjust_effect_by(
                    &body,
                    busbar_contract::authz::Scope::Full,
                    &|_| true,
                    &adjuster,
                    &[KIND],
                )
                .await,
                Err(GovernanceError::Validation)
            ));
        }
    }

    /// R2: the scope key is exactly one declared scope kind. With one declared kind a missing key
    /// reads as that kind's own requirement; with several the body must name one, and the refusal
    /// names the declared kinds.
    #[tokio::test]
    async fn the_scope_key_is_exactly_one_declared_scope_kind() {
        const OTHER: &str = "dock";
        let adjuster: UsageAdjuster = Arc::new(|_| Box::pin(async { Ok(Ok(())) }));
        let entry = busbar_kernel::cost::EntryKey::new(300, [7; 8], 1).hex();
        let ask = async |body: json::Value, kinds: &[&'static str]| {
            let answer = adjust_effect_by(
                &json::to_vec(&body).unwrap(),
                busbar_contract::authz::Scope::Full,
                &|set| set == "lead",
                &adjuster,
                kinds,
            )
            .await
            .unwrap();
            let reply: json::Value = json::parse_value(&answer.body).unwrap();
            (answer.status, reply)
        };
        let message = |reply: &json::Value| reply["error"]["message"].as_str().unwrap().to_owned();

        let named = json::json!({
            "key": "key", "lane": "lane", "entry": entry, "rate_card_epoch_ms": 350,
            (KIND): "lead", "delta": {"input": 1}, "reason": "correct a count"
        });
        let (status, reply) = ask(named, &[KIND, OTHER]).await;
        assert_eq!(status, 200, "one declared kind named: {reply}");
        assert_eq!(reply[KIND], "lead");

        let unnamed = json::json!({
            "key": "key", "lane": "lane", "entry": entry, "rate_card_epoch_ms": 350,
            "delta": {"input": 1}, "reason": "correct a count"
        });
        let (status, reply) = ask(unnamed.clone(), &[KIND]).await;
        assert_eq!(status, 400);
        assert_eq!(
            message(&reply),
            "`convoy` is required: name the convoy the corrected unit was dispatched through"
        );
        let (status, reply) = ask(unnamed, &[KIND, OTHER]).await;
        assert_eq!(status, 400);
        assert_eq!(
            message(&reply),
            "a scope kind is required: name the member set the corrected unit was dispatched \
             through under exactly one of the declared scope kinds `convoy`, `dock`"
        );

        let both = json::json!({
            "key": "key", "lane": "lane", "entry": entry, "rate_card_epoch_ms": 350,
            (KIND): "lead", (OTHER): "lead", "delta": {"input": 1}, "reason": "correct a count"
        });
        let (status, reply) = ask(both, &[KIND, OTHER]).await;
        assert_eq!(status, 400);
        assert_eq!(
            message(&reply),
            "`convoy`, `dock` each name a member set: name the one the corrected unit was \
             dispatched through under exactly one of the declared scope kinds `convoy`, `dock`"
        );

        let unknown = json::json!({
            "key": "key", "lane": "lane", "entry": entry, "rate_card_epoch_ms": 350,
            (KIND): "nowhere", "delta": {"input": 1}, "reason": "correct a count"
        });
        let (status, reply) = ask(unknown, &[KIND, OTHER]).await;
        assert_eq!(status, 400);
        assert_eq!(
            message(&reply),
            "`convoy` names `nowhere`, which is not a configured convoy"
        );
    }
}
