// SPDX-License-Identifier: Apache-2.0
//! Host-owned price publication and recovery. Native persistence plans remain
//! inside their original owner across cancellation; configuration commit is the
//! separate, synchronous publication boundary after Applied activation.
use super::{
    Activation, EntryAuthor, Outcome, Phase, PricePlan, RateCardFields, Snapshot, StoredEntry,
    StoredIntent, VoidRecord,
};
use crate::persistence::facade::CoreStore;
use busbar_kernel_ledger::cost::{EntryKey, History, RateCard};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex, Weak,
    },
    time::{Duration, Instant},
};

pub(crate) const RESCAN_INTERVAL: Duration = Duration::from_secs(5);
/// The generation probe failing is reported once per process; every such
/// rescan still runs the full scan and never assumes "unchanged".
static GUARD_FALLBACK_REPORTED: AtomicBool = AtomicBool::new(false);
pub(crate) const RATE_CARD_ALARMS_TOTAL: &str = "busbar_rate_card_history_alarms_total";
const SKEW_MS: u64 = 5 * 60 * 1000;
fn now_ms() -> u64 {
    crate::store::now_ms()
}
fn error(error: super::Error) -> String {
    format!("price persistence: {error:?}")
}

#[derive(Debug)]
pub enum ObservationError {
    Store(super::Error),
    Conflict(String),
}

#[derive(Debug)]
pub enum AmendError {
    StaleBase,
    Store(String),
}

impl From<AmendError> for String {
    fn from(error: AmendError) -> Self {
        match error {
            AmendError::StaleBase => {
                "the price amendment no longer extends the sole rate card for its window".into()
            }
            AmendError::Store(message) => message,
        }
    }
}

#[derive(Default)]
struct State {
    snapshot: Snapshot,
    pending: BTreeMap<EntryKey, Arc<Pending>>,
    voiding: BTreeMap<EntryKey, Arc<PendingVoid>>,
    own: Option<EntryKey>,
    preparing: bool,
    alarms: BTreeSet<String>,
}
struct Pending {
    entry: StoredEntry,
    own: bool,
    flow: tokio::sync::Mutex<Flow>,
}
struct Flow {
    phase: Option<Phase>,
    activation: Option<Activation>,
    plan: Option<PricePlan>,
    operation: Option<Operation>,
    boot_progress: BootNativeProgress,
    stale_amendment: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum BootNativeProgress {
    NoPending,
    PendingOriginal,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Prepare,
    AuthorizeActivation,
    Activate,
    AuthorizeRetirement,
    Retire,
}
impl Operation {
    /// The transition's name, for the price history's diagnostics.
    fn word(self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::AuthorizeActivation => "authorize_activation",
            Self::Activate => "activate",
            Self::AuthorizeRetirement => "authorize_retirement",
            Self::Retire => "retire",
        }
    }
}
struct PendingVoid {
    record: VoidRecord,
    plan: tokio::sync::Mutex<Option<PricePlan>>,
}

pub struct PriceTableStore {
    store: Arc<CoreStore>,
    node: u64,
    incarnation: [u8; 8],
    counter: AtomicU32,
    state: Mutex<State>,
    rates: fn(&RateCardFields) -> RateCard,
    published: arc_swap::ArcSwapOption<History>,
    node_published: arc_swap::ArcSwapOption<History>,
    loaded: AtomicBool,
    background: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}
impl std::fmt::Debug for PriceTableStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PriceTableStore")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}
impl Drop for PriceTableStore {
    fn drop(&mut self) {
        if let Some(task) = self.background.get_mut().take() {
            task.abort();
        }
    }
}
impl Pending {
    fn new(entry: StoredEntry, own: bool) -> Self {
        Self {
            entry,
            own,
            flow: tokio::sync::Mutex::new(Flow {
                phase: None,
                activation: None,
                plan: None,
                operation: None,
                boot_progress: BootNativeProgress::NoPending,
                stale_amendment: false,
            }),
        }
    }
    fn recovered(intent: StoredIntent) -> Self {
        Self {
            entry: intent.entry,
            own: intent.own,
            flow: tokio::sync::Mutex::new(Flow {
                phase: Some(intent.phase),
                activation: intent.activation,
                plan: None,
                operation: None,
                boot_progress: BootNativeProgress::NoPending,
                stale_amendment: false,
            }),
        }
    }
}

pub struct PreparedRateCard {
    book: Arc<PriceTableStore>,
    key: Option<EntryKey>,
    owns_lease: bool,
}
impl Drop for PreparedRateCard {
    fn drop(&mut self) {
        if self.owns_lease {
            self.book.lock().preparing = false;
        }
    }
}
pub struct ConfirmedRateCard {
    prepared: PreparedRateCard,
    active: Vec<(StoredEntry, Option<Activation>)>,
}
impl PreparedRateCard {
    pub async fn confirm_activation(self) -> Result<ConfirmedRateCard, String> {
        let key = self.key.ok_or("prepared price entry has no identity")?;
        let pending = self.book.lock().pending.get(&key).cloned();
        if let Some(pending) = pending {
            let mut flow = pending.flow.lock().await;
            self.book.resolve_current(&pending, &mut flow).await?;
            if matches!(flow.phase, Some(Phase::Retiring | Phase::Retired)) {
                return Err(format!(
                    "retirement of rate-card entry {key} requires explicit recovery"
                ));
            }
            if pending.own && flow.phase != Some(Phase::Active) {
                self.book
                    .drive(&pending, &mut flow, Operation::Prepare)
                    .await?;
                if flow.activation.is_none() {
                    flow.activation = Some(Activation {
                        effective_from: if super::is_opening(&pending.entry) {
                            0
                        } else {
                            now_ms()
                        },
                    });
                }
                if flow.phase == Some(Phase::Prepared) {
                    self.book
                        .drive(&pending, &mut flow, Operation::AuthorizeActivation)
                        .await?;
                }
                self.book
                    .drive(&pending, &mut flow, Operation::Activate)
                    .await?;
            }
        }
        // Publication is synchronous. Capture every confirmed own entry through this
        // key here, where waiting for a maintenance holder of its flow is possible.
        let candidates: Vec<_> = self
            .book
            .lock()
            .pending
            .range(..=key)
            .filter(|(_, p)| p.own && p.entry.writer == self.book.node)
            .map(|(_, p)| p.clone())
            .collect();
        let mut active = Vec::new();
        for pending in candidates {
            let flow = pending.flow.lock().await;
            if flow.phase == Some(Phase::Active) {
                active.push((pending.entry.clone(), flow.activation));
            }
        }
        if !active.iter().any(|(entry, _)| entry.key == key)
            && !self.book.lock().snapshot.entries.contains_key(&key)
        {
            return Err(format!("price activation for {key} is not confirmed"));
        }
        Ok(ConfirmedRateCard {
            prepared: self,
            active,
        })
    }
}
impl ConfirmedRateCard {
    pub fn commit(mut self) -> EntryKey {
        let key = self.prepared.key.take().expect("confirmed price identity");
        let mut state = self.prepared.book.lock();
        for (entry, activation) in self.active {
            let held = entry.key;
            if let Some(activation) = activation {
                state.snapshot.activations.insert(held, activation);
            }
            state.snapshot.entries.insert(held, entry);
            state.snapshot.generation = None;
            state.pending.remove(&held);
        }
        assert!(
            state.snapshot.entries.contains_key(&key),
            "Applied price activation precedes publication"
        );
        state.own = Some(key);
        self.prepared.book.publish(&state);
        key
    }
}
impl PriceTableStore {
    pub fn new(
        store: Arc<CoreStore>,
        node: u64,
        rates: fn(&RateCardFields) -> RateCard,
    ) -> Result<Arc<Self>, String> {
        let authority = store
            .authority()
            .map_err(|error| format!("price writer authority: {error:?}"))?;
        let mut identity = authority.writer.to_vec();
        identity.extend_from_slice(&authority.execution_epoch.to_be_bytes());
        identity.extend_from_slice(&node.to_be_bytes());
        let digest = busbar_contract::crypto::sha256(&identity);
        Ok(Arc::new(Self {
            store,
            node,
            incarnation: digest[..8].try_into().expect("digest width"),
            counter: AtomicU32::new(0),
            state: Mutex::default(),
            rates,
            published: arc_swap::ArcSwapOption::empty(),
            node_published: arc_swap::ArcSwapOption::empty(),
            loaded: AtomicBool::new(false),
            background: tokio::sync::Mutex::default(),
        }))
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
    pub fn is_loaded(&self) -> bool {
        self.loaded.load(Ordering::Acquire)
    }
    pub fn node(&self) -> u64 {
        self.node
    }
    pub fn is_bound_to(&self, store: &Arc<CoreStore>) -> bool {
        Arc::ptr_eq(&self.store, store)
    }
    /// Native transitions must settle before readiness. A confirmed generation
    /// may still await its caller's synchronous configuration publication.
    pub fn has_unconfirmed_operations(&self) -> bool {
        let state = self.lock();
        !state.voiding.is_empty()
            || state.pending.values().any(|pending| {
                let Ok(flow) = pending.flow.try_lock() else {
                    return true;
                };
                flow.plan.is_some()
                    || flow.operation.is_some()
                    || !matches!(flow.phase, Some(Phase::Active | Phase::Retired))
            })
    }
    pub fn history(&self) -> Option<Arc<History>> {
        self.published.load_full()
    }
    pub fn node_history(&self) -> Option<Arc<History>> {
        self.node_published.load_full()
    }
    pub fn entries(&self) -> Vec<StoredEntry> {
        self.lock().snapshot.entries.values().cloned().collect()
    }
    /// The history as the store holds it now, read from the store: never this node's copy, which
    /// a rescan refreshes only every [`RESCAN_INTERVAL`]. Takes no lock of this holder, so it
    /// contends with no publication, rescan or pricing read; the snapshot it returns is the
    /// caller's to drop.
    pub async fn stored(&self) -> Result<Snapshot, String> {
        self.store.prices().snapshot().await.map_err(error)
    }
    pub fn entry(&self, key: &EntryKey) -> Option<StoredEntry> {
        self.lock().snapshot.entries.get(key).cloned()
    }
    pub fn alarms(&self) -> Vec<String> {
        self.lock().alarms.iter().cloned().collect()
    }
    pub fn pending(&self) -> Option<EntryKey> {
        let state = self.lock();
        state
            .pending
            .iter()
            .find(|(_, p)| p.entry.writer == self.node)
            .map(|(key, _)| *key)
            .or_else(|| state.voiding.keys().next().copied())
    }
    pub fn own(&self) -> Option<(EntryKey, RateCardFields)> {
        let state = self.lock();
        let key = state.own?;
        state
            .snapshot
            .entries
            .get(&key)
            .map(|entry| (key, entry.rate_card.clone()))
    }
    pub fn rate_card_at(&self, at: u64) -> Option<(EntryKey, RateCardFields)> {
        let state = self.lock();
        let history = state.snapshot.history(self.rates);
        let key = history.current().entry_at(at)?.key();
        state
            .snapshot
            .entries
            .get(&key)
            .map(|entry| (key, entry.rate_card.clone()))
    }
    pub fn in_force(&self) -> Option<RateCardFields> {
        self.is_loaded()
            .then(|| self.rate_card_at(now_ms()).map(|(_, rate_card)| rate_card))
            .flatten()
    }
    fn publish(&self, state: &State) {
        self.published
            .store(Some(Arc::new(state.snapshot.history(self.rates))));
        self.node_published.store(Some(Arc::new(
            state
                .snapshot
                .node_history(self.node, state.own, self.rates),
        )));
    }
    fn next_key(&self, state: &State) -> EntryKey {
        let head = state
            .snapshot
            .intents
            .keys()
            .chain(state.snapshot.entries.keys())
            .chain(state.pending.keys())
            .map(EntryKey::t_ms)
            .max();
        let now = now_ms();
        let at = head.map_or(now, |at| now.max(at.saturating_add(1)));
        EntryKey::new(
            at,
            self.incarnation,
            self.counter.fetch_add(1, Ordering::Relaxed),
        )
    }
    fn alarm(&self, state: &mut State, message: String) {
        if !state.alarms.contains(&message) {
            tracing::error!(alarm = "rate_card_history", "{message}");
            metrics::counter!(RATE_CARD_ALARMS_TOTAL).increment(1);
            state.alarms.insert(message);
        }
    }
    fn check_alarms(&self, state: &mut State) {
        let now = now_ms();
        let voided: BTreeSet<_> = state
            .snapshot
            .voids
            .iter()
            .map(|v| v.voided.clone())
            .collect();
        let mut messages = Vec::new();
        for entry in state.snapshot.entries.values() {
            let from = state
                .snapshot
                .activations
                .get(&entry.key)
                .map_or(entry.effective_from, |activation| activation.effective_from);
            if from > now.saturating_add(SKEW_MS) && !voided.contains(&entry.key.hex()) {
                messages.push(format!(
                    "rate-card entry {} from node {} starts {} ms ahead of this node's clock",
                    entry.key,
                    entry.writer,
                    from - now
                ));
            }
            if entry.base.is_some_and(|base| voided.contains(&base.hex())) {
                messages.push(format!("rate-card entry {} extends a voided entry; correct the configuration and reload",entry.key));
            }
        }
        if let Some(own) = state.own.and_then(|key| state.snapshot.entries.get(&key)) {
            let history = state.snapshot.history(self.rates);
            if let Some(fleet) = history
                .current()
                .entry_at(now)
                .and_then(|entry| state.snapshot.entries.get(&entry.key()))
            {
                if own.key != fleet.key && own.rate_card != fleet.rate_card {
                    messages.push(format!(
                        "node {} prices with rate-card entry {}; fleet entry {} differs in [{}]",
                        self.node,
                        own.key,
                        fleet.key,
                        own.rate_card.differing_fields(&fleet.rate_card).join(", ")
                    ));
                }
            }
        }
        let changes: Vec<_> = state
            .snapshot
            .entries
            .values()
            .filter(|entry| {
                matches!(entry.author, EntryAuthor::Change) && !voided.contains(&entry.key.hex())
            })
            .collect();
        for (index, lower) in changes.iter().enumerate() {
            for higher in &changes[index + 1..] {
                if lower.base.is_some() && lower.base == higher.base {
                    messages.push(format!("nodes run different rate cards: entries {} (node {}, {}) and {} (node {}, {}) both extend {}; each node prices its own counts with its own rate card, and a time-based read takes the later ({}), whose rate card differs in [{}]. Make the nodes' configuration agree", lower.key, lower.writer, lower.actor, higher.key, higher.writer, higher.actor, lower.base.map(|base| base.hex()).unwrap_or_default(), higher.key, lower.rate_card.differing_fields(&higher.rate_card).join(", ")));
                }
            }
        }
        for message in messages {
            self.alarm(state, message);
        }
    }

    /// Complete at most one retained native operation. Never replace an unknown
    /// plan, consult a read as a substitute for its receipt, or hold a host mutex
    /// while awaiting backend work.
    async fn drive(
        &self,
        pending: &Pending,
        flow: &mut Flow,
        operation: Operation,
    ) -> Result<(), AmendError> {
        if flow.stale_amendment {
            return Err(AmendError::StaleBase);
        }
        flow.boot_progress = BootNativeProgress::NoPending;
        let complete = match operation {
            Operation::Prepare => flow.phase.is_some(),
            Operation::AuthorizeActivation => {
                matches!(flow.phase, Some(Phase::Activating | Phase::Active))
            }
            Operation::Activate => flow.phase == Some(Phase::Active),
            Operation::AuthorizeRetirement => {
                matches!(flow.phase, Some(Phase::Retiring | Phase::Retired))
            }
            Operation::Retire => flow.phase == Some(Phase::Retired),
        };
        if complete {
            return Ok(());
        }
        if flow.operation.is_some_and(|held| held != operation) {
            return Err(AmendError::Store(
                "the original price transition must resolve before another transition".into(),
            ));
        }
        if flow.plan.is_none() {
            let prices = self.store.prices();
            let plan = match operation {
                Operation::Prepare => prices.prepare(pending.entry.clone(), pending.own).await,
                Operation::AuthorizeActivation => {
                    prices
                        .authorize_activation(
                            pending.entry.key,
                            flow.activation.ok_or_else(|| {
                                AmendError::Store("missing retained activation".into())
                            })?,
                        )
                        .await
                }
                Operation::Activate => prices.activate(pending.entry.key).await,
                Operation::AuthorizeRetirement => {
                    prices.authorize_retirement(pending.entry.key).await
                }
                Operation::Retire => prices.retire(pending.entry.key).await,
            };
            let plan = match plan {
                Ok(plan) => plan,
                Err(super::Error::StaleAmendment) => {
                    // Only planning can refuse a stale amendment. An already
                    // submitted plan must settle on its original receipt first.
                    flow.stale_amendment = true;
                    self.lock().pending.remove(&pending.entry.key);
                    return Err(AmendError::StaleBase);
                }
                Err(cause) => return Err(AmendError::Store(error(cause))),
            };
            flow.plan = Some(plan);
            flow.operation = Some(operation);
        }
        let outcome = match self
            .store
            .prices()
            .submit(flow.plan.as_mut().expect("retained price plan"))
            .await
        {
            Ok(outcome) => outcome,
            Err(cause) => {
                tracing::info!(
                    entry = %pending.entry.key,
                    operation = operation.word(),
                    error = ?cause,
                    "a price transition submission failed"
                );
                use crate::persistence::facade::AccessError;
                use busbar_contract::persistence::Failure;
                if matches!(
                    cause,
                    super::Error::Backend(Failure::Unavailable | Failure::Overloaded)
                        | super::Error::Access(AccessError::Overloaded)
                        | super::Error::Access(AccessError::Backend(
                            Failure::Unavailable | Failure::Overloaded
                        ))
                ) {
                    flow.boot_progress = BootNativeProgress::PendingOriginal;
                }
                return Err(AmendError::Store(error(cause)));
            }
        };
        if outcome != Outcome::Applied {
            tracing::info!(
                entry = %pending.entry.key,
                operation = operation.word(),
                ?outcome,
                "a price transition was not applied"
            );
        }
        if matches!(
            outcome,
            Outcome::Pending(_)
                | Outcome::Busy(_)
                | Outcome::NoEffect(
                    busbar_contract::persistence::Failure::Overloaded
                        | busbar_contract::persistence::Failure::Unavailable
                )
        ) {
            flow.boot_progress = BootNativeProgress::PendingOriginal;
        }
        match outcome {
            Outcome::Applied => {
                let phase = match operation {
                    Operation::Prepare if !pending.own => Phase::Active,
                    Operation::Prepare => Phase::Prepared,
                    Operation::AuthorizeActivation => Phase::Activating,
                    Operation::Activate => Phase::Active,
                    Operation::AuthorizeRetirement => Phase::Retiring,
                    Operation::Retire => Phase::Retired,
                };
                flow.phase = Some(phase);
                flow.plan = None;
                flow.operation = None;
                Ok(())
            }
            Outcome::Conflict => {
                flow.plan = None;
                flow.operation = None;
                Err(AmendError::Store(format!(
                    "price guard conflict for {}; immutable entry retained for another guarded attempt",
                    pending.entry.key
                )))
            }
            outcome => Err(AmendError::Store(format!(
                "price transition for {} remains unresolved or refused: {outcome:?}; original native plan retained",
                pending.entry.key
            ))),
        }
    }

    async fn resolve_current(&self, pending: &Pending, flow: &mut Flow) -> Result<(), String> {
        if let Some(operation) = flow.operation {
            self.drive(pending, flow, operation).await?;
        }
        Ok(())
    }
    pub async fn rescan(&self, deadline: Option<Instant>) -> Result<bool, String> {
        let observation = if let Some(deadline) = deadline {
            const TIMED_OUT: &str = "price history rescan timed out";
            let deadline = tokio::time::Instant::from_std(deadline);
            if deadline <= tokio::time::Instant::now() {
                return Err(TIMED_OUT.to_owned());
            }
            // Observation only reads Store data across awaits. Publication of a complete
            // snapshot is synchronous, so timeout cannot leave a partially published view.
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => return Err(TIMED_OUT.to_owned()),
                observed = self.observe() => observed,
            }
        } else {
            self.observe().await
        };
        observation.map_err(|failure| match failure {
            ObservationError::Store(cause) => error(cause),
            ObservationError::Conflict(message) => message,
        })
    }
    pub async fn observe(&self) -> Result<bool, ObservationError> {
        let held = {
            let state = self.lock();
            if state.pending.is_empty() && state.voiding.is_empty() {
                state.snapshot.generation
            } else {
                None
            }
        };
        if let Some(generation) = held {
            match self.store.prices().unchanged_since(generation).await {
                Ok(true) => {
                    let mut state = self.lock();
                    if state.snapshot.generation == Some(generation)
                        && state.pending.is_empty()
                        && state.voiding.is_empty()
                    {
                        self.check_alarms(&mut state);
                        return Ok(false);
                    }
                }
                Ok(false) => {}
                Err(failure) => {
                    if !GUARD_FALLBACK_REPORTED.swap(true, Ordering::Relaxed) {
                        tracing::warn!(
                            audit = "price_rescan_guard_fallback",
                            "price rescan generation probe failed ({failure:?}); falling back to a full scan"
                        );
                    }
                }
            }
        }
        let mut snapshot = self
            .store
            .prices()
            .snapshot()
            .await
            .map_err(ObservationError::Store)?;
        let mut state = self.lock();
        for (key, intent) in &snapshot.intents {
            if state
                .snapshot
                .intents
                .get(key)
                .is_some_and(|held| held.entry != intent.entry)
                || state
                    .pending
                    .get(key)
                    .is_some_and(|held| held.entry != intent.entry)
            {
                return Err(ObservationError::Conflict(format!(
                    "conflicting immutable rate-card entry {key}"
                )));
            }
        }
        for (key, activation) in &snapshot.activations {
            if state
                .snapshot
                .activations
                .get(key)
                .is_some_and(|held| held != activation)
            {
                return Err(ObservationError::Conflict(format!(
                    "conflicting immutable price activation {key}"
                )));
            }
        }
        // A canonical read cannot confirm a local pending operation or publish a
        // generation whose configuration has not crossed ConfirmedRateCard::commit.
        if !state.pending.is_empty() || !state.voiding.is_empty() {
            snapshot.generation = None;
        }
        for key in state.pending.keys() {
            snapshot.entries.remove(key);
            snapshot.activations.remove(key);
        }
        snapshot.voids.retain(|record| {
            EntryKey::parse_hex(&record.voided).is_some_and(|key| !state.voiding.contains_key(&key))
        });
        let changed = state.snapshot.entries != snapshot.entries
            || state.snapshot.voids != snapshot.voids
            || state.snapshot.activations != snapshot.activations;
        state.snapshot = snapshot;
        if changed {
            self.publish(&state);
        }
        self.check_alarms(&mut state);
        Ok(changed)
    }
    pub async fn boot(
        self: &Arc<Self>,
        rate_card: &RateCardFields,
        origin: &str,
        migrated: Vec<StoredEntry>,
    ) -> Result<(), String> {
        if !migrated.is_empty() {
            return Err("historical price import requires an explicit offline migration".into());
        }
        let mut snapshot = self.store.prices().snapshot().await.map_err(error)?;
        {
            let mut state = self.lock();
            if !state.pending.is_empty() || !state.voiding.is_empty() {
                snapshot.generation = None;
            }
            for key in state.pending.keys() {
                snapshot.entries.remove(key);
                snapshot.activations.remove(key);
            }
            snapshot.voids.retain(|record| {
                EntryKey::parse_hex(&record.voided)
                    .is_some_and(|key| !state.voiding.contains_key(&key))
            });
            for (key, intent) in &snapshot.intents {
                if intent.own
                    && intent.entry.writer == self.node
                    && !matches!(intent.phase, Phase::Active | Phase::Retired)
                {
                    state
                        .pending
                        .entry(*key)
                        .or_insert_with(|| Arc::new(Pending::recovered(intent.clone())));
                }
            }
            state.own = snapshot
                .intents
                .iter()
                .rev()
                .find(|(_, intent)| {
                    intent.own && intent.entry.writer == self.node && intent.phase == Phase::Active
                })
                .map(|(key, _)| *key);
            state.snapshot = snapshot;
            self.publish(&state);
        }
        self.loaded.store(true, Ordering::Release);
        loop {
            let confirmed = match self.prepare_recovery(rate_card, origin).await {
                Ok(prepared) => prepared.confirm_activation().await,
                Err(error) => Err(error),
            };
            match confirmed {
                Ok(confirmed) => {
                    confirmed.commit();
                    break;
                }
                Err(error) => {
                    let pending: Vec<_> = self
                        .lock()
                        .pending
                        .values()
                        .filter(|pending| pending.own && pending.entry.writer == self.node)
                        .cloned()
                        .collect();
                    let mut retry_original = false;
                    for held in pending {
                        let flow = held.flow.lock().await;
                        retry_original |= flow.plan.is_some()
                            && flow.boot_progress == BootNativeProgress::PendingOriginal;
                    }
                    if !retry_original {
                        self.loaded.store(false, Ordering::Release);
                        return Err(error);
                    }
                    // Continue this boot's actual owner; configuration and operation
                    // identities remain fixed, and no global owner is rebound.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        self.start_background()?;
        Ok(())
    }
    pub async fn apply(
        self: &Arc<Self>,
        rate_card: &RateCardFields,
        origin: &str,
    ) -> Option<EntryKey> {
        Some(
            self.prepare(rate_card, origin)
                .await
                .ok()?
                .confirm_activation()
                .await
                .ok()?
                .commit(),
        )
    }
    pub async fn prepare(
        self: &Arc<Self>,
        rate_card: &RateCardFields,
        origin: &str,
    ) -> Result<PreparedRateCard, String> {
        self.prepare_with(rate_card, origin, false).await
    }
    pub async fn prepare_recovery(
        self: &Arc<Self>,
        rate_card: &RateCardFields,
        origin: &str,
    ) -> Result<PreparedRateCard, String> {
        self.prepare_with(rate_card, origin, true).await
    }
    async fn prepare_with(
        self: &Arc<Self>,
        rate_card: &RateCardFields,
        origin: &str,
        recovery: bool,
    ) -> Result<PreparedRateCard, String> {
        // The rate card as it enters the history: every sum it prices with the members it is priced by
        // now, so the entry keeps that price whatever a later plane image declares. Compared as
        // recorded, a configuration a changed sum re-prices is a new dated entry from now on.
        let recorded = rate_card.with_sums_recorded();
        let rate_card = &recorded;
        if !self.is_loaded() {
            return Err("the rate-card history is not loaded".into());
        }
        {
            let mut state = self.lock();
            if state.preparing {
                return Err("a rate-card preparation is already in progress".into());
            }
            state.preparing = true;
        }
        let mut prepared = PreparedRateCard {
            book: self.clone(),
            key: None,
            owns_lease: true,
        };
        loop {
            let pending = self
                .lock()
                .pending
                .values()
                .rev()
                .find(|pending| pending.own && pending.entry.writer == self.node)
                .cloned();
            let Some(pending) = pending else {
                break;
            };
            if pending.entry.rate_card == *rate_card {
                let mut flow = pending.flow.lock().await;
                self.resolve_current(&pending, &mut flow).await?;
                if !matches!(flow.phase, Some(Phase::Retiring | Phase::Retired)) {
                    self.drive(&pending, &mut flow, Operation::Prepare).await?;
                    prepared.key = Some(pending.entry.key);
                    return Ok(prepared);
                }
            }
            if !recovery {
                return Err(format!(
                    "rate-card entry {} remains pending; retry its exact configuration or explicitly reload for recovery",
                    pending.entry.key
                ));
            }
            let mut flow = pending.flow.lock().await;
            self.resolve_current(&pending, &mut flow).await?;
            self.drive(&pending, &mut flow, Operation::Prepare).await?;
            if flow.activation.is_some()
                && !matches!(flow.phase, Some(Phase::Retiring | Phase::Retired))
            {
                if flow.phase == Some(Phase::Prepared) {
                    self.drive(&pending, &mut flow, Operation::AuthorizeActivation)
                        .await?;
                }
                self.drive(&pending, &mut flow, Operation::Activate).await?;
                // Keep the older confirmed activation unpublished until the
                // superseding generation commits, preserving the old barrier.
                break;
            }
            self.drive(&pending, &mut flow, Operation::AuthorizeRetirement)
                .await?;
            self.drive(&pending, &mut flow, Operation::Retire).await?;
            self.lock().pending.remove(&pending.entry.key);
        }
        let pending = {
            let mut state = self.lock();
            let previous = state
                .pending
                .values()
                .rev()
                .find(|pending| pending.own && pending.entry.writer == self.node)
                .map(|pending| pending.entry.clone())
                .or_else(|| {
                    state
                        .own
                        .and_then(|key| state.snapshot.entries.get(&key).cloned())
                })
                .or_else(|| {
                    let history = state.snapshot.history(self.rates);
                    history
                        .current()
                        .entry_at(now_ms())
                        .and_then(|entry| state.snapshot.entries.get(&entry.key()).cloned())
                });
            if let Some(previous) = previous.as_ref().filter(|entry| {
                entry.rate_card == *rate_card && !state.pending.contains_key(&entry.key)
            }) {
                prepared.key = Some(previous.key);
                return Ok(prepared);
            }
            let opening = state.snapshot.entries.is_empty() && previous.is_none();
            let now = now_ms();
            let entry = StoredEntry {
                key: self.next_key(&state),
                effective_from: if opening { 0 } else { now },
                effective_until: None,
                appended_at: now,
                author: if opening {
                    EntryAuthor::Opening {}
                } else {
                    EntryAuthor::Change
                },
                actor: origin.into(),
                base: previous.as_ref().map(|entry| entry.key),
                writer: self.node,
                set_fields: previous
                    .as_ref()
                    .map(|entry| entry.rate_card.differing_fields(rate_card))
                    .unwrap_or_default(),
                rate_card: rate_card.clone(),
                correction: None,
            };
            let pending = Arc::new(Pending::new(entry, true));
            state.pending.insert(pending.entry.key, pending.clone());
            pending
        };
        {
            let mut flow = pending.flow.lock().await;
            self.drive(&pending, &mut flow, Operation::Prepare).await?;
        }
        prepared.key = Some(pending.entry.key);
        Ok(prepared)
    }
    pub async fn amend(
        self: &Arc<Self>,
        from: u64,
        until: u64,
        rate_card: RateCardFields,
        reason_hash: [u8; 32],
        actor: &str,
    ) -> Result<EntryKey, String> {
        let base = self.rate_card_at(from).map(|(key, _)| key);
        self.amend_from((from, until), base, rate_card, reason_hash, actor)
            .await
    }
    pub async fn amend_from(
        self: &Arc<Self>,
        window: (u64, u64),
        base: Option<EntryKey>,
        rate_card: RateCardFields,
        reason_hash: [u8; 32],
        actor: &str,
    ) -> Result<EntryKey, String> {
        self.amend_from_checked(window, base, rate_card, reason_hash, actor)
            .await
            .map_err(String::from)
    }

    /// Amend a window, preserving a stale base as a distinct refusal.
    pub async fn amend_from_checked(
        self: &Arc<Self>,
        window: (u64, u64),
        base: Option<EntryKey>,
        rate_card: RateCardFields,
        reason_hash: [u8; 32],
        actor: &str,
    ) -> Result<EntryKey, AmendError> {
        if !self.is_loaded() {
            return Err(AmendError::Store(
                "the rate-card history is not loaded".into(),
            ));
        }
        // An amendment edits a stored rate card, which keeps the sum members it recorded; a rate card that
        // records none (it prices no sum, or was built outside the history) records the members
        // the installed sums give it now, as a configured rate card does (`prepare_with`).
        let rate_card = rate_card.with_sums_recorded();
        let (from, until) = window;
        let author = EntryAuthor::Amend {
            reason: hex::encode(reason_hash),
        };
        let pending = {
            let mut state = self.lock();
            let matches = |entry: &StoredEntry| {
                entry.writer == self.node
                    && entry.effective_from == from
                    && entry.effective_until == Some(until)
                    && entry.base == base
                    && entry.rate_card == rate_card
                    && entry.actor == actor
                    && entry.author == author
            };
            if let Some(entry) = state.snapshot.entries.values().rev().find(|entry| {
                matches(entry)
                    && !state
                        .snapshot
                        .voids
                        .iter()
                        .any(|record| record.voided == entry.key.hex())
            }) {
                return Ok(entry.key);
            }
            if let Some(pending) = state
                .pending
                .values()
                .find(|pending| !pending.own && matches(&pending.entry))
            {
                pending.clone()
            } else {
                let entry = StoredEntry {
                    key: self.next_key(&state),
                    effective_from: from,
                    effective_until: Some(until),
                    appended_at: now_ms(),
                    author,
                    actor: actor.into(),
                    base,
                    writer: self.node,
                    set_fields: Vec::new(),
                    rate_card,
                    correction: None,
                };
                let pending = Arc::new(Pending::new(entry, false));
                state.pending.insert(pending.entry.key, pending.clone());
                pending
            }
        };
        {
            let mut flow = pending.flow.lock().await;
            self.drive(&pending, &mut flow, Operation::Prepare).await?;
        }
        let mut state = self.lock();
        state
            .snapshot
            .entries
            .insert(pending.entry.key, pending.entry.clone());
        state.pending.remove(&pending.entry.key);
        self.publish(&state);
        self.check_alarms(&mut state);
        Ok(pending.entry.key)
    }
    pub async fn void(&self, key: EntryKey, actor: &str) -> Result<(), String> {
        let key_hex = key.hex();
        let pending = {
            let mut state = self.lock();
            if state
                .snapshot
                .voids
                .iter()
                .any(|record| record.voided == key_hex)
            {
                return Ok(());
            }
            state
                .voiding
                .entry(key)
                .or_insert_with(|| {
                    Arc::new(PendingVoid {
                        record: VoidRecord {
                            voided: key_hex,
                            voider: self.node,
                            at_ms: now_ms(),
                            actor: actor.into(),
                            why: "void".into(),
                        },
                        plan: tokio::sync::Mutex::new(None),
                    })
                })
                .clone()
        };
        let mut held = pending.plan.lock().await;
        {
            let state = self.lock();
            if !state
                .voiding
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, &pending))
            {
                // Another waiter completed this owner while we waited for its plan.
                return if state
                    .snapshot
                    .voids
                    .iter()
                    .any(|record| record.voided == pending.record.voided)
                {
                    Ok(())
                } else {
                    Err(format!("VOID for {key} was refused"))
                };
            }
        }
        if held.is_none() {
            match self
                .store
                .prices()
                .void(pending.record.clone(), now_ms())
                .await
            {
                Ok(plan) => *held = Some(plan),
                Err(failure) => {
                    if matches!(
                        failure,
                        super::Error::Missing
                            | super::Error::WrongPhase
                            | super::Error::Conflict
                            | super::Error::Invalid
                    ) {
                        self.lock().voiding.remove(&key);
                    }
                    return Err(error(failure));
                }
            }
        }
        match self
            .store
            .prices()
            .submit(held.as_mut().expect("retained void plan"))
            .await
            .map_err(error)?
        {
            Outcome::Applied => {}
            outcome @ (Outcome::Conflict | Outcome::OpIdConflict) => {
                self.lock().voiding.remove(&key);
                return Err(format!("VOID for {key} refused: {outcome:?}"));
            }
            outcome => {
                return Err(format!(
                    "VOID for {key} remains pending or refused: {outcome:?}"
                ));
            }
        }
        let mut state = self.lock();
        state.snapshot.voids.push(pending.record.clone());
        state.snapshot.generation = None;
        state.voiding.remove(&key);
        self.publish(&state);
        Ok(())
    }
    async fn retry_entry(&self, pending: &Pending) -> Result<(), String> {
        let mut flow = pending.flow.lock().await;
        self.resolve_current(pending, &mut flow).await?;
        self.drive(pending, &mut flow, Operation::Prepare).await?;
        if !pending.own && flow.phase == Some(Phase::Active) {
            let mut state = self.lock();
            state
                .snapshot
                .entries
                .insert(pending.entry.key, pending.entry.clone());
            state.pending.remove(&pending.entry.key);
            self.publish(&state);
        }
        Ok(())
    }

    pub async fn retry_pending(&self) -> Result<(), String> {
        let pending: Vec<_> = self.lock().pending.values().cloned().collect();
        let mut first_error = None;
        for pending in pending {
            if let Err(error) = self.retry_entry(&pending).await {
                first_error.get_or_insert(error);
            }
        }
        let voids: Vec<_> = self
            .lock()
            .voiding
            .iter()
            .map(|(key, pending)| (*key, pending.record.actor.clone()))
            .collect();
        for (key, actor) in voids {
            if let Err(error) = self.void(key, &actor).await {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
    /// One pass of the background maintenance loop (`start_background`, every [`RESCAN_INTERVAL`]):
    /// retry the pending entries and voids, then rescan the history (one generation probe of
    /// PRICES when nothing is pending, a full scan otherwise). Each step is bounded by
    /// [`RESCAN_INTERVAL`] and only logs its failure: the next pass retries.
    ///
    /// The pass is the node's own upkeep: no request waits for it, so its store work is never
    /// counted as the request it happens to run beside on the shared runtime
    /// (`work_count::upkeep`; WBAUDIT c2: its PRICES generation probe was counted in a run create).
    pub async fn maintain(&self) {
        busbar_contract::work_count::upkeep(async {
            match tokio::time::timeout(RESCAN_INTERVAL, self.retry_pending()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!("{error}"),
                Err(_) => tracing::warn!("price retry timed out; original native plans retained"),
            }
            match tokio::time::timeout(RESCAN_INTERVAL, self.rescan(None)).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => tracing::warn!("{error}"),
                Err(_) => tracing::warn!("price history rescan timed out"),
            }
        })
        .await;
    }
    /// Stop maintenance without discarding any semantic candidate or recovered intent.
    /// The retained handle survives cancellation of this waiter.
    pub async fn stop_background(&self) -> Result<(), String> {
        let mut task = self.background.lock().await;
        if let Some(handle) = task.as_mut() {
            handle.abort();
            let result = match handle.await {
                Ok(()) => Ok(()),
                Err(error) if error.is_cancelled() => Ok(()),
                Err(_) => Err("price maintenance task failed".into()),
            };
            *task = None;
            return result;
        }
        Ok(())
    }

    fn start_background(self: &Arc<Self>) -> Result<(), String> {
        let mut task = self
            .background
            .try_lock()
            .map_err(|_| "price maintenance is stopping".to_string())?;
        if task.is_some() {
            return Ok(());
        }
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| "price history requires its async runtime")?;
        let weak: Weak<Self> = Arc::downgrade(self);
        let handle = runtime.spawn(async move {
            loop {
                tokio::time::sleep(RESCAN_INTERVAL).await;
                let Some(book) = weak.upgrade() else {
                    return;
                };
                book.maintain().await;
            }
        });
        *task = Some(handle);
        Ok(())
    }
}

impl crate::rate_apply::PreparedRates for PreparedRateCard {
    fn confirm_activation(
        self: Box<Self>,
    ) -> crate::rate_apply::RateFuture<
        'static,
        Result<Box<dyn crate::rate_apply::RateCommit>, String>,
    > {
        Box::pin(async move {
            (*self)
                .confirm_activation()
                .await
                .map(|confirmed| Box::new(confirmed) as Box<dyn crate::rate_apply::RateCommit>)
        })
    }
}
impl crate::rate_apply::RateCommit for ConfirmedRateCard {
    fn commit(self: Box<Self>) {
        ConfirmedRateCard::commit(*self);
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod retry_tests {
    use super::super::tests::{entry, runtime_book, Backend};
    use super::*;

    #[tokio::test]
    async fn a_void_of_an_effective_price_does_not_leave_retry_work() {
        let (_, book) = runtime_book(Arc::new(Backend::default())).await;
        book.stop_background().await.unwrap();
        let key = book.own().unwrap().0;
        assert!(book.void(key, "already effective").await.is_err());
        assert!(!book.lock().voiding.contains_key(&key));
        book.retry_pending().await.unwrap();
    }

    #[tokio::test]
    async fn two_waiters_for_one_applied_void_publish_it_once() {
        let (store, book) = runtime_book(Arc::new(Backend::default())).await;
        book.stop_background().await.unwrap();
        let future = entry(now_ms() + 60_000, Some(book.own().unwrap().0));
        let key = future.key;
        let mut prepare = store.prices().prepare(future, false).await.unwrap();
        assert_eq!(
            store.prices().submit(&mut prepare).await.unwrap(),
            Outcome::Applied
        );
        let original = Arc::new(PendingVoid {
            record: VoidRecord {
                voided: key.hex(),
                voider: book.node,
                at_ms: now_ms(),
                actor: "original".into(),
                why: "void".into(),
            },
            plan: tokio::sync::Mutex::new(None),
        });
        book.lock().voiding.insert(key, original.clone());
        let gate = original.plan.lock().await;
        let mut first = Box::pin(book.void(key, "first waiter"));
        let mut second = Box::pin(book.void(key, "second waiter"));
        assert!(futures::poll!(first.as_mut()).is_pending());
        assert!(futures::poll!(second.as_mut()).is_pending());
        drop(gate);
        let (first, second) = tokio::join!(first, second);
        first.unwrap();
        second.unwrap();
        assert_eq!(book.lock().snapshot.voids, vec![original.record.clone()]);
    }

    #[tokio::test]
    async fn commit_keeps_its_confirmed_entry_while_maintenance_holds_the_flow() {
        let (_, book) = runtime_book(Arc::new(Backend::default())).await;
        book.stop_background().await.unwrap();
        let card = RateCardFields {
            per_request_fee: 2,
            ..Default::default()
        };
        let prepared = book.prepare(&card, "reload").await.unwrap();
        let key = prepared.key.unwrap();
        let pending = book.lock().pending[&key].clone();
        let confirmed = prepared.confirm_activation().await.unwrap();
        let _maintenance = pending.flow.lock().await;
        assert_eq!(confirmed.commit(), key);
        assert_eq!(book.own().unwrap(), (key, card));
    }

    #[tokio::test]
    async fn a_refused_price_entry_does_not_starve_a_later_confirmed_entry() {
        let (_, book) = runtime_book(Arc::new(Backend::default())).await;
        book.stop_background().await.unwrap();
        let first = Arc::new(Pending::new(entry(10, None), false));
        let second = Arc::new(Pending::new(entry(11, None), false));
        first.flow.lock().await.stale_amendment = true;
        second.flow.lock().await.phase = Some(Phase::Active);
        {
            let mut state = book.lock();
            state.pending.insert(first.entry.key, first.clone());
            state.pending.insert(second.entry.key, second.clone());
        }
        assert!(book.retry_pending().await.is_err());
        let state = book.lock();
        assert!(state.pending.contains_key(&first.entry.key));
        assert!(!state.pending.contains_key(&second.entry.key));
        assert!(state.snapshot.entries.contains_key(&second.entry.key));
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod limit_bounds {
    use super::super::tests::{entry, runtime_book, Backend};
    use super::*;

    fn ahead(book: &PriceTableStore) -> bool {
        book.alarms()
            .iter()
            .any(|alarm| alarm.contains("ms ahead of this node's clock"))
    }

    #[test]
    fn rescan_interval_is_exactly_its_published_value() {
        assert_eq!(RESCAN_INTERVAL, Duration::from_secs(5));
        assert_eq!(RESCAN_INTERVAL.as_millis(), 5_000);
    }

    /// Lets the background task run as far as it can without the clock moving.
    async fn settle() {
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
    }

    /// LIM-RESCAN_INTERVAL: the background maintenance pass runs RESCAN_INTERVAL (5 s) after the
    /// loop starts and not before. A price entry stored behind this node's back is absent from
    /// its copy at 4999 ms and present once the pass due at 5000 ms has rescanned the history.
    #[tokio::test(start_paused = true)]
    async fn the_background_rescan_runs_at_rescan_interval_and_not_before() {
        let (store, book) = runtime_book(Arc::new(Backend::default())).await;
        book.stop_background().await.unwrap();
        let own = book.own().unwrap().0;
        let stored = entry(now_ms() + 60_000, Some(own));
        let key = stored.key;
        let mut prepare = store.prices().prepare(stored, false).await.unwrap();
        assert_eq!(
            store.prices().submit(&mut prepare).await.unwrap(),
            Outcome::Applied
        );
        assert!(book.entry(&key).is_none(), "stored behind the node's copy");

        book.start_background().unwrap();
        settle().await;
        tokio::time::advance(RESCAN_INTERVAL - Duration::from_millis(1)).await;
        settle().await;
        assert!(
            book.entry(&key).is_none(),
            "no maintenance pass before RESCAN_INTERVAL"
        );

        tokio::time::advance(Duration::from_millis(1)).await;
        for _ in 0..10_000 {
            if book.entry(&key).is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            book.entry(&key).is_some(),
            "the pass due at RESCAN_INTERVAL rescanned the history"
        );
        book.stop_background().await.unwrap();
    }

    #[tokio::test]
    async fn skew_ms_holds_at_its_boundary() {
        assert_eq!(SKEW_MS, 300_000);
        assert_eq!(SKEW_MS, 5 * 60 * 1000);
        let (store, book) = runtime_book(Arc::new(Backend::default())).await;
        book.stop_background().await.unwrap();
        let own = book.own().unwrap().0;
        // An entry starting exactly SKEW_MS ahead of this node's clock (read before the rescan,
        // so the node's clock is never behind it) raises no alarm.
        let first = entry(now_ms() + SKEW_MS, Some(own));
        let first_key = first.key;
        let mut prepare = store.prices().prepare(first, false).await.unwrap();
        assert_eq!(
            store.prices().submit(&mut prepare).await.unwrap(),
            Outcome::Applied
        );
        book.rescan(None).await.unwrap();
        assert!(!ahead(&book), "{:?}", book.alarms());
        // An entry a minute past the skew raises the alarm.
        let second = entry(now_ms() + SKEW_MS + 60_000, Some(first_key));
        let mut prepare = store.prices().prepare(second, false).await.unwrap();
        assert_eq!(
            store.prices().submit(&mut prepare).await.unwrap(),
            Outcome::Applied
        );
        book.rescan(None).await.unwrap();
        assert!(ahead(&book), "{:?}", book.alarms());
    }
}
