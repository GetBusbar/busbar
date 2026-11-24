// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub use super::auth_bindings;

use std::sync::{Arc, LazyLock, Mutex};

use busbar_contract::caps::{Admittance, Grant, Hold, PrincipalId};
use busbar_kernel::inflight::ArrivalDoor;

#[must_use]
pub(crate) fn new_kernel() -> busbar_kernel::teller::Kernel {
    busbar_kernel::teller::Kernel::new()
}

#[must_use]
pub(crate) fn new_registration() -> busbar_kernel::Registration {
    busbar_kernel::Registration::new()
}

/// A HISTORY PINNED BY ONE READER: the `Arc` it took at admission, and the snapshot it took with it.
///
/// The two travel together because neither is the pin on its own. The `Arc` alone would let a reader
/// see entries appended after it was admitted — an apply landing mid-body would reprice a request
/// halfway through, which is the exact hazard the pin exists to prevent. The seq alone would name a
/// snapshot of a history the reader no longer holds. Held as a pair, `view()` answers the same
/// entries for this reader's whole life however many applies land behind it.
///
/// `HistoryView` is a borrow, so it cannot be the thing that is stored; it is spelled out of this
/// pair on demand, which costs nothing — a slice and a number.
#[derive(Clone, Debug)]
pub struct PinnedHistory {
    history: Arc<busbar_kernel_ledger::cost::History>,
    at: busbar_kernel_ledger::cost::EntryKey,
}

impl PinnedHistory {
    #[must_use]
    pub fn view(&self) -> busbar_kernel_ledger::cost::HistoryView<'_> {
        self.history.snapshot(self.at)
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn view_at(
        &self,
        at: busbar_kernel_ledger::cost::EntryKey,
    ) -> busbar_kernel_ledger::cost::HistoryView<'_> {
        self.history.snapshot(at.min(self.at))
    }

    #[cfg(test)]
    #[must_use]
    pub fn seq(&self) -> busbar_kernel_ledger::cost::EntryKey {
        self.at
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn for_test(
        history: Arc<busbar_kernel_ledger::cost::History>,
        at: busbar_kernel_ledger::cost::HistorySeq,
    ) -> Self {
        let at = history
            .entries()
            .iter()
            .find(|entry| entry.seq() == at)
            .expect("the fixture ordinal names an actual history entry")
            .key();
        PinnedHistory { history, at }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn for_test_at(
        other: &PinnedHistory,
        at: busbar_kernel_ledger::cost::HistorySeq,
    ) -> Self {
        PinnedHistory {
            history: Arc::clone(&other.history),
            at: other
                .history
                .entries()
                .iter()
                .find(|entry| entry.seq() == at)
                .expect("the fixture ordinal names an actual history entry")
                .key(),
        }
    }
}

/// THE PROCESS'S ONE RATE-CARD HISTORY, and it lives in the root because a rate is a statement about
/// a deployment rather than about a plane. A plane reports what a unit consumed; what those
/// quantities are worth is read here, off the same configured figures the engine's own spend
/// projection derives from.
///
/// APPEND-ONLY, not swap-in-place. The engine rebuilds its projection's rates on every config apply
/// and reload; the root answers by APPENDING a dated entry that prices what happens after it. The
/// entry before it is not touched, not closed and not deleted — which is the whole design: a
/// booked line is never rewritten, so a posting that already happened goes on resolving to the rate
/// rate card it was earned under however many times an operator edits a price. Replacing the rate card,
/// as this holder did before, silently re-priced every past posting on the next read.
///
/// PINNED BY THE READER, not read twice. A unit takes its [`PinnedHistory`] at ADMISSION and prices
/// its whole life against that one snapshot, including the accrual that lands after its body has
/// drained. That is what makes the pricing a promise rather than a race: a request that opened
/// before an apply is billed on the history it was admitted under, and an apply landing mid-body
/// cannot reprice a request halfway through. The next admission takes the new head.
#[derive(Default)]
pub struct RootHistory {
    /// `None` until the boot resolution raises the rate-apply seam. Absent, a report is not priced
    /// and nothing is posted — the honest answer for a build that has read no configuration yet,
    /// rather than a fallback rate card whose figures no operator wrote.
    history: arc_swap::ArcSwapOption<busbar_kernel_ledger::cost::History>,
    /// **THE ROOT'S OWN COUNT OF CONFIG RESOLUTIONS**, and that count is what an entry records as
    /// its policy epoch.
    ///
    /// The rate-apply seam carries the figures and nothing else — no epoch, by design
    /// (`crates/busbar-substrate/src/rate_apply.rs:14`) — so there is no engine number to copy here
    /// and inventing one that looked like the engine's would be worse than counting honestly. The
    /// boot resolution is epoch 0 and each apply after it is the next, which is a true statement
    /// about which generation of the deployment's configuration produced the entry. The day the seam
    /// carries the engine's own epoch, this counter is what it replaces.
    #[cfg(test)]
    resolutions: std::sync::atomic::AtomicU64,
    /// One append at a time — a config apply or a signed correction — so an entry's number on the
    /// history and its record's position on the chain are the same order.
    applying: Mutex<()>,
    /// **THE FLEET-SHARED HISTORY IN THE STORE** (MONEY-DESIGN section 3a): set by the production boot
    /// before its book opens ([`Self::keep_in_store`]). Once it is loaded nothing is journalled,
    /// and every change of the configured card appends an entry to it.
    store: std::sync::OnceLock<Arc<crate::root::rate_card_history::PriceTableStore>>,
    /// The card the boot's configuration resolved: the history's opening entry, or the boot's own
    /// change, once the history is loaded.
    boot_rate_card: Mutex<Option<busbar_kernel::config::card::RateCardFields>>,
}

/// Why the boot's rebuild of the dated history refused the boot.
#[derive(Debug)]
pub(crate) enum PriceTableBootError {
    /// The journal could not make one of the boot's cards durable.
    Lost(busbar_contract::caps::DurabilityLost),
    /// The store would not read the history back or take the opening entry.
    Store(String),
}

impl From<busbar_contract::caps::DurabilityLost> for PriceTableBootError {
    fn from(lost: busbar_contract::caps::DurabilityLost) -> Self {
        PriceTableBootError::Lost(lost)
    }
}

impl std::fmt::Display for PriceTableBootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PriceTableBootError::Lost(lost) => write!(
                f,
                "the journal could not make the boot's rate card durable at step {}",
                lost.step().as_str()
            ),
            PriceTableBootError::Store(why) => f.write_str(why),
        }
    }
}

/// WHY A CONFIG RATE CARD APPLY WAS REFUSED: the rate card was not made durable, so the rate card
/// in force is the one that was (MONEY-AUDIT D-6).
#[derive(Debug)]
pub(crate) enum PriceTableRefused {
    /// The boot's book has rebuilt the history but its handle is not bound yet: there is no journal
    /// the rate card could go on.
    Unbound,
    /// The history is Store-owned. Legacy raw-rate notifications cannot append another rate card;
    /// generation transactions use the confirmed preparation seam.
    InStore,
}

impl std::fmt::Debug for RootHistory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootHistory").finish_non_exhaustive()
    }
}

impl RootHistory {
    #[must_use]
    pub fn pin(&self) -> Option<PinnedHistory> {
        let history = match self.rate_card_store() {
            Some(store) => store.node_history()?,
            None => self.history()?,
        };
        let at = history.head_key()?;
        Some(PinnedHistory { history, at })
    }

    #[must_use]
    pub fn history(&self) -> Option<Arc<busbar_kernel_ledger::cost::History>> {
        match self.store.get() {
            Some(store) if store.is_loaded() => store.history(),
            Some(_) => None,
            None => self.history.load_full(),
        }
    }

    pub fn keep_in_store(
        &self,
        store: Arc<busbar_kernel::persistence::facade::CoreStore>,
        node: u64,
    ) -> Result<(), String> {
        let history = crate::root::rate_card_history::PriceTableStore::new(
            store,
            node,
            crate::root::rate_card_history::rate_card_of,
        )?;
        self.store
            .set(history)
            .map_err(|_| "rate-card Store is already bound".to_string())
    }

    #[must_use]
    pub fn rate_card_store(&self) -> Option<&Arc<crate::root::rate_card_history::PriceTableStore>> {
        self.store.get().filter(|s| s.is_loaded())
    }

    #[must_use]
    pub(crate) fn keeps_store(&self) -> bool {
        self.store.get().is_some()
    }

    pub(crate) fn rate_card_applied(
        &self,
        rate_card: &busbar_kernel::config::card::RateCardFields,
        origin: &str,
    ) {
        match self.rate_card_store() {
            Some(_) => {
                // Live configuration publishes through the confirmed RateApply
                // preparation. This notification performs no persistence.
                let _ = origin;
            }
            None => {
                let mut boot = self
                    .boot_rate_card
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if boot.is_none() {
                    *boot = Some(rate_card.clone());
                }
            }
        }
    }

    pub(crate) async fn boot_bound_store(&self) -> Result<(), String> {
        let store = self.store.get().ok_or("no store kept")?;
        self.boot_store(store, None).await
    }

    #[cfg(test)]
    pub(crate) async fn boot_in_store(
        &self,
        own: Option<&[busbar_kernel_wal::JournalRecord]>,
    ) -> Result<(), String> {
        let store = self.store.get().ok_or("no store kept")?;
        self.boot_store(store, own).await
    }

    async fn boot_store(
        &self,
        store: &Arc<crate::root::rate_card_history::PriceTableStore>,
        own: Option<&[busbar_kernel_wal::JournalRecord]>,
    ) -> Result<(), String> {
        // Historical node-journal price import is an explicit offline operation.
        // Serving boot reads only the canonical native price namespace.
        let _ = own;
        let Some(rate_card) = self
            .boot_rate_card
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        else {
            tracing::error!(
                "the boot raised no rate card before its book opened; the rate-card history in the \
                 store is not opened with an empty one"
            );
            return Ok(());
        };
        store
            .boot(
                &rate_card,
                &format!("boot of node {}", store.node()),
                Vec::new(),
            )
            .await
    }

    #[cfg(test)]
    pub fn apply(
        &self,
        card: busbar_kernel_ledger::cost::RateCard,
        now_ms: u64,
    ) -> busbar_kernel_ledger::cost::HistorySeq {
        let _one_at_a_time = self.applying.lock().unwrap_or_else(|p| p.into_inner());
        let policy_epoch = self
            .resolutions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.append_config(card, now_ms, policy_epoch)
    }

    #[cfg(test)]
    fn append_config(
        &self,
        card: busbar_kernel_ledger::cost::RateCard,
        now_ms: u64,
        policy_epoch: u64,
    ) -> busbar_kernel_ledger::cost::HistorySeq {
        let mut appended = busbar_kernel_ledger::cost::HistorySeq::OPENING;
        self.history.rcu(|current| {
            let mut next = match current {
                Some(history) => busbar_kernel_ledger::cost::History::clone(history),
                None => busbar_kernel_ledger::cost::History::new(),
            };
            let effective_from = if next.is_empty() { 0 } else { now_ms };
            let seq = next.append(busbar_kernel_ledger::cost::PriceEntryDraft {
                effective_from,
                effective_until: None,
                rate_card: card.clone(),
                appended_at: now_ms,
                author: busbar_kernel_ledger::cost::Author::Config { policy_epoch },
            });

            appended = seq;
            Some(Arc::new(next))
        });
        appended
    }

    pub(crate) fn apply_rates(
        &self,
        rates: &busbar_kernel::rate_apply::RawRates<'_>,
        _now_ms: u64,
    ) -> Result<busbar_kernel_ledger::cost::HistorySeq, PriceTableRefused> {
        register_classes(rates);
        // Raw notifications cannot establish durable prices. Only the native
        // prepare/activation/generation-commit sequence grants publication.
        Err(if self.store.get().is_some() {
            PriceTableRefused::InStore
        } else {
            PriceTableRefused::Unbound
        })
    }

    #[cfg(test)]
    pub(crate) fn restore(
        journalled: Vec<JournalledPriceTable>,
        held: Vec<PriceTableApplied>,
    ) -> RestoredHistory {
        use busbar_kernel_ledger::cost::{History, PriceEntryDraft};
        let mut refused: Vec<CorrectionRefused> = Vec::new();
        let mut opening: Option<PriceEntryDraft> = None;
        let mut rest: Vec<JournalledPriceTable> = Vec::new();
        let mut newest: Option<PriceTableForm> = None;
        let mut next_epoch = 0u64;
        for card in journalled {
            match card {
                JournalledPriceTable::Applied(applied) => {
                    next_epoch = next_epoch.max(applied.policy_epoch.saturating_add(1));
                    newest = Some(applied.form.clone());
                    if applied.effective_from == 0 && opening.is_none() {
                        opening = Some(applied.draft());
                    } else {
                        rest.push(JournalledPriceTable::Applied(applied));
                    }
                }
                other => rest.push(other),
            }
        }
        let mut write = Vec::new();
        for mut applied in held {
            if opening.is_none() {
                applied.effective_from = 0;
                opening = Some(applied.draft());
            } else if newest.as_ref() == Some(&applied.form) {
                continue;
            } else {
                applied.effective_from = applied.appended_at;
                applied.policy_epoch = next_epoch;
                next_epoch = next_epoch.saturating_add(1);
                rest.push(JournalledPriceTable::Applied(applied.clone()));
            }
            newest = Some(applied.form.clone());
            write.push(applied);
        }
        let mut history = History::new();
        let mut original_keys = Vec::new();
        if let Some(opening) = opening {
            history.append(opening);
            original_keys.push(history.head_key());
        }
        for card in rest {
            let draft = match card {
                JournalledPriceTable::Applied(applied) => applied.draft(),
                JournalledPriceTable::Amended(draft) => draft,

                JournalledPriceTable::Corrected(correction, sealed_over) => {
                    match correction.rebuild_from_original_chain(
                        &history,
                        sealed_over,
                        &original_keys,
                    ) {
                        Ok((_, draft)) => draft,
                        Err(cause) => {
                            let finding = CorrectionRefused {
                                effective_from: correction.effective_from,
                                effective_until: correction.effective_until,
                                appended_at: correction.appended_at,
                                sealed_over,
                                cause,
                            };
                            tracing::error!("{finding}");
                            refused.push(finding);
                            original_keys.push(None);
                            continue;
                        }
                    }
                }
            };
            history.append(draft);
            original_keys.push(history.head_key());
        }
        RestoredHistory {
            history,
            write,
            next_epoch,
            newest,
            refused,
        }
    }

    pub(crate) async fn rebuild_from_chain(
        &'static self,
        _durability: &mut crate::root::durability::Durability,
        records: Option<&[busbar_kernel_wal::JournalRecord]>,
    ) -> Result<(), PriceTableBootError> {
        let store = self.store.get().ok_or_else(|| {
            PriceTableBootError::Store(
                "canonical price history requires the configured CoreStore".into(),
            )
        })?;
        self.boot_store(store, records)
            .await
            .map_err(PriceTableBootError::Store)
    }

    #[cfg(test)]
    pub async fn amend<E>(
        &self,
        correction: &Correction,
        seal: impl FnOnce(&busbar_kernel_ledger::cost::RateCard, CorrectionBase) -> Result<(), E>,
    ) -> Result<busbar_kernel_ledger::cost::HistorySeq, AmendRefused<E>> {
        self.amend_by(correction, "admin", seal).await
    }

    pub(crate) async fn amend_by<E>(
        &self,
        correction: &Correction,
        actor: &str,
        seal: impl FnOnce(&busbar_kernel_ledger::cost::RateCard, CorrectionBase) -> Result<(), E>,
    ) -> Result<busbar_kernel_ledger::cost::HistorySeq, AmendRefused<E>> {
        let store = self.rate_card_store();

        let current = self.history().ok_or(AmendRefused::NoHistory)?;

        if let Some(cut) = current.current().correction_cut(
            correction.effective_from,
            correction.effective_until,
            correction.appended_at.saturating_add(1_000),
            busbar_kernel::governance::SECS_PER_DAY.saturating_mul(1_000),
        ) {
            return Err(AmendRefused::CutsRow(cut));
        }
        if let Some(refused) = correction.fee_refused(current.current()) {
            return Err(AmendRefused::Fee(refused));
        }
        let store_base = if let Some(store) = store {
            let key = current
                .current()
                .entry_at(correction.effective_from)
                .ok_or(AmendRefused::NoSolePriceTable)?
                .key();
            Some(store.entry(&key).ok_or(AmendRefused::NoSolePriceTable)?)
        } else {
            None
        };
        // A cell naming no unit of its lane is refused before anything is sealed.
        if let Some(cell) = current
            .current()
            .sole_entry_over(correction.effective_from, correction.effective_until)
            .and_then(|base| unknown_unit(base.rate_card(), &correction.cells))
        {
            return Err(AmendRefused::UnknownUnit {
                lane: cell.lane.clone(),
                class: cell.class.clone(),
            });
        }
        // The sealed draft expands a sum the correction names through the members the stored
        // entry recorded, or the installed sums for one it does not price (the members
        // `cells_onto` applies), so the card sealed is the card the history prices; with no store,
        // through the installed sums.
        let members = amendment_members(
            store_base.as_ref().map(|original| &original.card),
            &correction.cells,
        );
        let (base, draft) = correction
            .draft_through(current.current(), &members)
            .ok_or(AmendRefused::NoSolePriceTable)?;
        seal(&draft.rate_card, base).map_err(AmendRefused::Seal)?;

        if let Some(store) = store {
            use busbar_kernel::governance::persistence::prices::runtime::AmendError;

            let until = correction
                .effective_until
                .ok_or_else(|| AmendRefused::Store("an amend must name its end".to_string()))?;
            let original = store_base.ok_or(AmendRefused::NoSolePriceTable)?;
            let mut rate_card = original.card;
            cells_onto(&mut rate_card, &correction.cells);
            if let Some(fee) = correction.fee {
                match &correction.fee_plane {
                    None => rate_card.per_request_fee = fee.max(0),
                    // The plane's own request fee, exactly; its session fee is kept.
                    Some(plane) => {
                        rate_card
                            .plane_fees
                            .entry(plane.clone())
                            .or_default()
                            .per_request = fee.max(0);
                    }
                }
            }
            let reason_hash = match &correction.author {
                busbar_kernel_ledger::cost::Author::Amend { reason_hash } => *reason_hash,
                _ => [0; 32],
            };
            let key = store
                .amend_from_checked(
                    (correction.effective_from, until),
                    Some(original.key),
                    rate_card,
                    reason_hash,
                    actor,
                )
                .await
                .map_err(|error| match error {
                    AmendError::StaleBase => AmendRefused::StaleBase,
                    AmendError::Store(why) => AmendRefused::Store(why),
                })?;
            let history = store.history().ok_or(AmendRefused::NoHistory)?;
            return history
                .entry(&key)
                .map(busbar_kernel_ledger::cost::PriceEntry::seq)
                .ok_or(AmendRefused::NoHistory);
        }

        let _one_at_a_time = self.applying.lock().unwrap_or_else(|p| p.into_inner());
        let mut next = busbar_kernel_ledger::cost::History::clone(&current);
        let seq = next.append(draft);
        self.history.store(Some(Arc::new(next)));
        Ok(seq)
    }

    /// The members the amendment entry `key` expanded each sum `cells` name through when it was
    /// applied ([`amendment_members`]): its base entry's, the stored card it amended; with no store
    /// (or an entry that names no base), the installed sums, as a store-less amendment expands
    /// them. Judging whether a correction is already applied by these is judging it by the rule
    /// the amendment applied.
    #[must_use]
    pub(crate) fn applied_members(
        &self,
        key: busbar_kernel_ledger::cost::EntryKey,
        cells: &[(busbar_kernel_ledger::cost::LaneClass, u64)],
    ) -> busbar_kernel::config::card::SumMembers {
        let base = self
            .rate_card_store()
            .and_then(|store| store.entry(&store.entry(&key)?.base?));
        amendment_members(base.as_ref().map(|base| &base.card), cells)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.history().as_ref().map_or(0, |h| h.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub static ROOT_RATE_CARD: LazyLock<RootHistory> = LazyLock::new(RootHistory::default);

/// The rate card of `(lane, every unit the lane prices)`: each unit at its own rate, a rate the card
/// cannot hold placed UNPRICED (a hit refuses), a unit the lane leaves out unpriced. Absent when
/// `present` is false.
pub(crate) fn rate_card_from_config<'r, U, C>(
    rates: impl IntoIterator<Item = (&'r str, U)>,
    flat_minor: i64,
    present: bool,
) -> busbar_kernel_ledger::cost::RateCard
where
    U: IntoIterator<Item = (C, Option<u64>)>,
    C: Into<String>,
{
    busbar_kernel_ledger::cost::RateCard::from_config(present.then_some(rates), flat_minor)
}

/// The root, answering the engine's rate-apply seam.
///
/// The whole of the wiring: the engine resolved the deployment's rates — at boot or on a live
/// apply — and the root builds a rate card from the SAME two configured figures and APPENDS it to
/// the history, dated at the instant the apply landed. One configuration, two readings, and the
/// apply moves both or neither.
///
/// The instant is read HERE, once, from the same wall clock a unit's arrival is read from, so the
/// entry's `effective_from` and a posting's `arrived_ms` are two readings of one scale and a
/// comparison between them means what it says.
#[derive(Debug, Clone, Copy)]
pub struct PriceTableRepricer;

impl busbar_kernel::rate_apply::RateApply for PriceTableRepricer {
    fn prepare_recovery<'a>(
        &'a self,
        rate_card: &'a busbar_kernel::config::card::RateCardFields,
        rates: &'a busbar_kernel::rate_apply::RawRates<'_>,
        origin: &'a str,
    ) -> busbar_kernel::rate_apply::RateFuture<
        'a,
        Result<Box<dyn busbar_kernel::rate_apply::PreparedRates>, String>,
    > {
        busbar_kernel::rate_apply::RateApply::prepare_recovery(
            &*ROOT_RATE_CARD,
            rate_card,
            rates,
            origin,
        )
    }
    fn prepare<'a>(
        &'a self,
        rate_card: &'a busbar_kernel::config::card::RateCardFields,
        rates: &'a busbar_kernel::rate_apply::RawRates<'_>,
        origin: &'a str,
    ) -> busbar_kernel::rate_apply::RateFuture<
        'a,
        Result<Box<dyn busbar_kernel::rate_apply::PreparedRates>, String>,
    > {
        busbar_kernel::rate_apply::RateApply::prepare(&*ROOT_RATE_CARD, rate_card, rates, origin)
    }
    fn rates_applied(&self, rates: &busbar_kernel::rate_apply::RawRates<'_>) {
        match ROOT_RATE_CARD.apply_rates(rates, busbar_kernel::store::now_ms()) {
            Ok(_) | Err(PriceTableRefused::InStore) => {}
            Err(refused) => tracing::error!(
                ?refused,
                "the journal did not confirm the applied rate card"
            ),
        }
    }
    fn rate_card_was_applied(
        &self,
        rate_card: &busbar_kernel::config::card::RateCardFields,
        origin: &str,
    ) {
        ROOT_RATE_CARD.rate_card_applied(rate_card, origin);
    }
}
impl busbar_kernel::rate_apply::RateApply for RootHistory {
    fn prepare_recovery<'a>(
        &'a self,
        rate_card: &'a busbar_kernel::config::card::RateCardFields,
        _rates: &'a busbar_kernel::rate_apply::RawRates<'_>,
        origin: &'a str,
    ) -> busbar_kernel::rate_apply::RateFuture<
        'a,
        Result<Box<dyn busbar_kernel::rate_apply::PreparedRates>, String>,
    > {
        Box::pin(async move {
            let store = self
                .store
                .get()
                .ok_or("rate recovery requires the configured Store")?;
            store
                .prepare_recovery(rate_card, origin)
                .await
                .map(|prepared| {
                    Box::new(prepared) as Box<dyn busbar_kernel::rate_apply::PreparedRates>
                })
        })
    }
    fn prepare<'a>(
        &'a self,
        rate_card: &'a busbar_kernel::config::card::RateCardFields,
        _rates: &'a busbar_kernel::rate_apply::RawRates<'_>,
        origin: &'a str,
    ) -> busbar_kernel::rate_apply::RateFuture<
        'a,
        Result<Box<dyn busbar_kernel::rate_apply::PreparedRates>, String>,
    > {
        Box::pin(async move {
            let store = self
                .store
                .get()
                .ok_or("rate activation requires the configured Store")?;
            store.prepare(rate_card, origin).await.map(|prepared| {
                Box::new(prepared) as Box<dyn busbar_kernel::rate_apply::PreparedRates>
            })
        })
    }
    fn rates_applied(&self, rates: &busbar_kernel::rate_apply::RawRates<'_>) {
        if let Err(refused) = self.apply_rates(rates, busbar_kernel::store::now_ms()) {
            tracing::error!(
                ?refused,
                "legacy rate notification did not activate its rates"
            );
        }
    }
    fn rate_card_was_applied(
        &self,
        rate_card: &busbar_kernel::config::card::RateCardFields,
        origin: &str,
    ) {
        RootHistory::rate_card_applied(self, rate_card, origin);
    }
}
pub(crate) fn rate_card_from_raw(
    rates: &busbar_kernel::rate_apply::RawRates<'_>,
) -> busbar_kernel_ledger::cost::RateCard {
    rate_card_from_config(
        rates
            .lanes
            .iter()
            .map(|(lane, units)| (lane.as_str(), units.iter())),
        rates.flat_minor,
        rates.present,
    )
    .with_unit_rates(rates.units.iter().map(|(lane, class, nanos)| {
        (
            busbar_kernel_ledger::cost::LaneClass::new(lane.as_str(), class.as_str()),
            *nanos,
        )
    }))
    .with_plane_fees(rates.plane_fees.iter().map(|(p, f)| (p.as_str(), *f)))
}

pub(crate) fn register_classes(rates: &busbar_kernel::rate_apply::RawRates<'_>) {
    let mut registration = new_registration();
    for (_lane, units) in rates.lanes {
        for (class, _) in units.iter() {
            let _ = registration.key(class);
        }
    }

    for decl in busbar_kernel::plane_driver::registry::plane_decls() {
        for class in decl.billable_classes {
            let _ = registration.key(class.class);
        }
        for unit in decl.fee_units {
            let _ = registration.key(unit);
        }
    }
    for (_lane, class, _nanos) in rates.units {
        let _ = registration.key(class);
    }
}

#[cfg(test)]
pub(crate) const RATE_CARD_APPLIED_TAG: &str = "busbar/rate-card-applied/v1";

#[cfg(test)]
/// **ONE APPLIED CARD, IN INTEGERS** — what the card priced, read off the card the apply built, so a
/// restart rebuilds the same card without a configured decimal ever crossing the journal (#44: the
/// float-to-integer conversion happens once, at the intake, and never again).
///
/// Every PLANE's card is in it (#47): its lanes are the plane-qualified keys, its presence is its
/// `"<plane>\u{1f}"` key, and its fees are its own. Two forms are equal exactly when they build the
/// same card — which is what lets a boot tell a restart that changed a price from one that did not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PriceTableForm {
    /// Whether a rate card was configured at all (absent: every class reads 0, the flat figure posts).
    present: bool,
    /// The flat per-request figure, clamped as the card holds it.
    flat: u64,
    /// Every configured lane key, in the deployment's order.
    lanes: Vec<String>,
    /// `(lane, unit, nano-units per unit)` for every unit each configured lane prices, as the card
    /// holds them; `None` is a cell the card could not represent (UNPRICED).
    cells: Vec<(String, String, Option<u64>)>,
    /// `(lane, unit, nano-units per unit)` cells set over the lanes, as configured.
    units: Vec<(String, String, u64)>,
    /// `(plane, per request, per session)`, clamped as the card holds them.
    planes: Vec<(String, u64, u64)>,
}

#[cfg(test)]
impl PriceTableForm {
    #[cfg(test)]
    #[must_use]
    pub fn of(
        rates: &busbar_kernel::rate_apply::RawRates<'_>,
        card: &busbar_kernel_ledger::cost::RateCard,
    ) -> Self {
        let lanes: Vec<String> = rates.lanes.iter().map(|(lane, _)| lane.clone()).collect();
        let cells = if rates.present {
            rates
                .lanes
                .iter()
                .filter(|(key, _)| {
                    !busbar_kernel_ledger::cost::split_plane_lane(key)
                        .1
                        .is_empty()
                })
                .flat_map(|(key, units)| {
                    units.iter().map(move |(class, _)| {
                        let nanos = card
                            .lane_rates(key)
                            .filter(|rates| rates.class_priced(class))
                            .map(|rates| rates.nanos_per_unit(class));
                        (key.clone(), class.to_string(), nanos)
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let clamp = |figure: i64| u64::try_from(figure.max(0)).unwrap_or(0);
        PriceTableForm {
            present: rates.present,
            flat: clamp(card.fee()),
            lanes,
            cells,
            units: rates.units.to_vec(),
            planes: rates
                .plane_fees
                .iter()
                .map(|(plane, fees)| {
                    (
                        plane.clone(),
                        clamp(fees.per_request),
                        clamp(fees.per_session),
                    )
                })
                .collect(),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn card(&self) -> busbar_kernel_ledger::cost::RateCard {
        use busbar_kernel_ledger::cost::{LaneClass, PlaneFees, RateCard};
        let unpriced: std::collections::BTreeSet<&str> = self
            .cells
            .iter()
            .filter(|(_, _, nanos)| nanos.is_none())
            .map(|(lane, _, _)| lane.as_str())
            .collect();
        let kept = |lane: &str| !unpriced.contains(lane);
        let figure = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        let base = if self.present {
            RateCard::from_config(
                Some(
                    self.lanes
                        .iter()
                        .filter(|lane| kept(lane))
                        .map(|lane| (lane.as_str(), std::iter::empty::<(&str, Option<u64>)>())),
                ),
                figure(self.flat),
            )
        } else {
            RateCard::absent(figure(self.flat))
        };
        base.with_unit_rates(
            self.cells
                .iter()
                .filter_map(|(lane, class, nanos)| nanos.map(|n| (lane, class, n)))
                .chain(self.units.iter().map(|(lane, class, n)| (lane, class, *n)))
                .filter(|(lane, _, _)| kept(lane))
                .map(|(lane, class, n)| (LaneClass::new(lane.as_str(), class.as_str()), n)),
        )
        .with_plane_fees(self.planes.iter().map(|(plane, request, session)| {
            (
                plane.as_str(),
                PlaneFees {
                    per_request: figure(*request),
                    per_session: figure(*session),
                },
            )
        }))
    }
}

#[cfg(test)]
impl PriceTableForm {
    #[cfg(test)]
    #[must_use]
    pub(crate) fn to_fields(&self) -> busbar_kernel::config::card::RateCardFields {
        let unpriced: std::collections::BTreeSet<&str> = self
            .cells
            .iter()
            .filter(|(_, _, nanos)| nanos.is_none())
            .map(|(lane, _, _)| lane.as_str())
            .collect();
        let mut composed: std::collections::BTreeMap<String, busbar_kernel::config::RateEntryCfg> =
            std::collections::BTreeMap::new();
        if self.present {
            for lane in self.lanes.iter().filter(|l| !unpriced.contains(l.as_str())) {
                composed.entry(lane.clone()).or_default();
            }
        }
        let mut fields = busbar_kernel::config::card::RateCardFields::from_composed(
            self.present.then_some(&composed),
            i64::try_from(self.flat).unwrap_or(i64::MAX),
            self.planes
                .iter()
                .map(|(plane, request, session)| {
                    (
                        plane.clone(),
                        busbar_kernel_ledger::cost::PlaneFees {
                            per_request: i64::try_from(*request).unwrap_or(i64::MAX),
                            per_session: i64::try_from(*session).unwrap_or(i64::MAX),
                        },
                    )
                })
                .collect(),
        );
        let cells: Vec<(String, String, u64)> = self
            .cells
            .iter()
            .filter(|(lane, _, _)| !unpriced.contains(lane.as_str()))
            .filter_map(|(lane, class, nanos)| nanos.map(|n| (lane.clone(), class.clone(), n)))
            .chain(self.units.iter().cloned())
            .collect();
        fields = legacy_cells_onto(&fields, &cells, None);
        fields
    }
}

/// The member classes each sum `card` prices expands to, by rate card key, then by the sum-named
/// unit of that lane's entry: the members the card RECORDED when it entered the rate history
/// (never the sums installed now), or, for a card that records nothing, the members the installed
/// sums give its units now, exactly as the configuration view expands them
/// ([`busbar_kernel::config::RateEntryCfg::sum_members_on`]). A measurement lane carries no sum.
pub(crate) fn sum_members_of(
    card: &busbar_kernel::config::card::RateCardFields,
) -> busbar_kernel::config::card::SumMembers {
    card.with_sums_recorded().sums.unwrap_or_default()
}

/// The members the installed sums give each sum a correction's cells name, by rate card key, as
/// the configuration view expands a unit of that name on that lane: a store-less history keeps
/// its cards in classes and records no sum, so a cell naming a sum is expanded here.
pub(crate) fn installed_sum_members(
    cells: &[(busbar_kernel_ledger::cost::LaneClass, u64)],
) -> busbar_kernel::config::card::SumMembers {
    let mut named: std::collections::BTreeMap<&str, busbar_kernel::config::RateEntryCfg> =
        std::collections::BTreeMap::new();
    for (cell, nanos) in cells {
        named.entry(cell.lane.as_str()).or_default().units.insert(
            cell.class.clone(),
            busbar_kernel_ledger::cost::UnitRate::from_nanos(*nanos),
        );
    }
    named
        .into_iter()
        .filter_map(|(lane, entry)| {
            let members = entry.sum_members_on(lane);
            (!members.is_empty()).then(|| (lane.to_string(), members))
        })
        .collect()
}

/// The members an amendment of `card` with `cells` expands each sum it meets through, by rate card
/// key, then by sum: the card's own ([`sum_members_of`]: recorded, else the installed expansion of
/// the units it prices), and, for a cell naming a sum the plane declares that the lane's entry does
/// not price, the members the installed sums give it now ([`installed_sum_members`]), exactly as a
/// configured card pricing that sum is recorded. A unit the entry already prices keeps the meaning
/// the entry gave it (a recorded sum's members, or a class priced as written). `None`: a
/// store-less history's card, priced in classes, so only the installed expansion applies.
pub(crate) fn amendment_members(
    card: Option<&busbar_kernel::config::card::RateCardFields>,
    cells: &[(busbar_kernel_ledger::cost::LaneClass, u64)],
) -> busbar_kernel::config::card::SumMembers {
    let mut members = card.map(sum_members_of).unwrap_or_default();
    let composed = card.and_then(busbar_kernel::config::card::RateCardFields::composed);
    for (lane, sums) in installed_sum_members(cells) {
        let entry = composed.as_ref().and_then(|lanes| lanes.get(&lane));
        for (sum, classes) in sums {
            if entry.is_some_and(|entry| entry.units.contains_key(&sum)) {
                continue;
            }
            members
                .entry(lane.clone())
                .or_default()
                .entry(sum)
                .or_insert(classes);
        }
    }
    members
}

/// The first cell of `cells` naming a unit that is no unit of its lane over `base` (the rate card
/// in force over the correction's window): neither a class `base` names on that lane (priced, or
/// configured at a rate it cannot hold), nor a billable class the lane's plane declares, nor a sum
/// the lane's plane declares. A configured rate card naming such a unit is refused (config
/// validation: "configures unit(s) ... not declared by this plane"); a correction writing one would
/// price a name no usage is ledgered under. A measurement lane's classes are open (only an
/// amendment sets them), so it is never judged here.
pub(crate) fn unknown_unit<'c>(
    base: &busbar_kernel_ledger::cost::RateCard,
    cells: &'c [(busbar_kernel_ledger::cost::LaneClass, u64)],
) -> Option<&'c busbar_kernel_ledger::cost::LaneClass> {
    use busbar_kernel_ledger::cost::{split_measurement_lane, split_plane_lane, ClassPrice};
    cells.iter().map(|(cell, _)| cell).find(|cell| {
        if split_measurement_lane(&cell.lane).is_some() {
            return false;
        }
        let named = !matches!(
            base.lane_pricing(&cell.lane).class_price(&cell.class),
            ClassPrice::Unpriced
        ) || {
            let (card, lane) = base.plane_lane(&cell.lane);
            card.refused_cells()
                .iter()
                .any(|refused| refused.lane == lane && refused.class == cell.class)
        };
        let (plane, _) = split_plane_lane(&cell.lane);
        let declared = busbar_kernel::plane_driver::registry::plane_decls()
            .iter()
            .map(|decl| &decl.declaration)
            .filter(|d| d.key == plane || (d.fallback && plane.is_empty()))
            .any(|d| d.billable_classes.iter().any(|c| c.class == cell.class));
        let sum = busbar_kernel::governance::units::declared_sums()
            .iter()
            .any(|sum| *sum.name == *cell.class && sum.owns(&cell.lane));
        !(named || declared || sum)
    })
}

/// A correction's cells as cells of a card priced in classes (the history's in-memory card): a
/// cell naming a sum of `members` sets each of the sum's member classes to its rate, except a
/// member the correction also names on that lane, whose explicit rate wins; every other cell is
/// itself. The same rule [`cells_onto`] applies to the stored card, so both price alike.
pub(crate) fn class_cells(
    cells: &[(busbar_kernel_ledger::cost::LaneClass, u64)],
    members: &busbar_kernel::config::card::SumMembers,
) -> Vec<(busbar_kernel_ledger::cost::LaneClass, u64)> {
    let sum_of = |lane: &str, class: &str| members.get(lane).and_then(|sums| sums.get(class));
    let explicit = |lane: &str, class: &str| {
        cells
            .iter()
            .any(|(cell, _)| cell.lane == lane && cell.class == class)
    };
    let mut out = Vec::with_capacity(cells.len());
    for (cell, nanos) in cells {
        match sum_of(&cell.lane, &cell.class) {
            Some(classes) => out.extend(
                classes
                    .iter()
                    .filter(|class| !explicit(&cell.lane, class))
                    .map(|class| {
                        (
                            busbar_kernel_ledger::cost::LaneClass::new(cell.lane.as_str(), class),
                            *nanos,
                        )
                    }),
            ),
            None => out.push((cell.clone(), *nanos)),
        }
    }
    out
}

/// Materialize amendments onto the stored card: each cell lands under its unit's name at its exact
/// rate in its lane's entry (or its measurement's rates), so the lane's other units keep their
/// stored prices.
///
/// A cell naming ONE MEMBER CLASS of a sum the lane's entry prices ([`amendment_members`]: the
/// entry's recorded members, or the installed expansion for a card that records none) corrects
/// that class alone: the sum key leaves the entry (and the card's recorded members for that lane),
/// every other member is written under its own key at the sum's rate, and the amended class at
/// the amended rate, so no class is priced twice and nothing is read from the installed sums
/// later. A cell naming the sum itself sets the sum's rate. A correction naming both a sum and
/// one of its members is applied sum cells first, whatever its order: the member's explicit rate
/// wins for that member and the sum's (new) rate applies to every other member, each under its
/// own key.
///
/// A cell naming a sum the lane's plane declares that the entry does NOT price
/// ([`amendment_members`]) prices the sum: the entry writes the sum key, recorded with the
/// members the installed sums give it now, as a configured card pricing the sum is recorded. If
/// the entry prices one of its members explicitly, the sum key would price that member twice,
/// so the sum is written through its members instead, every member at the sum's rate (the
/// amendment is the newer statement), a member the same correction names at its own.
/// [`class_cells`] is the same rule over a card priced in classes.
pub(crate) fn cells_onto(
    card: &mut busbar_kernel::config::card::RateCardFields,
    cells: &[(busbar_kernel_ledger::cost::LaneClass, u64)],
) {
    use busbar_kernel_ledger::cost::{split_measurement_lane, split_plane_lane, UnitRate};
    use std::collections::BTreeMap;

    let members = amendment_members(Some(card), cells);
    let names_sum = |cell: &busbar_kernel_ledger::cost::LaneClass| {
        members
            .get(&cell.lane)
            .is_some_and(|sums| sums.contains_key(&cell.class))
    };
    let ordered = cells
        .iter()
        .filter(|(cell, _)| names_sum(cell))
        .chain(cells.iter().filter(|(cell, _)| !names_sum(cell)));
    let mut split: Vec<(String, String)> = Vec::new();
    let mut priced: Vec<(String, String, Vec<String>)> = Vec::new();
    for (cell, nanos) in ordered {
        if let Some((kind, namespace)) = split_measurement_lane(&cell.lane) {
            card.plugin_rate_cards
                .entry(kind.to_string())
                .or_default()
                .entry(namespace.to_string())
                .or_default()
                .insert(cell.class.clone(), UnitRate::from_nanos(*nanos));
            continue;
        }
        let (plane, lane) = split_plane_lane(&cell.lane);
        let target = if plane.is_empty() {
            card.rate_card.get_or_insert_with(BTreeMap::new)
        } else {
            card.plane_rate_cards.entry(plane.to_string()).or_default()
        };
        let entry = target.entry(lane.to_string()).or_default();
        let rate = UnitRate::from_nanos(*nanos);
        if let Some(classes) = members
            .get(&cell.lane)
            .and_then(|sums| sums.get(&cell.class))
        {
            // A cell naming a sum. When the entry prices it, the cell sets the sum's rate (below).
            let unpriced = !entry.units.contains_key(&cell.class);
            if unpriced && classes.iter().any(|class| entry.units.contains_key(class)) {
                // A declared sum the entry does not price, over an entry pricing one of its members
                // explicitly. The sum key beside that member would price the member twice, the
                // card configuration validation refuses ("price a sum or its member classes,
                // never both"), so the sum is written through its members. The amendment is the
                // newer statement about the sum: every member takes its rate, an explicitly priced
                // one included (as any amended cell replaces the rate the entry held); a member
                // this correction also names takes its own after (member cells apply last).
                for class in classes {
                    entry.units.insert(class.clone(), rate);
                }
                continue;
            }
            if unpriced {
                // A declared sum the entry does not price, and none of its members: the entry
                // prices the sum, recorded with the members the installed sums give it now, as a
                // configured card pricing the sum is recorded.
                priced.push((cell.lane.clone(), cell.class.clone(), classes.clone()));
            }
            entry.units.insert(cell.class.clone(), rate);
            continue;
        }
        if let Some(sums) = members.get(&cell.lane) {
            for (sum, classes) in sums {
                if *sum == cell.class || !classes.contains(&cell.class) {
                    continue;
                }
                // Already split by an earlier cell of this correction: its members are explicit.
                let Some(sum_rate) = entry.units.remove(sum) else {
                    continue;
                };
                for other in classes.iter().filter(|class| **class != cell.class) {
                    entry.units.entry(other.clone()).or_insert(sum_rate);
                }
                split.push((cell.lane.clone(), sum.clone()));
            }
        }
        entry.units.insert(cell.class.clone(), rate);
    }
    // A sum the amendment newly prices is recorded with its members (a card that records nothing
    // records every sum it prices as it enters the history, `with_sums_recorded`, these members
    // included). A split sum is no longer priced on its lane, so the entry records no members for
    // it. A card that recorded sums keeps its record (possibly empty: "recorded, none"), so a sum
    // installed later under one of its unit names never re-prices the amended entry.
    if let Some(recorded) = card.sums.as_mut() {
        for (lane, sum, classes) in priced {
            recorded.entry(lane).or_default().insert(sum, classes);
        }
        for (lane, sum) in split {
            if let Some(sums) = recorded.get_mut(&lane) {
                sums.remove(&sum);
                if sums.is_empty() {
                    recorded.remove(&lane);
                }
            }
        }
    }
}

#[cfg(test)]
#[must_use]
pub(crate) fn legacy_cells_onto(
    base: &busbar_kernel::config::card::RateCardFields,
    cells: &[(String, String, u64)],
    fee: Option<i64>,
) -> busbar_kernel::config::card::RateCardFields {
    let mut composed = base.composed().unwrap_or_default();
    // Every cell lands under its unit's name at its exact rate, as the card prices it.
    for (lane, class, nanos) in cells {
        composed.entry(lane.clone()).or_default().units.insert(
            class.clone(),
            busbar_kernel_ledger::cost::UnitRate::from_nanos(*nanos),
        );
    }
    let present = base.rate_card.is_some()
        || !base.plane_rate_cards.is_empty()
        || !base.plugin_rate_cards.is_empty()
        || !cells.is_empty();
    busbar_kernel::config::card::RateCardFields::from_composed(
        present.then_some(&composed),
        fee.unwrap_or(base.per_request_fee),
        base.plane_fees.clone(),
    )
}

#[cfg(test)]
/// **ONE CONFIG APPLY, JOURNALLED**: the card and the instant it took effect from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PriceTableApplied {
    /// The first instant the entry prices, in wall-clock milliseconds: zero for the opening entry,
    /// the apply's own instant for every later one.
    pub effective_from: u64,
    /// When the apply landed, in wall-clock milliseconds.
    pub appended_at: u64,
    /// The configuration generation that produced it.
    pub policy_epoch: u64,
    /// The card.
    pub form: PriceTableForm,
}

#[cfg(test)]
impl PriceTableApplied {
    #[cfg(test)]
    pub(crate) fn draft(&self) -> busbar_kernel_ledger::cost::PriceEntryDraft {
        busbar_kernel_ledger::cost::PriceEntryDraft {
            effective_from: self.effective_from,
            effective_until: None,
            rate_card: self.form.card(),
            appended_at: self.appended_at,
            author: busbar_kernel_ledger::cost::Author::Config {
                policy_epoch: self.policy_epoch,
            },
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        let form = &self.form;
        let mut body = busbar_kernel_wal::BodyWriter::new();
        body.text(RATE_CARD_APPLIED_TAG)
            .num(self.effective_from)
            .num(self.appended_at)
            .num(self.policy_epoch)
            .num(u64::from(form.present))
            .num(form.flat)
            .num(form.lanes.len() as u64);
        for lane in &form.lanes {
            body.text(lane);
        }
        body.num(form.cells.len() as u64);
        for (lane, class, nanos) in &form.cells {
            body.text(lane)
                .text(class)
                .num(u64::from(nanos.is_some()))
                .num(nanos.unwrap_or(0));
        }
        body.num(form.units.len() as u64);
        for (lane, class, nanos) in &form.units {
            body.text(lane).text(class).num(*nanos);
        }
        body.num(form.planes.len() as u64);
        for (plane, request, session) in &form.planes {
            body.text(plane).num(*request).num(*session);
        }
        body.finish()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_body(bytes: &[u8]) -> Option<PriceTableApplied> {
        let mut body = busbar_kernel_wal::BodyReader::new(bytes);
        if body.text()? != RATE_CARD_APPLIED_TAG {
            return None;
        }
        let effective_from = body.num()?;
        let appended_at = body.num()?;
        let policy_epoch = body.num()?;
        let present = match body.num()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let flat = body.num()?;
        let mut lanes = Vec::new();
        for _ in 0..body.num()? {
            lanes.push(body.text()?.to_string());
        }
        let mut cells = Vec::new();
        for _ in 0..body.num()? {
            let (lane, class) = (body.text()?.to_string(), body.text()?.to_string());
            let priced = body.num()?;
            let nanos = body.num()?;
            cells.push((lane, class, (priced == 1).then_some(nanos)));
        }
        let mut units = Vec::new();
        for _ in 0..body.num()? {
            units.push((
                body.text()?.to_string(),
                body.text()?.to_string(),
                body.num()?,
            ));
        }
        let mut planes = Vec::new();
        for _ in 0..body.num()? {
            planes.push((body.text()?.to_string(), body.num()?, body.num()?));
        }
        body.is_done().then_some(PriceTableApplied {
            effective_from,
            appended_at,
            policy_epoch,
            form: PriceTableForm {
                present,
                flat,
                lanes,
                cells,
                units,
                planes,
            },
        })
    }
}

#[cfg(test)]
pub(crate) enum JournalledPriceTable {
    Applied(PriceTableApplied),

    Amended(busbar_kernel_ledger::cost::PriceEntryDraft),

    Corrected(Correction, CorrectionBase),
}

/// **A SIGNED CORRECTION, AS CELLS OVER THE RATE CARD IN FORCE** (#79: a correction reprices
/// exactly its window and exactly the cells it names). The live verb and a restart's rebuild both
/// turn it into its history entry through [`Correction::draft_over`] alone, against the same
/// history prefix (the live append runs under the apply lock, so the chain's order is the
/// history's), so the rate card a restart rebuilds is the rate card the live node priced.
#[derive(Debug, Clone)]
pub struct Correction {
    /// Start of the corrected window, milliseconds, inclusive.
    pub effective_from: u64,
    /// End of the corrected window, milliseconds, exclusive; `None` is open-ended.
    pub effective_until: Option<u64>,
    /// When the correction was admitted, milliseconds.
    pub appended_at: u64,
    /// The signer and the digest of the reason.
    pub author: busbar_kernel_ledger::cost::Author,
    /// Every cell it names, at its corrected integer rate (a plane-qualified lane is that plane's).
    pub cells: Vec<(busbar_kernel_ledger::cost::LaneClass, u64)>,
    /// The per-request fee it names, minor units; `None` keeps every fee in force.
    pub fee: Option<i64>,
    /// The plane registry key whose own per-request fee `fee` is (ROOT-TERM-CUT: a plane's fee is
    /// its block's `fees.per_request`); `None`: `fee` is the flat rate card's (1.5.5's
    /// `per_request_fee:`).
    pub fee_plane: Option<String>,
}

impl Correction {
    /// The fee [`Self::fee`] corrects.
    fn fee_target(&self) -> busbar_kernel_ledger::cost::FeeTarget<'_> {
        match &self.fee_plane {
            Some(plane) => busbar_kernel_ledger::cost::FeeTarget::Plane(plane),
            None => busbar_kernel_ledger::cost::FeeTarget::Flat,
        }
    }

    /// Why the fee this correction names is no fee the rate card over its window holds: a flat fee
    /// on a rate card whose fees are its planes', or a plane the rate card holds nothing for.
    /// `None` when it names no fee, when the window has no sole rate card (refused as such), or
    /// when the rate card holds the fee.
    #[must_use]
    pub(crate) fn fee_refused(
        &self,
        view: busbar_kernel_ledger::cost::HistoryView<'_>,
    ) -> Option<busbar_kernel_ledger::cost::FeeRefused> {
        let fee = self.fee?;
        let base = view.sole_entry_over(self.effective_from, self.effective_until)?;
        base.rate_card().fee_corrected(self.fee_target(), fee).err()
    }

    /// [`Self::draft_through`] with a sum a cell names expanded through the installed sums (a
    /// store-less history records none).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn draft_over(
        &self,
        view: busbar_kernel_ledger::cost::HistoryView<'_>,
    ) -> Option<(CorrectionBase, busbar_kernel_ledger::cost::PriceEntryDraft)> {
        self.draft_through(view, &amendment_members(None, &self.cells))
    }

    /// This correction's entry over the sole rate card of its window, a card priced in classes: a
    /// cell naming one member of a sum corrects that class alone (the card already prices each
    /// member under its own class); a cell naming a sum of `members` sets every member the
    /// correction does not also name to the sum's rate ([`class_cells`], the rule
    /// [`cells_onto`] applies to the stored card).
    #[must_use]
    pub(crate) fn draft_through(
        &self,
        view: busbar_kernel_ledger::cost::HistoryView<'_>,
        members: &busbar_kernel::config::card::SumMembers,
    ) -> Option<(CorrectionBase, busbar_kernel_ledger::cost::PriceEntryDraft)> {
        let base = view.sole_entry_over(self.effective_from, self.effective_until)?;
        let rate_card = base
            .rate_card()
            .corrected(class_cells(&self.cells, members), None)?;
        // A flat fee equal to the one in force changes nothing (a record seals the flat fee of
        // every rate card it corrects, a current rate card's 0 included); any other fee lands on
        // what it names.
        let rate_card = match self.fee {
            Some(fee) if self.fee_plane.is_some() || fee.max(0) != rate_card.fee() => {
                rate_card.fee_corrected(self.fee_target(), fee).ok()?
            }
            _ => rate_card,
        };
        Some((
            CorrectionBase::Key {
                key: base.key(),
                rate_card_digest: base.rate_card().digest(),
            },
            busbar_kernel_ledger::cost::PriceEntryDraft {
                effective_from: self.effective_from,
                effective_until: self.effective_until,
                rate_card,
                appended_at: self.appended_at,
                author: self.author.clone(),
            },
        ))
    }

    #[cfg(test)]
    pub(crate) fn rebuild_over(
        &self,
        history: &busbar_kernel_ledger::cost::History,
        sealed_over: CorrectionBase,
    ) -> Result<busbar_kernel_ledger::cost::PriceEntryDraft, BaseMismatch> {
        match sealed_over {
            CorrectionBase::Key {
                key,
                rate_card_digest,
            } => self.rebuild_over_key(history, key, rate_card_digest),
            CorrectionBase::LegacyOrdinal { .. } => Err(BaseMismatch::MissingBase),
        }
    }

    #[cfg(test)]
    fn rebuild_over_key(
        &self,
        history: &busbar_kernel_ledger::cost::History,
        key: busbar_kernel_ledger::cost::EntryKey,
        rate_card_digest: [u8; 32],
    ) -> Result<busbar_kernel_ledger::cost::PriceEntryDraft, BaseMismatch> {
        let entry = history.entry(&key).ok_or(BaseMismatch::MissingBase)?;
        if entry.rate_card().digest() != rate_card_digest {
            return Err(BaseMismatch::BaseDigest);
        }
        let view = history.snapshot(key);
        let base = view
            .sole_entry_over(self.effective_from, self.effective_until)
            .ok_or(BaseMismatch::OtherBase(None))?;
        if base.key() != key {
            return Err(BaseMismatch::OtherBase(Some(base.key())));
        }
        self.draft_over(view)
            .map(|(_, draft)| draft)
            .ok_or(BaseMismatch::NoRateCardForCells)
    }

    #[cfg(test)]
    pub(crate) fn rebuild_from_original_chain(
        &self,
        history: &busbar_kernel_ledger::cost::History,
        sealed_over: CorrectionBase,
        original_keys: &[Option<busbar_kernel_ledger::cost::EntryKey>],
    ) -> Result<
        (
            busbar_kernel_ledger::cost::EntryKey,
            busbar_kernel_ledger::cost::PriceEntryDraft,
        ),
        BaseMismatch,
    > {
        let (key, digest) = match sealed_over {
            CorrectionBase::Key {
                key,
                rate_card_digest,
            } => (key, rate_card_digest),
            CorrectionBase::LegacyOrdinal {
                seq,
                rate_card_digest,
            } => {
                let key = usize::try_from(seq.get())
                    .ok()
                    .and_then(|at| original_keys.get(at))
                    .copied()
                    .flatten()
                    .ok_or(BaseMismatch::MissingBase)?;
                let view = history.current();
                let sole = view
                    .sole_entry_over(self.effective_from, self.effective_until)
                    .ok_or(BaseMismatch::OtherBase(None))?;
                if sole.key() != key {
                    return Err(BaseMismatch::OtherBase(Some(sole.key())));
                }
                (key, rate_card_digest)
            }
        };
        self.rebuild_over_key(history, key, digest)
            .map(|draft| (key, draft))
    }
}

/// The exact identity a correction was sealed over, or an explicitly legacy journal ordinal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorrectionBase {
    /// A fleet entry identity and the exact rate card sealed by the live correction.
    Key {
        /// The actual known history entry key.
        key: busbar_kernel_ledger::cost::EntryKey,
        /// The digest of its rate card.
        rate_card_digest: [u8; 32],
    },
    /// An old v3 record, resolved only through its original journal chain.
    #[cfg(test)]
    LegacyOrdinal {
        /// The original chain-local position, never a current fleet position.
        seq: busbar_kernel_ledger::cost::HistorySeq,
        /// The digest sealed by that old record.
        rate_card_digest: [u8; 32],
    },
}

impl std::fmt::Display for CorrectionBase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key { key, .. } => write!(f, "{key}"),
            #[cfg(test)]
            Self::LegacyOrdinal { seq, .. } => write!(f, "legacy ordinal {seq}"),
        }
    }
}

/// **A JOURNALLED SIGNED CORRECTION THE REBUILD REFUSED** (#79): the history a restart rebuilt does
/// not hold, at the correction's place on the chain, the entry the correction was sealed over.
/// Rebuilding it over whatever rate card prices its window now would reprice the window at a rate
/// rate card no operator signed, so it is not rebuilt. The refusal is a named restart finding
/// ([`crate::root::durability::JournalDisagreement::CorrectionRefused`]), as a set-aside amendment
/// record or a quarantined segment is, and never only a log line.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrectionRefused {
    /// Start of the refused correction's window, milliseconds.
    pub effective_from: u64,
    /// End of its window, milliseconds; `None` is open-ended.
    pub effective_until: Option<u64>,
    /// When it was admitted, milliseconds.
    pub appended_at: u64,
    /// The entry its record says it was sealed over.
    pub sealed_over: CorrectionBase,
    /// What the rebuilt history holds instead.
    pub cause: BaseMismatch,
}

/// How the rebuilt history fails a correction's [`CorrectionBase`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseMismatch {
    /// The rebuilt history holds no entry at the base's number when the correction is reached: an
    /// entry the live node priced under never reached the chain ahead of the correction.
    MissingBase,
    /// The window resolves to another entry, or to no single one (`None`).
    OtherBase(Option<busbar_kernel_ledger::cost::EntryKey>),
    /// The base entry is there, and holds a card other than the one the correction was sealed over.
    BaseDigest,
    /// The base matches, and a named cell still has no present card to land on.
    NoRateCardForCells,
}

#[cfg(test)]
impl std::fmt::Display for CorrectionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let window = match self.effective_until {
            Some(until) => format!("[{}, {until})", self.effective_from),
            None => format!("[{}, open)", self.effective_from),
        };
        let base = self.sealed_over;
        write!(
            f,
            "the signed rate correction over {window}, admitted at {}, is REFUSED and not rebuilt: ",
            self.appended_at
        )?;
        match self.cause {
            BaseMismatch::MissingBase => write!(
                f,
                "the rebuilt history holds no entry {base}, the entry it was sealed over"
            ),
            BaseMismatch::OtherBase(Some(seq)) => write!(
                f,
                "its window resolves to entry {seq}, not entry {base}, the entry it was sealed over"
            ),
            BaseMismatch::OtherBase(None) => write!(
                f,
                "no single entry prices its window, and it was sealed over entry {base}"
            ),
            BaseMismatch::BaseDigest => write!(
                f,
                "entry {base} holds a card other than the one it was sealed over"
            ),
            BaseMismatch::NoRateCardForCells => write!(
                f,
                "a cell it names has no present card to land on over entry {base}"
            ),
        }
    }
}

/// Why [`RootHistory::amend`] appended nothing.
#[derive(Debug)]
pub enum AmendRefused<E> {
    /// No history yet: no opening entry a correction could out-rank.
    NoHistory,
    /// No single rate card prices the whole window, or a named cell has no present rate card to
    /// land on.
    NoSolePriceTable,
    /// The supplied base no longer prices the entire window in the durable history.
    StaleBase,
    /// The fee it names is no fee the rate card over its window holds (ROOT-TERM-CUT): a flat fee
    /// on a rate card whose request fees are its planes' (name the `plane`), or a plane the rate
    /// rate card holds nothing for.
    Fee(busbar_kernel_ledger::cost::FeeRefused),
    /// The boundary that would cut inside a metering row (#32,
    /// [`busbar_kernel_ledger::cost::HistoryView::correction_cut`]).
    CutsRow(u64),
    /// The seal (the durable record written ahead of the append) refused.
    Seal(E),
    /// The store-kept history refused the entry (a pending entry, a far-future head, an open-ended
    /// amend, or the store's first-attempt refusal).
    Store(String),
    /// A cell names a unit that is no unit of its lane ([`unknown_unit`]): neither a class the
    /// rate card over the window names there, nor a class or sum the lane's plane declares.
    UnknownUnit {
        /// The cell's rate card key.
        lane: String,
        /// The unit it names.
        class: String,
    },
}

#[cfg(test)]
pub(crate) struct RestoredHistory {
    pub(crate) history: busbar_kernel_ledger::cost::History,
    write: Vec<PriceTableApplied>,
    next_epoch: u64,
    newest: Option<PriceTableForm>,
    refused: Vec<CorrectionRefused>,
}

#[cfg(test)]
pub(crate) fn journalled_rate_cards(
    records: &[busbar_kernel_wal::JournalRecord],
) -> Vec<JournalledPriceTable> {
    records
        .iter()
        .filter(|r| r.class == busbar_kernel_wal::RecordClass::Policy)
        .filter_map(|r| {
            PriceTableApplied::from_body(&r.body)
                .map(JournalledPriceTable::Applied)
                .or_else(|| journalled_amendment(&r.body))
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn journalled_rate_cards_at(
    records: &[busbar_kernel_wal::JournalRecord],
) -> Vec<(u64, Vec<u8>, JournalledPriceTable)> {
    records
        .iter()
        .filter(|r| r.class == busbar_kernel_wal::RecordClass::Policy)
        .filter_map(|r| {
            PriceTableApplied::from_body(&r.body)
                .map(JournalledPriceTable::Applied)
                .or_else(|| journalled_amendment(&r.body))
                .map(|card| (r.node_seq, r.body.clone(), card))
        })
        .collect()
}

#[cfg(test)]
fn journalled_amendment(body: &[u8]) -> Option<JournalledPriceTable> {
    let amendment = crate::root::units_admin::amendment_from_body(body)?;
    let author = busbar_kernel_ledger::cost::Author::Amend {
        reason_hash: amendment.reason_hash,
    };

    let cells = amendment.rates.iter().filter_map(|(lane, class, nanos)| {
        nanos.map(|nanos| {
            (
                busbar_kernel_ledger::cost::LaneClass::new(lane.as_str(), class.as_str()),
                nanos,
            )
        })
    });
    if let Some(sealed_over) = amendment.sealed_over {
        return Some(JournalledPriceTable::Corrected(
            Correction {
                effective_from: amendment.effective_from,
                effective_until: amendment.effective_until,
                appended_at: amendment.amended_at_ms,
                author,
                cells: cells.collect(),
                fee: Some(amendment.sealed_fee),
                fee_plane: None,
            },
            sealed_over,
        ));
    }
    Some(JournalledPriceTable::Amended(
        busbar_kernel_ledger::cost::PriceEntryDraft {
            effective_from: amendment.effective_from,
            effective_until: amendment.effective_until,
            rate_card: busbar_kernel_ledger::cost::RateCard::from_nano_rates(
                cells,
                amendment.sealed_fee,
            ),
            appended_at: amendment.amended_at_ms,
            author,
        },
    ))
}

impl busbar_kernel::rate_apply::RateEpoch for PriceTableRepricer {
    fn era_at(&self, at_ms: u64) -> busbar_kernel_ledger::cost::RawRateEra {
        busbar_kernel::rate_apply::RateEpoch::era_at(&*ROOT_RATE_CARD, at_ms)
    }

    fn effective_from_at(&self, at_ms: u64) -> u64 {
        busbar_kernel::rate_apply::RateEpoch::effective_from_at(&*ROOT_RATE_CARD, at_ms)
    }

    fn history(&self) -> Option<Arc<busbar_kernel_ledger::cost::History>> {
        ROOT_RATE_CARD.history()
    }
}

impl busbar_kernel::rate_apply::RateEpoch for RootHistory {
    fn era_at(&self, at_ms: u64) -> busbar_kernel_ledger::cost::RawRateEra {
        let history = self
            .rate_card_store()
            .and_then(|store| store.node_history())
            .or_else(|| self.history());
        let Some(history) = history else {
            return busbar_kernel_ledger::cost::RawRateEra::legacy(0);
        };
        history.current().entry_at(at_ms).map_or_else(
            || busbar_kernel_ledger::cost::RawRateEra::legacy(0),
            |entry| {
                busbar_kernel_ledger::cost::RawRateEra::entry(
                    entry.effective_from(),
                    entry.key().id(),
                )
            },
        )
    }

    fn effective_from_at(&self, at_ms: u64) -> u64 {
        busbar_kernel::rate_apply::RateEpoch::era_at(self, at_ms).effective_from
    }

    fn history(&self) -> Option<Arc<busbar_kernel_ledger::cost::History>> {
        RootHistory::history(self)
    }
}

#[cfg(any(test, distribution_root))]
pub(crate) fn install_rate_card_repricer() {}

/// The admission unit, standing at the in-flight table's arrival door.
///
/// The kernel's in-flight table takes a `&dyn ArrivalDoor` and, until this existed, the only
/// implementor in the tree was a test double — which made "a hold cannot exist without the unit's
/// own token" true everywhere except in the one place that mattered. The binding is a delegation
/// and nothing else: the kernel's door exports the constructor, and a root that computed
/// anything here would be a root deciding what a unit is for.
#[derive(Debug, Default, Clone, Copy)]
pub struct AdmissionDoor;

impl ArrivalDoor for AdmissionDoor {
    fn arrival_hold(&self, principal: PrincipalId, token: &Grant<Admittance>) -> Hold {
        busbar_kernel::door::arrival_hold(principal, token)
    }
}

pub type VerbStoreHandle =
    Option<Arc<dyn busbar_kernel::persistence::recovery_api::Store + Send + Sync>>;

pub(crate) struct ProductionUnits {
    pub auth_bindings: auth_bindings::AuthBindings,

    #[cfg(test)]
    pub arrival_door: AdmissionDoor,

    pub durability: Arc<Mutex<crate::root::durability::Durability>>,

    pub admin: crate::root::units_admin::AdminBinding,

    pub store: VerbStoreHandle,

    pub admin_token: busbar_contract::caps::Grant<busbar_contract::caps::AdminVerb>,
}

impl ProductionUnits {
    #[cfg(test)]
    #[must_use]
    pub fn new(
        kernel: &busbar_kernel::teller::Kernel,
        durability: crate::root::durability::Durability,
        admin: crate::root::units_admin::AdminBinding,
        store: VerbStoreHandle,
    ) -> Self {
        ProductionUnits::new_sharing(kernel, Arc::new(Mutex::new(durability)), admin, store)
    }

    #[must_use]
    pub(crate) fn new_sharing(
        kernel: &busbar_kernel::teller::Kernel,
        durability: Arc<Mutex<crate::root::durability::Durability>>,
        admin: crate::root::units_admin::AdminBinding,
        store: VerbStoreHandle,
    ) -> Self {
        ProductionUnits {
            auth_bindings: auth_bindings::AuthBindings::without_directory(),
            #[cfg(test)]
            arrival_door: AdmissionDoor,
            durability,
            admin,
            store,

            admin_token: kernel.admin_token(),
        }
    }

    #[cfg(test)]
    pub(crate) async fn admin_only(
        dispatch: Arc<dyn crate::root::units_admin::AdminDispatch>,
        door: crate::root::units_admin::AdminDoorFn,
    ) -> Self {
        use busbar_kernel::persistence::journal::{BufferBudget, RuntimeJournal};
        let core = crate::root::real_store::core().await;
        let budget = BufferBudget {
            records: 8192,
            bytes: 16 * 1024 * 1024,
        };
        let journal = RuntimeJournal::open(core, 1, budget)
            .await
            .expect("native admin fixture journal");
        let book = crate::root::durability::node_book(journal, budget)
            .await
            .expect("native admin fixture book");
        ProductionUnits::admin_only_sharing(dispatch, door, book.durability, None)
    }

    #[must_use]
    pub(crate) fn admin_over_book(
        dispatch: Arc<dyn crate::root::units_admin::AdminDispatch>,
        door: crate::root::units_admin::AdminDoorFn,
        book: &crate::root::durability::NodeBook,
    ) -> Self {
        ProductionUnits::admin_only_sharing(
            dispatch,
            door,
            Arc::clone(&book.durability),
            book.verb_store.clone(),
        )
    }

    #[must_use]
    pub(crate) fn admin_only_sharing(
        dispatch: Arc<dyn crate::root::units_admin::AdminDispatch>,
        door: crate::root::units_admin::AdminDoorFn,
        durability: Arc<Mutex<crate::root::durability::Durability>>,
        store: VerbStoreHandle,
    ) -> Self {
        let kernel = new_kernel();
        let mut units = ProductionUnits::new_sharing(
            &kernel,
            Arc::clone(&durability),
            crate::root::units_admin::AdminBinding::new(dispatch, door),
            store,
        );

        units.admin.amendments = Some(Arc::new(crate::root::units_admin::AmendmentJournal::new(
            Arc::clone(&durability),
            kernel.durability_token(),
        )));
        units.admin.audit = Some(Arc::new(crate::root::units_admin::NodeAudit::new(
            durability,
        )));
        units
    }

    #[must_use]
    pub(crate) fn with_auth_bindings(mut self, bindings: auth_bindings::AuthBindings) -> Self {
        self.auth_bindings = bindings;
        self
    }
}

#[cfg(test)]
#[path = "tests/kernel.rs"]
mod tests;
