// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::path::PathBuf;

use busbar_contract::caps::{DurabilityLost, DurableWrite, Grant, StepName};
use busbar_kernel_audit::{
    from_journal_body, journal_body, AuditChain, AuditInputs, AuditKeySet, AuditRecord,
    AuditVerifyingKey, KeyError,
};
use busbar_kernel_wal::{BodyReader, BodyWriter, Entry, JournalRecord, RecordClass};

use busbar_kernel::persistence::journal::runtime::StagedRun;
use busbar_kernel::persistence::journal::runtime::{BufferBudget, RuntimeJournal};
use std::sync::Arc;

#[cfg(test)]
#[path = "../tests/store_scan_prefetch.rs"]
mod native_scan_tests;

#[cfg(test)]
#[path = "../tests/audit_group_atomic.rs"]
mod native_audit_group_atomic;
#[cfg(test)]
#[path = "../tests/audit_group_lane.rs"]
mod native_audit_group_lane;

pub(crate) mod boot_jobs;
// UNWIRE: no custody sink is attached at boot; the sinks remain for their tests until D1 deletes them.
#[cfg(test)]
mod unit_checkpoint;
#[cfg(test)]
mod unit_checkpoint_audit;
#[cfg(test)]
mod usage_recovery;
#[cfg(test)]
pub(crate) use unit_checkpoint::unit_checkpoint_sink;
#[cfg(test)]
pub(crate) use unit_checkpoint_audit::RunningAudit;
// The capture side borrows its own mirror (`plane_node::SelectedIdentityFacts`); outside this
// module only the tests name the owned record, as they do `RunningAudit`.
#[cfg(test)]
pub(crate) use unit_checkpoint_audit::{CapturedDelegate, SelectedAuditIdentity};
#[cfg(test)]
pub(crate) use usage_recovery::usage_recovery_sink;

mod store_identity;
pub(crate) use store_identity::{host_identity, take_node};
#[cfg(test)]
pub(crate) use store_identity::{stored_keyset, BootIdentity};

pub(crate) use store_identity::walk_stored_chains;

mod amend;

pub(crate) use amend::bind_amendments;

pub(crate) use amend::verify_held;

mod audit;

pub(crate) use audit::{AuditWindowAt, FrozenNativeAudit, LineIdentity, NativeStagedAudit};

mod audit_page;

pub(crate) mod audit_services;
pub(crate) mod core_audit;
pub(crate) mod money_tails;
pub(crate) mod notary;
pub(crate) mod predecessor;
pub(crate) mod response_intent;
pub(crate) mod restart_seal;
pub(crate) mod signer;
pub(crate) use notary::HeadFeed;

mod ring;
pub(crate) use ring::AuditRing;

mod recovery;
pub(crate) use recovery::{node_verb_store, record_store_restore, report_operator_breaks};

mod plugin_floor;
pub(crate) use plugin_floor::{
    check_prepared_candidate as check_prepared_plugin_floor_candidate, hold as hold_plugin_floor,
    prepare_candidate as prepare_plugin_floor_candidate,
};

pub(crate) const AUDIT_RING: usize = 1_024;

/// PULSED WHEN A RUN OF AUDIT RECORDS IS CONFIRMED: the one `Notify` a `/records?wait=` read
/// sleeps on (ADMIN-API-1.6 §3.3, V7). A pulse wakes only the reads waiting at that moment, so a
/// read arms its wait before it looks for records.
pub(crate) fn records_pulse() -> &'static tokio::sync::Notify {
    static PULSE: std::sync::LazyLock<tokio::sync::Notify> =
        std::sync::LazyLock::new(tokio::sync::Notify::new);
    &PULSE
}

/// The accepted journal configuration. Persistence is always owned by the configured Store.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct DurabilityConfig {
    /// The legacy data directory, accepted for compatibility and never opened by these builders.
    pub data_dir: Option<PathBuf>,
}

pub struct Durability {
    pub journal: Arc<RuntimeJournal>,

    pub record: AuditChain,

    audit_ring: AuditRing,

    pub audit_findings: Vec<String>,

    pub incarnation: u64,

    pub restart_findings: Vec<String>,

    pub voided_claims: Vec<String>,

    amendments_through: Option<u64>,

    history_budget: BufferBudget,
    page_index: Arc<audit_page::PageIndex>,

    resumed: bool,

    /// THE NOTARY'S HEAD FEED (SEALING-FIX §3.2): every staged line is published here under this
    /// book's lock, so the notary reads the head without taking it.
    pub(crate) head: Arc<HeadFeed>,

    /// THE RECORDS READ AT REOPEN, kept only until the own-node restart seal walks them
    /// ([`restart_seal::prepare_own_node`], SEALING-FIX §3.6.1: "no extra store read"), then taken.
    boot_records: Vec<JournalRecord>,
}

impl Durability {
    /// The retained audit ring: the newest <= `AUDIT_RING` sealed records, oldest first.
    #[must_use]
    pub(crate) fn audit_records(&self) -> &[AuditRecord] {
        self.audit_ring.as_slice()
    }

    /// Test-only: in-place mutation of the visible ring window (tamper proofs).
    #[cfg(test)]
    pub(crate) fn audit_records_mut_for_tamper_test(&mut self) -> &mut [AuditRecord] {
        self.audit_ring.window_mut_for_tamper_test()
    }

    /// Test-only: remove ring records in place (tamper-by-removal proofs).
    #[cfg(test)]
    pub(crate) fn retain_audit_for_tamper_test(&mut self, f: impl FnMut(&AuditRecord) -> bool) {
        self.audit_ring.retain_for_tamper_test(f);
    }
}

pub type ChainRead = std::io::Result<Result<Vec<JournalRecord>, busbar_kernel_wal::JournalBreak>>;

pub(crate) struct ChainAt {
    journal: Arc<RuntimeJournal>,
    budget: BufferBudget,
    through: u64,
}
impl ChainAt {
    pub async fn read(self) -> ChainRead {
        // `read_node_walk` already verifies the retained originals from their replay base.
        // Rechecking them as genesis would reject every legitimate Ephemeral cut.
        Ok(Ok(self.read_walk().await?.rows))
    }

    pub(crate) async fn read_walk(
        self,
    ) -> std::io::Result<busbar_kernel::persistence::journal::NodeRecords> {
        let mut records = self
            .journal
            .read_node_walk(self.journal.node(), self.budget)
            .await
            .map_err(|error| {
                std::io::Error::other(format!("native journal read failed: {error:?}"))
            })?;
        records.rows.retain(|record| record.node_seq < self.through);
        Ok(records)
    }
    fn store(&self) -> Option<&str> {
        None
    }
}

fn unreadable_in(store: Option<&str>, e: &std::io::Error) -> String {
    match store {
        Some(store) => format!("the journal could not be read back from the store `{store}`: {e}"),
        None => format!("the journal could not be read back: {e}"),
    }
}

impl std::fmt::Debug for Durability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Durability")
            .field("node", &self.journal.node())
            .field("pending", &self.journal.pending_records())
            .finish_non_exhaustive()
    }
}

impl Durability {
    #[cfg(test)]
    #[must_use]
    pub fn on_disk(&self) -> bool {
        false
    }
    #[must_use]
    pub(crate) fn keeps_chain(&self) -> bool {
        self.resumed
    }
    pub async fn chain(&self) -> ChainRead {
        self.chain_at().read().await
    }
    #[must_use]
    pub(crate) fn chain_at(&self) -> ChainAt {
        ChainAt {
            journal: self.journal.clone(),
            budget: self.history_budget,
            through: self.journal.next_seq(),
        }
    }
    pub(crate) fn unreadable(&self, e: &std::io::Error) -> String {
        unreadable_in(None, e)
    }
    #[must_use]
    pub(crate) fn runtime_journal(&self) -> Arc<RuntimeJournal> {
        self.journal.clone()
    }
    #[must_use]
    pub(crate) fn stored_walk_inputs(
        &self,
    ) -> (Arc<RuntimeJournal>, u64, AuditKeySet, BufferBudget) {
        (
            self.journal.clone(),
            self.journal.node(),
            keyset_of(&self.record),
            self.history_budget,
        )
    }
    #[cfg(test)]
    #[must_use]
    pub(crate) fn durable_in_store(&self) -> bool {
        true
    }
    #[cfg(test)]
    pub(crate) fn stage_entries(&self, entries: &[Entry]) -> Result<Arc<StagedRun>, String> {
        self.journal
            .stage_run(entries)
            .map_err(|error| format!("native journal stage failed: {error:?}"))
    }
    #[cfg(test)]
    pub(crate) async fn journal_claim(
        book: &Arc<std::sync::Mutex<Self>>,
        claim: ClaimBalance,
        stamp: ClaimStamp,
        token: &Grant<DurableWrite>,
        at: StepName,
    ) -> Result<Arc<StagedRun>, DurabilityLost> {
        let (journal, run) = {
            let book = book.lock().unwrap_or_else(|poison| poison.into_inner());
            let record = ClaimRecord {
                taken: ClaimTaken {
                    claim: claim.claim,
                    key: claim.key,
                    window: claim.window,
                    incarnation: book.incarnation,
                    wall: stamp.wall,
                    mono: stamp.mono,
                },
                voided: false,
            };
            let entry =
                Entry::new(RecordClass::Transaction, record.body()).at(stamp.wall, stamp.mono);
            let run = book
                .journal
                .stage_run(&[entry])
                .map_err(|_| DurabilityLost::observed(token, at))?;
            (book.journal.clone(), run)
        };
        journal
            .confirm(&run)
            .await
            .map_err(|_| DurabilityLost::observed(token, at))?;
        Ok(run)
    }
    async fn void_claims(&mut self, unheld: Vec<ClaimTaken>) -> Result<(), std::io::Error> {
        for taken in unheld {
            let record = ClaimRecord {
                taken,
                voided: true,
            };
            let entry = Entry::new(RecordClass::Transaction, record.body())
                .at(record.taken.wall, record.taken.mono);
            let run = self
                .journal
                .stage_run(&[entry])
                .map_err(native_open_error)?;
            loop {
                use busbar_contract::persistence::Failure;
                use busbar_kernel::persistence::journal::RuntimeError;
                match self.journal.confirm(&run).await {
                    Ok(()) => break,
                    Err(RuntimeError::Pending)
                    | Err(RuntimeError::Backend(Failure::Unavailable | Failure::Overloaded)) => {
                        // The native owner retains this exact candidate. Keep
                        // the local run and Durability alive; never stage a
                        // replacement void after an uncertain confirmation.
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                    Err(error) => return Err(native_open_error(error)),
                }
            }
            self.voided_claims.push(record.taken.claim);
        }
        Ok(())
    }
}

#[must_use]
pub(crate) fn keyset_of(chain: &AuditChain) -> AuditKeySet {
    let mut keys = AuditKeySet::new();
    if let Some(key) = chain
        .public_key_hex()
        .and_then(|hex| AuditVerifyingKey::from_hex(&hex).ok())
    {
        keys.insert(key);
    }
    keys
}

const CLAIM_TAKEN: &str = "claim.taken";

const CLAIM_VOIDED: &str = "claim.voided";

/// The balance a claim is journalled on: its bucket, its dimension and its scope as a tag and a
/// name each, and the window. Plain fields: the record's bytes, as every build since the claim
/// record was introduced has written them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaimKey {
    /// The bucket.
    pub bucket: String,
    /// The dimension's tag and its class name (empty but for a class dimension).
    pub dimension: (u64, String),
    /// The scope's tag and its member group name (empty but for a member group scope).
    pub scope: (u64, String),
}

#[cfg(test)]
/// What a claim is taken as: the claim itself, the balance and the window it is journalled on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaimBalance {
    /// The claim — the idempotency key.
    pub claim: String,
    /// The balance.
    pub key: ClaimKey,
    /// The window.
    pub window: u64,
}

#[cfg(test)]
/// When a claim was taken: whole seconds, and the node's monotonic reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClaimStamp {
    /// Whole seconds.
    pub wall: u64,
    /// The node's monotonic clock.
    pub mono: u64,
}

/// An idempotency claim a unit took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaimTaken {
    /// The claim — the idempotency key.
    pub claim: String,
    /// The balance.
    pub key: ClaimKey,
    /// The window.
    pub window: u64,
    /// Which boot of this node's journal took it.
    pub incarnation: u64,
    /// The unit's arrival, whole seconds.
    pub wall: u64,
    /// The unit's arrival on the node's monotonic clock.
    pub mono: u64,
}

/// A claim's record: taken, or voided at recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimRecord {
    taken: ClaimTaken,
    voided: bool,
}

impl ClaimRecord {
    fn body(&self) -> Vec<u8> {
        let mut body = BodyWriter::new();
        body.text(if self.voided {
            CLAIM_VOIDED
        } else {
            CLAIM_TAKEN
        });
        body.num(self.taken.incarnation);
        let key = &self.taken.key;
        body.text(&key.bucket);
        body.num(key.dimension.0);
        body.text(&key.dimension.1);
        body.num(key.scope.0);
        body.text(&key.scope.1);
        body.num(self.taken.window);
        body.text(&self.taken.claim);
        body.finish()
    }

    fn from_record(record: &JournalRecord) -> Option<ClaimRecord> {
        if record.class != RecordClass::Transaction {
            return None;
        }
        let mut body = BodyReader::new(&record.body);
        let tag = body.text()?;
        if tag != CLAIM_TAKEN && tag != CLAIM_VOIDED {
            return None;
        }
        let incarnation = body.num()?;
        let bucket = body.text()?.to_string();
        let dimension = (body.num()?, body.text()?.to_string());
        let scope = (body.num()?, body.text()?.to_string());
        let window = body.num()?;
        let claim = body.text()?.to_string();
        body.is_done().then_some(ClaimRecord {
            taken: ClaimTaken {
                claim,
                key: ClaimKey {
                    bucket,
                    dimension,
                    scope,
                },
                window,
                incarnation,
                wall: record.wall,
                mono: record.mono,
            },
            voided: tag == CLAIM_VOIDED,
        })
    }
}

fn open_claims(records: &[JournalRecord]) -> (Vec<ClaimTaken>, u64) {
    let mut open: Vec<ClaimTaken> = Vec::new();
    let mut incarnation = 0;
    for claim in records.iter().filter_map(ClaimRecord::from_record) {
        incarnation = incarnation.max(claim.taken.incarnation);
        if claim.voided {
            open.retain(|taken| *taken != claim.taken);
        } else {
            open.push(claim.taken);
        }
    }
    (open, incarnation)
}

pub(crate) fn audit_body(
    record: &AuditRecord,
) -> Result<Vec<u8>, busbar_kernel_audit::FieldTooLong> {
    journal_body(record)
}

fn audit_entry(record: &AuditRecord) -> Result<Entry, busbar_kernel_audit::FieldTooLong> {
    Ok(Entry::new(RecordClass::Transaction, audit_body(record)?)
        .at(record.wall, record.mono)
        .under(record.controls.lease_epoch, record.controls.policy_epoch))
}

pub(crate) fn decode_audit(record: &JournalRecord) -> Result<Option<AuditRecord>, String> {
    if record.class != RecordClass::Transaction {
        return Ok(None);
    }
    from_journal_body(&record.body, &busbar_kernel::Registration::meter_class)
}

pub struct NodeBook {
    pub(crate) response_intents: Option<Arc<response_intent::ResponseIntentService>>,
    pub durability: Arc<std::sync::Mutex<Durability>>,
    pub runtime_journal: Arc<RuntimeJournal>,
    pub node_lease: Option<Arc<busbar_kernel::persistence::boot_identity::NodeLease>>,
    pub verb_store: crate::root::kernel::VerbStoreHandle,
    /// The signer threads and the notary (SEALING-FIX §3.3); `None` on a keyless book.
    pub audit: Option<Arc<audit_services::AuditServices>>,
    /// THE SWITCH: the cold-read state boot hydrate returned (`None` once main took it for
    /// [`run_cold_reads`], and on a test book).
    pub cold_reads: Option<busbar_kernel::governance::batch::ColdReads>,
}
impl NodeBook {
    #[cfg(test)]
    pub(crate) fn runtime_journal(&self) -> Arc<RuntimeJournal> {
        self.runtime_journal.clone()
    }
}

fn native_open_error(error: impl std::fmt::Debug) -> std::io::Error {
    std::io::Error::other(format!("native journal: {error:?}"))
}

#[cfg(test)]
/// The root opens one native owner and shares this exact Arc with every
/// journal-writing service. There is no legacy shipper or second live sealer.
pub(crate) async fn node_book(
    journal: Arc<RuntimeJournal>,
    history_budget: BufferBudget,
) -> Result<NodeBook, std::io::Error> {
    let durability = build_on_store(
        &DurabilityConfig::default(),
        journal.node(),
        journal.clone(),
        None,
        history_budget,
    )
    .await?;
    Ok(NodeBook {
        response_intents: None,
        durability: Arc::new(std::sync::Mutex::new(durability)),
        runtime_journal: journal,
        node_lease: None,
        verb_store: None,
        audit: None,
        cold_reads: None,
    })
}

/// THE SWITCH (point 1 (f)): the per-tick cold read of other nodes' spend (soft budgets), on the
/// control runtime: each tick is ONE `cold_read_tick` (at most one facade read per tracked bucket
/// that is due), every `advanced.usage_flush_interval_ms` (read on each wait, as the governance
/// tick does). No listener or data worker calls it, so nothing on a request touches the store.
/// Near-cap is not used as a trigger here (`near_cap` false): a bucket nobody touched is still
/// read every `ColdReadPolicy::refresh_ticks` ticks, which bounds how stale others' spend can be.
/// Ends on shutdown; the cold read carries no money of this node's, so ending it loses nothing.
///
/// Each tick first tracks every bucket budgeted since boot (a new group or key:
/// `GovState::track_budgeted`, against the cost scheme of the generation `app` serves while it
/// serves this governance), so such a bucket is read fleet-wide from that tick, not per node until
/// a restart (designer 1A-SWITCH bar 2).
pub(crate) async fn run_cold_reads(
    governance: Arc<busbar_kernel::governance::GovState>,
    mut reads: busbar_kernel::governance::batch::ColdReads,
    app: Arc<busbar_kernel::state::AppHandle>,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
) {
    let policy = busbar_kernel::governance::batch::ColdReadPolicy::default();
    loop {
        let interval =
            std::time::Duration::from_millis(busbar_kernel::limits::usage_flush_interval_ms());
        tokio::select! {
            _ = tokio::time::sleep(interval) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs());
                {
                    let snapshot = app.load();
                    if snapshot
                        .governance
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &governance))
                    {
                        governance.track_budgeted(&mut reads, &snapshot.cost);
                    }
                }
                let tick = governance
                    .cold_read_tick(&mut reads, policy, |_, _| false, now)
                    .await;
                if !tick.failed.is_empty() {
                    tracing::debug!(
                        read = tick.read,
                        merged = tick.merged,
                        failed = tick.failed.len(),
                        "cold read tick: some buckets retried next tick"
                    );
                }
            }
            _ = shutdown.recv() => break,
        }
    }
}

pub(crate) async fn build_on_store(
    _cfg: &DurabilityConfig,
    node: u64,
    journal: Arc<RuntimeJournal>,
    cards: Option<&'static crate::root::kernel::RootHistory>,
    history_budget: BufferBudget,
) -> Result<Durability, std::io::Error> {
    if journal.node() != node {
        return Err(native_open_error("journal node identity differs"));
    }
    let page_index = Arc::new(audit_page::PageIndex::new(history_budget));
    let records = journal
        .indexed_records(history_budget, page_index.clone())
        .await
        .map_err(native_open_error)?;
    let mut durability = Durability {
        journal,
        record: AuditChain::new().sealing_as(node),
        audit_ring: AuditRing::new(),
        page_index,
        audit_findings: Vec::new(),
        incarnation: 0,
        restart_findings: Vec::new(),
        voided_claims: Vec::new(),
        amendments_through: None,
        history_budget,
        resumed: true,
        head: Arc::new(HeadFeed::default()),
        boot_records: Vec::new(),
    };
    let mut findings = Vec::new();
    if let Some(cards) = cards {
        cards
            .rebuild_from_chain(&mut durability, Some(&records))
            .await
            .map_err(|error| native_open_error(error.to_string()))?;
    }
    let heads = durability
        .journal
        .audit_heads()
        .await
        .map_err(native_open_error)?;
    durability
        .resume_audit(&records, heads)
        .map_err(native_open_error)?;
    findings.extend(
        durability
            .audit_findings
            .iter()
            .map(|why| format!("audit chain: {why}")),
    );
    let (open, claimed) = open_claims(&records);
    let audited = durability
        .audit_records()
        .iter()
        .map(|record| record.what.incarnation)
        .max()
        .unwrap_or(0);
    durability.incarnation = claimed
        .max(audited)
        .checked_add(1)
        .ok_or_else(|| native_open_error("journal incarnation exhausted"))?;
    durability.void_claims(open).await?;
    findings.dedup();
    durability.restart_findings = findings;
    durability.boot_records = records;
    Ok(durability)
}

#[cfg(test)]
pub(crate) use audit::tests::Scratch;

#[cfg(test)]
#[path = "../tests/durability.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "../tests/ring_front_eviction.rs"]
mod ring_front_eviction;

#[cfg(test)]
#[path = "../tests/durability_boot_reads.rs"]
mod boot_reads;

#[cfg(test)]
#[path = "../tests/durability_reads_unlocked.rs"]
mod reads_unlocked;

#[cfg(test)]
#[path = "../tests/durability_notary.rs"]
mod notary_tests;

#[cfg(test)]
#[path = "../tests/durability_signer.rs"]
mod signer_tests;

#[cfg(test)]
#[path = "../tests/response_intent.rs"]
pub(crate) mod response_intent_tests;
