// SPDX-License-Identifier: Apache-2.0
//! Checkpoint consumers exercise the native signed Store owner. Faults enter through the
//! existing deployment audit boundary; no alternate checkpoint persistence exists here.
use super::{StoreUnitCheckpoints, UnitCheckpointAudit, UnitCheckpointEvidence};
use crate::governance::unit_checkpoint::UnitCheckpoint;
use crate::governance::{GovState, RecordStoreError, RecordStoreResult};
use crate::persistence::journal::runtime::{BufferBudget, Carried, RuntimeJournal};
use busbar_kernel_audit::{AuditKeySet, AuditSigningKey, AuditVerifyingKey};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex, Weak,
};

pub(crate) struct Audit {
    key: AuditSigningKey,
    pub(crate) refuse_sign: AtomicBool,
    pub(crate) refuse_remove: AtomicBool,
    pub(crate) signed: AtomicUsize,
    pub(crate) confirmed: AtomicUsize,
    pub(crate) attempted: Mutex<Vec<UnitCheckpoint>>,
    pub(crate) stale: Mutex<Option<Weak<GovState>>>,
}
#[async_trait::async_trait]
impl UnitCheckpointAudit for Audit {
    fn keys(&self) -> AuditKeySet {
        let mut keys = AuditKeySet::new();
        keys.insert(AuditVerifyingKey::from_hex(&self.key.public_key_hex()).unwrap());
        keys
    }
    async fn sign_checkpoints(&self, bodies: &[&[u8]]) -> RecordStoreResult<Vec<Vec<u8>>> {
        for body in bodies {
            let mut reader = busbar_kernel_wal::BodyReader::new(body);
            reader.text().unwrap();
            self.attempted
                .lock()
                .unwrap()
                .push(busbar_contract::json::parse(reader.bytes().unwrap()).unwrap());
        }
        if self.refuse_sign.load(Ordering::SeqCst) {
            return Err(RecordStoreError::fixed(
                "checkpoint signing held for inspection",
            ));
        }
        self.signed.fetch_add(bodies.len(), Ordering::SeqCst);
        Ok(bodies
            .iter()
            .map(|body| self.key.sign_checkpoint_body(body))
            .collect())
    }
    async fn confirm(
        &self,
        snapshot: &UnitCheckpoint,
        _: Option<Carried>,
    ) -> RecordStoreResult<()> {
        if self.refuse_remove.load(Ordering::SeqCst) {
            return Err(RecordStoreError::fixed("original R acknowledgement held"));
        }
        let stale = self.stale.lock().unwrap().take();
        if let Some(gov) = stale.and_then(|gov| gov.upgrade()) {
            assert!(gov.stale_pending_checkpoint_for_test(snapshot.id));
        }
        self.confirmed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn recover(&self, _: &UnitCheckpoint) -> RecordStoreResult<()> {
        Ok(())
    }
}

pub(crate) struct Fixture {
    pub(crate) sink: Arc<StoreUnitCheckpoints>,
    pub(crate) audit: Arc<Audit>,
}
pub(crate) async fn fixture() -> Fixture {
    let journal = RuntimeJournal::open(
        crate::real_store::core().await,
        7,
        BufferBudget {
            records: 16384,
            bytes: 64 * 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let evidence = Arc::new(UnitCheckpointEvidence::new(
        journal,
        crate::teller::Kernel::new().durability_token(),
    ));
    let audit = Arc::new(Audit {
        key: AuditSigningKey::from_seed(&[0x27; 32]),
        refuse_sign: AtomicBool::new(false),
        refuse_remove: AtomicBool::new(false),
        signed: AtomicUsize::new(0),
        confirmed: AtomicUsize::new(0),
        attempted: Mutex::new(Vec::new()),
        stale: Mutex::new(None),
    });
    let sink = Arc::new(StoreUnitCheckpoints::new(evidence, audit.clone()));
    Fixture { sink, audit }
}
pub(crate) async fn sink() -> Arc<StoreUnitCheckpoints> {
    fixture().await.sink
}
