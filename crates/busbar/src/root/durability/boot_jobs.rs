// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Ordered own-node boot work. Restart/break confirmation precedes certificate signing, and
//! the certificate's original run is confirmed before the notary may sign any live page.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::crypto::PublicKey;
use busbar_kernel::persistence::journal::runtime::StagedRun;
use busbar_kernel::persistence::journal::RuntimeError;
use busbar_kernel_audit::notary_key::NotaryKeyRecord;
use busbar_kernel_audit::{AuditChain, BreakNotice, Fingerprint, Stamp};

use super::signer::{Seal, SignFailure, SignerHandle, JOB_DEADLINE};
use super::Durability;

const FIRST_RETRY: Duration = Duration::from_millis(1);
const MAX_RETRY: Duration = Duration::from_secs(1);
const ALERT_AFTER: u32 = 3;

/// The wait after a retryable failure: twice the one before it, never above `MAX_RETRY`.
pub(crate) fn grown(backoff: Duration) -> Duration {
    (backoff * 2).min(MAX_RETRY)
}

/// Work retained by the own-node phase. An uncertain staged run stays exactly that run;
/// retrying its signature would append a duplicate terminal record.
#[derive(Clone)]
pub(crate) enum PendingBootJob {
    Restart(Stamp),
    Break(BreakNotice),
    Staged(Arc<StagedRun>),
}

impl std::fmt::Debug for PendingBootJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Restart(stamp) => f.debug_tuple("Restart").field(stamp).finish(),
            Self::Break(notice) => f.debug_tuple("Break").field(notice).finish(),
            Self::Staged(run) => f
                .debug_struct("Staged")
                .field(
                    "first_node_seq",
                    &run.records().first().map(|row| row.node_seq),
                )
                .finish_non_exhaustive(),
        }
    }
}

/// Owned by the notary task during its boot gate; never stored in the request-path book.
pub(crate) struct BootPreparation {
    handle: SignerHandle<Seal>,
    book: Arc<Mutex<Durability>>,
    pending: VecDeque<PendingBootJob>,
    delegated: Option<PublicKey>,
    certificate_run: Option<(Arc<StagedRun>, NotaryKeyRecord)>,
    key_cert: u64,
    complete: bool,
    failures: u32,
    backoff: Duration,
}

impl BootPreparation {
    pub(crate) fn new(
        handle: SignerHandle<Seal>,
        book: Arc<Mutex<Durability>>,
        pending: Vec<PendingBootJob>,
        delegated: Option<PublicKey>,
    ) -> Self {
        Self {
            handle,
            book,
            pending: pending.into(),
            delegated,
            certificate_run: None,
            key_cert: 0,
            complete: false,
            failures: 0,
            backoff: FIRST_RETRY,
        }
    }

    #[cfg(test)]
    pub(crate) fn backoff(&self) -> Duration {
        self.backoff
    }

    /// Run until every original is confirmed. The owning task concurrently watches shutdown;
    /// cancellation leaves staged originals in journal custody and never enables live signing.
    pub(crate) async fn run(&mut self) -> Result<u64, String> {
        while !self.complete {
            match self.step().await {
                Ok(()) => {
                    self.backoff = FIRST_RETRY;
                    self.failures = 0;
                }
                Err(BootFailure::SignerGone) => return Err("bootstrap_signer_panic".into()),
                Err(BootFailure::Halt(reason)) => return Err(reason),
                Err(BootFailure::Retry(reason)) => {
                    self.failures = self.failures.saturating_add(1);
                    if self.failures == ALERT_AFTER {
                        busbar_kernel::diag_error!(busbar_kernel::diagnostics::AUDIT_STAMP_FAILED,
                            reason = %reason, "audit boot signing or confirmation failed; live pages remain blocked");
                    }
                    tokio::time::sleep(self.backoff).await;
                    self.backoff = grown(self.backoff);
                }
            }
        }
        Ok(self.key_cert)
    }

    async fn confirm(&self, run: &Arc<StagedRun>) -> Result<(), BootFailure> {
        let journal = self
            .book
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .journal
            .clone();
        tokio::time::timeout(JOB_DEADLINE, journal.confirm(run))
            .await
            .map_err(|_| BootFailure::Retry("boot original confirmation deadline".into()))?
            .map_err(|error| {
                journal_failure(JournalOperation::Confirmation, error, journal.failed())
            })
    }

    async fn step(&mut self) -> Result<(), BootFailure> {
        if let Some(job) = self.pending.front().cloned() {
            let entry = match job {
                PendingBootJob::Staged(run) => {
                    self.confirm(&run).await?;
                    self.pending.pop_front();
                    return Ok(());
                }
                PendingBootJob::Restart(stamp) => {
                    let signed = self
                        .handle
                        .submit_restart(stamp)
                        .await
                        .map_err(BootFailure::from)?;
                    super::restart_seal::restart_entry(&signed)
                }
                PendingBootJob::Break(notice) => {
                    let signed = self
                        .handle
                        .submit_break(notice)
                        .await
                        .map_err(BootFailure::from)?;
                    super::restart_seal::break_entry(&signed)
                }
            }
            .map_err(|error| BootFailure::Halt(error.into()))?;
            let journal = self
                .book
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .journal
                .clone();
            let run = journal.stage_run(&[entry]).map_err(|error| {
                journal_failure(JournalOperation::Stage, error, journal.failed())
            })?;
            if let Some(first) = self.pending.front_mut() {
                *first = PendingBootJob::Staged(run);
            }
            return Ok(());
        }
        let Some(key) = self.delegated.as_ref() else {
            self.complete = true;
            return Ok(());
        };
        if let Some((run, record)) = &self.certificate_run {
            self.confirm(run).await?;
            let key_cert = run.records().first().map_or(0, |row| row.node_seq);
            if key_cert == 0 {
                return Err(BootFailure::Retry(
                    "certificate stage has no WAL identity".into(),
                ));
            }
            // Original pages verify under the delegated key only from this confirmed position.
            // A mismatch invalidates the original chain (native entries refuse); live pages
            // still go on under the certificate.
            let certified = self
                .book
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .head
                .original
                .certify(key_cert, record);
            if let Err(reason) = certified {
                busbar_kernel::diag_error!(busbar_kernel::diagnostics::AUDIT_STAMP_FAILED,
                    reason = %reason, "original audit receipts are unavailable for this boot");
            }
            self.key_cert = key_cert;
            self.complete = true;
            return Ok(());
        }
        let (node, seq, prev) = {
            let book = self.book.lock().unwrap_or_else(|p| p.into_inner());
            (
                book.record.node(),
                book.record.next_seq(),
                Fingerprint::from_hex(book.record.head()).ok_or_else(|| {
                    BootFailure::Retry("certificate predecessor is malformed".into())
                })?,
            )
        };
        let certificate = self
            .handle
            .submit_certificate(node, seq, prev, key.clone())
            .await
            .map_err(BootFailure::from)?;
        let prepared = AuditChain::prepare_notary_key(node, seq, prev, certificate);
        let kernel = crate::root::kernel::new_kernel();
        let pass = busbar_kernel::teller::verb_audit_pass(&kernel);
        let token = kernel.durability_token();
        let (record, run) = self
            .book
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stage_notary_key(prepared, &pass, &token)
            .map_err(|_| {
                BootFailure::Retry("certificate staging position changed or stage refused".into())
            })?;
        self.certificate_run = Some((run, record));
        Ok(())
    }
}

enum BootFailure {
    SignerGone,
    Halt(String),
    Retry(String),
}

impl From<SignFailure> for BootFailure {
    fn from(error: SignFailure) -> Self {
        match error {
            SignFailure::Gone => Self::SignerGone,
            other => Self::Retry(other.to_string()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum JournalOperation {
    Stage,
    Confirmation,
}

fn journal_failure(
    operation: JournalOperation,
    error: RuntimeError,
    sticky: Option<RuntimeError>,
) -> BootFailure {
    use busbar_contract::persistence::Failure;
    let cause = sticky.unwrap_or(error);
    let message = format!("boot original {operation:?}: {cause:?}");
    match cause {
        RuntimeError::Budget
            if matches!(operation, JournalOperation::Stage) && sticky.is_none() =>
        {
            BootFailure::Retry(message)
        }
        RuntimeError::Pending
        | RuntimeError::Backend(
            Failure::Unknown | Failure::Overloaded | Failure::Unavailable | Failure::StaleScan,
        ) if sticky.is_none() => BootFailure::Retry(message),
        _ => BootFailure::Halt(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIRST_RETRY is 1 ms. The boot queue sleeps it after a retryable failure, which no test can
    /// raise without a seam in the signer or journal; pinned here with the failure class that
    /// triggers that sleep (a live journal over its budget is retried, not halted).
    #[test]
    fn first_retry_holds_at_its_boundary() {
        assert_eq!(FIRST_RETRY, Duration::from_millis(1));
        assert!(matches!(
            journal_failure(JournalOperation::Stage, RuntimeError::Budget, None),
            BootFailure::Retry(_)
        ));
    }

    /// MAX_RETRY (1 s): a backoff that doubles to exactly 1 s is kept; one that would double past
    /// it (1.002 s) is held to 1 s, and the walk from FIRST_RETRY never waits longer.
    #[test]
    fn the_boot_retry_backoff_reaches_max_retry_and_never_passes_it() {
        assert_eq!(MAX_RETRY, Duration::from_secs(1));
        assert_eq!(grown(Duration::from_millis(500)), MAX_RETRY);
        assert_eq!(
            grown(Duration::from_millis(501)),
            MAX_RETRY,
            "1002 ms is held to 1 s"
        );
        assert_eq!(grown(MAX_RETRY), MAX_RETRY);
        let mut backoff = FIRST_RETRY;
        let mut waits = Vec::new();
        for _ in 0..12 {
            backoff = grown(backoff);
            waits.push(backoff.as_millis());
        }
        assert_eq!(
            waits,
            [2, 4, 8, 16, 32, 64, 128, 256, 512, 1000, 1000, 1000],
            "1024 ms is held to 1 s"
        );
    }

    #[test]
    fn confirmation_retries_only_recoverable_errors_on_a_live_journal() {
        assert!(matches!(
            journal_failure(JournalOperation::Stage, RuntimeError::Budget, None),
            BootFailure::Retry(_)
        ));
        assert!(matches!(
            journal_failure(JournalOperation::Stage, RuntimeError::Closed, None),
            BootFailure::Halt(_)
        ));
        assert!(matches!(
            journal_failure(
                JournalOperation::Stage,
                RuntimeError::Budget,
                Some(RuntimeError::Reconcile)
            ),
            BootFailure::Halt(_)
        ));
        assert!(matches!(
            journal_failure(JournalOperation::Confirmation, RuntimeError::Pending, None),
            BootFailure::Retry(_)
        ));
        assert!(matches!(
            journal_failure(
                JournalOperation::Confirmation,
                RuntimeError::Reconcile,
                None
            ),
            BootFailure::Halt(_)
        ));
        assert!(matches!(
            journal_failure(
                JournalOperation::Confirmation,
                RuntimeError::Pending,
                Some(RuntimeError::Reconcile)
            ),
            BootFailure::Halt(_)
        ));
    }
}
