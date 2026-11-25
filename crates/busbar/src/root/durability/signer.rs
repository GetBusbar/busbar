// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TWO AUDIT SIGNER THREADS (SEALING-FIX r20 §3.3, §5.3 layer 1).
//!
//! Every audit signature is made on one of two plain detached `std::thread`s, never on a request
//! runtime, never on the control runtime, and never on tokio's blocking threads (a runtime waits
//! for its blocking tasks at shutdown; a detached thread does not, so a hung KMS never hangs exit):
//! - `busbar-notary-signer` owns the [`Notary`] and signs only `live` and `final` pages, one at a
//!   time (a `sync_channel(1)` and a shared `busy` flag);
//! - `busbar-audit-signer` owns the [`BootstrapSigner`] and signs `after_restart` pages, break
//!   notices and notary key certificates, first in first out, at most [`BOOTSTRAP_QUEUE`] queued.
//!
//! The only way to reach either thread is a [`SignerHandle`]: one per submitter, not `Clone`,
//! minted only by [`spawn`]. The job types and the channel senders are private to this module.
//! Owner-approved #392 exception (release !578, 2026-11-17): only the fixed-domain response
//! purpose may be awaited by a request.

use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::crypto::{PublicKey, SignError};
use busbar_kernel_audit::notary_key::NotaryKeyCertificate;
use busbar_kernel_audit::{BootstrapSigner, BreakNotice, Notary, Stamp, StampSignError};
use tokio::sync::oneshot;
use tokio::time::Instant;

/// The deadline on one sign: 100 times a slow KMS (SEALING-FIX §3.3).
pub(crate) const SIGN_DEADLINE: Duration = Duration::from_secs(2);

/// How many Bootstrap jobs may wait for the Bootstrap signer thread.
pub(crate) const BOOTSTRAP_QUEUE: usize = 64;

/// The deadline on one Bootstrap job, counted from submission: the queue ahead of it at a slow KMS
/// plus its own sign (≈ 3.3 s).
pub(crate) const JOB_DEADLINE: Duration =
    Duration::from_millis(2_000 + BOOTSTRAP_QUEUE as u64 * 20);

/// Why a submitted job produced no signature. Every variant is a failure of that job only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignFailure {
    /// The queue is full or the one live sign is still outstanding: nothing was queued.
    Busy,
    /// The signer thread is gone (it panicked); every later submit fails the same way.
    Gone,
    /// The job's deadline passed before its reply.
    Deadline,
    /// The signer returned a signature that does not verify (`SignError::InvalidSignature`).
    Invalid,
    /// The signer refused or failed.
    Refused(String),
}

impl std::fmt::Display for SignFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignFailure::Busy => f.write_str("signer busy"),
            SignFailure::Gone => f.write_str("signer thread gone"),
            SignFailure::Deadline => f.write_str("signer deadline passed"),
            SignFailure::Invalid => f.write_str("signer returned an invalid signature"),
            SignFailure::Refused(why) => write!(f, "signer refused: {why}"),
        }
    }
}

fn failure_of_sign(e: SignError) -> SignFailure {
    match e {
        SignError::InvalidSignature => SignFailure::Invalid,
        other => SignFailure::Refused(other.to_string()),
    }
}

fn failure_of_stamp(e: StampSignError) -> SignFailure {
    match e {
        StampSignError::Signer(e) => failure_of_sign(e),
        wrong @ StampSignError::WrongKind(_) => SignFailure::Refused(wrong.to_string()),
    }
}

type Reply<T> = oneshot::Sender<Result<T, SignFailure>>;

/// One live page for the notary signer thread.
struct LiveJob {
    stamp: Stamp,
    reply: Reply<Stamp>,
}

/// One job for the Bootstrap signer thread.
enum Job {
    Restart(Stamp, Reply<Stamp>),
    Break(BreakNotice, Reply<BreakNotice>),
    Certificate {
        node: u64,
        seq: u64,
        prev: busbar_kernel_audit::Fingerprint,
        key: PublicKey,
        reply: Reply<NotaryKeyCertificate>,
    },
}

/// The notary task's handle: `live` and `final` pages.
pub(crate) struct Live;
/// The boot phase's and the predecessor sealer's handle: restart pages and break notices.
pub(crate) struct Seal;
/// The retired unit checkpoint adapter's handle. It signs nothing: the switch deleted unit
/// checkpoint custody (D1), the one submitter of checkpoint batches, and with it the batch job.
/// Boot still takes the handle from [`spawn`] and drops it.
pub(crate) struct Checkpoint;

/// THE ONLY WAY TO A SIGNER THREAD. One per submitter, not `Clone`, minted only by [`spawn`].
pub(crate) struct SignerHandle<K> {
    inner: Inner,
    _kind: PhantomData<fn() -> K>,
}

enum Inner {
    Live {
        tx: SyncSender<LiveJob>,
        busy: Arc<AtomicBool>,
        /// The Bootstrap thread kept open for as long as the notary runs: it ends only when every
        /// sender is gone, and the boot and sealer handles drop after their phases. Before the
        /// switch the unit checkpoint sink held this sender for the process; with that sink and
        /// its batch job deleted nothing did, and the thread exited once boot ended (BUSBAR-2049
        /// `bootstrap_signer_panic` on a healthy node). Both threads now end together, when the
        /// notary stops.
        _bootstrap: SyncSender<Job>,
    },
    Boot {
        tx: SyncSender<Job>,
    },
    Checkpoint,
}

impl<K> std::fmt::Debug for SignerHandle<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.inner {
            Inner::Live { .. } => "SignerHandle<Live>",
            Inner::Boot { .. } => "SignerHandle<Seal>",
            Inner::Checkpoint => "SignerHandle<Checkpoint>",
        })
    }
}

// R24 layer 3 (test builds): set by the serving loop around each unit's future. A submit made on
// the request path is a bug the probe in every `submit` catches.
#[cfg(test)]
tokio::task_local! {
    pub(crate) static ON_REQUEST_PATH: bool;
}

fn probe() {
    #[cfg(test)]
    assert!(
        !ON_REQUEST_PATH.try_with(|on| *on).unwrap_or(false),
        "R24: an audit signature was requested on the request path"
    );
}

impl SignerHandle<Live> {
    /// Whether the one live sign is still outstanding on the thread (its submitter may have given
    /// up at its deadline; the thread clears this before it replies).
    #[must_use]
    pub(crate) fn busy(&self) -> bool {
        match &self.inner {
            Inner::Live { busy, .. } => busy.load(Ordering::Acquire),
            _ => false,
        }
    }

    /// SUBMIT ONE `live` OR `final` PAGE. Never blocks: `Busy` while the previous sign is still on
    /// the thread, `Gone` if the thread has exited. The receiver answers once; the caller applies
    /// [`SIGN_DEADLINE`].
    pub(crate) fn submit(
        &self,
        stamp: Stamp,
    ) -> Result<oneshot::Receiver<Result<Stamp, SignFailure>>, SignFailure> {
        probe();
        let Inner::Live { tx, busy, .. } = &self.inner else {
            return Err(SignFailure::Gone);
        };
        if busy.swap(true, Ordering::AcqRel) {
            return Err(SignFailure::Busy);
        }
        let (reply, rx) = oneshot::channel();
        match tx.try_send(LiveJob { stamp, reply }) {
            Ok(()) => Ok(rx),
            Err(TrySendError::Full(_)) => {
                busy.store(false, Ordering::Release);
                Err(SignFailure::Busy)
            }
            Err(TrySendError::Disconnected(_)) => {
                busy.store(false, Ordering::Release);
                Err(SignFailure::Gone)
            }
        }
    }
}

/// Await `rx` until `deadline`; a dropped sender is a gone thread.
async fn reply_by<T>(
    rx: oneshot::Receiver<Result<T, SignFailure>>,
    deadline: Instant,
) -> Result<T, SignFailure> {
    match tokio::time::timeout_at(deadline, rx).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(_)) => Err(SignFailure::Gone),
        Err(_) => Err(SignFailure::Deadline),
    }
}

fn queue(tx: &SyncSender<Job>, job: Job) -> Result<(), SignFailure> {
    match tx.try_send(job) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(_)) => Err(SignFailure::Busy),
        Err(TrySendError::Disconnected(_)) => Err(SignFailure::Gone),
    }
}

impl SignerHandle<Seal> {
    /// Certify this boot's public key at an exact chain position on the Bootstrap thread.
    pub(crate) async fn submit_certificate(
        &self,
        node: u64,
        seq: u64,
        prev: busbar_kernel_audit::Fingerprint,
        key: PublicKey,
    ) -> Result<NotaryKeyCertificate, SignFailure> {
        probe();
        let deadline = Instant::now() + JOB_DEADLINE;
        let (reply, rx) = oneshot::channel();
        queue(
            self.boot_tx()?,
            Job::Certificate {
                node,
                seq,
                prev,
                key,
                reply,
            },
        )?;
        reply_by(rx, deadline).await
    }

    fn boot_tx(&self) -> Result<&SyncSender<Job>, SignFailure> {
        match &self.inner {
            Inner::Boot { tx } => Ok(tx),
            _ => Err(SignFailure::Gone),
        }
    }

    /// SIGN ONE `after_restart` PAGE on the Bootstrap thread, under [`JOB_DEADLINE`] counted from
    /// now (queue time included).
    pub(crate) async fn submit_restart(&self, stamp: Stamp) -> Result<Stamp, SignFailure> {
        probe();
        let deadline = Instant::now() + JOB_DEADLINE;
        let (reply, rx) = oneshot::channel();
        queue(self.boot_tx()?, Job::Restart(stamp, reply))?;
        reply_by(rx, deadline).await
    }

    /// SIGN ONE BREAK NOTICE on the Bootstrap thread, under [`JOB_DEADLINE`].
    pub(crate) async fn submit_break(
        &self,
        notice: BreakNotice,
    ) -> Result<BreakNotice, SignFailure> {
        probe();
        let deadline = Instant::now() + JOB_DEADLINE;
        let (reply, rx) = oneshot::channel();
        queue(self.boot_tx()?, Job::Break(notice, reply))?;
        reply_by(rx, deadline).await
    }
}

/// The two threads' join handles, for the maintenance tick's panic check.
pub(crate) struct SignerThreads {
    live: std::thread::JoinHandle<()>,
    bootstrap: std::thread::JoinHandle<()>,
}

impl SignerThreads {
    /// Whether the notary signer thread has exited (its channel closed, or it panicked).
    #[must_use]
    pub(crate) fn live_finished(&self) -> bool {
        self.live.is_finished()
    }

    /// Whether the Bootstrap signer thread has exited.
    #[must_use]
    pub(crate) fn bootstrap_finished(&self) -> bool {
        self.bootstrap.is_finished()
    }
}

/// THE HANDLES [`spawn`] MINTS, one per submitter.
pub(crate) struct Signers {
    /// The notary task's.
    pub(crate) live: SignerHandle<Live>,
    /// The own-node boot phase's (then the notary task's boot-job slot).
    pub(crate) boot: SignerHandle<Seal>,
    /// The predecessor sealer's.
    pub(crate) sealer: SignerHandle<Seal>,
    /// The retired unit checkpoint adapter's (it signs nothing).
    pub(crate) checkpoint: SignerHandle<Checkpoint>,
    /// The threads, for the panic check.
    pub(crate) threads: SignerThreads,
}

impl std::fmt::Debug for Signers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signers").finish_non_exhaustive()
    }
}

// Release the busy flag on a signer unwind as well as before a successful reply.
struct Signing<'a>(&'a AtomicBool);

impl Drop for Signing<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn live_thread(notary: Notary, rx: Receiver<LiveJob>, busy: Arc<AtomicBool>) {
    while let Ok(LiveJob { stamp, reply }) = rx.recv() {
        let signing = Signing(&busy);
        let answer = notary.sign_stamp(stamp).map_err(failure_of_stamp);
        // Clear first: a task woken by the reply never sees a stale `busy`.
        drop(signing);
        let _ = reply.send(answer);
    }
}

fn bootstrap_thread(signer: BootstrapSigner, rx: Receiver<Job>) {
    while let Ok(job) = rx.recv() {
        // A job whose submitter already gave up (its deadline passed) is skipped, so a KMS that
        // recovers does not work through stale jobs.
        match job {
            Job::Certificate {
                node,
                seq,
                prev,
                key,
                reply,
            } => {
                if !reply.is_closed() {
                    let _ = reply.send(
                        signer
                            .sign_notary_key(node, seq, prev, &key)
                            .map_err(failure_of_sign),
                    );
                }
            }
            Job::Restart(stamp, reply) => {
                if !reply.is_closed() {
                    let _ = reply.send(signer.sign_restart_page(stamp).map_err(failure_of_stamp));
                }
            }
            Job::Break(notice, reply) => {
                if !reply.is_closed() {
                    let _ = reply.send(signer.sign_break(notice).map_err(failure_of_sign));
                }
            }
        }
    }
}

fn handle<K>(inner: Inner) -> SignerHandle<K> {
    SignerHandle {
        inner,
        _kind: PhantomData,
    }
}

/// START THE TWO SIGNER THREADS and mint the four typed handles.
pub(crate) fn spawn(notary: Notary, bootstrap: BootstrapSigner) -> std::io::Result<Signers> {
    let busy = Arc::new(AtomicBool::new(false));
    let (live_tx, live_rx) = sync_channel::<LiveJob>(1);
    let (boot_tx, boot_rx) = sync_channel::<Job>(BOOTSTRAP_QUEUE);
    let live = {
        let busy = Arc::clone(&busy);
        std::thread::Builder::new()
            .name("busbar-notary-signer".into())
            .spawn(move || live_thread(notary, live_rx, busy))?
    };
    let bootstrap = std::thread::Builder::new()
        .name("busbar-audit-signer".into())
        .spawn(move || bootstrap_thread(bootstrap, boot_rx))?;
    Ok(Signers {
        live: handle::<Live>(Inner::Live {
            tx: live_tx,
            busy,
            _bootstrap: boot_tx.clone(),
        }),
        boot: handle::<Seal>(Inner::Boot {
            tx: boot_tx.clone(),
        }),
        sealer: handle::<Seal>(Inner::Boot { tx: boot_tx }),
        checkpoint: handle::<Checkpoint>(Inner::Checkpoint),
        threads: SignerThreads { live, bootstrap },
    })
}
