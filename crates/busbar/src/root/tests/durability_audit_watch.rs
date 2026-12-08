// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The notary's 1 s watch (SEALING-FIX §3.3, §5.1): what it raises, with its diagnostic code.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_kernel_audit::{AuditSigningKey, BootstrapSigner, LiveSigner, Notary};

use super::watch;
use crate::root::durability::notary::NotaryProgress;
use crate::root::durability::signer;

/// Every line logged on this thread while it is the default subscriber, as the fmt layer prints
/// them.
#[derive(Clone, Default)]
struct Logged(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logged {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run the watch over `progress` for one tick and a little more (its first tick is immediate),
/// and answer what it logged.
async fn one_watch(progress: Arc<NotaryProgress>, exited: bool, stall_after_ms: u64) -> String {
    let (notary, bootstrap) = AuditSigningKey::from_seed(&[0x5c; 32])
        .into_grants(LiveSigner::SameAsBootstrap)
        .unwrap();
    let signers = signer::spawn(Notary::new(notary), BootstrapSigner::new(bootstrap)).unwrap();
    // The handles stay held while the watch runs: a signer thread whose every handle is gone exits,
    // and the watch would rightly report it.
    let signer::Signers {
        live,
        boot,
        sealer,
        threads,
        ..
    } = signers;
    let logged = Logged::default();
    let writer = logged.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    {
        let _default = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let ran = tokio::time::timeout(
            Duration::from_millis(300),
            watch(
                31,
                progress,
                Arc::new(AtomicBool::new(exited)),
                threads,
                stall_after_ms,
                Arc::new(AtomicBool::new(false)),
            ),
        )
        .await;
        assert!(ran.is_err(), "the watch runs until it is stopped");
    }
    drop((live, boot, sealer));
    let bytes = logged.0.lock().unwrap().clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// BUSBAR-2050: the oldest unstamped line older than the stall threshold is logged with the code,
/// its age and the first unstamped line.
#[tokio::test]
async fn err_busbar_2050_an_unstamped_line_past_the_stall_threshold_logs_the_code() {
    let progress = Arc::new(NotaryProgress::default());
    progress.stamped_through.store(4, Ordering::Relaxed);
    progress.oldest_unstamped_ms.store(
        busbar_kernel::store::now_ms().saturating_sub(60_000),
        Ordering::Relaxed,
    );
    let text = one_watch(progress, false, 1_000).await;
    let banner = busbar_kernel::diagnostics::AUDIT_NOTARY_STALLED
        .banner()
        .to_string();
    let line = text
        .lines()
        .find(|line| line.contains(&banner))
        .unwrap_or_else(|| panic!("the stall carries {banner}: {text}"));
    assert!(line.contains("node=31"), "{line}");
    assert!(line.contains("age_ms="), "{line}");
    assert!(line.contains("unstamped_from=5"), "{line}");
    assert!(
        line.contains("audit lines have gone unstamped for too long"),
        "{line}"
    );
    assert!(
        !text.contains(
            &busbar_kernel::diagnostics::AUDIT_STAMP_FAILED
                .banner()
                .to_string()
        ),
        "a running notary is not reported ended: {text}"
    );
}

/// The control: a line younger than the threshold raises nothing.
#[tokio::test]
async fn err_busbar_2050_a_fresh_unstamped_line_logs_no_stall() {
    let progress = Arc::new(NotaryProgress::default());
    progress
        .oldest_unstamped_ms
        .store(busbar_kernel::store::now_ms(), Ordering::Relaxed);
    let text = one_watch(progress, false, 60_000).await;
    assert!(
        !text.contains(
            &busbar_kernel::diagnostics::AUDIT_NOTARY_STALLED
                .banner()
                .to_string()
        ),
        "{text}"
    );
}

/// BUSBAR-2049 (`reason=panic`): a notary task that ended before the drain took it is logged with
/// the code (and the stall code: stamping is down for the rest of the process).
#[tokio::test]
async fn err_busbar_2049_an_ended_notary_logs_the_code() {
    let text = one_watch(Arc::new(NotaryProgress::default()), true, 60_000).await;
    let banner = busbar_kernel::diagnostics::AUDIT_STAMP_FAILED
        .banner()
        .to_string();
    let line = text
        .lines()
        .find(|line| line.contains(&banner))
        .unwrap_or_else(|| panic!("the ended notary carries {banner}: {text}"));
    assert!(line.contains("panic"), "{line}");
    assert!(line.contains("node=31"), "{line}");
    assert!(text.contains(
        &busbar_kernel::diagnostics::AUDIT_NOTARY_STALLED
            .banner()
            .to_string()
    ));
}
