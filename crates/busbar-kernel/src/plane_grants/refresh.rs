// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`KeyRefresh`]: core's KEYS_STALE refresh policy for one auth instance (IF §12.11).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_ports::auth::AuthPort;
use busbar_ports::{CallCx, PortError};
use tokio::sync::OnceCell;
use tokio::time::Instant;

/// The least `min_interval` core keeps (config `auth.unknown_key_refresh_s`, min 5 s).
pub(crate) const MIN_INTERVAL: Duration = Duration::from_secs(5);

/// One refresh round: its outcome, set once by whichever caller's run finishes first. A run whose future is
/// dropped leaves the cell empty, so the next caller of the same round runs it instead (no waiter is stranded).
type Round = Arc<OnceCell<Result<(), PortError>>>;

#[derive(Default)]
struct State {
    /// When the current round started (tokio's clock, so a paused test clock drives it).
    last_started: Option<Instant>,
    round: Option<Round>,
}

/// Kernel-owned KEYS_STALE handling: per auth instance, at most one
/// `refresh` in flight (later KEYS_STALE verifies await the same one), and at most one started per
/// `min_interval` (config `auth.unknown_key_refresh_s`, default 30 s, min 5 s). After it completes, the verify
/// runs once more; a second KEYS_STALE or a declined refresh => `Verdict::Rejected { code: BAD_CREDENTIAL }`.
/// A round that failed is not a decline: until the next round may start, every caller gets its failure.
pub struct KeyRefresh {
    min_interval: Duration,
    state: Mutex<State>,
}

impl KeyRefresh {
    /// `min_interval` below `MIN_INTERVAL` is raised to it.
    pub fn new(min_interval: std::time::Duration) -> Self {
        Self {
            min_interval: min_interval.max(MIN_INTERVAL),
            state: Mutex::new(State::default()),
        }
    }

    /// Some(fut) = run or join the single-flight refresh (or the failed round of this interval);
    /// None = declined by the rate limit after a round that succeeded.
    pub fn refresh<'a>(
        &'a self,
        port: &'a dyn AuthPort,
        cx: CallCx,
    ) -> Option<BoxFut<'a, Result<(), PortError>>> {
        let round = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match &state.round {
                Some(round) if !round.initialized() => Arc::clone(round),
                _ => {
                    let now = Instant::now();
                    if state
                        .last_started
                        .is_some_and(|at| now.duration_since(at) < self.min_interval)
                    {
                        // A round of this interval that failed left the instance without the keys it would
                        // judge with: every caller until the next round gets that failure (no verdict), not a
                        // BAD_CREDENTIAL. Only a round that fetched the keys makes an unknown key a decline.
                        match &state.round {
                            Some(round) if round.get().is_some_and(Result::is_err) => {
                                Arc::clone(round)
                            }
                            _ => return None,
                        }
                    } else {
                        let round: Round = Arc::new(OnceCell::new());
                        state.last_started = Some(now);
                        state.round = Some(Arc::clone(&round));
                        round
                    }
                }
            }
        };
        Some(Box::pin(async move {
            round
                .get_or_init(|| async move { port.refresh(cx).await.map(|_| ()) })
                .await
                .clone()
        }))
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod min_interval_bounds {
    use super::*;
    use busbar_ports::auth::{
        AuthIn, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut, UpstreamIn, Verify,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An auth port whose refresh always succeeds and is counted.
    #[derive(Default)]
    struct Counting {
        refreshes: AtomicUsize,
    }

    fn unsupported<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
        Box::pin(async {
            Err(PortError::Call(
                busbar_plugin_sdk::fail::CallError::NotDeclared,
            ))
        })
    }

    impl AuthPort for Counting {
        fn facts(&self) -> u64 {
            0
        }
        fn cred_headers(&self) -> &[Box<str>] {
            &[]
        }
        fn issued_kind(&self) -> Option<&str> {
            None
        }
        fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
            Verify::Done(Err(PortError::Call(
                busbar_plugin_sdk::fail::CallError::NotDeclared,
            )))
        }
        fn login<'a>(
            &'a self,
            _: CallCx,
            _: LoginIn<'a>,
        ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
            unsupported()
        }
        fn outbound<'a>(
            &'a self,
            _: CallCx,
            _: &'a UpstreamIn<'a>,
        ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
            unsupported()
        }
        fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
            Box::pin(async {
                self.refreshes.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            })
        }
        fn serve<'a>(
            &'a self,
            _: CallCx,
            _: &'a ServeIn<'a>,
        ) -> BoxFut<'a, Result<ServeOut, PortError>> {
            unsupported()
        }
    }

    fn cx() -> CallCx {
        CallCx {
            deadline: std::time::Instant::now() + Duration::from_secs(10),
            request_id: 1,
            stack: Default::default(),
            mono_ns: 0,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        }
    }

    /// MIN_INTERVAL is 5 s: a configured interval of 1 s is raised to it, so after a round that
    /// succeeded a second round is declined 5 s - 1 ms later and starts at exactly 5 s.
    #[tokio::test(start_paused = true)]
    async fn min_interval_declines_a_refresh_until_exactly_five_seconds_have_passed() {
        assert_eq!(MIN_INTERVAL, Duration::from_secs(5));
        let port = Counting::default();
        let keys = KeyRefresh::new(Duration::from_secs(1));
        assert_eq!(
            keys.refresh(&port, cx())
                .expect("the first round runs")
                .await,
            Ok(())
        );
        tokio::time::advance(MIN_INTERVAL - Duration::from_millis(1)).await;
        assert!(
            keys.refresh(&port, cx()).is_none(),
            "a round 1 ms short of MIN_INTERVAL is declined although 1 s was configured"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(
            keys.refresh(&port, cx())
                .expect("a round at exactly MIN_INTERVAL runs")
                .await,
            Ok(())
        );
        assert_eq!(port.refreshes.load(Ordering::SeqCst), 2);
    }
}
