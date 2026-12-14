// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A live answer goes on no longer than its key stands (rc1's revocation cut). An answer admitted on a key holds
//! what it was admitted on (the key, its generation and group, and once approved the walk); every change to the key
//! table wakes it to judge that anew, and the key's expiry is a deadline. When the key no longer stands (revoked,
//! deleted, disabled, rotated, expired, regrouped, or narrowed off the walk) the answer ends at once, as revoked
//! (CR_REVOKED), and the engine says so with the key and the reason.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

use crate::authn::{now_s, Admission, Held, Keys};

/// What one live answer stands on.
pub(crate) struct Standing<'k> {
    keys: &'k Keys,
    admitted: Admission,
    /// The credential's own expiry (a key's token's, or a delegated token's).
    exp: Option<u64>,
    changes: watch::Receiver<u64>,
    /// The plane's root term and the walk's name, once the walk is approved.
    pub(crate) walked: Option<(String, String)>,
}

impl<'k> Standing<'k> {
    /// What an answer admitted on the key `id` stands on: what its credential was verified at (`held`) and the
    /// delegated token ids it came through; `None` for a key the table does not hold.
    pub(crate) fn admit(keys: &'k Keys, id: &str, held: &Held, ids: &[String]) -> Option<Self> {
        Some(Self {
            admitted: keys.admission(id, held, ids)?,
            changes: keys.changes(),
            keys,
            exp: Some(held.exp),
            walked: None,
        })
    }

    /// Why the answer no longer stands now, if it does not: judged before every dial and send.
    pub(crate) fn now_lost(&self) -> Option<&'static str> {
        self.judged(now_s())
    }

    /// Why the answer no longer stands at `now`, if it does not.
    fn judged(&self, now: u64) -> Option<&'static str> {
        if self.exp.is_some_and(|exp| exp <= now) {
            return Some("expired");
        }
        let walked = self
            .walked
            .as_ref()
            .map(|(term, name)| (term.as_str(), name.as_str()));
        self.keys.lost(&self.admitted, walked, now)
    }

    /// Resolves, with the reason, once the key no longer stands; pending while it does.
    pub(crate) async fn lost(&mut self) -> &'static str {
        loop {
            if let Some(why) = self.judged(now_s()) {
                return why;
            }
            let deadline = [self.exp, self.keys.deadline(&self.admitted.id)]
                .into_iter()
                .flatten()
                .min();
            // A deadline past what the clock can name waits for ever (only a change ends the answer then).
            let wait = deadline.and_then(|at| {
                UNIX_EPOCH.checked_add(Duration::from_secs(at)).map(|at| {
                    at.duration_since(SystemTime::now())
                        .unwrap_or(Duration::ZERO)
                })
            });
            tokio::select! {
                changed = self.changes.changed() => {
                    if changed.is_err() {
                        // The table is gone: only the deadline is left to wait on.
                        until(wait).await;
                    }
                }
                () = until(wait) => {}
            }
        }
    }

    /// Converts this borrowed standing handle into a `'static` [`OwnedStanding`] for detached/held tasks.
    pub(crate) fn into_owned(self, keys: std::sync::Arc<Keys>) -> OwnedStanding {
        OwnedStanding {
            keys,
            admitted: self.admitted,
            exp: self.exp,
            changes: self.changes,
            walked: self.walked,
        }
    }

    /// The engine's line for a cut: the key and the reason.
    pub(crate) fn say(&self, why: &str) {
        crate::pipeline::warn(&format!(
            "a native connection ended: a credential or grant its live request was admitted on no longer stands \
             (CR_REVOKED) key={} reason={why}",
            self.admitted.id
        ));
    }
}

/// `'static` version of [`Standing`] carried into detached held-call tasks so key revocation cuts them immediately.
pub(crate) struct OwnedStanding {
    keys: std::sync::Arc<Keys>,
    admitted: Admission,
    exp: Option<u64>,
    changes: watch::Receiver<u64>,
    walked: Option<(String, String)>,
}

impl OwnedStanding {
    pub(crate) fn now_lost(&self) -> Option<&'static str> {
        if self.exp.is_some_and(|exp| exp <= now_s()) {
            return Some("expired");
        }
        let walked = self
            .walked
            .as_ref()
            .map(|(term, name)| (term.as_str(), name.as_str()));
        self.keys.lost(&self.admitted, walked, now_s())
    }

    pub(crate) async fn lost(&mut self) -> &'static str {
        loop {
            if let Some(why) = self.now_lost() {
                return why;
            }
            let deadline = [self.exp, self.keys.deadline(&self.admitted.id)]
                .into_iter()
                .flatten()
                .min();
            let wait = deadline.and_then(|at| {
                UNIX_EPOCH.checked_add(Duration::from_secs(at)).map(|at| {
                    at.duration_since(SystemTime::now())
                        .unwrap_or(Duration::ZERO)
                })
            });
            tokio::select! {
                changed = self.changes.changed() => {
                    if changed.is_err() {
                        until(wait).await;
                    }
                }
                () = until(wait) => {}
            }
        }
    }
}

/// Waits `wait`, or for ever when there is nothing to wait for.
async fn until(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => std::future::pending::<()>().await,
    }
}
