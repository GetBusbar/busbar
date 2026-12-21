// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Live-request revocation cut: ends an admitted answer (`CR_REVOKED`) as soon as its key is revoked,
//! rotated, expired, regrouped, or narrowed off the approved walk.

use std::ops::Deref;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

use crate::authn::{now_s, Admission, Held, Keys};

pub(crate) struct Stand<K> {
    keys: K,
    admitted: Admission,
    exp: Option<u64>,
    changes: watch::Receiver<u64>,
    pub(crate) walked: Option<(String, String)>,
}

pub(crate) type Standing<'k> = Stand<&'k Keys>;
#[cfg(feature = "dtls")]
pub(crate) type OwnedStanding = Stand<std::sync::Arc<Keys>>;

impl<K: Deref<Target = Keys>> Stand<K> {
    /// Returns the revocation reason if the key no longer stands; checked before every dial and send.
    pub(crate) fn now_lost(&self) -> Option<&'static str> {
        self.judged(now_s())
    }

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

    /// Resolves with the revocation reason once the key no longer stands.
    pub(crate) async fn lost(&self) -> &'static str {
        let mut changes = self.changes.clone();
        loop {
            if let Some(why) = self.judged(now_s()) {
                return why;
            }
            let times = [self.exp, self.keys.deadline(&self.admitted.id)];
            let deadline = times.into_iter().flatten().min();
            // A deadline past SystemTime range waits indefinitely; only a table change can end the answer.
            let wait = deadline.and_then(|at| {
                UNIX_EPOCH.checked_add(Duration::from_secs(at)).map(|at| {
                    at.duration_since(SystemTime::now())
                        .unwrap_or(Duration::ZERO)
                })
            });
            tokio::select! {
                changed = changes.changed() => {
                    if changed.is_err() {
                        until(wait).await;
                    }
                }
                () = until(wait) => {}
            }
        }
    }
}

impl<'k> Standing<'k> {
    pub(crate) fn admit(keys: &'k Keys, id: &str, held: &Held, ids: &[String]) -> Option<Self> {
        Some(Self {
            admitted: keys.admission(id, held, ids)?,
            changes: keys.changes(),
            keys,
            exp: Some(held.exp),
            walked: None,
        })
    }

    #[cfg(feature = "dtls")]
    pub(crate) fn into_owned(self, keys: std::sync::Arc<Keys>) -> OwnedStanding {
        OwnedStanding {
            keys,
            admitted: self.admitted,
            exp: self.exp,
            changes: self.changes,
            walked: self.walked,
        }
    }

    pub(crate) fn say(&self, why: &str) {
        crate::pipeline::warn(&format!(
            "a native connection ended: a credential or grant its live request was admitted on no longer stands \
             (CR_REVOKED) key={} reason={why}",
            self.admitted.id
        ));
    }
}

async fn until(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => std::future::pending::<()>().await,
    }
}
