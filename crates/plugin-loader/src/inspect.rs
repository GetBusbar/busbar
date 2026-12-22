// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Describe-only inspection of trusted native plugin candidates without permanent admission.
//!
//! Each distinct SHA-256 is described at most once per process under a single global inspection slot
//! and bounded by [`CAP_IMAGES`] / [`CAP_BYTES`]. Cache and resident hits answer without opening. An
//! open that only learns the header states other `former_names` allows one more, for the right ones.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::host::Host;

use crate::admit::{SignedManifest, TrustConfig};
use crate::instance::{Described, SlotTable};
use crate::refusal::{Refusal, RefusalCode};

/// Wall-clock deadline for one inspection miss.
pub const DEADLINE: Duration = Duration::from_secs(10);

/// `Retry-After` seconds advertised on inspection 503 responses.
pub const RETRY_AFTER_S: u32 = 10;

/// Maximum distinct images opened for inspection per process lifetime.
pub const CAP_IMAGES: usize = 32;

/// Maximum cumulative bytes of distinct images opened for inspection per process lifetime.
pub const CAP_BYTES: u64 = 4 << 30;

/// Audit outcome of one inspection attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Cached,
    Unloaded,
    /// Closed, but image remained mapped in the loader.
    Pinned,
    /// Inspect thread finished after the request timed out with 503.
    Late,
    Refused,
}

impl Outcome {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Outcome::Cached => "cached",
            Outcome::Unloaded => "unloaded",
            Outcome::Pinned => "pinned",
            Outcome::Late => "late",
            Outcome::Refused => "refused",
        }
    }
}

/// Audit metadata for one inspection attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectOutcome {
    pub sha256: [u8; 32],
    pub opened: bool,
    pub outcome: Outcome,
    pub reason: Option<String>,
}

/// Failure reason when [`describe`] cannot return a [`Described`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unanswered {
    Refused(Refusal),
    Unavailable { text: String, retry_after_s: u32 },
}

#[derive(Clone)]
struct Entry {
    answer: Result<Described, Refusal>,
    /// Re-checked against the manifest's `former_names` on every cache hit.
    header_former: String,
}

#[derive(Default)]
struct Cache {
    answers: HashMap<([u8; 32], String), Entry>,
    opened: HashMap<[u8; 32], Opened>,
    /// Images that could not be opened at all, whatever `former_names` the manifest states.
    refused: HashMap<[u8; 32], Refusal>,
    cap_warned: Option<Instant>,
}

struct Opened {
    bytes: u64,
    opens: u32,
    pinned: bool,
    header_former: Option<String>,
}

fn cache() -> &'static Mutex<Cache> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    CACHE.get_or_init(Mutex::default)
}

fn locked() -> std::sync::MutexGuard<'static, Cache> {
    cache().lock().unwrap_or_else(|p| p.into_inner())
}

/// Number of times this process opened the image with `sha256` for inspection: at most 1, or 2 when the
/// first open was refused for its manifest's `former_names`.
#[must_use]
pub fn opens(sha256: &[u8; 32]) -> u32 {
    locked().opened.get(sha256).map_or(0, |o| o.opens)
}

/// Returns `true` if inspection left `sha256` mapped after close.
#[must_use]
pub fn pinned(sha256: &[u8; 32]) -> bool {
    locked().opened.get(sha256).is_some_and(|o| o.pinned)
}

/// Global single-concurrency inspection slot; stays held on hung init/describe so misses return 503.
static SLOT: AtomicBool = AtomicBool::new(false);

static HELD: Mutex<Option<(Instant, [u8; 32])>> = Mutex::new(None);

static SLOT_WARNED: Mutex<Option<Instant>> = Mutex::new(None);

struct Slot;

impl Slot {
    fn try_take(sha256: [u8; 32]) -> Option<Slot> {
        if SLOT.swap(true, Ordering::AcqRel) {
            return None;
        }
        *HELD.lock().unwrap_or_else(|p| p.into_inner()) = Some((Instant::now(), sha256));
        Some(Slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        *HELD.lock().unwrap_or_else(|p| p.into_inner()) = None;
        SLOT.store(false, Ordering::Release);
    }
}

fn busy() -> Unanswered {
    let held = *HELD.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((since, sha256)) = held {
        let elapsed = since.elapsed();
        if elapsed > DEADLINE {
            let mut warned = SLOT_WARNED.lock().unwrap_or_else(|p| p.into_inner());
            if warned.is_none_or(|at| at.elapsed() >= Duration::from_secs(60)) {
                *warned = Some(Instant::now());
                tracing::warn!(
                    event = "plugin.inspect.slot_held",
                    sha256 = %hex::encode(sha256),
                    elapsed_s = elapsed.as_secs(),
                    "a plugin inspection has held the one inspection slot past its deadline; every other \
                     uncached inspection is refused until it returns or busbar restarts"
                );
            }
        }
    }
    Unanswered::Unavailable {
        text: "another plugin inspection is loading an image; retry when it finishes".into(),
        retry_after_s: RETRY_AFTER_S,
    }
}

/// Inspect a native plugin candidate under `trust`, returning its [`Described`] metadata.
/// `late` is invoked on the inspect thread if a timed-out inspection eventually completes.
pub fn describe(
    bytes: &[u8],
    manifest: &SignedManifest,
    trust: &TrustConfig,
    host: &'static Host,
    slots: &Arc<SlotTable>,
    late: Box<dyn FnOnce(InspectOutcome) + Send>,
) -> (Result<Described, Unanswered>, InspectOutcome) {
    let sha256 = busbar_contract::crypto::sha256(bytes);
    let refused = |refusal, opened| refused(sha256, refusal, opened);
    let v =
        match crate::admit::verify_held(bytes, manifest, trust, &crate::admit::CryptoFacts::FACADE)
        {
            Ok(v) => v,
            Err(refusal) => return refused(refusal, false),
        };
    let key = (v.sha256, v.former_names.clone());
    if let Some(entry) = locked().answers.get(&key).cloned() {
        return answer_hit(&v, entry);
    }
    if let Some((header, former)) = crate::admit::resident_header(&v.sha256) {
        if former != v.former_names {
            return refused(former_mismatch(&v, former), false);
        }
        let max_out = crate::instance::Ceilings::DEFAULT.max_out;
        let (slots, name, kind) = (Arc::clone(slots), v.name.clone(), v.kind);
        let answer = crate::ffi_thread::on_plugin_thread(move || {
            crate::instance::describe_with(&slots, max_out, &name, kind, |out| {
                header.describe(host, out)
            })
        });
        let answer = match answer {
            Ok(described) => described.and_then(|(described, _)| {
                crate::instance::inspect_checks(&v.name, &described)?;
                Ok(described)
            }),
            Err(_) => return refused(host_panic(&v.name), false),
        };
        let entry = Entry {
            answer,
            header_former: former,
        };
        locked().answers.insert(key, entry.clone());
        return answer_hit(&v, entry);
    }
    if let Some(settled) = settled(&v) {
        return settled;
    }
    let Some(slot) = Slot::try_take(v.sha256) else {
        return (
            Err(busy()),
            InspectOutcome {
                sha256,
                opened: false,
                outcome: Outcome::Refused,
                reason: Some("busy".into()),
            },
        );
    };
    // The slot's last holder may have answered for these bytes, or taken the last room under the cap.
    if let Some(settled) = settled(&v) {
        return settled;
    }
    let shared = Arc::new(Handoff::default());
    let theirs = Arc::clone(&shared);
    let slots = Arc::clone(slots);
    let spawned = std::thread::Builder::new()
        .name("busbar-inspect".into())
        .spawn(move || {
            let _slot = slot;
            let done = open_and_describe(&v, host, &slots);
            theirs.finish(done, late);
        });
    if let Err(e) = spawned {
        return refused(
            Refusal::new(
                RefusalCode::Integrity,
                "inspect",
                format!("the inspect thread could not start: {e}"),
                "a running inspection",
            ),
            false,
        );
    }
    match shared.wait(DEADLINE) {
        Some(done) => done,
        None => (
            Err(Unanswered::Unavailable {
                text: format!(
                    "the plugin's describe did not answer within {} s; its inspection finishes in the \
                     background and holds the one inspection slot until it does",
                    DEADLINE.as_secs()
                ),
                retry_after_s: RETRY_AFTER_S,
            }),
            InspectOutcome {
                sha256,
                opened: true,
                outcome: Outcome::Refused,
                reason: Some("deadline".into()),
            },
        ),
    }
}

fn refused(
    sha256: [u8; 32],
    refusal: Refusal,
    opened: bool,
) -> (Result<Described, Unanswered>, InspectOutcome) {
    let reason = Some(refusal.to_string());
    (
        Err(Unanswered::Refused(refusal)),
        InspectOutcome {
            sha256,
            opened,
            outcome: Outcome::Refused,
            reason,
        },
    )
}

fn former_mismatch(v: &crate::admit::Verified, former: String) -> Refusal {
    Refusal::new(
        RefusalCode::DoorStampMismatch,
        "former_names",
        former,
        v.former_names.clone(),
    )
    .named(&v.name)
}

/// What earlier inspections, or the cap, already settle about `v`: it is answered without an open.
fn settled(v: &crate::admit::Verified) -> Option<(Result<Described, Unanswered>, InspectOutcome)> {
    let cache = locked();
    let key = (v.sha256, v.former_names.clone());
    if let Some(entry) = cache.answers.get(&key).cloned() {
        return Some(answer_hit(v, entry));
    }
    let former = cache
        .opened
        .get(&v.sha256)
        .and_then(|o| o.header_former.clone());
    let refusal = match former.filter(|former| *former != v.former_names) {
        Some(former) => Some(former_mismatch(v, former)),
        None => cache.refused.get(&v.sha256).cloned(),
    };
    drop(cache);
    match refusal {
        Some(refusal) => Some(refused(v.sha256, refusal, false)),
        None => at_cap(v),
    }
}

fn answer_hit(
    v: &crate::admit::Verified,
    entry: Entry,
) -> (Result<Described, Unanswered>, InspectOutcome) {
    let answer = if entry.header_former == v.former_names {
        entry.answer
    } else {
        Err(former_mismatch(v, entry.header_former))
    };
    let reason = answer.as_ref().err().map(ToString::to_string);
    (
        answer.map_err(Unanswered::Refused),
        InspectOutcome {
            sha256: v.sha256,
            opened: false,
            outcome: Outcome::Cached,
            reason,
        },
    )
}

fn at_cap(v: &crate::admit::Verified) -> Option<(Result<Described, Unanswered>, InspectOutcome)> {
    let mut cache = locked();
    if cache.opened.contains_key(&v.sha256) {
        return None;
    }
    let bytes: u64 = cache.opened.values().map(|o| o.bytes).sum();
    let len = v.bytes.len() as u64;
    if cache.opened.len() < CAP_IMAGES && bytes.saturating_add(len) <= CAP_BYTES {
        return None;
    }
    if cache
        .cap_warned
        .is_none_or(|at| at.elapsed() >= Duration::from_secs(3600))
    {
        cache.cap_warned = Some(Instant::now());
        tracing::warn!(
            event = "plugin.inspect.cap_reached",
            images = cache.opened.len(),
            bytes,
            "plugin inspection reached its cap of {CAP_IMAGES} distinct images or {CAP_BYTES} bytes; new images \
             are refused until busbar restarts, which clears it"
        );
    }
    Some((
        Err(Unanswered::Unavailable {
            text: format!(
                "plugin inspection has opened its cap of {CAP_IMAGES} distinct images or {} GiB in this \
                 process; a restart clears it",
                CAP_BYTES >> 30
            ),
            retry_after_s: RETRY_AFTER_S,
        }),
        InspectOutcome {
            sha256: v.sha256,
            opened: false,
            outcome: Outcome::Refused,
            reason: Some("inspect-cap".into()),
        },
    ))
}

fn host_panic(name: &str) -> Refusal {
    Refusal::new(
        RefusalCode::DescribeInvalid,
        "describe",
        "the host panicked while describing the image",
        "a describe answer",
    )
    .named(name)
}

fn open_and_describe(
    v: &crate::admit::Verified,
    host: &'static Host,
    slots: &Arc<SlotTable>,
) -> (Result<Described, Unanswered>, InspectOutcome) {
    let len = v.bytes.len() as u64;
    let record = |pinned: bool, header_former: Option<&str>| {
        let mut cache = locked();
        let opened = cache.opened.entry(v.sha256).or_insert(Opened {
            bytes: len,
            opens: 0,
            pinned: false,
            header_former: None,
        });
        opened.opens += 1;
        opened.pinned |= pinned;
        if let Some(former) = header_former {
            opened.header_former = Some(former.to_owned());
        }
    };
    let (opened, staged) = match crate::admit::open_checked(v) {
        Ok(opened) => opened,
        Err(refusal) => {
            // open_checked closed whatever it opened; the image counts as opened once. Its header's former_names
            // (or, for a fault of the image itself, the refusal) answers every later request without a reopen.
            let former = refusal.field == "former_names";
            record(false, former.then_some(refusal.have.as_str()));
            let mut cache = locked();
            if !former {
                cache.refused.insert(v.sha256, refusal.clone());
            }
            cache.answers.insert(
                (v.sha256, v.former_names.clone()),
                Entry {
                    answer: Err(refusal.clone()),
                    header_former: v.former_names.clone(),
                },
            );
            return refused(v.sha256, refusal, true);
        }
    };
    let header_former = opened.former_names().map(str::to_owned).unwrap_or_default();
    let max_out = crate::instance::Ceilings::DEFAULT.max_out;
    let described = {
        let (slots, name, kind, opened) = (Arc::clone(slots), v.name.as_str(), v.kind, &opened);
        crate::ffi_thread::on_plugin_thread(move || {
            crate::instance::describe_with(&slots, max_out, name, kind, |out| {
                opened.describe(host, out)
            })
        })
    };
    let answer = match described {
        Ok(described) => described.and_then(|(described, _)| {
            crate::instance::inspect_checks(&v.name, &described)?;
            Ok(described)
        }),
        Err(_) => {
            // Host panic mid-entry: leak handle rather than closing an inconsistent image.
            core::mem::forget(opened);
            core::mem::forget(staged);
            record(true, Some(header_former.as_str()));
            let refusal = host_panic(&v.name);
            locked().answers.insert(
                (v.sha256, v.former_names.clone()),
                Entry {
                    answer: Err(refusal.clone()),
                    header_former,
                },
            );
            return (
                Err(Unanswered::Refused(refusal)),
                InspectOutcome {
                    sha256: v.sha256,
                    opened: true,
                    outcome: Outcome::Refused,
                    reason: Some("host-panic".into()),
                },
            );
        }
    };
    crate::stage::close_on_worker(opened);
    let pinned = staged.still_loaded();
    drop(staged);
    record(pinned, Some(header_former.as_str()));
    locked().answers.insert(
        (v.sha256, v.former_names.clone()),
        Entry {
            answer: answer.clone(),
            header_former,
        },
    );
    let outcome = if pinned {
        Outcome::Pinned
    } else {
        Outcome::Unloaded
    };
    let reason = match &answer {
        Err(refusal) => Some(refusal.to_string()),
        Ok(_) if pinned => Some("still-mapped".into()),
        Ok(_) => None,
    };
    (
        answer.map_err(Unanswered::Refused),
        InspectOutcome {
            sha256: v.sha256,
            opened: true,
            outcome,
            reason,
        },
    )
}

/// The request thread's wait and the inspect thread's answer, decided under one lock: either the request takes
/// the answer, or it has gone and the inspect thread reports `late`.
#[derive(Default)]
struct Handoff {
    state: Mutex<HandoffState>,
    ready: Condvar,
}

#[derive(Default)]
struct HandoffState {
    done: Option<(Result<Described, Unanswered>, InspectOutcome)>,
    abandoned: bool,
}

impl Handoff {
    fn finish(
        &self,
        done: (Result<Described, Unanswered>, InspectOutcome),
        late: Box<dyn FnOnce(InspectOutcome) + Send>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.abandoned {
            drop(state);
            let (_, outcome) = done;
            let reason = match (outcome.outcome, outcome.reason) {
                (word, Some(reason)) => format!("{}: {reason}", word.word()),
                (word, None) => word.word().to_owned(),
            };
            late(InspectOutcome {
                sha256: outcome.sha256,
                opened: outcome.opened,
                outcome: Outcome::Late,
                reason: Some(reason),
            });
        } else {
            state.done = Some(done);
            self.ready.notify_all();
        }
    }

    fn wait(&self, deadline: Duration) -> Option<(Result<Described, Unanswered>, InspectOutcome)> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (mut state, _) = self
            .ready
            .wait_timeout_while(state, deadline, |s| s.done.is_none())
            .unwrap_or_else(|p| p.into_inner());
        match state.done.take() {
            Some(done) => Some(done),
            None => {
                state.abandoned = true;
                None
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/inspect_tests.rs"]
mod tests;
