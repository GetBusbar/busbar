// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The health probers (rc1's `probe.rs`, docs/configuration.md "Health probing"): one prober per member whose
//! provider entry states `health: {mode: active}`, probing it once per `interval_secs` tick on its own schedule.
//! A tick the prober missed (a slow probe, a starved thread) is skipped, never burst. The probers run on one
//! background thread of their own, off the data path, until the node stops.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use busbar_errors::Refusal;
use busbar_host::carriers::{self, Running};

use crate::pipeline::Node;

/// rc1's `health.default_probe_timeout_secs`: a probe exchange that takes longer is abandoned.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// How often the active-probe scheduler wakes to check due members and generation swaps.
const PROBE_TICK: Duration = Duration::from_millis(200);
/// rc1's `health.default_probe_interval_secs`: how often a counterparty due a sighting is sighted.
const SIGHT_EVERY: Duration = Duration::from_secs(30);
/// rc1's `UNVERIFIED_SWEEP`: how often the held-back Verify refusal counts are written.
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// Starts the probers of `node`'s probed members; `None` when no member is probed.
pub fn start(node: &Arc<Node>) -> Result<Option<Running>, Refusal> {
    let probed = node
        .servings()
        .iter()
        .any(|serving| serving.snapshot.members.iter().any(|m| m.probe.is_some()));
    // A node whose planes hold trust counterparties sweeps its held-back destination_unverified counts.
    let trusted = node
        .servings()
        .iter()
        .any(|s| !s.snapshot.parties.is_empty());
    if !probed && !trusted {
        return Ok(None);
    }
    let node = Arc::clone(node);
    carriers::background("busbar-probes", move || {
        let mut tasks: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
        if probed {
            let active = Arc::clone(&node);
            tasks.push(Box::pin(async move { prober_loop(&active).await }));
        }
        if trusted {
            let sighted = Arc::clone(&node);
            tasks.push(Box::pin(async move { sighter(&sighted).await }));
            tasks.push(Box::pin(async move { sweeper(&node).await }));
        }
        tasks
    })
    .map(Some)
}

/// Active-probe scheduler across the current `node.servings()` generation (tracks live config applies).
async fn prober_loop(node: &Node) {
    let mut gen_ptr: usize = 0;
    let mut schedule: BTreeMap<(usize, usize), Instant> = BTreeMap::new();
    loop {
        if node.stopping() {
            return;
        }
        let servings = node.servings();
        let ptr = Arc::as_ptr(&servings).addr();
        let now = Instant::now();
        if ptr != gen_ptr {
            gen_ptr = ptr;
            schedule.clear();
            for (plane, serving) in servings.iter().enumerate() {
                for (at, member) in serving.snapshot.members.iter().enumerate() {
                    if let Some(every) = member.probe {
                        schedule.insert((plane, at), now + every);
                    }
                }
            }
        }
        let mut due = Vec::new();
        for (&(plane, at), next) in &mut schedule {
            if now < *next {
                continue;
            }
            let Some(every) = servings
                .get(plane)
                .and_then(|s| s.snapshot.members.get(at))
                .and_then(|m| m.probe)
            else {
                continue;
            };
            due.push((plane, at));
            *next += every;
            while *next <= now {
                *next += every;
            }
        }
        for (plane, at) in due {
            if node.stopping() {
                return;
            }
            let Some(serving) = servings.get(plane) else {
                continue;
            };
            let Some(member) = serving.snapshot.members.get(at) else {
                continue;
            };
            let ok = matches!(
                Box::pin(carriers::within(
                    PROBE_TIMEOUT,
                    crate::exchange::probe(serving, member),
                ))
                .await,
                Some(Ok(true))
            );
            serving.set_probe(at, ok);
        }
        carriers::sleep(PROBE_TICK).await;
    }
}

/// rc1's sightings of the trust books' counterparties (its probers' `sight_due`): at every tick each member of the
/// generation in force whose counterparty is due is sighted, all of them at once, until the node stops.
async fn sighter(node: &Node) {
    let mut began = Instant::now();
    loop {
        carriers::sleep(SIGHT_EVERY.saturating_sub(began.elapsed())).await;
        if node.stopping() {
            return;
        }
        began = Instant::now();
        let (servings, now) = (node.servings(), crate::trust::now_ms());
        let mut sights: Vec<Pin<Box<dyn Future<Output = ()> + '_>>> = Vec::new();
        for serving in servings.iter() {
            let members = serving.snapshot.members.iter();
            for member in members.filter(|m| serving.trust.due(&m.upstream, now)) {
                let sight = crate::exchange::probe(serving, member);
                sights.push(Box::pin(async move {
                    let _ = Box::pin(carriers::within(PROBE_TIMEOUT, sight)).await;
                }));
            }
        }
        std::future::poll_fn(|cx| {
            sights.retain_mut(|sight| sight.as_mut().poll(cx).is_pending());
            if sights.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// rc1's once-a-minute sweep of the destination_unverified counts held back, until the node stops (its last pass is
/// the drain's, [`Node::sweep_unverified`] with `drain`).
async fn sweeper(node: &Node) {
    loop {
        carriers::sleep(SWEEP_EVERY).await;
        if node.stopping() {
            return;
        }
        node.sweep_unverified(false);
    }
}
