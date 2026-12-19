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

/// Starts the active-probe, trust-sighting and unverified-sweep loops across live generations.
pub fn start(node: &Arc<Node>) -> Result<Option<Running>, Refusal> {
    let node = Arc::clone(node);
    carriers::background("busbar-probes", move || {
        let active = Arc::clone(&node);
        let sighted = Arc::clone(&node);
        let tasks: Vec<Pin<Box<dyn Future<Output = ()>>>> = vec![
            Box::pin(async move { prober_loop(&active).await }),
            Box::pin(async move { sighter(&sighted).await }),
            Box::pin(async move { sweeper(&node).await }),
        ];
        tasks
    })
    .map(Some)
}

/// The plane ticks (`admin(ADMIN_TICK)`), off the data path: every `D_TICK_S` for each plane of the generation in force
/// that states one, the PUSHes it answers queued on its serving's push hub.
pub fn ticks(node: &Arc<Node>) -> Result<Running, Refusal> {
    let node = Arc::clone(node);
    carriers::background("busbar-ticks", move || {
        let ticker = async move {
            let mut last = BTreeMap::new();
            loop {
                carriers::sleep(Duration::from_secs(1)).await;
                for serving in node.servings().iter().filter(|s| s.snapshot.tick_s > 0) {
                    let at = last.entry(Arc::as_ptr(&serving.plane).addr());
                    let at = at.or_insert_with(Instant::now);
                    if at.elapsed().as_secs() >= serving.snapshot.tick_s {
                        *at = Instant::now();
                        if let Err(why) = serving.tick().await {
                            crate::pipeline::warn(&format!("plane tick: {why}"));
                        }
                    }
                }
            }
        };
        vec![Box::pin(ticker) as Pin<Box<dyn Future<Output = ()>>>]
    })
}

/// Active-probe scheduler across the current `node.servings()` generation (tracks live config applies).
async fn prober_loop(node: &Node) {
    let mut gen_ptr: usize = 0;
    let mut schedule: BTreeMap<(usize, usize), Instant> = BTreeMap::new();
    loop {
        if node.is_stopping() {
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
            if node.is_stopping() {
                return;
            }
            let Some(serving) = servings.get(plane) else {
                continue;
            };
            let Some(member) = serving.snapshot.members.get(at) else {
                continue;
            };
            let call = carriers::within(PROBE_TIMEOUT, crate::exchange::probe(serving, member));
            let ok = matches!(Box::pin(call).await, Some(Ok(true)));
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
        if node.is_stopping() {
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
        if node.is_stopping() {
            return;
        }
        node.sweep_unverified(false);
    }
}
