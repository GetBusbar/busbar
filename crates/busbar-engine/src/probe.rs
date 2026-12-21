// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Background active health probers, trust sightings, unverified-count sweeps, and plane ticks.
//!
//! Runs on a dedicated background thread off the data path; missed ticks are skipped, never burst.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use busbar_host::carriers::{self, Running};
use busbar_host::errors::Refusal;

use crate::pipeline::Node;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TICK: Duration = Duration::from_millis(200);
const SIGHT_EVERY: Duration = Duration::from_secs(30);
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// Starts active probes, trust sightings, unverified sweeps, and plane ticks across live generations.
pub fn start(node: &Arc<Node>) -> Result<Running, Refusal> {
    let node = Arc::clone(node);
    carriers::background("busbar-probes", move || {
        let active = Arc::clone(&node);
        let sighted = Arc::clone(&node);
        vec![
            Box::pin(async move { prober_loop(&active).await }),
            Box::pin(async move { sighter(&sighted).await }),
            Box::pin(ticks(Arc::clone(&node))),
            Box::pin(async move { sweeper(&node).await }),
        ]
    })
}

async fn ticks(node: Arc<Node>) {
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
}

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

async fn sweeper(node: &Node) {
    loop {
        carriers::sleep(SWEEP_EVERY).await;
        if node.is_stopping() {
            return;
        }
        node.sweep_unverified(false);
    }
}
