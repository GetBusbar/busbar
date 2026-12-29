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

pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TICK: Duration = Duration::from_millis(200);
const SIGHT_EVERY: Duration = Duration::from_secs(30);
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// Starts active probes, trust sightings, unverified sweeps, and plane ticks across live generations.
pub fn start(node: &Arc<Node>) -> Result<Running, Refusal> {
    let node = Arc::clone(node);
    carriers::background("busbar-probes", move || {
        let active = Arc::clone(&node);
        let sighted = Arc::clone(&node);
        let followed = Arc::clone(&node);
        vec![
            Box::pin(async move { prober_loop(&active).await }),
            Box::pin(async move { sighter(&sighted).await }),
            Box::pin(ticks(Arc::clone(&node))),
            Box::pin(async move { sweeper(&node).await }),
            Box::pin(async move { follower(&followed).await }),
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

impl_one! {
    async fn prober_loop(node: &Node) { let mut gen_ptr: usize = 0; let mut schedule: BTreeMap<(usize, usize), Instant> = BTreeMap::new(); let mut in_flight: InFlight<'_> = Vec::new(); loop { if node.is_stopping() { return; } let servings = node.servings(); let ptr = Arc::as_ptr(&servings).addr(); let now = Instant::now(); if ptr != gen_ptr { gen_ptr = ptr; schedule.clear(); in_flight.clear(); for (plane, serving) in servings.iter().enumerate() { for (at, member) in serving.snapshot.members.iter().enumerate() {  if let Some(first) = member.probe.and_then(|every| now.checked_add(every)) { schedule.insert((plane, at), first); }; if member.probe.is_none() { if let Some(lane) = serving.lanes.get(at) { lane.unhealthy.store(false, std::sync::atomic::Ordering::Release); } } } } } let mut due = Vec::new(); for (&(plane, at), next) in &mut schedule { if now < *next { continue; } let Some(every) = servings .get(plane) .and_then(|s| s.snapshot.members.get(at)) .and_then(|m| m.probe) else { continue; }; due.push((plane, at)); while let Some(later) = next.checked_add(every).filter(|_| *next <= now) { *next = later; } }  for (plane, at) in due { if in_flight.iter().any(|(key, _)| *key == (plane, at)) { continue; } let Some(timeout) = servings .get(plane) .and_then(|s| s.snapshot.members.get(at)) .map(|m| m.probe_timeout.unwrap_or(PROBE_TIMEOUT)) else { continue; }; let servings_ref = Arc::clone(&servings); in_flight.push(( (plane, at), Box::pin(async move { let Some(serving) = servings_ref.get(plane) else { return; }; let Some(member) = serving.snapshot.members.get(at) else { return; }; let call = crate::exchange::probe(serving, member); let said = Box::pin(carriers::within(timeout, call)).await; if !Arc::ptr_eq(&servings_ref, &node.servings()) { return; } let ok = matches!(said, Some(Ok(true))); if !ok && serving.lanes.get(at).is_some_and(|lane| !lane.unhealthy.load(std::sync::atomic::Ordering::Acquire)) { crate::pipeline::warn(&format!("member {:?} failed its health probe and takes no traffic until one succeeds: {}", member.name, why_not(said.as_ref()))); } serving.set_probe(at, ok); }), )); } poll_for(PROBE_TICK, &mut in_flight).await; } }  async fn poll_for(dur: Duration, tasks: &mut InFlight<'_>) { let mut sleep = Box::pin(carriers::sleep(dur)); std::future::poll_fn(|cx| { tasks.retain_mut(|(_, task)| task.as_mut().poll(cx).is_pending()); if sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending } }) .await; } type InFlight<'a> = Vec<((usize, usize), Pin<Box<dyn Future<Output = ()> + 'a>>)>; pub(crate) type Tasks<'a> = Vec<Pin<Box<dyn Future<Output = ()> + 'a>>>;  pub(crate) async fn all(mut tasks: Tasks<'_>) { std::future::poll_fn(|cx| { tasks.retain_mut(|task| task.as_mut().poll(cx).is_pending()); if tasks.is_empty() { Poll::Ready(()) } else { Poll::Pending } }) .await; } async fn sighter(node: &Node) { let mut began = Instant::now(); loop { carriers::sleep(SIGHT_EVERY.saturating_sub(began.elapsed())).await; if node.is_stopping() { return; } began = Instant::now(); let (servings, now) = (node.servings(), crate::trust::now_ms()); let mut sights: Tasks<'_> = Vec::new(); for serving in servings.iter() { for member in serving.snapshot.members.iter().filter(|m| serving.trust.due(&m.name, now)) { let crate::trust::VerifyFlight::Leader(guard) = serving.trust.begin_verify_flight(&member.name) else { continue }; let timeout = member.probe_timeout.unwrap_or(PROBE_TIMEOUT).min(SIGHT_EVERY); sights.push(Box::pin(async move { let before = serving.trust.sighting_seq(&member.name); let res = Box::pin(carriers::within(timeout, crate::exchange::probe_sight(serving, member))).await; match res { Some(Ok(crate::exchange::ProbeOutcome::Declined)) => {} Some(Ok(crate::exchange::ProbeOutcome::Ok)) if serving.trust.sighting_seq(&member.name) > before => {} _ => if serving.plane.verify_manifest() { if !serving.trust.is_stale(&member.name) { crate::pipeline::warn(&format!("member {:?} could not be sighted and is stale until a sighting succeeds: {}", member.name, why_not(res.as_ref()))); } serving.trust.record_probe_failure(&member.name, crate::trust::now_ms()); } } guard.complete(); })); } } all(sights).await; } }
    /// Why a probe did not succeed, in words for the console.
    pub(crate) fn why_not<T>(said: Option<&Result<T, String>>) -> &str { match said { None => "it did not end in time", Some(Err(why)) => why.as_str(), Some(Ok(_)) => "its answer does not count as a success" } }
    async fn follower(node: &Node) { loop { carriers::sleep(Duration::from_secs(5)).await; if node.is_stopping() { return; }; if let Err(why) = node.keys().follow_store().await { crate::pipeline::warn(&format!("key table follow_store: {why}")); }; if let Err(why) = node.refresh_holds().await { crate::pipeline::warn(&format!("directory holds refresh: {why}")); } node.refresh_due_auth(); } }
}

async fn sweeper(node: &Node) {
    loop {
        carriers::sleep(SWEEP_EVERY).await;
        if node.is_stopping() {
            return;
        }
        node.sweep_unverified(false);
        node.sweep_mints().await;
        node.sweep_replays(SWEEP_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stalled_probe_delays_no_other() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        rt.block_on(async {
            // The first ends only once the second has run: one after the other never finishes.
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let stalled = async move {
                let _ = rx.await;
            };
            let prompt = async move {
                let _ = tx.send(());
            };
            let tasks: Tasks<'_> = vec![Box::pin(stalled), Box::pin(prompt)];
            let ran = carriers::within(Duration::from_secs(5), all(tasks)).await;
            assert_eq!(ran, Some(()));
        });
    }
}
