// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The in-process WebRTC caller the realtime e2e tests drive (`e2e_support::caller`), proven against
//! itself before any engine path exists: a [`Caller`] and a [`ProviderPeer`] connect to each other over
//! loopback (ICE connectivity checks, DTLS, SCTP, the data channel opened), and a description from
//! [`provider_answer`] is a real answer a caller accepts. No node is booted; nothing leaves loopback.

#![cfg(unix)]

mod common;
mod e2e_support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use e2e_support::caller::{provider_answer, wait_until, Caller, ProviderPeer};

/// The data channel an OpenAI Realtime client opens.
const LABEL: &str = "oai-events";

/// Long enough for a loopback handshake on a loaded runner; only a broken harness reaches it.
const CONNECT: Duration = Duration::from_secs(20);

#[test]
fn the_far_end_dtls_runs_on_the_crypto_facade_and_passes_its_own_checks() {
    e2e_support::caller::crypto_self_check().expect("the facade-backed DTLS provider");
}

#[test]
fn the_offer_is_one_sendrecv_opus_audio_line_and_one_data_channel_on_loopback() {
    let caller = Caller::new(LABEL);
    let offer = caller.offer();
    assert_eq!(offer.matches("m=audio ").count(), 1, "{offer}");
    assert_eq!(offer.matches("m=application ").count(), 1, "{offer}");
    assert!(offer.contains("webrtc-datachannel"), "{offer}");
    assert!(offer.contains("a=sendrecv"), "{offer}");
    assert!(
        offer.to_ascii_lowercase().contains("opus/48000/2"),
        "{offer}"
    );
    assert!(offer.contains("a=fingerprint:sha-256 "), "{offer}");
    let port = caller.local_addr().port();
    assert!(
        offer.contains(&format!("127.0.0.1 {port} typ host")),
        "the offer names the caller's loopback port as a host candidate: {offer}"
    );
}

#[test]
fn a_caller_and_a_provider_peer_connect_over_loopback_and_open_the_channel() {
    let mut caller = Caller::new(LABEL);
    let mut peer = ProviderPeer::new(&caller.offer());
    let answer = peer.answer();
    let peer_port = peer.local_addr().port();
    assert!(
        answer.contains(&format!("127.0.0.1 {peer_port} typ host")),
        "the answer names the peer's loopback port: {answer}"
    );
    caller.answer(&answer);

    let caller_done = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&caller_done);
    let far = thread::spawn(move || {
        let opened = peer.connect(CONNECT);
        // Keep answering until the caller has seen its side open too.
        peer.run_until(CONNECT, || done.load(Ordering::SeqCst));
        (opened, peer)
    });
    let opened = caller.connect(CONNECT);
    caller_done.store(true, Ordering::SeqCst);
    let (peer_opened, peer) = far.join().expect("the provider peer's thread");

    assert!(opened, "the caller's channel `{LABEL}` opened");
    assert!(caller.is_open());
    assert!(
        peer_opened,
        "the provider peer saw the caller's channel open"
    );
    assert_eq!(peer.opened(), [LABEL.to_owned()]);
}

#[test]
fn the_channel_carries_text_both_ways_once_open() {
    let mut caller = Caller::new(LABEL);
    let mut peer = ProviderPeer::new(&caller.offer());
    caller.answer(&peer.answer());

    let caller_done = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&caller_done);
    let far = thread::spawn(move || {
        let opened = peer.connect(CONNECT);
        let sent = opened && peer.send(LABEL, "from the provider");
        let heard = sent && peer.receive("from the caller", CONNECT);
        // Keep answering until the caller has heard the provider too.
        peer.run_until(CONNECT, || done.load(Ordering::SeqCst));
        (opened, sent, heard, peer)
    });
    assert!(caller.connect(CONNECT), "the caller's side opened");
    assert!(caller.send("from the caller"));
    let heard = caller.receive("from the provider", CONNECT);
    caller_done.store(true, Ordering::SeqCst);
    let (opened, sent, peer_heard, peer) = far.join().expect("the provider peer's thread");

    assert!(opened && sent, "the provider peer's side opened and sent");
    assert!(
        heard,
        "the caller received the provider's text: {:?}",
        caller.received()
    );
    assert!(
        peer_heard,
        "the provider peer received the caller's text: {:?}",
        peer.received()
    );
}

#[test]
fn provider_answer_is_a_real_answer_the_offerer_accepts() {
    let mut caller = Caller::new(LABEL);
    let answer = provider_answer(&caller.offer());
    assert!(answer.starts_with("v=0"), "{answer}");
    assert!(answer.contains("a=fingerprint:sha-256 "), "{answer}");
    assert!(answer.contains("typ host"), "{answer}");
    // A real answer: the offerer's media stack takes it, and the peer behind it connects.
    caller.answer(&answer);
    assert!(
        caller.connect(CONNECT),
        "the caller connected to provider_answer's peer"
    );
}

#[test]
fn wait_until_returns_as_soon_as_the_condition_holds_and_false_at_the_bound() {
    let mut n = 0;
    assert!(wait_until(Duration::from_secs(5), || {
        n += 1;
        n == 3
    }));
    assert_eq!(n, 3);
    assert!(!wait_until(Duration::from_millis(30), || false));
}
