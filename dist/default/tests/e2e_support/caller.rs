// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// shared by several test binaries; each uses a subset
#![allow(dead_code)]

//! A real WebRTC far end, in process, for the realtime tests: a [`Caller`] (what a browser does: one
//! sendrecv opus audio line and one data channel, offered from a UDP socket on 127.0.0.1) and a
//! [`ProviderPeer`] (what a realtime provider does with the offer the node dials toward it: answer it and
//! connect). Both run the same media stack the webrtc transport links (str0m, at the dist pin) with their
//! own DTLS on the engine's crypto facade ([`crypto`]). Every step is a datagram on loopback: the
//! connectivity checks, DTLS, SCTP and the channel's open. Nothing sleeps longer than [`STEP`].

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Once};
use std::thread;
use std::time::{Duration, Instant};

use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::ChannelId;
use str0m::media::{Direction, MediaKind};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};

mod crypto;

/// The longest a drive loop blocks on its socket before it looks at the media stack's timers again.
pub const STEP: Duration = Duration::from_millis(5);

/// How long the peer behind a [`provider_answer`] keeps answering: past any test's wait.
const PROVIDER_LINGER: Duration = Duration::from_secs(60);

/// A datagram's largest size on loopback.
const DATAGRAM_MAX: usize = 2048;

/// Poll `f` until it holds or `timeout` passes (one last look at the bound); sleeps [`STEP`] between
/// looks. True when it held.
pub fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= deadline {
            return f();
        }
        thread::sleep(STEP);
    }
}

/// The media stack's own random draws (ICE credentials, SSRCs, the data channels' SCTP tags and cookies) come
/// from the crypto facade, once per process: the stack is linked without a fallback source.
fn install_fill() {
    static FILL: Once = Once::new();
    FILL.call_once(|| {
        let _ = str0m_proto::set_fill(crypto::fill);
        let _ = sctp_proto::set_fill(crypto::fill);
    });
}

/// One media stack on one loopback UDP socket, and what it has seen.
struct Peer {
    rtc: Rtc,
    socket: UdpSocket,
    local: SocketAddr,
    /// Channel labels opened, in order.
    opened: Vec<String>,
    /// Each open channel's id, by label.
    channels: HashMap<String, ChannelId>,
    /// Text received on any channel, in order.
    received: Vec<String>,
    buf: Vec<u8>,
}

impl Peer {
    /// A media stack with one opus audio codec, its host candidate a fresh port on 127.0.0.1.
    fn bind() -> Peer {
        install_fill();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a loopback UDP port");
        let local = socket.local_addr().expect("the UDP socket's address");
        let mut rtc = Rtc::builder()
            .set_crypto_provider(Arc::new(crypto::provider()))
            .clear_codecs()
            .enable_opus(true, false)
            .build(Instant::now());
        let host = Candidate::host(local, "udp").expect("a loopback host candidate");
        rtc.add_local_candidate(host);
        Peer {
            rtc,
            socket,
            local,
            opened: Vec::new(),
            channels: HashMap::new(),
            received: Vec::new(),
            buf: vec![0; DATAGRAM_MAX],
        }
    }

    /// Drain the stack's output: send each datagram, note each event; the next timer, or `None` once
    /// the stack has failed.
    fn poll(&mut self) -> Option<Instant> {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(at)) => return Some(at),
                Ok(Output::Transmit(t)) => {
                    // A refused send (the far port gone) is the far end's silence, not ours to fail.
                    let _ = self.socket.send_to(&t.contents, t.destination);
                }
                Ok(Output::Event(event)) => self.event(event),
                Err(_) => return None,
            }
        }
    }

    fn event(&mut self, event: Event) {
        match event {
            Event::ChannelOpen(id, label) => {
                self.channels.insert(label.clone(), id);
                self.opened.push(label);
            }
            Event::ChannelData(data) if !data.binary => {
                self.received
                    .push(String::from_utf8_lossy(&data.data).into_owned());
            }
            _ => {}
        }
    }

    /// Drive the stack (timers, sockets) until `done` holds, the stack fails or `timeout` passes. True
    /// when `done` held.
    fn drive(&mut self, timeout: Duration, mut done: impl FnMut(&Peer) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let wake = self.poll();
            if done(self) {
                return true;
            }
            let Some(wake) = wake else {
                return false;
            };
            let now = Instant::now();
            if now >= deadline || !self.rtc.is_alive() {
                return false;
            }
            let wait = wake
                .saturating_duration_since(now)
                .min(deadline - now)
                .clamp(Duration::from_millis(1), STEP);
            self.socket
                .set_read_timeout(Some(wait))
                .expect("set the UDP read timeout");
            // A timeout, or an error a refused earlier send left on the socket: either way, nothing read.
            if let Ok((n, source)) = self.socket.recv_from(&mut self.buf) {
                if let Ok(datagram) =
                    Receive::new(Protocol::Udp, source, self.local, &self.buf[..n])
                {
                    let _ = self
                        .rtc
                        .handle_input(Input::Receive(Instant::now(), datagram));
                }
            }
            let _ = self.rtc.handle_input(Input::Timeout(Instant::now()));
        }
    }

    /// Write `text` on the open channel `label`; false when it is not open or the write was refused.
    fn send(&mut self, label: &str, text: &str) -> bool {
        let Some(id) = self.channels.get(label).copied() else {
            return false;
        };
        let sent = match self.rtc.channel(id) {
            Some(mut channel) => matches!(channel.write(false, text.as_bytes()), Ok(true)),
            None => false,
        };
        // Put the write on the wire now.
        let _ = self.poll();
        sent
    }
}

/// A browser placing a realtime call: one sendrecv opus audio line and one data channel, offered from a
/// UDP socket on 127.0.0.1 (its one host candidate).
pub struct Caller {
    peer: Peer,
    label: String,
    offer: String,
    pending: Option<SdpPendingOffer>,
}

impl Caller {
    /// A caller whose offer carries one sendrecv opus audio line and one data channel `label`.
    pub fn new(label: &str) -> Caller {
        let mut peer = Peer::bind();
        let mut change = peer.rtc.sdp_api();
        change.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        change.add_channel(label.to_owned());
        let (offer, pending) = change.apply().expect("an offer for the new lines");
        Caller {
            peer,
            label: label.to_owned(),
            offer: offer.to_sdp_string(),
            pending: Some(pending),
        }
    }

    /// The offer: the body to POST as `application/sdp`.
    pub fn offer(&self) -> String {
        self.offer.clone()
    }

    /// The caller's UDP address (its host candidate).
    pub fn local_addr(&self) -> SocketAddr {
        self.peer.local
    }

    /// Apply the node's answer body. Panics on an answer the media stack refuses, or a second answer.
    pub fn answer(&mut self, sdp: &str) {
        let pending = self
            .pending
            .take()
            .expect("one answer per offer (Caller::answer called twice)");
        let answer = SdpAnswer::from_sdp_string(sdp)
            .unwrap_or_else(|e| panic!("the answer is not a description ({e:?}):\n{sdp}"));
        self.peer
            .rtc
            .sdp_api()
            .accept_answer(pending, answer)
            .unwrap_or_else(|e| panic!("the media stack refuses the answer ({e:?}):\n{sdp}"));
    }

    /// Drive connectivity checks, DTLS and SCTP until the channel is open (true) or `timeout` passes.
    pub fn connect(&mut self, timeout: Duration) -> bool {
        let label = self.label.clone();
        self.peer.drive(timeout, |p| p.opened.contains(&label))
    }

    /// Whether the channel is open.
    pub fn is_open(&self) -> bool {
        self.peer.opened.contains(&self.label)
    }

    /// Write `text` on the channel; false when it is not open or the write was refused.
    pub fn send(&mut self, text: &str) -> bool {
        let label = self.label.clone();
        self.peer.send(&label, text)
    }

    /// Keep the session alive (answer checks, retransmit, take data) until `stop` holds or `timeout`
    /// passes. True when `stop` held.
    pub fn run_until(&mut self, timeout: Duration, mut stop: impl FnMut() -> bool) -> bool {
        self.peer.drive(timeout, |_| stop())
    }

    /// Drive until `text` has arrived on the channel (true) or `timeout` passes.
    pub fn receive(&mut self, text: &str, timeout: Duration) -> bool {
        self.peer
            .drive(timeout, |p| p.received.iter().any(|m| m == text))
    }

    /// The text received on the channel so far, in order.
    pub fn received(&self) -> &[String] {
        &self.peer.received
    }
}

/// A realtime provider's end of the leg the node dials: it answers the node's offer from a UDP socket on
/// 127.0.0.1 and connects when driven.
pub struct ProviderPeer {
    peer: Peer,
    answer: String,
}

impl ProviderPeer {
    /// A peer that has accepted `offer`. Panics on an offer the media stack refuses.
    pub fn new(offer: &str) -> ProviderPeer {
        let mut peer = Peer::bind();
        let offer = SdpOffer::from_sdp_string(offer)
            .unwrap_or_else(|e| panic!("the offer is not a description ({e:?}):\n{offer}"));
        let answer = peer
            .rtc
            .sdp_api()
            .accept_offer(offer)
            .unwrap_or_else(|e| panic!("the media stack refuses the offer ({e:?})"));
        ProviderPeer {
            peer,
            answer: answer.to_sdp_string(),
        }
    }

    /// The answer: the body a provider returns for the offer.
    pub fn answer(&self) -> String {
        self.answer.clone()
    }

    /// The peer's UDP address (its host candidate).
    pub fn local_addr(&self) -> SocketAddr {
        self.peer.local
    }

    /// Drive connectivity checks, DTLS and SCTP until a channel the offerer opened is open here (true)
    /// or `timeout` passes.
    pub fn connect(&mut self, timeout: Duration) -> bool {
        self.peer.drive(timeout, |p| !p.opened.is_empty())
    }

    /// The labels of the channels opened, in order.
    pub fn opened(&self) -> &[String] {
        &self.peer.opened
    }

    /// Write `text` on the open channel `label`; false when it is not open or the write was refused.
    pub fn send(&mut self, label: &str, text: &str) -> bool {
        self.peer.send(label, text)
    }

    /// Keep the session alive until `stop` holds or `timeout` passes. True when `stop` held.
    pub fn run_until(&mut self, timeout: Duration, mut stop: impl FnMut() -> bool) -> bool {
        self.peer.drive(timeout, |_| stop())
    }

    /// Drive until `text` has arrived on a channel (true) or `timeout` passes.
    pub fn receive(&mut self, text: &str, timeout: Duration) -> bool {
        self.peer
            .drive(timeout, |p| p.received.iter().any(|m| m == text))
    }

    /// The text received so far, in order.
    pub fn received(&self) -> &[String] {
        &self.peer.received
    }
}

/// A real answer for `offer` (the offer the node dials toward its provider), so what the plane hands back
/// as the far end's description is one a media stack wrote. The peer behind it keeps answering on its own
/// thread for a minute, so the node's checks and handshake toward it can complete.
pub fn provider_answer(offer: &str) -> String {
    let mut peer = ProviderPeer::new(offer);
    let answer = peer.answer();
    thread::spawn(move || {
        peer.run_until(PROVIDER_LINGER, || false);
    });
    answer
}

/// The facade-backed DTLS provider's own proof (see `crypto::self_check`).
pub fn crypto_self_check() -> Result<(), String> {
    crypto::self_check()
}
