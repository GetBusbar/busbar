// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #288, DATAGRAM-CARRIER D3: dimpl draws every random byte through the provider's `SecureRandom`,
//! which the backend backs with its DRBG; no other generator feeds a DTLS association.
//!
//! A real DTLS 1.2 handshake between two dimpl endpoints built on [`dtls_provider`], each with its
//! own recording `SecureRandom` that delegates to the backend's. Every random value that reaches
//! the wire or the engine is found among that side's recorded draws:
//! - the handshake Random of the ClientHello and of the ServerHello;
//! - the DTLS 1.2 cookie secret, drawn when the server meets its first ClientHello;
//! - the AES-GCM explicit nonce of every encrypted record, the Finished and application data;
//! - the retransmit timer jitter, drawn again when a lost flight is sent once more.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use busbar_crypto::dtls::{dtls_provider, dtls_self_signed, DtlsCert};
use dimpl::crypto::{CryptoProvider, SecureRandom};
use dimpl::{Config, CryptoError, Dtls, DtlsCertificate, Output};

/// One endpoint's random source: the backend's own, every draw recorded in order.
#[derive(Debug)]
struct Recording(Mutex<Vec<Vec<u8>>>);

impl Recording {
    const fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    fn draws(&self) -> Vec<Vec<u8>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn count(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

impl SecureRandom for Recording {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        backend().secure_random.fill(buf)?;
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(buf.to_vec());
        Ok(())
    }
}

fn backend() -> CryptoProvider {
    dtls_provider().expect("the software backend provides DTLS")
}

/// An endpoint on the backend's provider, drawing through `rng`, in the server role.
fn endpoint(rng: &'static Recording, cert: &DtlsCert, now: Instant) -> Dtls {
    let provider = CryptoProvider {
        secure_random: rng,
        ..backend()
    };
    let config = Config::builder()
        .with_crypto_provider(provider)
        .build()
        .expect("a config on the backend's provider");
    let certificate = DtlsCertificate {
        certificate: cert.der().to_vec(),
        private_key: cert.handle().to_vec(),
    };
    Dtls::new_12(Arc::new(config), certificate, now)
}

/// What one poll cycle of `side` produced.
#[derive(Default)]
struct Flight {
    packets: Vec<Vec<u8>>,
    timeout: Option<Instant>,
    connected: bool,
    data: Vec<u8>,
}

fn poll(side: &mut Dtls) -> Flight {
    let mut flight = Flight::default();
    let mut buf = vec![0_u8; 4096];
    loop {
        match side.poll_output(&mut buf) {
            Output::Packet(p) => flight.packets.push(p.to_vec()),
            Output::Connected => flight.connected = true,
            Output::ApplicationData(d) => flight.data.extend_from_slice(d),
            Output::Timeout(at) => {
                flight.timeout = Some(at);
                return flight;
            }
            Output::BufferTooSmall { needed } => buf.resize(needed, 0),
            _ => {}
        }
    }
}

/// One DTLS record of a datagram: content type, epoch and fragment.
struct Record {
    kind: u8,
    epoch: u16,
    fragment: Vec<u8>,
}

/// The records of one datagram (13-byte DTLS record header, then the fragment).
fn records(datagram: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    let mut rest = datagram;
    while rest.len() >= 13 {
        let len = usize::from(u16::from_be_bytes([rest[11], rest[12]]));
        let fragment = rest[13..13 + len].to_vec();
        out.push(Record {
            kind: rest[0],
            epoch: u16::from_be_bytes([rest[3], rest[4]]),
            fragment,
        });
        rest = &rest[13 + len..];
    }
    out
}

const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;

/// The 32-byte Random of the first plaintext hello of `msg_type` in `packets` (12-byte DTLS
/// handshake header, 2-byte version, then the Random).
fn hello_random(packets: &[Vec<u8>], msg_type: u8) -> [u8; 32] {
    packets
        .iter()
        .flat_map(|p| records(p.as_slice()))
        .filter(|r| r.kind == HANDSHAKE && r.epoch == 0 && r.fragment.first() == Some(&msg_type))
        .find_map(|r| {
            r.fragment
                .get(14..46)
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
        })
        .expect("the hello is on the wire")
}

/// `bytes` is one of `draws`, or lies inside one (a DTLS 1.2 Random's 28 random bytes).
fn drawn(draws: &[Vec<u8>], bytes: &[u8]) -> bool {
    draws
        .iter()
        .any(|d| d.windows(bytes.len()).any(|w| w == bytes))
}

/// One side's recorded draws and the packets it put on the wire.
struct Side {
    draws: Vec<Vec<u8>>,
    packets: Vec<Vec<u8>>,
}

/// What one handshake shows: the draws around the retransmit and the first ClientHello, and each
/// side's draws and wire.
struct Handshake {
    /// The client's draws while its retransmit timer fired and the lost flight went out again.
    retransmit: Vec<Vec<u8>>,
    /// The server's draws while it took its first ClientHello.
    first_client_hello: Vec<Vec<u8>>,
    client: Side,
    server: Side,
}

/// A fresh recording source for one endpoint of one test (each test runs its own handshake).
fn recording() -> &'static Recording {
    Box::leak(Box::new(Recording::new()))
}

/// A DTLS 1.2 handshake whose first client flight is lost, then one application datagram.
fn handshake() -> Handshake {
    let (client_rng, server_rng) = (recording(), recording());
    let now = Instant::now();
    let client_cert = dtls_self_signed().expect("client certificate");
    let server_cert = dtls_self_signed().expect("server certificate");
    let mut client = endpoint(client_rng, &client_cert, now);
    client.set_active(true);
    let mut server = endpoint(server_rng, &server_cert, now);
    // dimpl's driving contract (the connector's DtlsAssociation::new and its first `due` timeout):
    // handle_timeout(now) starts an endpoint, drawing its hello Random (server.rs's ServerHello
    // unwraps it) and, on the client, queueing the first flight; the client's second
    // handle_timeout(now) arms that flight's retransmit timer, so the timeout polled next is the
    // retransmit, not a request to arm.
    client.handle_timeout(now).expect("the client starts");
    client
        .handle_timeout(now)
        .expect("the client arms its first flight");
    server.handle_timeout(now).expect("the server starts");

    // The client's first flight is lost; its retransmit timer fires and draws a fresh jitter.
    let lost = poll(&mut client);
    assert!(!lost.packets.is_empty(), "the client sent its first flight");
    let fire = lost.timeout.expect("the client's retransmit timer");
    assert!(
        fire > now,
        "the polled timeout is the armed retransmit deadline, not a request to arm"
    );
    let before_retransmit = client_rng.count();
    client.handle_timeout(fire).expect("the client retransmits");
    let mut to_server = poll(&mut client).packets;
    assert!(!to_server.is_empty(), "the lost ClientHello is sent again");
    let retransmit = client_rng.draws()[before_retransmit..].to_vec();

    let before_first = server_rng.count();
    let mut first_client_hello = None;
    let mut client_packets = lost.packets;
    let mut server_packets = Vec::new();
    let mut to_client = Vec::new();
    let mut connected = (false, false);
    for _ in 0..32 {
        for p in to_server.drain(..) {
            server
                .handle_packet(&p)
                .expect("the server takes the client's flight");
            if first_client_hello.is_none() {
                first_client_hello = Some(server_rng.draws()[before_first..].to_vec());
            }
        }
        let s = poll(&mut server);
        connected.1 |= s.connected;
        server_packets.extend(s.packets.iter().cloned());
        to_client.extend(s.packets);
        for p in to_client.drain(..) {
            client
                .handle_packet(&p)
                .expect("the client takes the server's flight");
        }
        let c = poll(&mut client);
        connected.0 |= c.connected;
        client_packets.extend(c.packets.iter().cloned());
        to_server.extend(c.packets);
        if connected == (true, true) && to_server.is_empty() {
            break;
        }
    }
    assert_eq!(connected, (true, true), "the handshake completes");

    client
        .send_application_data(b"one datagram")
        .expect("the client sends application data");
    let app = poll(&mut client).packets;
    for p in &app {
        server.handle_packet(p).expect("the server takes the data");
    }
    assert_eq!(poll(&mut server).data, b"one datagram");
    client_packets.extend(app);

    Handshake {
        retransmit,
        first_client_hello: first_client_hello.expect("the server met a ClientHello"),
        client: Side {
            draws: client_rng.draws(),
            packets: client_packets,
        },
        server: Side {
            draws: server_rng.draws(),
            packets: server_packets,
        },
    }
}

#[test]
fn the_retransmit_timers_jitter_is_a_provider_draw() {
    let jitter = handshake().retransmit;
    assert!(
        jitter.iter().any(|d| d.len() == 4),
        "the retransmit timer's jitter is drawn from the provider: {jitter:?}"
    );
}

#[test]
fn the_cookie_secret_is_a_provider_draw_on_the_first_client_hello() {
    let cookie = handshake().first_client_hello;
    assert!(
        cookie.iter().any(|d| d.len() == 32),
        "the cookie secret is drawn from the provider on the first ClientHello: {cookie:?}"
    );
}

/// DTLS 1.2 puts the time in the first four bytes of a hello Random; the other 28 are drawn.
#[test]
fn both_hello_randoms_are_provider_draws() {
    let Handshake { client, server, .. } = handshake();
    let client_random = hello_random(&client.packets, CLIENT_HELLO);
    assert!(
        drawn(&client.draws, &client_random[4..]),
        "the ClientHello Random is the provider's"
    );
    let server_random = hello_random(&server.packets, SERVER_HELLO);
    assert!(
        drawn(&server.draws, &server_random[4..]),
        "the ServerHello Random is the provider's"
    );
}

/// Every encrypted record's AES-GCM explicit nonce (its first 8 bytes), the Finished of each side
/// and the client's application data, is a provider draw.
#[test]
fn every_aes_gcm_explicit_nonce_is_a_provider_draw() {
    let Handshake { client, server, .. } = handshake();
    for (name, side) in [("client", &client), ("server", &server)] {
        let sealed: Vec<Record> = side
            .packets
            .iter()
            .flat_map(|p| records(p.as_slice()))
            .filter(|r| r.epoch > 0)
            .collect();
        assert!(
            sealed.iter().any(|r| r.kind == HANDSHAKE),
            "the {name} sealed its Finished"
        );
        if name == "client" {
            assert!(
                sealed.iter().any(|r| r.kind == APPLICATION_DATA),
                "the client sealed application data"
            );
        }
        for r in &sealed {
            let nonce = &r.fragment[..8];
            assert!(
                side.draws.iter().any(|d| d.as_slice() == nonce),
                "the {name}'s explicit nonce {nonce:02x?} of a type {} record is the provider's",
                r.kind
            );
        }
    }
}
