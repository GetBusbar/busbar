// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The real transport sessions the datagram tests' scripted transports hand back from `begin`: one linked
//! MIN-3 framer (busbar-plugin-test's dial fixture, the `plugin!` image the plugin bench drives too), admitted
//! and opened once per test process through the loader's test support. A scripted transport answers every call
//! itself and never calls the framer; its session is real so that a datagram session holds what it holds in
//! production, the transport port and a `TransportSession` of it.

use std::sync::{Arc, OnceLock};

use busbar_plugin_loader::test_host::{self, NativeTransports};
use busbar_plugin_sdk::transport as wire;
use busbar_ports::transport::{ConnIn, TransportOut, TransportPort, TransportSession};

#[path = "../../../busbar-plugin-test/tests/fixtures/min3_transport.rs"]
mod min3_transport;

/// The process's one open instance of the fixture framer (its registry and runtime are kept for the process).
fn framer() -> &'static Arc<dyn TransportPort> {
    static FRAMER: OnceLock<Arc<dyn TransportPort>> = OnceLock::new();
    FRAMER.get_or_init(|| {
        // Its own thread and runtime: a caller may be inside a runtime already, where blocking on another panics.
        std::thread::spawn(|| {
            let admitted = test_host::admit_linked(&min3_transport::PLUGIN)
                .expect("the fixture framer admits");
            let transports: &'static NativeTransports = Box::leak(Box::new(
                NativeTransports::plain(admitted).expect("one registry over the fixture framer"),
            ));
            let runtime: &'static tokio::runtime::Runtime = Box::leak(Box::new(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime for the open"),
            ));
            runtime
                .block_on(transports.open("datagram-tests"))
                .expect("the fixture framer opens")
        })
        .join()
        .expect("the fixture framer opened")
    })
}

/// A real session of the fixture framer, begun as core begins a dialled conn (the framer begins client conns
/// only; what it answers, its SESSION record, is not read here).
pub(crate) fn session() -> TransportSession {
    let conn = ConnIn {
        role: wire::ROLE_CLIENT,
        flags: 0,
        alpn: "",
        sni: "",
        peer: "192.0.2.1:50000",
        local: "192.0.2.2:8443",
        tls_peer_cert: &[],
        leftover: &[],
        head: &[],
        local_fingerprint: "",
        mono_ns: 1,
    };
    framer()
        .begin(&conn, &mut |_: TransportOut<'_>| {})
        .expect("the fixture framer begins a session")
}
