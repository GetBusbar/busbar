// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TLS listener parity tests: session tickets (`ListenerTickets`).
#![forbid(unsafe_code)]

use busbar_crypto::testing::cert;
use busbar_host::tls::{server, Material};

#[test]
fn server_config_installs_listener_tickets() {
    let cert::CertifiedKey { cert, signing_key } =
        cert::generate_simple_self_signed(vec!["localhost".into()])
            .expect("self-signed test certificate");
    let cert_pem = cert.pem();
    let key_pem = signing_key.serialize_pem();
    let config = server(&Material {
        cert: ("test-cert", &cert_pem),
        key: ("test-key", &key_pem),
        client_ca: None,
        optional: false,
    })
    .expect("TLS server config builds");
    assert!(
        config.ticketer.enabled(),
        "TLS listener ServerConfig must install ListenerTickets so TLS 1.2/1.3 session resumption works"
    );
    assert!(
        config.ticketer.lifetime() > 0,
        "TLS listener ticketer must advertise a positive ticket lifetime"
    );
}
