// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The DTLS probe (tests/fips_gate.rs): the facade without its `dtls` feature over the API 4 stub
//! backend, which has no DTLS item, at run time. One `key=value` line per answer; the test reads them.

fn main() {
    println!(
        "dtls_provider={:?}",
        busbar_crypto::dtls::dtls_provider()
    );
    println!(
        "dtls_self_signed={:?}",
        busbar_crypto::dtls::dtls_self_signed()
    );
}
