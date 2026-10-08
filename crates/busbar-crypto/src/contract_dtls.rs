// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The DTLS contract, beside the backend contract (contract.rs) and outside it: a backend's DTLS
//! items, read only by the facade's `dtls` feature. A backend built into a `dtls` facade that misses
//! an item, changes a signature or carries a stale `DTLS_API` fails to compile here.
//!
//! ci/crypto-api.pin freezes this file too (tests/contract_pin.rs), on its own `dtls <DTLS_API>`
//! lines: its `use`, `type`, `const` and `const fn` items, with their assert messages, and the
//! facade's dimpl requirement are hashed. Changing any of them raises `busbar_crypto_backend::DTLS_API`
//! and the assert below, appends a `dtls` pin line and adds a CHANGELOG line.

use busbar_crypto_backend as b;

type R<T> = Result<T, b::Error>;

const _: () = {
    assert!(
        b::DTLS_API == 2,
        "busbar-crypto-backend DTLS_API must be 2 (the DTLS provider drawing only the backend RNG, the per-session certificate, on dimpl 0.9); update the backend or build busbar-crypto without the dtls feature"
    );
    let _: fn() -> R<dimpl::crypto::CryptoProvider> = b::dtls_provider;
    let _: fn() -> R<b::DtlsCert> = b::dtls_self_signed;
    let _: fn(&b::DtlsCert) -> &[u8] = b::DtlsCert::der;
    let _: fn(&b::DtlsCert) -> &[u8] = b::DtlsCert::handle;
};
