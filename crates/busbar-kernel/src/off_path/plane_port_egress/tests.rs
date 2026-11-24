// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SECRETS-AUDIT SA-4 (the plane egress's copy of it): an upstream's `tls.client_identity` key leaves no copy
//! once `client_identity` returns. The kernel test binary runs on jemalloc with freed pages kept mapped
//! (lib.rs, `.cargo/config.toml`). Linux only (A23).

use super::client_identity;
use crate::config::secret::{fixed_reference, fixed_value};
use base64::Engine as _;
use busbar_contract::canary_scan::WipeProof;

/// One PEM text holding a certificate section and a private-key section whose DER is the proof's payload (PEM
/// decoding does not judge the DER), so the decoded key carries the canary and the PEM text does not.
fn identity_pem(proof: &WipeProof) -> String {
    let payload = proof.payload();
    let b64 = base64::engine::general_purpose::STANDARD.encode(payload.as_slice());
    format!(
        "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n\
         -----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n"
    )
}

/// A key that is not its leaf's is refused, and every decoded copy of it (the `PrivateKeyDer` the match read
/// through, the buffer the identity would have held) is wiped on that exit.
#[test]
fn a_refused_client_identity_key_leaves_no_copy_once_dropped() {
    let proof = WipeProof::new();
    {
        let pem = identity_pem(&proof);
        let custody = fixed_value("identity", pem.as_bytes());
        let refusal = client_identity(&custody, &fixed_reference("identity"))
            .expect_err("a canary is not its leaf's key");
        assert_eq!(
            refusal,
            "holds a private key that is not the key of its leaf certificate"
        );
    }
    proof.assert_absent("a client identity's key refused as not its leaf's");
}
