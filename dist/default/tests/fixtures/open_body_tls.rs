// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use busbar_contract::crypto::testing::rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair,
};

/// The far end's CA (PEM, the registration's `tls.trust`) and its `127.0.0.1` leaf (DER) with the leaf's key.
pub struct Pki {
    pub ca_pem: String,
    leaf: Vec<u8>,
    leaf_key: Vec<u8>,
}

pub fn pki() -> Pki {
    let ca_key = KeyPair::generate().expect("a CA key");
    let mut ca = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
    ca.distinguished_name
        .push(DnType::CommonName, "Open Body Root");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).expect("the CA");
    let ca_pem = ca_cert.pem();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().expect("a leaf key");
    let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("leaf parameters");
    leaf.distinguished_name
        .push(DnType::CommonName, "open body far end");
    leaf.is_ca = IsCa::ExplicitNoCa;
    let cert = leaf.signed_by(&key, &issuer).expect("the leaf");
    Pki {
        ca_pem,
        leaf: cert.der().to_vec(),
        leaf_key: key.serialize_der(),
    }
}

/// The far end's TLS, agreeing `alpn` (the protocols it serves, in its order).
pub fn server_config(pki: &Pki, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(pki.leaf.clone())],
            rustls::pki_types::PrivateKeyDer::try_from(pki.leaf_key.clone())
                .expect("the leaf key DER"),
        )
    })
    .expect("the far end's TLS configuration");
    let mut config = (*config).clone();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}
