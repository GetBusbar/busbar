// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const ADMIN_TOKEN: &str = "admin-mtls-certless-token";

fn fixture_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("busbar-admin-mtls-{}-{}", std::process::id(), {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            "{}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn ca_and_leaf(sans: &[&str]) -> (String, String, String) {
    let ca_key = busbar_contract::crypto::testing::cert::KeyPair::generate().unwrap();
    let mut ca_params =
        busbar_contract::crypto::testing::cert::CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = busbar_contract::crypto::testing::cert::IsCa::Ca(
        busbar_contract::crypto::testing::cert::BasicConstraints::Unconstrained,
    );
    let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
    let issuer = busbar_contract::crypto::testing::cert::Issuer::from_params(&ca_params, ca_key);
    let leaf_key = busbar_contract::crypto::testing::cert::KeyPair::generate().unwrap();
    let leaf = busbar_contract::crypto::testing::cert::CertificateParams::new(
        sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
    )
    .unwrap()
    .signed_by(&leaf_key, &issuer)
    .unwrap();
    (ca_pem, leaf.pem(), leaf_key.serialize_pem())
}

struct Reap(Child);
impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("out.log")).unwrap_or_default()
}

/// A TLS client config trusting `ca_pem`, with an optional client identity (`leaf`, `key` PEM),
/// built through the crypto facade.
fn preconfigured_tls(ca_pem: &str, identity: Option<(&str, &str)>) -> rustls::ClientConfig {
    use rustls::pki_types::{pem::PemObject as _, CertificateDer, PrivateKeyDer};
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.expect("cert PEM")).expect("root");
    }
    let config = busbar_contract::crypto::tls::client_config(|b| {
        let b = b.with_root_certificates(roots);
        match identity {
            Some((leaf, key)) => {
                let chain = CertificateDer::pem_slice_iter(leaf.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .expect("client certificate PEM");
                let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("client key PEM");
                b.with_client_auth_cert(chain, key)
            }
            None => Ok(b.with_no_client_auth()),
        }
    })
    .expect("a client config");
    (*config).clone()
}

fn client(
    server_ca_pem: &str,
    identity: Option<(&str, &str)>,
) -> busbar_core_connector::test_support::https::Client {
    busbar_core_connector::test_support::https::Client::new(preconfigured_tls(
        server_ca_pem,
        identity,
    ))
    .timeout(Duration::from_secs(10))
}

#[test]
fn admin_listener_with_admin_tls_client_ca_rejects_certless_client() {
    let dir = fixture_dir();

    let server_key = busbar_contract::crypto::testing::cert::KeyPair::generate().unwrap();
    let server_cert =
        busbar_contract::crypto::testing::cert::CertificateParams::new(
            vec!["127.0.0.1".to_owned()],
        )
        .unwrap()
        .self_signed(&server_key)
        .unwrap();
    let server_pem = server_cert.pem();
    let (client_ca, client_leaf, client_key) = ca_and_leaf(&["busbar-admin-client"]);
    let (_other_ca, other_leaf, other_key) = ca_and_leaf(&["impostor"]);
    for (name, pem) in [
        ("admin-cert.pem", server_pem.clone()),
        ("admin-key.pem", server_key.serialize_pem()),
        ("admin-ca.pem", client_ca.clone()),
    ] {
        std::fs::write(dir.join(name), pem).unwrap();
    }
    std::fs::write(
        dir.join("providers.yaml"),
        include_str!("fixtures/mock_provider.yaml"),
    )
    .unwrap();
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let digest = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes());

    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
admin_tls:
  cert: {{ file: '{cert}' }}
  key: {{ file: '{key}' }}
  client_ca: {{ file: '{ca}' }}
store: {{module: memory}}
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{digest}" }}
auth:
  chain: [anonymous]
  admin_auth:
    - admin-tokens
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
models:
  test-model:
    provider: mock
"#,
            cert = dir.join("admin-cert.pem").display(),
            key = dir.join("admin-key.pem").display(),
            ca = dir.join("admin-ca.pem").display(),
        ),
    )
    .unwrap();

    let out = std::fs::File::create(dir.join("out.log")).unwrap();
    let mut node = Reap(
        Command::new(common::boot::exe())
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("MOCK_KEY", "x")
            .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .expect("spawn the server"),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let url = format!("https://127.0.0.1:{admin}/api/v1/admin/openapi.json");
        let token = format!("Bearer {ADMIN_TOKEN}");
        let valid = client(&server_pem, Some((&client_leaf, &client_key)));

        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(s) = node.0.try_wait().expect("try_wait") {
                panic!("the server exited ({s:?}); log:\n{}", log(&dir));
            }
            match valid.get(&url).header("authorization", &token).send().await {
                Ok(r) => {
                    assert_eq!(
                        r.status().as_u16(),
                        200,
                        "a client whose certificate chains to admin_tls.client_ca is served"
                    );
                    break;
                }
                Err(e) => assert!(
                    Instant::now() < deadline,
                    "the admin listener never answered a valid client ({e}); log:\n{}",
                    log(&dir)
                ),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let certless = client(&server_pem, None)
            .get(&url)
            .header("authorization", &token)
            .send()
            .await;
        assert!(
            certless.is_err(),
            "a certless client was answered: {:?}",
            certless.map(|r| r.status())
        );

        let impostor = client(&server_pem, Some((&other_leaf, &other_key)))
            .get(&url)
            .header("authorization", &token)
            .send()
            .await;
        assert!(
            impostor.is_err(),
            "a client certificate from another CA was answered: {:?}",
            impostor.map(|r| r.status())
        );

        let mut plain = TcpStream::connect(("127.0.0.1", admin)).unwrap();
        plain
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let _ = plain.write_all(
            format!(
                "GET /api/v1/admin/openapi.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                 Authorization: {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        let mut got = Vec::new();
        let _ = plain.read_to_end(&mut got);
        assert!(
            !got.starts_with(b"HTTP/"),
            "plaintext to the TLS admin port got an HTTP answer: {:?}",
            String::from_utf8_lossy(&got)
        );

        let again = valid
            .get(&url)
            .header("authorization", &token)
            .send()
            .await
            .expect("the admin listener serves a valid client after refusing the others");
        assert_eq!(again.status().as_u16(), 200);
    });
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}
