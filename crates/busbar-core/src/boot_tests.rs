// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The config line boot states at start: LOCKED, or mutable over the configured Store.

const BASE: &str = "config_version: 1\nauth: {chain: [anonymous]}\n";

#[test]
fn a_locked_config_says_locked_and_not_mutable() {
    let settled = busbar_config::load::read(&format!("{BASE}config: {{locked: true}}\n")).unwrap();
    assert_eq!(
        super::config_line(&settled, &[]).as_deref(),
        Some(
            "config is LOCKED (config.locked: true): admin-API config mutations are refused; edit \
             config.yaml and POST /config/reload to change config"
        )
    );
}

#[test]
fn an_unlocked_config_without_a_store_says_nothing() {
    let settled = busbar_config::load::read(BASE).unwrap();
    assert_eq!(super::config_line(&settled, &[]), None);
}

/// rc1's `instance_name` (min3_boot.rs) is the image's alias, never the root term its block is written under: it
/// scopes the plane's stored records and its RECORD NEEDs, so a store rc1 wrote is read under the same name.
#[test]
fn a_plane_instance_is_named_as_rc1_names_it() {
    busbar_engine::audit::register_plane_names(&[
        ("pools", "llm"),
        ("tools", "mcp"),
        ("agents", "a2a"),
        ("streams", "streaming"),
        ("decisions", "decisions"),
    ]);
    for (term, instance) in [
        ("pools", "llm"),
        ("tools", "mcp"),
        ("agents", "a2a"),
        ("streams", "streaming"),
        ("decisions", "decisions"),
    ] {
        let plane = busbar_config::Plane {
            term: term.to_owned(),
            ..busbar_config::Plane::default()
        };
        assert_eq!(super::instance(&plane), instance);
    }
}

/// Bare core with no built-in HTTP transport must still verify pre-staged `plugins.fetch` entries on
/// disk without failing closed on `BUSBAR-9007: no linked transport serves the \`listen\` listener`.
#[test]
fn bare_core_verifies_cached_plugins_fetch_without_built_in_listen_transport() {
    use std::fmt::Write as _;

    busbar_host::crypto::install();
    let root = std::env::temp_dir().join(format!(
        "busbar-boot-cached-fetch-{}-{}",
        std::process::id(),
        busbar_crypto::random::<8>()
            .map(|r| r.iter().fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            }))
            .unwrap_or_default()
    ));
    let plugins_dir = root.join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let payload = b"not-a-real-tarball";
    std::fs::write(plugins_dir.join("cached.tar.gz"), payload).unwrap();
    let mut sha = String::with_capacity(64);
    for b in busbar_crypto::sha256(payload) {
        let _ = write!(sha, "{b:02x}");
    }
    let cfg = root.join("config.yaml");
    std::fs::write(
        &cfg,
        format!(
            "config_version: 1\nlisten: \"127.0.0.1:1\"\nlisten_insecure_transport: {{accept: [plaintext], reason: \"test\"}}\nproviders: {{}}\nauth: {{chain: [anonymous]}}\nplugins:\n  enabled: true\n  dir: {:?}\n  trust: {{allow_untrusted: true}}\n  fetch:\n    - url: \"https://plugins.example/cached.tar.gz\"\n      sha256: \"{sha}\"\n",
            plugins_dir.to_string_lossy()
        ),
    )
    .unwrap();
    let argv = crate::cli::Argv {
        config: Some(cfg.to_string_lossy().into_owned()),
        ..crate::cli::Argv::default()
    };
    let build = crate::Build {
        info: "test",
        package: "test",
        retired_header: None,
        plane_names: &[],
    };
    let err = super::boot(&[], build, &argv, None)
        .expect_err("dummy cached tarball should be refused later by preflight");
    let _ = std::fs::remove_dir_all(&root);
    let msg = match err {
        super::Refused::One(r) => r.to_string(),
        super::Refused::Config(v) => v.join("; "),
    };
    assert!(
        !msg.contains("no linked transport serves the `listen` listener")
            && msg.contains("cached.tar.gz"),
        "expected boot to pass cached plugins.fetch and reach preflight on cached.tar.gz, got: {msg}"
    );
}

fn minimal_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, data) in entries {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in &tar {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc = !crc;
    let len = u16::try_from(tar.len()).expect("small test tar");
    let mut gz = Vec::with_capacity(tar.len() + 23);
    gz.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff]);
    gz.push(0x01);
    gz.extend_from_slice(&len.to_le_bytes());
    gz.extend_from_slice(&(!len).to_le_bytes());
    gz.extend_from_slice(&tar);
    gz.extend_from_slice(&crc.to_le_bytes());
    gz.extend_from_slice(&(u32::from(len)).to_le_bytes());
    gz
}

/// Bare core with no built-in transport must bootstrap dropped-in `kind: transport` archives
/// (requiring an exact `plugins.fetch[].sha256` pin) before calling `store::opening_with`,
/// instead of failing immediately with `BUSBAR-9007: no linked transport serves the \`listen\` listener`.
#[test]
fn bare_core_bootstraps_dropped_in_transport_before_opening_store() {
    use std::fmt::Write as _;

    busbar_host::crypto::install();
    let root = std::env::temp_dir().join(format!(
        "busbar-boot-transport-pin-{}-{}",
        std::process::id(),
        busbar_crypto::random::<8>()
            .map(|r| r.iter().fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            }))
            .unwrap_or_default()
    ));
    let plugins_dir = root.join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let lib = b"dummy-transport-lib";
    let mut lib_sha = String::with_capacity(64);
    for b in busbar_crypto::sha256(lib) {
        let _ = write!(lib_sha, "{b:02x}");
    }
    let manifest = format!(
        r#"{{"name":"test-transport-http","alias":"test-http","kind":"transport","version":"1.6.0","publisher":"test-pub","abi_version":1,"sha256":"{lib_sha}","signature":"","description":"","homepage":"","license":"Apache-2.0"}}"#
    );
    let archive = minimal_tar_gz(&[("manifest.json", manifest.as_bytes()), ("libtest.so", lib)]);
    std::fs::write(plugins_dir.join("test-transport-http.tar.gz"), archive).unwrap();
    let cfg = root.join("config.yaml");
    std::fs::write(
        &cfg,
        format!(
            "config_version: 1\nlisten: \"127.0.0.1:1\"\nlisten_insecure_transport: {{accept: [plaintext], reason: \"test\"}}\nproviders: {{}}\nauth: {{chain: [anonymous]}}\nplugins:\n  enabled: true\n  dir: {:?}\n  trust: {{allow_untrusted: true}}\n",
            plugins_dir.to_string_lossy()
        ),
    )
    .unwrap();
    let argv = crate::cli::Argv {
        config: Some(cfg.to_string_lossy().into_owned()),
        ..crate::cli::Argv::default()
    };
    let build = crate::Build {
        info: "test",
        package: "test",
        retired_header: None,
        plane_names: &[],
    };
    let err = super::boot(&[], build, &argv, None)
        .expect_err("unpinned transport bootstrap archive must be refused before store open");
    let _ = std::fs::remove_dir_all(&root);
    let msg = match err {
        super::Refused::One(r) => r.to_string(),
        super::Refused::Config(v) => v.join("; "),
    };
    assert!(
        !msg.contains("no linked transport serves the `listen` listener")
            && msg.contains("requires an exact plugins.fetch[].sha256 pin"),
        "expected transport bootstrap pin enforcement before store::opening_with, got: {msg}"
    );
}

/// A8, the engine side of D8 (busbar-engine-fips FIPS-EVIDENCE §4, rc1 !3464): `--validate` names every crypto
/// algorithm the linked backend refuses, by the names its refusals carry, in `alg::ALL` order. A backend that
/// refuses nothing (the software backend) adds no line, and `EXTERNAL_PLUGINS` is never on it.
#[test]
fn validate_names_the_crypto_features_the_linked_backend_refuses() {
    use busbar_crypto::alg;
    assert_eq!(super::crypto_line("software", |_| true), None);

    let denied = [alg::MD5, alg::RSA_OAEP_SHA1, alg::DTLS_SRTP];
    let line = super::crypto_line("fips", |name| !denied.contains(&name))
        .expect("a backend that refuses features names them");
    assert_eq!(
        line,
        "  crypto:    fips refuses MD5, RSA_OAEP_SHA1, DTLS_SRTP \
         (a configured feature that needs one is refused when it is used)"
    );
    assert!(!line.contains("EXTERNAL_PLUGINS"), "{line}");
    assert_eq!(
        super::crypto_line("stub", |name| name != "EXTERNAL_PLUGINS"),
        None,
        "a backend that admits no external plugin but refuses no algorithm says nothing"
    );

    let linked = super::crypto_line(busbar_crypto::BACKEND, busbar_crypto::supports);
    let refuses_any = alg::ALL.iter().any(|name| !busbar_crypto::supports(name));
    assert_eq!(linked.is_some(), refuses_any, "{linked:?}");
}

#[test]
fn deployment_id_resolution_enforces_cas_and_fails_closed() {
    use std::cell::RefCell;

    assert!(
        super::resolve_deployment_id_with(|| Err("store down".to_owned()), |_| Ok(true),).is_err()
    );
    assert!(super::resolve_deployment_id_with(|| Ok(Some(vec![0u8; 16])), |_| Ok(true),).is_err());
    let stored = [7u8; 16];
    assert_eq!(
        super::resolve_deployment_id_with(
            || Ok(Some(stored.to_vec())),
            |_| panic!("existing deployment id must not overwrite via CAS"),
        )
        .expect("adopts stored deployment id"),
        stored
    );
    assert!(
        super::resolve_deployment_id_with(|| Ok(None), |_| Err("write rejected".to_owned()),)
            .is_err()
    );
    let winner = [9u8; 16];
    let slot = RefCell::new(None::<Vec<u8>>);
    let got = super::resolve_deployment_id_with(
        || Ok(slot.borrow().clone()),
        |_| {
            *slot.borrow_mut() = Some(winner.to_vec());
            Ok(false)
        },
    )
    .expect("adopts CAS race winner");
    assert_eq!(got, winner);
}

#[test]
fn first_boot_migration_accepts_legacy_catalog_notes_cleanup() {
    let dir = std::env::temp_dir().join(format!("busbar-boot-notes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let cfg_path = dir.join("config.yaml");
    let raw_cfg = "listen: \"127.0.0.1:0\"\nlisten_insecure_transport: {accept: [plaintext], reason: \"test\"}\nauth: {chain: [anonymous]}\nproviders:\n  openai:\n    api_key: none\n";
    let raw_cat = "openai:\n  protocol: openai\n  base_url: https://api.openai.com/v1\n  notes: legacy-155-note\n";
    std::fs::write(&cfg_path, raw_cfg).expect("write cfg");
    std::fs::write(dir.join("providers.yaml"), raw_cat).expect("write cat");
    let planned_cfg = format!("config_version: 1\n{raw_cfg}");
    let settled = busbar_config::load::load_planned(
        &cfg_path,
        planned_cfg.clone(),
        Vec::new(),
        Vec::new(),
        raw_cfg.to_owned(),
    )
    .expect("load planned");
    let written_cat_path = dir.join("providers.busbar-1.6.yaml");
    let cleaned_cat = "openai:\n  protocol: openai\n  base_url: https://api.openai.com/v1\n";
    std::fs::write(&written_cat_path, cleaned_cat).expect("write cleaned cat");
    std::fs::write(
        &cfg_path,
        format!("providers_file: providers.busbar-1.6.yaml\n{planned_cfg}"),
    )
    .expect("write stamped cfg");
    let post = busbar_config::load_as(&cfg_path, None, false).expect("post load");
    assert_eq!(post.providers_path, written_cat_path);
    let eff = busbar_config::load::read_with(
        &settled.source.0,
        &post.providers_source.0,
        post.providers_path,
    )
    .expect("effective providers");
    assert_eq!(eff.providers, settled.providers);
    let _ = std::fs::remove_dir_all(&dir);
}
