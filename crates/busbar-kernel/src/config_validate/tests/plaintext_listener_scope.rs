// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UD-22 (owner, 19 Nov 17:09): which root listener may serve plaintext. A listener bound ONLY to a loopback
//! address may run without TLS and without an acceptance (one warning line at start); any other listener without
//! TLS is refused (BUSBAR-3172) unless its acceptance states `accept: [plaintext]` and a non-empty reason.
//! Loopback is judged on the address the listener binds, by the credential rule's narrow reading: 127.0.0.0/8,
//! `::1` and an IPv4-mapped loopback; never `0.0.0.0`, `::`, a private or link-local address, and never a host
//! name by its spelling. The admin listener's own exposure rule (BUSBAR-3130) is untouched.

use std::collections::HashMap;

use super::validate;
use crate::config::listener_acceptance::{binds_loopback_only, loopback_lines, refusals};
use crate::config::{Grammar, RootCfg};

/// The configuration `yaml` resolves to, or the refusals of its resolution.
fn resolved(yaml: &str) -> Result<RootCfg, Vec<String>> {
    let deploy =
        crate::config::deploy_from_yaml_str(yaml, &Grammar::empty()).expect("the document parses");
    crate::config::resolve(&deploy, &HashMap::new())
}

/// The BUSBAR-3172 refusals the validation pass gives a configuration that resolves.
fn plaintext_refusals(yaml: &str) -> Vec<String> {
    let cfg = resolved(yaml).unwrap_or_else(|errors| panic!("{yaml:?} resolves: {errors:?}"));
    validate(&cfg)
        .err()
        .unwrap_or_default()
        .into_iter()
        .filter(|line| line.starts_with("BUSBAR-3172"))
        .collect()
}

#[test]
fn a_loopback_listener_without_tls_validates_with_no_acceptance() {
    for address in [
        "127.0.0.1:8080",
        "[::1]:8080",
        "127.10.20.30:8080",
        "[::ffff:127.0.0.1]:8080",
    ] {
        // The admin listener's exposure rule (BUSBAR-3130, untouched here) reads loopback by its own
        // `config::bind_is_loopback`, which does not read an IPv4-mapped address as loopback: that admin
        // address is judged exposed there, so only the data listener takes it in this walk.
        let admin = if address.starts_with("[::ffff:") {
            "127.0.0.1:8081"
        } else {
            address
        };
        for yaml in [
            format!("listen: \"{address}\"\nadmin_listen: \"{admin}\"\n"),
            format!("listen: \"{address}\"\n"),
        ] {
            let refused = plaintext_refusals(&yaml);
            assert!(
                refused.is_empty(),
                "a loopback listener needs no acceptance: {yaml:?} {refused:?}"
            );
            // One warning line per listener at start, naming its key and that it serves this host only.
            let cfg = resolved(&yaml).expect("resolves");
            let lines = loopback_lines(&cfg);
            assert_eq!(lines.len(), 2, "{yaml:?}: {lines:?}");
            for (line, key) in lines.iter().zip(["`listen`", "`admin_listen`"]) {
                assert!(line.starts_with(key), "{line}");
                assert!(
                    line.contains("serves in the clear to this host only"),
                    "{line}"
                );
            }
            assert!(lines[0].contains(address), "{lines:?}");
        }
    }
}

/// An acceptance on a loopback listener is the operator's own: it is honoured (its banner, its audit row),
/// and the listener gets no second, loopback warning.
#[test]
fn a_loopback_listener_with_its_acceptance_gets_no_loopback_warning() {
    let cfg = resolved(
        "listen: 127.0.0.1:8080\n\
         listen_insecure_transport: { accept: [plaintext], reason: \"local sidecar\" }\n",
    )
    .expect("resolves");
    assert!(refusals(&cfg).is_empty());
    let lines = loopback_lines(&cfg);
    assert_eq!(lines.len(), 1, "only the admin listener: {lines:?}");
    assert!(lines[0].starts_with("`admin_listen`"), "{lines:?}");
}

/// The judgement on the bind address alone, by the narrow reading.
#[test]
fn binds_loopback_only_reads_the_literal_address_narrowly() {
    for loopback in [
        "127.0.0.1:1",
        "127.255.255.254:8080",
        "[::1]:8080",
        "[::ffff:127.0.0.1]:8080",
    ] {
        assert!(binds_loopback_only(loopback), "{loopback}");
    }
    for not in [
        "0.0.0.0:8080",
        "[::]:8080",
        "10.0.0.1:8080",
        "169.254.0.1:8080",
        "[fe80::1]:8080",
        "[::127.0.0.1]:8080",
        "[::ffff:10.0.0.1]:8080",
        "localhost:8080",
        "LOCALHOST:8080",
        "127.0.0.1",
        "127.0.0.1.nip.io:8080",
        "",
    ] {
        assert!(!binds_loopback_only(not), "{not}");
    }
}

/// Not provably loopback, so refused without an acceptance: the wildcard and unspecified addresses, private,
/// link-local and IPv4-compatible addresses, and a host name. `tokio::net::TcpListener::bind` (the binder, see
/// `docs/configuration.md` `listen`) resolves a name through the system resolver when it binds and takes the
/// first address that binds, so `localhost` binds whatever the host's resolver says it is: its spelling proves
/// nothing, and it is judged as not loopback.
#[test]
fn a_listener_not_provably_loopback_is_refused_without_an_acceptance() {
    for address in [
        "0.0.0.0:8080",
        "[::]:8080",
        "10.1.2.3:8080",
        "192.168.1.5:8080",
        "172.16.0.9:8080",
        "169.254.1.1:8080",
        "[fe80::1]:8080",
        "[::127.0.0.1]:8080",
        "localhost:8080",
        "gateway.internal:8080",
    ] {
        let refused = plaintext_refusals(&format!("listen: \"{address}\"\n"));
        assert_eq!(refused.len(), 1, "{address}: {refused:?}");
        assert!(
            refused[0].contains(&format!("`listen` {address} has no TLS and no acceptance")),
            "{refused:?}"
        );
        assert!(
            refused[0].contains(
                "A listener bound only to a loopback address (127.0.0.0/8, [::1]) needs no acceptance"
            ),
            "the refusal says loopback needs no acceptance: {refused:?}"
        );
    }
}

#[test]
fn a_network_listener_with_its_acceptance_and_a_reason_validates() {
    let refused = plaintext_refusals(
        "listen: 0.0.0.0:8080\n\
         listen_insecure_transport: { accept: [plaintext], reason: \"TLS ends at the load balancer\" }\n",
    );
    assert!(refused.is_empty(), "{refused:?}");
}

#[test]
fn a_network_listener_whose_acceptance_has_no_reason_is_refused() {
    for acceptance in [
        "{ accept: [plaintext], reason: \"\" }",
        "{ accept: [plaintext], reason: \"   \" }",
        "{ accept: [plaintext] }",
    ] {
        let errors = resolved(&format!(
            "listen: 0.0.0.0:8080\nlisten_insecure_transport: {acceptance}\n"
        ))
        .err()
        .unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.starts_with("BUSBAR-3163: listen_insecure_transport.reason")),
            "{acceptance}: {errors:?}"
        );
    }
}

/// The admin listener's exposure rule stands apart: a plaintext acceptance never implies admin mTLS.
#[test]
fn a_plaintext_acceptance_never_lifts_the_exposed_admin_listener_rule() {
    let errors = resolved(
        "listen: 127.0.0.1:8080\nadmin_listen: 0.0.0.0:8081\n\
         admin_listen_insecure_transport: { accept: [plaintext], reason: \"lab\" }\n",
    )
    .err()
    .unwrap_or_default();
    assert!(
        errors.iter().any(|e| e.starts_with("BUSBAR-3130")),
        "an exposed admin listener without admin_tls.client_ca still refuses: {errors:?}"
    );
}
