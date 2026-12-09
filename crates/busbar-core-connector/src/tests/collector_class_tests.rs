// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EXPORTER COLLECTOR POLICY AS THE `loopback-allowed` EGRESS CLASS JUDGES IT (ported, not dropped). 1.5.x held the exporter endpoint to a collector guard (`collector_policy`),

use std::sync::mpsc;
use std::time::Duration;

use super::*;

use busbar_contract::conn::codes::{
    EGRESS_DEFAULT, EGRESS_OPERATOR_INFRASTRUCTURE, EGRESS_PROVIDER,
};
use busbar_contract::services::codes::{DEST_METADATA, DEST_OBFUSCATED};

use crate::guard::Resolved;

/// The collector need's class.
const LA: u32 = EGRESS_LOOPBACK_ALLOWED;

/// The node's own data port, as `own_ports` would read it off `listen`.
const OWN: u16 = 18_080;

/// What the resolver answers, by name (case-blind, as DNS is).
const NAMES: &[(&str, &str)] = &[
    ("localhost", "127.0.0.1"),
    ("api.localhost", "127.0.0.1"),
    ("collector.example.com", "93.184.216.34"),
    ("imds.example.com", "169.254.169.254"),
    ("lo.test", "127.0.0.1"),
    ("lo6.test", "::1"),
    ("ten.test", "\x310.0.0.1"),
    ("lan.test", "\x3192.168.1.1"),
    ("cgnat.test", "\x3100.64.0.1"),
    ("ula.test", "fd00::1"),
    ("imds.test", "169.254.169.254"),
    ("public.test", "93.184.216.34"),
    ("public6.test", "2606:2800:220:1:248:1893:25c8:1946"),
    ("public.localhost", "93.184.216.34"),
];

/// A resolver answering from [`NAMES`], off the caller's thread.
struct Table;

impl Resolve for Table {
    fn resolve(&self, host: &str, done: Resolved) {
        let answer: Vec<IpAddr> = NAMES
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(host))
            .map(|(_, a)| a.parse().expect("an address"))
            .collect();
        std::thread::spawn(move || {
            done(if answer.is_empty() {
                Err("NXDOMAIN".into())
            } else {
                Ok(answer)
            });
        });
    }
}

/// The deployment's destination judge under the default guard, resolving [`NAMES`].
fn dest_judge() -> GuardJudge {
    GuardJudge::new(Guard::default(), Arc::new(Table))
}

/// The connector's dial judge over [`dest_judge`], the node's own port held off.
fn dial_judge() -> Arc<dyn DialJudge> {
    judge(Arc::new(dest_judge()), &[OWN])
}

/// The collector's owner carries `insecure_transport.accept: plaintext` (SEC-2, #297 model A: the
/// only way plaintext is admitted); the `loopback-allowed` class still narrows it to loopback.
/// `authority` (`host:port`, as the http framer locates it out of the collector URL), dialled
fn open(
    j: &Arc<dyn DialJudge>,
    authority: &str,
    secure: bool,
    class: u32,
) -> Result<SocketAddr, Verdict> {
    if crate::endpoint::named(authority).is_err() {
        return Err(DEST_NO_HOST);
    }
    if class == EGRESS_OPEN_WEB && !secure {
        return Err(DEST_PLAINTEXT);
    }
    let (tx, rx) = mpsc::channel();
    // The collector endpoint is the operator's to name: dialled with the operator's private reach (a loopback
    // collector is reached under it alone; the class still narrows it to loopback).
    let judged = j.judge_target_all(
        busbar_kernel::host_services::Destination {
            authority,
            secure,
            egress_class: class,
        },
        true,
        Box::new(move |v, _| {
            let _ = tx.send(v);
        }),
    );
    let at = judged.unwrap_or_else(|| {
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the judgement answered")
    })?;
    if crate::class_admits(class, secure, true, &[], at) {
        Ok(at)
    } else {
        Err(DEST_PLAINTEXT)
    }
}

/// A collector is reached in plaintext on loopback and over a secure connection elsewhere.
#[test]
fn a_collector_is_reached_in_plaintext_on_loopback_and_over_a_secure_connection_elsewhere() {
    let j = dial_judge();
    for (authority, secure, at) in [
        ("localhost:4318", false, "127.0.0.1:4318"),
        ("LOCALHOST:4318", false, "127.0.0.1:4318"),
        ("localhost:4318", true, "127.0.0.1:4318"),
        ("api.localhost:4318", false, "127.0.0.1:4318"),
        ("127.0.0.1:4318", false, "127.0.0.1:4318"),
        ("127.0.0.1.:4318", false, "127.0.0.1:4318"),
        ("[::1]:4318", false, "[::1]:4318"),
        ("[::ffff:127.0.0.1]:4318", false, "[::ffff:127.0.0.1]:4318"),
        ("[::127.0.0.1]:4318", false, "[::127.0.0.1]:4318"),
        ("collector.example.com:4318", true, "93.184.216.34:4318"),
        ("1.2.3.4:443", true, "1.2.3.4:443"),
        ("1.2.3.4:4318", true, "1.2.3.4:4318"),
    ] {
        assert_eq!(
            open(&j, authority, secure, LA),
            Ok(at.parse().unwrap()),
            "{authority} secure={secure}"
        );
    }
    for authority in ["1.2.3.4:80", "1.2.3.4:4318", "collector.example.com:4318"] {
        assert_eq!(
            open(&j, authority, false, LA),
            Err(DEST_PLAINTEXT),
            "plaintext to a remote collector: {authority}"
        );
    }

    assert_eq!(
        open(&j, "127.0.0.1:4318", false, EGRESS_OPEN_WEB),
        Err(DEST_PLAINTEXT)
    );
    assert_eq!(
        open(&j, "127.0.0.1:4318", true, EGRESS_OPEN_WEB),
        Err(DEST_INTERNAL)
    );
    assert_eq!(
        open(&j, "localhost:4318", true, EGRESS_OPEN_WEB),
        Err(DEST_INTERNAL)
    );
}

/// Cloud metadata never reaches a collector in any spelling.
#[test]
fn cloud_metadata_never_reaches_a_collector_in_any_spelling() {
    let j = dial_judge();
    for authority in [
        "169.254.169.254:443",
        "169.254.169.254.:443",
        "metadata.google.internal:443",
        "metadata.google.internal.:443",
        "[::169.254.169.254]:443",
        "[::ffff:169.254.169.254]:443",
        "168.63.129.16:443",
        "192.0.0.192:443",
        "\x3100.100.100.200:443",
        "[fd00:ec2::254]:443",
        "[fe80::1]:443",
        "imds.example.com:443",
    ] {
        for secure in [true, false] {
            assert_eq!(
                open(&j, authority, secure, LA),
                Err(DEST_METADATA),
                "{authority} secure={secure}"
            );
        }
    }
    for url in [
        "HTTPS://169.254.169.254/v1/traces",
        "HTTP://169.254.169.254/v1/traces",
    ] {
        assert!(crate::endpoint::check(url).is_err(), "{url}");
    }
}

/// An alternate IPv4 spelling of loopback reaches a collector as in 1.5.5.
#[test]
fn an_alternate_ipv4_spelling_of_loopback_reaches_a_collector_as_in_1_5_5() {
    let j = dial_judge();
    for spelling in [
        "127.1",
        "127.0.1",
        "2130706433",
        "0x7f000001",
        "0X7F000001",
        "017700000001",
        "0177.0.0.1",
        "0x7f.0.0.1",
    ] {
        for secure in [false, true] {
            assert_eq!(
                open(&j, &format!("{spelling}:4318"), secure, LA),
                Ok("127.0.0.1:4318".parse().unwrap()),
                "{spelling} secure={secure}"
            );
        }
        for class in [EGRESS_OPEN_WEB, EGRESS_DEFAULT] {
            assert_eq!(
                open(&j, &format!("{spelling}:4318"), true, class),
                Err(DEST_OBFUSCATED),
                "{spelling} class {class}"
            );
        }
    }

    assert_eq!(
        open(&j, &format!("127.1:{OWN}"), false, LA),
        Err(DEST_INTERNAL)
    );

    for authority in ["0xa000001:80", "167772161:80", "0xa000001:443"] {
        for secure in [false, true] {
            assert_eq!(
                open(&j, authority, secure, LA),
                Err(DEST_INTERNAL),
                "{authority} secure={secure}"
            );
        }
    }
    assert_eq!(open(&j, "2852039166:80", false, LA), Err(DEST_METADATA));
    assert!(open(&j, "127.0.0.1:4318", false, LA).is_ok());
}

/// A private collector is refused without independently selected route authority.
#[test]
fn a_private_collector_is_refused_without_route_authority() {
    let strict = dial_judge();
    for authority in [
        "\x310.0.0.1:4318",
        "ten.test:4318",
        "\x3192.168.1.1:4318",
        "lan.test:4318",
        "\x3100.64.0.1:4318",
        "cgnat.test:4318",
        "[fd00::1]:4318",
        "ula.test:4318",
    ] {
        assert_eq!(
            open(&strict, authority, true, LA),
            Err(DEST_INTERNAL),
            "{authority}"
        );
    }
    assert!(open(&strict, "93.184.216.34:4318", true, LA).is_ok());
    assert!(open(&strict, "localhost:4318", false, LA).is_ok());
}

/// An address is judged the same named or written.
#[test]
fn an_address_is_judged_the_same_named_or_written() {
    let j = dial_judge();
    for class in [
        EGRESS_DEFAULT,
        EGRESS_PROVIDER,
        EGRESS_OPERATOR_INFRASTRUCTURE,
        EGRESS_OPEN_WEB,
        LA,
    ] {
        for (name, addr) in NAMES.iter().filter(|(n, _)| n.ends_with(".test")) {
            let ip: IpAddr = addr.parse().unwrap();
            let literal = SocketAddr::new(ip, 443).to_string();
            assert_eq!(
                open(&j, &format!("{name}:443"), true, class),
                open(&j, &literal, true, class),
                "{name} = {addr}, class {class}"
            );
        }
    }
    for (name, admitted) in [
        ("lo.test", true),
        ("lo6.test", true),
        ("public.test", true),
        ("public6.test", true),
        ("ten.test", false),
        ("ula.test", false),
        ("imds.test", false),
    ] {
        assert_eq!(
            open(&j, &format!("{name}:443"), true, LA).is_ok(),
            admitted,
            "{name}"
        );
    }
}

/// Only an http or https url names a collector.
#[test]
fn only_an_http_or_https_url_names_a_collector() {
    let j = dest_judge();
    for url in [
        "file:///etc/shadow",
        "ftp://collector.example.com",
        "rpc://collector:4317",
        "HTTPX://collector.example.com",
    ] {
        assert_eq!(j.judge_name(url, LA, false), Err(DEST_SCHEME), "{url}");
    }
    assert_eq!(j.judge_name("", LA, false), Err(DEST_NO_HOST));
    for url in [
        "https://svc:topsecret@\x310.0.0.1/v1/traces",
        "http://svc:pw0rd@collector.example.com:4318/v1/traces",
        "HTTPS://svc:topsecret@collector.example.com/v1/traces",
    ] {
        assert_eq!(j.judge_name(url, LA, false), Err(DEST_NO_HOST), "{url}");
    }
    for url in [
        "http://localhost:4318/v1/traces",
        "HTTP://localhost:4318/v1/traces",
        "HtTp://127.0.0.1:4318/v1/traces",
        "HTTP://127.1:4318/v1/traces",
        "https://collector.example.com:4318/v1/traces",
        "HTTPS://collector.example.com:4318/v1/traces",
    ] {
        assert!(
            j.named(url, LA, false, true).is_ok(),
            "{url} under the operator's reach"
        );
    }
    for url in [
        "http://localhost:4318/v1/traces",
        "HtTp://127.0.0.1:4318/v1/traces",
        "HTTP://127.1:4318/v1/traces",
    ] {
        assert_eq!(
            j.judge_name(url, LA, false),
            Err(DEST_INTERNAL),
            "{url} without the operator's reach"
        );
    }

    assert_eq!(
        j.judge_name("HTTP://93.184.216.34:4318/v1/traces", LA, false),
        Err(DEST_PLAINTEXT)
    );
    assert_eq!(
        j.judge_name("HTTPS://169.254.169.254/v1/traces", LA, false),
        Err(DEST_METADATA)
    );

    for class in [
        EGRESS_DEFAULT,
        EGRESS_PROVIDER,
        EGRESS_OPERATOR_INFRASTRUCTURE,
        EGRESS_OPEN_WEB,
        LA,
    ] {
        for (lower, upper) in [
            ("https://93.184.216.34/x", "HTTPS://93.184.216.34/x"),
            ("http://93.184.216.34/x", "Http://93.184.216.34/x"),
        ] {
            assert_eq!(
                j.judge_name(upper, class, false),
                j.judge_name(lower, class, false),
                "{upper}, class {class}"
            );
        }
    }
}

/// Plaintext reaches a collector only where its resolved address is loopback (#297, 67fc01cf5d).
#[test]
fn plaintext_reaches_a_collector_only_where_it_resolves_to_loopback() {
    let j = dial_judge();
    for authority in ["lo.test:4318", "lo6.test:4318", "LO.TEST:4318"] {
        assert_eq!(
            open(&j, authority, false, LA),
            Err(DEST_PLAINTEXT),
            "plaintext to a name answered by loopback: {authority}"
        );
        assert!(
            open(&j, authority, true, LA).is_ok(),
            "the same name over a secure connection: {authority}"
        );
    }
    // #297 (67fc01cf5d): the loopback-allowed class narrows an accepted plaintext dial to the
    // RESOLVED address being loopback. A name is not evidence: `public.localhost` resolving to a
    // public address is refused, however it is written.
    assert_eq!(
        open(&j, "public.localhost:4318", false, LA),
        Err(DEST_PLAINTEXT),
        "plaintext to a loopback-looking name that resolves to a public address"
    );
    for (authority, at) in [
        ("127.1:4318", "127.0.0.1:4318"),
        ("[::ffff:127.0.0.1]:4318", "[::ffff:127.0.0.1]:4318"),
    ] {
        assert_eq!(
            open(&j, authority, false, LA),
            Ok(at.parse().unwrap()),
            "plaintext to a host written as loopback: {authority}"
        );
    }

    let d = dest_judge();
    assert!(
        matches!(
            d.judge("http://localhost:4318/v1/traces", LA, false, Box::new(|_| {})),
            Some(Err(r)) if r.verdict == DEST_INTERNAL
        ),
        "a loopback collector without the operator's reach"
    );
    let judged = |url: &str| {
        let (tx, rx) = mpsc::channel();
        let now = d.judge_reaching(
            url,
            LA,
            Box::new(move |v| {
                let _ = tx.send(v);
            }),
        );
        now.unwrap_or_else(|| {
            rx.recv_timeout(Duration::from_secs(10))
                .expect("the judgement answered")
        })
        .map(|(at, _)| at)
        .map_err(|r| r.verdict)
    };
    for url in [
        "http://lo.test:4318/v1/traces",
        "HTTP://lo6.test:4318/v1/traces",
    ] {
        assert_eq!(judged(url), Err(DEST_PLAINTEXT), "{url}");
    }
    // The destination judge only locates the address; the dial is still narrowed by the class on the
    // resolved address (above: `public.localhost` -> a public address is refused at the dial).
    for (url, at) in [
        ("https://lo.test:4318/v1/traces", "127.0.0.1:4318"),
        (
            "http://public.localhost:4318/v1/traces",
            "93.184.216.34:4318",
        ),
        ("http://localhost:4318/v1/traces", "127.0.0.1:4318"),
        ("http://2130706433:4318/v1/traces", "127.0.0.1:4318"),
    ] {
        assert_eq!(judged(url), Ok(at.parse().unwrap()), "{url}");
    }
}

/// A spelling of a public address is the collector it spells.
#[test]
fn a_spelling_of_a_public_address_is_the_collector_it_spells() {
    let j = dial_judge();
    for spelling in [
        "16909060",
        "0x1020304",
        "0X01020304",
        "1.2.772",
        "0001.0002.0003.0004",
    ] {
        let authority = format!("{spelling}:4318");
        assert_eq!(
            open(&j, &authority, true, LA),
            Ok("1.2.3.4:4318".parse().unwrap()),
            "{spelling}"
        );
        assert_eq!(
            open(&j, &authority, false, LA),
            Err(DEST_PLAINTEXT),
            "{spelling} in plaintext"
        );
        for class in [EGRESS_OPEN_WEB, EGRESS_DEFAULT, EGRESS_PROVIDER] {
            assert_eq!(
                open(&j, &authority, true, class),
                Err(DEST_OBFUSCATED),
                "{spelling} class {class}"
            );
        }
    }
}

/// THE ONE PLAINTEXT RULE, in every class (SEC-2, #297 model A): a dial that is not secured from its
/// first byte is admitted only by its owner's plaintext acceptance or an exact entry; loopback is
/// not exempt. The `loopback-allowed` class narrows an admitted plaintext dial to loopback.
#[test]
fn plaintext_needs_an_acceptance_in_every_class_and_loopback_is_not_exempt() {
    use busbar_contract::conn::codes::{
        EGRESS_DEFAULT, EGRESS_OPERATOR_INFRASTRUCTURE, EGRESS_PROVIDER,
    };
    let private: SocketAddr = "\x310.0.0.5:4318".parse().unwrap();
    let lo: SocketAddr = "127.0.0.1:4318".parse().unwrap();
    for class in [
        EGRESS_DEFAULT,
        EGRESS_PROVIDER,
        EGRESS_OPERATOR_INFRASTRUCTURE,
        LA,
    ] {
        assert!(
            !crate::class_admits(class, false, false, &[], private),
            "class {class}: plaintext to a private host without an acceptance is refused"
        );
        assert!(
            !crate::class_admits(class, false, false, &[], lo),
            "class {class}: plaintext to loopback without an acceptance is refused"
        );
        assert_eq!(
            crate::class_admits(class, false, true, &[], private),
            class != LA,
            "class {class}: an accepted plaintext dial off loopback (refused only in loopback-allowed)"
        );
        assert!(
            crate::class_admits(class, false, true, &[], lo),
            "class {class}: an accepted plaintext dial to loopback"
        );
        assert!(crate::class_admits(class, true, false, &[], private));
    }
    assert!(
        !crate::class_admits(EGRESS_OPEN_WEB, false, true, &[], private),
        "open-web never admits plaintext, whatever is accepted"
    );
    assert!(!crate::class_admits(EGRESS_OPEN_WEB, false, true, &[], lo));
}
