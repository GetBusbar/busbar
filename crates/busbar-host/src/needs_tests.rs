// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Egress destination guard tests ([`super::judged`]).

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use busbar_plugin_sdk::host_side::needs::NeedErr;
use busbar_plugin_sdk::net;
use busbar_plugin_sdk::records::Records;
use tokio::net::TcpStream;

use super::{each, fetch, fetch_with, judged, judged_by, Fetch, NotDialled, Reach};
use crate::tls::{Outbound, Roots, Trust};

const EVERY: [Reach; 3] = [Reach::Public, Reach::Loopback, Reach::Private];

async fn says(host: &str, reach: Reach) -> Result<(), String> {
    let said = judged(host, 443, reach).await;
    said.map(drop).map_err(|why| why.to_string())
}

#[tokio::test]
async fn a_metadata_or_link_local_address_is_refused_in_every_reach_however_it_is_written() {
    for host in [
        "169.254.169.254",
        "169.254.1.1",
        "100.100.100.200",
        "168.63.129.16",
        "192.0.0.192",
        "fd00:ec2::254",
        "fd00:ec2::23",
        "fe80::1",
        // The IPv4 address embedded: mapped, compatible, NAT64, 6to4.
        "::ffff:169.254.169.254",
        "::ffff:100.100.100.200",
        "::ffff:168.63.129.16",
        "::169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
    ] {
        for reach in EVERY {
            let said = says(host, reach).await;
            assert!(
                said.as_ref()
                    .is_err_and(|why| why.contains("is refused: it is a cloud metadata address")),
                "{host} {reach:?}: {said:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_metadata_name_is_refused_before_it_is_resolved() {
    for host in [
        "metadata.google.internal",
        "Metadata.Google.Internal.",
        "instance-data",
        "metadata.tencentyun.com",
    ] {
        for reach in EVERY {
            let said = says(host, reach).await;
            assert!(
                said.as_ref()
                    .is_err_and(|why| why.contains("is refused: it is a cloud metadata address")),
                "{host} {reach:?}: {said:?}"
            );
        }
    }
}

#[tokio::test]
async fn an_address_that_is_no_destination_is_refused_in_every_reach() {
    for host in [
        "0.0.0.0",
        "::",
        "::ffff:0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::ffff:224.0.0.1",
        "ff02::1",
    ] {
        for reach in EVERY {
            let said = says(host, reach).await;
            assert!(
                said.as_ref().is_err_and(|why| why.contains("is refused")),
                "{host} {reach:?}: {said:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_private_address_is_reached_only_where_its_reach_admits_it() {
    for host in [
        "10.0.0.9",
        "100.64.0.1",
        "198.18.0.1",
        "240.0.0.1",
        "fd12::9",
        "fec0::1",
        "::ffff:10.0.0.9",
        "64:ff9b::a00:9",
    ] {
        assert!(says(host, Reach::Private).await.is_ok(), "{host}");
        for reach in [Reach::Public, Reach::Loopback] {
            let said = says(host, reach).await;
            assert!(
                said.as_ref().is_err_and(|why| why.contains("is refused")),
                "{host} {reach:?}: {said:?}"
            );
        }
    }
    for host in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        assert!(says(host, Reach::Public).await.is_err(), "{host}");
        assert!(says(host, Reach::Loopback).await.is_ok(), "{host}");
        assert!(says(host, Reach::Private).await.is_ok(), "{host}");
    }
    for reach in EVERY {
        assert!(says("8.8.8.8", reach).await.is_ok(), "{reach:?}");
    }
}

/// A NAT64 local-use address (RFC 8215) carries its IPv4 at one of the four places of RFC 6052 section 2.2 and does not
/// say which: it is no destination only when it is none at every place, and it is blocked when it is at one.
#[test]
fn a_nat64_local_use_address_is_judged_at_every_place_its_ipv4_may_be() {
    let refused = |ip: &str, reach| super::refused_address(ip.parse().expect("ip"), reach);
    // 203.0.113.10 after a /48 prefix.
    let global = "64:ff9b:1:cb00:71:a00::";
    assert_eq!(refused(global, Reach::Private), None);
    assert!(refused(global, Reach::Public).is_some());
    for none in ["64:ff9b:1::", "::"] {
        assert!(refused(none, Reach::Private).is_some(), "{none}");
    }
    let metadata = refused("64:ff9b:1:a9fe:a9:fe00::", Reach::Private);
    assert_eq!(metadata, Some("it is a cloud metadata address"));

    // 203.0.113.5 after a /64 and after a /48 prefix.
    for at in ["64:ff9b:1:0:cb:71:500:0", "64:ff9b:1:cb00:71:500::"] {
        assert_eq!(refused(at, Reach::Private), None, "{at}");
        let hosts = vec!["203.0.113.5".to_owned()];
        let listed = super::with_candidate_blocked_hosts(hosts, || refused(at, Reach::Private));
        assert_eq!(listed, metadata, "{at}");
    }
}

#[tokio::test]
async fn a_host_the_guard_cannot_read_is_refused() {
    for host in ["1.2.3.4.5", "a%2eb"] {
        for reach in EVERY {
            let said = says(host, reach).await;
            assert!(
                said.as_ref().is_err_and(|why| why.contains("is refused")),
                "{host} {reach:?}: {said:?}"
            );
        }
    }
}

/// `outbound.block_private_addresses: false` widens plugin FETCH classes (`OPEN_WEB` and `PROVIDER`), while
/// `LOOPBACK_ALLOWED` still requires explicit `private_reach` consent.
#[test]
fn allow_private_widens_plugin_fetch_classes_but_not_loopback_allowed() {
    use busbar_plugin_sdk::need::egress::{LOOPBACK_ALLOWED, OPEN_WEB, PROVIDER};
    assert_eq!(
        super::effective_reach(Reach::Public, true, OPEN_WEB),
        Reach::Private
    );
    assert_eq!(
        super::effective_reach(Reach::Public, true, PROVIDER),
        Reach::Private
    );
    assert_eq!(
        super::effective_reach(Reach::Public, true, LOOPBACK_ALLOWED),
        Reach::Public
    );
}

/// One FETCH of a scripted server that answers `script`, then closes.
async fn fetched(script: &'static [u8]) -> Result<Vec<u8>, NeedErr> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    let serve = async {
        let (mut peer, _) = listener.accept().await.expect("accept");
        let mut asked = [0u8; 3];
        peer.read_exact(&mut asked).await.expect("the request");
        peer.write_all(script).await.expect("the answer");
    };
    let transport = crate::script_tests::opened("scripted-fetch");
    let url = format!("http://{addr}/");
    let outbound = Outbound::default();
    let asked = Fetch {
        method: "GET",
        url: &url,
        headers: Records::new(&[]),
        body: &[],
        max_body: 0,
        status_only: false,
        reach: Reach::Private,
        plaintext: true,
    };
    let (answer, ()) = tokio::join!(fetch(&transport, &outbound, asked), serve);
    answer.map(|answer| answer.body.to_vec())
}

#[tokio::test]
async fn an_answer_cut_before_its_end_is_no_answer() {
    assert_eq!(fetched(b"H1\nB1 whole\nE1\n").await, Ok(b"whole".to_vec()));
    for cut in [&b"H1\nB1 half\n"[..], b"H1\nB1 half\nR1\n"] {
        assert_eq!(fetched(cut).await, Err(NeedErr::Unavailable));
    }
}

#[test]
fn the_check_refuses_every_metadata_name_the_dial_refuses() {
    for host in ["metadata.azure.com", "metadata.goog", "metadata.packet.net"] {
        assert!(net::host_is_cloud_metadata(host), "{host}");
    }
}

fn at(ip: &str) -> SocketAddr {
    SocketAddr::new(ip.parse().expect("an address"), 443)
}

/// What the guard says of `host` when it resolves to `found`.
async fn resolving(host: &str, reach: Reach, found: &[&str]) -> Result<usize, NotDialled> {
    let found = found.iter().map(|ip| at(ip)).collect();
    let judged = judged_by(host, 443, reach, std::future::ready(Ok(found))).await;
    judged.map(|addrs| addrs.len())
}

#[tokio::test]
async fn every_address_a_name_resolves_to_is_judged() {
    let name = "rebound.example.com";
    let public = ["203.0.114.7", "2606:4700::1"];
    let said = resolving(name, Reach::Public, &public).await;
    assert!(matches!(said, Ok(2)), "{said:?}");
    for bad in ["10.0.0.9", "127.0.0.1", "::1", "fd12::9", "169.254.169.254"] {
        for found in [vec![bad], vec!["203.0.114.7", bad]] {
            let said = resolving(name, Reach::Public, &found).await;
            assert!(matches!(said, Err(NotDialled::Refused(_))), "{found:?}");
        }
    }
    let said = resolving(name, Reach::Private, &["10.0.0.9"]).await;
    assert!(matches!(said, Ok(1)), "{said:?}");
    for reach in EVERY {
        let said = resolving(name, reach, &["169.254.169.254"]).await;
        assert!(matches!(said, Err(NotDialled::Refused(_))), "{reach:?}");
    }
    let said = resolving(name, Reach::Public, &[]).await;
    assert!(matches!(said, Err(NotDialled::Unresolved(_))), "{said:?}");
}

/// Accepted plaintext is judged by the addresses its dial connects to: a name that said loopback a moment ago and says
/// another address now is refused there. The last one is an IPv4-compatible spelling of loopback, which an OS may route
/// off this host.
#[tokio::test]
async fn plaintext_that_stays_on_this_host_is_judged_at_its_dial() {
    let name = "rebound.example.com";
    let near = ["127.0.0.1", "::1", "::ffff:127.0.0.1"];
    let said = resolving(name, Reach::Here, &near).await;
    assert!(matches!(said, Ok(3)), "{said:?}");
    for far in ["203.0.114.7", "10.0.0.9", "100::1", "::127.0.0.1"] {
        for found in [vec![far], vec!["127.0.0.1", far]] {
            let said = resolving(name, Reach::Here, &found).await;
            assert!(matches!(said, Err(NotDialled::Refused(_))), "{found:?}");
        }
    }
}

#[tokio::test]
async fn an_address_that_never_answers_leaves_the_others_their_time() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let live = listener.local_addr().expect("address");
    let silent = at("192.0.2.1");
    let until = Instant::now() + Duration::from_millis(1_000);
    let addrs = [silent, live];
    let dialled = each(&addrs, until, |addr, _| async move {
        if addr == silent {
            std::future::pending::<()>().await;
        }
        let tcp = TcpStream::connect(addr).await;
        tcp.map_err(|e| NotDialled::Failed(e.to_string()))
    });
    let tcp = dialled.await.expect("the second address answers");
    assert_eq!(tcp.peer_addr().expect("peer"), live);
    let until = Instant::now() + Duration::from_millis(50);
    let late = each(&[silent], until, |_, _| std::future::pending()).await;
    assert_eq!(late.map(drop).map_err(|e| e.need()), Err(NeedErr::Timeout));
}

/// What the process's one dial sink heard: a host, and why it was refused.
static TOLD: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

/// Has every refused dial of the process heard. The tests that read the sink share it, each by hosts of its own.
pub(super) fn listen() {
    super::audit_dials(Box::new(|host, reason, _| {
        crate::lock_of(&TOLD).push((host.to_owned(), reason.to_owned()));
    }));
}

/// The reasons heard of `host`, oldest first.
pub(super) fn heard(host: &str) -> Vec<String> {
    let told = crate::lock_of(&TOLD);
    let of_host = told.iter().filter(|(heard, _)| heard == host);
    of_host.map(|(_, reason)| reason.clone()).collect()
}

#[tokio::test]
async fn a_refused_dial_is_audited_once_a_minute_per_host_and_reason() {
    listen();
    let host = "audited.example.com";
    for _ in 0..2 {
        for ip in ["169.254.169.254", "10.0.0.9"] {
            let _ = resolving(host, Reach::Public, &[ip]).await;
        }
    }
    let _ = resolving(host, Reach::Private, &["10.0.0.9"]).await;
    assert_eq!(heard(host), ["metadata", "internal"]);
    // An address nobody can dial is told as a private one is; one written another way, and no host at all, are not.
    let _ = resolving("nowhere.example.com", Reach::Public, &["0.0.0.0"]).await;
    assert_eq!(heard("nowhere.example.com"), ["internal"]);
    assert!(says("0x0a000063", Reach::Public).await.is_err());
    assert_eq!(heard("0x0a000063"), ["obfuscated"]);
    assert!(says("1.2.3.4.6", Reach::Public).await.is_err());
    assert_eq!(heard("1.2.3.4.6"), ["no-host"]);
}

/// Whether a refusal of `key` is written now.
fn written(table: &super::AuditTable, key: &str) -> bool {
    super::audit_due(table, key).is_some()
}

/// A caller who names a new refused host with each request has 1024 of them written a minute, not every one.
#[test]
fn the_refused_dials_written_in_a_minute_are_bounded() {
    let table = super::AuditTable::default();
    for n in 0..1024 {
        assert!(written(&table, &format!("host-{n} internal")), "{n}");
    }
    let late = "one-more internal";
    assert!(!written(&table, late), "the minute's records are spent");
    let before = Instant::now().checked_sub(super::AUDIT_WINDOW);
    crate::lock_of(&table)[0].1 = before.expect("a minute ago");
    assert!(written(&table, late), "one of them is over");
}

/// A refusal held within the minute is counted, and the next record written states how many were.
#[test]
fn the_repeats_held_of_a_refused_dial_are_counted() {
    let table = super::AuditTable::default();
    let due = || super::audit_due(&table, "repeated.example.com internal");
    assert_eq!([due(), due(), due()], [Some(0), None, None]);
    let before = Instant::now().checked_sub(super::AUDIT_WINDOW);
    crate::lock_of(&table)[0].1 = before.expect("a minute ago");
    assert_eq!([due(), due()], [Some(2), None]);
}

/// A host no TLS client can be built for is never dialled: the plugin is told TLS, the operator why.
#[tokio::test]
async fn a_fetch_no_trust_anchor_covers_is_audited() {
    listen();
    let transport = crate::script_tests::opened("scripted-anchorless");
    let base = Trust {
        roots: Roots::None,
        ..Trust::default()
    };
    let outbound = Outbound {
        base,
        ..Outbound::default()
    };
    let asked = Fetch {
        method: "GET",
        url: "https://anchorless.example.com/",
        headers: Records::new(&[]),
        body: &[],
        max_body: 0,
        status_only: false,
        reach: Reach::Public,
        plaintext: false,
    };
    let answer = fetch(&transport, &outbound, asked).await;
    assert_eq!(answer.map(|a| a.status), Err(NeedErr::Tls));
    assert_eq!(heard("anchorless.example.com"), ["tls-client"]);
}

#[tokio::test]
async fn a_server_that_says_nothing_does_not_hold_a_fetch() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/", listener.local_addr().expect("address"));
    let transport = crate::script_tests::opened("scripted-quiet");
    let asked = Fetch {
        method: "GET",
        url: &url,
        headers: Records::new(&[]),
        body: &[],
        max_body: 0,
        status_only: false,
        reach: Reach::Private,
        plaintext: true,
    };
    let outbound = Outbound::default();
    let how = (None, Duration::from_millis(100));
    let answer = fetch_with(&transport, &outbound, how, asked).await;
    assert_eq!(answer.map(|a| a.status), Err(NeedErr::Timeout));
}

/// A plugin's own fetch hears of a TLS failure whichever way the far end's certificate did not verify.
#[tokio::test]
async fn a_fetch_names_a_refused_certificate() {
    let transport = crate::script_tests::opened("scripted-fetch-tls");
    for (known, expired) in [(true, true), (false, false)] {
        let (trust, acceptor) = crate::script_tests::tls_far_end(known, expired);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("https://{}/", listener.local_addr().expect("address"));
        let asked = Fetch {
            method: "GET",
            url: &url,
            headers: Records::new(&[]),
            body: &[],
            max_body: 0,
            status_only: false,
            reach: Reach::Private,
            plaintext: false,
        };
        let far = async {
            let (peer, _) = listener.accept().await.expect("accept");
            let _ = acceptor.accept(peer).await;
        };
        let outbound = Outbound::default();
        let how = (Some(&trust), Duration::from_secs(5));
        let (answer, ()) = tokio::join!(fetch_with(&transport, &outbound, how, asked), far);
        let told = answer.map(|a| a.status);
        assert_eq!(told, Err(NeedErr::Tls), "expired: {expired}");
    }
}

#[tokio::test]
async fn a_redirect_is_the_answer_and_is_not_followed() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/", listener.local_addr().expect("address"));
    let transport = crate::script_tests::opened("scripted-redirect");
    let outbound = Outbound::default();
    let asked = Fetch {
        method: "GET",
        url: &url,
        headers: Records::new(&[]),
        body: &[],
        max_body: 0,
        status_only: false,
        reach: Reach::Private,
        plaintext: true,
    };
    let serve = async {
        let (mut peer, _) = listener.accept().await.expect("accept");
        let mut asked = [0u8; 3];
        peer.read_exact(&mut asked).await.expect("the request");
        peer.write_all(b"H1 302\nE1\n").await.expect("the answer");
        let again = tokio::time::timeout(Duration::from_millis(200), listener.accept());
        assert!(again.await.is_err(), "nothing else is asked for");
    };
    let (answer, ()) = tokio::join!(fetch(&transport, &outbound, asked), serve);
    assert_eq!(answer.map(|a| a.status), Ok(302));
}
