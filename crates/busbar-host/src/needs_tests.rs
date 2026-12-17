// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The destination guard every dial asks ([`super::judged`]), as rc1's connector guard judges a name and an address.

use super::{judged, Reach};

const EVERY: [Reach; 3] = [Reach::Public, Reach::Loopback, Reach::Private];

/// What the guard says of `host`, an IP literal or a name it refuses before resolving it.
async fn says(host: &str, reach: Reach) -> Result<(), String> {
    judged(host, 443, reach).await.map(drop)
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
