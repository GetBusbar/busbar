// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The E.9 consumer rule, counting the whole fleet (D-AUTH-VERIFY-IO). E.9 kept a contract item when an image
//! implemented it and cut it when it was "named by no image", but it counted only the images built in this tree:
//! `verify_io` and its Q_PEER, Q_TLS_CERT, Q_ISSUED and Q_AUTHORITY records were cut although three shipping
//! enterprise images (example-private auth-scim, auth-entra, auth-google-workspace) implement it.
//!
//! `tests/fixtures/fleet-consumers.tsv` lists what each shipping image outside this tree implements, declares or
//! reads. This test holds the contract to that list: every row's method is still in its kind's table at the same
//! slot, and every row's const or tag is still declared with the same number. Each name is read through the real
//! constant (`auth_item`), so deleting a consumed item fails this build, and renumbering one fails this test.
//! Retiring an item a shipped image uses therefore needs its consumers moved first and their rows dropped in
//! the same change, never a usage count over this tree alone.

use busbar_plugin_sdk as abi;

const LIST: &str = include_str!("fixtures/fleet-consumers.tsv");

/// The enterprise auth images that verify with `verify_io` (the PM decision D-AUTH-VERIFY-IO).
const VERIFY_IO_IMAGES: [&str; 3] = [
    "example-private/busbar-auth-scim",
    "example-private/busbar-auth-entra",
    "example-private/busbar-auth-google-workspace",
];

/// One row of the list: repo, kind, item, number.
struct Row {
    line: &'static str,
    repo: &'static str,
    kind: &'static str,
    item: &'static str,
    number: u64,
}

fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn rows() -> Vec<Row> {
    LIST.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let cols: Vec<&'static str> = line.split('\t').collect();
            let &[repo, kind, item, n] = &cols[..] else {
                panic!("four tab-separated columns: {line:?}");
            };
            let number = number(n).unwrap_or_else(|| panic!("a number: {line:?}"));
            Row {
                line,
                repo,
                kind,
                item,
                number,
            }
        })
        .collect()
}

/// A kind's method table, by its word.
fn methods(kind: &str) -> Option<&'static [&'static str]> {
    let table: &'static [&'static str] = match kind {
        // The store kind spelled by its module path: the short store spelling is the retired ABI's
        // spelling, which `store_boots_through_min3` holds absent from the tree.
        "store" => &abi::kinds::store::store::METHODS,
        "secret" => &abi::secret::METHODS,
        "auth" => &abi::auth::METHODS,
        "hook" => &abi::hook::METHODS,
        "export" => &abi::export::METHODS,
        "plane" => &abi::plane::METHODS,
        "transport" => &abi::transport::METHODS,
        _ => return None,
    };
    Some(table)
}

/// The auth contract's value of a consumed item, read through its constant. A name the list adds is added here.
fn auth_item(name: &str) -> Option<u64> {
    use abi::auth::{self as a, tag as t};
    let tag = u64::from;
    let word = u64::from;
    Some(match name {
        "M_VERIFY_IO" => a::M_VERIFY_IO,
        "M_SERVE" => a::M_SERVE,
        "M_LOGIN" => a::M_LOGIN,
        "M_REFRESH" => a::M_REFRESH,
        "FB_PROVISION" => a::FB_PROVISION,
        "FB_LOGIN_REDIRECT" => a::FB_LOGIN_REDIRECT,
        "LOGIN_BEGIN" => word(a::LOGIN_BEGIN),
        "LOGIN_COMPLETE" => word(a::LOGIN_COMPLETE),
        "LOGIN_CREDENTIAL" => word(a::LOGIN_CREDENTIAL),
        "NOT_MINE" => word(a::NOT_MINE),
        "BAD_CREDENTIAL" => word(a::BAD_CREDENTIAL),
        "EXPIRED" => word(a::EXPIRED),
        "SECURITY_CHECK" => word(a::SECURITY_CHECK),
        "KEYS_STALE" => word(a::KEYS_STALE),
        "F_CACHE_S" => word(a::F_CACHE_S),
        "F_EXPIRES_AT_S" => word(a::F_EXPIRES_AT_S),
        "F_NEXT_REFRESH_S" => word(a::F_NEXT_REFRESH_S),
        "F_NOW_S" => word(a::F_NOW_S),
        "STRIP" => tag(t::STRIP),
        "REDIRECT" => tag(t::REDIRECT),
        "STATE" => tag(t::STATE),
        "Q_METHOD" => tag(t::Q_METHOD),
        "Q_PATH" => tag(t::Q_PATH),
        "Q_QUERY" => tag(t::Q_QUERY),
        "Q_AUTHORITY" => tag(t::Q_AUTHORITY),
        "Q_PEER" => tag(t::Q_PEER),
        "Q_TLS_CERT" => tag(t::Q_TLS_CERT),
        "Q_BODY" => tag(t::Q_BODY),
        "Q_ISSUED" => tag(t::Q_ISSUED),
        "Q_CLIENT" => tag(t::Q_CLIENT),
        "SV_STATUS" => tag(t::SV_STATUS),
        "SV_HEADER" => tag(t::SV_HEADER),
        "SV_BODY" => tag(t::SV_BODY),
        "L_REDIRECT_URI" => tag(t::L_REDIRECT_URI),
        "L_STATE_KEY" => tag(t::L_STATE_KEY),
        "L_CALLBACK_QUERY" => tag(t::L_CALLBACK_QUERY),
        "L_STATE" => tag(t::L_STATE),
        "L_CONNECT" => tag(t::L_CONNECT),
        "L_NONCE" => tag(t::L_NONCE),
        _ => return None,
    })
}

/// The auth items 1.6.0 retired (D_CRED_HEADER: an auth instance states D_CARRIER only; L_CODE_CHALLENGE and
/// L_CODE_VERIFIER: the login plugin makes its own PKCE), by the number they had. A fleet row naming one is held
/// to the refusal: the number is on the kind's retired list and declared by no live tag. The consumers move off
/// them and their rows drop in the change that ships the image.
fn retired_auth_item(name: &str) -> Option<u16> {
    Some(match name {
        "D_CRED_HEADER" => 0x0180,
        "L_CODE_CHALLENGE" => 0x0129,
        "L_CODE_VERIFIER" => 0x012B,
        _ => return None,
    })
}

#[test]
fn every_item_a_shipped_image_uses_is_in_the_contract_at_its_number() {
    let mut broken = Vec::new();
    for row in rows() {
        assert!(
            row.repo.starts_with("example-private/") || row.repo.starts_with("GetBusbar/"),
            "a fleet repo: {:?}",
            row.line
        );
        let got = if let Some(method) = row.item.strip_prefix("fn:") {
            let table = methods(row.kind).unwrap_or_else(|| panic!("a kind word: {:?}", row.line));
            table
                .iter()
                .position(|name| *name == method)
                .and_then(|slot| u64::try_from(slot).ok())
        } else if let (true, Some(old)) = (row.kind == "auth", retired_auth_item(row.item)) {
            // The item is refused: it must sit on the retired list at its old number and be declared by no
            // live tag. Anything else is a broken row.
            let refused = row.number == u64::from(old)
                && abi::auth::RETIRED_TAGS.contains(&old)
                && !abi::auth::tag::LIST.contains(&old);
            if !refused {
                broken.push(format!(
                    "{} names retired auth::{} = {:#x}, which is not refused at that number",
                    row.repo, row.item, row.number
                ));
            }
            continue;
        } else if row.kind == "auth" {
            Some(auth_item(row.item).unwrap_or_else(|| {
                panic!(
                    "{:?}: name {} in fleet_consumers.rs's auth_item, through its constant",
                    row.line, row.item
                )
            }))
        } else {
            panic!(
                "{:?}: this kind's consts have no table here yet; add one",
                row.line
            )
        };
        if got != Some(row.number) {
            broken.push(format!(
                "{} uses {}::{} = {:#x}, the contract has {:?}",
                row.repo, row.kind, row.item, row.number, got
            ));
        }
    }
    assert!(
        broken.is_empty(),
        "a contract item a shipped image uses left or moved (E.9 counts the fleet, D-AUTH-VERIFY-IO):\n{}",
        broken.join("\n")
    );
}

/// A method row's slot is its M_ bit: the bit an image declares is the slot core calls.
#[test]
fn a_consumed_method_bit_is_one_shifted_by_its_slot() {
    use abi::auth as a;
    assert_eq!(1u64 << a::slot::verify_io, a::M_VERIFY_IO);
    assert_eq!(1u64 << a::slot::serve, a::M_SERVE);
    assert_eq!(1u64 << a::slot::login, a::M_LOGIN);
    assert_eq!(1u64 << a::slot::refresh, a::M_REFRESH);
}

/// The three enterprise auth images stay listed as verify_io consumers with the request records they receive, so
/// the list itself cannot drop them quietly.
#[test]
fn the_enterprise_auth_images_are_listed_as_verify_io_consumers() {
    let rows = rows();
    for repo in VERIFY_IO_IMAGES {
        for item in [
            "fn:verify_io",
            "M_VERIFY_IO",
            "Q_PEER",
            "Q_TLS_CERT",
            "Q_ISSUED",
            "Q_AUTHORITY",
        ] {
            assert!(
                rows.iter()
                    .any(|row| row.repo == repo && row.kind == "auth" && row.item == item),
                "{repo} is listed as a consumer of auth {item}"
            );
        }
    }
}
