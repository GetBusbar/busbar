// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth codec's describe and answer reader tests: body bound, retired items, challenge, carriers, the
//! outbound answer and the refresh answer.

use super::*;
use crate::auth::{self as abi, tag as t};
use crate::records::{Reply, tag};

fn recs(w: &Reply) -> Records<'_> {
    Records::new(w.as_bytes())
}

fn body_max_rec(w: &mut Reply, value: u64) {
    w.put_pod(t::D_BODY_MAX, &U64Rec { value }).unwrap();
}

// Signed ingress: the bound a signed route reads its body under is the image's own
// statement, read once at describe.
#[test]
fn the_stated_body_bound_is_read_from_the_describe() {
    let mut w = Reply::new();
    carrier(&mut w, abi::CF_HEADER, 0, "webhook-signature", None);
    body_max_rec(&mut w, 1_048_576);
    assert_eq!(
        decode_body_max(recs(&w), abi::FB_NEEDS_BODY),
        Ok(Some(1_048_576))
    );
}

// An image that states none verifies no signed route: nothing is assumed for it.
#[test]
fn an_image_that_states_no_body_bound_has_none() {
    let mut w = Reply::new();
    carrier(&mut w, abi::CF_HEADER, 0, "authorization", None);
    assert_eq!(decode_body_max(recs(&w), abi::FB_NEEDS_BODY), Ok(None));
    assert_eq!(decode_body_max(recs(&w), 0), Ok(None));
}

// A bound from an image that is never handed the body would be a bound on nothing.
#[test]
fn a_body_bound_without_the_body_fact_is_refused() {
    let mut w = Reply::new();
    body_max_rec(&mut w, 4096);
    assert!(decode_body_max(recs(&w), 0).is_err());
    assert!(decode_body_max(recs(&w), abi::FB_NEEDS_BODY_HASH).is_err());
}

#[test]
fn a_body_bound_stated_twice_or_malformed_is_refused() {
    let mut twice = Reply::new();
    body_max_rec(&mut twice, 4096);
    body_max_rec(&mut twice, 8192);
    assert!(decode_body_max(recs(&twice), abi::FB_NEEDS_BODY).is_err());
    let mut text = Reply::new();
    text.put_text(t::D_BODY_MAX, "4096").unwrap();
    assert!(decode_body_max(recs(&text), abi::FB_NEEDS_BODY).is_err());
}

fn put_fact(w: &mut Reply, key: u32, value: u64) {
    w.put_fact(key, value).unwrap();
}

/// 1.6.0 (D9): the old request-header item (0x0180) is retired: a describe stating it, in any shape and
/// beside any other item, is refused, never read; one stating D_CARRIER alone passes.
#[test]
fn a_describe_stating_a_retired_auth_item_is_refused() {
    const RETIRED_CRED_HEADER: u16 = 0x0180;
    for name in ["authorization", "Authorization", "", "x api"] {
        let mut w = Reply::new();
        w.put_text(t::D_OUTBOUND_STYLE, "style-x").unwrap();
        w.put_text(RETIRED_CRED_HEADER, name).unwrap();
        assert_eq!(
            refuse_retired(recs(&w)).unwrap_err(),
            RecErr::Unknown(RETIRED_CRED_HEADER),
            "{name:?}"
        );
    }
    for &retired in abi::RETIRED_TAGS {
        let mut w = Reply::new();
        w.put(retired, b"").unwrap();
        assert_eq!(
            refuse_retired(recs(&w)).unwrap_err(),
            RecErr::Unknown(retired)
        );
    }
    let mut w = Reply::new();
    carrier(&mut w, abi::CF_HEADER, 0, "authorization", None);
    assert_eq!(refuse_retired(recs(&w)), Ok(()));
}

fn carrier(w: &mut Reply, place: u32, flags: u32, field: &str, scheme: Option<&str>) {
    let mut inner = Reply::new();
    inner.put_text(t::DC_FIELD, field).unwrap();
    if let Some(scheme) = scheme {
        inner.put_text(t::DC_SCHEME, scheme).unwrap();
    }
    w.put_pod_tail(
        t::D_CARRIER,
        &abi::CarrierRec { place, flags },
        inner.as_bytes(),
    )
    .unwrap();
}

#[test]
fn the_challenge_and_carriers_an_image_declares_are_surfaced() {
    // NEEDS ARCH-E02 310: the 401 challenge and the carriers come from the bound instance's describe.
    let mut w = Reply::new();
    w.put_text(
        t::D_CHALLENGE,
        "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource{mount}\"",
    )
    .unwrap();
    carrier(&mut w, abi::CF_HEADER, 0, "authorization", Some("DPoP"));
    carrier(&mut w, abi::CF_HEADER, abi::CF_PROOF, "dpop", None);
    carrier(&mut w, abi::CF_QUERY, 0, "access_token", None);
    assert_eq!(
        decode_challenge(recs(&w)).unwrap().as_deref(),
        Some(
            "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource{mount}\""
        )
    );
    assert_eq!(
        &*decode_carriers(recs(&w)).unwrap(),
        &[
            DeclaredCarrier {
                place: CarrierPlace::Header,
                field: Box::from("authorization"),
                scheme: Some(Box::from("DPoP")),
                proof: false,
            },
            DeclaredCarrier {
                place: CarrierPlace::Header,
                field: Box::from("dpop"),
                scheme: None,
                proof: true,
            },
            DeclaredCarrier {
                place: CarrierPlace::Query,
                field: Box::from("access_token"),
                scheme: None,
                proof: false,
            },
        ]
    );
    // An image stating neither surfaces neither.
    let mut w = Reply::new();
    w.put_text(t::D_OUTBOUND_STYLE, "style-x").unwrap();
    assert_eq!(decode_challenge(recs(&w)).unwrap(), None);
    assert!(decode_carriers(recs(&w)).unwrap().is_empty());
}

#[test]
fn a_malformed_challenge_or_carrier_is_refused() {
    // Two challenges; a brace word core does not substitute; an empty text.
    let mut w = Reply::new();
    w.put_text(t::D_CHALLENGE, "Bearer").unwrap();
    w.put_text(t::D_CHALLENGE, "Bearer").unwrap();
    assert_eq!(decode_challenge(recs(&w)).unwrap_err(), RecErr::Size);
    for bad in ["Bearer realm=\"{route}\"", ""] {
        let mut w = Reply::new();
        w.put_text(t::D_CHALLENGE, bad).unwrap();
        assert_eq!(
            decode_challenge(recs(&w)).unwrap_err(),
            RecErr::Size,
            "{bad:?}"
        );
    }
    // An unknown place or flag.
    let mut w = Reply::new();
    carrier(&mut w, 4, 0, "authorization", None);
    assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Reserved);
    let mut w = Reply::new();
    carrier(&mut w, abi::CF_HEADER, 2, "authorization", None);
    assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Reserved);
    // A field that is not lowercase, a scheme word with a space.
    let mut w = Reply::new();
    carrier(&mut w, abi::CF_HEADER, 0, "Authorization", None);
    assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Size);
    let mut w = Reply::new();
    carrier(&mut w, abi::CF_HEADER, 0, "authorization", Some("Bearer x"));
    assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Size);
    // No field.
    let mut w = Reply::new();
    w.put_pod_tail(
        t::D_CARRIER,
        &abi::CarrierRec {
            place: abi::CF_HEADER,
            flags: 0,
        },
        &[],
    )
    .unwrap();
    assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Truncated);
    // The same carrier twice; more than 16.
    let mut w = Reply::new();
    carrier(&mut w, abi::CF_HEADER, 0, "x-key", None);
    carrier(&mut w, abi::CF_HEADER, 0, "x-key", None);
    assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Size);
    let mut w = Reply::new();
    for i in 0..=MAX_CARRIERS {
        carrier(&mut w, abi::CF_HEADER, 0, &format!("x-key-{i}"), None);
    }
    assert_eq!(decode_carriers(recs(&w)).unwrap_err(), RecErr::Size);
}

#[test]
fn outbound_answer_decodes_headers_query_grant_and_lifetime() {
    let mut w = Reply::new();
    w.put_pair(t::SET_HEADER, "authorization", b"Bearer t")
        .unwrap();
    w.put_pair(t::SET_QUERY, "key", b"v").unwrap();
    w.put(t::GRANT_UPDATE, b"grant").unwrap();
    put_fact(&mut w, abi::F_CACHE_S, 3600);
    w.put_metric(1, 1, 1.0, &[]).unwrap();
    let out = decode_outbound(recs(&w), false).unwrap();
    assert_eq!(out.headers.len(), 1);
    assert_eq!(&*out.headers[0].0, "authorization");
    assert_eq!(out.headers[0].1.as_slice(), b"Bearer t");
    assert_eq!(
        (&*out.query[0].0, out.query[0].1.as_slice()),
        ("key", &b"v"[..])
    );
    assert_eq!(out.grant_update.as_deref(), Some(&b"grant"[..]));
    assert_eq!(out.cache_s, 3600);

    // No F_CACHE_S = 0 (already expired); a lifetime past u32 is clamped.
    let mut w = Reply::new();
    w.put_pair(t::SET_HEADER, "x-goog-api-key", b"k").unwrap();
    assert_eq!(decode_outbound(recs(&w), false).unwrap().cache_s, 0);
    let mut w = Reply::new();
    put_fact(&mut w, abi::F_CACHE_S, u64::MAX);
    assert_eq!(decode_outbound(recs(&w), false).unwrap().cache_s, u32::MAX);

    // Another fact key, a second F_CACHE_S, a second GRANT_UPDATE or a login tag is a fault.
    let mut w = Reply::new();
    put_fact(&mut w, abi::F_EXPIRES_AT_S, 1);
    assert_eq!(decode_outbound(recs(&w), false).err(), Some(RecErr::Size));
    let mut w = Reply::new();
    put_fact(&mut w, abi::F_CACHE_S, 1);
    put_fact(&mut w, abi::F_CACHE_S, 2);
    assert_eq!(
        decode_outbound(recs(&w), false).err(),
        Some(RecErr::Unknown(tag::FACT))
    );
    let mut w = Reply::new();
    w.put(t::GRANT_UPDATE, b"a").unwrap();
    w.put(t::GRANT_UPDATE, b"b").unwrap();
    assert_eq!(
        decode_outbound(recs(&w), false).err(),
        Some(RecErr::Unknown(t::GRANT_UPDATE))
    );
    let mut w = Reply::new();
    w.put_text(t::REDIRECT, "https://idp").unwrap();
    assert_eq!(
        decode_outbound(recs(&w), false).err(),
        Some(RecErr::Unknown(t::REDIRECT))
    );
}

#[test]
fn refresh_answer_is_the_next_refresh_fact() {
    let w = Reply::new();
    assert_eq!(decode_refresh(recs(&w)).unwrap(), None);
    let mut w = Reply::new();
    put_fact(&mut w, abi::F_NEXT_REFRESH_S, 900);
    assert_eq!(decode_refresh(recs(&w)).unwrap(), Some(900));
    let mut w = Reply::new();
    put_fact(&mut w, abi::F_CACHE_S, 900);
    assert_eq!(decode_refresh(recs(&w)).unwrap_err(), RecErr::Size);
}
