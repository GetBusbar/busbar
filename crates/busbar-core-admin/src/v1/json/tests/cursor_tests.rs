// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 7.1: the `k1` keyset cursor.

use std::collections::HashMap;

use super::*;

fn q(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn names(page: &Page<String>) -> Vec<&str> {
    page.items.iter().map(String::as_str).collect()
}

async fn refusal(resp: Response) -> (u16, String) {
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

fn all() -> Vec<String> {
    ["a", "b", "c", "d", "e"].map(String::from).to_vec()
}

#[test]
fn keyset_no_skip_on_delete() {
    let w = window(&q(&[("limit", "2")]), "keys", "f", 200)
        .ok()
        .unwrap();
    let p1 = keyset(all(), &w, "keys", "f", |s| s.clone(), false);
    assert_eq!(names(&p1), vec!["a", "b"]);
    let cursor = p1.next_cursor.expect("more rows remain");
    // The row the cursor points at is deleted before the next page is read.
    let remaining: Vec<String> = all().into_iter().filter(|s| s != "b").collect();
    let w2 = window(
        &q(&[("limit", "2"), ("cursor", cursor.as_str())]),
        "keys",
        "f",
        200,
    )
    .ok()
    .unwrap();
    let p2 = keyset(remaining, &w2, "keys", "f", |s| s.clone(), false);
    assert_eq!(
        names(&p2),
        vec!["c", "d"],
        "nothing skipped, nothing repeated"
    );
    let cursor = p2.next_cursor.expect("one row remains");
    let w3 = window(
        &q(&[("limit", "2"), ("cursor", cursor.as_str())]),
        "keys",
        "f",
        200,
    )
    .ok()
    .unwrap();
    let p3 = keyset(all(), &w3, "keys", "f", |s| s.clone(), false);
    assert_eq!(names(&p3), vec!["e"]);
    assert!(
        p3.next_cursor.is_none(),
        "a finite list ends with a null cursor"
    );
}

#[test]
fn desc_list_terminates() {
    let mut rows = all();
    rows.reverse();
    let w = window(&q(&[("limit", "3")]), "audit", "f", 200)
        .ok()
        .unwrap();
    let p1 = keyset(rows.clone(), &w, "audit", "f", |s| s.clone(), true);
    assert_eq!(names(&p1), vec!["e", "d", "c"]);
    let cursor = p1.next_cursor.expect("more rows remain");
    let w2 = window(&q(&[("cursor", cursor.as_str())]), "audit", "f", 200)
        .ok()
        .unwrap();
    let p2 = keyset(rows, &w2, "audit", "f", |s| s.clone(), true);
    assert_eq!(names(&p2), vec!["b", "a"]);
    assert!(p2.next_cursor.is_none());
}

#[tokio::test]
async fn cursor_bound_to_filter() {
    let w = window(&q(&[("limit", "1")]), "audit", "f1", 200)
        .ok()
        .unwrap();
    let cursor = keyset(all(), &w, "audit", "f1", |s| s.clone(), false)
        .next_cursor
        .unwrap();
    let other_filter = window(&q(&[("cursor", cursor.as_str())]), "audit", "f2", 200);
    let (status, body) = refusal(*other_filter.err().unwrap()).await;
    assert_eq!(status, 400);
    assert!(body.contains("cursor_mismatch"), "{body}");
    let other_op = window(&q(&[("cursor", cursor.as_str())]), "keys", "f1", 200);
    let (status, body) = refusal(*other_op.err().unwrap()).await;
    assert_eq!(status, 400);
    assert!(body.contains("cursor_mismatch"), "{body}");
    assert!(window(&q(&[("cursor", cursor.as_str())]), "audit", "f1", 200).is_ok());
}

#[tokio::test]
async fn legacy_offset_cursor_refused() {
    // The old cursor was hex("o:<n>").
    let legacy = hex::encode("o:10");
    for bad in [legacy.as_str(), "", "zz", "k1.audit", "k1.audit.f.nothex"] {
        let (status, body) = refusal(
            *window(&q(&[("cursor", bad)]), "audit", "f", 200)
                .err()
                .unwrap_or_else(|| panic!("refused")),
        )
        .await;
        assert_eq!(status, 400, "{bad}");
        assert!(body.contains("malformed_cursor"), "{bad}: {body}");
    }
}

#[test]
fn filter_digest_follows_the_filters() {
    let a = filter_digest(
        &q(&[("action", "hook"), ("limit", "5")]),
        &["action", "resource"],
    );
    let b = filter_digest(
        &q(&[("action", "hook"), ("limit", "9")]),
        &["action", "resource"],
    );
    let c = filter_digest(&q(&[("action", "key")]), &["action", "resource"]);
    assert_eq!(a, b, "limit is not a filter");
    assert_ne!(a, c);
}

#[test]
fn every_current_operation_and_filter_binding_round_trips() {
    for op in [
        "groups",
        "kinds.auth",
        "view.core.routing.pools",
        "view.auth.id.with.dots.state",
    ] {
        for filter in ["", "0123456789abcdef"] {
            let first = window(&q(&[("limit", "1")]), op, filter, 200).ok().unwrap();
            let page = keyset(all(), &first, op, filter, |item| item.clone(), false);
            let cursor = page.next_cursor.unwrap();
            let next = window(&q(&[("cursor", &cursor)]), op, filter, 200)
                .expect("a cursor issued by this list must be accepted by the same list");
            assert_eq!(next.after.as_deref(), Some("a"), "{op} {filter:?}");
            assert_eq!(
                names(&keyset(
                    all(),
                    &next,
                    op,
                    filter,
                    |item| item.clone(),
                    false
                )),
                vec!["b", "c", "d", "e"]
            );
        }
    }
}

/// ADMIN-CURSOR-BOUND: rows inserted between pages, behind and ahead of the cursor, neither
/// repeat a row already served nor skip a row that was there when the walk began.
#[test]
fn keyset_no_skip_no_repeat_on_insert() {
    let before: Vec<String> = ["a", "c", "e"].map(String::from).to_vec();
    let w = window(&q(&[("limit", "2")]), "groups", "", 200)
        .ok()
        .unwrap();
    let p1 = keyset(before, &w, "groups", "", |s| s.clone(), false);
    assert_eq!(names(&p1), vec!["a", "c"]);
    let cursor = p1.next_cursor.expect("more rows remain");
    // `b` lands behind the cursor and `d` ahead of it before the next page is read.
    let after: Vec<String> = ["a", "b", "c", "d", "e"].map(String::from).to_vec();
    let w2 = window(
        &q(&[("limit", "2"), ("cursor", cursor.as_str())]),
        "groups",
        "",
        200,
    )
    .ok()
    .unwrap();
    let p2 = keyset(after, &w2, "groups", "", |s| s.clone(), false);
    assert_eq!(
        names(&p2),
        vec!["d", "e"],
        "nothing served twice, nothing that was there skipped; a row behind the cursor waits for \
         the next walk"
    );
    assert!(p2.next_cursor.is_none());
}

/// ADMIN-CURSOR-BOUND: one `limit` rule on every list. Absent is the list's default; a decimal
/// integer is clamped to 1..=1000; anything else is 400 `invalid_query_value`, never a default.
#[tokio::test]
async fn limit_has_one_rule() {
    let parsed = |raw: Option<&str>| {
        let query = match raw {
            Some(raw) => q(&[("limit", raw)]),
            None => q(&[]),
        };
        window(&query, "groups", "", 100)
            .map(|w| w.limit)
            .map_err(|_| ())
    };
    assert_eq!(parsed(None), Ok(100));
    assert_eq!(parsed(Some("5")), Ok(5));
    assert_eq!(parsed(Some("0")), Ok(1));
    assert_eq!(parsed(Some("5000")), Ok(1000));
    assert_eq!(parsed(Some("99999999999999999999999")), Ok(1000));
    for bad in ["abc", "-1", "2.5", "", "+5", " 5", "5 ", "1e3", "0x10"] {
        assert!(parsed(Some(bad)).is_err(), "`{bad}` is refused");
        for op in [
            "groups",
            "hooks",
            "plugins",
            "audit",
            "config_versions",
            "trust",
            "kinds",
        ] {
            let (status, body) = refusal(
                *window(&q(&[("limit", bad)]), op, "", 200)
                    .err()
                    .unwrap_or_else(|| panic!("{op}: limit=`{bad}` is refused")),
            )
            .await;
            assert_eq!(status, 400, "{op} {bad}");
            assert!(body.contains("invalid_query_value"), "{op} {bad}: {body}");
        }
    }
}

/// A well-formed opaque `k2` cursor for `op` and `filter`, exactly `total` bytes long.
fn padded_k2_cursor(op: &str, filter: &str, total: usize) -> String {
    let head = format!("k2.{op}.{filter}.");
    assert!(head.len() < total, "the head leaves room for a key");
    let cursor = format!("{head}{}", "A".repeat(total - head.len()));
    assert_eq!(cursor.len(), total);
    cursor
}

/// ADMIN-API-1.6 section 7.1: the URL carries a cursor of at most 2048 bytes; one byte more is
/// refused with the words that send it to the header.
#[tokio::test]
async fn url_cursor_max_admits_2048_bytes_and_refuses_2049() {
    assert_eq!(URL_CURSOR_MAX, 2048);
    let digest = "0000000000000000";
    let at = padded_k2_cursor("audit", digest, 2048);
    let admitted = window_with(&q(&[("cursor", at.as_str())]), None, "audit", digest, 200)
        .ok()
        .unwrap_or_else(|| panic!("a 2048-byte cursor is taken from the URL"));
    assert!(admitted.after.is_some(), "the 2048-byte cursor is decoded");

    let over = padded_k2_cursor("audit", digest, 2049);
    let refused = window_with(&q(&[("cursor", over.as_str())]), None, "audit", digest, 200)
        .err()
        .unwrap_or_else(|| panic!("a 2049-byte cursor is refused in the URL"));
    let (status, body) = refusal(*refused).await;
    assert_eq!(status, 400);
    assert!(
        body.contains("longer than 2048 bytes") && body.contains("malformed_cursor"),
        "{body}"
    );
}

/// The header carries a cursor of at most 11776 bytes (11 KiB + 512); the length guard, not the
/// decoder, refuses the 11777th byte: the same well-formed cursor is taken at 11776.
#[tokio::test]
async fn header_cursor_max_takes_11776_bytes_and_refuses_11777() {
    assert_eq!(HEADER_CURSOR_MAX, 11 * 1024 + 512);
    assert_eq!(HEADER_CURSOR_MAX, 11_776);
    let digest = "0000000000000000";
    let at = padded_k2_cursor("audit", digest, 11_776);
    let admitted = window_with(&q(&[]), Some(at.as_str()), "audit", digest, 200)
        .ok()
        .unwrap_or_else(|| panic!("a 11776-byte header cursor is taken"));
    assert!(admitted.after.is_some(), "the 11776-byte cursor is decoded");

    let over = padded_k2_cursor("audit", digest, 11_777);
    let refused = window_with(&q(&[]), Some(over.as_str()), "audit", digest, 200)
        .err()
        .unwrap_or_else(|| panic!("a 11777-byte header cursor is refused"));
    let (status, body) = refusal(*refused).await;
    assert_eq!(status, 400);
    assert!(
        body.contains("invalid pagination cursor") && body.contains("malformed_cursor"),
        "{body}"
    );
}

fn numeric_rows(n: u64) -> Vec<String> {
    (1..=n).map(numeric_key).collect()
}

/// One list page at `limit` over `rows`, as the handlers cut it.
fn page_of(rows: u64, w: &Window) -> Page<String> {
    keyset(numeric_rows(rows), w, "keys", "", |s| s.clone(), false)
}

/// ADMIN-API-1.6 section 7: a list with no `limit` serves 200 rows, so 200 rows end the list and
/// the 201st row is on a next page.
#[test]
fn list_limit_default_admits_200_and_pages_at_201() {
    use crate::v1::contract::LIST_LIMIT_DEFAULT;
    assert_eq!(LIST_LIMIT_DEFAULT, 200);
    let w = window(&q(&[]), "keys", "", LIST_LIMIT_DEFAULT)
        .ok()
        .unwrap_or_else(|| panic!("no limit is the default"));
    assert_eq!(w.limit, 200);
    let at = page_of(200, &w);
    assert_eq!(at.items.len(), 200);
    assert!(at.next_cursor.is_none(), "200 rows fit the default page");
    let over = page_of(201, &w);
    assert_eq!(over.items.len(), 200, "the default page is 200 rows");
    assert!(over.next_cursor.is_some(), "the 201st row is a next page");
    // The default is not a cap: an explicit limit of 201 is served.
    let explicit = window(&q(&[("limit", "201")]), "keys", "", LIST_LIMIT_DEFAULT)
        .ok()
        .unwrap();
    assert_eq!(explicit.limit, 201);
}

/// ADMIN-CURSOR-BOUND: `limit` is clamped to 1..=1000, so 1000 is served and 1001 is served as 1000.
#[test]
fn list_limit_max_admits_1000_and_clamps_1001() {
    use crate::v1::contract::{LIST_LIMIT_DEFAULT, LIST_LIMIT_MAX};
    assert_eq!(LIST_LIMIT_MAX, 1000);
    let limit_of = |raw: &str| {
        window(&q(&[("limit", raw)]), "keys", "", LIST_LIMIT_DEFAULT)
            .ok()
            .unwrap_or_else(|| panic!("an integer limit is never refused"))
            .limit
    };
    assert_eq!(limit_of("999"), 999);
    assert_eq!(limit_of("1000"), 1000);
    assert_eq!(limit_of("1001"), 1000);
    let at = page_of(
        1000,
        &window(&q(&[("limit", "1000")]), "keys", "", 200)
            .ok()
            .unwrap(),
    );
    assert_eq!(at.items.len(), 1000);
    assert!(at.next_cursor.is_none(), "1000 rows fit the largest page");
    let over = page_of(
        1001,
        &window(&q(&[("limit", "1001")]), "keys", "", 200)
            .ok()
            .unwrap(),
    );
    assert_eq!(
        over.items.len(),
        1000,
        "a page is never more than 1000 rows"
    );
    assert!(over.next_cursor.is_some(), "the 1001st row is a next page");
}

/// `GET /config/versions` with no `limit` serves 100 versions: the 101st is on a next page.
#[test]
fn versions_limit_default_is_pinned() {
    use crate::v1::contract::VERSIONS_LIMIT_DEFAULT;
    assert_eq!(VERSIONS_LIMIT_DEFAULT, 100);
    let w = window(&q(&[]), "config_versions", "", VERSIONS_LIMIT_DEFAULT)
        .ok()
        .unwrap_or_else(|| panic!("no limit is the default"));
    assert_eq!(w.limit, 100);
    let at = keyset(
        numeric_rows(100),
        &w,
        "config_versions",
        "",
        |s| s.clone(),
        true,
    );
    assert_eq!(at.items.len(), 100);
    assert!(at.next_cursor.is_none());
    let over = keyset(
        numeric_rows(101),
        &w,
        "config_versions",
        "",
        |s| s.clone(),
        true,
    );
    assert_eq!(over.items.len(), 100);
    assert!(
        over.next_cursor.is_some(),
        "the 101st version is a next page"
    );
}
