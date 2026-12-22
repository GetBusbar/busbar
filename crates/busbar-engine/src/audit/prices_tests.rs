// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Rate-card price history tests: entry keys, stored sheets, eras, amendments, changes, and stale amends.

use super::*;

const RESOLVED: &[u8] = br#"{"pools":{"fees":{"per_request":1,"per_session":0},"rate_card":{"chat":{"input":2500,"output":3000000}}}}"#;

fn key(t_ms: u64) -> [u8; 20] {
    next_key(&Book::default(), [9; 8], 3, t_ms)
}

fn entry(key: [u8; 20], from: u64, until: Option<u64>, author: Author, card: &[u8]) -> Entry {
    Entry {
        key,
        id: id(&key),
        from,
        until,
        appended_at: from,
        author,
        actor: "boot".to_owned(),
        base: None,
        writer: 7,
        set: Vec::new(),
        sheet: card.to_vec(),
        cards: decode_cards(card).unwrap_or_default(),
        voided: false,
        stored: (Vec::new(), Vec::new()),
    }
}

/// A history of `entries`, read back from their rows as the store keeps them.
fn book(entries: &[Entry]) -> Book {
    let mut rows = Vec::new();
    for entry in entries {
        let value = entry.value();
        rows.push(([b"S".as_slice(), &entry.key].concat(), status(&value)));
        rows.push(([b"E".as_slice(), &entry.key].concat(), value));
    }
    Book::load(&rows).expect("the rows read")
}

fn card(input: u64) -> Vec<u8> {
    let resolved = format!(
        r#"{{"pools":{{"fees":{{"per_request":1,"per_session":0}},"rate_card":{{"chat":{{"input":{input}}}}}}}}}"#
    );
    stored_sheet(resolved.as_bytes()).expect("a card")
}

#[test]
fn an_entry_key_and_id_are_rc1s() {
    let at = key(5);
    assert_eq!(at[..8], 5u64.to_be_bytes());
    assert_eq!(at[8..16], [9; 8]);
    assert_eq!(at[16..], 3u32.to_be_bytes());
    assert_eq!(id(&at), hex(&busbar_crypto::sha256(&at)[..12]));
    assert_eq!(parse_key(&hex(&at)), Some(at));
}

#[test]
fn the_stored_rate_card_is_rc1s_and_prices_back() {
    let stored = stored_sheet(RESOLVED).expect("a card");
    assert_eq!(
        String::from_utf8(stored.clone()).expect("text"),
        r#"{"rate_card":null,"per_request_fee":0,"planes":{"llm":{"rate_card":{"chat":{"units":{"input":"2.5","output":3000}}},"fees":{"per_request":1,"per_session":0}}}}"#
    );
    assert_eq!(
        sheet_of(&stored, "llm"),
        Some(RateCard {
            lanes: vec![(
                "chat".to_owned(),
                vec![("input".to_owned(), 2500), ("output".to_owned(), 3_000_000)]
            )],
            fee_minor: 1,
            session_fee_minor: 0,
            invalid_fees: false,
        })
    );
    assert_eq!(sheet_of(&stored, "a2a"), None);
}

#[test]
fn an_entry_and_its_status_are_rc1s_rows() {
    let opening = entry(key(5), 0, None, Author::Opening, b"{}");
    let value = String::from_utf8(opening.value()).expect("text");
    assert_eq!(
        value,
        r#"{"v":1,"from":0,"until":null,"appended_at":0,"author":{"kind":"opening"},"actor":"boot","base":null,"writer":7,"set":[],"rate_card":{},"correction":null}"#
    );
    let state = String::from_utf8(status(value.as_bytes())).expect("text");
    assert!(state.starts_with(r#"{"version":1,"digest":["#));
    assert!(state.ends_with(r#"],"own":false,"phase":"active","activation":null}"#));
    assert_eq!(book(&[opening]).entries.len(), 1);
}

#[test]
fn an_era_is_the_newest_entry_in_force_and_an_amend_reprices_it() {
    let (a, b) = (key(1), key(2));
    let history = book(&[
        entry(a, 0, None, Author::Opening, &card(1_000)),
        entry(b, 1_000, None, Author::Change, &card(2_000)),
    ]);
    let version = |at: &[u8; 20]| format!("{VERSION_PREFIX}{}", id(at));
    assert_eq!(history.era(500), Some((0, version(&a))));
    assert_eq!(history.era(2_000), Some((1_000, version(&b))));
    let amend = amend(
        &history,
        (1_500, 1_800),
        card(3_000),
        "typo",
        (key(3), 7, "admin", 4),
    )
    .expect("amends");
    assert_eq!(amend.base, Some(b));
    let amended = book(&[
        entry(a, 0, None, Author::Opening, &card(1_000)),
        entry(b, 1_000, None, Author::Change, &card(2_000)),
        Entry {
            stored: (Vec::new(), Vec::new()),
            ..amend
        },
    ]);
    let rate = |at: u64| {
        amended
            .sheet(&version(&b), at, "llm")
            .map(|card| card.lanes[0].1[0].1)
    };
    assert_eq!(rate(1_600), Some(3_000), "the amend covers it");
    assert_eq!(
        rate(1_900),
        Some(2_000),
        "past the amend, the era's own card"
    );
    assert_eq!(
        super::amend(
            &history,
            (500, 1_500),
            card(3_000),
            "x",
            (key(4), 7, "admin", 4)
        )
        .map(|e| e.key),
        Err("stale_amendment"),
        "the window crosses an entry"
    );
}

#[test]
fn a_change_is_recorded_only_when_the_card_differs() {
    let empty = Book::default();
    let opening = change(&empty, &card(1_000), key(1), 7, "boot", 50).expect("an opening");
    assert_eq!((opening.author.clone(), opening.from), (Author::Opening, 0));
    let history = book(&[opening]);
    assert!(change(&history, &card(1_000), key(2), 7, "config", 60).is_none());
    let changed = change(&history, &card(2_000), key(2), 7, "config", 60).expect("a change");
    assert_eq!((changed.author.clone(), changed.from), (Author::Change, 60));
    assert_eq!(changed.set, vec!["planes.llm.rate_card".to_owned()]);
}

const DAY: u64 = 86_400_000;

/// A plane that declares nothing.
const NONE: fn(&str, &str) -> bool = |_, _| false;

fn correction(cells: &[(&str, &str, u64)]) -> Correction {
    Correction {
        from_ms: DAY,
        until_ms: 2 * DAY,
        reason: "typo".to_owned(),
        per_request_fee: None,
        plane: None,
        cells: cells
            .iter()
            .map(|(lane, class, nanos)| ((*lane).to_owned(), (*class).to_owned(), *nanos))
            .collect(),
    }
}

#[test]
fn a_correction_follows_rc1s_amend_rules() {
    let writer = (key(9), 7, "admin", 3 * DAY);
    let history = book(&[entry(key(1), 0, None, Author::Opening, &card(1_000))]);
    let lane = "llm\u{1f}chat";
    assert_eq!(
        correct(
            &Book::default(),
            &NONE,
            &correction(&[(lane, "input", 3_000)]),
            writer
        )
        .map(|e| e.key),
        Err("no_history")
    );
    let late = Correction {
        from_ms: DAY + 1,
        ..correction(&[(lane, "input", 3_000)])
    };
    assert_eq!(
        correct(&history, &NONE, &late, writer).map(|e| e.key),
        Err("not_day_boundary")
    );
    let flat = Correction {
        per_request_fee: Some(2),
        ..correction(&[])
    };
    assert_eq!(
        correct(&history, &NONE, &flat, writer).map(|e| e.key),
        Err("no_flat_fee")
    );
    let other = Correction {
        plane: Some("a2a".to_owned()),
        ..flat.clone()
    };
    assert_eq!(
        correct(&history, &NONE, &other, writer).map(|e| e.key),
        Err("no_plane")
    );
    assert_eq!(
        correct(&history, &NONE, &correction(&[(lane, "output", 1)]), writer).map(|e| e.key),
        Err("unknown_unit")
    );
    let amended = correct(
        &history,
        &NONE,
        &correction(&[(lane, "input", 3_000)]),
        writer,
    )
    .expect("amends");
    assert_eq!(
        amended.author,
        Author::Amend(hex(&busbar_crypto::sha256(b"typo")))
    );
    assert_eq!((amended.from, amended.until), (DAY, Some(2 * DAY)));
    assert_eq!(
        amended.sheet,
        card(3_000),
        "the cell laid over the base's stored card"
    );
    let fee = Correction {
        plane: Some("llm".to_owned()),
        ..flat
    };
    let fee = correct(&history, &NONE, &fee, writer).expect("a plane fee");
    assert_eq!(sheet_of(&fee.sheet, "llm").map(|c| c.fee_minor), Some(2));
    let again = book(&[
        entry(key(1), 0, None, Author::Opening, &card(1_000)),
        amended,
    ]);
    assert_eq!(
        correct(
            &again,
            &NONE,
            &correction(&[(lane, "input", 3_000)]),
            writer
        )
        .map(|e| e.key),
        Err("already_applied")
    );
}

#[test]
fn the_history_page_is_rc1s() {
    let (a, b) = (key(1), key(2));
    let history = book(&[
        entry(a, 0, None, Author::Opening, &card(1_000)),
        entry(b, 1_000, None, Author::Change, &card(2_000)),
    ]);
    let page = history.page(None, 1, Some(5));
    let first = format!(
        r#"{{"items":[{{"key":"{}","entry_id":"{}","effective_from_ms":0,"authored_from_ms":0,"in_force":[{{"from_ms":0,"until_ms":1000}}],"voided":false,"written_as":"configuration","author":"opening","actor":"boot","writer_node":"0000000000000007","appended_at_ms":0,"set_fields":[],"rate_card":{{"per_request_fee_minor":"0","cards":[{{"plane":"llm","lanes":[{{"lane":"chat","rate_card_lane":"llm\u001fchat","rates":[{{"class":"input","micro_per_unit":"1","nanos_per_unit":"1000"}}]}}]}}],"plane_fees":[{{"plane":"llm","per_request_minor":"1","per_session_minor":"0"}}],"measurements":[]}}}}],"next_cursor":"#,
        hex(&a),
        id(&a)
    );
    assert!(page.starts_with(&first), "{page}");
    assert!(page.ends_with(r#","generation":"5"}"#), "{page}");
    let next = cursor(&hex(&a));
    assert_eq!(after(&next), Some(hex(&a)));
    assert!(history
        .page(Some(&hex(&a)), 10, None)
        .contains(&format!(r#""key":"{}""#, hex(&b))));
    assert_eq!(after("k1.other..00"), None);
}

#[test]
fn an_own_entry_is_active_only_once_activated_from_its_activation() {
    let own = entry(key(1), 0, None, Author::Opening, &card(1_000));
    let value = own.value();
    let prepared = status_of(&value, true, "prepared", None);
    assert!(String::from_utf8_lossy(&prepared)
        .ends_with(r#""own":true,"phase":"prepared","activation":null}"#));
    let rows = |state: Vec<u8>| {
        vec![
            ([b"E".as_slice(), &own.key].concat(), value.clone()),
            ([b"S".as_slice(), &own.key].concat(), state),
        ]
    };
    assert!(
        Book::load(&rows(prepared))
            .expect("reads")
            .entries
            .is_empty(),
        "prepared is no entry yet"
    );
    let change = entry(key(2), 10, None, Author::Change, &card(2_000));
    let active = status_of(&change.value(), true, "active", Some(7));
    assert!(String::from_utf8_lossy(&active).ends_with(r#""activation":{"effective_from":7}}"#));
    let history = Book::load(&[
        ([b"E".as_slice(), &change.key].concat(), change.value()),
        ([b"S".as_slice(), &change.key].concat(), active),
    ])
    .expect("reads");
    assert_eq!(
        history.era(8).map(|(from, _)| from),
        Some(7),
        "in force from its activation"
    );
}

#[test]
fn a_correction_may_price_a_class_or_sum_its_lanes_plane_declares() {
    let writer = (key(9), 7, "admin", 3 * DAY);
    let history = book(&[entry(key(1), 0, None, Author::Opening, &card(1_000))]);
    let cells = correction(&[("llm\u{1f}chat", "output", 4_000)]);
    let declares = |plane: &str, class: &str| plane == "llm" && class == "output";
    assert_eq!(
        correct(&history, &NONE, &cells, writer).map(|e| e.key),
        Err("unknown_unit")
    );
    let amended = correct(&history, &declares, &cells, writer).expect("a declared class");
    let card = sheet_of(&amended.sheet, "llm").expect("the plane");
    assert_eq!(
        card.lanes[0].1,
        vec![("input".to_owned(), 1_000), ("output".to_owned(), 4_000)]
    );
}

#[test]
fn book_load_fails_closed_on_corrupt_active_rows_and_resolves_indexed_refs() {
    let e = entry(key(1), 0, None, Author::Opening, &card(1_000));
    let val = e.value();
    let ok_s = status(&val);

    // Corrupt status JSON, digest mismatch, unknown phase, corrupt active entry JSON, stray active S row -> Err.
    assert!(Book::load(&[
        ([b"E".as_slice(), &e.key].concat(), val.clone()),
        ([b"S".as_slice(), &e.key].concat(), b"{bad".to_vec())
    ])
    .is_err());
    let wrong_digest = status(b"{}");
    assert!(Book::load(&[
        ([b"E".as_slice(), &e.key].concat(), val.clone()),
        ([b"S".as_slice(), &e.key].concat(), wrong_digest)
    ])
    .is_err());
    let bad_phase = status_of(&val, true, "bogus", None);
    assert!(Book::load(&[
        ([b"E".as_slice(), &e.key].concat(), val.clone()),
        ([b"S".as_slice(), &e.key].concat(), bad_phase)
    ])
    .is_err());
    let bad_entry = b"{not-json".to_vec();
    assert!(Book::load(&[
        ([b"E".as_slice(), &e.key].concat(), bad_entry.clone()),
        ([b"S".as_slice(), &e.key].concat(), status(&bad_entry))
    ])
    .is_err());
    assert!(
        Book::load(&[([b"S".as_slice(), &e.key].concat(), ok_s.clone())]).is_err(),
        "stray active S without E must fail"
    );

    // Inactive phases (aborted / rolled_back / activating) remain skipped cleanly.
    for phase in ["prepared", "activating", "aborted", "rolled_back"] {
        let s = status_of(&val, true, phase, None);
        let b = Book::load(&[
            ([b"E".as_slice(), &e.key].concat(), val.clone()),
            ([b"S".as_slice(), &e.key].concat(), s),
        ])
        .expect(phase);
        assert!(b.entries.is_empty(), "{phase} must not activate");
    }

    // Indexed `resolve_ref` / `resolve_at_ref` returns a pre-decoded `&RateCard` matching `sheet()`.
    let loaded = Book::load(&[
        ([b"E".as_slice(), &e.key].concat(), val),
        ([b"S".as_slice(), &e.key].concat(), ok_s),
    ])
    .expect("valid");
    let ver = format!("{VERSION_PREFIX}{}", id(&e.key));
    let (got_card, got_key) = loaded.resolve_ref(&ver, 500, "llm").expect("indexed ref");
    let got = got_card.expect("llm card");
    assert_eq!(got.lanes[0].1[0].1, 1_000);
    assert_eq!(got_key, e.key);
    assert_eq!(loaded.resolve_at_ref(500, "llm"), Some((Some(got), e.key)));
}

#[test]
fn stored_prices_reject_invalid_planes_lanes_and_negative_fees() {
    assert!(Stored::parse(br#"{"planes":123}"#).is_none());
    assert!(Stored::parse(br#"{"rate_card":{"m":7}}"#).is_none());
    assert!(Stored::parse(br#"{"per_request_fee":-1,"planes":{}}"#).is_none());
    assert!(Stored::parse(br#"{"planes":{"llm":{"fees":{"per_request":-5}}}}"#).is_none());
}

#[test]
fn legacy_flat_rate_card_is_decoded_for_pricing() {
    let raw = br#"{"rate_card":{"gpt-4":{"units":{"input":2,"output":6}}},"per_request_fee":7,"planes":{}}"#;
    let sheet = Stored::parse(raw).expect("valid flat sheet").bytes();
    let e = change(&Book::default(), &sheet, [1; 20], 1, "op", 1_000).expect("entry");
    let val = e.value();
    let loaded = Book::load(&[
        ([b"E".as_slice(), &e.key].concat(), val.clone()),
        ([b"S".as_slice(), &e.key].concat(), status(&val)),
    ])
    .expect("load flat entry");
    let (card, _) = loaded
        .resolve_at_ref(1_500, "llm")
        .expect("flat entry covers timestamp");
    let card = card.expect("flat rate card must resolve for legacy history pricing");
    assert_eq!(card.fee_minor, 7);
    let lane = card.lane("gpt-4").expect("gpt-4 lane");
    assert_eq!(
        lane.iter().find(|(c, _)| c == "input").map(|(_, r)| *r),
        Some(2_000)
    );
}

#[test]
fn rebasing_competing_opening_promotes_author_to_change() {
    let s1 = Stored::parse(br#"{"rate_card":null,"per_request_fee":0,"planes":{"llm":{"rate_card":{"m":{"units":{"input":1}}}}}}"#)
        .expect("s1")
        .bytes();
    let s2 = Stored::parse(br#"{"rate_card":null,"per_request_fee":0,"planes":{"llm":{"rate_card":{"m":{"units":{"input":9}}}}}}"#)
        .expect("s2")
        .bytes();
    let winner = change(&Book::default(), &s1, [1; 20], 1, "op1", 1_000).expect("winner");
    let mut loser = change(&Book::default(), &s2, [2; 20], 2, "op2", 2_000).expect("loser");
    assert_eq!(winner.author, Author::Opening);
    assert_eq!(loser.author, Author::Opening);
    let v1 = winner.value();
    let book = Book::load(&[
        ([b"E".as_slice(), &winner.key].concat(), v1.clone()),
        ([b"S".as_slice(), &winner.key].concat(), status(&v1)),
    ])
    .expect("book with winner");
    rebase(&mut loser, &book);
    assert_eq!(
        loser.author,
        Author::Change,
        "rebased competing opening must become Change so Book::load does not void it"
    );
    let v2 = loser.value();
    let both = Book::load(&[
        ([b"E".as_slice(), &winner.key].concat(), v1.clone()),
        ([b"S".as_slice(), &winner.key].concat(), status(&v1)),
        ([b"E".as_slice(), &loser.key].concat(), v2.clone()),
        ([b"S".as_slice(), &loser.key].concat(), status(&v2)),
    ])
    .expect("load both");
    assert!(
        !both.entries[1].voided,
        "rebased competing opening must stay active after Book::load"
    );
    assert_eq!(
        loser.from, 2_000,
        "promoted competing opening must take effect at its appended timestamp, not epoch 0"
    );
    assert_eq!(
        both.at(1_500).map(|e| e.key),
        Some(winner.key),
        "historical prices before the rebased opening's timestamp must remain the winning opening"
    );
    assert_eq!(
        both.at(2_000).map(|e| e.key),
        Some(loser.key),
        "rebased opening must take effect from its effective timestamp onward"
    );
}

#[test]
fn resolve_entry_rejects_voided_versions() {
    let s1 = Stored::parse(br#"{"rate_card":null,"per_request_fee":0,"planes":{"llm":{"rate_card":{"m":{"units":{"input":1}}}}}}"#)
        .expect("s1")
        .bytes();
    let s2 = Stored::parse(br#"{"rate_card":null,"per_request_fee":0,"planes":{"llm":{"rate_card":{"m":{"units":{"input":9}}}}}}"#)
        .expect("s2")
        .bytes();
    let winner = change(&Book::default(), &s1, [1; 20], 1, "op1", 1_000).expect("winner");
    let losing_opening = change(&Book::default(), &s2, [2; 20], 2, "op2", 2_000).expect("loser");
    let v1 = winner.value();
    let v2 = losing_opening.value();
    let book = Book::load(&[
        ([b"E".as_slice(), &winner.key].concat(), v1.clone()),
        ([b"S".as_slice(), &winner.key].concat(), status(&v1)),
        ([b"E".as_slice(), &losing_opening.key].concat(), v2.clone()),
        ([b"S".as_slice(), &losing_opening.key].concat(), status(&v2)),
    ])
    .expect("book");
    assert!(book.entries[1].voided);
    let win_ver = format!("{VERSION_PREFIX}{}", winner.id);
    let void_ver = format!("{VERSION_PREFIX}{}", losing_opening.id);
    assert!(book.has_version(&win_ver));
    assert!(book.resolve_entry(&win_ver, 500).is_some());
    assert!(!book.has_version(&void_ver));
    assert!(
        book.resolve_entry(&void_ver, 500).is_none(),
        "voided entry must never price historical usage"
    );
}

#[test]
fn fix1_a_superseded_correction_can_be_applied_again() {
    let lane = "llm\u{1f}chat";
    let first = correction(&[(lane, "input", 3_000)]);
    let second = Correction {
        reason: "other".to_owned(),
        ..correction(&[(lane, "input", 4_000)])
    };
    let writer = |at| (key(at), 7, "admin", 3 * DAY);
    let opening = entry(key(1), 0, None, Author::Opening, &card(1_000));
    let history = book(std::slice::from_ref(&opening));
    let a = correct(&history, &NONE, &first, writer(9)).expect("the first");
    let history = book(&[opening.clone(), a.clone()]);
    let b = correct(&history, &NONE, &second, writer(10)).expect("the second");
    let history = book(&[opening, a, b]);
    let again = correct(&history, &NONE, &first, writer(11)).expect("applies over the second");
    assert_eq!(again.sheet, card(3_000));
    assert_eq!(
        correct(&history, &NONE, &second, writer(11)).map(|e| e.key),
        Err("already_applied")
    );
}

#[test]
fn fix1_an_activation_built_on_a_moved_head_is_withdrawn_for_a_rebase() {
    let (store, _held) = crate::journal::fixture::store("fix1-prices-two-openings");
    crate::journal::fixture::run(async {
        let empty = Book::default();
        let a = change(&empty, &card(1_000), key(1), 7, "boot", 50).expect("an opening");
        let mut b = change(&empty, &card(2_000), key(2), 8, "boot", 60).expect("an opening");
        let prepared = status_of(&b.value(), true, "prepared", None);
        assert_eq!(
            prepare(&store, &empty, &b, &prepared, false).await,
            Ok(true)
        );
        assert_eq!(activate(&store, &empty, &a).await, Ok(true));
        assert_eq!(activate(&store, &empty, &b).await, Ok(false));
        let history = read(&store).await.expect("reads");
        assert_eq!(history.entries.len(), 1);
        rebase(&mut b, &history);
        assert_eq!(activate(&store, &history, &b).await, Ok(true));
        let history = read(&store).await.expect("reads");
        assert_eq!(history.entries.len(), 2);
        assert_eq!(history.entries[1].author, Author::Change);
        assert!(history.entries.iter().all(|e| !e.voided));
    });
}

#[test]
fn fix1_a_recovery_whose_head_moves_goes_after_the_new_head() {
    let (store, held) = crate::journal::fixture::store("fix1-prices-recover-moved");
    let own = change(&Book::default(), &card(1_000), key(1), 7, "boot", 50).expect("an opening");
    let value = own.value();
    let state = status_of(&value, true, "activating", Some(0));
    let row = |tag: &[u8]| (PRICES, [tag, &own.key].concat());
    let rows = [(row(b"E"), &value), (row(b"S"), &state)];
    let rows = rows.map(|((ns, at), value)| (ns, at, Some(value.as_slice())));
    crate::journal::fixture::run(store.commit_raw(&[], &rows)).expect("the unfinished entry");
    let (arrived, go) = crate::audit::lock(&held).hold();
    let recovering = Arc::clone(&store);
    let recovery =
        std::thread::spawn(move || crate::journal::fixture::run(recover_unfinished(&recovering)));
    arrived.recv().expect("the activation arrives");
    crate::audit::lock(&held)
        .rows
        .insert((PRICES, b"H".to_vec()), key(9).to_vec());
    go.send(()).expect("let go");
    assert_eq!(recovery.join().expect("no panic"), Ok(()));
    let history = crate::journal::fixture::run(read(&store)).expect("reads");
    assert_eq!(history.entries.len(), 1, "the entry is active");
}
