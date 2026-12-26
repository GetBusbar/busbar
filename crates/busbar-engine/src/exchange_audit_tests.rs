// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What one exchange keeps, counts and refuses: whose records it writes, the unit it seals however it ends, the bytes and
//! budget slots it counts, and the refusals core words itself.

use super::*;

fn client(state: &Cell<crate::pipeline::AsyncState>) -> ToClient<'_> {
    ToClient::new(crate::pipeline::DynOut::new(&Discard, state))
}

fn idle() -> Cell<crate::pipeline::AsyncState> {
    Cell::new(crate::pipeline::AsyncState::Idle)
}

#[test]
fn a_callers_scope_is_its_providers_and_its_subjects_together() {
    let of = |provider, subject| {
        let who = Who {
            subject: Some(subject),
            provider,
            listener: 0,
        };
        who.scope().map(Cow::into_owned)
    };
    assert_ne!(of(Some("corp"), "alice"), of(Some("partner"), "alice"));
    assert_eq!(of(None, "vk_1").as_deref(), Some("vk_1"), "a key's own id");
    assert_eq!(of(Some("corp"), "").as_deref(), Some(""), "no subject");
    assert_eq!(Who::default().scope(), None);

    let state = idle();
    let mut alice = client(&state);
    alice.who.subject = Some("alice");
    let bare = alice.caller();
    alice.who.provider = Some("corp");
    let corp = alice.caller();
    alice.who.provider = Some("partner");
    assert!(bare != corp && corp != alice.caller());
}

#[test]
fn a_runs_usage_is_billed_once_and_never_for_an_expired_or_foreign_run() {
    let book = crate::pipeline::WorkBook::default();
    let unit = Unit::default();
    let classes = || vec![(Cow::Borrowed("input"), 5_000_000)];
    let billed = |subject, run: &str| {
        apply_run_usage_classes(&book, Some(subject), run, classes(), &unit).is_some()
    };
    let run = book
        .open(Some("alice"), Some("k"), None, "t")
        .expect("open");
    assert!(!billed("bob", &run), "another caller's run");
    assert!(billed("alice", &run), "and its own is still unclaimed");
    assert!(!billed("alice", &run));
    assert!(billed("alice", "from-before-a-restart"));
    assert!(!billed("alice", "from-before-a-restart"));
}

#[test]
fn a_unit_dropped_before_it_is_sealed_is_still_billed() {
    let ledger = Ledger::default();
    ledger.declare(vec![("llm".into(), "input".into())]);
    let (works, route, state) = (
        crate::pipeline::WorkBook::default(),
        Route::default(),
        idle(),
    );
    let mut client = client(&state);
    client.unit = Unit {
        instance: "llm".into(),
        member: Some("m".into()),
        key: Some("vk_1".into()),
        money: true,
        arrived_ms: crate::trust::now_ms(),
        ..Unit::default()
    };
    client.unit.ledger("input", 2_000_000);
    drop(Unsealed {
        client,
        works: &works,
        route: &route,
        ledger: &ledger,
        since: cached_mono(),
        live: true,
    });
    let usage = ledger.usage(&|_| None);
    assert!(usage.contains(r#""input":{"count":2"#), "{usage}");
    assert!(usage.contains(r#""id":"vk_1""#), "{usage}");
}

#[test]
fn a_dropped_answer_leaves_only_the_bytes_that_were_sent() {
    let state = idle();
    let mut unsent = client(&state);
    unsent.start_head(200).expect("fits");
    unsent.take(PlaneOut::Body(b"never sent"));
    assert_eq!(unsent.unit.body_bytes, 10);
    unsent.clear_pending_response();
    assert_eq!(unsent.unit.body_bytes, 0);

    let mut cut = client(&state);
    cut.began = true;
    cut.cold_mut().output_gate_buf = Some(Vec::new());
    cut.unit.body_bytes = 7;
    cut.take(PlaneOut::Body(b"held"));
    cut.clear_pending_response();
    assert_eq!(cut.unit.body_bytes, 7);
}

#[test]
fn a_gated_body_past_its_bound_fails_the_answer() {
    let state = idle();
    let mut gated = client(&state);
    gated.cold_mut().output_gate_buf = Some(Vec::new());
    gated.take(PlaneOut::Body(&vec![0u8; MAX_OUTPUT_GATE_BYTES]));
    assert!(gated.error.is_none(), "the bound itself fits");
    gated.take(PlaneOut::Body(b"x"));
    assert_eq!(
        gated.error.as_deref(),
        Some("output gate buffer exceeded limit")
    );

    let mut framed = client(&state);
    framed.cold_mut().output_gate_buf = Some(Vec::new());
    let piece = vec![0u8; MAX_OUTPUT_GATE_BYTES / 2];
    for _ in 0..2 {
        framed.take(PlaneOut::Msg {
            flags: t::MSG_TEXT,
            bytes: &piece,
        });
    }
    assert!(framed.error.is_none());
    framed.take(PlaneOut::Msg {
        flags: t::MSG_TEXT,
        bytes: b"x",
    });
    assert!(framed.error.is_some(), "messages are counted together");
}

#[test]
fn an_output_tail_keeps_its_last_bytes_and_no_more() {
    let mut tail = b"abc".to_vec();
    push_output_tail(&mut tail, b"de", 4);
    assert_eq!(tail, b"bcde");
    push_output_tail(&mut tail, b"0123456789", 4);
    assert_eq!(tail, b"6789");
    push_output_tail(&mut tail, b"", 4);
    push_output_tail(&mut tail, b"zz", 0);
    assert_eq!(tail, b"6789");
}

#[test]
fn a_session_or_an_answer_the_caller_left_spends_its_budget_slot() {
    let state = idle();
    let mut c = client(&state);
    let mut spends = |upstream: u32, status: u16, end: End, began: bool| {
        (c.unit.status, c.unit.end, c.began) = (status, end, began);
        spends_budget(upstream, &c)
    };
    assert!(spends(200, 200, End::Completed, true));
    assert!(spends(101, 101, End::Failed, true), "a served session");
    assert!(spends(200, 200, End::CallerGone, true), "left part-way");
    assert!(!spends(200, 200, End::CallerGone, false), "before any byte");
    assert!(!spends(200, 200, End::Failed, true), "the body failed");
    assert!(!spends(500, 500, End::Completed, true));
}

#[test]
fn every_admission_refusal_has_its_own_status() {
    use busbar_config::Metric;
    let refused = |metric| crate::audit::Refused {
        metric,
        text: String::new(),
        retry_s: None,
        disabled: false,
        stalled: false,
        unit_budget: false,
        unpriced: false,
    };
    let said = |over: &crate::audit::Refused| {
        let (status, _, reason) = over_refusal(over);
        (status, reason)
    };
    assert_eq!(said(&refused(Metric::Budget)), (429, "budget"));
    assert_eq!(said(&refused(Metric::Requests)), (429, "rate_limited"));
    let unit_budget = crate::audit::Refused {
        unit_budget: true,
        ..refused(Metric::Budget)
    };
    assert_eq!(said(&unit_budget), (402, "budget"));
    let frozen = crate::audit::Refused {
        disabled: true,
        ..refused(Metric::Budget)
    };
    assert_eq!(said(&frozen), (403, "denied"));
    let stalled = crate::audit::Refused {
        stalled: true,
        disabled: true,
        ..refused(Metric::Budget)
    };
    assert_eq!(said(&stalled), (503, "durability_unavailable"));
}

#[test]
fn a_media_session_that_names_no_member_needs_a_grant_on_the_plane() {
    let key = crate::authn::Principal::Key {
        id: "k1".into(),
        admin: None,
        held: crate::authn::Held {
            g: "1".into(),
            exp: 0,
        },
    };
    let allowed = |field: &str| {
        let grants = Grants::stated([(field, vec!["one".to_owned()])]);
        rv_accept_allowed(Some("alice"), Some(&key), &grants, "media", None)
    };
    assert!(allowed("allowed_media"));
    assert!(!allowed("allowed_other"));
}

#[test]
fn an_exchange_one_answer_opened_takes_no_record_of_the_next() {
    let mut ups = Ups::default();
    assert!(ups.take(&PlaneOut::UpNew {
        exchange: 1,
        carrier: p::CARRIER_DEFAULT,
        outbound: p::OUTBOUND_NONE,
    }));
    let message = PlaneOut::UpMsg {
        flags: p::MSG_TEXT,
        bytes: b"for the live exchange",
    };
    ups.open = false;
    assert!(!ups.take(&message), "it is the live exchange's to send");
    assert!(ups.out[0].chunks.is_empty());
}

#[test]
fn an_upstream_key_that_is_missing_is_challenged_for() {
    let caller = |field: &str, bearer| crate::snapshot::Caller {
        field: field.to_owned(),
        bearer,
    };
    let said = |caller| crate::byok::challenge(&caller);
    assert_eq!(said(caller("authorization", true)), b"Bearer");
    assert_eq!(
        said(caller("x-upstream-key", false)),
        b"ApiKey header=\"x-upstream-key\""
    );
}

#[test]
fn empty_run_usage_classes_does_not_burn_run_claim() {
    let book = crate::pipeline::WorkBook::default();
    let run_ref = book
        .open(Some("alice"), Some("k_orig"), Some("g_orig"), "t1")
        .expect("open");
    let unit = Unit {
        key: Some("k_poll".into()),
        group: Some("g_poll".into()),
        money: true,
        ..Unit::default()
    };
    assert!(apply_run_usage_classes(&book, Some("alice"), &run_ref, Vec::new(), &unit).is_none());
    let classes = vec![(Cow::Borrowed("input"), 1_000)];
    let (ru, rc) = apply_run_usage_classes(&book, Some("alice"), &run_ref, classes.clone(), &unit)
        .expect("empty classes must not consume the run claim");
    assert_eq!(ru.key.as_deref(), Some("k_orig"));
    assert_eq!(rc, classes);
}

#[test]
fn head_of_strips_conflicting_authorization_when_member_credential_attached() {
    let member = Member {
        scheme: "https".into(),
        authority: "upstream.test".into(),
        credential: Some(crate::snapshot::Secret("Bearer member-secret".into())),
        ..Member::default()
    };
    let ex = UpEx {
        method: Some("POST".into()),
        path: Some("/v1/call".into()),
        headers: vec![("authorization".into(), b"Bearer stale-plane".to_vec())],
        ..UpEx::default()
    };
    let head = head_of(
        std::iter::empty::<(&str, &[u8])>,
        &[],
        &member,
        &ex,
        &[],
        &[],
    )
    .expect("head fits");
    let auths: Vec<&[u8]> = Records::new(head.as_bytes())
        .flatten()
        .filter_map(|rec| rec.pair().ok())
        .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v)
        .collect();
    assert_eq!(
        auths,
        vec![b"Bearer member-secret".as_slice()],
        "member credential must replace any plane authorization header"
    );
}

#[test]
fn combined_output_gate_body_and_msgs_enforce_shared_limit() {
    let state = idle();
    let mut client = client(&state);
    client.cold_mut().output_gate_buf = Some(Vec::new());
    let body_chunk = vec![b'a'; 10 << 20];
    client.take(PlaneOut::Body(&body_chunk));
    assert!(client.error.is_none(), "10 MiB body fits");
    let msg_chunk = vec![b'b'; 7 << 20];
    client.take(PlaneOut::Msg {
        flags: t::MSG_TEXT,
        bytes: &msg_chunk,
    });
    assert!(
        client.error.is_some(),
        "combined 17 MiB body + msgs must fail closed"
    );
}

/// 4,096 audit rows of earlier requests still queued hold a new request back until the writer makes room: no 503.
#[test]
fn a_request_behind_queued_audit_rows_waits_for_the_writer() {
    use super::tests::{inline_plane, inline_pool, upstream_answering};

    const QUEUED: usize = 4096;
    const WRITTEN_AFTER: Duration = Duration::from_millis(50);
    let (store, _held) = crate::journal::fixture::store("plane-rows-pace-a-request");
    let ledger = Ledger::default();
    ledger.attach_journal_store(store).expect("attach");
    ledger.set_notary_live_for_test(true);
    for _ in 0..QUEUED {
        assert_eq!(ledger.try_reserve_plane_row(), Ok(true));
    }
    let (port, _hold) = upstream_answering(b"200:ok\n", 1);
    let serving = inline_pool(port);
    let grants = Grants::stated([("allowed_inline", vec!["pool".to_owned()])]);
    let route = Route {
        id: inline_plane::FORWARDS,
        scope: p::SCOPE_WALK,
        ..Route::default()
    };
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "GET").expect("method");
    head.put_text(g::H_PATH, "/x").expect("path");
    let request = Request {
        head: head.as_bytes().to_vec(),
        ..Request::default()
    };
    let meter = Meter {
        ledger: &ledger,
        key: None,
        group: None,
        keys: None,
        held: None,
        operator: false,
        route_headers: false,
        minted_via: None,
        ticket_record: &[],
        ticketed: false,
        node: None,
        principal: None,
        line: None,
        head_timeout: Duration::from_secs(5),
        cap: None,
    };
    let state = idle();
    let mut client = client(&state);
    let (mut hold, mut handed_off) = (None, false);
    let began = Instant::now();
    std::thread::scope(|threads| {
        threads.spawn(|| {
            std::thread::sleep(WRITTEN_AFTER);
            ledger.release_plane_slots(QUEUED);
        });
        busbar_host::rt::current_thread()
            .expect("rt")
            .block_on(Box::pin(exchange(
                &serving,
                &route,
                &request,
                1,
                (&grants, None, &[]),
                meter,
                &mut client,
                (&mut hold, &mut handed_off, began),
            )))
            .expect("exchange");
    });
    assert_eq!(client.unit.status, 200, "{:?}", client.error);
    assert!(
        began.elapsed() >= WRITTEN_AFTER,
        "served once there is room"
    );
}

/// What `head` lends a plane, in order: its pairs less the ones core withholds.
fn lent(
    head: &Reply,
    strips: &[String],
    snap: &crate::snapshot::Snapshot,
) -> Vec<(String, Vec<u8>)> {
    let scan = crate::pipeline::scan_head(head.as_bytes());
    let blank = Pair {
        name: Str::EMPTY,
        value: Bytes::EMPTY,
    };
    let (mut inline, mut spill) = ([blank; 8], Vec::new());
    let (method, target, len) = extract_req_head(&scan, strips, snap, &mut inline, &mut spill);
    assert_eq!((method, target), ("POST", "/v1/chat?x=1"));
    let pairs = if spill.is_empty() {
        &inline[..len]
    } else {
        &spill[..]
    };
    pairs
        .iter()
        .map(|pair| (pair.name.get().to_owned(), pair.value.get().to_vec()))
        .collect()
}

/// Every filter runs on every pair, whether the head's scan kept the pairs or the head is walked again: past eight of
/// them, or when one does not read.
#[test]
fn a_head_lends_the_same_pairs_from_its_scan_and_from_a_second_walk() {
    crate::authn::register_carriers(&["x-scan-session-token"]);
    let strips = ["x-stripped".to_owned()];
    let snap = crate::snapshot::Snapshot {
        caller_carriers: vec!["x-far-key".into()],
        ..Default::default()
    };
    let stated: [(&str, &[u8], bool); 17] = [
        ("Content-Type", b"application/json", true),
        ("AUTHORIZATION", b"Bearer a", false),
        ("authorization", b"Bearer b", false),
        ("Cookie", b"a=1", false),
        ("X-Scan-Session-Token", b"an admitted auth carrier", false),
        ("X-Far-Key", b"a declared caller carrier", false),
        ("X-STRIPPED", b"stripped by the caller's identity", false),
        ("authorisation", b"near miss", true),
        ("x-far-keys", b"near miss", true),
        ("x-twice", b"1", true),
        ("X-Twice", b"2", true),
        ("x-empty", b"", true),
        ("content-length", b"2", true),
        ("x-a", b"a", true),
        ("x-b", b"b", true),
        ("authorization", b"Bearer c", false),
        ("x-c", b"c", true),
    ];
    let declares = crate::snapshot::Snapshot {
        head_read: vec!["authorization".into(), "x-t*".into()],
        ..Default::default()
    };
    for n in 0..=stated.len() {
        let mut head = Reply::new();
        head.put_text(g::H_METHOD, "POST").expect("fits");
        head.put_text(g::H_PATH, "/v1/chat?x=1").expect("fits");
        for (name, value, _) in &stated[..n] {
            head.put_pair(g::PAIR, name, value).expect("fits");
        }
        let want: Vec<(String, Vec<u8>)> = stated[..n]
            .iter()
            .filter(|(.., lent)| *lent)
            .map(|(name, value, _)| ((*name).to_owned(), value.to_vec()))
            .collect();
        let twice: Vec<_> = want
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("x-twice"))
            .cloned()
            .collect();
        let kept = |head: &Reply| {
            crate::pipeline::scan_head(head.as_bytes())
                .pairs()
                .is_some()
        };
        assert_eq!(kept(&head), n <= 8, "{n} pairs");
        assert_eq!(lent(&head, &strips, &snap), want, "{n} pairs");
        assert_eq!(lent(&head, &strips, &declares), twice, "{n} pairs");
        head.put(g::PAIR, &[0; 4]).expect("fits");
        assert!(!kept(&head));
        assert_eq!(lent(&head, &strips, &snap), want, "{n} and a broken one");
        assert_eq!(
            lent(&head, &strips, &declares),
            twice,
            "{n} and a broken one"
        );
    }
}

/// A slab may state any name with no known id, `Authorization` and `Content-Length` included: the name decides then.
#[test]
fn a_plane_field_whose_id_says_nothing_is_filtered_by_its_name() {
    use busbar_plugin_sdk::slab::known_header as kh;
    let stated = |member: &Member, item: PlaneOut<'_>| {
        let mut inline = None;
        assert!(take_inline_up(&mut inline, (0, member), None, &[], &item));
        let up = inline.expect("an upstream head");
        assert!(!up.aborted && !up.head_full);
        Records::new(up.head.as_bytes())
            .flatten()
            .filter_map(|rec| rec.pair().ok())
            .map(|(name, value)| (name.to_owned(), value.to_vec()))
            .collect::<Vec<_>>()
    };
    let own = Member {
        credential: Some(crate::snapshot::Secret("Bearer member".into())),
        ..Member::default()
    };
    let bare = Member::default();
    let forms = |id: u16, name: &'static str| {
        [
            PlaneOut::Header(name, b"v"),
            PlaneOut::KnownHeader(kh::NONE, name, b"v"),
            PlaneOut::KnownHeader(id, name, b"v"),
        ]
    };
    for (id, name) in [
        (kh::CONTENT_LENGTH, "Content-Length"),
        (kh::TRANSFER_ENCODING, "transfer-encoding"),
        (kh::ACCEPT_ENCODING, "ACCEPT-ENCODING"),
    ] {
        for member in [&own, &bare] {
            for item in forms(id, name) {
                assert!(stated(member, item).is_empty(), "{name} is core's to state");
            }
        }
    }
    let kept = |name: &str| [(name.to_owned(), b"v".to_vec())];
    for item in forms(kh::AUTHORIZATION, "Authorization") {
        assert!(
            stated(&own, item).is_empty(),
            "the member has its own credential"
        );
    }
    for item in forms(kh::AUTHORIZATION, "Authorization") {
        assert_eq!(stated(&bare, item), kept("Authorization"));
    }
    for name in ["authorisation", "content-lengths", "x-transfer-encoding"] {
        for item in forms(kh::NONE, name) {
            assert_eq!(stated(&own, item), kept(name), "a near miss");
        }
    }

    // An exchange kept for the slow path holds the field, whichever way it was stated.
    let mut ups = Ups::default();
    assert!(ups.take(&PlaneOut::UpNew {
        exchange: 1,
        carrier: p::CARRIER_DEFAULT,
        outbound: p::OUTBOUND_NONE,
    }));
    for item in forms(kh::VARY, "vary") {
        assert!(ups.take(&item));
    }
    assert_eq!(
        ups.out[0].headers,
        [kept("vary"), kept("vary"), kept("vary")].concat()
    );
}
