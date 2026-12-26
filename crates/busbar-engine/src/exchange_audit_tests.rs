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

/// The header values an exchange holds in wiped blocks, as bytes to compare.
fn plain(headers: &[(String, SecureVec)]) -> Vec<(String, Vec<u8>)> {
    let bytes = |(name, value): &(String, SecureVec)| (name.clone(), value.to_vec());
    headers.iter().map(bytes).collect()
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
    cut.cold_mut().output_gate_buf = Some(SecureVec::new());
    cut.unit.body_bytes = 7;
    cut.take(PlaneOut::Body(b"held"));
    cut.clear_pending_response();
    assert_eq!(cut.unit.body_bytes, 7);
}

#[test]
fn a_gated_body_past_its_bound_fails_the_answer() {
    let state = idle();
    let mut gated = client(&state);
    gated.cold_mut().output_gate_buf = Some(SecureVec::new());
    gated.take(PlaneOut::Body(&vec![0u8; MAX_OUTPUT_GATE_BYTES]));
    assert!(gated.error.is_none(), "the bound itself fits");
    gated.take(PlaneOut::Body(b"x"));
    assert_eq!(
        gated.error.as_deref(),
        Some("output gate buffer exceeded limit")
    );

    let mut framed = client(&state);
    framed.cold_mut().output_gate_buf = Some(SecureVec::new());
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
    let mut tail = SecureVec::from(b"abc".as_slice());
    push_output_tail(&mut tail, b"de", 4);
    assert_eq!(tail.as_slice(), b"bcde");
    push_output_tail(&mut tail, b"0123456789", 4);
    assert_eq!(tail.as_slice(), b"6789");
    push_output_tail(&mut tail, b"", 4);
    push_output_tail(&mut tail, b"zz", 0);
    assert_eq!(tail.as_slice(), b"6789");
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
        headers: vec![(
            "authorization".into(),
            b"Bearer stale-plane".to_vec().into(),
        )],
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
    client.cold_mut().output_gate_buf = Some(SecureVec::new());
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
    let (method, path, query, len, has_upgrade) =
        extract_req_head(&scan, strips, snap, &mut inline, &mut spill);
    assert_eq!((method, scan.target), ("POST", "/v1/chat?x=1"));
    assert_eq!((path, query), ("/v1/chat", "x=1"));
    let pairs = if spill.is_empty() {
        &inline[..len]
    } else {
        &spill[..]
    };
    assert_eq!(
        has_upgrade,
        pairs
            .iter()
            .any(|pair| pair.name.get().eq_ignore_ascii_case("upgrade"))
    );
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
        plain(&ups.out[0].headers),
        [kept("vary"), kept("vary"), kept("vary")].concat()
    );
}

/// A plane whose first answer opens a second exchange, then answers the caller; its next one ends both.
mod mixed_plane {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Writer};
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::Plane;

    pub struct MixedPlane;

    impl Open for MixedPlane {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(MixedPlane)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "mixed");
            p::single_ask(d);
        }
    }

    impl Plane for MixedPlane {
        type Session = ();

        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn upstream(
            &self,
            _h: &Host,
            _s: &mut (),
            _target: &Target<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn piece(
            &self,
            _h: &Host,
            _s: &mut (),
            _from: u32,
            _exchange: u32,
            flags: u32,
            _bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if flags & p::P_HEAD != 0 {
                let next = p::UpNew {
                    exchange: 1,
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_NONE,
                    _r: 0,
                };
                out.put_pod(pt::UP_NEW, &next)?;
                out.put_text(g::H_METHOD, "GET")?;
                out.put_text(g::H_PATH, "/next")?;
                out.put_pair(g::PAIR, "x-next", b"up")?;
                out.put(pt::UP_END, b"")?;
                let created = p::Respond {
                    status: 201,
                    flags: 0,
                };
                out.put_pod(pt::RESPOND, &created)?;
                out.put_pair(g::PAIR, "x-answer", b"down")?;
                out.put_ledger("input", 3_000_000)?;
            } else {
                out.put(pt::CL_BODY_UNCHANGED, b"")?;
                out.put(pt::END, b"")?;
                out.put(pt::FINISH_CLOSED, b"")?;
                out.mark_session_closed();
            }
            Ok(())
        }

        fn end(&self, _h: &Host, _s: (), _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, MixedPlane, name: "engine-mixed-plane");
}

/// A field stated while an exchange is open is that exchange's; from the first record of the caller's on, it is the caller's.
#[test]
fn an_answers_records_go_to_the_exchange_it_opened_until_one_is_the_callers() {
    let linked = busbar_host::Linked {
        alias: "engine-mixed-plane",
        plugin: &mixed_plane::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("admit");
    let accept = busbar_host::egress::Accept::default();
    let mut serving = super::tests::inline_pool(1);
    serving.plane = Plane::open(&image, "mixed", b"{}", None, accept).expect("open");
    let plane = &*serving.plane;

    let req = PlaneReq {
        route: 0,
        flags: 0,
        auth: 0,
        _r: 0,
        method: Str::new("GET"),
        path: Str::new("/x"),
        query: Str::EMPTY,
        headers: Slice::EMPTY,
        identity: Bytes::EMPTY,
        request_id: 1,
        carrier: 0,
        work: Str::EMPTY,
        ticket_record: Bytes::EMPTY,
    };
    let mut buf = Plane::buffer();
    let (session, _) = plane.request(&mut buf, &req, &[]).expect("request");
    let mut session = session.expect("session");
    let state = idle();
    let mut client = client(&state);
    let mut relay = Relay::new(0, None, (&serving, "u"));

    let fed = relay.feed(plane, &mut session, &mut buf, &mut client, p::P_HEAD, b"");
    assert_eq!(fed, Ok(false), "{:?}", client.error);
    let [next] = &relay.ups.out[..] else {
        panic!("one exchange was opened");
    };
    assert_eq!(next.path.as_deref(), Some("/next"));
    assert_eq!(
        plain(&next.headers),
        [("x-next".to_owned(), b"up".to_vec())]
    );
    assert_eq!(client.unit.status, 201);
    let head = client.head.as_ref().expect("the caller's head");
    let states = |name: &str| {
        Records::new(head.as_bytes())
            .flatten()
            .any(|rec| rec.pair().is_ok_and(|(stated, _)| stated == name))
    };
    assert!(states("x-answer") && !states("x-next"));
    assert_eq!(client.unit.classes, [(Cow::Borrowed("input"), 3_000_000)]);

    let ctx = (plane, &mut session, &mut buf, &mut client);
    let fed = relay.feed_with_body(ctx, p::P_BODY | p::P_END, b"answer", b"answer");
    assert_eq!(fed, Ok(false), "{:?}", client.error);
    let body = client.pending_body.as_ref().expect("the caller's body");
    assert_eq!(body.as_slice(), b"answer");
    assert!(client.session_closed);
    assert_eq!(relay.ups.out.len(), 1);
    assert!(relay.ups.out[0].chunks.is_empty() && relay.ups.out[0].body.is_empty());
}

fn meter(ledger: &Ledger) -> Meter<'_> {
    Meter {
        ledger,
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
    }
}

/// A flat attempt is held by the request, not by the future that drives it: a request dropped while its upstream works
/// lets go of its place on the lane and its budget slot.
#[test]
fn a_request_dropped_while_its_upstream_works_gives_its_lane_and_its_slot_back() {
    use super::tests::{inline_plane, inline_pool};
    use std::io::{BufRead, BufReader, Read};
    use std::sync::atomic::Ordering;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let mut serving = inline_pool(listener.local_addr().expect("address").port());
    for member in &mut serving.snapshot.members {
        member.max_requests = Some(1);
    }
    let (asked, heard) = tokio::sync::oneshot::channel();
    let upstream = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut sock = BufReader::new(sock);
        let _ = sock.read_line(&mut String::new());
        let _ = asked.send(());
        // Never answered: this ends once the request lets its connection go.
        let _ = sock.read_to_end(&mut Vec::new());
    });
    let held = || {
        let lanes = serving.lanes.iter();
        let inflight: usize = lanes
            .map(|lane| lane.hot.inflight.load(Ordering::Acquire))
            .sum();
        let spent = (0..2).filter(|&at| !serving.within_budget(at)).count();
        (inflight, spent)
    };

    let ledger = Ledger::default();
    let meter = meter(&ledger);
    let grants = Grants::stated([("allowed_inline", vec!["pool".to_owned()])]);
    let route = Route {
        id: inline_plane::FORWARDS,
        scope: p::SCOPE_WALK,
        route_can_flat: true,
        ..Route::default()
    };
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "GET").expect("method");
    head.put_text(g::H_PATH, "/x").expect("path");
    let request = Request {
        head: head.as_bytes().to_vec(),
        ..Request::default()
    };

    // This request is one for the flat path: prepared, it holds one lane and that member's only slot.
    let (state, mut hold, mut flat) = (idle(), None, None);
    let scan = crate::pipeline::scan_head(&request.head);
    let prepared = prepare_exchange(
        (&serving, &route, (&request, &scan), 1),
        (&grants, None, &[], meter),
        &mut client(&state),
        &mut hold,
        &mut flat,
    );
    assert!(matches!(prepared, PreparedExchange::Flat));
    assert_eq!((flat.is_some(), held()), (true, (1, 1)));
    drop(flat);
    assert_eq!(held(), (0, 0));

    let rt = busbar_host::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let state = idle();
        let mut client = client(&state);
        let (mut hold, mut handed_off) = (None, false);
        let mut live = Box::pin(exchange(
            &serving,
            &route,
            &request,
            2,
            (&grants, None, &[]),
            meter,
            &mut client,
            (&mut hold, &mut handed_off, Instant::now()),
        ));
        tokio::select! {
            biased;
            asked = heard => asked.expect("the request reached its upstream"),
            _ = &mut live => panic!("nothing answered it"),
        }
        assert_eq!(held(), (1, 1), "it holds them while its upstream works");
        drop(live);
        assert_eq!(held(), (0, 0));
    });
    upstream.join().expect("its connection was let go");
}

/// The buffer one request's identity records are written in is lent to the next one wiped, had they fitted it or not.
#[test]
fn a_reused_identity_buffer_holds_nothing_of_the_request_before() {
    const SUBJECT: &str = "alice@example.test";
    let holds = |id: &WipedId| {
        id.buf
            .windows(SUBJECT.len())
            .any(|w| w == SUBJECT.as_bytes())
    };
    let large = Member {
        params: vec![("note".into(), "n".repeat(1024))],
        ..Member::default()
    };
    let first = WipedId::take();
    let at = first.buf.as_ptr();
    drop(first);
    for (member, fits) in [(None, true), (Some(&large), false)] {
        let mut id = WipedId::take();
        assert_eq!(id.buf.as_ptr(), at, "this worker's one buffer");
        let (len, spilled, target) = encode_identity_and_candidate(Some(SUBJECT), member, &mut id);
        assert_eq!((len > 0, spilled.is_none()), (fits, fits));
        assert_eq!(target, member.is_some());
        assert!(
            holds(&id),
            "the subject was written, whether the rest fitted"
        );
        drop(id);
        let next = WipedId::take();
        assert_eq!((next.buf.len(), next.used), (512, 0));
        assert!(next.buf.iter().all(|&byte| byte == 0));
    }

    // One in use is never lent twice.
    let (one, other) = (WipedId::take(), WipedId::take());
    assert_ne!(one.buf.as_ptr(), other.buf.as_ptr());
}

/// The usage rows of a usual answer (input, output, cached, reasoning) are staged with no allocation, in order.
#[test]
fn four_staged_usage_rows_need_no_spill() {
    let mut staged = StagedUsage::default();
    for (thing, total) in [("input", 1), ("output", 2), ("cached", 3), ("reasoning", 4)] {
        staged.stage(thing, total);
    }
    staged.stage("output", 20);
    assert_eq!(staged.spill.capacity(), 0);
    staged.stage("fifth", 5);
    staged.stage("fifth", 50);
    let mut rows = Vec::new();
    staged.drain_into(|thing, total| rows.push((thing.into_owned(), total)));
    let want = [
        ("input", 1),
        ("output", 20),
        ("cached", 3),
        ("reasoning", 4),
        ("fifth", 50),
    ];
    assert_eq!(rows, want.map(|(thing, total)| (thing.to_owned(), total)));
    assert!(staged.is_empty());

    for thing in ["input", "output", "cached", "reasoning", "fifth"] {
        staged.stage(thing, 1);
    }
    staged.clear();
    assert!(staged.is_empty(), "a refused answer states no usage");
}

#[test]
fn output_gate_buffers_and_tail_wipe_on_clear_error_veto_and_drop() {
    let state = idle();
    let mut c = client(&state);
    c.cold_mut().output_gate_buf = Some(Default::default());
    c.take(PlaneOut::Body(b"output-gate-body-secret"));
    c.take(PlaneOut::Msg {
        flags: t::MSG_TEXT | t::MSG_FIN,
        bytes: b"output-gate-msg-secret-1",
    });
    c.take(PlaneOut::Msg {
        flags: t::MSG_BINARY | t::MSG_FIN,
        bytes: b"output-gate-msg-secret-2",
    });
    push_output_tail(
        &mut c.cold_mut().output_gate_tail,
        b"output-gate-tail-secret",
        64,
    );

    // Veto / error refusal clears output_gate_buf and output_gate_msgs.
    let before_clear = busbar_plugin_sdk::secure::wipe_counts().1;
    c.clear_pending_response();
    let after_clear = busbar_plugin_sdk::secure::wipe_counts().1;
    assert_eq!(
        after_clear - before_clear,
        3,
        "clear_pending_response must wipe output_gate_buf and all output_gate_msgs"
    );

    // Re-populate and drop whole ToClient (cancelled / undelivered path).
    c.cold_mut().output_gate_buf = Some(Default::default());
    c.take(PlaneOut::Body(b"cancelled-body-secret"));
    c.take(PlaneOut::Msg {
        flags: t::MSG_TEXT,
        bytes: b"cancelled-msg-secret",
    });
    let before_drop = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(c);
    let after_drop = busbar_plugin_sdk::secure::wipe_counts().1;
    assert_eq!(
        after_drop - before_drop,
        3,
        "dropping ToClient must wipe output_gate_buf, output_gate_msgs, and output_gate_tail"
    );
}

#[test]
fn owned_up_events_wipe_on_drop_and_early_veto() {
    let mut head_reply = Reply::new();
    head_reply
        .put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .expect("status");
    let mut trailer_reply = Reply::new();
    trailer_reply
        .put_pair(g::PAIR, "x-trailer", b"trailer-secret")
        .expect("trailer");

    let events: Vec<UpEvent> = [
        Event::Head {
            stream: 0,
            end: false,
            head: Records::new(head_reply.as_bytes()),
        },
        Event::Body {
            stream: 0,
            flags: 0,
            bytes: b"deferred-up-body-secret",
        },
        Event::Trailers {
            stream: 0,
            pairs: Records::new(trailer_reply.as_bytes()),
        },
    ]
    .into_iter()
    .filter_map(to_owned_up_event)
    .collect();
    assert_eq!(events.len(), 3);

    let before = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(events);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before,
        3,
        "dropping owned UpEvents on veto or error must wipe Head, Body, and Trailers"
    );
}

#[test]
fn relay_up_chunks_wipe_on_write_failure_and_drop() {
    let serving = super::tests::inline_pool(0);
    let mut relay = Relay::new(0, None, (&serving, "m"));
    relay
        .up_chunks
        .push((None, b"up-chunk-1".as_slice().into()));
    relay.up_chunks.push((
        Some(t::MSG_TEXT | t::MSG_FIN),
        b"up-chunk-2".as_slice().into(),
    ));
    let before = busbar_plugin_sdk::secure::wipe_counts().1;
    let mut drained = relay.up_chunks.drain(..);
    if let Some((_, failed)) = drained.next() {
        drop(failed);
    }
    drop(drained);
    assert_eq!(
        busbar_plugin_sdk::secure::wipe_counts().1 - before,
        2,
        "failed and remaining Relay.up_chunks must wipe on drop"
    );
}

#[test]
fn push_output_tail_and_holdback_truncate_wipe_evicted_bytes() {
    let mut tail = SecureVec::new();
    push_output_tail(&mut tail, b"FIRST-SECRET-PREFIX", 16);
    push_output_tail(&mut tail, b"SECOND-KEEP", 16);
    assert_eq!(tail.as_slice(), b"REFIXSECOND-KEEP");
    let live = tail.live_range();
    assert!(
        tail.allocation()[..live.start].iter().all(|&b| b == 0),
        "consumed prefix bytes in output_gate_tail must be wiped"
    );
    assert!(
        tail.allocation()[live.end..].iter().all(|&b| b == 0),
        "unused tail bytes in output_gate_tail must remain zeroed"
    );

    // Holdback split via copy + truncate wipes the moved suffix in the original allocation.
    let mut chunk = SecureVec::from(b"released-part|held-overlap-secret".as_slice());
    let release_len = b"released-part|".len();
    let held = SecureVec::from(&chunk[release_len..]);
    chunk.truncate(release_len);
    assert_eq!(chunk.as_slice(), b"released-part|");
    assert_eq!(held.as_slice(), b"held-overlap-secret");
    let chunk_live = chunk.live_range();
    assert!(
        chunk.allocation()[chunk_live.end..].iter().all(|&b| b == 0),
        "truncated suffix bytes after holdback split must be wiped in spare capacity"
    );
}

/// A `Connection` option the first pass did not know of drops a field on the second, shorter one: what the first pass
/// wrote past it is wiped, not left in the scratch.
#[test]
fn the_head_scratch_keeps_nothing_of_a_field_its_second_pass_drops() {
    let secret = [b'S'; 200];
    let mut head = Reply::new();
    head.put_pair(g::PAIR, "x-session", &secret).expect("pair");
    head.put_pair(g::PAIR, "connection", b"x-session")
        .expect("pair");
    let mut scratch = [0u8; 1024];
    let len = encode_upstream_head(Records::new(head.as_bytes()), 200, &mut scratch);
    let kept: Vec<u16> = Records::new(&scratch[..len])
        .flatten()
        .map(|rec| rec.tag)
        .collect();
    assert_eq!(kept, [g::H_STATUS], "the nominated field is dropped");
    assert!(
        scratch[len..].iter().all(|&b| b == 0),
        "the first pass left the dropped field in the scratch"
    );
}

/// What a plane states for an upstream exchange is the caller's payload: every staged owner wipes, sent or not.
#[test]
fn a_staged_exchange_wipes_its_body_chunks_and_headers() {
    let mut ups = Ups {
        out: vec![UpEx::default()],
        open: true,
        ..Ups::default()
    };
    for item in [
        PlaneOut::Header("x-api-key", b"header-secret"),
        PlaneOut::UpBody(b"body-secret"),
        PlaneOut::UpOpen,
        PlaneOut::UpBody(b"chunk-secret"),
    ] {
        assert!(ups.take_with_body(&item, b""));
    }
    let ex = ups.out.pop().expect("exchange 0");
    assert_eq!((ex.headers.len(), ex.chunks.len()), (1, 2));
    let before = busbar_plugin_sdk::secure::wipe_counts().1;
    drop((ex.headers, ex.chunks));
    assert_eq!(busbar_plugin_sdk::secure::wipe_counts().1 - before, 3);

    let before = busbar_plugin_sdk::secure::wipe_counts().1;
    drop(SendBody::Owned(b"rewritten-secret".as_slice().into()));
    drop(SendBody::Lent(b"the caller's own"));
    assert_eq!(busbar_plugin_sdk::secure::wipe_counts().1 - before, 1);
}

/// An upstream that states one event per line: `head`, `body:<bytes>`, `last:<bytes>` (a body and the end), `end`, and
/// `fail`, which the session refuses as malformed.
mod line_transport {
    use busbar_plugin_sdk::fail::{failed, refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Reply, U32Rec, Writer};
    use busbar_plugin_sdk::transport::{self as tp, ConnInfo};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;

    pub struct Lines;

    fn full<T>(_: T) -> Fail {
        Fail::failed(failed::F_LIMIT)
    }

    impl Open for Lines {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Lines)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_OFFER)
                .facts(tp::FB_CLIENT)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for Lines {
        type Session = Vec<u8>;

        fn begin(
            &self,
            _h: &Host,
            _conn: &ConnInfo<'_>,
            out: &mut Out<'_>,
        ) -> Result<Vec<u8>, Fail> {
            let session = tp::SessionRec {
                flags: 0,
                stream_window: 0,
                conn_window: 0,
                _r: 0,
            };
            out.put_pod(tp::tag::SESSION, &session).map_err(full)?;
            Ok(Vec::new())
        }

        fn ingest(
            &self,
            _h: &Host,
            held: &mut Vec<u8>,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let taken = U32Rec {
                value: u32::try_from(bytes.get().len()).unwrap_or(u32::MAX),
                _r: 0,
            };
            out.put_pod(tp::tag::TAKEN, &taken).map_err(full)?;
            held.extend_from_slice(bytes.get());
            while let Some(at) = held.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = held.drain(..=at).collect();
                let line = &line[..at];
                if line == b"fail" {
                    return Err(full(()));
                }
                if line == b"head" {
                    let mut head = Reply::new();
                    let ok = U32Rec { value: 200, _r: 0 };
                    head.put_pod(g::H_STATUS, &ok).map_err(full)?;
                    let of = tp::StreamHead {
                        stream: 1,
                        flags: 0,
                        _r: 0,
                    };
                    out.put_pod_tail(tp::tag::STREAM_HEAD, &of, head.as_bytes())
                        .map_err(full)?;
                }
                let last = line.strip_prefix(b"last:");
                if let Some(body) = last.or(line.strip_prefix(b"body:")) {
                    let of = tp::StreamBody {
                        stream: 1,
                        flags: 0,
                        _r: 0,
                    };
                    out.put_pod_tail(tp::tag::STREAM_BODY, &of, body)
                        .map_err(full)?;
                }
                if last.is_some() || line == b"end" {
                    out.put_pod(tp::tag::STREAM_END, &tp::StreamFlow { stream: 1 })
                        .map_err(full)?;
                }
            }
            Ok(())
        }

        fn emit(
            &self,
            _h: &Host,
            _held: &mut Vec<u8>,
            stream: u64,
            pieces: u32,
            _arg: u32,
            _credit: u64,
            _parts: Slice<'_, Bytes<'_>>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if pieces & tp::E_HEAD != 0 && stream == 0 {
                out.put_pod(tp::tag::STREAM_OPENED, &tp::StreamFlow { stream: 1 })
                    .map_err(full)?;
                let part = tp::WirePart {
                    stream: 1,
                    class: tp::WIRE_CONTROL,
                    _r: 0,
                };
                out.put_pod_tail(tp::tag::WIRE_PART, &part, b"ask\n")
                    .map_err(full)?;
            }
            if pieces & tp::E_END != 0 {
                let end = tp::WireEnd {
                    stream: 1,
                    how: tp::END_FLUSH,
                    arg: tp::END_NO_BODY,
                };
                out.put_pod(tp::tag::WIRE_END, &end).map_err(full)?;
            }
            Ok(())
        }

        fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            match role {
                tp::ROLE_CLIENT => out.put_text(tp::tag::ALPN, "http/1.1").map_err(full),
                _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
            }
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Lines, name: "engine-line-transport");
}

/// A plane whose route says when it ends its answer: with the first body, with the upstream, or before any upstream.
mod ending_plane {
    use std::cell::{Cell, RefCell};

    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Writer};
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::Plane;

    /// Ends its answer with the first body and keeps its session.
    pub const EARLY: u32 = 1;
    /// Ends its answer and its session with the upstream's end.
    pub const CLOSES: u32 = 2;
    /// Answers its request itself, whole, and stays for a signal.
    pub const STAYS: u32 = 3;

    type OnBody = Box<dyn Fn(&[u8])>;

    thread_local! {
        /// Runs as the plane states a body, with that body.
        pub static ON_BODY: RefCell<Option<OnBody>> = const { RefCell::new(None) };
        /// The sessions whose `end` ran.
        pub static ENDS: Cell<u32> = const { Cell::new(0) };
    }

    pub struct EndingPlane;

    fn answer(out: &mut Out<'_>, body: &[u8]) -> Result<(), Fail> {
        ON_BODY.with_borrow(|hook| {
            if let Some(hook) = hook {
                hook(body);
            }
        });
        Ok(out.put(pt::BODY, body)?)
    }

    fn respond(out: &mut Out<'_>) -> Result<(), Fail> {
        let ok = p::Respond {
            status: 200,
            flags: 0,
        };
        Ok(out.put_pod(pt::RESPOND, &ok)?)
    }

    impl Open for EndingPlane {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(EndingPlane)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "inline");
        }
    }

    impl Plane for EndingPlane {
        type Session = u32;

        fn request(
            &self,
            _h: &Host,
            req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<u32, Fail> {
            if req.route == STAYS {
                respond(out)?;
                answer(out, b"whole")?;
                out.put(pt::END, b"")?;
                let stay = p::DetachRec {
                    ttl_s: 1,
                    flags: 0,
                    _r: 0,
                };
                out.put_pod_tail(pt::DETACH, &stay, b"ending-stays")?;
            } else {
                out.put_pod(pt::FORWARD, &p::Forward { flags: 0, _r: 0 })?;
                out.put_fact_text(p::W_MEMBER, "pool")?;
            }
            Ok(req.route)
        }

        fn upstream(
            &self,
            _h: &Host,
            _route: &mut u32,
            _target: &Target<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            out.put_text(g::H_METHOD, "GET")?;
            out.put_text(g::H_PATH, "/x")?;
            Ok(out.put(pt::UP_END, b"")?)
        }

        fn piece(
            &self,
            _h: &Host,
            route: &mut u32,
            from: u32,
            _exchange: u32,
            flags: u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if from != p::FROM_UPSTREAM || flags & p::P_ERROR != 0 {
                return Ok(());
            }
            if flags & p::P_HEAD != 0 {
                respond(out)?;
            }
            if flags & p::P_BODY != 0 {
                let body = p::split_head_body(flags, bytes.get());
                answer(out, body.map_or(bytes.get(), |(_, body)| body))?;
                if *route == EARLY {
                    out.put(pt::END, b"")?;
                }
            }
            if flags & p::P_END != 0 && *route == CLOSES {
                out.put(pt::END, b"")?;
                out.put(pt::FINISH_CLOSED, b"")?;
                out.mark_session_closed();
            }
            Ok(())
        }

        fn end(&self, _h: &Host, _route: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
            ENDS.set(ENDS.get() + 1);
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, EndingPlane, name: "engine-ending-plane");
}

/// What one caller was sent, piece by piece, and whether its answer was cut.
#[derive(Default)]
struct Heard {
    emits: Vec<(u32, Vec<Vec<u8>>)>,
    /// How many sessions had ended when `E_END` was sent.
    ends_before: Option<u32>,
    cut: bool,
}

impl Heard {
    fn ended(&self) -> bool {
        self.emits.iter().any(|(pieces, _)| pieces & t::E_END != 0)
    }
}

/// A caller that tells the upstream once a body reached it.
struct Listening(Heard, std::sync::mpsc::Sender<()>);

impl Respond for Listening {
    fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let parts = parts.iter().map(|part| part.to_vec()).collect();
        self.0.emits.push((pieces, parts));
        if pieces & t::E_END != 0 {
            self.0.ends_before = Some(ending_plane::ENDS.get());
        }
        if pieces & t::E_BODY != 0 {
            let _ = self.1.send(());
        }
        Ok(())
    }
    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn cut(&mut self) {
        self.0.cut = true;
    }
}

/// Runs one exchange on `route` against an upstream that writes `first`, then `then` once the caller has a body. `slow`
/// takes the loop that serves planned exchanges; `revoke_at` revokes the caller's key as the plane states that body.
fn heard(
    route: u32,
    [first, then]: [&'static [u8]; 2],
    slow: bool,
    revoke_at: Option<&'static [u8]>,
) -> Heard {
    use std::io::{BufRead, BufReader, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let mut serving = super::tests::inline_pool(listener.local_addr().expect("address").port());
    let (has_body, body_heard) = std::sync::mpsc::channel();
    let upstream = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let mut sock = BufReader::new(sock);
        let _ = sock.read_line(&mut String::new());
        let _ = sock.get_mut().write_all(first);
        let _ = body_heard.recv_timeout(Duration::from_secs(5));
        let _ = sock.get_mut().write_all(then);
    });
    let linked = busbar_host::Linked {
        alias: "engine-line-transport",
        plugin: &line_transport::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("admit transport");
    let transport = busbar_host::kinds::Transport::open(&image, "line-tr").expect("transport");
    let linked = busbar_host::Linked {
        alias: "engine-ending-plane",
        plugin: &ending_plane::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("admit plane");
    let accept = busbar_host::egress::Accept::default();
    let plane = Plane::open(&image, "ending-pl", b"{}", None, accept).expect("plane");
    serving = Serving::new(serving.snapshot, plane, Arc::new(transport));
    serving.has_send_hooks = slow;

    let keys = crate::authn::Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    let keys = Arc::new(keys);
    let mint = crate::authn::Mint {
        grants: vec![("allowed_inline".into(), r#"["pool"]"#.into())],
        ..Default::default()
    };
    let (key, token) = keys.mint(mint).expect("mints");
    let (_, _, held) = keys.verified(&token).expect("verifies");
    if let Some(at) = revoke_at {
        let (keys, id) = (Arc::clone(&keys), key.id.clone());
        ending_plane::ON_BODY.set(Some(Box::new(move |body| {
            if body == at {
                keys.revoke(&id).expect("revokes").expect("known key");
            }
        })));
    }
    ending_plane::ENDS.set(0);

    let ledger = Ledger::default();
    let meter = Meter {
        key: Some(&key.id),
        keys: Some(&keys),
        held: Some((&held, &[])),
        ..meter(&ledger)
    };
    let grants = Grants::stated([("allowed_inline", vec!["pool".to_owned()])]);
    let route = Route {
        id: route,
        scope: if route == ending_plane::STAYS {
            0
        } else {
            p::SCOPE_WALK
        },
        ..Route::default()
    };
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "GET").expect("method");
    head.put_text(g::H_PATH, "/x").expect("path");
    let request = Request {
        head: head.as_bytes().to_vec(),
        ..Request::default()
    };
    let mut out = Listening(Heard::default(), has_body);
    let rt = busbar_host::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let caller = (&grants, Some("alice"), &[][..]);
        let served = Box::pin(run(&serving, &route, &request, 1, caller, meter, &mut out));
        tokio::time::timeout(Duration::from_secs(20), served)
            .await
            .expect("the exchange ends");
    });
    ending_plane::ON_BODY.set(None);
    let Listening(heard, waits) = out;
    drop(waits);
    // An exchange that asked no upstream leaves it accepting: let it go.
    let _ = std::net::TcpStream::connect(("127.0.0.1", serving.snapshot.members[0].port));
    drop((rt, serving));
    upstream.join().expect("its connection was let go");
    heard
}

/// The caller's `E_END` is a statement that the whole answer stands: a session that goes on past it may still refuse to,
/// so it goes out after the session's own end, not as soon as the plane says it.
#[test]
fn an_answer_ends_only_once_its_session_did() {
    for slow in [false, true] {
        let upstream = [&b"head\nbody:hi\n"[..], b"end\n"];
        let heard = heard(ending_plane::EARLY, upstream, slow, None);
        assert_eq!(heard.ends_before, Some(1), "slow {slow}: {:?}", heard.emits);
        assert!(!heard.cut);
    }
}

/// An answer the plane ended before its upstream failed is cut, never ended cleanly.
#[test]
fn an_upstream_that_fails_after_the_planes_end_ends_no_answer() {
    for slow in [false, true] {
        let upstream = [&b"head\nbody:hi\n"[..], b"fail\n"];
        let heard = heard(ending_plane::EARLY, upstream, slow, None);
        assert!(!heard.ended(), "slow {slow}: {:?}", heard.emits);
        assert!(heard.cut);
    }
}

/// A key revoked while its answer is made gets no clean end, on an upstream's answer or on one that stays detached.
#[test]
fn a_revoked_key_gets_no_end() {
    let upstream = [&b"head\nbody:hi\n"[..], b"end\n"];
    let answered = heard(ending_plane::EARLY, upstream, true, Some(b"hi"));
    assert!(!answered.ended() && answered.cut, "{:?}", answered.emits);

    let detached = heard(ending_plane::STAYS, [b"", b""], false, Some(b"whole"));
    assert!(!detached.ended() && detached.cut, "{:?}", detached.emits);
}

/// The last body and the end go out in one piece once nothing is left that can fail the answer.
#[test]
fn the_last_body_carries_the_end() {
    for slow in [false, true] {
        let upstream = [&b"head\nbody:hi\n"[..], b"last:yo\n"];
        let heard = heard(ending_plane::CLOSES, upstream, slow, None);
        let (pieces, parts) = heard.emits.last().expect("an answer");
        assert_eq!(*pieces, t::E_BODY | t::E_END, "slow {slow}");
        assert_eq!(parts[0], b"yo");
        assert!(!heard.cut);
    }
}
