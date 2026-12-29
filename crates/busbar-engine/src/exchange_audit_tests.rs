// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What one exchange keeps, counts and refuses: whose records it writes, the unit it seals however it ends, the bytes and
//! budget slots it counts, and the refusals core words itself.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::records::Out;
use told_plane::Told;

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

/// A run is held for the life its plane stated when it opened it, no shorter and no longer.
#[test]
fn a_run_lives_as_long_as_its_plane_stated() {
    let serving = super::tests::inline_pool(1);
    let state = idle();
    let mut client = client(&state);
    client.who.subject = Some("alice");
    let ends = |life_s: u32| {
        let open = PlaneOut::Work {
            check: 1,
            op: p::WORK_OPEN,
            target: Some("t"),
            reference: None,
            lifetime_s: Some(life_s),
        };
        let mut works = Vec::new();
        let taken = take_common_ask(&open, &mut Vec::new(), &mut Vec::new(), &mut works);
        assert!(taken, "the ask is core's to answer");
        let answer = answer_works(&serving, &client, &mut works).expect("the answer fits");
        let answer = answer.expect("one run was asked for");
        let row = Records::new(&answer).flatten().next().expect("an answer");
        let (ans, said) = row.pod_tail::<p::WorkAns>().expect("a work answer");
        assert_eq!(ans.status, 0, "the run opened");
        let named = Records::new(said).flatten().next().expect("its reference");
        let run = named.text().expect("text");
        match serving.works.claim_run_usage(run, Some("alice")) {
            crate::pipeline::RunClaim::Claimed(run) => run.expires_at_s,
            other => panic!("{other:?}"),
        }
    };
    let before = crate::authn::now_s();
    assert!(ends(2_592_000) >= before + 2_592_000, "thirty days");
    let short = ends(600);
    let latest = crate::authn::now_s() + 600;
    assert!(short <= latest, "ten minutes");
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

/// How a media session naming `named` ends on the inline pool, with the hooks `defs` attached as `attach` says, and the
/// status its caller got. No datagram transport is linked, so one that no gate refuses stops there.
fn accepted_media(
    defs: &str,
    named: Option<&'static str>,
    screened: bool,
    attach: impl FnOnce(&mut crate::snapshot::Snapshot),
) -> (Result<(), String>, u16) {
    accepted_through(None, defs, named, screened, attach)
}

/// [`accepted_media`] on a node whose datagram transport is `datagram`.
fn accepted_through(
    datagram: Option<Arc<busbar_host::kinds::Transport>>,
    defs: &str,
    named: Option<&'static str>,
    screened: bool,
    attach: impl FnOnce(&mut crate::snapshot::Snapshot),
) -> (Result<(), String>, u16) {
    let mut serving = super::tests::inline_pool(1);
    attach(&mut serving.snapshot);
    let hooks = crate::hooks_policy_tests::opened(defs).expect("hooks open");
    let serving = serving.with_hooks(Arc::new(hooks)).with_datagram(datagram);
    let key = crate::authn::Principal::Key {
        id: "k1".into(),
        admin: None,
        held: crate::authn::Held {
            g: "1".into(),
            exp: 0,
        },
    };
    let (ledger, state) = (Ledger::default(), idle());
    let meter = Meter {
        principal: Some(&key),
        ..meter(&ledger)
    };
    let grants = Grants::stated([("allowed_inline", vec!["pool".to_owned()])]);
    let (route, request) = (Route::default(), Request::default());
    let req = super::tests::bare_req(0);
    let mut buf = Plane::buffer();
    let (session, _) = serving.plane.request(&mut buf, &req, &[]).expect("request");
    let mut client = client(&state);
    client.section_route_screened = screened;
    let mut asks = Asks {
        member: named.map(Cow::Borrowed),
        rv_accept: Some((1, "v=0".into())),
        ..Asks::default()
    };
    let (mut chans, mut hold, mut handed_off) = (Vec::new(), None, false);
    let rt = busbar_host::rt::current_thread().expect("runtime");
    let ended = rt.block_on(Box::pin(finish_rendezvous(
        (&serving, &route, &request),
        (&grants, Some("alice"), meter),
        (&req, session.expect("session"), &mut buf),
        (&mut asks, &mut chans, &mut client),
        (&mut hold, &mut handed_off, Instant::now()),
    )));
    (ended, client.unit.status)
}

/// The request-stage gate `name`, which does `does`.
fn request_gate(name: &str, does: &str) -> String {
    crate::hooks_policy_tests::gate(name, does, "prompt: ro, phase: [request]")
}

#[test]
fn a_media_session_is_judged_by_the_request_gates_of_what_it_is_walked_to() {
    let defs = request_gate("media_refuses", "451");
    let own = || vec!["media_refuses".to_owned()];
    let of_the_set = accepted_media(&defs, Some("pool"), false, |snap| {
        snap.sets[0].hooks = own();
    });
    assert_eq!(of_the_set, (Ok(()), 451));

    // It names none, and there is one member it can be walked to.
    let of_the_member = accepted_media(&defs, None, false, |snap| {
        snap.sets.clear();
        snap.members.truncate(1);
        snap.members[0].hooks = own();
    });
    assert_eq!(of_the_member, (Ok(()), 451));

    let (ended, status) = accepted_media(&defs, Some("pool"), false, |_| {});
    let why = ended.expect_err("no gate reaches it, and nothing carries it");
    assert!(why.contains("no datagram transport"), "{why}");
    assert_eq!(status, 0);
}

/// A route its plane declared no media on takes no media session, whatever datagram transport the node has.
#[cfg(feature = "dtls")]
#[test]
fn a_route_declared_without_media_accepts_no_media_session() {
    let linked = busbar_host::Linked {
        alias: "engine-line-transport",
        plugin: &line_transport::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("admit transport");
    let transport = busbar_host::kinds::Transport::open(&image, "line-dg").expect("transport");
    let defs = request_gate("media_undeclared", "pass");
    let datagram = Some(Arc::new(transport));
    let (ended, status) = accepted_through(datagram, &defs, Some("pool"), false, |_| {});
    let why = ended.expect_err("the route declares no media");
    assert!(why.contains("no datagram transport"), "{why}");
    assert_eq!(status, 0);
}

#[test]
fn a_section_gate_asked_before_an_entitlement_is_not_asked_again_for_the_media_session() {
    let section = request_gate("media_section", "pass");
    let defs = section + &request_gate("media_set", "pass");
    let asked = |name| crate::hooks_policy_tests::calls(name).len();
    for (screened, counts) in [(true, (0, 1)), (false, (1, 2))] {
        let (ended, _) = accepted_media(&defs, Some("pool"), screened, |snap| {
            snap.section_hooks = vec!["media_section".to_owned()];
            snap.sets[0].hooks = vec!["media_set".to_owned()];
        });
        assert!(ended.is_err(), "both let it pass");
        assert_eq!((asked("media_section"), asked("media_set")), counts);
    }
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
        ..crate::snapshot::Caller::default()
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
    let waited = std::thread::scope(|threads| {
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
        // Read before the scope joins the writer, which sleeps as long itself.
        began.elapsed()
    });
    assert_eq!(client.unit.status, 200, "{:?}", client.error);
    assert!(waited >= WRITTEN_AFTER, "served once there is room");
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
fn push_output_tail_wipes_evicted_bytes() {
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

/// An upstream that states one event per line: `head`, `head:404`, `body:<bytes>`, `last:<bytes>` (a body and the end),
/// `end`, and `fail`, which the session refuses as malformed.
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
                let status = match line {
                    b"head" => Some(200),
                    b"head:404" => Some(404),
                    _ => None,
                };
                if let Some(value) = status {
                    let mut head = Reply::new();
                    let status = U32Rec { value, _r: 0 };
                    head.put_pod(g::H_STATUS, &status).map_err(full)?;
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
                if line == b"reset" {
                    let reset = tp::StreamReset {
                        stream: 1,
                        code: 0,
                        flags: 0,
                    };
                    out.put_pod(tp::tag::STREAM_RESET, &reset).map_err(full)?;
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
            if role != tp::ROLE_CLIENT {
                return Err(Fail::refused(refused::R_UNSUPPORTED));
            }
            out.put_text(tp::tag::ALPN, "http/1.1").map_err(full)?;
            out.put_pair(g::PAIR, "accept", b"*/*").map_err(full)?;
            out.put_pair(g::PAIR, "user-agent", b"lines").map_err(full)
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Lines, name: "engine-line-transport");
}

/// What a held call resolves its upstreams' credentials from: its snapshot, and no minter.
#[cfg(feature = "dtls")]
struct NoMinters(crate::snapshot::Snapshot);

#[cfg(feature = "dtls")]
impl Mints for NoMinters {
    fn mints(
        &self,
    ) -> (
        &crate::snapshot::Snapshot,
        &[Option<Arc<busbar_host::mint::Minter>>],
    ) {
        (&self.0, &[])
    }
}

/// The path and the lines of the head a held call sends `member` for `ex`, in order of their text.
#[cfg(feature = "dtls")]
fn held_lines(member: Member, ex: &UpEx) -> Result<Vec<String>, (u16, &'static str)> {
    let linked = busbar_host::Linked {
        alias: "engine-line-transport",
        plugin: &line_transport::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("admit transport");
    let dialled = busbar_host::kinds::Transport::open(&image, "line-tr").expect("transport");
    let serving = NoMinters(crate::snapshot::Snapshot {
        members: vec![member],
        ..crate::snapshot::Snapshot::default()
    });
    let member = &serving.0.members[0];
    let head = busbar_host::carriers::complete(held_head(&serving, member, ex, &dialled));
    let head = head.expect("a runtime")?;
    let mut lines = Vec::new();
    for rec in Records::new(head.as_bytes()).flatten() {
        if rec.tag == g::H_PATH {
            lines.push(rec.text().expect("a path").to_owned());
        } else if rec.tag == g::PAIR {
            let (name, value) = rec.pair().expect("a line");
            lines.push(format!("{name}: {}", String::from_utf8_lossy(value)));
        }
    }
    lines.sort();
    Ok(lines)
}

/// An exchange a held call opens is sent what a request's would be: one path prefix, the member's own credential or its
/// leased bearer over the plane's line, the transport's default lines, and no credential in the clear.
#[cfg(feature = "dtls")]
#[test]
fn a_held_calls_exchange_is_sent_a_requests_head() {
    use crate::snapshot::{BearerLease, Secret};
    let member = |loopback: bool| Member {
        scheme: "http".into(),
        authority: "upstream.test".into(),
        prefix: "/v1".into(),
        is_loopback: Some(loopback),
        accepts_plaintext: true,
        ..Member::default()
    };
    let asks = |lines: &[(&str, &str)]| UpEx {
        method: Some("POST".into()),
        path: Some("/v1/realtime/calls".into()),
        headers: lines
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.as_bytes().into()))
            .collect(),
        ..UpEx::default()
    };

    let (key, hour) = (busbar_config::Key::None, Duration::from_secs(3_600));
    let lease = BearerLease::new(key, None, hour, Some(Secret("Bearer leased".into())));
    let (mut own, mut leased) = (member(true), member(true));
    own.credential = Some(Secret("Bearer own".into()));
    leased.bearer_lease = Some(Arc::new(lease));
    let stated = asks(&[("authorization", "stale"), ("accept", "text/plain")]);
    for (member, credential) in [
        (own, "authorization: Bearer own"),
        (leased, "authorization: Bearer leased"),
    ] {
        let want = [
            "/v1/realtime/calls",
            "accept-encoding: identity",
            "accept: text/plain",
            credential,
            "user-agent: lines",
        ];
        assert_eq!(held_lines(member, &stated).expect("a head"), want);
    }

    let refused = held_lines(member(false), &asks(&[("x-api-key", "k")]));
    assert_eq!(
        refused,
        Err((503, "plaintext upstream with credential refused"))
    );
    let mut minting = member(true);
    minting.mints = Some("oauth".into());
    let refused = held_lines(minting, &asks(&[]));
    assert_eq!(refused, Err((503, "upstream credential unavailable")));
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

    /// The status and `Retry-After` of its head, once it has one.
    fn head(&self) -> Option<(u32, Option<Vec<u8>>)> {
        let headed = |(pieces, _): &&(u32, Vec<Vec<u8>>)| pieces & t::E_HEAD != 0;
        let (_, parts) = self.emits.iter().find(headed)?;
        let recs = || Records::new(&parts[0]).flatten();
        let status = recs().find(|rec| rec.tag == g::H_STATUS)?;
        let after = recs()
            .filter_map(|rec| rec.pair().ok())
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"));
        let status = status.pod::<U32Rec>().ok()?.value;
        Some((status, after.map(|(_, value)| value.to_vec())))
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

/// A caller's key that may walk the pool: its table, its id and what a request presents it by.
fn keyed() -> (Arc<crate::authn::Keys>, String, crate::authn::Held) {
    let keys = crate::authn::Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    let mint = crate::authn::Mint {
        grants: vec![("allowed_inline".into(), r#"["pool"]"#.into())],
        ..Default::default()
    };
    let (key, token) = keys.mint(mint).expect("mints");
    let (_, _, held) = keys.verified(&token).expect("verifies");
    (Arc::new(keys), key.id, held)
}

/// Runs one exchange on `route` against an upstream that writes `first`, then `then` once the caller has a body. `slow`
/// takes the loop that serves planned exchanges; `revoke_at` revokes the caller's key as the plane states that body.
fn heard(
    route: u32,
    lines: [&'static [u8]; 2],
    slow: bool,
    revoke_at: Option<&'static [u8]>,
) -> Heard {
    heard_through(route, lines, revoke_at, |serving| {
        serving.has_send_hooks = slow;
    })
}

/// [`heard`], through a serving `shape` has the last word on.
fn heard_through(
    route: u32,
    [first, then]: [&'static [u8]; 2],
    revoke_at: Option<&'static [u8]>,
    shape: impl FnOnce(&mut Serving),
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
    shape(&mut serving);

    let (keys, id, held) = keyed();
    if let Some(at) = revoke_at {
        let (keys, id) = (Arc::clone(&keys), id.clone());
        ending_plane::ON_BODY.set(Some(Box::new(move |body| {
            if body == at {
                keys.revoke(&id).expect("revokes").expect("known key");
            }
        })));
    }
    ending_plane::ENDS.set(0);

    let ledger = Ledger::default();
    let meter = Meter {
        key: Some(&id),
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

/// An answer whose stream the upstream resets after the plane ended it is cut like one whose upstream failed, screened
/// by an output gate or not.
#[test]
fn an_upstream_that_resets_after_the_planes_end_ends_no_answer() {
    for (slow, gated) in [(false, false), (true, false), (true, true)] {
        // Behind a gate the END is still held with the body when the reset is read with them.
        let upstream = if gated {
            [&b"head\nbody:hi\nreset\n"[..], b""]
        } else {
            [&b"head\nbody:hi\n"[..], b"reset\n"]
        };
        let heard = heard_through(ending_plane::EARLY, upstream, None, |serving| {
            (serving.has_send_hooks, serving.has_output_hooks) = (slow, gated);
        });
        assert!(
            !heard.ended(),
            "slow {slow}, gated {gated}: {:?}",
            heard.emits
        );
        assert!(heard.cut, "slow {slow}, gated {gated}");
    }
}

/// An exchange the upstream says it did not process may go to another member only when it is all the attempt sent: what
/// ran before a follow-up is never run again.
#[test]
fn an_unprocessed_follow_up_does_not_replay_what_ran_before_it() {
    let serving = super::tests::inline_pool(1);
    let replayed = |first_only| {
        let mut relay = Relay::new(1, None, (&serving, "m"));
        (relay.not_processed, relay.retry) = (true, true);
        let bare = (false, false, false, None);
        let tried = failed_attempt(relay, (first_only, true, false), bare, None);
        let Tried::Failed { indeterminate, .. } = tried else {
            panic!("a failed attempt");
        };
        !indeterminate
    };
    assert!(replayed(true), "nothing of the request ran");
    assert!(!replayed(false), "exchange 0 did");
}

#[test]
fn an_inline_exchange_stated_uncredentialed_keeps_the_planes_authorization() {
    let member = Member {
        credential: Some(crate::snapshot::Secret("Bearer member-secret".into())),
        ..Member::default()
    };
    let kept = |outbound| {
        let mut up = None;
        for item in [
            PlaneOut::UpCarrier {
                carrier: p::CARRIER_DEFAULT,
                outbound,
            },
            PlaneOut::Header("authorization", b"Bearer plane"),
        ] {
            assert!(take_inline_up(&mut up, (0, &member), None, b"", &item));
        }
        let up = up.expect("an exchange");
        has_field(up.head.as_bytes(), "authorization")
    };
    assert!(kept(p::OUTBOUND_NONE));
    assert!(!kept(p::OUTBOUND_DEFAULT), "the member's own is sent");
}

/// A counterparty is held in the trust book under its member's name, not under the name its upstream goes by.
#[test]
fn an_unsighted_counterparty_is_no_inline_candidate() {
    let grants = Grants::stated([("allowed_inline", vec!["pool".to_owned()])]);
    let route = Route {
        id: super::tests::inline_plane::FORWARDS,
        scope: p::SCOPE_WALK,
        ..Route::default()
    };
    let offered = |held: bool| {
        let Serving {
            mut snapshot,
            plane,
            transport,
            ..
        } = super::tests::inline_pool(1);
        for (at, member) in snapshot.members.iter_mut().enumerate() {
            member.upstream = format!("catalog-{at}");
            if held {
                let party = (member.name.clone(), busbar_config::Approval::default());
                snapshot.parties.push(party);
            }
        }
        let serving = Serving::new(snapshot, plane, transport);
        let picked = pick_inline_candidate(&serving, &route, &grants, false, false, true);
        picked.0.is_some()
    };
    assert!(offered(false), "a member no book holds");
    assert!(!offered(true), "a member never sighted");
}

#[test]
fn plane_audits_past_the_bound_leave_a_row_that_says_so() {
    let state = idle();
    let mut client = client(&state);
    for n in 0..70 {
        client
            .push_plane_audit(p::AUDIT_APPLIED, format!("a{n}"), "r".into())
            .expect("no ledger refuses it");
    }
    let rows = &client.unit.plane_audits;
    assert_eq!(rows.len(), 65);
    assert_eq!(rows[63].1, "a63");
    let said = (rows[64].0, rows[64].1.as_str(), rows[64].2.as_str());
    assert_eq!(said, (p::AUDIT_DEGRADED, "plane-audits-truncated", ""));
}

/// What a plane states for the store, a webhook or a hook is the caller's payload: its owners wipe, used or not.
#[test]
fn queued_plane_payloads_wipe_when_they_are_dropped() {
    let wiped = || busbar_plugin_sdk::secure::wipe_counts().1;
    let mut body = Reply::new();
    body.put_text(g::TEXT, "webhook-secret").expect("fits");

    let mut pushes = Vec::new();
    for item in [
        PlaneOut::Push {
            ttl_s: 1,
            recs: Records::new(body.as_bytes()),
        },
        PlaneOut::PushHeld {
            ttl_s: 1,
            recs: Records::new(body.as_bytes()),
        },
    ] {
        assert!(take_push(&item, &mut pushes));
    }
    let before = wiped();
    drop(pushes);
    assert_eq!(wiped() - before, 2, "push asks");

    let state = idle();
    let mut client = client(&state);
    client.take(PlaneOut::Store {
        flags: 0,
        ttl_s: 1,
        key: b"k",
        value: b"store-secret",
    });
    client.take(PlaneOut::Commit {
        check: 1,
        ops: Records::new(body.as_bytes()),
    });
    let before = wiped();
    client.clear_writes();
    assert_eq!(wiped() - before, 2, "record writes");

    let asks = Asks {
        project_facts: vec![(1, crate::hooks::ProjectFact::Text("fact-secret".into()))],
        project_fields: vec![("field".to_owned(), "field-secret".into())],
        ..Asks::default()
    };
    let before = wiped();
    drop(asks);
    assert_eq!(wiped() - before, 2, "projected text");
}

/// A plane a test scripts: each call is noted, then answered by the script, on the thread the test runs on.
mod told_plane {
    use std::cell::RefCell;

    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer};
    use busbar_plugin_sdk::types::{Bytes, Str};
    use busbar_plugin_sdk::Plane;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Told {
        Request,
        Upstream,
        Channel,
        Probe,
        /// Whose piece it is, and its flags.
        Piece(u32, u32),
        End,
    }

    type Script = Box<dyn Fn(Told, &[u8], &mut Out<'_>) -> Result<(), Fail>>;

    thread_local! {
        pub static SCRIPT: RefCell<Option<Script>> = const { RefCell::new(None) };
        pub static CALLS: RefCell<Vec<Told>> = const { RefCell::new(Vec::new()) };
    }

    pub struct ToldPlane;

    fn told(call: Told, bytes: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
        CALLS.with_borrow_mut(|calls| calls.push(call));
        SCRIPT.with_borrow(|script| match script {
            Some(script) => script(call, bytes, out),
            None => Ok(()),
        })
    }

    /// Answers the caller with `status` and nothing else.
    pub fn answer(status: u32, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(pt::RESPOND, &p::Respond { status, flags: 0 })?;
        Ok(out.put(pt::END, b"")?)
    }

    /// Greets the channel the call is attached to and sends it one message.
    pub fn greet(out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod_tail(pt::CH_READY, &U32Rec { value: 0, _r: 0 }, b"")?;
        let call = p::ExMsg {
            exchange: 0,
            flags: p::MSG_TEXT | p::MSG_FIN,
            stream: 0,
        };
        Ok(out.put_pod_tail(pt::EX_MSG, &call, b"call")?)
    }

    /// What a script leaves to the rest: a walk of the pool, `GET /x` or a channel for a member, its answer relayed as it
    /// comes, and a refusal rendered with the status core states.
    pub fn usual(call: Told, bytes: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
        match call {
            Told::Request => {
                out.put_pod(pt::FORWARD, &p::Forward { flags: 0, _r: 0 })?;
                out.put_fact_text(p::W_MEMBER, "pool")?;
            }
            Told::Upstream | Told::Probe => {
                out.put_text(g::H_METHOD, "GET")?;
                out.put_text(g::H_PATH, "/x")?;
            }
            Told::Channel => {
                let mut key = Reply::new();
                key.put_text(g::TEXT, "k")?;
                let chan = p::ChanRec {
                    exchange: 0,
                    carrier: p::CARRIER_STDIO,
                    flags: 0,
                    framing: p::CH_FRAME_NDJSON,
                };
                out.put_pod_tail(pt::CHANNEL, &chan, key.as_bytes())?;
            }
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_ERROR == 0 => {
                if flags & p::P_HEAD != 0 {
                    let ok = p::Respond {
                        status: 200,
                        flags: 0,
                    };
                    out.put_pod(pt::RESPOND, &ok)?;
                }
                if flags & p::P_BODY != 0 {
                    let body = p::split_head_body(flags, bytes);
                    out.put(pt::BODY, body.map_or(bytes, |(_, body)| body))?;
                }
                if flags & p::P_END != 0 {
                    out.put(pt::END, b"")?;
                }
            }
            Told::Piece(p::FROM_CORE, p::P_EXHAUSTED) => {
                let refusal = Records::new(bytes)
                    .flatten()
                    .find(|rec| rec.tag == pt::REFUSAL)
                    .and_then(|rec| rec.pod_tail::<p::RefusalRec>().ok());
                answer(refusal.map_or(500, |(rec, _)| rec.status), out)?;
            }
            _ => {}
        }
        Ok(())
    }

    impl Open for ToldPlane {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(ToldPlane)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(p::REQUIRED | p::M_PROBE | p::M_CHANNEL | p::M_DEMUX)
                .facts(p::FB_PROBES | p::FB_VERIFY_MANIFEST)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "inline")
                .item(pt::D_ENDING, &[]);
        }
    }

    impl Plane for ToldPlane {
        type Session = u32;

        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<u32, Fail> {
            told(Told::Request, body.get(), out).map(|()| 0)
        }

        fn upstream(
            &self,
            _h: &Host,
            _s: &mut u32,
            target: &Target<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            told(Told::Upstream, target.member.get().as_bytes(), out)
        }

        fn channel(
            &self,
            _h: &Host,
            _s: &mut u32,
            target: &Target<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            told(Told::Channel, target.member.get().as_bytes(), out)
        }

        fn demux(
            &self,
            _h: &Host,
            _key: Str<'_>,
            _message: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn probe(&self, _h: &Host, target: &Target<'_>, out: &mut Out<'_>) -> Result<u32, Fail> {
            told(Told::Probe, target.member.get().as_bytes(), out).map(|()| 0)
        }

        fn piece(
            &self,
            _h: &Host,
            _s: &mut u32,
            from: u32,
            _exchange: u32,
            flags: u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            told(Told::Piece(from, flags), bytes.get(), out)
        }

        fn end(&self, _h: &Host, _s: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            told(Told::End, b"", out)
        }
    }

    busbar_plugin_sdk::plugin!(Plane, ToldPlane, name: "engine-told-plane");
}

/// The scripted plane over [`super::tests::inline_pool`] as `shape` leaves it, its upstream speaking lines.
fn told(
    port: u16,
    shape: impl FnOnce(&mut crate::snapshot::Snapshot),
    script: impl Fn(Told, &[u8], &mut Out<'_>) -> Result<(), Fail> + 'static,
) -> Serving {
    told_plane::SCRIPT.set(Some(Box::new(script)));
    told_plane::CALLS.set(Vec::new());
    let mut snapshot = super::tests::inline_pool(port).snapshot;
    shape(&mut snapshot);
    let linked = busbar_host::Linked {
        alias: "engine-line-transport",
        plugin: &line_transport::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("admit transport");
    let transport = busbar_host::kinds::Transport::open(&image, "line-tr").expect("transport");
    let linked = busbar_host::Linked {
        alias: "engine-told-plane",
        plugin: &told_plane::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("admit plane");
    let accept = busbar_host::egress::Accept::default();
    let plane = Plane::open(&image, "told-pl", b"{}", None, accept).expect("plane");
    Serving::new(snapshot, plane, Arc::new(transport))
}

/// How often the plane was fed core's piece `flags`.
fn times_told(flags: u32) -> usize {
    let fed = Told::Piece(p::FROM_CORE, flags);
    told_plane::CALLS.with_borrow(|calls| calls.iter().filter(|call| **call == fed).count())
}

/// A caller whose flushes the test answers, given what it was sent so far. Switched to a session it says `ping`.
struct Flushing<F>(Heard, F);

impl<F: FnMut(&Heard) -> Result<(), String>> Respond for Flushing<F> {
    fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let parts = parts.iter().map(|part| part.to_vec()).collect();
        self.0.emits.push((pieces, parts));
        Ok(())
    }
    async fn flush(&mut self) -> Result<(), String> {
        (self.1)(&self.0)
    }
    fn cut(&mut self) {
        self.0.cut = true;
    }
    fn upgrade(&mut self) -> bool {
        self.0.head().is_some_and(|(status, _)| status == 101)
    }
    async fn message(&mut self) -> Msg {
        Msg::Message {
            flags: t::MSG_TEXT | t::MSG_FIN,
            bytes: b"ping".as_slice().into(),
        }
    }
}

/// A caller of a session that says each piece given and then closes. As with a real caller, what it says is never there
/// on the first look.
struct Saying(Heard, std::collections::VecDeque<(u32, &'static [u8])>);

impl Respond for Saying {
    fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let parts = parts.iter().map(|part| part.to_vec()).collect();
        self.0.emits.push((pieces, parts));
        Ok(())
    }
    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn cut(&mut self) {
        self.0.cut = true;
    }
    fn upgrade(&mut self) -> bool {
        self.0.head().is_some_and(|(status, _)| status == 101)
    }
    async fn message(&mut self) -> Msg {
        tokio::task::yield_now().await;
        match self.1.pop_front() {
            Some((flags, bytes)) => Msg::Message {
                flags,
                bytes: bytes.into(),
            },
            None => Msg::Closed,
        }
    }
}

/// Runs one walked request through `serving` and returns what its caller was sent.
fn told_answer(
    serving: &Serving,
    meter: Meter<'_>,
    on_flush: impl FnMut(&Heard) -> Result<(), String>,
) -> Heard {
    let mut out = Flushing(Heard::default(), on_flush);
    told_to(serving, meter, false, &mut out);
    out.0
}

/// Runs one walked request through `serving` for the caller `out`; a `flat` one takes the flat path where it can.
fn told_to<R: Respond>(serving: &Serving, meter: Meter<'_>, flat: bool, out: &mut R) {
    let grants = Grants::stated([("allowed_inline", vec!["pool".to_owned()])]);
    let route = Route {
        id: 1,
        scope: p::SCOPE_WALK,
        route_can_flat: flat,
        ..Route::default()
    };
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "GET").expect("method");
    head.put_text(g::H_PATH, "/x").expect("path");
    let request = Request {
        head: head.as_bytes().to_vec(),
        ..Request::default()
    };
    let rt = busbar_host::rt::current_thread().expect("runtime");
    rt.block_on(async {
        let caller = (&grants, Some("alice"), &[][..]);
        let served = Box::pin(run(serving, &route, &request, 1, caller, meter, out));
        tokio::time::timeout(Duration::from_secs(10), served)
            .await
            .expect("the exchange ends");
    });
}

/// A session of the scripted plane, its request taken.
fn opened(serving: &Serving) -> (SessionHandle, HostOut) {
    let mut buf = Plane::buffer();
    let req = super::tests::bare_req(1);
    let (session, _) = serving.plane.request(&mut buf, &req, &[]).expect("request");
    (session.expect("session"), buf)
}

/// Reaches the pool's first member over a channel to a child running `argv`.
fn over_stdio(snapshot: &mut crate::snapshot::Snapshot, argv: &[&str]) {
    snapshot.members[0].command = Some(busbar_config::StdioCommand {
        argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
        cwd: None,
        env: Vec::new(),
    });
}

/// The deadline `ms` from now, as a plane states it.
fn wake_in(ms: u64, out: &mut Out<'_>) -> Result<(), Fail> {
    let mono_ns = busbar_plugin_sdk::host_side::refresh_mono_ns() + ms * 1_000_000;
    Ok(out.put_pod(p::tag::WAKE_AT, &p::WakeAt { mono_ns })?)
}

/// A member whose channel does not open took nothing: it is charged with the failure and the next member serves.
#[test]
fn a_channel_that_does_not_open_fails_over() {
    let (port, _hold) = super::tests::upstream_answering(b"head\nbody:b\nend\n", 1);
    let serving = told(
        port,
        |snapshot| over_stdio(snapshot, &["/nonexistent/busbar-no-such-program"]),
        |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_ERROR != 0 => {
                let failed = p::AttemptRec {
                    verdict: p::ATT_RETRY,
                    class: p::FC_SERVER,
                    retry_after_s: 0,
                };
                Ok(out.put_pod(p::tag::ATTEMPT, &failed)?)
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((200, None)), "{:?}", heard.emits);
    assert!(heard.ended());
    assert_eq!(serving.lane_status(0, None, None).err, 1);
}

/// A call handed to a channel was sent: when the walk runs out of time on it, it timed out, and no other member gets it.
#[test]
fn a_call_a_channel_took_is_not_replayed() {
    let (port, _hold) = super::tests::upstream_answering(b"head\nbody:b\nend\n", 1);
    let serving = told(
        port,
        |snapshot| {
            over_stdio(snapshot, &["/bin/sleep", "30"]);
            snapshot.sets[0].failover = (u64::MAX, 1);
        },
        |call, bytes, out| match call {
            Told::Piece(p::FROM_CORE, p::P_CHANNEL) => told_plane::greet(out),
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((504, None)), "{:?}", heard.emits);
    let asked = told_plane::CALLS.with_borrow(|calls| calls.contains(&Told::Upstream));
    assert!(!asked, "the other member was not asked");
    assert_eq!(serving.lane_status(0, None, None).err, 1);
}

/// A verdict the plane states on a channel's message ends the attempt there: the call it was sent is not run again.
#[test]
fn a_verdict_stated_on_a_channels_message_ends_the_attempt() {
    let child = ["/bin/sh", "-c", "echo '{}'; exec /bin/sleep 30"];
    let serving = told(
        1,
        |snapshot| over_stdio(snapshot, &child),
        |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_TEXT != 0 => {
                let failed = p::AttemptRec {
                    verdict: p::ATT_RETRY,
                    class: p::FC_SERVER,
                    retry_after_s: 0,
                };
                Ok(out.put_pod(p::tag::ATTEMPT, &failed)?)
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    let status = heard.head().map(|(status, _)| status);
    assert_eq!(status, Some(502), "{:?}", heard.emits);
    let asked = told_plane::CALLS.with_borrow(|calls| calls.contains(&Told::Upstream));
    assert!(!asked, "the other member was not asked");
    assert_eq!(serving.lane_status(0, None, None).err, 1);
}

/// A deadline the plane states with its call holds while core waits for the channel to say something.
#[test]
fn a_deadline_stated_beside_an_open_channel_is_kept() {
    let serving = told(
        1,
        |snapshot| over_stdio(snapshot, &["/bin/sleep", "30"]),
        |call, bytes, out| match call {
            Told::Piece(p::FROM_CORE, p::P_CHANNEL) => {
                told_plane::greet(out)?;
                wake_in(50, out)
            }
            Told::Piece(p::FROM_CORE, p::P_TIMER) => told_plane::answer(504, out),
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((504, None)), "{:?}", heard.emits);
    assert_eq!(times_told(p::P_TIMER), 1);
}

/// What a plane states for its live exchange as core answers its asks is that exchange's to send, as in any other answer.
#[test]
fn what_a_midstream_answer_sends_reaches_the_live_exchange() {
    let serving = told(
        1,
        |_| {},
        |call, bytes, out| match call {
            Told::Piece(p::FROM_CORE, p::P_LOOKUP) => {
                let text = p::MsgRec {
                    flags: p::MSG_TEXT | p::MSG_FIN,
                    _r: 0,
                };
                out.put_pod_tail(p::tag::UP_MSG, &text, b"fwd")?;
                Ok(out.put(p::tag::UP_END, b"")?)
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let (mut session, mut buf) = opened(&serving);
    let (state, answered) = (idle(), Cell::new(false));
    let (mut client, member) = (client(&state), &serving.snapshot.members[0]);
    let (mut relay, mut ch_ctx) = (
        Relay::new(0, None, (&serving, "m0")),
        ChanLoop::from_ups(Ups::default()),
    );
    relay.ups.sess.lookups.push((0, 1, b"k".to_vec()));
    let ctx = (&mut session, &mut buf, member);
    let settled = settle_midstream(
        &serving,
        ctx,
        &mut client,
        &mut relay,
        &answered,
        &mut ch_ctx,
    );
    busbar_host::rt::current_thread()
        .expect("runtime")
        .block_on(Box::pin(settled))
        .expect("settled");
    let sent: Vec<&[u8]> = relay.up_chunks.iter().map(|(_, b)| b.as_slice()).collect();
    assert_eq!(sent, [b"fwd"]);
    assert!(relay.up_end);
}

/// What a probe's plane says of its member once core answered its ask is the verdict, whatever the status was.
#[test]
fn a_probe_judged_after_a_lookup_is_the_probes_verdict() {
    let (port, _hold) = super::tests::upstream_answering(b"head\nbody:ok\nend\n", 1);
    let serving = told(
        port,
        |_| {},
        |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_END != 0 => {
                let first = p::LookupRec { flags: 0, limit: 1 };
                Ok(out.put_pod_tail(p::tag::LOOKUP, &first, b"k")?)
            }
            Told::Piece(p::FROM_CORE, p::P_LOOKUP) => Ok(out.put_fact(p::F_PROBE_OK, 0)?),
            Told::Piece(..) => Ok(()),
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let probing = Box::pin(probe_sight(&serving, &serving.snapshot.members[0]));
    let probed = busbar_host::rt::current_thread()
        .expect("runtime")
        .block_on(probing);
    assert_eq!(times_told(p::P_LOOKUP), 1);
    assert_eq!(probed, Ok(ProbeOutcome::Failed));
}

/// A probe that began under one approval and ends under another saw what the first one named: it judges nothing.
#[test]
fn a_probe_that_outlived_its_approval_demotes_nothing() {
    let approved = |digest: &str| {
        let approval = busbar_config::Approval {
            items: vec![("card".to_owned(), format!("sha256:{}", digest.repeat(32)))],
            ..busbar_config::Approval::default()
        };
        vec![("m0".to_owned(), approval)]
    };
    let (port, _hold) = super::tests::upstream_answering(b"head\nbody:ok\nend\n", 1);
    let was = approved("01");
    let serving = told(port, |snapshot| snapshot.parties = was, told_plane::usual);
    let (book, now) = (Arc::clone(&serving.trust), approved("02"));
    let script = move |call: Told, bytes: &[u8], out: &mut Out<'_>| -> Result<(), Fail> {
        match call {
            Told::Piece(..) => {
                book.readmit_kept(&now, &[], &book.epochs());
                Ok(())
            }
            Told::End => {
                let mut seen = Reply::new();
                seen.put_text(p::tag::TR_PARTY, "m0")?;
                seen.put_pair(p::tag::TR_ITEM, "card", &[1; 32])?;
                let sight = p::SightRec { flags: 0, _r: 0 };
                Ok(out.put_pod_tail(p::tag::SIGHT, &sight, seen.as_bytes())?)
            }
            _ => told_plane::usual(call, bytes, out),
        }
    };
    told_plane::SCRIPT.set(Some(Box::new(script)));
    let probing = Box::pin(probe_sight(&serving, &serving.snapshot.members[0]));
    let probed = busbar_host::rt::current_thread()
        .expect("runtime")
        .block_on(probing);
    assert!(probed.is_ok(), "{probed:?}");
    let ended = told_plane::CALLS.with_borrow(|calls| calls.contains(&Told::End));
    assert!(ended, "the plane said what it saw");
    let held = serving.trust.subjects();
    assert!(held[0].demoted.is_empty(), "{:?}", held[0].demoted);
    assert!(!serving.trust.is_stale("m0"), "and nothing failed");
}

/// A call that finds its counterparty's sighting under way waits for it no longer than its walk has left.
#[test]
fn a_call_waits_for_a_sighting_no_longer_than_it_has() {
    let serving = told(
        1,
        |snapshot| {
            let party = ("m0".to_owned(), busbar_config::Approval::default());
            snapshot.parties.push(party);
        },
        told_plane::usual,
    );
    let sighting = serving.trust.begin_verify_flight("m0");
    assert!(matches!(sighting, crate::trust::VerifyFlight::Leader(_)));
    let (ledger, member) = (Ledger::default(), &serving.snapshot.members[0]);
    let left = Some(Duration::from_millis(50));
    let refused = busbar_host::rt::current_thread()
        .expect("runtime")
        .block_on(async {
            let judged = Box::pin(verify_step(&serving, &ledger, member, left, None));
            tokio::time::timeout(Duration::from_secs(2), judged).await
        });
    assert_eq!(refused, Ok(true), "the walk's time is up");
}

/// The plane is told once when a write between two exchanges finds its caller gone, so it can still state what ran.
#[test]
fn a_caller_gone_between_two_exchanges_is_told_to_the_plane() {
    let serving = told(1, |_| {}, told_plane::usual);
    let (mut session, mut buf) = opened(&serving);
    let gone = |_: &Heard| Err::<(), _>("gone".to_owned());
    let mut out = Flushing(Heard::default(), gone);
    let cell = RefCell::new(crate::pipeline::Wrapped::new(&mut out, None));
    let (state, answered) = (idle(), Cell::new(false));
    let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell, &state));
    let (mut ups, mut ch_ctx) = (Ups::default(), ChanLoop::from_ups(Ups::default()));
    let ctx = (&mut session, &mut buf, &serving.snapshot.members[0]);
    let flushed = Cell::new(None);
    busbar_host::rt::current_thread()
        .expect("runtime")
        .block_on(async {
            let flushing =
                flush_relay_ups(&serving, ctx, &mut client, &mut ups, &mut ch_ctx, &answered);
            let flushing = Box::pin(flushing);
            let inner = pin!(async { flushed.set(Some(flushing.await)) });
            crate::pipeline::drive_loop(&cell, &state, inner).await;
        });
    assert_eq!(flushed.into_inner(), Some(Err("gone".to_owned())));
    assert_eq!(times_told(p::P_CLIENT_GONE), 1);
}

/// A key revoked while the plane waits for its own deadline cuts the answer: no error is rendered in its place.
#[test]
fn a_key_revoked_while_the_plane_waits_gets_no_answer() {
    let (port, _hold) = super::tests::upstream_answering(b"head\nbody:hi\nend\n", 1);
    let (keys, id, held) = keyed();
    let (table, key) = (Arc::clone(&keys), id.clone());
    let serving = told(
        port,
        |_| {},
        move |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_END != 0 => {
                let (table, key) = (Arc::clone(&table), key.clone());
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(50));
                    table.revoke(&key).expect("revokes").expect("known key");
                });
                wake_in(5_000, out)
            }
            Told::Piece(p::FROM_UPSTREAM, _) => Ok(()),
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let meter = Meter {
        key: Some(&id),
        keys: Some(&keys),
        held: Some((&held, &[])),
        ..meter(&ledger)
    };
    let heard = told_answer(&serving, meter, |_| Ok(()));
    assert_eq!(heard.head(), None, "{:?}", heard.emits);
    assert!(heard.cut && !heard.ended());
}

/// A session a relayed answer detaches hears a signal sent the moment its caller has the answer.
#[test]
fn a_session_detached_by_a_relayed_answer_misses_no_signal() {
    let (port, _hold) = super::tests::upstream_answering(b"head\nbody:hi\nend\n", 1);
    let mut serving = told(
        port,
        |_| {},
        |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_END != 0 => {
                told_plane::usual(call, bytes, out)?;
                let stay = p::DetachRec {
                    ttl_s: 2,
                    flags: 0,
                    _r: 0,
                };
                Ok(out.put_pod_tail(p::tag::DETACH, &stay, b"k")?)
            }
            Told::Piece(p::FROM_CORE, p::P_SIGNAL) => Ok(out.put(p::tag::FINISH, b"")?),
            _ => told_plane::usual(call, bytes, out),
        },
    );
    serving.has_send_hooks = true;
    let (signals, mut signalled) = (Arc::clone(&serving.signals), false);
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |heard| {
        if heard.ended() && !std::mem::replace(&mut signalled, true) {
            signals.signal(0, b"k", None);
        }
        Ok(())
    });
    assert!(heard.ended(), "{:?}", heard.emits);
    assert_eq!(times_told(p::P_SIGNAL), 1);
}

/// A session an answer to core's own piece detaches hears a signal sent as soon as that answer is taken.
#[test]
fn a_session_detached_by_an_answered_lookup_misses_no_signal() {
    let serving = told(1, |_| {}, told_plane::usual);
    let signals = Arc::clone(&serving.signals);
    let ask = p::LookupRec { flags: 0, limit: 1 };
    told_plane::SCRIPT.set(Some(Box::new(move |call, _, out| match call {
        Told::Request => Ok(out.put_pod_tail(p::tag::LOOKUP, &ask, b"k")?),
        Told::Piece(p::FROM_CORE, p::P_LOOKUP) if times_told(p::P_LOOKUP) == 1 => {
            let stay = p::DetachRec {
                ttl_s: 2,
                flags: 0,
                _r: 0,
            };
            out.put_pod_tail(p::tag::DETACH, &stay, b"k")?;
            Ok(out.put_pod_tail(p::tag::LOOKUP, &ask, b"k")?)
        }
        Told::Piece(p::FROM_CORE, p::P_LOOKUP) => {
            signals.signal(0, b"k", None);
            told_plane::answer(200, out)
        }
        Told::Piece(p::FROM_CORE, p::P_SIGNAL) => Ok(out.put(p::tag::FINISH, b"")?),
        _ => Ok(()),
    })));
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert!(heard.ended(), "{:?}", heard.emits);
    assert_eq!(times_told(p::P_SIGNAL), 1);
}

/// A hook that refuses whatever says something.
mod veto_hook {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::hook::{self, Verdict};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Records, Writer as _};
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::Hook;

    pub struct VetoHook;

    impl Open for VetoHook {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(VetoHook)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            let mut points = [0u8; 8];
            let mask = (1u32 << hook::POINT_ROUTE) | (1u32 << hook::POINT_NOTIFY);
            points[..4].copy_from_slice(&mask.to_le_bytes());
            d.schema(r#"{"type":"object"}"#);
            d.methods(hook::M_ON);
            d.item(hook::tag::D_POINTS, &points);
        }
    }

    impl Hook for VetoHook {
        fn on(
            &self,
            _h: &Host,
            _point: u32,
            view: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let said = Records::new(view.get())
                .flatten()
                .any(|rec| rec.tag == hook::tag::CONTENT && !rec.body.is_empty());
            let (verb, reject_status) = if said {
                (hook::VERB_REJECT, 451)
            } else {
                (hook::VERB_ABSTAIN, 0)
            };
            let verdict = Verdict {
                verb,
                reject_status,
            };
            Ok(out.put_pod(hook::tag::VERDICT, &verdict)?)
        }
    }

    busbar_plugin_sdk::plugin!(Hook, VetoHook, name: "engine-veto-hook");
}

/// A session an output gate ends tells its plane so: the reason is the policy, not a revoked key.
#[test]
fn a_session_a_gate_ends_is_told_it_was_policy() {
    let (port, _hold) = super::tests::upstream_answering(b"head\n", 1);
    let reason = std::rc::Rc::new(Cell::new(0));
    let told_reason = std::rc::Rc::clone(&reason);
    let serving = told(
        port,
        |_| {},
        move |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_HEAD != 0 => {
                let switched = p::Respond {
                    status: 101,
                    flags: 0,
                };
                Ok(out.put_pod(p::tag::RESPOND, &switched)?)
            }
            Told::Piece(p::FROM_CLIENT, _) => {
                let text = p::MsgRec {
                    flags: p::MSG_TEXT | p::MSG_FIN,
                    _r: 0,
                };
                Ok(out.put_pod_tail(p::tag::MSG, &text, b"pong")?)
            }
            Told::Piece(p::FROM_CORE, p::P_ENDING) => {
                told_reason.set(u32::from_le_bytes(bytes[..4].try_into().expect("reason")));
                Ok(())
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let serving = vetoed_at(serving, "output");
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((101, None)), "{:?}", heard.emits);
    assert!(heard.cut);
    assert_eq!(reason.get(), p::END_POLICY_BLOCKED);
}

/// A caller that has left.
struct Left;

impl Respond for Left {
    fn emit(&mut self, _: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
        Ok(())
    }
    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn cut(&mut self) {}
    fn is_gone(&self) -> bool {
        true
    }
}

/// A session woken more often than its caller is looked for still notices that the caller left.
#[test]
fn a_caller_gone_is_noticed_between_frequent_wakes() {
    let mut out = Left;
    let cell = RefCell::new(crate::pipeline::Wrapped::new(&mut out, None));
    let state = idle();
    let left = crate::pipeline::DynOut::new(&cell, &state);
    let noticed = busbar_host::rt::current_thread()
        .expect("runtime")
        .block_on(async {
            let mut at = tokio::time::Instant::now() + Duration::from_millis(60);
            for _ in 0..40 {
                tokio::select! {
                    () = wait_gone(&left, &mut at) => return true,
                    () = tokio::time::sleep(Duration::from_millis(5)) => {}
                }
            }
            false
        });
    assert!(noticed);
}

/// The end a plane states for a body it left open is kept with that body's first chunks.
#[test]
fn a_body_left_open_keeps_the_end_stated_with_it() {
    let mut ups = Ups {
        out: vec![UpEx::default()],
        open: true,
        ..Ups::default()
    };
    for item in [PlaneOut::UpOpen, PlaneOut::UpBody(b"x"), PlaneOut::UpEnd] {
        assert!(ups.take_with_body(&item, b""));
    }
    let ex = ups.out.pop().expect("exchange 0");
    assert_eq!((ex.open_body, ex.ended, ex.chunks.len()), (true, true, 1));
}

/// A destination that is not the one configured is counted by its pool, its member and what refused it.
#[test]
fn a_destination_not_trusted_is_counted_by_what_refused_it() {
    let refusals = [
        "the peer's key is not one this destination is pinned to",
        "peer certificate carries no readable key",
        "invalid peer certificate: certificate not valid for name \"far.example\"",
        "invalid peer certificate: UnknownIssuer",
        "invalid peer certificate: Expired",
    ];
    for why in refusals {
        note_untrusted(Some("fleet"), "counted-untrusted", why);
    }
    let families = crate::metrics::registry().default_families();
    let family = families
        .iter()
        .find(|f| f.name == "busbar_upstream_untrusted_total")
        .expect("the refusals are counted");
    let of = |s: &crate::metrics::Sample, label: &str| {
        let held = s.labels.iter().find(|(k, _)| k == label);
        held.map(|(_, v)| v.clone()).unwrap_or_default()
    };
    let mut counted: Vec<(String, String, f64)> = family
        .samples
        .iter()
        .filter(|s| of(s, "lane") == "counted-untrusted")
        .map(|s| (of(s, "trigger"), of(s, "pool"), s.value))
        .collect();
    counted.sort_by(|a, b| a.0.cmp(&b.0));
    let row = |trigger: &str, times: f64| (trigger.to_owned(), "fleet".to_owned(), times);
    let expected = [
        row("name_mismatch", 1.0),
        row("other", 1.0),
        row("pin_mismatch", 2.0),
        row("unknown_issuer", 1.0),
    ];
    assert_eq!(counted, expected);
}

/// An upgraded session's budget is judged when its own usage moved or the next look is due, not on every pass between.
#[test]
fn a_sessions_budget_is_judged_when_its_usage_moves_or_a_look_is_due() {
    use busbar_config::{Group, Limit, Metric, Per, RateCard};
    let card = RateCard {
        lanes: vec![("m1".into(), vec![("input".into(), 1_000)])],
        session_fee_minor: 100,
        ..RateCard::default()
    };
    let group = Group {
        name: "g".into(),
        parent: None,
        limits: vec![Limit::new(Metric::Budget, 100, Some(Per::Day))],
    };
    let ledger = Ledger::new(vec![("llm".into(), card)], vec![group]);
    let state = idle();
    let mut client = client(&state);
    client.unit = Unit {
        instance: "llm".into(),
        group: Some("g".into()),
        money: true,
        ..Unit::default()
    };
    let far = Instant::now() + Duration::from_secs(3_600);
    let (mut priced, mut due) = (0, Instant::now());
    let first = budget_hit(None, &ledger, &client, (&mut priced, &mut due));
    assert!(!first, "nothing is spent yet");

    client.unit.session_fees = 1;
    due = far;
    let between = budget_hit(None, &ledger, &client, (&mut priced, &mut due));
    assert!(!between, "no usage moved and no look is due");
    assert_eq!(due, far, "nothing was judged");

    client.usage_moves += 1;
    let moved = budget_hit(None, &ledger, &client, (&mut priced, &mut due));
    assert!(moved, "the usage moved");
    assert!(due < far, "the next look is set");

    due = Instant::now();
    let looked = budget_hit(None, &ledger, &client, (&mut priced, &mut due));
    assert!(looked, "the look was due");
}

/// The plane's wish to go on for `ttl_s` after its answer, woken by a signal under `key`.
fn stay(ttl_s: u64, key: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
    let rec = p::DetachRec {
        ttl_s,
        flags: 0,
        _r: 0,
    };
    Ok(out.put_pod_tail(p::tag::DETACH, &rec, key)?)
}

/// Opens exchange 1, `GET /next`, whose credential is `outbound`.
fn opens_another(outbound: u32, out: &mut Out<'_>) -> Result<(), Fail> {
    let next = p::UpNew {
        exchange: 1,
        carrier: p::CARRIER_DEFAULT,
        outbound,
        _r: 0,
    };
    out.put_pod(p::tag::UP_NEW, &next)?;
    out.put_text(g::H_METHOD, "GET")?;
    out.put_text(g::H_PATH, "/next")?;
    Ok(out.put(p::tag::UP_END, b"")?)
}

/// How many pieces of `from` with one of `flags` the plane was fed.
fn times_fed(from: u32, flags: u32) -> usize {
    let fed = |call: &&Told| matches!(call, Told::Piece(of, f) if *of == from && f & flags != 0);
    told_plane::CALLS.with_borrow(|calls| calls.iter().filter(fed).count())
}

/// What the plane of a session states: the switch, nothing on what its caller says, and its end when the caller closes.
fn in_session(call: Told, bytes: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
    match call {
        Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_HEAD != 0 => {
            let switched = p::Respond {
                status: 101,
                flags: 0,
            };
            Ok(out.put_pod(p::tag::RESPOND, &switched)?)
        }
        Told::Piece(p::FROM_CLIENT, flags) if flags & p::P_END != 0 => {
            Ok(out.put(p::tag::END, b"")?)
        }
        _ => told_plane::usual(call, bytes, out),
    }
}

/// An upstream that answers its connections with `answers` in turn, and holds them open until the sender drops.
fn upstream_in_turn(answers: [&'static [u8]; 2]) -> (u16, std::sync::mpsc::Sender<()>) {
    use std::io::{BufRead, BufReader, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (hold, held) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut open = Vec::new();
        for answer in answers {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let _ = BufReader::new(&sock).read_line(&mut String::new());
            let _ = sock.write_all(answer);
            open.push(sock);
        }
        let _ = held.recv();
    });
    (port, hold)
}

/// An upstream that answers its one connection with `first`, and with `then` once it is told to.
fn upstream_told([first, then]: [&'static [u8]; 2]) -> (u16, std::sync::mpsc::Sender<()>) {
    use std::io::{BufRead, BufReader, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let _ = BufReader::new(&sock).read_line(&mut String::new());
        let _ = sock.write_all(first);
        let _ = told.recv();
        let _ = sock.write_all(then);
        while told.recv().is_ok() {}
    });
    (port, tell)
}

/// A counterparty approved with `items`, the digest of each one byte repeated.
fn approved(items: &[(&str, u8)]) -> busbar_config::Approval {
    let digest = |byte: u8| "sha256:".to_owned() + &format!("{byte:02x}").repeat(32);
    let item = |&(name, byte): &(&str, u8)| (name.to_owned(), digest(byte));
    busbar_config::Approval {
        items: items.iter().map(item).collect(),
        ..busbar_config::Approval::default()
    }
}

/// Whether [`verify_step`] refuses the pool's first member to `caller`.
fn refuses(serving: &Serving, caller: Option<&str>) -> bool {
    let (ledger, member) = (Ledger::default(), &serving.snapshot.members[0]);
    let judged = Box::pin(verify_step(serving, &ledger, member, None, caller));
    busbar_host::carriers::complete(judged).expect("runtime")
}

/// What a probe of the pool's first member comes to.
fn probed(serving: &Serving) -> Result<ProbeOutcome, String> {
    let probing = Box::pin(probe_sight(serving, &serving.snapshot.members[0]));
    busbar_host::rt::current_thread()
        .expect("runtime")
        .block_on(probing)
}

/// `serving` behind the gate that refuses whatever says something, at `stage`.
fn vetoed_at(serving: Serving, stage: &str) -> Serving {
    let linked = busbar_host::Linked {
        alias: "engine-veto-hook",
        plugin: &veto_hook::PLUGIN,
    };
    let image = busbar_host::admit(linked, 1).expect("admit hook");
    let chain = "config_version: 1\nauth:\n  chain: [anonymous]\n";
    let veto = format!("module: engine-veto-hook, kind: gate, stages: [{stage}]");
    let hooks = format!("hooks:\n  veto: {{ {veto}, prompt: ro, global: true }}\n");
    let settled = busbar_config::load::read(&format!("{chain}{hooks}")).expect("config");
    let outbound = Arc::new(settled.outbound.clone());
    let transport = Arc::clone(&serving.transport);
    let opening = busbar_host::needs::Opening::new(transport, outbound, None);
    let hooks = crate::hooks::HookRuntime::open(&[image], &settled, &opening, None);
    serving.with_hooks(Arc::new(hooks.expect("hooks open")))
}

/// A plane whose refusal is the body core lends it to render one from.
mod echoing_plane {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Records, Writer};
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::Plane;

    pub struct EchoingPlane;

    impl Open for EchoingPlane {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(EchoingPlane)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(p::REQUIRED | p::M_RENDER)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "echoing");
        }
    }

    impl Plane for EchoingPlane {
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
            _flags: u32,
            _bytes: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn end(&self, _h: &Host, _s: (), _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn render(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            _what: u32,
            arg: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let mut lent = Records::new(arg.get()).flatten();
            let body = lent.find(|rec| rec.tag == pt::BODY);
            let refusal = p::Respond {
                status: 403,
                flags: 0,
            };
            out.put_pod(pt::RESPOND, &refusal)?;
            out.put(pt::BODY, body.map_or(&[][..], |rec| rec.body))?;
            Ok(out.put(pt::END, b"")?)
        }
    }

    busbar_plugin_sdk::plugin!(Plane, EchoingPlane, name: "engine-echoing-plane");
}

/// A gate's refusal is rendered with the request's body beside it, so a plane can answer the call it refuses by its id.
#[test]
fn a_gates_refusal_is_rendered_with_the_requests_body() {
    let linked = busbar_host::Linked {
        alias: "engine-echoing-plane",
        plugin: &echoing_plane::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("admit plane");
    let accept = busbar_host::egress::Accept::default();
    let plane = Plane::open(&image, "echoing-pl", b"{}", None, accept).expect("plane");
    let req = super::tests::bare_req(1);
    let refused = crate::hooks::HookReject {
        status: 403,
        message: "refused".to_owned(),
        hook: None,
        headers: Vec::new(),
    };
    let mut out = Flushing(Heard::default(), |_: &Heard| Ok::<(), String>(()));
    {
        let cell = RefCell::new(crate::pipeline::Wrapped::new(&mut out, None));
        let state = idle();
        let mut client = ToClient::new(crate::pipeline::DynOut::new(&cell, &state));
        let render = Some((&*plane, &req, &b"{\"id\":7}"[..]));
        reject_hook(render, &mut client, &refused);
        client.emit_pending_end().expect("the refusal ends");
    }
    let parts = out.0.emits.iter().flat_map(|(_, parts)| parts);
    let sent = parts.flatten().copied().collect::<Vec<u8>>();
    let sent = String::from_utf8_lossy(&sent);
    assert!(sent.contains("\"id\":7"), "{sent}");
}

/// A session the answer to one channel detaches hears a signal sent while the next one is attached.
#[test]
fn a_session_detached_between_two_channels_misses_no_signal() {
    let serving = told(1, |_| {}, told_plane::usual);
    let signals = Arc::clone(&serving.signals);
    told_plane::SCRIPT.set(Some(Box::new(move |call, bytes, out| match call {
        Told::Request => {
            told_plane::usual(Told::Channel, bytes, out)?;
            told_plane::usual(Told::Channel, bytes, out)
        }
        // Neither names a member, so neither opens.
        Told::Piece(p::FROM_CORE, p::P_ERROR) if times_told(p::P_ERROR) == 1 => stay(1, b"k", out),
        Told::Piece(p::FROM_CORE, p::P_ERROR) => {
            signals.signal(0, b"k", None);
            told_plane::answer(200, out)
        }
        Told::Piece(p::FROM_CORE, p::P_SIGNAL) => Ok(out.put(p::tag::FINISH, b"")?),
        _ => Ok(()),
    })));
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert!(heard.ended(), "{:?}", heard.emits);
    assert_eq!(times_told(p::P_SIGNAL), 1);
}

/// A walk whose time runs out on a member's sighting says when to retry, as one that runs out anywhere else does.
#[test]
fn a_walk_out_of_time_on_a_sighting_says_when_to_retry() {
    let serving = told(
        1,
        |snapshot| {
            let party = ("m0".to_owned(), busbar_config::Approval::default());
            snapshot.parties.push(party);
            snapshot.sets[0].failover = (u64::MAX, 1);
        },
        told_plane::usual,
    );
    let sighting = serving.trust.begin_verify_flight("m0");
    assert!(matches!(sighting, crate::trust::VerifyFlight::Leader(_)));
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    let (status, retry_after) = heard.head().expect("an answer");
    assert_eq!((status, retry_after.is_some()), (503, true));
}

/// An untrusted member turns no outage into a refusal for good: while another is down, the caller is told to come back.
#[test]
fn an_untrusted_member_beside_one_that_is_down_leaves_a_503() {
    let refused = |of: Vec<usize>, held_down: bool| {
        let serving = told(
            1,
            |snapshot| {
                let party = ("m1".to_owned(), busbar_config::Approval::default());
                snapshot.parties.push(party);
                snapshot.sets[0].weights = vec![1; of.len()];
                snapshot.sets[0].members = of;
            },
            told_plane::usual,
        );
        if held_down {
            serving.set_probe(0, false);
        }
        let ledger = Ledger::default();
        let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
        let (status, retry_after) = heard.head().expect("an answer");
        (status, retry_after.is_some())
    };
    assert_eq!(refused(vec![0, 1], false), (503, true), "it is down");
    assert_eq!(refused(vec![0, 1], true), (503, true), "its probe failed");
    assert_eq!(refused(vec![1], false), (403, false), "there is no other");
}

/// A connected caller's grant is not read for a member that stands: the trust step has no use for it.
#[test]
fn a_member_that_stands_costs_no_read_of_its_callers_grant() {
    let (store, reads) = crate::single_ask_tests::reads_counted("trust-step-grant");
    let records = crate::store::PluginRecords::new(store, Some(&[7; 32]));
    let connections = crate::connections::Connections::new(
        Arc::new(records),
        &[9; 32],
        "https://busbar.example",
        Vec::new(),
        std::collections::BTreeSet::new(),
    )
    .expect("connections");
    let Serving {
        mut snapshot,
        plane,
        transport,
        ..
    } = super::tests::inline_pool(1);
    snapshot.members[0].connection = Some("{}".to_owned());
    let party = ("m0".to_owned(), approved(&[("a", 7)]));
    snapshot.parties.push(party);
    let mut serving = Serving::new(snapshot, plane, transport);
    serving.set_connections(Some(Arc::new(connections)));
    reads();
    assert!(!refuses(&serving, Some("alice")));
    assert_eq!(reads(), 0);
}

/// A call whose sighting two leaders in turn gave up takes the lead itself: the member is not dialled unverified.
#[test]
fn a_call_whose_leaders_gave_up_sights_the_member_itself() {
    let serving = told(
        1,
        |snapshot| {
            let party = ("m0".to_owned(), approved(&[("a", 7)]));
            snapshot.parties.push(party);
        },
        |call, bytes, out| match call {
            Told::Probe => Err(Fail::failed(busbar_plugin_sdk::fail::failed::F_UNAVAILABLE)),
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let (ledger, member) = (Ledger::default(), &serving.snapshot.members[0]);
    let refused = busbar_host::rt::current_thread()
        .expect("runtime")
        .block_on(async {
            let mut judged = Box::pin(verify_step(&serving, &ledger, member, None, None));
            for _ in 0..2 {
                let leads = serving.trust.begin_verify_flight("m0");
                assert!(matches!(leads, crate::trust::VerifyFlight::Leader(_)));
                let waited = tokio::time::timeout(Duration::ZERO, &mut judged).await;
                assert!(waited.is_err(), "it waits for the one that leads");
                drop(leads);
            }
            judged.await
        });
    assert!(refused, "its own sighting failed");
    let probed = told_plane::CALLS.with_borrow(|calls| calls.contains(&Told::Probe));
    assert!(probed);
}

/// A sighting that finds an item changed is counted as one that drifted, though what is left approved still serves.
#[test]
fn a_sighting_that_finds_a_change_is_not_counted_as_verified() {
    const TERM: &str = "told-drift";
    let (port, _hold) = super::tests::upstream_answering(b"head\nbody:ok\nend\n", 1);
    let serving = told(
        port,
        |snapshot| {
            snapshot.term = TERM.to_owned();
            let party = ("m0".to_owned(), approved(&[("a", 9), ("b", 7)]));
            snapshot.parties.push(party);
        },
        |call, bytes, out| match call {
            Told::Piece(..) => Ok(()),
            Told::End => {
                let mut seen = Reply::new();
                seen.put_text(p::tag::TR_PARTY, "m0")?;
                seen.put_pair(p::tag::TR_ITEM, "a", &[9; 32])?;
                seen.put_pair(p::tag::TR_ITEM, "b", &[8; 32])?;
                let sight = p::SightRec { flags: 0, _r: 0 };
                Ok(out.put_pod_tail(p::tag::SIGHT, &sight, seen.as_bytes())?)
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    assert!(!refuses(&serving, None), "`a` is still what was approved");
    let families = crate::metrics::registry().default_families();
    let mut counted = Vec::new();
    for family in families {
        if family.name != "busbar_trust_verify_total" {
            continue;
        }
        for sample in family.samples {
            let mut labels = sample.labels.iter();
            if labels.any(|(label, plane)| label == "plane" && plane == TERM) {
                let outcome = sample.labels.iter().find(|(label, _)| label == "outcome");
                counted.push((outcome.map(|(_, word)| word.clone()), sample.value));
            }
        }
    }
    assert_eq!(counted, [(Some("drifted".to_owned()), 1.0)]);
}

/// An attempt that its own cap ends timed out, whether it was sent by then or not: the walk still goes on.
#[test]
fn an_attempt_its_own_cap_ends_before_it_was_sent_timed_out() {
    let ended = |by_attempt| {
        let Tried::Failed {
            status,
            unpenalized,
            indeterminate,
            ..
        } = bound_expired(false, by_attempt)
        else {
            panic!("a failed attempt");
        };
        (status, unpenalized, indeterminate)
    };
    assert_eq!(ended(true), (504, true, false));
    assert_eq!(ended(false), (503, true, false), "the walk's own time");
}

/// What a gate is shown of each candidate's price: the member, and each class that has one.
fn prices_shown(view: &[u8]) -> Vec<(String, Vec<(String, f64)>)> {
    use busbar_plugin_sdk::hook as h;

    let mut shown = Vec::new();
    for rec in Records::new(view).flatten() {
        if rec.tag != h::tag::CANDIDATE {
            continue;
        }
        let (_, tail) = rec.pod_tail::<h::CandidateRec>().expect("a candidate");
        let (mut member, mut prices) = (String::new(), Vec::new());
        for rec in Records::new(tail).flatten() {
            if rec.tag == h::tag::C_MEMBER {
                member = rec.text().expect("a name").to_owned();
            } else if rec.tag == h::tag::C_COST_TERM {
                let (term, class) = rec.pod_tail::<h::CostTermRec>().expect("a term");
                if term.flags & h::COST_UNPRICED == 0 {
                    let class = String::from_utf8_lossy(class).into_owned();
                    prices.push((class, term.price_per_unit));
                }
            }
        }
        shown.push((member, prices));
    }
    shown
}

/// A gate that ranks by price is shown what each candidate costs, in micro-units.
#[test]
fn a_gate_is_shown_what_each_member_costs() {
    let (port, _hold) = super::tests::upstream_answering(b"head\nbody:b\nend\n", 1);
    let defs = crate::hooks_policy_tests::gate("shape_cost", "pass", "phase: [request]");
    let hooks = crate::hooks_policy_tests::opened(&defs).expect("hooks open");
    let serving = told(
        port,
        |snapshot| snapshot.sets[0].hooks = vec!["shape_cost".to_owned()],
        told_plane::usual,
    );
    let serving = serving.with_hooks(Arc::new(hooks));
    let card = busbar_config::RateCard {
        lanes: vec![
            ("m0".into(), vec![("input".into(), 3_000)]),
            ("m1".into(), vec![("input".into(), 1_000)]),
        ],
        ..busbar_config::RateCard::default()
    };
    let ledger = Ledger::new(vec![("inline".into(), card)], Vec::new());
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((200, None)), "{:?}", heard.emits);
    let view = crate::hooks_policy_tests::views("shape_cost").pop();
    let mut shown = prices_shown(&view.expect("the gate was asked"));
    shown.sort_by(|a, b| a.0.cmp(&b.0));
    let costs = |member: &str, price| (member.to_owned(), vec![("input".to_owned(), price)]);
    assert_eq!(shown, [costs("m0", 3.0), costs("m1", 1.0)]);
}

/// A member whose answer was cut is charged for it, though a further exchange beside that answer was served.
#[test]
fn a_cut_first_exchange_is_charged_when_a_later_one_is_served() {
    let (port, _hold) = upstream_in_turn([b"head\nbody:a\nreset\n", b"head\nbody:b\nend\n"]);
    let serving = told(
        port,
        |_| {},
        |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_HEAD != 0 => {
                if times_fed(p::FROM_UPSTREAM, p::P_HEAD) > 1 {
                    return Ok(());
                }
                opens_another(p::OUTBOUND_NONE, out)?;
                told_plane::usual(call, bytes, out)
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((200, None)), "{:?}", heard.emits);
    let lane = serving.lane_status(0, None, None);
    assert_eq!((lane.ok, lane.err), (0, 1));
}

/// A later exchange that core has no credential for is the plane's to answer for, as one that does not dial is.
#[test]
fn a_later_exchange_without_a_credential_is_told_to_the_plane() {
    use crate::snapshot::BearerLease;

    let (port, _hold) = super::tests::upstream_answering(b"head\nbody:b\nend\n", 1);
    let serving = told(
        port,
        |snapshot| {
            // The issuer has revoked it.
            let (none, hour) = (busbar_config::Key::None, Duration::from_secs(3_600));
            let lease = Arc::new(BearerLease::new(none, None, hour, None));
            snapshot.members[0].bearer_lease = Some(lease);
        },
        |call, bytes, out| match call {
            Told::Upstream => {
                let bare = p::UpCarrier {
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_NONE,
                };
                out.put_pod(p::tag::UP_CARRIER, &bare)?;
                told_plane::usual(call, bytes, out)
            }
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_ERROR != 0 => {
                told_plane::answer(504, out)
            }
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_HEAD != 0 => {
                opens_another(p::OUTBOUND_DEFAULT, out)
            }
            Told::Piece(p::FROM_UPSTREAM, _) => Ok(()),
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((504, None)), "{:?}", heard.emits);
    assert_eq!(times_fed(p::FROM_UPSTREAM, p::P_ERROR), 1);
}

/// A send gate is shown a session's message whole, however many pieces the caller's transport cut it in.
#[test]
fn a_send_gate_is_shown_a_callers_message_whole() {
    let (port, _hold) = super::tests::upstream_answering(b"head\n", 1);
    let everywhere = "prompt: ro, phase: [send], global: true";
    let defs = crate::hooks_policy_tests::gate("frag", "pass", everywhere);
    let hooks = crate::hooks_policy_tests::opened(&defs).expect("hooks open");
    let serving = told(port, |_| {}, in_session).with_hooks(Arc::new(hooks));
    let pieces: [(u32, &[u8]); 2] = [(t::MSG_TEXT, b"blo"), (t::MSG_TEXT | t::MSG_FIN, b"cked")];
    let (ledger, mut out) = (Ledger::default(), Saying(Heard::default(), pieces.into()));
    told_to(&serving, meter(&ledger), false, &mut out);
    assert_eq!(out.0.head(), Some((101, None)), "{:?}", out.0.emits);
    let shown = crate::hooks_policy_tests::calls("frag").into_iter();
    let shown: Vec<String> = shown.map(|(.., content)| content).collect();
    assert_eq!(shown, ["", "blocked"], "the request, then what was said");
}

/// A session a send gate ends over what its caller said is told it was the policy, not a revoked key.
#[test]
fn a_session_a_send_gate_ends_is_told_it_was_policy() {
    let (port, _hold) = super::tests::upstream_answering(b"head\n", 1);
    let reason = std::rc::Rc::new(Cell::new(0));
    let told_reason = std::rc::Rc::clone(&reason);
    let serving = told(
        port,
        |_| {},
        move |call, bytes, out| match call {
            Told::Piece(p::FROM_CORE, p::P_ENDING) => {
                told_reason.set(u32::from_le_bytes(bytes[..4].try_into().expect("reason")));
                Ok(())
            }
            _ => in_session(call, bytes, out),
        },
    );
    let serving = vetoed_at(serving, "send");
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((101, None)), "{:?}", heard.emits);
    assert_eq!(reason.get(), p::END_POLICY_BLOCKED);
}

/// An authorization a plane states before it says the exchange is uncredentialed is its own to send all the same.
#[test]
fn an_authorization_stated_before_its_carrier_is_kept() {
    let bare = p::UpCarrier {
        carrier: p::CARRIER_DEFAULT,
        outbound: p::OUTBOUND_NONE,
    };
    let own = crate::snapshot::Secret("Bearer member-secret".into());
    let serving = told(
        1,
        |snapshot| snapshot.members[0].credential = Some(own),
        move |call, bytes, out| {
            told_plane::usual(call, bytes, out)?;
            if call == Told::Upstream {
                out.put_pair(g::PAIR, "authorization", b"Bearer plane")?;
                out.put_pod(p::tag::UP_CARRIER, &bare)?;
            }
            Ok(())
        },
    );
    let (mut session, mut buf) = opened(&serving);
    let (state, member) = (idle(), &serving.snapshot.members[0]);
    let mut client = client(&state);
    let to = target_of(member);
    let planned = plan_upstream(
        &serving,
        member,
        b"",
        &mut session,
        &mut buf,
        &to,
        &mut client,
    );
    let Ok(UpstreamPlan::Fast((head, _))) = planned else {
        panic!("a plain exchange");
    };
    assert!(has_field(head.as_bytes(), "authorization"));

    // An inline exchange has let go of it by then, so its plane is asked again.
    let mut up = None;
    for item in [
        PlaneOut::Header("authorization", b"Bearer plane"),
        PlaneOut::UpCarrier {
            carrier: bare.carrier,
            outbound: bare.outbound,
        },
    ] {
        assert!(take_inline_up(&mut up, (0, member), None, b"", &item));
    }
    assert!(up.expect("an exchange").aborted);
}

/// What a probe's plane says of its member as the member's channel opens is the verdict.
#[test]
fn a_probe_judged_as_its_channel_opens_is_the_probes_verdict() {
    let serving = told(
        1,
        |snapshot| over_stdio(snapshot, &["/bin/sleep", "30"]),
        |call, bytes, out| match call {
            Told::Probe => told_plane::usual(Told::Channel, bytes, out),
            Told::Piece(p::FROM_CORE, p::P_CHANNEL) => {
                // The child says nothing: without its end stated here, the probe waits its ten seconds out.
                out.put_fact(p::F_PROBE_OK, 1)?;
                Ok(out.put(p::tag::FINISH, b"")?)
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    assert_eq!(probed(&serving), Ok(ProbeOutcome::Ok));
}

/// What a probe's plane says of its member as the member's channel dies is the verdict, whatever it said before.
#[test]
fn a_probe_judged_as_its_channel_dies_is_the_probes_verdict() {
    let serving = told(
        1,
        |snapshot| over_stdio(snapshot, &["/bin/sh", "-c", "echo '{}'"]),
        |call, bytes, out| match call {
            Told::Probe => told_plane::usual(Told::Channel, bytes, out),
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_ERROR != 0 => {
                Ok(out.put_fact(p::F_PROBE_OK, 0)?)
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    assert_eq!(probed(&serving), Ok(ProbeOutcome::Failed));
}

/// A caller known by an identity has no key: a gate granted the caller is shown none, and no Store is asked for one.
#[test]
fn an_identity_caller_costs_a_gate_no_store_read() {
    let (store, reads) = crate::single_ask_tests::reads_counted("identity-has-no-key");
    let (keys, id, _) = keyed();
    keys.attach_store(store).expect("attaches");
    let defs = crate::hooks_policy_tests::gate("g", "pass", "phase: [request], user: ro");
    let hooks = crate::hooks_policy_tests::opened(&defs).expect("hooks open");
    let state = idle();
    let mut client = client(&state);
    client.keys = Some(&keys);
    let mut shown = |caller: &str| {
        client.unit.key = Some(caller.into());
        client.caller_key(&hooks, &["g"]).map(|key| key.id)
    };
    assert_eq!(shown(&id), Some(id.clone()));
    reads();
    assert_eq!(shown("4:okta:alice"), None);
    assert_eq!(reads(), 0);
}

/// A session the flat path's answer detaches goes on past it, and hears a signal sent as soon as its caller has the end.
#[test]
fn a_session_a_flat_answer_detaches_goes_on() {
    let (port, tell) = upstream_told([b"head\nbody:hi\n", b"end\n"]);
    let serving = told(
        port,
        |_| {},
        |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_END != 0 => {
                told_plane::usual(call, bytes, out)?;
                stay(1, b"k", out)
            }
            Told::Piece(p::FROM_CORE, p::P_SIGNAL) => Ok(out.put(p::tag::FINISH, b"")?),
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let (signals, mut signalled) = (Arc::clone(&serving.signals), false);
    let on_flush = |heard: &Heard| {
        let body = |(pieces, _): &(u32, Vec<Vec<u8>>)| pieces & t::E_BODY != 0;
        if heard.emits.iter().any(body) {
            let _ = tell.send(());
        }
        if heard.ended() && !std::mem::replace(&mut signalled, true) {
            signals.signal(0, b"k", None);
        }
        Ok::<(), String>(())
    };
    let (ledger, mut out) = (Ledger::default(), Flushing(Heard::default(), on_flush));
    told_to(&serving, meter(&ledger), true, &mut out);
    assert!(out.0.ended(), "{:?}", out.0.emits);
    assert_eq!(times_told(p::P_SIGNAL), 1);
}

/// A deadline stated beside a further exchange holds while core waits for that exchange's answer.
#[test]
fn a_deadline_stated_beside_a_later_exchange_is_kept() {
    let (port, _hold) = upstream_in_turn([b"head\nend\n", b""]);
    let serving = told(
        port,
        |_| {},
        |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_END != 0 => {
                opens_another(p::OUTBOUND_NONE, out)?;
                wake_in(50, out)
            }
            Told::Piece(p::FROM_UPSTREAM, _) => Ok(()),
            Told::Piece(p::FROM_CORE, p::P_TIMER) => {
                told_plane::answer(200, out)?;
                Ok(out.put(p::tag::FINISH, b"")?)
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let meter = Meter {
        head_timeout: Duration::from_secs(2),
        ..meter(&ledger)
    };
    let heard = told_answer(&serving, meter, |_| Ok(()));
    assert_eq!(times_told(p::P_TIMER), 1);
    assert_eq!(heard.head(), Some((200, None)), "{:?}", heard.emits);
}

/// A session that states a further key while it is detached is woken by a signal under that one too.
#[test]
fn a_detached_session_hears_a_key_it_states_later() {
    let serving = told(1, |_| {}, told_plane::usual);
    let signals = Arc::clone(&serving.signals);
    let later = Arc::clone(&signals);
    told_plane::SCRIPT.set(Some(Box::new(move |call, _, out| match call {
        Told::Request => {
            told_plane::answer(200, out)?;
            stay(1, b"k", out)
        }
        Told::Piece(p::FROM_CORE, p::P_SIGNAL) if times_told(p::P_SIGNAL) == 1 => {
            let later = Arc::clone(&later);
            // Said again until it is heard: the key is listened for only once this answer was read.
            std::thread::spawn(move || {
                for _ in 0..100 {
                    std::thread::sleep(Duration::from_millis(10));
                    later.signal(0, b"k2", None);
                }
            });
            stay(1, b"k2", out)
        }
        Told::Piece(p::FROM_CORE, p::P_SIGNAL) => Ok(out.put(p::tag::FINISH, b"")?),
        _ => Ok(()),
    })));
    let (ledger, mut signalled) = (Ledger::default(), false);
    let heard = told_answer(&serving, meter(&ledger), |heard| {
        if heard.ended() && !std::mem::replace(&mut signalled, true) {
            signals.signal(0, b"k", None);
        }
        Ok(())
    });
    assert!(heard.ended(), "{:?}", heard.emits);
    assert_eq!(times_told(p::P_SIGNAL), 2);
}

/// A channel that takes no more messages is lost to its plane as one that died is, and not answered for by core.
#[test]
fn a_channel_that_takes_no_more_is_told_to_the_plane() {
    let serving = told(
        1,
        |snapshot| over_stdio(snapshot, &["/bin/sleep", "30"]),
        |call, bytes, out| match call {
            Told::Piece(p::FROM_CORE, p::P_CHANNEL) => {
                told_plane::greet(out)?;
                // More than the pipe to the child and the queue before it hold.
                let more = p::ExMsg {
                    exchange: 0,
                    flags: p::MSG_TEXT | p::MSG_FIN,
                    stream: 0,
                };
                for _ in 0..200 {
                    out.put_pod_tail(p::tag::EX_MSG, &more, &[b'x'; 1024])?;
                }
                Ok(())
            }
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_ERROR != 0 => {
                told_plane::answer(504, out)
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((504, None)), "{:?}", heard.emits);
    assert_eq!(times_fed(p::FROM_UPSTREAM, p::P_ERROR), 1);
}

/// A response tap is told `ok` for an answer below 400 alone, and that a gate blocked it wherever the gate stood.
#[test]
fn a_tap_is_told_what_the_exchange_came_to() {
    let told = |end: End, status: u16, hook: Option<&str>| {
        tap_outcome(&Unit {
            end,
            status,
            hook: hook.map(Into::into),
            ..Unit::default()
        })
    };
    assert_eq!(told(End::Completed, 200, None), "ok");
    assert_eq!(told(End::Completed, 404, None), "failed");
    assert_eq!(told(End::Completed, 502, None), "failed");
    assert_eq!(told(End::Completed, 200, Some("g")), "rejected_by_gate");
    assert_eq!(
        told(End::Refused("hook_veto"), 403, None),
        "rejected_by_gate"
    );
    assert_eq!(told(End::Refused("budget"), 429, None), "budget");
    assert_eq!(told(End::CallerGone, 200, None), "caller_gone");
}

/// The prices a hook is shown are the classes the plane expects of a call, else one unit in and one out; a class without
/// a rate says so, and a member priced for neither has no price to rank by.
#[test]
fn a_members_cost_terms_are_the_classes_a_call_is_expected_to_use() {
    let classes = |rates: &[(&str, u128)]| {
        let owned = |&(class, rate): &(&str, u128)| (class.to_owned(), rate);
        rates.iter().map(owned).collect::<Vec<_>>()
    };
    let card = busbar_config::RateCard {
        lanes: vec![
            ("m0".into(), classes(&[("input", 3_000), ("cached", 500)])),
            ("m1".into(), classes(&[("images", 9_000)])),
        ],
        ..busbar_config::RateCard::default()
    };
    let ledger = Ledger::new(vec![("inline".into(), card)], Vec::new());
    let term = |class: &str, price: Option<f64>, units: f64| (class.to_owned(), price, units);
    let shown = ledger.cost_terms("inline", "m0");
    assert_eq!(
        shown,
        [term("input", Some(3.0), 1.0), term("output", None, 1.0)]
    );
    for (instance, member) in [("inline", "m1"), ("inline", "m2"), ("other", "m0")] {
        let shown = ledger.cost_terms(instance, member);
        assert!(shown.is_empty(), "{instance}/{member}: {shown:?}");
    }

    ledger.set_plane_expected(vec![
        ("inline".into(), "cached".into(), 40),
        ("inline".into(), "per_request".into(), 1),
        ("other".into(), "input".into(), 7),
    ]);
    let shown = ledger.cost_terms("inline", "m0");
    assert_eq!(shown, [term("cached", Some(0.5), 40.0)]);
}

/// An upstream that answers each request it is sent with the next of `answers`, whichever connection it comes on.
fn upstream_by_request(answers: [&'static [u8]; 2]) -> u16 {
    use std::io::{BufRead, BufReader, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let turn = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for sock in listener.incoming().map_while(Result::ok) {
            let turn = Arc::clone(&turn);
            std::thread::spawn(move || {
                for _ in BufReader::new(&sock).lines().map_while(Result::ok) {
                    let Some(answer) = answers.get(turn.fetch_add(1, Ordering::Relaxed)) else {
                        return;
                    };
                    let _ = (&sock).write_all(answer);
                }
            });
        }
    });
    port
}

/// A first exchange answered whole with a status that is the caller's own is no fault, and no reason to take the served
/// call back either: the member is credited with it and its budget slot is spent.
#[test]
fn a_first_exchange_answered_404_leaves_the_served_call_its_credit() {
    let port = upstream_by_request([b"head:404\nend\n", b"head\nbody:b\nend\n"]);
    let serving = told(
        port,
        |snapshot| snapshot.members[0].max_requests = Some(1),
        |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if times_fed(p::FROM_UPSTREAM, p::P_HEAD) < 2 => {
                if flags & p::P_HEAD != 0 {
                    opens_another(p::OUTBOUND_NONE, out)?;
                }
                Ok(())
            }
            _ => told_plane::usual(call, bytes, out),
        },
    );
    let ledger = Ledger::default();
    let heard = told_answer(&serving, meter(&ledger), |_| Ok(()));
    assert_eq!(heard.head(), Some((200, None)), "{:?}", heard.emits);
    let lane = serving.lane_status(0, None, None);
    assert_eq!((lane.ok, lane.err), (1, 0));
    assert!(!serving.within_budget(0), "the call it served is counted");
}

/// The flags of each piece of what its caller said that the plane was fed.
fn fed_of_the_caller() -> Vec<u32> {
    let of = |call: &Told| match call {
        Told::Piece(p::FROM_CLIENT, flags) => Some(*flags),
        _ => None,
    };
    told_plane::CALLS.with_borrow(|calls| calls.iter().filter_map(of).collect())
}

/// A caller of a session is heard while its upstream has more to say, not only once that has said everything.
#[test]
fn a_caller_is_heard_while_its_upstream_has_more_to_say() {
    let mut said = b"head\n".to_vec();
    for _ in 0..400 {
        said.extend_from_slice(b"body:");
        said.resize(said.len() + 8 * 1024, b'x');
        said.push(b'\n');
    }
    let (port, _hold) = super::tests::upstream_answering(said.leak(), 1);
    let serving = told(
        port,
        |snapshot| {
            snapshot.routes.push(Route {
                id: 1,
                flags: p::ROUTE_UPGRADE,
                ..Route::default()
            });
        },
        |call, bytes, out| match call {
            Told::Piece(p::FROM_UPSTREAM, flags) if flags & p::P_HEAD == 0 => Ok(()),
            _ => in_session(call, bytes, out),
        },
    );
    let pieces: [(u32, &[u8]); 1] = [(t::MSG_TEXT | t::MSG_FIN, b"stop")];
    let (ledger, mut out) = (Ledger::default(), Saying(Heard::default(), pieces.into()));
    told_to(&serving, meter(&ledger), false, &mut out);
    assert_eq!(out.0.head(), Some((101, None)), "{:?}", out.0.emits);
    assert_eq!(fed_of_the_caller(), [p::P_TEXT | p::P_FIN, p::P_END]);
    let before = told_plane::CALLS.with_borrow(|calls| {
        let unheard = |call: &&Told| !matches!(call, Told::Piece(p::FROM_CLIENT, _));
        calls.iter().take_while(unheard).count()
    });
    assert!(before < 50, "{before} calls before the caller was heard");
}

/// The pieces of a caller's message wait for its last only where a send gate reads them.
#[test]
fn a_message_no_send_gate_reads_is_fed_as_it_comes() {
    let (port, _hold) = super::tests::upstream_answering(b"head\n", 1);
    let defs = crate::hooks_policy_tests::gate("uncut", "pass", "prompt: ro, phase: [send]");
    let hooks = crate::hooks_policy_tests::opened(&defs).expect("hooks open");
    let serving = told(
        port,
        |snapshot| {
            snapshot.routes.push(Route {
                id: 1,
                flags: p::ROUTE_UPGRADE,
                ..Route::default()
            });
        },
        in_session,
    )
    .with_hooks(Arc::new(hooks));
    let pieces: [(u32, &[u8]); 2] = [(t::MSG_TEXT, b"blo"), (t::MSG_TEXT | t::MSG_FIN, b"cked")];
    let (ledger, mut out) = (Ledger::default(), Saying(Heard::default(), pieces.into()));
    told_to(&serving, meter(&ledger), false, &mut out);
    assert_eq!(out.0.head(), Some((101, None)), "{:?}", out.0.emits);
    assert_eq!(
        fed_of_the_caller(),
        [p::P_TEXT, p::P_TEXT | p::P_FIN, p::P_END]
    );
    assert!(crate::hooks_policy_tests::calls("uncut").is_empty());
}

/// A message a send gate would read, whose last piece never came, was read by no gate and reaches no plane.
#[test]
fn a_message_that_was_never_finished_passes_no_send_gate() {
    let (port, _hold) = super::tests::upstream_answering(b"head\n", 1);
    let everywhere = "prompt: ro, phase: [send], global: true";
    let defs = crate::hooks_policy_tests::gate("unfinished", "pass", everywhere);
    let hooks = crate::hooks_policy_tests::opened(&defs).expect("hooks open");
    let serving = told(port, |_| {}, in_session).with_hooks(Arc::new(hooks));
    let pieces: [(u32, &[u8]); 1] = [(t::MSG_TEXT, b"blo")];
    let (ledger, mut out) = (Ledger::default(), Saying(Heard::default(), pieces.into()));
    told_to(&serving, meter(&ledger), false, &mut out);
    assert_eq!(out.0.head(), Some((101, None)), "{:?}", out.0.emits);
    assert_eq!(fed_of_the_caller(), [p::P_END]);
    let shown = crate::hooks_policy_tests::calls("unfinished").into_iter();
    let shown: Vec<String> = shown.map(|(.., content)| content).collect();
    assert_eq!(shown, [""], "the request alone");
}
