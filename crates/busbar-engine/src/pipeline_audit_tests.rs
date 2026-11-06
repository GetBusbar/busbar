// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Who a request is metered under, what a ticket stands on, how often a run is billed, and the methods core states.

use super::*;

fn grant(names: &[&str]) -> Grants {
    let names = names.iter().map(|n| (*n).to_owned()).collect();
    Grants::stated([("allowed_pools", names)])
}

fn roles(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

impl WorkBook {
    /// A run of one day, for the tests that do not turn on how long it lives.
    pub(crate) fn open(
        &self,
        subject: Option<&str>,
        key: Option<&str>,
        group: Option<&str>,
        target: &str,
    ) -> Option<String> {
        self.open_for(subject, key, group, target, 86_400)
    }
}

/// A worker that goes idle lets go of the generation a reload replaced, with its plugins and their secrets.
#[test]
fn an_idle_worker_keeps_no_generation_a_reload_replaced() {
    let node = Node::default();
    let old = Arc::downgrade(&node.worker_snap().servings);
    node.swap(Vec::new());
    assert!(old.upgrade().is_some(), "what the worker keeps holds it");
    Exchange::idle(&node);
    assert!(old.upgrade().is_none(), "and nothing else does");
}

#[test]
fn a_named_roles_principal_is_never_metered_under_the_star_bindings_group() {
    let row = |role: &str, names: &[&str]| ("okta".to_owned(), role.to_owned(), grant(names));
    let bindings = [row("eng", &["*"]), row("ops", &["b"]), row("*", &["cheap"])];
    let group = |role: &str, name: &str| ("okta".to_owned(), role.to_owned(), name.to_owned());
    let groups = [group("*", "trial"), group("ops", "ops-group")];
    let of = |held: &[&str]| bound_group((&bindings, &groups), "okta", &roles(held));
    assert_eq!(of(&["eng"]), None, "its binding states no group: unlimited");
    assert_eq!(of(&["eng", "ops"]), Some("ops-group"), "the first stated");
    assert_eq!(of(&[]), Some("trial"), "a roleless principal is `*`'s");
    assert_eq!(of(&["unbound"]), None, "no binding grants it");
}

#[test]
fn one_granting_binding_is_lent_and_several_are_their_union() {
    let row = |role: &str, names: &[&str]| ("okta".to_owned(), role.to_owned(), grant(names));
    let bindings = [row("a", &["x", "y"]), row("b", &["y", "z"])];
    let one = granted(&bindings, "okta", &roles(&["a"])).expect("granted");
    assert!(matches!(one, Cow::Borrowed(_)));
    let both = granted(&bindings, "okta", &roles(&["a", "b"])).expect("granted");
    let names = vec!["x".to_owned(), "y".to_owned(), "z".to_owned()];
    assert_eq!(both.listed(), [("pools".to_owned(), names)]);
}

#[test]
fn a_run_restated_after_it_expired_is_still_claimed() {
    let book = WorkBook::default();
    let claimed = book.open(Some("alice"), None, None, "t").expect("open");
    let unclaimed = book.open(Some("alice"), None, None, "t").expect("open");
    let claim = |run: &str| book.claim_run_usage(run, Some("alice"));
    assert!(matches!(claim(&claimed), RunClaim::Claimed(_)));
    for run in crate::lock_of(&book.runs).values_mut() {
        run.expires_at_s = 0;
    }
    assert!(matches!(claim(&claimed), RunClaim::AlreadyClaimed));
    assert!(matches!(claim(&unclaimed), RunClaim::Expired));

    // Once the book lets them go, neither passes for a run it never held.
    let (mut runs, mut held) = (crate::lock_of(&book.runs), crate::lock_of(&book.held));
    book.reclaim(&mut runs, &mut held, crate::authn::now_s());
    assert!(runs.is_empty());
    drop((runs, held));
    assert!(matches!(claim(&claimed), RunClaim::AlreadyClaimed));
    assert!(matches!(claim(&unclaimed), RunClaim::AlreadyClaimed));
}

#[test]
fn a_finished_run_leaves_its_subjects_share_at_once() {
    let book = WorkBook::default();
    let first = book.open(Some("alice"), None, None, "t").expect("open");
    for _ in 1..WorkBook::MAX_PER_SUBJECT {
        assert!(book.open(Some("alice"), None, None, "t").is_some());
    }
    assert!(book.open(Some("alice"), None, None, "over").is_none());
    assert!(book.settle(&first, Some("alice")));
    assert!(matches!(
        book.claim_run_usage(&first, Some("alice")),
        RunClaim::Claimed(_)
    ));
    assert!(book.open(Some("alice"), None, None, "t").is_some());
    assert!(book.open(Some("alice"), None, None, "over").is_none());
}

#[test]
fn a_ticket_stands_on_who_and_on_the_key_it_was_issued_to() {
    let rt = busbar_host::rt::current_thread().expect("rt");
    let serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
    let route = Route {
        id: 1,
        ..Route::default()
    };
    let signer = crate::tokens::Signer::of_secret(&[7; 32]).expect("signer");
    let node = Node::default().signing(signer);
    let (key, _) = node
        .keys()
        .mint(crate::authn::Mint::default())
        .expect("mints");
    let issue = |subject: &str, provider: Option<&str>, key: Option<&str>| {
        let spec = crate::authn::TicketSpec {
            subject: subject.to_owned(),
            provider: provider.map(str::to_owned),
            grants: grant(&["a"]),
            group: None,
            key: key.map(str::to_owned),
            plane: "pools".into(),
            resource: "pools:a".into(),
            record: Vec::new(),
            once: false,
            ttl_s: 60,
        };
        node.keys().issue_ticket(spec).expect("issued").0
    };
    let redeemed = |token: &str| {
        let (mut ticket, mut minted) = (None, None);
        let at = Some((&serving, &route));
        let who = node.recover_bearer(token, at, "/v1/x", None, &mut ticket, &mut minted);
        match rt.block_on(who).expect("judged") {
            Some(Principal::Identity { provider, .. }) => Some(provider),
            _ => None,
        }
    };
    let alice = issue("alice", Some("okta"), Some("4:okta:alice"));
    assert_eq!(redeemed(&alice).as_deref(), Some("okta"));
    let of_key = issue(&key.id, None, Some(&key.id));
    assert_eq!(redeemed(&of_key).as_deref(), Some(""), "no provider's");
    node.keys().revoke(&key.id).expect("revokes");
    assert_eq!(redeemed(&of_key), None, "its key no longer stands");
}

/// A ticket is judged by the key it was issued to: while the table may miss that key's revocation and the store cannot
/// be read, the ticket is neither taken nor refused.
#[test]
fn a_ticket_waits_for_a_key_table_that_may_miss_a_revocation() {
    let rt = busbar_host::rt::current_thread().expect("rt");
    let serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
    let route = Route {
        id: 1,
        ..Route::default()
    };
    let signed = || {
        let signer = crate::tokens::Signer::of_secret(&[7; 32]).expect("signer");
        Node::default().signing(signer)
    };
    let (node, peer) = (signed(), signed());
    let (store, held) = crate::journal::fixture::store("ticket-on-a-dirty-table");
    let attached = node.keys().attach_store(Arc::clone(&store));
    attached.expect("attaches");
    let minted = node.keys().mint(crate::authn::Mint::default());
    let (key, _) = minted.expect("mints");
    peer.keys().attach_store(store).expect("attaches");
    let spec = crate::authn::TicketSpec {
        subject: key.id.clone(),
        provider: None,
        grants: grant(&["a"]),
        group: None,
        key: Some(key.id.clone()),
        plane: "pools".into(),
        resource: "pools:a".into(),
        record: Vec::new(),
        once: false,
        ttl_s: 60,
    };
    let token = node.keys().issue_ticket(spec).expect("issued").0;
    let judged = || {
        let (mut ticket, mut minted) = (None, None);
        let at = Some((&serving, &route));
        let who = node.recover_bearer(&token, at, "/v1/x", None, &mut ticket, &mut minted);
        rt.block_on(who)
    };
    assert!(matches!(judged(), Ok(Some(_))), "its key stands");

    // Another node revokes the key, and this one is told to read the table again while the store is away.
    peer.keys().revoke(&key.id).expect("revokes");
    crate::lock_of(&held).reads.extend([true; 32]);
    node.keys().flush_caches();
    assert!(node.keys().is_dirty(), "the table could not be read");
    assert!(judged().is_err(), "judged by a table that may be old");

    crate::lock_of(&held).reads.clear();
    assert!(matches!(judged(), Ok(None)), "its key was revoked");
}

/// A ticket issued to an identity, and one nobody issued, name no key: a table that cannot be read holds up neither.
#[test]
fn a_ticket_of_no_key_waits_for_no_key_table() {
    let rt = busbar_host::rt::current_thread().expect("rt");
    let serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
    let route = Route {
        id: 1,
        ..Route::default()
    };
    let signer = crate::tokens::Signer::of_secret(&[7; 32]).expect("signer");
    let node = Node::default().signing(signer);
    let (store, held) = crate::journal::fixture::store("ticket-of-no-key");
    node.keys().attach_store(store).expect("attaches");
    let spec = crate::authn::TicketSpec {
        subject: "alice".into(),
        provider: Some("okta".into()),
        grants: grant(&["a"]),
        group: None,
        key: Some("4:okta:alice".into()),
        plane: "pools".into(),
        resource: "pools:a".into(),
        record: Vec::new(),
        once: false,
        ttl_s: 60,
    };
    let token = node.keys().issue_ticket(spec).expect("issued").0;
    crate::lock_of(&held).reads.extend([true; 32]);
    node.keys().flush_caches();
    assert!(node.keys().is_dirty(), "the table could not be read");
    let judged = |token: &str| {
        let (mut ticket, mut minted) = (None, None);
        let at = Some((&serving, &route));
        let who = node.recover_bearer(token, at, "/v1/x", None, &mut ticket, &mut minted);
        rt.block_on(who)
    };
    assert!(matches!(judged(&token), Ok(Some(_))), "alice's own");
    assert!(matches!(judged("bbt1.unknown"), Ok(None)), "nobody's");
}

#[test]
fn a_path_ticket_reaches_its_path_and_what_is_below_it() {
    let serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
    let keys = Keys::default();
    let permits = |resource: &str, path: &str| {
        let spec = crate::authn::TicketSpec {
            subject: "alice".into(),
            provider: None,
            grants: grant(&["a"]),
            group: None,
            key: None,
            plane: "pools".into(),
            resource: resource.into(),
            record: Vec::new(),
            once: false,
            ttl_s: 60,
        };
        let token = keys.issue_ticket(spec).expect("issued").0;
        keys.take_ticket_for(&token, |t| ticket_permits(t, &serving, path))
            .is_some()
    };
    assert!(permits("path:/v1", "/v1") && permits("path:/v1", "/v1/x"));
    assert!(!permits("path:/v1", "/v1-admin"));
    assert!(!permits("path:", "/v1") && !permits("path:", ""));
}

#[test]
fn allow_states_every_method_a_route_may_hold() {
    use busbar_plugin_sdk::codes::route::{METHOD_ANY, METHOD_OPTIONS};
    assert_eq!(allow_value(METHOD_OPTIONS), "OPTIONS");
    assert_eq!(
        allow_value(METHOD_ANY),
        "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, CONNECT, TRACE"
    );
}

#[test]
fn serve_admitted_fast_matches_slow_path_response_and_audit_line() {
    use busbar_host::carriers::Exchange;
    use busbar_plugin_sdk::codes::route::METHOD_GET;

    #[derive(Debug)]
    struct FastDoor;
    impl crate::authn::SenderConstraint for FastDoor {
        fn constraint<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: Records<'a>,
        ) -> crate::authn::Reading<'a> {
            Box::pin(std::future::ready(crate::authn::Constraint::Unbound))
        }
    }
    impl Door for FastDoor {
        fn claims(&self, _path: &str) -> bool {
            false
        }
        fn unbound(&self, _head: Records<'_>) -> bool {
            true
        }
    }

    #[derive(Debug)]
    struct SlowDoor;
    impl crate::authn::SenderConstraint for SlowDoor {
        fn constraint<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: Records<'a>,
        ) -> crate::authn::Reading<'a> {
            Box::pin(std::future::ready(crate::authn::Constraint::Unbound))
        }
    }
    impl Door for SlowDoor {}

    #[derive(Default)]
    struct RawCapture {
        emitted: Vec<(u32, u32, Vec<Vec<u8>>)>,
    }
    impl Respond for RawCapture {
        fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> {
            self.emitted.push((
                pieces,
                arg,
                parts.iter().map(|part| part.to_vec()).collect(),
            ));
            Ok(())
        }
        async fn flush(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn cut(&mut self) {}
    }

    let make_serving = || {
        let mut s = fix1_serving_tests::serving(crate::snapshot::Member::default());
        s.snapshot.routes.push(Route {
            id: 1,
            methods: METHOD_GET,
            caller: p::CALLER_PUBLIC,
            pattern: "/v1/ping".into(),
            ..Route::default()
        });
        s
    };

    let fast_node = Node::new(vec![make_serving()]);
    fast_node.set_door(Arc::new(FastDoor));
    let slow_node = Node::new(vec![make_serving()]);
    slow_node.set_door(Arc::new(SlowDoor));

    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "GET").expect("method");
    head.put_text(g::H_PATH, "/v1/ping").expect("path");
    let req = Request {
        head: head.as_bytes().to_vec(),
        ..Request::default()
    };

    assert!(
        fast_node
            .try_admit_fast(&req, &fast_node.worker_snap(), ("GET", "/v1/ping", false))
            .is_some(),
        "non-claiming unbound door must admit onto fast path"
    );
    assert!(
        slow_node
            .try_admit_fast(&req, &slow_node.worker_snap(), ("GET", "/v1/ping", false))
            .is_none(),
        "default claiming door must fall back to slow path"
    );

    let (mut fast_cap, mut slow_cap) = (RawCapture::default(), RawCapture::default());
    busbar_host::carriers::complete(fast_node.serve(&req, &mut fast_cap)).expect("fast serve");
    busbar_host::carriers::complete(slow_node.serve(&req, &mut slow_cap)).expect("slow serve");
    assert_eq!(
        fast_cap.emitted, slow_cap.emitted,
        "fast and slow paths must emit byte-for-byte identical response frames"
    );

    let (_, fast_rows) = fast_node
        .ledger()
        .records_from_scanned("", 1, 10)
        .expect("fast records");
    let (_, slow_rows) = slow_node
        .ledger()
        .records_from_scanned("", 1, 10)
        .expect("slow records");
    assert_eq!(fast_rows.len(), 1);
    assert_eq!(slow_rows.len(), 1);
    let strip_volatile = |line: &str| -> String {
        let mut out = line.to_owned();
        for key in ["\"unit\":\"", "\"hash\":\""] {
            if let Some(start) = out.find(key) {
                let val_start = start + key.len();
                if let Some(end) = out[val_start..].find('"') {
                    out.replace_range(val_start..val_start + end, "X");
                }
            }
        }
        for key in ["\"arrived_at_ms\":", "\"total_us\":"] {
            if let Some(start) = out.find(key) {
                let val_start = start + key.len();
                let end = out[val_start..]
                    .find([',', '}'])
                    .unwrap_or(out.len() - val_start);
                out.replace_range(val_start..val_start + end, "0");
            }
        }
        out
    };
    assert_eq!(
        strip_volatile(&fast_rows[0].2),
        strip_volatile(&slow_rows[0].2),
        "fast and slow paths must emit identical audit records"
    );
}

/// A request head: its method, its path and `pairs`.
fn request_head(pairs: &[(&str, &[u8])]) -> Reply {
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "POST").expect("fits");
    head.put_text(g::H_PATH, "/v1/chat?x=1").expect("fits");
    for (name, value) in pairs {
        head.put_pair(g::PAIR, name, value).expect("fits");
    }
    head
}

#[test]
fn a_head_scan_keeps_eight_pairs_beside_their_ids_and_none_of_nine() {
    use busbar_plugin_sdk::slab::known_header as kh;
    let stated: [(u16, &str, &[u8]); 8] = [
        (kh::CONTENT_TYPE, "CONTENT-TYPE", b"application/json"),
        (kh::AUTHORIZATION, "Authorization", b"Bearer a"),
        (kh::NONE, "authorisation", b"near miss"),
        (kh::NONE, "trailers", b"near miss"),
        (kh::NONE, "X-Trace", b"1"),
        (kh::COOKIE, "cookie", b"a=1"),
        (kh::COOKIE, "cookie", b"a=1"),
        (kh::CONTENT_LENGTH, "content-length", b""),
    ];
    let mut pairs: Vec<(&str, &[u8])> = stated.iter().map(|&(_, n, v)| (n, v)).collect();
    for kept in 0..=pairs.len() {
        let head = request_head(&pairs[..kept]);
        let scan = scan_head(head.as_bytes());
        assert_eq!((scan.method, scan.target), ("POST", "/v1/chat?x=1"));
        assert!(!scan.trailer);
        assert_eq!(scan.pairs(), Some(&stated[..kept]));
    }

    // Past the eighth pair the scan answers for none of them, and still reads on.
    pairs.push(("Trailer", b"x-checksum".as_slice()));
    let head = request_head(&pairs);
    let scan = scan_head(head.as_bytes());
    assert_eq!((scan.method, scan.target), ("POST", "/v1/chat?x=1"));
    assert!(scan.trailer);
    assert_eq!(scan.pairs(), None);
}

#[test]
fn a_head_scan_that_met_an_unreadable_record_keeps_no_pairs() {
    let pair = |name_len: u32, reserved: u32, rest: &[u8]| {
        [
            &name_len.to_le_bytes()[..],
            &reserved.to_le_bytes()[..],
            rest,
        ]
        .concat()
    };
    for (what, body) in [
        ("a reserved word that is not zero", pair(4, 1, b"vary")),
        ("a name longer than its record", pair(9, 0, b"trailer")),
        ("a name that is not text", pair(2, 0, b"\xff\xfe")),
        ("no room for a name's length", vec![0; 4]),
    ] {
        let mut head = request_head(&[("vary", b"accept".as_slice())]);
        head.put(g::PAIR, &body).expect("fits");
        assert!(!scan_head(head.as_bytes()).trailer, "{what}");
        head.put_pair(g::PAIR, "TRAILER", b"x").expect("fits");
        let scan = scan_head(head.as_bytes());
        assert_eq!(scan.pairs(), None, "{what}");
        assert!(scan.trailer, "{what}: the records after it are still read");
    }

    // A head cut in its last record ends before it.
    let head = request_head(&[("vary", b"a".as_slice()), ("trailer", b"x".as_slice())]);
    let cut = &head.as_bytes()[..head.len() - 1];
    let scan = scan_head(cut);
    assert_eq!((scan.method, scan.trailer), ("POST", false));
    assert_eq!(scan.pairs(), None);
}

/// A revoked key is refused on a head whose pairs the scan kept and on one with more pairs than it keeps, whatever the case
/// of its field's name and whatever stands beside it.
#[test]
fn a_revoked_key_is_refused_from_a_kept_head_and_from_one_read_again() {
    use busbar_plugin_sdk::codes::route::METHOD_POST;

    let rt = busbar_host::rt::current_thread().expect("rt");
    let mut serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
    serving.snapshot.routes.push(Route {
        id: 1,
        methods: METHOD_POST,
        caller: p::CALLER_HOLDER,
        pattern: "/v1/chat".into(),
        ..Route::default()
    });
    let signer = crate::tokens::Signer::of_secret(&[7; 32]).expect("signer");
    let node = Node::new(vec![serving])
        .signing(signer)
        .authenticating(Chain(vec![crate::authn::Link::Keys]));
    let mint = crate::authn::Mint::default();
    let (key, token) = node.keys().mint(mint).expect("mints");

    let bearer = format!("Bearer {token}");
    let kept: [(&str, &[u8]); 4] = [
        ("authorisation", b"Bearer near-miss"),
        ("AUTHORIZATION", bearer.as_bytes()),
        ("Authorization", bearer.as_bytes()),
        ("content-type", b"application/json"),
    ];
    let past = [&[("x-filler", b"1".as_slice()); 8][..], &kept[..]].concat();
    let answered = |pairs: &[(&str, &[u8])]| {
        let head = request_head(pairs);
        let scanned = scan_head(head.as_bytes()).pairs().is_some();
        assert_eq!(scanned, pairs.len() <= 8);
        let request = Request {
            head: head.as_bytes().to_vec(),
            ..Request::default()
        };
        let mut told = AdminCapture::default();
        rt.block_on(node.serve(&request, &mut told));
        (told.status, told.body.to_vec())
    };
    let served = answered(&kept);
    assert_ne!(served.0, 401, "the key stands");
    assert_eq!(answered(&past), served);

    let revoked = node.keys().revoke(&key.id).expect("revokes");
    assert!(revoked.is_some());
    let refused = answered(&kept);
    assert_eq!(refused.0, 401);
    assert_eq!(answered(&past), refused);
}

#[test]
fn a_keys_ticket_is_stopped_by_a_hold_on_the_identity_behind_it() {
    let rt = busbar_host::rt::current_thread().expect("rt");
    let serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
    let route = Route {
        id: 1,
        ..Route::default()
    };
    let signer = crate::tokens::Signer::of_secret(&[7; 32]).expect("signer");
    let holds = Arc::new(crate::directory::HoldSet::default());
    let node = Node::default()
        .signing(signer)
        .holding(Some(Arc::clone(&holds)));
    let until = crate::authn::now_s() + 600;
    let (key, _) = node
        .keys()
        .issue_self(("okta", "alice"), Vec::new(), "user:alice".into(), until)
        .expect("issued");
    let spec = crate::authn::TicketSpec {
        subject: key.id.clone(),
        provider: None,
        grants: grant(&["a"]),
        group: None,
        key: Some(key.id.clone()),
        plane: "pools".into(),
        resource: "pools:a".into(),
        record: Vec::new(),
        once: false,
        ttl_s: 60,
    };
    let token = node.keys().issue_ticket(spec).expect("issued").0;
    let redeemed = || {
        let (mut ticket, mut minted) = (None, None);
        let at = Some((&serving, &route));
        let who = node.recover_bearer(&token, at, "/v1/x", None, &mut ticket, &mut minted);
        match rt.block_on(who).expect("judged") {
            Some(Principal::Identity { provider, .. }) => Some(provider),
            _ => None,
        }
    };
    assert_eq!(redeemed().as_deref(), Some(""), "its key stands");
    holds.hold("okta", "alice");
    assert_eq!(redeemed(), None, "the identity behind its key is held");
}

#[test]
fn a_hold_made_while_a_refresh_reads_the_store_stays() {
    use crate::store::{Op, Scope};
    let (store, held) = crate::journal::fixture::store("holds-refresh-race");
    let scope = Scope::host_private("busbar.holds.v1").expect("holds scope");
    let put = |key: &'static [u8]| Op::Put {
        scope: &scope,
        schema: "busbar.holds.v1",
        key,
        value: b"1",
    };
    let seed = [put(b"scim\0u1"), put(b"scim\0u2")];
    crate::journal::fixture::run(store.commit(&seed)).expect("seeds");
    let holds = Arc::new(crate::directory::HoldSet::default());
    let set = Arc::clone(&holds);
    {
        let mut kept = crate::audit::lock(&held);
        kept.page_cap = Some(1);
        kept.on_scan = Some(Box::new(move |_: &mut crate::journal::fixture::Kept| {
            set.hold("okta", "alice")
        }));
    }
    let node = Node::default()
        .storing(Some(store))
        .holding(Some(Arc::clone(&holds)));
    crate::journal::fixture::run(node.refresh_holds()).expect("refreshes");
    assert!(node.is_subject_held("scim", "u1") && node.is_subject_held("scim", "u2"));
    assert!(
        node.is_subject_held("okta", "alice"),
        "held during the read"
    );
}

#[test]
fn the_last_change_made_while_a_refresh_reads_the_store_stands() {
    use crate::store::{Op, Scope};
    let (store, held) = crate::journal::fixture::store("holds-refresh-last");
    let scope = Scope::host_private("busbar.holds.v1").expect("holds scope");
    let put = |key: &'static [u8]| Op::Put {
        scope: &scope,
        schema: "busbar.holds.v1",
        key,
        value: b"1",
    };
    let seed = [put(b"scim\0u1"), put(b"scim\0u2")];
    crate::journal::fixture::run(store.commit(&seed)).expect("seeds");
    let holds = Arc::new(crate::directory::HoldSet::default());
    holds.hold("okta", "alice");
    let set = Arc::clone(&holds);
    {
        let mut kept = crate::audit::lock(&held);
        kept.page_cap = Some(1);
        kept.on_scan = Some(Box::new(move |_: &mut crate::journal::fixture::Kept| {
            set.release("okta", "alice");
            set.hold("okta", "alice");
            set.hold("scim", "u1");
            set.release("scim", "u1");
        }));
    }
    let node = Node::default()
        .storing(Some(store))
        .holding(Some(Arc::clone(&holds)));
    crate::journal::fixture::run(node.refresh_holds()).expect("refreshes");
    assert!(node.is_subject_held("okta", "alice"), "held again last");
    assert!(!node.is_subject_held("scim", "u1"), "released last");
    assert!(node.is_subject_held("scim", "u2"), "nothing changed it");
}

#[test]
fn a_kept_trust_row_that_does_not_match_its_key_is_named() {
    use crate::store::{Op, Scope};
    let (store, _held) = crate::journal::fixture::store("trust-row-not-its-keys");
    let scope = Scope::host_private("trust").expect("trust scope");
    let row = [Op::Put {
        scope: &scope,
        schema: "busbar.trust.v1",
        key: b"Dother",
        value: br#"{"server":"billing"}"#,
    }];
    crate::journal::fixture::run(store.commit(&row)).expect("seeds");
    let mut serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
    serving.snapshot.parties = vec![("billing".to_owned(), busbar_config::Approval::default())];
    let node = Node::default().storing(Some(store));
    let staged = crate::journal::fixture::run(node.stage_trust(&[serving]));
    let why = staged.expect_err("refused");
    assert!(why.contains("is not the one its key names"), "{why}");
}

/// The refused mints a window held back are all queued at the sweep's first step: a sweep dropped there loses none.
#[test]
fn a_mint_sweep_dropped_while_the_store_is_slow_loses_no_row() {
    let (store, held) = crate::journal::fixture::store("mint-sweep-dropped");
    let node = Node::default();
    node.ledger.attach_journal_store(store).expect("attaches");
    let opened = crate::authn::now_s() - 120;
    for subject in ["alice", "bob"] {
        let mut latches = crate::lock_of(&node.refused_mints);
        let key = format!("okta:{subject}\u{1f}exchange:okta#unbound");
        assert!(latches.latch(opened, key.clone()).is_some(), "the first");
        assert!(latches.latch(opened, key).is_none(), "held back");
    }

    let (arrived, go) = crate::lock_of(&held).hold();
    let mut sweep = Box::pin(node.sweep_mints());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(sweep.as_mut().poll(&mut cx).is_pending(), "it waits");
    let first = arrived.recv_timeout(Duration::from_secs(10));
    first.expect("the first row reached the store");
    drop(sweep);
    go.send(()).expect("the store answers");
    node.sweep_unverified(true);
    // Written behind whatever is queued, so the page below is read after it all.
    node.ledger.admin("mint_sweep", "after", "applied", "test");

    let page = node.ledger().audit("action=self_serve.mint&limit=100");
    let page = page.expect("a page");
    for subject in ["alice", "bob"] {
        assert!(page.contains(&format!("okta:{subject}")), "{page}");
    }
}

/// A ruling the store does not hold yet is newer than the row it replaces there: a reload does not put that row back.
#[test]
fn a_reload_replays_no_row_whose_replacement_is_still_owed() {
    use crate::journal::fixture::{run, store};
    let (store, _held) = store("trust-row-still-owed");
    let serving = || {
        let mut serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
        let party = ("billing".to_owned(), busbar_config::Approval::default());
        serving.snapshot.parties = vec![party];
        let (book, parties) = (&serving.trust, &serving.snapshot.parties);
        book.readmit_kept(parties, &[], &book.epochs());
        serving
    };
    let node = Node::default().storing(Some(store));
    node.publish(vec![serving()], &StagedTrust::default());
    let book = Arc::clone(&node.servings()[0].trust);
    book.sight("billing", None, &[("card", [7; 32])]);
    let (at, seen) = (
        ("billing", Some("card")),
        format!("sha256:{}", "07".repeat(32)),
    );
    let approve = crate::trust::Ruling::Approve;
    let ruled = run(book.decide(at, approve, Some(&seen), ("admin", None)));
    ruled.expect("approved");
    let judged = || book.serves("billing", Some(("card", Some([7; 32]))));
    assert_eq!(judged(), p::DISTRUST_NONE, "as it was approved");
    book.sight("billing", None, &[("card", [8; 32])]);
    assert_eq!(judged(), p::DISTRUST_CHANGED, "it moved since");

    let next = vec![serving()];
    let staged = run(node.stage_trust(&next)).expect("the kept rows");
    node.publish(next, &staged);
    assert_eq!(judged(), p::DISTRUST_CHANGED, "its row is still owed");
}

#[test]
fn a_bound_ticket_lists_no_other_planes_catalog() {
    let mut other = fix1_serving_tests::serving(crate::snapshot::Member::default());
    other.snapshot.term = "agents".into();
    let route = |id| Route {
        id,
        ..Route::default()
    };
    let (here, there) = (route(1), route(2));
    let node = Node::default();
    let spec = crate::authn::TicketSpec {
        subject: "alice".into(),
        provider: None,
        grants: grant(&["a"]),
        group: None,
        key: None,
        plane: "pools".into(),
        resource: "pools:a".into(),
        record: Vec::new(),
        once: false,
        ttl_s: 60,
    };
    let token = node.keys().issue_ticket(spec).expect("issued").0;
    let ticket = node.keys().take_ticket_for(&token, |_| true);
    let ticket = ticket.expect("a ticket");
    let (anon, path) = (Principal::Anonymous, "/v1/models");
    let (asked, listed) = ((&here, true), (&other, &there));
    let bound = (&anon, None, Some(&ticket), path);
    assert!(
        Node::joins(asked, (&anon, None, None, path), listed),
        "the node's own chain lists both"
    );
    assert!(
        !Node::joins(asked, bound, listed),
        "a ticket reaches its own plane"
    );
}
