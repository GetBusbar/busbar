// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GENERIC UNITS, THE PROOF (GENERIC-UNITS 0 and f): core prices, limits, budgets and meters a unit it has never
//! heard of, under the unit's own name. The node is the shipped binary with the SDK test kit's widgets plane dropped
//! in (`crates/busbar-plugin-test/tests/fixtures/widgets_plane.rs`, built by `busbar-ci-checks test-libs`
//! `test_widgets_plane`): it ledgers two made-up count things, `widgets` (estimated at the operator's `expected_units`; its
//! count is the caller's `x-widgets` header, stated as a LEDGER row at the end of a 2xx answer) and `gadgets` (never
//! reported), and states the sum `widget_points` = widgets + gadgets. Every name below is the fixture's; core is given each of them only by the
//! image and the operator's document.
//!
//! One test per claim, each booting what it needs: (1) priced, (2) rate limited, (3) a monthly hard budget that
//! reserves, refuses before the far end, and gives a failed call's hold back, (5) metered by the unit's own name,
//! (6) the rate card, a limit and a budget accept the units the node lists and refuse a made-up one, (7) no
//! non-test core source names the fixture. Every fact of (1)-(6) crossed a socket: the real binary, a scripted far
//! end on loopback TLS, the operator's own reads. The far end is configured as any plane's registered member is:
//! anchored by `tls.trust` and approved by the operator item-wise in `trust.widgetry` (see [`widgetry`]).

#![cfg(unix)]

use crate::common;
use crate::e2e_support;
#[path = "fixtures/open_body_tls.rs"]
mod open_body_tls;

use std::io::Read;
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, send, Deployment, Key, Node, Reply, WAIT};

/// The variable `busbar-ci-checks test-libs` names the widgets plane image by.
const IMAGE: &str = "BUSBAR_TEST_PLANE_WIDGETS_CDYLIB";
/// The plane's root term: the operator's block, the walk kind and the grant (`allowed_widgetry`).
const ROOT_TERM: &str = "widgetry";
/// The group of far ends every call names, and its one member.
const ASSEMBLY: &str = "assembly";
const MEMBER: &str = "far";
/// The plane's one route, and the request header stating a call's count of widgets.
const PATH: &str = "/widgets";
const COUNT_HEADER: &str = "x-widgets";
/// The plane's two classes and its sum.
const WIDGETS: &str = "widgets";
const GADGETS: &str = "gadgets";
const WIDGET_POINTS: &str = "widget_points";
/// A name no admitted plane ledgers.
const MADE_UP: &str = "sprockets";
/// The rate card's price of one widget, in micro-units (an integer: the rate card refuses a bare float as inexact).
/// Not 1, so a spend equal to the count cannot pass for a priced one.
const WIDGET_MICROS: u64 = 3;
/// The operator's expectation of one call's `widgets` (`expected_units`): the plane states none, so this is the
/// estimate every call is held at, whatever its `x-widgets` count is.
const ESTIMATE: u64 = 30;
/// The group every capped key is bound to.
const CAPPED: &str = "capped";
/// Seconds in a minute window.
const MINUTE_SECS: u64 = 60;
/// The longest a calendar month runs, in seconds: the most a monthly window's wait can be.
const MONTH_SECS_MAX: u64 = 31 * 86_400;

/// A far end answering `POST /widgets` over TLS (its certificate under a test CA the member's `tls.trust` names)
/// with the status in force, counting what reached it; while held, every answer waits until released.
struct FarEnd {
    port: u16,
    /// The CA the far end's certificate chains to: the member's configured anchor.
    ca_pem: String,
    posts: Arc<AtomicUsize>,
    status: Arc<Mutex<u16>>,
    /// `true` while answers are held; released answers go out at once.
    held: Arc<(Mutex<bool>, Condvar)>,
}

/// One HTTP/1.1 request head read whole from `conn`, its body read and dropped (by its length, or to its last chunk).
fn read_head(conn: &mut impl Read) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let n = conn.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let field = |name: &str| {
        head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_ascii_lowercase())
        })
    };
    let mut body = buf[end..].to_vec();
    let chunked = field("transfer-encoding").is_some_and(|value| value.contains("chunked"));
    let length = field("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    while (chunked && !body.windows(5).any(|w| w == b"0\r\n\r\n"))
        || (!chunked && body.len() < length)
    {
        let n = conn.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some(head)
}

impl FarEnd {
    fn start() -> FarEnd {
        let tls = open_body_tls::pki();
        let config = open_body_tls::server_config(&tls, &[]);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the far end");
        let port = listener.local_addr().expect("its address").port();
        let posts = Arc::new(AtomicUsize::new(0));
        let status = Arc::new(Mutex::new(200));
        let held = Arc::new((Mutex::new(false), Condvar::new()));
        let (count, answer, gate) = (Arc::clone(&posts), Arc::clone(&status), Arc::clone(&held));
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (count, answer, gate, config) = (
                    Arc::clone(&count),
                    Arc::clone(&answer),
                    Arc::clone(&gate),
                    Arc::clone(&config),
                );
                std::thread::spawn(move || {
                    let mut conn = conn;
                    if conn.set_read_timeout(Some(WAIT)).is_err()
                        || conn.set_write_timeout(Some(WAIT)).is_err()
                    {
                        return;
                    }
                    let Ok(mut session) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    if session.complete_io(&mut conn).is_err() {
                        return;
                    }
                    let mut socket = rustls::StreamOwned::new(session, conn);
                    let Some(head) = read_head(&mut socket) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or("");
                    if line.starts_with("POST ") && line.contains(PATH) {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    let (holding, released) = &*gate;
                    let mut holding = holding.lock().expect("the hold");
                    while *holding {
                        holding = released.wait(holding).expect("the hold");
                    }
                    drop(holding);
                    let status = *answer.lock().expect("the status");
                    common::upstream::respond(&mut socket, status, &json!({ "ok": status < 300 }));
                });
            }
        });
        FarEnd {
            port,
            ca_pem: tls.ca_pem,
            posts,
            status,
            held,
        }
    }

    fn posts(&self) -> usize {
        self.posts.load(Ordering::SeqCst)
    }

    fn answer(&self, status: u16) {
        *self.status.lock().expect("the status") = status;
    }

    fn hold(&self) {
        *self.held.0.lock().expect("the hold") = true;
    }

    fn release(&self) {
        let (holding, released) = &*self.held;
        *holding.lock().expect("the hold") = false;
        released.notify_all();
    }

    /// Wait until `n` calls have reached the far end.
    fn reached(&self, n: usize) {
        let deadline = Instant::now() + WAIT;
        while self.posts() < n {
            assert!(
                Instant::now() < deadline,
                "{n} call(s) never reached the far end (reached: {})",
                self.posts()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The item the operator approves on the far end: the one exchange the plane opens on a member, named as the
/// fixture's route, as `e2e_open_body_hmac` names its `stream`.
const EXCHANGE: &str = "widgets";

/// The approved digest of [`EXCHANGE`]: the request line the plane opens it with, under SHA-256, written exactly as
/// `e2e_open_body_hmac` writes its own (`sha256:` and lower-case hex).
fn exchange_digest() -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    h.update(format!("POST {PATH}").as_bytes());
    format!("sha256:{}", hex::encode(h.finish()))
}

/// The operator's `widgetry:` block: the far end `far` over TLS anchored at its CA (`tls.trust`), the group
/// `assembly` over it, and the plane's own rate card pricing `far`'s every declared class (`widgets` at
/// [`WIDGET_MICROS`], `gadgets` at an explicit 0: a present rate card prices every class the plane declares;
/// `units` replaces its units when given). Then the operator's approval of `far` in `trust.widgetry`: every
/// configured member of a plane is a trust-book counterparty, approved item-wise ([`EXCHANGE`] at
/// [`exchange_digest`]) on the root its `tls.trust` is, as `e2e_open_body_hmac` approves its members.
fn widgetry(far: &FarEnd, units: Option<&str>) -> String {
    let units = units.map_or_else(
        || format!("{{ {WIDGETS}: {WIDGET_MICROS}, {GADGETS}: 0 }}"),
        str::to_owned,
    );
    let ca = busbar_contract::json::to_string(&far.ca_pem).expect("quoted PEM");
    format!(
        "{ROOT_TERM}:\n  \
         members:\n    {MEMBER}:\n      url: \"https://127.0.0.1:{port}\"\n      allow_private: true\n      \
         tls: {{ trust: {ca} }}\n  \
         groups:\n    {ASSEMBLY}:\n      members: [{MEMBER}]\n  \
         expected_units: {{ {WIDGETS}: {ESTIMATE} }}\n  \
         rate_card:\n    {MEMBER}: {{ units: {units} }}\n\
         trust:\n  {ROOT_TERM}:\n    {MEMBER}:\n      items:\n        {EXCHANGE}: \"{digest}\"\n",
        port = far.port,
        digest = exchange_digest(),
    )
}

/// The deployment every test writes: the widgets plane dropped in, its block for the far end `far`, and the group
/// [`CAPPED`] holding `limit` when one is given.
fn deployment(tag: &str, far: &FarEnd, units: Option<&str>, limit: Option<&str>) -> Deployment {
    crate::common::needs_dropped_in_plugins(IMAGE);
    std::env::var_os(IMAGE)
        .unwrap_or_else(|| panic!("busbar-ci-checks test-libs must provide {IMAGE}"));
    let deployment = Deployment::new(tag)
        .staged_image("plane", IMAGE)
        .section(&widgetry(far, units));
    match limit {
        Some(limit) => deployment.section(&format!(
            "groups:\n  {CAPPED}:\n    limits:\n      - {limit}\n"
        )),
        None => deployment,
    }
}

/// A key granted the group [`ASSEMBLY`], bound to [`CAPPED`] when `capped`.
fn mint(node: &Node, name: &str, capped: bool) -> Key {
    let mut spec = json!({ "name": name, "allowed_widgetry": [ASSEMBLY] });
    if capped {
        spec["group"] = json!(CAPPED);
    }
    node.mint(&spec)
}

/// One call on the plane's route stating `widgets` widgets.
fn order(data: u16, token: &str, widgets: u64) -> Reply {
    let authorization = bearer(token);
    let count = widgets.to_string();
    send(
        data,
        "POST",
        PATH,
        &[
            ("Authorization", authorization.as_str()),
            (COUNT_HEADER, count.as_str()),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
}

/// A count as the usage view serves it (a JSON number), when it is a whole one.
fn whole(count: &Value) -> Option<u64> {
    count.as_u64().or_else(|| {
        count
            .as_f64()
            .filter(|f| f.fract() == 0.0 && *f >= 0.0)
            .map(|f| f as u64)
    })
}

/// The key's row of the operator's metering view (`GET /usage`, the current UTC day), if it has one.
fn usage_row(node: &Node, key: &Key) -> Option<Value> {
    let reply = node.operator("GET", "/api/v1/admin/usage", None);
    assert_eq!(reply.status, 200, "the usage view reads: {}", reply.text());
    let view = reply.json();
    let rows = view["by_key"]
        .as_array()
        .unwrap_or_else(|| panic!("the usage view has by_key rows: {view}"));
    rows.iter()
        .find(|row| row["id"].as_str() == Some(key.id.as_str()))
        .cloned()
}

/// The key's metering row once it shows `widgets` widgets: usage lands after the answer, so a test waits for it.
/// A count that passes `widgets` fails at once; one that never reaches it fails at the wait's end.
fn metered(node: &Node, key: &Key, widgets: u64) -> Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let row = usage_row(node, key);
        let counted = row
            .as_ref()
            .and_then(|row| whole(&row["classes"][WIDGETS]["count"]));
        if let (Some(row), Some(counted)) = (&row, counted) {
            assert!(
                counted <= widgets,
                "the key is metered more widgets than it was served: {row}"
            );
            if counted == widgets {
                return row.clone();
            }
        }
        assert!(
            Instant::now() < deadline,
            "the key's {widgets} widget(s) never landed in the metering view: {row:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whole seconds since the Unix epoch now.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs()
}

/// The refusal's `Retry-After`, whole seconds, at least one.
fn retry_after(refused: &Reply) -> u64 {
    let header = refused.header("retry-after").unwrap_or_else(|| {
        panic!(
            "a windowed refusal states Retry-After: {:?}",
            refused.headers
        )
    });
    let seconds: u64 = header
        .parse()
        .unwrap_or_else(|_| panic!("Retry-After is whole seconds: {header:?}"));
    assert!(seconds >= 1, "Retry-After waits at least a second");
    seconds
}

/// The status a dry budget answers on this plane: core's own `R_BUDGET` row, 402 (IF §12.15, the core refusal table
/// in `busbar-kernel` `refusal.rs`; admission table row 17). A plane may render a budget refusal in its own protocol
/// (the llm plane answers OpenAI callers 429 `insufficient_quota`, docs/operations.md); the widgets fixture renders
/// no refusal, so core's answer is the one served.
const BUDGET_STATUS: u16 = 402;

/// The refusal a dry budget of [`WIDGET_POINTS`] answers: [`BUDGET_STATUS`], the quota text naming the unit, a wait
/// no longer than a month.
fn assert_budget_refusal(refused: &Reply) {
    assert_eq!(
        refused.status,
        BUDGET_STATUS,
        "a dry budget of widget_points: {}",
        refused.text()
    );
    assert!(
        refused.text().contains(&format!(
            "group '{CAPPED}' budget of {WIDGET_POINTS} per month exhausted"
        )),
        "the refusal is the quota text naming the unit: {}",
        refused.text()
    );
    assert!(
        retry_after(refused) <= MONTH_SECS_MAX,
        "a monthly window's wait is at most a month: {:?}",
        refused.headers
    );
}

/// (1) PRICED: the rate card prices `widgets` (`gadgets` at an explicit 0), and a key's spend after N widgets is
/// exactly N x the price, read from the operator's metering view, with the class's own cost beside its count.
#[test]
fn priced_a_keys_spend_is_its_widgets_times_the_rate_card_price() {
    let far = FarEnd::start();
    let node = deployment("gu-priced", &far, None, None).boot();
    let key = mint(&node, "gu-priced", false);

    let calls = [4_u64, 7];
    for widgets in calls {
        let served = order(node.data, &key.token, widgets);
        assert_eq!(served.status, 200, "a call of {widgets}: {}", served.text());
    }
    let total: u64 = calls.iter().sum();
    let row = metered(&node, &key, total);

    assert_eq!(
        row["spend_micros"].as_i64(),
        i64::try_from(total * WIDGET_MICROS).ok(),
        "spend is the widgets times the rate card's price: {row}"
    );
    assert_eq!(
        row["classes"][WIDGETS]["cost"].as_i64(),
        i64::try_from(total * WIDGET_MICROS).ok(),
        "the class's own cost is its count times its price: {row}"
    );
    // The fixture never reports gadgets: priced at 0, it is absent or costs nothing.
    let gadgets = &row["classes"][GADGETS];
    assert!(
        gadgets.is_null() || gadgets["cost"].as_i64() == Some(0),
        "an unreported, zero-priced class costs nothing: {row}"
    );
    assert_eq!(far.posts(), calls.len(), "every call reached the far end");
}

/// (2) RATE LIMITED: the group limit `{ widget_points: 50, per: minute }` counts the sum by its own name. A limit
/// is judged on settled counts (no `reserve:` setting exists on this engine), so the call that takes the minute's
/// widget_points past 50 completes, and the next call is answered 429 naming `widget_points`, with the wait to the
/// minute's roll, before the far end sees it.
#[test]
fn rate_limited_the_call_after_the_minutes_widget_points_cross_fifty_is_refused_naming_the_sum() {
    let far = FarEnd::start();
    let node = deployment(
        "gu-rate",
        &far,
        None,
        Some(format!("{{ {WIDGET_POINTS}: 50, per: minute }}").as_str()),
    )
    .boot();
    let key = mint(&node, "gu-rate", true);

    // The three calls are judged in one minute window: start early in a minute.
    if unix_now() % MINUTE_SECS > 20 {
        std::thread::sleep(Duration::from_secs(
            MINUTE_SECS - unix_now() % MINUTE_SECS + 1,
        ));
    }
    let window = unix_now() / MINUTE_SECS;

    let first = order(node.data, &key.token, 30);
    assert_eq!(first.status, 200, "30 of 50: {}", first.text());
    metered(&node, &key, 30);
    let crossing = order(node.data, &key.token, 30);
    assert_eq!(
        crossing.status,
        200,
        "30 settled of 50: admitted, and it crosses: {}",
        crossing.text()
    );
    metered(&node, &key, 60);

    let sent = unix_now();
    let refused = order(node.data, &key.token, 1);
    let answered = unix_now();
    assert_eq!(
        answered / MINUTE_SECS,
        window,
        "the calls ran past their minute window; the claim was not judged"
    );
    assert_eq!(
        refused.status,
        429,
        "60 settled of 50 in the minute: {}",
        refused.text()
    );
    assert!(
        refused
            .text()
            .contains(&format!("group '{CAPPED}': {WIDGET_POINTS} per minute")),
        "the refusal names the sum it ran out of: {}",
        refused.text()
    );
    let wait = retry_after(&refused);
    let to_roll = |unix: u64| MINUTE_SECS - unix % MINUTE_SECS;
    assert!(
        (to_roll(answered)..=to_roll(sent)).contains(&wait),
        "Retry-After is the seconds to the minute's roll: {wait} not within {}..={}",
        to_roll(answered),
        to_roll(sent)
    );
    assert_eq!(far.posts(), 2, "the refused call reached the far end");
}

/// (3) MONTHLY HARD BUDGET `{ budget: 50, of: widget_points, per: month }`: a call is held at the operator's estimate
/// ([`ESTIMATE`], 30, whatever its `x-widgets` says) at admission. One call in flight: a second is refused before the
/// far end sees it (60 of 50). The first settles at its own count (10). A call the far end fails settles nothing and
/// gives its hold back: the next call (10 settled + 30 held fits, which it could not if the failed hold were kept)
/// settles 20, and at 30 settled the next call is refused again (30 + 30 over 50).
#[test]
fn monthly_hard_budget_reserves_refuses_before_the_far_end_and_gives_a_failed_calls_hold_back() {
    let far = FarEnd::start();
    let node = deployment(
        "gu-budget",
        &far,
        None,
        Some(format!("{{ budget: 50, of: {WIDGET_POINTS}, per: month }}").as_str()),
    )
    .boot();
    let key = mint(&node, "gu-budget", true);

    // One in flight, held at the far end at the estimate (30 of 50): a second is refused on its own hold (60 of 50).
    far.hold();
    let (data, token) = (node.data, key.token.clone());
    let first = std::thread::spawn(move || order(data, &token, 10));
    far.reached(1);
    let second = order(node.data, &key.token, 10);
    assert_budget_refusal(&second);
    assert_eq!(
        far.posts(),
        1,
        "a second call reached the far end while {ESTIMATE} were held of 50"
    );
    far.release();
    let first = first.join().expect("the first call");
    assert_eq!(first.status, 200, "the held call of 10: {}", first.text());
    // The plane's LEDGER row is the call's total in millionths (10 * 1_000_000): it settles as 10 whole widgets.
    metered(&node, &key, 10);

    // A call the far end fails settles nothing and gives its hold back. Its admission waits for the first call's
    // hold to be given back after its counts posted (10 settled + 30 held fits 50); until then it is refused on that
    // hold, never sent.
    far.answer(400);
    let failed = admitted(&node, &key, 10, &far, 1);
    assert_eq!(
        failed.status,
        400,
        "the far end's failure: {}",
        failed.text()
    );
    assert_eq!(far.posts(), 2, "the failing call reached the far end once");

    // Its hold given back, the next call fits: 10 settled + 30 held = 40 of 50 (with the failed hold kept it would be
    // 70). It settles at its own count, 20.
    far.answer(200);
    let fits = admitted(&node, &key, 20, &far, 2);
    assert_eq!(
        fits.status,
        200,
        "a call with 10 settled and no hold left: {}",
        fits.text()
    );
    assert_eq!(far.posts(), 3, "the fitting call reached the far end once");
    metered(&node, &key, 30);

    // 30 settled: the next call's estimate does not fit (30 + 30 over 50), whatever it states.
    let over = order(node.data, &key.token, 1);
    assert_budget_refusal(&over);
    assert_eq!(
        far.posts(),
        3,
        "a call whose estimate does not fit reached the far end"
    );
}

/// The first answer to a call of `widgets` that the budget admits, retried while the only refusal is the budget's
/// own (a hold not yet given back), each refused attempt reaching no far end (`reached` calls so far). A hold that is
/// never given back fails at the wait's end.
fn admitted(node: &Node, key: &Key, widgets: u64, far: &FarEnd, reached: usize) -> Reply {
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = order(node.data, &key.token, widgets);
        if reply.status != BUDGET_STATUS {
            return reply;
        }
        assert_budget_refusal(&reply);
        assert_eq!(far.posts(), reached, "a refused call reached the far end");
        assert!(
            Instant::now() < deadline,
            "a call of {widgets} was never admitted: a hold was not given back: {}",
            reply.text()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// (5) METERED: the operator's metering view shows the unit by its own name, `widgets`, with the exact count the
/// plane reported, and no class under any name the plane did not declare.
#[test]
fn metered_the_usage_view_shows_widgets_by_name_with_the_exact_count() {
    let far = FarEnd::start();
    let node = deployment("gu-metered", &far, None, None).boot();
    let key = mint(&node, "gu-metered", false);

    let calls = [5_u64, 1, 13];
    for widgets in calls {
        let served = order(node.data, &key.token, widgets);
        assert_eq!(served.status, 200, "a call of {widgets}: {}", served.text());
    }
    let row = metered(&node, &key, calls.iter().sum());
    assert_eq!(
        row["requests"].as_u64(),
        Some(calls.len() as u64),
        "one metered request per call: {row}"
    );
    let classes = row["classes"]
        .as_object()
        .unwrap_or_else(|| panic!("the row carries its classes: {row}"));
    for (name, _) in classes.iter() {
        assert!(
            [WIDGETS, GADGETS].contains(&name),
            "the row names a class the plane never declared: {name} in {row}"
        );
    }
}

/// Every page of an admin list, followed by `next_cursor`.
fn every_item(node: &Node, path: &str) -> Vec<Value> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let at = match &cursor {
            Some(cursor) => format!("{path}?cursor={cursor}"),
            None => path.to_owned(),
        };
        let reply = node.operator("GET", &at, None);
        assert_eq!(reply.status, 200, "{at} reads: {}", reply.text());
        let page = reply.json();
        items.extend(
            page["items"]
                .as_array()
                .unwrap_or_else(|| panic!("{at} is a page of items: {page}"))
                .iter()
                .cloned(),
        );
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => return items,
        }
    }
}

/// The units the node lists for the widgets plane: its `/kinds` instance's declared billable classes, in order.
fn listed_units(node: &Node) -> Vec<String> {
    let kinds = every_item(node, "/api/v1/admin/kinds");
    let kind = kinds
        .iter()
        .find(|row| row["root_term"].as_str() == Some(ROOT_TERM))
        .and_then(|row| row["kind"].as_str())
        .unwrap_or_else(|| panic!("/kinds lists the plane of root term {ROOT_TERM}: {kinds:?}"))
        .to_owned();
    let instances = every_item(node, &format!("/api/v1/admin/kinds/{kind}/instances"));
    let [instance] = instances.as_slice() else {
        panic!("one instance of {kind}: {instances:?}");
    };
    let id = instance["id"]
        .as_str()
        .unwrap_or_else(|| panic!("an instance row states its id: {instance}"));
    let reply = node.operator(
        "GET",
        &format!("/api/v1/admin/kinds/{kind}/instances/{id}"),
        None,
    );
    assert_eq!(reply.status, 200, "the instance reads: {}", reply.text());
    let described = reply.json();
    described["runtime"]["plane"]["facts"]["billable_classes"]
        .as_array()
        .unwrap_or_else(|| panic!("the instance lists its plane's classes: {described}"))
        .iter()
        .map(|row| {
            row["class"]
                .as_str()
                .unwrap_or_else(|| panic!("a class row names its class: {row}"))
                .to_owned()
        })
        .collect()
}

/// `--validate` of the widgets deployment with the rate card's units `units` and the group limit `limit`.
fn judged(tag: &str, units: &str, limit: Option<&str>) -> (bool, String) {
    deployment(tag, &FarEnd::start(), Some(units), limit).validate()
}

/// (6) THREE SURFACES, ONE NAME SET: every unit the node lists for the widgets plane (`/kinds`) is accepted by the
/// rate card, by a limit and by a budget naming it, and a made-up name is refused by all three, each refusal naming
/// it. The listed set and the registry's whole list (the budget refusal prints it) are printed.
#[test]
fn three_surfaces_accept_every_listed_unit_and_refuse_a_made_up_one() {
    let far = FarEnd::start();
    let node = deployment("gu-names", &far, None, None).boot();
    let listed = listed_units(&node);
    drop(node);
    println!(
        "the units /kinds lists for {ROOT_TERM}: {listed:?} (no admin view lists a plane's sums)"
    );
    assert_eq!(
        listed,
        [WIDGETS, GADGETS],
        "the node lists the plane's two classes"
    );

    for name in &listed {
        // The rate card prices every class (a present rate card is complete), the named one above 0.
        let units = listed
            .iter()
            .map(|class| {
                let price = if class == name { WIDGET_MICROS } else { 0 };
                format!("{class}: {price}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        for (surface, units, limit) in [
            ("rate card", format!("{{ {units} }}"), None),
            (
                "limit",
                format!("{{ {units} }}"),
                Some(format!("{{ {name}: 50, per: minute }}")),
            ),
            (
                "budget",
                format!("{{ {units} }}"),
                Some(format!("{{ budget: 50, of: {name}, per: month }}")),
            ),
        ] {
            let (ok, out) = judged(&format!("gu-accept-{name}"), &units, limit.as_deref());
            assert!(ok, "the {surface} naming `{name}` is accepted:\n{out}");
        }
    }

    let priced = format!("{{ {WIDGETS}: {WIDGET_MICROS}, {GADGETS}: 0 }}");
    let priced_and_made_up =
        format!("{{ {WIDGETS}: {WIDGET_MICROS}, {GADGETS}: 0, {MADE_UP}: 1 }}");
    let refusals = [
        (
            "rate card",
            judged("gu-refuse-rate", &priced_and_made_up, None),
        ),
        (
            "limit",
            judged(
                "gu-refuse-limit",
                &priced,
                Some(format!("{{ {MADE_UP}: 50, per: minute }}").as_str()),
            ),
        ),
        (
            "budget",
            judged(
                "gu-refuse-budget",
                &priced,
                Some(format!("{{ budget: 50, of: {MADE_UP}, per: month }}").as_str()),
            ),
        ),
    ];
    for (surface, (ok, out)) in &refusals {
        assert!(!ok, "the {surface} naming `{MADE_UP}` is refused:\n{out}");
        assert!(
            out.contains(MADE_UP),
            "the {surface}'s refusal names `{MADE_UP}`:\n{out}"
        );
    }

    // The registry's one list, as the budget refusal prints it: every unit any admitted plane ledgers, the sum
    // included. A coded refusal ends `<detail>. See <docs link>` (busbar-contract `Diagnostic::coded`):
    // the list ends at that sentence's period, which is no part of the last name.
    let (_, budget) = &refusals[2].1;
    let marker = format!("`{MADE_UP}` is not a unit any admitted plane ledgers; the units are: ");
    let list = budget
        .split_once(marker.as_str())
        .map(|(_, rest)| rest.lines().next().unwrap_or(""))
        .map(|line| {
            let sentence = line.split_once(". See ").map_or(line, |(list, _)| list);
            sentence.strip_suffix('.').unwrap_or(sentence)
        })
        .unwrap_or_else(|| panic!("the budget refusal lists the units:\n{budget}"));
    let names: Vec<&str> = list
        .split(", ")
        .map(|name| name.split_whitespace().next().unwrap_or(""))
        .collect();
    println!("the registry's units on this node: {names:?}");
    for unit in [WIDGETS, GADGETS, WIDGET_POINTS] {
        assert!(
            names.contains(&unit),
            "the registry lists `{unit}`: {names:?}"
        );
    }
}

/// The core crates claim (7) reads, relative to this package's manifest.
const CORE_CRATES: [&str; 7] = [
    "busbar-errors",
    "busbar-core",
    "busbar-admin",
    "busbar-config",
    "busbar-host",
    "busbar-engine",
    "busbar-contract",
];

/// Whether `path` is test code by its path alone, as the boundary checker skips it: a file whose stem is `tests`,
/// ends in `_tests` or starts with `test_`, or any file under a `tests/` or `test_support/` directory (`path` is
/// taken below `crates/`).
fn test_path(path: &std::path::Path) -> bool {
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("");
    stem == "tests"
        || stem.ends_with("_tests")
        || stem.starts_with("test_")
        || path.parent().is_some_and(|dir| {
            dir.components()
                .any(|part| matches!(part.as_os_str().to_str(), Some("tests" | "test_support")))
        })
}

/// A Rust source cut at its first inline test module: the first line that starts a `#[cfg(test)]` attribute whose
/// next item (past further attributes, doc comments and blank lines) is a `mod`.
fn before_test_module(text: &str) -> &str {
    let lines: Vec<(usize, &str)> = text
        .split_inclusive('\n')
        .scan(0, |at, line| {
            let start = *at;
            *at += line.len();
            Some((start, line))
        })
        .collect();
    for (nth, (start, line)) in lines.iter().enumerate() {
        if !line.trim_start().starts_with("#[cfg(test)]") {
            continue;
        }
        let item = lines[nth + 1..]
            .iter()
            .map(|(_, line)| line.trim())
            .find(|line| !line.is_empty() && !line.starts_with("#[") && !line.starts_with("//"));
        let is_mod = item.is_some_and(|item| {
            let item = item
                .strip_prefix("pub(crate) ")
                .or_else(|| item.strip_prefix("pub(super) "))
                .or_else(|| item.strip_prefix("pub "))
                .unwrap_or(item);
            item.starts_with("mod ")
        });
        if is_mod {
            return &text[..*start];
        }
    }
    text
}

/// Every file under `dir`, depth first.
fn files_under(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{} reads: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// (7) SOURCE: no NON-TEST source of core names `widget` (any case): core holds no word of the fixture, so
/// everything it did above it did from the image and the document. Every file under crates/busbar-kernel,
/// busbar-contract, busbar-core-admin, busbar-ports and plugin-loader is read at test time. Test code is skipped as
/// the boundary checker skips it, approximated simply: by path (a file whose stem is `tests`, `*_tests` or
/// `test_*`, and everything under a `tests/` or `test_support/` directory), and in a Rust source by cutting the
/// file at the first line that starts a `#[cfg(test)]` attribute followed by a `mod` item (everything after it is
/// treated as test code, so a non-test item placed after an inline test module is not read). Nothing else is
/// skipped. Core's own tests name the fixture's words by design (the test-fixture naming rule), so they are not
/// read.
#[test]
fn source_no_non_test_core_file_names_widget() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let mut read = 0usize;
    let mut naming = Vec::new();
    for name in CORE_CRATES {
        let mut files = Vec::new();
        files_under(&root.join(name), &mut files);
        assert!(!files.is_empty(), "crates/{name} has files");
        for path in files {
            if test_path(path.strip_prefix(&root).unwrap_or(&path)) {
                continue;
            }
            let bytes =
                std::fs::read(&path).unwrap_or_else(|e| panic!("{} reads: {e}", path.display()));
            let text = String::from_utf8_lossy(&bytes);
            let source = if path.extension().is_some_and(|ext| ext == "rs") {
                before_test_module(&text)
            } else {
                &*text
            };
            read += 1;
            if source.to_ascii_lowercase().contains("widget") {
                naming.push(path.display().to_string());
            }
        }
    }
    println!("non-test core files read: {read}");
    assert!(read > 0, "core's sources were read");
    assert!(
        naming.is_empty(),
        "non-test core source names `widget`: {naming:#?}"
    );
}
