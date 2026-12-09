// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DATA-PUSH-HELD-TARGET: a verified caller sets a held push target (core keeps the address and the sealed
//! credential); a DATA unit's held PUSH names only the target's reference and its task, and core delivers the
//! plane's body to the address that caller registered, with the credential that caller gave.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::records::VirtualKey;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::fail::refused::{
    R_AUTH_REQUIRED, R_DENIED, R_INVALID, R_NOT_FOUND, R_RATE_LIMITED,
};
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::plane::tag as plane;
use busbar_plugin_sdk::plane::{DEST_ALLOWED, DEST_INTERNAL};
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use tracing_subscriber::layer::SubscriberExt as _;

use super::held::{self, AuditSink, Refusal, Setter};
use super::tests::caller;
use super::{ConnectorPushSink, StorePushQueue};
use crate::audit::auditlog::AuditRowInput;
use crate::host_services::Standing;
use crate::persistence::scoped::ScopedStore;
use crate::plane_driver::port_fetch::{PlaneFetch, PlaneFetchReply, PlaneFetchRequest};
use crate::retry::{PortError, Retry, RetryPolicy, RetrySite};

/// The planted credential: it must ride the delivery's `authorization` and appear nowhere else.
const MARKER: &str = "held-marker-5b7e1c";
/// The caller's webhook, its query kept sealed with the credential.
const HOOK: &str = "https://hook.example/cb?sig=held-marker-5b7e1c";
/// The signing secret the custody key is derived from.
const KEY: [u8; 32] = [7; 32];

const START: u64 = 1_800_000_000;

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(START) };
}

/// UNIX milliseconds; these tests step it in whole seconds.
fn clock() -> u64 {
    NOW.with(Cell::get) * 1000
}

fn advance(s: u64) {
    NOW.with(|cell| cell.set(cell.get() + s));
}

/// Never retries: a held delivery that fails is dropped at once.
struct Once_;

impl RetryPolicy for Once_ {
    fn next(&self, _site: RetrySite, _attempt: u32, _err: &PortError) -> Retry {
        Retry::Stop
    }
}

/// The verified caller who sets the target.
fn alice() -> Setter<'static> {
    Setter {
        subject: "alice",
        key_id: "key-alice",
    }
}

/// A standing re-check whose answer the test flips: `revoked` = the key no longer stands.
fn standing(revoked: &Arc<AtomicBool>) -> Standing {
    let revoked = Arc::clone(revoked);
    Arc::new(move |key: &Arc<VirtualKey>, _now: u64| {
        (!revoked.load(Ordering::SeqCst)).then(|| Arc::clone(key))
    })
}

/// The audit rows the held targets wrote.
#[derive(Clone, Default)]
struct Rows(Arc<Mutex<Vec<AuditRowInput>>>);

impl Rows {
    fn sink(&self) -> AuditSink {
        let rows = Arc::clone(&self.0);
        Arc::new(move |row| rows.lock().unwrap().push(row))
    }

    fn actions(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|row| row.action.clone())
            .collect()
    }

    fn text(&self) -> String {
        format!("{:?}", self.0.lock().unwrap())
    }
}

async fn queue_on(
    store: Arc<crate::persistence::facade::CoreStore>,
    revoked: &Arc<AtomicBool>,
    rows: &Rows,
) -> StorePushQueue {
    StorePushQueue::with_clock(store, Arc::new(Once_), clock)
        .with_custody(Some(&KEY), Some(standing(revoked)))
        .with_audit(rows.sink())
}

async fn queue(revoked: &Arc<AtomicBool>, rows: &Rows) -> StorePushQueue {
    queue_on(crate::real_store::core().await, revoked, rows).await
}

/// A PUSH_TARGET set tail: POST to `url` for `task`, with the caller's credential and a content type.
fn set(url: &str, task: &str) -> Vec<u8> {
    let mut recs = Reply::new();
    recs.put_text(tag::H_METHOD, "POST").unwrap();
    recs.put_text(plane::PUSH_URL, url).unwrap();
    recs.put_text(plane::PUSH_REF, task).unwrap();
    recs.put_pair(tag::PAIR, "content-type", b"application/json")
        .unwrap();
    recs.put_pair(
        tag::PAIR,
        "authorization",
        format!("Bearer {MARKER}").as_bytes(),
    )
    .unwrap();
    recs.as_bytes().to_vec()
}

/// A PUSH_TARGET delete tail for `task`.
fn delete(task: &str) -> Vec<u8> {
    let mut recs = Reply::new();
    recs.put_text(plane::PUSH_REF, task).unwrap();
    recs.as_bytes().to_vec()
}

/// A held PUSH tail: PUSH_REF (the target's reference, a dot, its task), the plane's body.
fn held_push(reference: &str, task: &str, body: &[u8]) -> Vec<u8> {
    let mut recs = Reply::new();
    recs.put_text(plane::PUSH_REF, &format!("{reference}.{task}"))
        .unwrap();
    recs.put(plane::BODY, body).unwrap();
    recs.as_bytes().to_vec()
}

/// One fetch the sink made: method, url, headers, body.
type Made = (String, String, Vec<(String, Vec<u8>)>, Vec<u8>);

/// The caller's webhook behind the real connector sink: answers every fetch `status` and keeps what it saw.
struct Hook {
    status: u16,
    seen: Mutex<Vec<Made>>,
    calls: AtomicU32,
}

impl Hook {
    fn answering(status: u16) -> Arc<Self> {
        Arc::new(Self {
            status,
            seen: Mutex::default(),
            calls: AtomicU32::new(0),
        })
    }

    fn sink(self: &Arc<Self>) -> ConnectorPushSink {
        let me = Arc::clone(self);
        ConnectorPushSink::new(Arc::new(PlaneFetch::new(move |who, request| {
            let me = Arc::clone(&me);
            Box::pin(async move { me.fetch(who, request).await })
        })))
    }

    fn fetch<'a>(
        &'a self,
        _who: &'a Caller<'_>,
        request: PlaneFetchRequest<'a>,
    ) -> BoxFut<'a, Result<PlaneFetchReply, PortError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let headers = request
            .headers
            .into_iter()
            .map(|rec| {
                let (name, value) = rec.unwrap().pair().unwrap();
                (name.to_owned(), value.to_vec())
            })
            .collect();
        self.seen.lock().unwrap().push((
            request.method.to_owned(),
            request.url.to_owned(),
            headers,
            request.body.to_vec(),
        ));
        let status = self.status;
        Box::pin(async move {
            Ok(PlaneFetchReply {
                status,
                headers: Vec::new(),
                body: SecureVec::zeroed(0),
            })
        })
    }

    fn calls(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
}

/// Every raw stored byte of `who`'s targets and queued pushes.
async fn stored(q: &StorePushQueue, who: &Caller<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    for schema in [held::TARGETS, super::PUSHES] {
        let records = ScopedStore::host_private(
            Arc::clone(q.store()),
            &crate::plugin_records::store::label(who),
            [schema.to_string()],
        )
        .unwrap();
        let page = records.page(schema, &[], None).await.unwrap();
        let seal = crate::seal::lend();
        for (key, raw) in page.rows {
            out.extend_from_slice(&key);
            out.extend_from_slice(raw.expose(&seal));
        }
    }
    out
}

/// Every formatted field of every tracing event, as text.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<String>>);

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Lines {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut line = String::new();
        event.record(&mut Fields(&mut line));
        let mut all = self.0.lock().unwrap();
        all.push_str(&line);
        all.push('\n');
    }
}

/// Design point 9 (the note's second red test): a held PUSH to a held target is delivered once, to the
/// address the verified caller set (its query restored), with that caller's credential, the plane's body,
/// and nothing the plane stated beyond the reference and the task.
#[tokio::test]
async fn a_held_push_is_delivered_once_to_the_set_address_with_the_sealed_credential() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("busbar-plane-a2a", "agents-held-1", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            3600,
            &set(HOOK, "task-1"),
            DEST_ALLOWED,
        )
        .await
        .expect("the verified caller's target is held");
    assert_eq!(
        reference.len(),
        32,
        "a 128-bit reference, as hex: {reference}"
    );
    assert!(
        reference.bytes().all(|b| b.is_ascii_hexdigit()) && !reference.contains("task"),
        "the reference is random, never derived from the task: {reference}"
    );
    let table = q.held_table(&who);
    assert_eq!(
        table.admit(&held_push(&reference, "task-1", b"{\"n\":1}")),
        Ok(())
    );
    let hook = Hook::answering(200);
    let round = q.deliver_due(&who, &hook.sink()).await.unwrap();
    assert_eq!(round.delivered, 1);
    assert!(
        round.finished.is_empty(),
        "a held delivery is counted, never one audit row per delivery: {round:?}"
    );
    let seen = hook.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "one delivery: {seen:?}");
    let (method, url, headers, body) = &seen[0];
    assert_eq!(method, "POST");
    assert_eq!(
        url, HOOK,
        "the set address, its query restored from custody"
    );
    assert!(
        headers.iter().any(|(name, value)| name == "authorization"
            && value.as_slice() == format!("Bearer {MARKER}").as_bytes()),
        "the caller's credential rides the delivery: {headers:?}"
    );
    assert_eq!(body.as_slice(), b"{\"n\":1}");
    assert_eq!(table.delivered(), 1, "the delivery is counted");
    advance(1);
    assert_eq!(
        q.deliver_due(&who, &hook.sink()).await.unwrap().delivered,
        0
    );
    assert_eq!(hook.calls(), 1, "delivered once");
    assert_eq!(
        rows.actions(),
        ["plane_push_target_set"],
        "one row for the SET"
    );
}

/// Design point 1: a reference of another instance, an unknown reference, a malformed one and an expired one
/// are refused alike (one answer, one code), so a reference cannot be probed; nothing is queued for any.
#[tokio::test]
async fn an_unknown_an_expired_and_another_instances_reference_are_refused_alike() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-alike", 1);
    let other = caller("p", "held-alike-other", 1);
    let reference = q
        .set_target(&who, Some(&alice()), 60, &set(HOOK, "task-2"), DEST_ALLOWED)
        .await
        .unwrap();
    let refused = |refusal: Result<(), Refusal>| refusal.map_err(Refusal::status);
    assert_eq!(
        refused(
            q.held_table(&other)
                .admit(&held_push(&reference, "task-2", b"{}"))
        ),
        Err(R_NOT_FOUND),
        "another instance's reference"
    );
    assert_eq!(
        refused(q.held_table(&who).admit(&held_push(
            "00000000000000000000000000000000",
            "task-2",
            b"{}"
        ))),
        Err(R_NOT_FOUND),
        "an unknown reference"
    );
    assert_eq!(
        refused(
            q.held_table(&who)
                .admit(&held_push("not-a-ref", "task-2", b"{}"))
        ),
        Err(R_NOT_FOUND),
        "a malformed reference"
    );
    advance(61);
    assert_eq!(
        refused(
            q.held_table(&who)
                .admit(&held_push(&reference, "task-2", b"{}"))
        ),
        Err(R_NOT_FOUND),
        "an expired reference"
    );
    assert_eq!(q.held_table(&who).pending(), 0, "nothing is queued");
    let hook = Hook::answering(200);
    assert_eq!(
        q.deliver_due(&who, &hook.sink()).await.unwrap().delivered,
        0
    );
    assert_eq!(hook.calls(), 0);
}

/// Design points 1 and 9: a held PUSH whose task is not the one its target was set for is refused (its own
/// code), and nothing is delivered.
#[tokio::test]
async fn a_held_push_naming_another_task_is_refused() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-mismatch", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-3"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    assert_eq!(
        table.admit(&held_push(&reference, "task-other", b"{}")),
        Err(Refusal::Mismatch)
    );
    assert_eq!(Refusal::Mismatch.status(), R_DENIED);
    let hook = Hook::answering(200);
    assert_eq!(
        q.deliver_due(&who, &hook.sink()).await.unwrap().delivered,
        0
    );
    assert_eq!(hook.calls(), 0);
}

/// Design point 9: a second SET for one task replaces the first (one `replaced` row), and the old reference
/// is dead; a DELETE removes the target (one `deleted` row) and its reference is dead too. Design point 7: the
/// two held pushes on a dead reference are refusals, audited rate-limited: one `plane_push_held_refused` row
/// in the window (the first, `x1`), never one per refusal.
#[tokio::test]
async fn a_second_set_for_one_task_replaces_it_and_the_old_reference_is_dead() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-replace", 1);
    let first = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-4"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let second = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set("https://hook.example/second", "task-4"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    assert_ne!(first, second);
    let table = q.held_table(&who);
    assert_eq!(table.live(), 1, "one target per task");
    assert_eq!(
        table.admit(&held_push(&first, "task-4", b"{}")),
        Err(Refusal::Unknown),
        "the replaced reference is dead"
    );
    assert_eq!(table.admit(&held_push(&second, "task-4", b"{}")), Ok(()));
    let hook = Hook::answering(200);
    assert_eq!(
        q.deliver_due(&who, &hook.sink()).await.unwrap().delivered,
        1
    );
    assert_eq!(
        hook.seen.lock().unwrap()[0].1,
        "https://hook.example/second"
    );
    q.delete_target(&who, Some(&alice()), &delete("task-4"))
        .await
        .unwrap();
    assert_eq!(
        table.admit(&held_push(&second, "task-4", b"{}")),
        Err(Refusal::Unknown),
        "the deleted reference is dead"
    );
    assert_eq!(
        rows.actions(),
        [
            "plane_push_target_set",
            "plane_push_target_replaced",
            "plane_push_held_refused",
            "plane_push_target_deleted"
        ],
        "SET, replace and DELETE each write one row; the two dead-reference refusals write one, rate-limited"
    );
    assert_eq!(
        rows.0.lock().unwrap()[2].message,
        "unknown_reference x1",
        "the refused row names the refusal and its count, nothing of the request"
    );
}

/// Design point 5: a target whose subject no longer stands (revoked, disabled, erased) delivers nothing, and
/// its targets are removed.
#[tokio::test]
async fn a_target_whose_subject_no_longer_stands_delivers_nothing_and_is_removed() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-revoked", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-5"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    assert_eq!(table.admit(&held_push(&reference, "task-5", b"{}")), Ok(()));
    revoked.store(true, Ordering::SeqCst);
    let hook = Hook::answering(200);
    let round = q.deliver_due(&who, &hook.sink()).await.unwrap();
    assert_eq!(round.delivered, 0);
    assert_eq!(
        hook.calls(),
        0,
        "a subject that no longer stands delivers nothing"
    );
    assert_eq!(table.live(), 0, "its targets are removed");
    assert_eq!(
        table.admit(&held_push(&reference, "task-5", b"{}")),
        Err(Refusal::Unknown)
    );
    assert!(
        rows.actions()
            .iter()
            .any(|action| action == "plane_push_target_removed"),
        "{:?}",
        rows.actions()
    );
}

/// Design points 3 and 9: the credential (and the address's query, kept with it) appears in no log line, no
/// audit row, no stored row and no refusal; it rides only the delivery itself.
#[tokio::test]
async fn the_credential_appears_in_no_log_line_row_or_refusal() {
    let lines = Lines::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-marker", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-6"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    let mut refusals = Vec::new();
    refusals.push(format!(
        "{:?}",
        table.admit(&held_push(&reference, "task-wrong", b"{}"))
    ));
    refusals.push(format!(
        "{:?}",
        q.set_target(
            &who,
            Some(&alice()),
            600,
            &set(&format!("https://user:{MARKER}@hook.example/cb"), "task-7"),
            DEST_ALLOWED
        )
        .await
    ));
    refusals.push(format!(
        "{:?}",
        q.set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-8"),
            DEST_INTERNAL
        )
        .await
    ));
    assert_eq!(table.admit(&held_push(&reference, "task-6", b"{}")), Ok(()));
    let hook = Hook::answering(503);
    q.deliver_due(&who, &hook.sink()).await.unwrap();
    assert!(
        format!("{:?}", hook.seen.lock().unwrap()).contains(MARKER),
        "the control: the delivery carried the planted credential"
    );
    let stored = stored(&q, &who).await;
    assert!(
        !stored.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
        "a stored row carries the credential in the clear"
    );
    for (what, text) in [
        ("a log line", lines.0.lock().unwrap().clone()),
        ("an audit row", rows.text()),
        ("a refusal", refusals.join("\n")),
    ] {
        assert!(
            !text.contains(MARKER),
            "{what} carries the credential: {text}"
        );
    }
}

/// Design point 6 and 9: N callbacks on one reference leave a bounded number of deliveries (the per-reference
/// rate) and a bounded number of audit rows (refusals are counted, reported at most once a window).
#[tokio::test]
async fn n_callbacks_on_one_reference_leave_a_bounded_number_of_deliveries_and_rows() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-flood", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-9"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    let push = held_push(&reference, "task-9", b"{}");
    let taken = (0..500).filter(|_| table.admit(&push).is_ok()).count();
    assert_eq!(
        taken,
        held::PER_WINDOW as usize,
        "the per-reference rate bounds what is taken"
    );
    assert_eq!(
        table.admit(&push).map_err(Refusal::status),
        Err(R_RATE_LIMITED)
    );
    let hook = Hook::answering(200);
    let mut delivered = 0;
    for _ in 0..4 {
        delivered += q.deliver_due(&who, &hook.sink()).await.unwrap().delivered;
    }
    assert_eq!(delivered as usize, taken);
    assert_eq!(hook.calls() as usize, taken);
    assert!(
        rows.actions().len() <= 2,
        "one SET row and at most one counted refusal row: {:?}",
        rows.actions()
    );
    let body_max = vec![b'x'; held::BODY_MAX + 1];
    assert_eq!(
        table.admit(&held_push(&reference, "task-9", &body_max)),
        Err(Refusal::OverCap),
        "a body past its cap"
    );
}

/// Design point 2: the DATA unit's held PUSH is resolved in memory. With the store hung, it is taken at once
/// and held in memory for the instance's worker; the worker writes the batch later, off the request.
#[tokio::test]
async fn a_held_push_takes_no_store_round_trip() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    backend.now.store(START, Ordering::SeqCst);
    let store = Arc::new(attach(Arc::clone(&backend)).await);
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue_on(store, &revoked, &rows).await;
    let who = caller("p", "held-no-store", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-10"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    backend.hang.store(true, Ordering::SeqCst);
    // A synchronous answer: there is no store call it could wait on.
    assert_eq!(
        table.admit(&held_push(&reference, "task-10", b"{}")),
        Ok(())
    );
    assert_eq!(table.pending(), 1, "held in memory for the worker");
    let hook = Hook::answering(200);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            q.deliver_due(&who, &hook.sink())
        )
        .await
        .is_err(),
        "the store write is the worker's, which waits on the hung store"
    );
}

/// Design points 3, 4, 5 and 6: a SET is refused for an address that is not `https`, one with userinfo, one the
/// destination judge refuses, a zero ttl, a setter with no verified standing subject, and past the per-subject
/// cap of live targets.
#[tokio::test]
async fn a_set_is_refused_for_a_bad_address_no_expiry_no_standing_subject_or_over_its_cap() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-set-refused", 1);
    let status = |r: Result<Box<str>, Refusal>| r.map(|_| ()).map_err(Refusal::status);
    assert_eq!(
        status(
            q.set_target(
                &who,
                Some(&alice()),
                600,
                &set("http://hook.example/cb", "t"),
                DEST_ALLOWED
            )
            .await
        ),
        Err(R_DENIED),
        "plaintext"
    );
    assert_eq!(
        status(
            q.set_target(
                &who,
                Some(&alice()),
                600,
                &set("https://u:p@hook.example/cb", "t"),
                DEST_ALLOWED
            )
            .await
        ),
        Err(R_DENIED),
        "userinfo"
    );
    assert_eq!(
        status(
            q.set_target(&who, Some(&alice()), 600, &set(HOOK, "t"), DEST_INTERNAL)
                .await
        ),
        Err(R_DENIED),
        "the judge's refusal"
    );
    assert_eq!(
        status(
            q.set_target(&who, Some(&alice()), 0, &set(HOOK, "t"), DEST_ALLOWED)
                .await
        ),
        Err(R_INVALID),
        "no expiry"
    );
    assert_eq!(
        status(
            q.set_target(&who, None, 600, &set(HOOK, "t"), DEST_ALLOWED)
                .await
        ),
        Err(R_AUTH_REQUIRED),
        "no verified subject"
    );
    revoked.store(true, Ordering::SeqCst);
    assert_eq!(
        status(
            q.set_target(&who, Some(&alice()), 600, &set(HOOK, "t"), DEST_ALLOWED)
                .await
        ),
        Err(R_AUTH_REQUIRED),
        "a subject that no longer stands"
    );
    revoked.store(false, Ordering::SeqCst);
    for n in 0..held::PER_SUBJECT {
        q.set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, &format!("cap-{n}")),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        status(
            q.set_target(
                &who,
                Some(&alice()),
                600,
                &set(HOOK, "cap-over"),
                DEST_ALLOWED
            )
            .await
        ),
        Err(R_RATE_LIMITED),
        "past the per-subject cap"
    );
    assert_eq!(q.held_table(&who).live(), held::PER_SUBJECT);
}

/// Design point 2: a reference this node has not learned yet is a retryable refusal (never a store read on the
/// request); the cold path's refresh loads what another node (or the previous process) set, and it delivers.
#[tokio::test]
async fn a_node_learns_another_nodes_targets_from_the_cold_path() {
    let store = crate::real_store::core().await;
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let setter = queue_on(Arc::clone(&store), &revoked, &rows).await;
    let other = queue_on(store, &revoked, &rows).await;
    let who = caller("p", "held-two-nodes", 1);
    let reference = setter
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-11"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = other.held_table(&who);
    assert_eq!(
        table.admit(&held_push(&reference, "task-11", b"{}")),
        Err(Refusal::Unknown),
        "not learned yet: refused, retryable"
    );
    assert_eq!(other.refresh_targets(&who).await.unwrap(), 1);
    assert_eq!(
        table.admit(&held_push(&reference, "task-11", b"{}")),
        Ok(())
    );
    let hook = Hook::answering(200);
    assert_eq!(
        other
            .deliver_due(&who, &hook.sink())
            .await
            .unwrap()
            .delivered,
        1
    );
    assert_eq!(
        hook.seen.lock().unwrap()[0].1,
        HOOK,
        "the credential opened on the other node"
    );
}

/// Design point 5: the cold path's refresh judges every held target's subject; one that no longer stands loses
/// its targets with no callback and no delivery attempt, one DELETE row each; a standing subject's target stays.
#[tokio::test]
async fn a_refresh_removes_the_targets_of_a_subject_that_no_longer_stands_and_keeps_the_rest() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-sweep", 1);
    let gone = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-a"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    assert_eq!(table.live(), 1);
    revoked.store(true, Ordering::SeqCst);
    let before = rows.actions().len();
    assert_eq!(q.refresh_targets(&who).await.unwrap(), 0);
    assert_eq!(table.live(), 0, "removed by the refresh alone");
    assert_eq!(
        table.admit(&held_push(&gone, "task-a", b"{}")),
        Err(Refusal::Unknown),
        "refused as unknown before any delivery attempt"
    );
    let removed = rows.actions()[before..]
        .iter()
        .filter(|action| *action == "plane_push_target_removed")
        .count();
    assert_eq!(
        removed,
        1,
        "one DELETE row per target: {:?}",
        rows.actions()
    );
    // The durable row is gone too: a later refresh does not bring it back.
    assert_eq!(q.refresh_targets(&who).await.unwrap(), 0);

    revoked.store(false, Ordering::SeqCst);
    let kept = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-b"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    assert_eq!(q.refresh_targets(&who).await.unwrap(), 1);
    assert_eq!(
        table.admit(&held_push(&kept, "task-b", b"{}")),
        Ok(()),
        "a standing subject's target stays"
    );
}

/// A copy of `raw` with the first occurrence of `from` replaced by `to` (same length, so the framing holds).
fn rewritten(raw: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let at = raw
        .windows(from.len())
        .position(|w| w == from)
        .expect("the stored row names the field in clear");
    let mut out = raw.to_vec();
    out[at..at + to.len()].copy_from_slice(to);
    out
}

/// Designer 2A B1: the stored row is authenticated whole. A writer of the store who rewrites a held row's clear
/// fields (the host it is delivered to, the subject it runs as, its expiry) has a row no node opens: the
/// refresh refuses it (counted, audited, never loaded), its reference is unknown, and nothing is dialled.
#[tokio::test]
async fn a_held_row_rewritten_in_the_store_does_not_open_and_nothing_is_dialled() {
    enum Field {
        Host,
        Subject,
        Expiry,
    }
    for (name, field) in [
        ("held-tamper-host", Field::Host),
        ("held-tamper-subject", Field::Subject),
        ("held-tamper-expiry", Field::Expiry),
    ] {
        let store = crate::real_store::core().await;
        let revoked = Arc::new(AtomicBool::new(false));
        let rows = Rows::default();
        let setter = queue_on(Arc::clone(&store), &revoked, &Rows::default()).await;
        let other = queue_on(store, &revoked, &rows).await;
        let who = caller("p", name, 1);
        let reference = setter
            .set_target(
                &who,
                Some(&alice()),
                600,
                &set(HOOK, "task-t"),
                DEST_ALLOWED,
            )
            .await
            .unwrap();
        let records = ScopedStore::host_private(
            Arc::clone(setter.store()),
            &crate::plugin_records::store::label(&who),
            [held::TARGETS.to_string()],
        )
        .unwrap();
        let page = records.page(held::TARGETS, &[], None).await.unwrap();
        assert_eq!(page.rows.len(), 1);
        let (key, raw) = &page.rows[0];
        let raw = {
            let seal = crate::seal::lend();
            raw.expose(&seal).to_vec()
        };
        let tampered = match field {
            Field::Host => rewritten(&raw, b"hook.example", b"evil.example"),
            Field::Subject => rewritten(&raw, b"alice", b"bobby"),
            Field::Expiry => {
                let mut out = raw.clone();
                let at = u64::from_be_bytes(out[1..9].try_into().unwrap());
                out[1..9].copy_from_slice(&(at + 86_400_000).to_be_bytes());
                out
            }
        };
        records
            .put(held::TARGETS, key, busbar_contract::Secret::new(tampered))
            .await
            .unwrap();
        assert_eq!(
            other.refresh_targets(&who).await.unwrap(),
            0,
            "{name}: a rewritten row is not loaded"
        );
        let table = other.held_table(&who);
        assert_eq!(
            table.admit(&held_push(&reference, "task-t", b"{}")),
            Err(Refusal::Unknown),
            "{name}: its reference is unknown"
        );
        let hook = Hook::answering(200);
        other.deliver_due(&who, &hook.sink()).await.unwrap();
        assert_eq!(hook.calls(), 0, "{name}: nothing is dialled");
        assert!(
            rows.actions()
                .iter()
                .any(|action| action == "plane_push_target_unopened"),
            "{name}: the refused row is audited: {:?}",
            rows.actions()
        );
    }
}

/// Designer 2A L2' (binding; amends L2): a stored row of this build's version or an earlier one that does not
/// open (its MAC fails: rewritten in the store; or it states an earlier version than this build's) is
/// counted and audited and never loaded. While its stated expiry can be live it may be another node's, so
/// it is KEPT; once that expiry has passed it is live for no node and is DELETED (conditionally, on the
/// exact bytes read). A later refresh finds nothing.
#[tokio::test]
async fn a_held_row_that_does_not_open_is_audited_kept_while_it_can_be_live_then_deleted() {
    for (name, old_version) in [
        ("held-unopened-mac", false),
        ("held-unopened-version", true),
    ] {
        let store = crate::real_store::core().await;
        let revoked = Arc::new(AtomicBool::new(false));
        let rows = Rows::default();
        let setter = queue_on(Arc::clone(&store), &revoked, &Rows::default()).await;
        let other = queue_on(store, &revoked, &rows).await;
        let who = caller("p", name, 1);
        setter
            .set_target(
                &who,
                Some(&alice()),
                600,
                &set(HOOK, "task-u"),
                DEST_ALLOWED,
            )
            .await
            .unwrap();
        let records = ScopedStore::host_private(
            Arc::clone(setter.store()),
            &crate::plugin_records::store::label(&who),
            [held::TARGETS.to_string()],
        )
        .unwrap();
        let page = records.page(held::TARGETS, &[], None).await.unwrap();
        assert_eq!(page.rows.len(), 1);
        let (key, raw) = &page.rows[0];
        let raw = {
            let seal = crate::seal::lend();
            raw.expose(&seal).to_vec()
        };
        let unopened = if old_version {
            let mut out = raw.clone();
            out[0] = held::ROW_VERSION - 1;
            out
        } else {
            rewritten(&raw, b"hook.example", b"evil.example")
        };
        records
            .put(held::TARGETS, key, busbar_contract::Secret::new(unopened))
            .await
            .unwrap();
        assert_eq!(
            other.refresh_targets(&who).await.unwrap(),
            0,
            "{name}: the row is not loaded"
        );
        assert_eq!(
            rows.actions()
                .iter()
                .filter(|action| *action == "plane_push_target_unopened")
                .count(),
            1,
            "{name}: counted and audited once: {:?}",
            rows.actions()
        );
        assert_eq!(
            target_rows(&records).await.len(),
            1,
            "{name}: its stated expiry is live: another node may hold it, so it is kept"
        );
        advance(601);
        assert_eq!(other.refresh_targets(&who).await.unwrap(), 0);
        assert!(
            target_rows(&records).await.is_empty(),
            "{name}: its stated expiry passed: live for no node, deleted"
        );
        assert_eq!(other.refresh_targets(&who).await.unwrap(), 0);
    }
}

/// The scope of `who`'s held target rows in `q`'s store.
fn target_scope(q: &StorePushQueue, who: &Caller<'_>) -> ScopedStore {
    ScopedStore::host_private(
        Arc::clone(q.store()),
        &crate::plugin_records::store::label(who),
        [held::TARGETS.to_string()],
    )
    .unwrap()
}

/// Every stored target row of `records` (key, bytes), in store order.
async fn target_rows(records: &ScopedStore) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = records
            .page(held::TARGETS, &[], cursor.as_ref())
            .await
            .unwrap();
        {
            let seal = crate::seal::lend();
            out.extend(
                page.rows
                    .iter()
                    .map(|(key, raw)| (key.clone(), raw.expose(&seal).to_vec())),
            );
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => return out,
        }
    }
}

/// The stored row of the target `reference` names.
fn row_of(rows: &[(Vec<u8>, Vec<u8>)], reference: &str) -> (Vec<u8>, Vec<u8>) {
    rows.iter()
        .find(|(key, _)| key.iter().map(|b| format!("{b:02x}")).collect::<String>() == reference)
        .cloned()
        .expect("the target's row is stored")
}

/// Designer 2A D1 / L2' (a): a node one build behind (a rolling upgrade) finds a row of a LATER version than its
/// own. It never opens it and never deletes it, live or expired: the store holds it byte for byte after every
/// refresh of the older build, for the build that wrote it.
#[tokio::test]
async fn an_older_build_keeps_a_later_versions_row() {
    let store = crate::real_store::core().await;
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let setter = queue_on(Arc::clone(&store), &revoked, &Rows::default()).await;
    let older = queue_on(store, &revoked, &rows).await;
    let who = caller("p", "held-later-version", 1);
    setter
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-v"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let records = target_scope(&setter, &who);
    let (key, raw) = target_rows(&records).await.remove(0);
    // The next version: one above this build's (the stored row's first byte).
    let mut later = raw.clone();
    later[0] = raw[0] + 1;
    records
        .put(
            held::TARGETS,
            &key,
            busbar_contract::Secret::new(later.clone()),
        )
        .await
        .unwrap();
    let stored_rows = vec![(key, later)];
    assert_eq!(older.refresh_targets(&who).await.unwrap(), 0, "not loaded");
    assert_eq!(
        target_rows(&records).await,
        stored_rows,
        "a later version's live row is kept by the older build"
    );
    advance(601);
    assert_eq!(older.refresh_targets(&who).await.unwrap(), 0);
    assert_eq!(
        target_rows(&records).await,
        stored_rows,
        "a later version's row is never deleted by the older build, even past its stated expiry"
    );
}

/// Designer 2A D1 / L2' (b): a node holding ANOTHER signing secret (rotation in progress) cannot open the rows
/// the other nodes sealed. One whose stated expiry is live is kept (the node holding its secret still loads and
/// delivers it); one stating an expiry more than TTL_MAX ahead, one whose prefix does not parse, and (later)
/// one whose stated expiry has passed are live for no node and are deleted.
#[tokio::test]
async fn a_row_sealed_under_another_secret_is_kept_while_live_and_deleted_once_its_expiry_passed() {
    let store = crate::real_store::core().await;
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let setter = queue_on(Arc::clone(&store), &revoked, &Rows::default()).await;
    let rotated = StorePushQueue::with_clock(Arc::clone(&store), Arc::new(Once_), clock)
        .with_custody(Some(&[9; 32]), Some(standing(&revoked)))
        .with_audit(rows.sink());
    let holder = queue_on(store, &revoked, &Rows::default()).await;
    let who = caller("p", "held-other-secret", 1);
    let live = setter
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-s"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let far = setter
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-f"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let records = target_scope(&setter, &who);
    let all = target_rows(&records).await;
    let live_row = row_of(&all, &live);
    let (far_key, far_raw) = row_of(&all, &far);
    let mut beyond = far_raw.clone();
    let ahead = clock() + (held::TTL_MAX_S + 86_400) * 1000;
    beyond[1..9].copy_from_slice(&ahead.to_be_bytes());
    records
        .put(
            held::TARGETS,
            &far_key,
            busbar_contract::Secret::new(beyond),
        )
        .await
        .unwrap();
    let short = vec![0u8; 16];
    records
        .put(
            held::TARGETS,
            &short,
            busbar_contract::Secret::new(vec![1, 0, 0]),
        )
        .await
        .unwrap();

    assert_eq!(
        rotated.refresh_targets(&who).await.unwrap(),
        0,
        "nothing opens under another secret"
    );
    assert_eq!(
        target_rows(&records).await,
        vec![live_row.clone()],
        "the live row is kept; the row beyond TTL_MAX and the unparsable row are deleted"
    );
    assert_eq!(
        holder.refresh_targets(&who).await.unwrap(),
        1,
        "the node holding its secret still loads it"
    );
    assert_eq!(
        holder
            .held_table(&who)
            .admit(&held_push(&live, "task-s", b"{}")),
        Ok(())
    );
    let hook = Hook::answering(200);
    assert_eq!(
        holder
            .deliver_due(&who, &hook.sink())
            .await
            .unwrap()
            .delivered,
        1,
        "and delivers it"
    );

    advance(601);
    assert_eq!(rotated.refresh_targets(&who).await.unwrap(), 0);
    assert!(
        target_rows(&records).await.is_empty(),
        "its stated expiry passed: live for no node, deleted"
    );
}

/// Designer 2A D1 / L2' (c): kept unopened rows are bounded. Past PER_INSTANCE of them in one instance the
/// excess is deleted: of PER_INSTANCE + 1 live-stated rows no node opens, the last (the 4097th) is deleted and
/// the rest are kept, refresh after refresh.
#[tokio::test]
async fn past_the_per_instance_bound_the_excess_unopened_row_is_deleted() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-unopened-bound", 1);
    let records = target_scope(&q, &who);
    let key_of = |n: usize| {
        let mut key = vec![0u8; 16];
        key[8..].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
        key
    };
    let expires = (clock() + 600_000).to_be_bytes();
    for n in 0..=held::PER_INSTANCE {
        // An earlier version than this build's, a live stated expiry, nothing that opens.
        let mut row = vec![held::ROW_VERSION - 1];
        row.extend_from_slice(&expires);
        row.extend_from_slice(b"no secret opens this row");
        records
            .put(held::TARGETS, &key_of(n), busbar_contract::Secret::new(row))
            .await
            .unwrap();
    }
    assert_eq!(q.refresh_targets(&who).await.unwrap(), 0);
    let left = target_rows(&records).await;
    assert_eq!(left.len(), held::PER_INSTANCE, "the excess is deleted");
    assert!(
        !left
            .iter()
            .any(|(key, _)| *key == key_of(held::PER_INSTANCE)),
        "the 4097th is the one deleted"
    );
    assert_eq!(q.refresh_targets(&who).await.unwrap(), 0);
    assert_eq!(
        target_rows(&records).await.len(),
        held::PER_INSTANCE,
        "the rest are kept"
    );
}

/// The messages of the `plane_push_target_unopened` rows written so far.
fn unopened_reports(rows: &Rows) -> Vec<String> {
    rows.0
        .lock()
        .unwrap()
        .iter()
        .filter(|row| row.action == "plane_push_target_unopened")
        .map(|row| row.message.clone())
        .collect()
}

/// Designer 2A D2/D3: a refresh writes its own report of the rows that did not open once, at its end, with its
/// count: two rows judged by one refresh are one row naming both. A row kept across refreshes is counted once,
/// when first judged: a later refresh (past the report window) that judges nothing new writes no row.
#[tokio::test]
async fn a_refresh_reports_its_unopened_rows_once_with_their_count_and_counts_each_row_once() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-unopened-report", 1);
    let records = target_scope(&q, &who);
    let expires = (clock() + 600_000).to_be_bytes();
    for n in 0..2u8 {
        let mut row = vec![1u8];
        row.extend_from_slice(&expires);
        row.extend_from_slice(b"no secret opens this row");
        records
            .put(held::TARGETS, &[n; 16], busbar_contract::Secret::new(row))
            .await
            .unwrap();
    }
    assert_eq!(q.refresh_targets(&who).await.unwrap(), 0);
    let first = unopened_reports(&rows);
    assert_eq!(first.len(), 1, "one report for the refresh: {first:?}");
    assert!(first[0].starts_with("x2 "), "naming both rows: {first:?}");
    advance(61);
    assert_eq!(q.refresh_targets(&who).await.unwrap(), 0);
    assert_eq!(
        unopened_reports(&rows),
        first,
        "a row kept across refreshes is counted once, when first judged"
    );
}

/// Designer 2A B2: durable, then forgotten. A store that refuses the batched write while the worker drains the
/// held pushes loses none of them (every one is still held in memory, the later batches too), and the next
/// round writes and delivers every one, once.
#[tokio::test]
async fn a_store_refusal_while_draining_loses_no_held_push_and_the_next_round_delivers() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    backend.now.store(START, Ordering::SeqCst);
    let store = Arc::new(attach(Arc::clone(&backend)).await);
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue_on(store, &revoked, &rows).await;
    let who = caller("p", "held-drain-refused", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-d"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    // More than one batch: the refused first batch and the later one alike stay held.
    let taken = held::BATCH + 8;
    for n in 0..taken {
        assert_eq!(
            table.admit(&held_push(&reference, "task-d", format!("{n}").as_bytes())),
            Ok(())
        );
    }
    let hook = Hook::answering(200);
    backend.refuse_next.store(true, Ordering::SeqCst);
    assert!(
        q.deliver_due(&who, &hook.sink()).await.is_err(),
        "the refused write is the round's error"
    );
    assert_eq!(
        table.pending(),
        taken,
        "a store refusal while draining loses no held push"
    );
    assert_eq!(hook.calls(), 0);
    let mut delivered = 0;
    for _ in 0..4 {
        delivered += q.deliver_due(&who, &hook.sink()).await.unwrap().delivered;
    }
    assert_eq!(
        delivered as usize, taken,
        "the next round delivers every one"
    );
    assert_eq!(hook.calls() as usize, taken, "each once");
    assert_eq!(table.pending(), 0);
}

/// Designer 2A (smaller point): a second subject that names a task another subject's target holds is answered as
/// an unknown target is, so a SET cannot learn that the task exists; the holder's target is untouched.
#[tokio::test]
async fn a_second_subject_naming_a_held_task_is_answered_as_unknown() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-other-subject", 1);
    let bob = Setter {
        subject: "bob",
        key_id: "key-bob",
    };
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-s"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    assert_eq!(
        q.set_target(
            &who,
            Some(&bob),
            600,
            &set("https://bob.example/cb", "task-s"),
            DEST_ALLOWED
        )
        .await
        .map(|_| ())
        .map_err(Refusal::status),
        Err(R_NOT_FOUND),
        "answered as unknown, never as a task mismatch"
    );
    let table = q.held_table(&who);
    assert_eq!(table.live(), 1);
    assert_eq!(table.admit(&held_push(&reference, "task-s", b"{}")), Ok(()));
}

/// Designer 2A B4: unconfigured = absent. A seat's delivery worker never reads held push targets on its own: a
/// target another node set is not loaded by the worker of a seat (the held-target refresh is assembled apart,
/// only for an instance whose plane declares held push).
#[tokio::test]
async fn a_seats_delivery_worker_reads_no_held_targets() {
    let store = crate::real_store::core().await;
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let setter = queue_on(Arc::clone(&store), &revoked, &rows).await;
    let seat = Arc::new(queue_on(store, &revoked, &rows).await);
    let who = caller("p", "held-undeclared", 1);
    setter
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-u"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let hook = Hook::answering(200);
    let worker = tokio::spawn(super::worker::run(
        Arc::clone(&seat),
        crate::plane_driver::port_intents::Namespace {
            plugin: Arc::from("p"),
            name: Arc::from("held-undeclared"),
            instance: 1,
            slot: 0,
        },
        hook.sink(),
        Arc::new(Once_),
        None,
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    worker.abort();
    assert_eq!(
        seat.held_table(&who).live(),
        0,
        "the delivery worker read no held target"
    );
}

/// A destination judge that counts what it is asked and answers `verdict`.
struct Counting {
    verdict: u32,
    asked: Mutex<Vec<String>>,
}

impl Counting {
    fn answering(verdict: u32) -> Self {
        Self {
            verdict,
            asked: Mutex::default(),
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl held::Judge for &Counting {
    fn judge<'a>(&'a self, url: &'a str) -> BoxFut<'a, u32> {
        self.asked.lock().unwrap().push(url.to_owned());
        Box::pin(std::future::ready(self.verdict))
    }
}

/// Designer 2A B3 (and the owed "judge wired into SET"): the destination judge is asked only once the setter
/// stands and the address is one core delivers to. No verified caller, a subject that no longer stands and a
/// plaintext address cost no resolution; a standing setter's address is judged once and the judge's refusal
/// is the SET's.
#[tokio::test]
async fn a_set_by_a_caller_who_cannot_set_costs_no_resolution() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-judge-order", 1);
    let status = |r: Result<Box<str>, Refusal>| r.map(|_| ()).map_err(Refusal::status);
    let judge = Counting::answering(DEST_ALLOWED);
    assert_eq!(
        status(q.set_target(&who, None, 600, &set(HOOK, "t"), &judge).await),
        Err(R_AUTH_REQUIRED)
    );
    revoked.store(true, Ordering::SeqCst);
    assert_eq!(
        status(
            q.set_target(&who, Some(&alice()), 600, &set(HOOK, "t"), &judge)
                .await
        ),
        Err(R_AUTH_REQUIRED)
    );
    revoked.store(false, Ordering::SeqCst);
    assert_eq!(
        status(
            q.set_target(
                &who,
                Some(&alice()),
                600,
                &set("http://hook.example/cb", "t"),
                &judge
            )
            .await
        ),
        Err(R_DENIED)
    );
    assert!(
        judge.asked().is_empty(),
        "no resolution for a caller who cannot SET: {:?}",
        judge.asked()
    );
    let refusing = Counting::answering(DEST_INTERNAL);
    assert_eq!(
        status(
            q.set_target(&who, Some(&alice()), 600, &set(HOOK, "t"), &refusing)
                .await
        ),
        Err(R_DENIED),
        "the judge's refusal is the SET's"
    );
    assert_eq!(refusing.asked(), [HOOK], "the set address, judged once");
    assert_eq!(q.held_table(&who).live(), 0);
    assert!(q
        .set_target(&who, Some(&alice()), 600, &set(HOOK, "t"), &judge)
        .await
        .is_ok());
    assert_eq!(judge.asked().len(), 1);
}

/// Designer 2A B4: the held-target refresh is its own task (assembled by root only where the plane declares held
/// push): it loads what another node set, and a held PUSH on it then delivers.
#[tokio::test]
async fn the_held_target_refresh_task_learns_another_nodes_targets() {
    let store = crate::real_store::core().await;
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let setter = queue_on(Arc::clone(&store), &revoked, &rows).await;
    let seat = Arc::new(queue_on(store, &revoked, &rows).await);
    let who = caller("p", "held-declared", 1);
    let reference = setter
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-r"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let refresh = tokio::spawn(super::worker::refresh(
        Arc::clone(&seat),
        crate::plane_driver::port_intents::Namespace {
            plugin: Arc::from("p"),
            name: Arc::from("held-declared"),
            instance: 1,
            slot: 0,
        },
    ));
    let table = seat.held_table(&who);
    for _ in 0..50 {
        if table.live() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    refresh.abort();
    assert_eq!(table.live(), 1, "the refresh task loaded the target");
    assert_eq!(table.admit(&held_push(&reference, "task-r", b"{}")), Ok(()));
    let hook = Hook::answering(200);
    assert_eq!(
        seat.deliver_due(&who, &hook.sink())
            .await
            .unwrap()
            .delivered,
        1
    );
}

/// Designer 2A (owed test, design point 6): the per-instance cap of live targets holds across subjects.
#[tokio::test]
async fn a_set_past_the_per_instance_cap_is_refused() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-instance-cap", 1);
    let subjects = held::PER_INSTANCE.div_ceil(held::PER_SUBJECT);
    let names: Vec<(String, String)> = (0..=subjects)
        .map(|n| (format!("subject-{n}"), format!("key-{n}")))
        .collect();
    let mut set_count = 0;
    'fill: for (subject, key_id) in &names {
        let setter = Setter { subject, key_id };
        for n in 0..held::PER_SUBJECT {
            if set_count == held::PER_INSTANCE {
                break 'fill;
            }
            q.set_target(
                &who,
                Some(&setter),
                600,
                &set(HOOK, &format!("{subject}-{n}")),
                DEST_ALLOWED,
            )
            .await
            .unwrap();
            set_count += 1;
        }
    }
    assert_eq!(q.held_table(&who).live(), held::PER_INSTANCE);
    let (subject, key_id) = names.last().unwrap();
    let fresh = Setter { subject, key_id };
    assert_eq!(
        q.set_target(&who, Some(&fresh), 600, &set(HOOK, "over"), DEST_ALLOWED)
            .await
            .map(|_| ())
            .map_err(Refusal::status),
        Err(R_RATE_LIMITED),
        "past the per-instance cap, whoever sets it"
    );
}

/// The test store, rewriting a row under the refresh's feet: armed, the next commit that holds an exact
/// predicate (the refresh's delete of a row judged dead) finds that row rewritten to `rewrite` first.
struct Racing {
    inner: Arc<crate::persistence::test_backend::Backend>,
    rewrite: Mutex<Option<Vec<u8>>>,
}

impl busbar_contract::persistence::PersistenceBackend for Racing {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.inner.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.inner.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.inner.scan(request)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.inner.clock(dataset)
    }
    fn commit(
        &self,
        prepared: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        let exact = prepared.candidate().predicates.iter().find(|p| {
            matches!(
                p.expected,
                busbar_contract::persistence::ExpectedValue::Exact(_)
            )
        });
        if let Some(predicate) = exact {
            if let Some(bytes) = self.rewrite.lock().unwrap().take() {
                self.inner.state.lock().unwrap().rows.insert(
                    predicate.address.clone(),
                    busbar_contract::Secret::new(bytes),
                );
            }
        }
        self.inner.commit(prepared, key)
    }
}

/// An unopened row of an earlier build's version stating `expires_at`.
fn unopened_row(expires_at: u64) -> Vec<u8> {
    let mut row = vec![1u8];
    row.extend_from_slice(&expires_at.to_be_bytes());
    row.extend_from_slice(b"no secret opens this row");
    row
}

/// Designer 2A D5: the delete of a row judged dead is conditional on the exact bytes judged. A rewrite that
/// races it (another node's write between the refresh's read and its delete) is kept, byte for byte, for the
/// next refresh to judge.
#[tokio::test]
async fn a_rewrite_racing_the_delete_of_an_unopened_row_is_kept() {
    let inner = Arc::new(crate::persistence::test_backend::Backend::default());
    inner.now.store(START, Ordering::SeqCst);
    let racing = Arc::new(Racing {
        inner,
        rewrite: Mutex::new(None),
    });
    let store = crate::persistence::facade::CoreStore::attach(
        racing.clone(),
        crate::persistence::facade::WriterAuthority {
            writer_epoch: 2,
            writer: [4; 16],
            execution_epoch: 3,
        },
        crate::persistence::facade::Limits {
            pending_operations: 16,
            conflict_retries: 2,
            scan_items: 2,
            scan_bytes: 8192,
        },
    )
    .await
    .unwrap();
    store.open_record_generation().await.unwrap();
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue_on(Arc::new(store), &revoked, &rows).await;
    let who = caller("p", "held-unopened-race", 1);
    let records = target_scope(&q, &who);
    let key = vec![0xEE; 16];
    records
        .put(
            held::TARGETS,
            &key,
            busbar_contract::Secret::new(unopened_row(clock() - 1000)),
        )
        .await
        .unwrap();
    // The rewrite: a live row of the same reference (another node's, under a secret this node lacks).
    let rewritten = unopened_row(clock() + 600_000);
    *racing.rewrite.lock().unwrap() = Some(rewritten.clone());
    assert_eq!(q.refresh_targets(&who).await.unwrap(), 0);
    assert!(
        racing.rewrite.lock().unwrap().is_none(),
        "the race ran: the delete was attempted"
    );
    assert_eq!(
        target_rows(&records).await,
        vec![(key, rewritten)],
        "the rewrite that raced the delete is kept"
    );
}

/// Designer 2A D5, D3: a store that refuses the delete of a row judged dead loses nothing: the live targets the
/// refresh loaded stay held and deliver, the refused row stays stored, one warn names the number of rows left,
/// and the row is counted once, when first judged: the next refresh deletes it and reports it deleted without
/// counting it again.
#[tokio::test]
async fn a_store_refusal_during_the_unopened_delete_loses_nothing() {
    use crate::persistence::test_backend::{attach, Backend};
    let lines = Lines::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
    let backend = Arc::new(Backend::default());
    backend.now.store(START, Ordering::SeqCst);
    let store = Arc::new(attach(Arc::clone(&backend)).await);
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let setter = queue_on(Arc::clone(&store), &revoked, &Rows::default()).await;
    let q = queue_on(store, &revoked, &rows).await;
    let who = caller("p", "held-unopened-refused", 1);
    let reference = setter
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-r"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let records = target_scope(&q, &who);
    records
        .put(
            held::TARGETS,
            &[0xEE; 16],
            busbar_contract::Secret::new(unopened_row(clock() - 1000)),
        )
        .await
        .unwrap();
    backend.refuse_next.store(true, Ordering::SeqCst);
    assert_eq!(
        q.refresh_targets(&who).await.unwrap(),
        1,
        "the live target is loaded"
    );
    assert!(
        !backend.refuse_next.load(Ordering::SeqCst),
        "the delete was refused"
    );
    assert_eq!(target_rows(&records).await.len(), 2, "nothing was removed");
    let warned = lines
        .0
        .lock()
        .unwrap()
        .lines()
        .filter(|line| line.contains("were not removed"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(warned.len(), 1, "one warn for the refresh: {warned:?}");
    assert!(
        warned[0].contains("failed=1"),
        "with the number: {warned:?}"
    );
    assert_eq!(
        q.held_table(&who)
            .admit(&held_push(&reference, "task-r", b"{}")),
        Ok(())
    );
    let hook = Hook::answering(200);
    assert_eq!(
        q.deliver_due(&who, &hook.sink()).await.unwrap().delivered,
        1,
        "the live target delivers"
    );

    assert_eq!(q.refresh_targets(&who).await.unwrap(), 1);
    assert_eq!(
        target_rows(&records).await.len(),
        1,
        "the next refresh deletes the dead row"
    );
    let reports = unopened_reports(&rows);
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert!(
        reports[0].starts_with("x1 "),
        "counted when first judged: {reports:?}"
    );
    assert!(
        reports[1].starts_with("x0 ") && reports[1].ends_with("deleted 1"),
        "not counted again; its deletion is reported: {reports:?}"
    );
}

/// Designer 2A D5 (L3): the anonymous SET refusal writes its audit row (`plane_push_held_refused`, principal
/// anonymous, no instance, the count): the first refusal at once, the repeats of the window folded into the
/// next report with their count.
#[test]
fn the_anonymous_set_refusal_writes_its_audit_row_with_its_count() {
    let marks = held::Anonymous::new();
    let rows = Rows::default();
    let sink = rows.sink();
    let at = START * 1000;
    marks.refused(at, &*sink);
    marks.refused(at + 1, &*sink);
    assert_eq!(rows.actions(), vec!["plane_push_held_refused".to_owned()]);
    marks.refused(at + held::REPORT_MS, &*sink);
    let written = rows.0.lock().unwrap().clone();
    assert_eq!(written.len(), 2, "{written:?}");
    for row in &written {
        assert_eq!(row.action, "plane_push_held_refused");
        assert_eq!(row.principal, "anonymous");
        assert_eq!(row.resource, "push_target");
        assert_eq!(row.outcome, "failure");
        assert_eq!(row.kind.as_deref(), Some("plane"));
    }
    assert_eq!(written[0].message, "not_standing anonymous x1");
    assert_eq!(
        written[1].message, "not_standing anonymous x2",
        "the repeat of the window is folded into the next report"
    );
}

/// One held-target refusal reaches the log as its own published diagnostic (BUSBAR-7121..7125).
fn logged(lines: &Lines, code: &str) -> bool {
    lines
        .0
        .lock()
        .unwrap()
        .lines()
        .any(|line| line.contains(&format!("diag={code}")))
}

#[tokio::test]
async fn a_held_push_naming_an_unheld_reference_logs_busbar_7121() {
    let lines = Lines::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-7121", 1);
    assert!(
        !logged(&lines, "BUSBAR-7121"),
        "nothing logged before the refusal"
    );
    assert_eq!(
        q.held_table(&who).admit(&held_push(
            "00000000000000000000000000000000",
            "task-7121",
            b"{}"
        )),
        Err(Refusal::Unknown)
    );
    assert!(logged(&lines, "BUSBAR-7121"));
    assert!(!logged(&lines, "BUSBAR-7122"));
}

#[tokio::test]
async fn a_held_push_naming_a_task_its_target_was_not_set_for_logs_busbar_7122() {
    let lines = Lines::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-7122", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-7122"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    assert!(!logged(&lines, "BUSBAR-7122"));
    assert_eq!(
        q.held_table(&who)
            .admit(&held_push(&reference, "task-other", b"{}")),
        Err(Refusal::Mismatch)
    );
    assert!(logged(&lines, "BUSBAR-7122"));
    assert!(!logged(&lines, "BUSBAR-7121"));
}

#[tokio::test]
async fn a_set_past_the_per_instance_cap_logs_busbar_7123() {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-7123", 1);
    let subjects = held::PER_INSTANCE.div_ceil(held::PER_SUBJECT);
    let names: Vec<(String, String)> = (0..=subjects)
        .map(|n| (format!("subject-{n}"), format!("key-{n}")))
        .collect();
    let mut set_count = 0;
    'fill: for (subject, key_id) in &names {
        let setter = Setter { subject, key_id };
        for n in 0..held::PER_SUBJECT {
            if set_count == held::PER_INSTANCE {
                break 'fill;
            }
            q.set_target(
                &who,
                Some(&setter),
                600,
                &set(HOOK, &format!("{subject}-{n}")),
                DEST_ALLOWED,
            )
            .await
            .unwrap();
            set_count += 1;
        }
    }
    let lines = Lines::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
    let (subject, key_id) = names.last().unwrap();
    let fresh = Setter { subject, key_id };
    assert_eq!(
        q.set_target(&who, Some(&fresh), 600, &set(HOOK, "over"), DEST_ALLOWED)
            .await
            .map(|_| ())
            .map_err(Refusal::status),
        Err(R_RATE_LIMITED)
    );
    assert!(logged(&lines, "BUSBAR-7123"));
}

#[tokio::test]
async fn a_target_whose_subject_has_no_standing_logs_busbar_7124() {
    let lines = Lines::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-7124", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-7124"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    // A held push waits on the target, so the delivery round re-checks its subject's standing.
    let table = q.held_table(&who);
    assert_eq!(
        table.admit(&held_push(&reference, "task-7124", b"{}")),
        Ok(())
    );
    assert!(!logged(&lines, "BUSBAR-7124"));
    revoked.store(true, Ordering::SeqCst);
    let hook = Hook::answering(200);
    let round = q.deliver_due(&who, &hook.sink()).await.unwrap();
    assert_eq!(round.delivered, 0);
    assert!(logged(&lines, "BUSBAR-7124"));
}

#[tokio::test]
async fn a_target_the_custody_refuses_logs_busbar_7125() {
    let lines = Lines::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(lines.clone()));
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-7125", 1);
    assert!(!logged(&lines, "BUSBAR-7125"));
    let refused = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-7125"),
            DEST_INTERNAL,
        )
        .await;
    assert!(refused.is_err());
    assert!(logged(&lines, "BUSBAR-7125"));
}

/// BODY_MAX is 64 KiB (65536): a held push whose body is exactly 65536 bytes is taken and held for
/// the worker; one of 65537 is refused as over its cap, nothing held.
#[tokio::test]
async fn body_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(held::BODY_MAX, 64 * 1024);
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-body-max", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-body"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    let at = vec![b'x'; 65_536];
    assert_eq!(
        table.admit(&held_push(&reference, "task-body", &at)),
        Ok(()),
        "a 65536-byte body is taken"
    );
    assert_eq!(table.pending(), 1);
    let over = vec![b'x'; 65_537];
    assert_eq!(
        table.admit(&held_push(&reference, "task-body", &over)),
        Err(Refusal::OverCap),
        "a 65537-byte body is over its cap"
    );
    assert_eq!(table.pending(), 1, "nothing more is held");
}

/// HELD_TTL_S is 3600 s: a held push drained to the durable queue at store time t is queued to
/// expire at t + 3600. Drained at t, it is still delivered at t + 3599; another drained at t is
/// dropped as expired at t + 3600, never dialled.
#[tokio::test]
async fn held_ttl_s_fires_at_its_published_value() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    backend.now.store(START, Ordering::SeqCst);
    let store = Arc::new(attach(Arc::clone(&backend)).await);
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue_on(store, &revoked, &rows).await;
    let who = caller("p", "held-ttl", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            86_400,
            &set(HOOK, "task-ttl"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    let hook = Hook::answering(200);

    assert_eq!(
        table.admit(&held_push(&reference, "task-ttl", b"{\"n\":1}")),
        Ok(())
    );
    q.drain_held(&who, &table).await.unwrap();
    let queued = q.rows(&who).await.unwrap();
    assert_eq!(queued.len(), 1, "the held push is queued durably");
    assert_eq!(
        queued[0].expires_at,
        START + 3600,
        "a held push drained at t expires at t + 3600"
    );
    backend.now.store(START + 3599, Ordering::SeqCst);
    let round = q.deliver_due(&who, &hook.sink()).await.unwrap();
    assert_eq!(
        round.delivered, 1,
        "3599 s after it was drained it is delivered"
    );
    assert_eq!(hook.calls(), 1);

    backend.now.store(START, Ordering::SeqCst);
    assert_eq!(
        table.admit(&held_push(&reference, "task-ttl", b"{\"n\":2}")),
        Ok(())
    );
    q.drain_held(&who, &table).await.unwrap();
    assert_eq!(q.rows(&who).await.unwrap().len(), 1);
    backend.now.store(START + 3600, Ordering::SeqCst);
    let round = q.deliver_due(&who, &hook.sink()).await.unwrap();
    assert_eq!(
        round.delivered, 0,
        "3600 s after it was drained it has expired"
    );
    assert_eq!(hook.calls(), 1, "an expired held push is never dialled");
    assert!(
        q.rows(&who).await.unwrap().is_empty(),
        "the expired row left the queue"
    );
}

// ---- published bounds (F3-SOURCES signoff bindings) ----

/// A PUSH_TARGET set tail for `task` at `url`, presenting exactly `headers`.
fn set_presenting(url: &str, task: &str, headers: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut recs = Reply::new();
    recs.put_text(tag::H_METHOD, "POST").unwrap();
    recs.put_text(plane::PUSH_URL, url).unwrap();
    recs.put_text(plane::PUSH_REF, task).unwrap();
    for (name, value) in headers {
        recs.put_pair(tag::PAIR, name, value).unwrap();
    }
    recs.as_bytes().to_vec()
}

/// The SET of a fresh queue on a fresh instance `name`, its result.
async fn set_once(name: &str, recs: &[u8]) -> Result<Box<str>, Refusal> {
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", name, 1);
    q.set_target(&who, Some(&alice()), 600, recs, DEST_ALLOWED)
        .await
}

#[tokio::test]
async fn a_held_push_body_of_65536_bytes_is_taken_and_65537_is_over_the_cap() {
    assert_eq!(held::BODY_MAX, 65_536);
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-body-max", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-body"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    assert_eq!(
        table.admit(&held_push(&reference, "task-body", &vec![b'x'; 65_536])),
        Ok(()),
        "a body of exactly 65,536 bytes is taken"
    );
    assert_eq!(
        table.admit(&held_push(&reference, "task-body", &vec![b'x'; 65_537])),
        Err(Refusal::OverCap),
        "one byte more is over the cap"
    );
}

#[tokio::test]
async fn a_target_presents_sixteen_headers_and_a_seventeenth_is_refused() {
    let headers = |count: usize| -> Vec<(String, Vec<u8>)> {
        (0..count)
            .map(|n| (format!("x-h{n}"), b"v".to_vec()))
            .collect()
    };
    assert!(
        set_once(
            "held-headers-16",
            &set_presenting(HOOK, "task-h16", &headers(16))
        )
        .await
        .is_ok(),
        "16 headers are presented"
    );
    assert_eq!(
        set_once(
            "held-headers-17",
            &set_presenting(HOOK, "task-h17", &headers(17))
        )
        .await,
        Err(Refusal::Invalid),
        "a 17th header is refused"
    );
}

#[tokio::test]
async fn a_target_presents_headers_of_8192_bytes_and_one_byte_more_is_refused() {
    const HEADER_BYTES: usize = 8192;
    // The bytes the headers take as records, for one header whose value is `n` bytes long.
    let framed = |n: usize| {
        let mut headers = Reply::new();
        headers
            .put_pair(tag::PAIR, "x-pad", &vec![b'a'; n])
            .unwrap();
        headers.as_bytes().len()
    };
    let mut n = HEADER_BYTES.saturating_sub(framed(0));
    while framed(n) > HEADER_BYTES {
        n -= 1;
    }
    while framed(n + 1) <= HEADER_BYTES {
        n += 1;
    }
    assert!(framed(n) <= HEADER_BYTES && framed(n + 1) > HEADER_BYTES);
    let pad = |n: usize| vec![("x-pad".to_owned(), vec![b'a'; n])];
    assert!(
        set_once(
            "held-header-bytes-at",
            &set_presenting(HOOK, "task-hb", &pad(n))
        )
        .await
        .is_ok(),
        "headers of exactly 8,192 bytes are presented"
    );
    assert_eq!(
        set_once(
            "held-header-bytes-over",
            &set_presenting(HOOK, "task-hb", &pad(n + 1))
        )
        .await,
        Err(Refusal::Invalid),
        "one byte more is refused"
    );
}

#[tokio::test]
async fn a_target_address_of_2048_bytes_is_held_and_2049_is_refused() {
    let url = |len: usize| {
        let head = "https://hook.example/";
        format!("{head}{}", "a".repeat(len - head.len()))
    };
    assert_eq!(url(2048).len(), 2048);
    assert!(
        set_once("held-url-at", &set(&url(2048), "task-url"))
            .await
            .is_ok(),
        "an address of 2,048 bytes is held"
    );
    assert_eq!(
        set_once("held-url-over", &set(&url(2049), "task-url")).await,
        Err(Refusal::Address),
        "an address of 2,049 bytes is refused"
    );
}

#[tokio::test]
async fn a_target_task_of_128_bytes_is_held_and_129_is_refused() {
    assert_eq!(super::outcome::MAX_REF, 128);
    assert!(
        set_once("held-task-at", &set(HOOK, &"t".repeat(128)))
            .await
            .is_ok(),
        "a task of 128 bytes is held"
    );
    assert_eq!(
        set_once("held-task-over", &set(HOOK, &"t".repeat(129))).await,
        Err(Refusal::Invalid),
        "a task of 129 bytes is refused"
    );
}

/// A SET's ttl is clamped to 7 days: a target set for longer still lapses at 604,800 s.
#[tokio::test]
async fn a_target_is_held_for_seven_days_at_most_whatever_ttl_the_set_states() {
    assert_eq!(held::TTL_MAX_S, 604_800);
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-ttl-max", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            held::TTL_MAX_S + 86_400,
            &set(HOOK, "task-ttl"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    let push = held_push(&reference, "task-ttl", b"{}");
    advance(604_799);
    assert_eq!(table.admit(&push), Ok(()), "604,799 s in, the target lives");
    advance(1);
    assert_eq!(
        table.admit(&push),
        Err(Refusal::Unknown),
        "at 604,800 s the target has lapsed"
    );
}

/// A reference takes 60 held pushes in each 60,000 ms window; the next window opens at exactly 60,000 ms.
#[tokio::test]
async fn a_reference_rate_window_is_sixty_thousand_milliseconds_and_opens_afresh_at_sixty_seconds()
{
    assert_eq!(held::WINDOW_MS, 60_000);
    assert_eq!(held::PER_WINDOW, 60);
    assert_eq!(
        clock() % held::WINDOW_MS,
        0,
        "the test clock starts a window"
    );
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-window", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-win"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    let push = held_push(&reference, "task-win", b"{}");
    for n in 0..held::PER_WINDOW {
        assert_eq!(table.admit(&push), Ok(()), "push {n} of the window");
    }
    let limited = |taken: Result<(), Refusal>| taken.map_err(Refusal::status);
    assert_eq!(limited(table.admit(&push)), Err(R_RATE_LIMITED));
    advance(59);
    assert_eq!(
        limited(table.admit(&push)),
        Err(R_RATE_LIMITED),
        "59,000 ms in, the window is still the first"
    );
    advance(1);
    assert_eq!(
        table.admit(&push),
        Ok(()),
        "at 60,000 ms the next window is open"
    );
}

/// A drained held push stays queued for delivery for an hour: its row expires 3,600 s after it was written.
#[tokio::test]
async fn a_drained_held_push_is_queued_for_exactly_one_hour() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    backend.now.store(START, Ordering::SeqCst);
    let store = Arc::new(attach(Arc::clone(&backend)).await);
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue_on(store, &revoked, &rows).await;
    let who = caller("p", "held-queue-ttl", 1);
    let reference = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-hour"),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    let table = q.held_table(&who);
    assert_eq!(
        table.admit(&held_push(&reference, "task-hour", b"{}")),
        Ok(())
    );
    q.drain_held(&who, &table).await.unwrap();
    let queued = q.rows(&who).await.unwrap();
    assert_eq!(queued.len(), 1, "the drained push is queued");
    assert_eq!(queued[0].expires_at, START + 3600);
}

/// The held-target refresh task reloads every 30 s: a subject revoked just after a reload still holds its
/// target 29,999 ms later and has lost it at 30,000 ms.
#[tokio::test(start_paused = true)]
async fn the_held_target_refresh_task_reloads_every_thirty_seconds() {
    // The refresh task and the paused clock: let it run without letting time pass.
    async fn settle() {
        for _ in 0..500 {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = Arc::new(queue(&revoked, &rows).await);
    let who = caller("p", "held-refresh-30", 1);
    q.set_target(
        &who,
        Some(&alice()),
        600,
        &set(HOOK, "task-30"),
        DEST_ALLOWED,
    )
    .await
    .unwrap();
    let table = q.held_table(&who);
    let refresh = tokio::spawn(super::worker::refresh(
        Arc::clone(&q),
        crate::plane_driver::port_intents::Namespace {
            plugin: Arc::from("p"),
            name: Arc::from("held-refresh-30"),
            instance: 1,
            slot: 0,
        },
    ));
    settle().await;
    assert_eq!(
        table.live(),
        1,
        "the first reload keeps the standing target"
    );
    revoked.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_millis(29_999)).await;
    settle().await;
    assert_eq!(table.live(), 1, "29,999 ms in, no reload has judged it");
    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    assert_eq!(table.live(), 0, "at 30,000 ms the reload removes it");
    refresh.abort();
}

/// The warning a held-push refusal leaves: exactly one line under `banner`, at warn, whose `why` is `word`.
fn assert_one_refusal_line(lines: &crate::tests::diag_lines::Lines, banner: &str, word: &str) {
    let logged = lines.with(banner);
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(
        logged[0].text.contains(&format!("why=\"{word}\"")),
        "{logged:?}"
    );
}

/// BUSBAR-7123: a SET past the per-subject bound (64 live targets) is refused (rate limited) and logged once
/// under 7123.
#[tokio::test]
async fn the_push_held_over_bound_diagnostic_is_logged_with_busbar_7123() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-7123", 1);
    for n in 0..held::PER_SUBJECT {
        q.set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, &format!("bound-{n}")),
            DEST_ALLOWED,
        )
        .await
        .unwrap();
    }
    assert!(
        lines.with("BUSBAR-7123").is_empty(),
        "nothing is over its bound yet"
    );
    let refusal = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "bound-over"),
            DEST_ALLOWED,
        )
        .await
        .unwrap_err();
    assert_eq!(refusal, Refusal::OverCap);
    assert_eq!(refusal.status(), R_RATE_LIMITED);
    assert_one_refusal_line(&lines, "BUSBAR-7123", "over_bound");
}

/// BUSBAR-7124: a SET whose subject no longer stands is refused (authentication required) and logged once under
/// 7124.
#[tokio::test]
async fn a_push_target_whose_subject_has_no_standing_is_refused_with_busbar_7124() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let revoked = Arc::new(AtomicBool::new(true));
    let rows = Rows::default();
    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-7124", 1);
    let refusal = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-1"),
            DEST_ALLOWED,
        )
        .await
        .unwrap_err();
    assert_eq!(refusal, Refusal::NotStanding);
    assert_eq!(refusal.status(), R_AUTH_REQUIRED);
    assert_one_refusal_line(&lines, "BUSBAR-7124", "not_standing");
}

/// BUSBAR-7125: a SET the node cannot keep (it holds no custody key to seal the credential under), and one whose
/// address core does not deliver to, are each refused and logged once under 7125.
#[tokio::test]
async fn a_push_target_the_custody_refuses_logs_busbar_7125() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let revoked = Arc::new(AtomicBool::new(false));
    let rows = Rows::default();
    let keyless =
        StorePushQueue::with_clock(crate::real_store::core().await, Arc::new(Once_), clock)
            .with_custody(None, Some(standing(&revoked)))
            .with_audit(rows.sink());
    let who = caller("p", "held-7125-keyless", 1);
    let refusal = keyless
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set(HOOK, "task-1"),
            DEST_ALLOWED,
        )
        .await
        .unwrap_err();
    assert_eq!(refusal, Refusal::Address);
    assert_eq!(refusal.status(), R_DENIED);
    assert_one_refusal_line(&lines, "BUSBAR-7125", "address");

    let q = queue(&revoked, &rows).await;
    let who = caller("p", "held-7125-plaintext", 1);
    let refusal = q
        .set_target(
            &who,
            Some(&alice()),
            600,
            &set("http://hook.example/cb", "task-2"),
            DEST_ALLOWED,
        )
        .await
        .unwrap_err();
    assert_eq!(refusal, Refusal::Address);
    assert_eq!(
        lines.with("BUSBAR-7125").len(),
        2,
        "each queue's table reports its own first refusal: {:?}",
        lines.all()
    );
}
